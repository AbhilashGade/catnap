//! Text extraction for native document formats.
//!
//! PDF pages retain a line-to-page mapping for locate results. DOCX parsing is
//! streaming: only the current XML token is buffered, and neither decompression
//! nor extracted output is allowed to grow without a bound.

use std::any::Any;
use std::fs::File;
use std::io::{BufReader, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use quick_xml::Reader;
use quick_xml::events::{BytesRef, Event};
use zip::ZipArchive;

use super::{Extracted, Kind, Output, Sheet};

/// A DOCX can compress very well, so the input file-size limit is not a useful
/// bound on `document.xml`. Match the extractor's text limit and, importantly,
/// enforce this while streaming rather than trusting the ZIP header alone.
const MAX_DOCUMENT_XML_BYTES: u64 = 256 * 1024 * 1024;

pub(super) fn pdf(rel: &str, path: &Path) -> Result<Extracted> {
    let pages = pdf_pages(path)?;
    let mut output = Output::with_path(rel);
    let mut sheets = Vec::new();
    let mut first_line = 1_usize;

    for (index, page) in pages.iter().enumerate() {
        if output.is_full() {
            break;
        }
        let page_first_line = first_line;
        let emitted = push_pdf_page(&mut output, page);
        if emitted != 0 {
            sheets.push(Sheet {
                name: (index + 1).to_string(),
                first_line: page_first_line,
                rows: Vec::new(),
                first_col: 0,
            });
            first_line += emitted;
        }
    }

    Ok(Extracted {
        kind: Kind::Pdf,
        text: output.text,
        sheets,
    })
}

fn pdf_pages(path: &Path) -> Result<Vec<String>> {
    // pdf-extract/lopdf can panic on malformed input. Keep that implementation
    // detail from bringing down indexing, but do not catch panics from our own
    // output and mapping code.
    match catch_unwind(AssertUnwindSafe(|| {
        pdf_extract::extract_text_by_pages(path)
    })) {
        Ok(Ok(pages)) => Ok(pages),
        Ok(Err(error)) => Err(anyhow!(
            "extract PDF text from {}: {error}; the file may be malformed, encrypted, or unsupported",
            path.display()
        )),
        Err(payload) => Err(pdf_panic(path, payload)),
    }
}

fn pdf_panic(path: &Path, payload: Box<dyn Any + Send>) -> anyhow::Error {
    let detail = if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_owned()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "non-string panic payload".to_owned()
    };
    anyhow!(
        "extract PDF text from {}: pdf-extract panicked: {detail}; the file may be malformed or unsupported",
        path.display()
    )
}

/// Append the non-empty source lines in one PDF page and return their count.
/// CR, LF, and CRLF all delimit source lines. Other layout controls become
/// spaces so they cannot create terminal or line-oriented index layout.
fn push_pdf_page(output: &mut Output, page: &str) -> usize {
    let mut emitted = 0;
    for line in page.split(['\r', '\n']) {
        if output.is_full() {
            break;
        }
        if !line
            .chars()
            .any(|ch| !ch.is_whitespace() && !is_layout_control(ch))
        {
            continue;
        }
        push_normalized(output, line);
        output.push_str("\n");
        emitted += 1;
    }
    emitted
}

pub(super) fn docx(rel: &str, path: &Path) -> Result<Extracted> {
    let file = File::open(path).with_context(|| format!("open DOCX {}", path.display()))?;
    let mut archive = ZipArchive::new(BufReader::new(file))
        .with_context(|| format!("open DOCX {} as a ZIP archive", path.display()))?;
    let document = archive.by_name("word/document.xml").with_context(|| {
        format!(
            "open word/document.xml in {} (expected an Office Open XML document)",
            path.display()
        )
    })?;
    if document.size() > MAX_DOCUMENT_XML_BYTES {
        bail!(
            "word/document.xml in {} is {} bytes uncompressed, exceeding the {} MiB limit",
            path.display(),
            document.size(),
            MAX_DOCUMENT_XML_BYTES / (1024 * 1024)
        );
    }

    let origin = format!("word/document.xml in {}", path.display());
    let mut output = Output::with_path(rel);
    parse_document_xml(document, &mut output, MAX_DOCUMENT_XML_BYTES, &origin)?;

    Ok(Extracted {
        kind: Kind::Docx,
        text: output.text,
        sheets: Vec::new(),
    })
}

#[derive(Default)]
struct RowState {
    cells: usize,
}

/// Stateful, iterative DOCX event consumer. Nesting is represented by counters
/// and a heap-backed row stack, never by recursive descent.
struct DocxWriter<'a> {
    output: &'a mut Output,
    deleted_depth: usize,
    instructions_depth: usize,
    text_depth: usize,
    paragraph_depth: usize,
    cell_depth: usize,
    rows: Vec<RowState>,
    line_has_content: bool,
    pending_space: bool,
    saw_document: bool,
}

impl<'a> DocxWriter<'a> {
    fn new(output: &'a mut Output) -> Self {
        Self {
            output,
            deleted_depth: 0,
            instructions_depth: 0,
            text_depth: 0,
            paragraph_depth: 0,
            cell_depth: 0,
            rows: Vec::new(),
            line_has_content: false,
            pending_space: false,
            saw_document: false,
        }
    }

    fn ignored(&self) -> bool {
        self.deleted_depth != 0 || self.instructions_depth != 0
    }

    fn start(&mut self, name: &[u8]) {
        match name {
            b"del" | b"moveFrom" => self.deleted_depth += 1,
            b"delText" | b"instrText" => self.instructions_depth += 1,
            _ => {}
        }
        if self.ignored() {
            return;
        }

        match name {
            b"document" => self.saw_document = true,
            b"t" => self.text_depth += 1,
            b"p" => {
                // Text-box paragraphs can be nested in the run of an outer
                // paragraph. Join those nested blocks with spaces rather than
                // accidentally splitting the outer paragraph.
                if self.paragraph_depth != 0 {
                    self.request_space();
                }
                self.paragraph_depth += 1;
            }
            b"tab" => self.push_tab(),
            b"br" | b"cr" => self.push_explicit_break(),
            b"tbl" => self.request_space(),
            b"tr" => self.rows.push(RowState::default()),
            b"tc" => self.start_cell(),
            b"noBreakHyphen" => self.push_text("-"),
            _ => {}
        }
    }

    fn end(&mut self, name: &[u8]) {
        match name {
            b"del" | b"moveFrom" => {
                self.deleted_depth = self.deleted_depth.saturating_sub(1);
                return;
            }
            b"delText" | b"instrText" => {
                self.instructions_depth = self.instructions_depth.saturating_sub(1);
                return;
            }
            _ => {}
        }
        if self.ignored() {
            return;
        }

        match name {
            b"t" => self.text_depth = self.text_depth.saturating_sub(1),
            b"p" if self.paragraph_depth != 0 => {
                self.paragraph_depth -= 1;
                if self.paragraph_depth == 0 && self.cell_depth == 0 {
                    self.finish_line();
                } else {
                    // Paragraphs within a table cell must not split the row.
                    // The same pending separator handles a return from a nested
                    // text-box paragraph to its containing paragraph.
                    self.request_space();
                }
            }
            b"tc" => self.cell_depth = self.cell_depth.saturating_sub(1),
            b"tr" => {
                self.rows.pop();
                if self.cell_depth == 0 {
                    self.finish_line();
                } else {
                    // A nested table remains within its containing outer cell.
                    self.request_space();
                }
            }
            _ => {}
        }
    }

    fn start_cell(&mut self) {
        let needs_separator = if let Some(row) = self.rows.last_mut() {
            let needs_separator = row.cells != 0;
            row.cells += 1;
            needs_separator
        } else {
            false
        };
        if needs_separator {
            self.push_tab();
        }
        self.cell_depth += 1;
    }

    fn request_space(&mut self) {
        if self.line_has_content {
            self.pending_space = true;
        }
    }

    fn emit_pending_space(&mut self) {
        if self.pending_space {
            self.output.push_str(" ");
            self.pending_space = false;
        }
    }

    fn push_text(&mut self, value: &str) {
        if value.is_empty() {
            return;
        }
        self.emit_pending_space();
        push_normalized(self.output, value);
        self.line_has_content = true;
    }

    fn push_reference(&mut self, reference: &BytesRef<'_>) -> Result<()> {
        let value = decode_reference(reference)?;
        self.push_text(&value);
        Ok(())
    }

    fn push_tab(&mut self) {
        // A cell boundary supersedes a pending inter-paragraph space.
        self.pending_space = false;
        self.output.push_str("\t");
        self.line_has_content = true;
    }

    fn push_explicit_break(&mut self) {
        if self.cell_depth == 0 {
            self.finish_line();
        } else {
            // Keep a table row on one output line even if a cell contains an
            // explicit Word line break.
            self.request_space();
        }
    }

    fn finish_line(&mut self) {
        if self.line_has_content {
            self.output.push_str("\n");
        }
        self.line_has_content = false;
        self.pending_space = false;
    }
}

fn parse_document_xml<R: Read>(
    source: R,
    output: &mut Output,
    byte_limit: u64,
    origin: &str,
) -> Result<()> {
    // Read one byte beyond the limit to distinguish an exact-limit document
    // from an oversized one. `Take` is also a hard bound if the ZIP header lied.
    let mut reader = Reader::from_reader(BufReader::new(source.take(byte_limit.saturating_add(1))));
    reader.config_mut().check_end_names = true;
    let mut buffer = Vec::new();
    let mut writer = DocxWriter::new(output);
    let mut element_depth = 0_usize;

    loop {
        if writer.output.is_full() {
            break;
        }
        let event = match reader.read_event_into(&mut buffer) {
            Ok(event) => event,
            Err(error) => {
                if reader.get_ref().get_ref().limit() == 0 {
                    bail!(
                        "{origin} exceeds the {} MiB uncompressed XML limit",
                        byte_limit / (1024 * 1024)
                    );
                }
                return Err(error).with_context(|| {
                    format!("parse {origin} at byte {} as XML", reader.error_position())
                });
            }
        };

        match event {
            Event::Start(element) => {
                element_depth = element_depth
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("XML element depth overflow in {origin}"))?;
                writer.start(local_name(element.name().as_ref()));
            }
            Event::End(element) => {
                writer.end(local_name(element.name().as_ref()));
                element_depth = element_depth
                    .checked_sub(1)
                    .ok_or_else(|| anyhow!("unmatched closing element in {origin}"))?;
            }
            Event::Empty(element) => {
                let qualified_name = element.name();
                let name = local_name(qualified_name.as_ref());
                writer.start(name);
                writer.end(name);
            }
            Event::Text(text) if writer.text_depth != 0 && !writer.ignored() => {
                let text = text
                    .decode()
                    .with_context(|| format!("decode XML text in {origin}"))?;
                writer.push_text(&text);
            }
            Event::CData(text) if writer.text_depth != 0 && !writer.ignored() => {
                let text = text
                    .decode()
                    .with_context(|| format!("decode XML CDATA in {origin}"))?;
                writer.push_text(&text);
            }
            Event::GeneralRef(reference) if writer.text_depth != 0 && !writer.ignored() => {
                writer
                    .push_reference(&reference)
                    .with_context(|| format!("decode XML entity in {origin}"))?;
            }
            Event::Eof => {
                if reader.get_ref().get_ref().limit() == 0 {
                    bail!(
                        "{origin} exceeds the {} MiB uncompressed XML limit",
                        byte_limit / (1024 * 1024)
                    );
                }
                if element_depth != 0 {
                    bail!(
                        "parse {origin} as XML: document ended with {element_depth} unclosed element(s)"
                    );
                }
                if !writer.saw_document {
                    bail!("parse {origin} as DOCX: no w:document element found");
                }
                break;
            }
            _ => {}
        }
        buffer.clear();
    }

    Ok(())
}

fn local_name(name: &[u8]) -> &[u8] {
    match name.iter().rposition(|byte| *byte == b':') {
        Some(colon) => &name[colon + 1..],
        None => name,
    }
}

/// quick-xml 0.38 emits references separately as `GeneralRef`; decoding a
/// `Text` event alone would leave `&amp;` and numeric references unresolved.
fn decode_reference(reference: &BytesRef<'_>) -> Result<String> {
    if let Some(ch) = reference.resolve_char_ref()? {
        return Ok(ch.to_string());
    }
    let name = reference.as_ref() as &[u8];
    match name {
        b"amp" => Ok("&".to_owned()),
        b"apos" => Ok("'".to_owned()),
        b"gt" => Ok(">".to_owned()),
        b"lt" => Ok("<".to_owned()),
        b"quot" => Ok("\"".to_owned()),
        _ => {
            let name = reference.decode()?;
            bail!("unsupported XML entity &{name};")
        }
    }
}

fn is_layout_control(ch: char) -> bool {
    ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}')
}

/// Sanitize embedded layout without changing any non-control Unicode scalar.
fn push_normalized(output: &mut Output, value: &str) {
    let mut start = 0;
    for (offset, ch) in value.char_indices() {
        if is_layout_control(ch) {
            output.push_str(&value[start..offset]);
            output.push_str(" ");
            start = offset + ch.len_utf8();
            if output.is_full() {
                return;
            }
        }
    }
    output.push_str(&value[start..]);
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Cursor, Write};

    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;

    fn docx_archive(xml: &[u8]) -> Vec<u8> {
        let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
        archive
            .start_file(
                "word/document.xml",
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated),
            )
            .unwrap();
        archive.write_all(xml).unwrap();
        archive.finish().unwrap().into_inner()
    }

    fn extract_docx(xml: &str) -> Result<Extracted> {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("fixture.docx");
        fs::write(&path, docx_archive(xml.as_bytes())).unwrap();
        docx("docs/fixture.docx", &path)
    }

    fn make_pdf(page_text: &[&str]) -> Vec<u8> {
        let page_count = page_text.len();
        let first_page_id = 4;
        let object_count = 3 + page_count * 2;
        let kids = (0..page_count)
            .map(|index| format!("{} 0 R ", first_page_id + index * 2))
            .collect::<String>();
        let mut objects = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            format!("<< /Type /Pages /Kids [{kids}] /Count {page_count} >>").into_bytes(),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        ];

        for (index, text) in page_text.iter().enumerate() {
            let content_id = first_page_id + index * 2 + 1;
            objects.push(
                format!(
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
                     /Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
                )
                .into_bytes(),
            );
            let escaped = text
                .replace('\\', "\\\\")
                .replace('(', "\\(")
                .replace(')', "\\)");
            let stream = format!("BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET");
            let mut content = format!("<< /Length {} >>\nstream\n", stream.len()).into_bytes();
            content.extend_from_slice(stream.as_bytes());
            content.extend_from_slice(b"\nendstream");
            objects.push(content);
        }

        let mut pdf = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::new();
        for (index, object) in objects.iter().enumerate() {
            offsets.push(pdf.len());
            writeln!(&mut pdf, "{} 0 obj", index + 1).unwrap();
            pdf.extend_from_slice(object);
            pdf.extend_from_slice(b"\nendobj\n");
        }
        let xref = pdf.len();
        writeln!(&mut pdf, "xref\n0 {}", object_count + 1).unwrap();
        pdf.extend_from_slice(b"0000000000 65535 f \n");
        for offset in offsets {
            writeln!(&mut pdf, "{offset:010} 00000 n ").unwrap();
        }
        writeln!(
            &mut pdf,
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF",
            object_count + 1
        )
        .unwrap();
        pdf
    }

    #[test]
    fn pdf_extracts_pages_and_records_line_mapping() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("tiny.pdf");
        fs::write(&path, make_pdf(&["Hello PDF", "Second page"])).unwrap();

        let got = pdf("papers/tiny.pdf", &path).unwrap();
        assert_eq!(got.kind, Kind::Pdf);
        assert_eq!(got.text, "papers/tiny.pdf\nHello PDF\nSecond page\n");
        assert_eq!(got.sheets.len(), 2);
        assert_eq!(got.sheets[0].name, "1");
        assert_eq!(got.sheets[0].first_line, 1);
        assert_eq!(got.sheets[1].name, "2");
        assert_eq!(got.sheets[1].first_line, 2);
        for sheet in &got.sheets {
            assert!(sheet.rows.is_empty());
            assert_eq!(sheet.first_col, 0);
        }
    }

    #[test]
    fn pdf_without_text_is_a_valid_path_only_document() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("blank.pdf");
        fs::write(&path, make_pdf(&[""])).unwrap();

        let got = pdf("blank.pdf", &path).unwrap();
        assert_eq!(got.kind, Kind::Pdf);
        assert_eq!(got.text, "blank.pdf\n");
        assert!(got.sheets.is_empty());
    }

    #[test]
    fn pdf_normalization_handles_all_newlines_controls_and_unicode() {
        let mut output = Output::new(4096);
        let emitted = push_pdf_page(&mut output, "  \r\nα\tβ\rcontrol:\u{7}\n\n雪\rZ\u{2028}");
        assert_eq!(emitted, 4);
        assert_eq!(output.text, "α β\ncontrol: \n雪\nZ \n");
    }

    #[test]
    fn malformed_pdf_and_panic_payloads_become_actionable_errors() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bad.pdf");
        fs::write(&path, b"this is not a PDF").unwrap();
        let error = pdf("bad.pdf", &path).unwrap_err().to_string();
        assert!(error.contains("extract PDF text"), "{error}");
        assert!(error.contains("bad.pdf"), "{error}");

        let error = pdf_panic(Path::new("panic.pdf"), Box::new("bad xref")).to_string();
        assert!(error.contains("pdf-extract panicked: bad xref"), "{error}");
        let error = pdf_panic(Path::new("panic.pdf"), Box::new(7_u8)).to_string();
        assert!(error.contains("non-string panic payload"), "{error}");
    }

    #[test]
    fn docx_extracts_paragraphs_runs_entities_tabs_and_explicit_breaks() {
        let got = extract_docx(
            r#"<?xml version="1.0"?>
            <w:document xmlns:w="urn:word"><w:body>
              <w:p><w:r><w:t>Hello &amp; &#x41; &#65; &lt;&gt;&quot;&apos; ☃</w:t></w:r></w:p>
              <w:p><w:r><w:t>before
literal	tab</w:t><w:tab/><w:t>next</w:t><w:br/><w:t>line two</w:t><w:cr/><w:t>line three</w:t></w:r></w:p>
              <w:p><w:hyperlink><w:r><w:t>linked text</w:t></w:r></w:hyperlink></w:p>
              <w:p><w:r><w:t>numeric:&#10;:&#9;:end</w:t></w:r></w:p>
              <w:p/>
            </w:body></w:document>"#,
        )
        .unwrap();

        assert_eq!(got.kind, Kind::Docx);
        assert!(got.sheets.is_empty());
        assert_eq!(
            got.text,
            concat!(
                "docs/fixture.docx\n",
                "Hello & A A <>\"' ☃\n",
                "before literal tab\tnext\n",
                "line two\n",
                "line three\n",
                "linked text\n",
                "numeric: : :end\n"
            )
        );
    }

    #[test]
    fn docx_tables_preserve_cells_rows_and_paragraphs_within_cells() {
        let got = extract_docx(
            r#"<w:document xmlns:w="urn:word"><w:body>
              <w:tbl>
                <w:tr>
                  <w:tc><w:p><w:r><w:t>A1</w:t></w:r></w:p></w:tc>
                  <w:tc>
                    <w:p><w:r><w:t>B1 first</w:t></w:r></w:p>
                    <w:p><w:r><w:t>B1 second</w:t></w:r></w:p>
                  </w:tc>
                  <w:tc/>
                </w:tr>
                <w:tr>
                  <w:tc><w:p><w:r><w:t>A2</w:t></w:r></w:p></w:tc>
                  <w:tc><w:p><w:r><w:t>B2</w:t><w:br/><w:t>continued</w:t></w:r></w:p></w:tc>
                </w:tr>
              </w:tbl>
              <w:p><w:r><w:t>after table</w:t></w:r></w:p>
            </w:body></w:document>"#,
        )
        .unwrap();

        assert_eq!(
            got.text,
            concat!(
                "docs/fixture.docx\n",
                "A1\tB1 first B1 second\t\n",
                "A2\tB2 continued\n",
                "after table\n"
            )
        );
    }

    #[test]
    fn docx_includes_text_boxes_but_ignores_deletions_and_field_instructions() {
        let got = extract_docx(
            r#"<w:document xmlns:w="urn:word"><w:body>
              <w:p>
                <w:r><w:t>before</w:t></w:r>
                <w:r><w:drawing><w:txbxContent>
                  <w:p><w:r><w:t>inside text box</w:t></w:r></w:p>
                </w:txbxContent></w:drawing></w:r>
                <w:r><w:t>after</w:t></w:r>
              </w:p>
              <w:del><w:p><w:r><w:t>deleted paragraph</w:t></w:r></w:p></w:del>
              <w:p><w:del><w:r><w:delText>deleted run</w:delText></w:r></w:del>
                <w:r><w:instrText> PAGE secret-field </w:instrText><w:t>visible result</w:t></w:r>
              </w:p>
              <w:p><w:moveFrom><w:r><w:t>moved away</w:t></w:r></w:moveFrom>
                <w:r><w:t>kept</w:t></w:r></w:p>
            </w:body></w:document>"#,
        )
        .unwrap();

        assert_eq!(
            got.text,
            concat!(
                "docs/fixture.docx\n",
                "before inside text box after\n",
                "visible result\n",
                "kept\n"
            )
        );
    }

    #[test]
    fn empty_docx_and_deep_nesting_are_handled_iteratively() {
        let empty =
            extract_docx(r#"<w:document xmlns:w="urn:word"><w:body/></w:document>"#).unwrap();
        assert_eq!(empty.text, "docs/fixture.docx\n");
        assert!(empty.sheets.is_empty());

        let depth = 4_096;
        let mut xml = String::from("<w:document><w:body><w:p>");
        xml.extend(std::iter::repeat_n("<w:r>", depth));
        xml.push_str("<w:t>deep</w:t>");
        xml.extend(std::iter::repeat_n("</w:r>", depth));
        xml.push_str("</w:p></w:body></w:document>");
        let deep = extract_docx(&xml).unwrap();
        assert_eq!(deep.text, "docs/fixture.docx\ndeep\n");
    }

    #[test]
    fn malformed_zip_missing_member_xml_and_entities_are_errors() {
        let directory = tempfile::tempdir().unwrap();
        let malformed = directory.path().join("bad.docx");
        fs::write(&malformed, b"not a zip archive").unwrap();
        assert!(docx("bad.docx", &malformed).is_err());

        let missing = directory.path().join("missing.docx");
        let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
        archive
            .start_file("other.txt", SimpleFileOptions::default())
            .unwrap();
        archive.write_all(b"not document XML").unwrap();
        fs::write(&missing, archive.finish().unwrap().into_inner()).unwrap();
        let error = docx("missing.docx", &missing).unwrap_err().to_string();
        assert!(error.contains("word/document.xml"), "{error}");

        let error = extract_docx("<w:document><w:body>")
            .unwrap_err()
            .to_string();
        assert!(error.contains("unclosed element"), "{error}");
        let error = extract_docx("<w:document><w:body></w:document>")
            .unwrap_err()
            .to_string();
        assert!(error.contains("parse"), "{error}");
        let error = extract_docx(
            "<w:document><w:body><w:p><w:r><w:t>&unknown;</w:t></w:r></w:p></w:body></w:document>",
        )
        .unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("unsupported XML entity"), "{error}");
        assert!(extract_docx("").is_err());
    }

    #[test]
    fn docx_xml_and_output_limits_are_enforced_without_large_allocations() {
        let mut limited = Output::new(1024);
        let error = parse_document_xml(
            Cursor::new(b"<w:document><w:body/></w:document>"),
            &mut limited,
            8,
            "small-limit.docx",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("uncompressed XML limit"), "{error}");

        let mut output = Output::new(8);
        output.push_str("doc\n");
        parse_document_xml(
            Cursor::new(
                b"<w:document><w:body><w:p><w:r><w:t>abcdefghijkl</w:t></w:r></w:p></w:body></w:document>",
            ),
            &mut output,
            1024,
            "output-limit.docx",
        )
        .unwrap();
        assert_eq!(output.text, "doc\nabcd");
        assert!(output.is_full());
    }
}
