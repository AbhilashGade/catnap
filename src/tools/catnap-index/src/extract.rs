//! Convert files into the line-oriented text stored in the index.
//!
//! Line zero is always the relative path. Text and delimited files retain
//! their bytes (with lossy UTF-8 decoding); spreadsheets become one line per
//! non-empty row, with tabs preserving each cell's column offset.

use std::fs;
use std::path::Path;

#[path = "document.rs"]
mod document;
#[path = "media.rs"]
mod media;

use anyhow::{Context, Result};
use calamine::{Data, DataType, Reader};

const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_MAX_MEDIA_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_TEXT_BYTES: usize = 256 * 1024 * 1024;
const BINARY_SNIFF_BYTES: usize = 8 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub enum Kind {
    Spreadsheet,
    Delimited,
    Text,
    Pdf,
    Docx,
    Image,
    Media,
    NameOnly,
}

#[derive(Clone, Debug)]
pub struct Sheet {
    pub name: String,
    /// Zero-based line number in [`Extracted::text`] at which this sheet's
    /// first emitted row starts.
    pub first_line: usize,
    /// Zero-based spreadsheet row number for each emitted line.
    pub rows: Vec<u32>,
    /// Zero-based column number corresponding to the first cell in each row.
    pub first_col: u32,
}

#[derive(Clone, Debug)]
pub struct Extracted {
    pub kind: Kind,
    pub text: String,
    pub sheets: Vec<Sheet>,
}

/// Extract one file. `rel` is the path relative to the indexed root and
/// `size` is the file size observed by the caller.
///
/// Files over 64 MiB and non-spreadsheet files with a NUL in their first
/// 8 KiB are represented by their name alone. Spreadsheet and I/O errors are
/// returned so the watcher can retain an older good version when one exists.
pub fn extract(rel: &str, path: &Path, size: u64) -> Result<Extracted> {
    let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or("");
    if extension_is(extension, &["xlsx", "xlsm", "xlsb", "xls", "ods"]) {
        return if size <= MAX_FILE_BYTES {
            spreadsheet(rel, path)
        } else {
            Ok(name_only(rel))
        };
    }

    if extension_is(
        extension,
        &["png", "jpg", "jpeg", "tif", "tiff", "bmp", "gif", "webp"],
    ) {
        return if size <= media_max_bytes()? {
            media::image_ocr(rel, path)
        } else {
            Ok(name_only(rel))
        };
    }
    if extension_is(
        extension,
        &[
            "mp4", "mov", "mkv", "webm", "avi", "m4v", "mpg", "mpeg", "m2ts", "mp3", "wav", "m4a",
            "flac", "ogg", "opus", "aac", "aiff", "aif",
        ],
    ) {
        return if size <= media_max_bytes()? {
            media::transcribe(rel, path)
        } else {
            Ok(name_only(rel))
        };
    }

    if size > MAX_FILE_BYTES {
        return Ok(name_only(rel));
    }
    if extension_is(extension, &["pdf"]) {
        return document::pdf(rel, path);
    }
    if extension_is(extension, &["docx"]) {
        return document::docx(rel, path);
    }

    let kind = if extension_is(extension, &["csv", "tsv"]) {
        Kind::Delimited
    } else {
        Kind::Text
    };
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    if memchr::memchr(0, &bytes[..bytes.len().min(BINARY_SNIFF_BYTES)]).is_some() {
        return Ok(name_only(rel));
    }

    let body = String::from_utf8_lossy(&bytes);
    let mut output = Output::with_path(rel);
    output.push_str(&body);
    Ok(Extracted {
        kind,
        text: output.text,
        sheets: Vec::new(),
    })
}

fn media_max_bytes() -> Result<u64> {
    match std::env::var("CATNAP_MEDIA_MAX_BYTES") {
        Ok(value) => value
            .parse()
            .context("CATNAP_MEDIA_MAX_BYTES must be a byte count"),
        Err(std::env::VarError::NotPresent) => Ok(DEFAULT_MAX_MEDIA_BYTES),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("CATNAP_MEDIA_MAX_BYTES must be valid UTF-8")
        }
    }
}

/// Convert a zero-based spreadsheet column to its Excel name.
pub fn column_name(zero_based: u32) -> String {
    let mut n = zero_based;
    let mut reversed = Vec::with_capacity(7);
    loop {
        reversed.push((b'A' + (n % 26) as u8) as char);
        if n < 26 {
            break;
        }
        n = n / 26 - 1;
    }
    reversed.iter().rev().collect()
}

fn extension_is(extension: &str, choices: &[&str]) -> bool {
    choices
        .iter()
        .any(|choice| extension.eq_ignore_ascii_case(choice))
}

fn name_only(rel: &str) -> Extracted {
    Extracted {
        kind: Kind::NameOnly,
        // A name-only document consists solely of line zero, so it needs no
        // trailing newline. Content-bearing documents add it after the path.
        text: rel.to_owned(),
        sheets: Vec::new(),
    }
}

/// A string writer that never exceeds the extracted-text limit and never cuts
/// through a UTF-8 code point. `truncated` is sticky: backing up to a character
/// boundary can leave one to three unused bytes, which must not be filled by a
/// later, unrelated fragment.
struct Output {
    text: String,
    limit: usize,
    truncated: bool,
}

impl Output {
    fn new(limit: usize) -> Self {
        Self {
            text: String::new(),
            limit,
            truncated: false,
        }
    }

    fn with_path(rel: &str) -> Self {
        let mut output = Self::new(MAX_TEXT_BYTES);
        output.push_str(rel);
        output.push_str("\n");
        output
    }

    fn push_str(&mut self, value: &str) {
        if self.truncated || value.is_empty() {
            return;
        }
        let remaining = self.limit.saturating_sub(self.text.len());
        if value.len() <= remaining {
            self.text.push_str(value);
            return;
        }

        self.truncated = true;
        let mut cut = remaining;
        while !value.is_char_boundary(cut) {
            cut -= 1;
        }
        self.text.push_str(&value[..cut]);
    }

    fn is_full(&self) -> bool {
        self.truncated || self.text.len() >= self.limit
    }
}

fn spreadsheet(rel: &str, path: &Path) -> Result<Extracted> {
    let mut book = calamine::open_workbook_auto(path)
        .with_context(|| format!("open spreadsheet {}", path.display()))?;
    let mut output = Output::with_path(rel);
    let mut sheets = Vec::new();
    let mut line = 1_usize;
    let mut stopped = false;

    for name in book.sheet_names() {
        if stopped {
            break;
        }
        let range = book
            .worksheet_range(&name)
            .with_context(|| format!("read sheet {name:?} in {}", path.display()))?;
        let Some((row0, col0)) = range.start() else {
            continue; // A completely empty sheet has no lines or mapping.
        };
        let mut sheet = Sheet {
            name,
            first_line: line,
            rows: Vec::new(),
            first_col: col0,
        };

        for (i, row) in range.rows().enumerate() {
            if output.is_full() {
                stopped = true;
                break;
            }
            if push_row(&mut output, row) {
                sheet.rows.push(row0 + i as u32);
                line += 1;
            }
            if output.is_full() {
                stopped = true;
                break;
            }
        }
        if !sheet.rows.is_empty() {
            sheets.push(sheet);
        }
    }

    Ok(Extracted {
        kind: Kind::Spreadsheet,
        text: output.text,
        sheets,
    })
}

/// Append one non-empty row. Empty cells within the used range remain as tab
/// offsets, while cells after the final non-empty cell are omitted.
fn push_row(output: &mut Output, row: &[Data]) -> bool {
    let Some(last) = row.iter().rposition(|cell| !cell.is_empty()) else {
        return false;
    };

    for (column, cell) in row[..=last].iter().enumerate() {
        if column != 0 {
            output.push_str("\t");
        }
        push_cell(output, cell);
        if output.is_full() {
            break;
        }
    }
    output.push_str("\n");
    true
}

fn push_cell(output: &mut Output, cell: &Data) {
    match cell {
        Data::Empty => {}
        Data::String(value) => push_sanitized(output, value),
        Data::DateTime(value) => {
            let (mut year, mut month, mut day, mut hour, mut minute, mut second, mut milli) =
                value.to_ymd_hms_milli();
            // calamine rounds the fractional millisecond separately from its
            // whole-second calculation. A serial immediately below an exact
            // second can therefore produce (second, 1000 milli). Carry that
            // millisecond into the displayed second rather than printing the
            // preceding one. Other fractional milliseconds are intentionally
            // omitted, as required by the display format.
            if milli == 1000 {
                carry_second(
                    &mut year,
                    &mut month,
                    &mut day,
                    &mut hour,
                    &mut minute,
                    &mut second,
                );
                milli = 0;
            }
            let mut rendered = format!("{year:04}-{month:02}-{day:02}");
            if hour != 0 || minute != 0 || second != 0 || milli != 0 {
                rendered.push_str(&format!(" {hour:02}:{minute:02}:{second:02}"));
            }
            output.push_str(&rendered);
        }
        // These calamine variants are already ISO display strings. Sanitize
        // them as strings too so no cell can violate the one-row-per-line layout.
        Data::DateTimeIso(value) | Data::DurationIso(value) => push_sanitized(output, value),
        // Int, Float, Bool, and Error all use calamine's display form. In
        // particular, Float(42.0) is rendered as "42" rather than "42.0".
        _ => output.push_str(&cell.to_string()),
    }
}

// Keep the explicit modulo arithmetic for the workspace's Rust 1.85 MSRV.
#[allow(clippy::manual_is_multiple_of)]
fn carry_second(
    year: &mut u16,
    month: &mut u8,
    day: &mut u8,
    hour: &mut u8,
    minute: &mut u8,
    second: &mut u8,
) {
    *second += 1;
    if *second < 60 {
        return;
    }
    *second = 0;
    *minute += 1;
    if *minute < 60 {
        return;
    }
    *minute = 0;
    *hour += 1;
    if *hour < 24 {
        return;
    }
    *hour = 0;
    *day += 1;

    // Excel's 1900 date system includes the fictitious 1900-02-29.
    let leap = *year == 1900 || (*year % 4 == 0 && (*year % 100 != 0 || *year % 400 == 0));
    let month_days = match *month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => unreachable!("calamine returned invalid month {}", *month),
    };
    if *day <= month_days {
        return;
    }
    *day = 1;
    *month += 1;
    if *month == 13 {
        *month = 1;
        *year += 1;
    }
}

/// Replace layout characters in a spreadsheet string without allocating.
fn push_sanitized(output: &mut Output, value: &str) {
    let mut start = 0;
    for (offset, byte) in value.bytes().enumerate() {
        if matches!(byte, b'\t' | b'\n' | b'\r') {
            output.push_str(&value[start..offset]);
            output.push_str(" ");
            start = offset + 1;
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

    use calamine::CellErrorType;
    use rust_xlsxwriter::{ExcelDateTime, Format, Workbook};

    use super::*;

    #[test]
    fn excel_column_names_include_every_alphabet_transition() {
        let cases = [
            (0, "A"),
            (1, "B"),
            (25, "Z"),
            (26, "AA"),
            (27, "AB"),
            (51, "AZ"),
            (52, "BA"),
            (701, "ZZ"),
            (702, "AAA"),
            (703, "AAB"),
        ];
        for (column, expected) in cases {
            assert_eq!(column_name(column), expected, "column {column}");
        }
        // The arithmetic must not overflow at the public API's upper bound.
        assert_eq!(column_name(u32::MAX).len(), 7);
    }

    #[test]
    fn text_is_lossy_utf8_and_follows_the_path_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("note.txt");
        fs::write(&path, b"hello \xff\n").unwrap();
        let got = extract("docs/note.txt", &path, 8).unwrap();
        assert_eq!(got.kind, Kind::Text);
        assert_eq!(got.text, "docs/note.txt\nhello \u{fffd}\n");
        assert!(got.sheets.is_empty());
    }

    #[test]
    fn empty_content_still_has_a_complete_path_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty");
        fs::write(&path, b"").unwrap();
        let got = extract("empty", &path, 0).unwrap();
        assert_eq!(got.kind, Kind::Text);
        assert_eq!(got.text, "empty\n");
    }

    #[test]
    fn csv_and_tsv_are_delimited_and_their_text_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        for (name, body) in [
            ("table.csv", "a,b\r\n1,2\r\n"),
            ("table.tsv", "a\tb\n1\t2\n"),
            ("TABLE.CSV", "A,B\n"),
        ] {
            let path = dir.path().join(name);
            fs::write(&path, body).unwrap();
            let got = extract("data/table", &path, body.len() as u64).unwrap();
            assert_eq!(got.kind, Kind::Delimited, "{name}");
            assert_eq!(got.text, format!("data/table\n{body}"), "{name}");
        }
    }

    #[test]
    fn binary_sniff_checks_only_the_first_8192_bytes() {
        let dir = tempfile::tempdir().unwrap();

        let early = dir.path().join("early.bin");
        let mut early_bytes = vec![b'x'; BINARY_SNIFF_BYTES - 1];
        early_bytes.push(0);
        early_bytes.extend_from_slice(b"tail");
        fs::write(&early, &early_bytes).unwrap();
        let got = extract("early.bin", &early, early_bytes.len() as u64).unwrap();
        assert_eq!(got.kind, Kind::NameOnly);
        assert_eq!(got.text, "early.bin");
        assert!(got.sheets.is_empty());

        let late = dir.path().join("late.txt");
        let mut late_bytes = vec![b'x'; BINARY_SNIFF_BYTES];
        late_bytes.push(0);
        late_bytes.extend_from_slice(b"tail");
        fs::write(&late, &late_bytes).unwrap();
        let got = extract("late.txt", &late, late_bytes.len() as u64).unwrap();
        assert_eq!(got.kind, Kind::Text);
        let body = got.text.strip_prefix("late.txt\n").unwrap();
        assert_eq!(body.as_bytes(), late_bytes);
    }

    #[test]
    fn size_limit_is_strictly_greater_than_64_mib_and_avoids_reading() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("not-read.txt");
        let got = extract("huge.txt", &missing, MAX_FILE_BYTES + 1).unwrap();
        assert_eq!(got.kind, Kind::NameOnly);
        assert_eq!(got.text, "huge.txt");

        let path = dir.path().join("small.txt");
        fs::write(&path, "ok").unwrap();
        // The caller-provided size controls the limit, not a second stat call.
        let got = extract("small.txt", &path, MAX_FILE_BYTES).unwrap();
        assert_eq!(got.kind, Kind::Text);
        assert_eq!(got.text, "small.txt\nok");
    }

    #[test]
    fn output_cap_backs_up_to_a_utf8_boundary_and_is_sticky() {
        let mut output = Output::new(2);
        output.push_str("a\u{00e9}");
        assert_eq!(output.text, "a");
        assert!(output.is_full());
        output.push_str("z");
        assert_eq!(output.text, "a");

        let mut exact = Output::new(3);
        exact.push_str("a\u{00e9}");
        assert_eq!(exact.text, "a\u{00e9}");
        assert!(exact.is_full());
    }

    #[test]
    fn millisecond_carry_handles_excel_leap_day_and_new_year() {
        let mut excel_leap = (1900, 2, 28, 23, 59, 59);
        carry_second(
            &mut excel_leap.0,
            &mut excel_leap.1,
            &mut excel_leap.2,
            &mut excel_leap.3,
            &mut excel_leap.4,
            &mut excel_leap.5,
        );
        assert_eq!(excel_leap, (1900, 2, 29, 0, 0, 0));
        carry_second(
            &mut excel_leap.0,
            &mut excel_leap.1,
            &mut excel_leap.2,
            &mut excel_leap.3,
            &mut excel_leap.4,
            &mut excel_leap.5,
        );
        assert_eq!(excel_leap, (1900, 2, 29, 0, 0, 1));

        let mut new_year = (2023, 12, 31, 23, 59, 59);
        carry_second(
            &mut new_year.0,
            &mut new_year.1,
            &mut new_year.2,
            &mut new_year.3,
            &mut new_year.4,
            &mut new_year.5,
        );
        assert_eq!(new_year, (2024, 1, 1, 0, 0, 0));
    }

    #[test]
    fn row_cells_preserve_offsets_drop_trailing_empty_cells_and_sanitize_strings() {
        let cells = vec![
            Data::Empty,
            Data::Int(-7),
            Data::Float(42.0),
            Data::String("a\tb\nc\rd".to_owned()),
            Data::Bool(false),
            Data::Error(CellErrorType::Div0),
            Data::DateTimeIso("2024-01-02T03:04:05".to_owned()),
            Data::DurationIso("PT1H".to_owned()),
            Data::Empty,
            Data::Empty,
        ];
        let mut output = Output::new(4096);
        assert!(push_row(&mut output, &cells));
        assert_eq!(
            output.text,
            "\t-7\t42\ta b c d\tfalse\t#DIV/0!\t2024-01-02T03:04:05\tPT1H\n"
        );

        let before = output.text.len();
        assert!(!push_row(&mut output, &[Data::Empty, Data::Empty]));
        assert_eq!(output.text.len(), before);
    }

    #[test]
    fn workbook_round_trip_covers_rows_dates_cells_offsets_and_empty_sheets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("book.xlsx");
        let mut workbook = Workbook::new();

        let worksheet = workbook.add_worksheet();
        worksheet.set_name("Q1 2025").unwrap();
        worksheet.write_string(2, 1, "Name").unwrap();
        worksheet.write_string(2, 3, "When").unwrap();
        worksheet.write_string(3, 1, "a\tb\nc\rd").unwrap();
        worksheet.write_number(3, 2, 42.0).unwrap();
        worksheet.write_boolean(3, 3, true).unwrap();

        let date = ExcelDateTime::from_ymd(2023, 5, 17).unwrap();
        let date_format = Format::new().set_num_format("yyyy-mm-dd");
        worksheet
            .write_datetime_with_format(4, 1, &date, &date_format)
            .unwrap();
        let datetime = date.and_hms(13, 14, 15).unwrap();
        let datetime_format = Format::new().set_num_format("yyyy-mm-dd hh:mm:ss");
        worksheet
            .write_datetime_with_format(5, 1, &datetime, &datetime_format)
            .unwrap();
        // Row 6 is empty and must not consume an extracted line. Column B in
        // row 8 is empty too, so its tab preserves the C-column position.
        worksheet.write_string(7, 2, "after blank").unwrap();

        workbook.add_worksheet().set_name("Empty").unwrap();
        let second = workbook.add_worksheet();
        second.set_name("Second").unwrap();
        second.write_string(0, 0, "done").unwrap();
        workbook.save(&path).unwrap();

        let size = fs::metadata(&path).unwrap().len();
        let got = extract("books/book.xlsx", &path, size).unwrap();
        assert_eq!(got.kind, Kind::Spreadsheet);
        assert_eq!(
            got.text,
            concat!(
                "books/book.xlsx\n",
                "Name\t\tWhen\n",
                "a b c d\t42\ttrue\n",
                "2023-05-17\n",
                "2023-05-17 13:14:15\n",
                "\tafter blank\n",
                "done\n"
            )
        );

        assert_eq!(got.sheets.len(), 2);
        let first = &got.sheets[0];
        assert_eq!(first.name, "Q1 2025");
        assert_eq!(first.first_line, 1);
        assert_eq!(first.rows, [2, 3, 4, 5, 7]);
        assert_eq!(first.first_col, 1); // B; row 8's leading tab means C.
        let second = &got.sheets[1];
        assert_eq!(second.name, "Second");
        assert_eq!(second.first_line, 6);
        assert_eq!(second.rows, [0]);
        assert_eq!(second.first_col, 0);
    }

    #[test]
    fn malformed_spreadsheets_return_an_error_for_watcher_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("partial.xlsx");
        fs::write(&path, b"not a complete zip archive").unwrap();
        assert!(extract("partial.xlsx", &path, 25).is_err());
    }
}
