# catnap-index

`catnap-index` keeps a live, line-oriented search index for a directory. It
searches ordinary text and delimited files, cells in Excel and OpenDocument
workbooks, PDF pages, DOCX paragraphs, image OCR text, and audio/video
transcripts. File names are indexed too.

See [the implementation overview](../../../docs/catnap-index.md),
[document and media extraction](../../../docs/media-extraction.md), and
[the full design](../../../docs/catnap-index-design.md) for the invariants and
algorithms.

The index uses distinct byte trigrams per roughly 8 KiB chunk. A regular
expression is compiled into an AND/OR trigram plan; the plan finds candidate
chunks and the real regex verifies them. New versions enter an in-memory delta,
and a low-priority background thread folds deltas into tiered immutable
segments. Non-positional trigrams can produce extra candidates, but the
verifier ensures they never change the results.

## Commands

```sh
cargo run --release -p catnap-index -- serve /data --socket /tmp/catnap-index.sock
cargo run --release -p catnap-index -- search --socket /tmp/catnap-index.sock 'INV-2024-\d+'
cargo run --release -p catnap-index -- search --socket /tmp/catnap-index.sock -F 'Acme Corp'
cargo run --release -p catnap-index -- stats --socket /tmp/catnap-index.sock
cargo run --release -p catnap-index -- rescan --socket /tmp/catnap-index.sock
cargo run --release -p catnap-index -- once /data -F 'Acme Corp'
```

Use `--path REGEX` to restrict relative paths, `--limit N` to change the default
50-hit limit, and `--json` for the full search response including candidate and
timing counters.

## Benchmark

```sh
cargo run --release -p catnap-index --example bench -- --root /tmp/catnap-bench --gen
```

The benchmark generates 1,242 files, measures editor-style saves through the
filesystem watcher, and compares indexed searches with scanning every chunk and
with `grep -rlF`. Reusing `--root` without `--gen` benchmarks the existing
corpus. Run on an otherwise idle machine; host results are not a substitute for
the intended one-vCPU Linux guest and rclone/FUSE benchmark.

## Guarantees and limits

- A match never crosses a line, including for `\s`, negated classes, and dotall.
  A literal newline in a pattern is rejected.
- Smart case is insensitive until the expression contains an unescaped
  uppercase letter.
- Hidden files, editor temporary files, lock files, and symlinks are skipped.
- Saving an existing path replaces its version. Deletes and directory removals
  tombstone old chunks; compaction reclaims posting-list entries later.
- Content larger than 64 MiB, unrecognized binary files, and unparseable new
  documents are represented by name only when no older good version exists.
  Image/audio/video input has a separate 4 GiB default limit.
- Scanned PDFs do not automatically run page OCR. DOCX extraction covers the
  main document, not embedded objects. Video transcription searches the audio
  transcript, not visual content.
- OCR requires Tesseract; transcription requires FFmpeg, whisper.cpp, and a
  local model. Their save-to-search latency is workload-dependent and does not
  meet the 200 ms target. See the media guide for setup and timeouts.
- The index is in memory and is rebuilt after restart. Extracted text is capped
  at 256 MiB per file.
