# catnap-index

The search service lives in `src/tools/catnap-index`. It is a host- and
guest-compatible Rust crate with no dependency on libkrun.

## Architecture

```text
filesystem events -> debounce/dedupe -> extract -> 8 KiB chunks -> delta
                                                         |          |
                                                         |          v
                                                         |     compaction
                                                         |          |
search regex -> one-line HIR -> trigram plan -> segments + frozen + delta
                    |                                      |
                    +------------ verify candidates <------+
                                   |
                             path, cell/line, snippet
```

A document is one version of one file. Document and chunk IDs only increase;
saving a file appends a new version and tombstones the previous one. This keeps
posting lists sorted across the live delta, frozen delta, and immutable CSR
segments. Search skips dead versions immediately; compaction physically drops
them later. The two newest segments merge when their posting counts differ by
less than a factor of two, and sparse segments are purged.

Each chunk contains distinct ASCII-lowercased UTF-8 byte trigrams. Newline
windows are omitted. Kelvin sign and long s are normalized because Unicode
case-insensitive regexes treat them as `k` and `s`. Chunk 0 contains only the
relative file name, so path searches do not scan file contents.

The query planner and verifying matcher share one rewritten regex HIR. Newlines
are removed from every class, which preserves grep's one-line semantics and is
essential for the chunk-level correctness proof. Trigrams provide a necessary
condition, not an approximate answer: every candidate is checked by the actual
regex after the index read lock is released.

Spreadsheet extraction writes one non-empty row per line, retaining interior
empty cells as tabs. Sheet row and column mappings turn a match back into an
Excel address such as `'Q1 2025'!B2540`. Dates use ISO formatting. CSV and TSV
files are kept as text, unrecognized binary files are name-only, and symlinks
are not followed.

PDF extraction emits text by page and DOCX extraction emits paragraphs and
table rows. Images can be converted to text with local Tesseract OCR. Audio and
video can be converted through FFmpeg and transcribed by a local whisper.cpp
model; SRT cues become searchable media segments. These extractors run without
a shell, have bounded output and timeouts, and never send content to a cloud
API. See `docs/media-extraction.md` for setup and resource limits. OCR and
transcription do not have the 200 ms update-latency guarantee.

The watcher subscribes before the first scan so changes during startup remain
queued. Finished writes and renames are handled immediately; unfinished writes
use a 30 ms debounce. One worker serializes event handling and rescans. Initial
and explicit scans extract in parallel, then compact once.

## Socket protocol

One JSON request line produces one JSON response line over a Unix socket:

```json
{"op":"search","q":"INV-2024-\\d+","limit":20,"path":"\\.xlsx$"}
{"op":"search","q":"Acme Corp","fixed":true}
{"op":"stats"}
{"op":"rescan"}
```

See `src/tools/catnap-index/README.md` for commands and the benchmark.
