# Document and media extraction

`catnap-index` can index text from PDFs, DOCX documents, images, audio, and
video. Extraction is local: no document, image, audio, model, or transcript is
sent to a cloud API.

| Input | Extractor | Search-hit location |
|---|---|---|
| PDF | `pdf-extract`, one text block per page | `page N` |
| DOCX | ZIP + streaming WordprocessingML parser | `paragraph N` |
| PNG, JPEG, TIFF, BMP, GIF, WebP | Tesseract OCR | `ocr line N` |
| MP4, MOV, MKV, WebM, AVI, M4V, MPG/MPEG, M2TS | FFmpeg + whisper.cpp | `segment N` |
| MP3, WAV, M4A, FLAC, OGG, Opus, AAC, AIFF | FFmpeg + whisper.cpp | `segment N` |

Normal editor saves and atomic renames replace the indexed version. Missing
tools, malformed files, timeouts, and extraction failures retain an older good
version when one exists; otherwise the watcher indexes the file name only and
logs the extraction error.

## PDF and DOCX

PDF and DOCX extraction uses Rust libraries and needs no additional executables.
PDF text is extracted by page. DOCX support covers the main document's
paragraphs, runs, hyperlinks, text boxes, tabs, line breaks, and table cells.

Current limits:

- A scanned PDF with no embedded text does not automatically run page OCR.
- DOCX extraction covers `word/document.xml`, not embedded objects or images.
- Legacy `.doc`, encrypted files, and malformed containers may be name-only.

## Image OCR

Install Tesseract and its language data. On macOS:

```sh
brew install tesseract
```

On Debian/Ubuntu:

```sh
apt-get install tesseract-ocr
```

The defaults are the `tesseract` executable and English (`eng`). Configure them
with:

```sh
export CATNAP_TESSERACT=/path/to/tesseract
export CATNAP_TESSERACT_LANG=eng
```

Tesseract language packs can be combined in the normal `eng+fra` form.

## Audio and video transcription

Install FFmpeg and [whisper.cpp](https://github.com/ggml-org/whisper.cpp), then
download a GGML Whisper model. FFmpeg converts the audio track to mono 16 kHz
WAV; whisper.cpp produces SRT and plain-text transcripts locally.

```sh
export CATNAP_FFMPEG=/path/to/ffmpeg
export CATNAP_WHISPER=/path/to/whisper-cli
export CATNAP_WHISPER_MODEL=/path/to/ggml-tiny.bin

# Optional:
export CATNAP_WHISPER_LANG=en
export CATNAP_WHISPER_THREADS=4
```

`CATNAP_WHISPER_MODEL` is required for audio/video transcription. When the
variable is unset, media files fall back through the normal extraction-error
path instead of silently pretending transcription succeeded.

Smaller models use less memory and run faster; larger models generally produce
better transcripts. Search matches the generated transcript, not video frames
or visual content. Silent media and media with no recognized speech produce a
path-only transcript document.

## Resource controls

| Variable | Default | Purpose |
|---|---:|---|
| `CATNAP_MEDIA_MAX_BYTES` | 4 GiB | Largest image/audio/video file offered to media extractors |
| `CATNAP_MEDIA_TIMEOUT_SECS` | 600 | Timeout for each Tesseract, FFmpeg, or Whisper process |
| `CATNAP_TESSERACT` | `tesseract` | OCR executable |
| `CATNAP_TESSERACT_LANG` | `eng` | OCR language(s) |
| `CATNAP_FFMPEG` | `ffmpeg` | Audio conversion executable |
| `CATNAP_WHISPER` | `whisper-cli` | Transcription executable |
| `CATNAP_WHISPER_MODEL` | none | Required GGML model path |
| `CATNAP_WHISPER_LANG` | auto | Optional transcription language |
| `CATNAP_WHISPER_THREADS` | library default | Optional Whisper CPU thread count |

External commands run without a shell, in their own process group. Standard
output/error is drained to avoid pipe deadlocks, stored output is bounded, and
timeouts kill and reap the process group. Extracted index text retains the
existing 256 MiB per-file cap.

**The 200 ms save-to-search target does not apply to OCR or transcription.**
Those operations are model-, media-, and CPU-dependent, and a long media
extraction can delay later updates on the single watcher worker. Ordinary text
and spreadsheet extraction is unchanged.

When running `catnap-index` inside a guest, Tesseract, FFmpeg, Whisper, language
data, and the model must be installed in that guest's root filesystem; the host
executables are not used through the guest boundary.
