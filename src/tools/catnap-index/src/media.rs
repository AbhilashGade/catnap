//! OCR and speech-to-text extraction using locally installed command-line tools.
//!
//! Every external command is executed directly (never through a shell), in its
//! own process group. stdout and stderr are drained concurrently so a verbose
//! tool cannot deadlock on a full pipe.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};

use super::{Extracted, Kind, Output};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(20);

struct OcrConfig {
    tesseract: PathBuf,
    language: OsString,
    timeout: Duration,
}

struct TranscribeConfig {
    ffmpeg: PathBuf,
    whisper: PathBuf,
    model: PathBuf,
    language: Option<OsString>,
    threads: Option<OsString>,
    timeout: Duration,
}

/// Extract image text with Tesseract. The path occupies line zero even when
/// the image contains no recognizable text.
pub(super) fn image_ocr(rel: &str, path: &Path) -> Result<Extracted> {
    let config = OcrConfig {
        tesseract: env::var_os("CATNAP_TESSERACT")
            .unwrap_or_else(|| OsString::from("tesseract"))
            .into(),
        language: env::var_os("CATNAP_TESSERACT_LANG").unwrap_or_else(|| OsString::from("eng")),
        timeout: timeout_from_env()?,
    };
    image_ocr_with_config(rel, path, &config)
}

/// Extract audio or video speech with FFmpeg followed by local whisper.cpp.
pub(super) fn transcribe(rel: &str, path: &Path) -> Result<Extracted> {
    let model = env::var_os("CATNAP_WHISPER_MODEL")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            anyhow!(
                "CATNAP_WHISPER_MODEL is not set; set it to a local whisper.cpp model file \
                 (for example, models/ggml-base.en.bin) before transcribing media"
            )
        })?;
    let config = TranscribeConfig {
        ffmpeg: env::var_os("CATNAP_FFMPEG")
            .unwrap_or_else(|| OsString::from("ffmpeg"))
            .into(),
        whisper: env::var_os("CATNAP_WHISPER")
            .unwrap_or_else(|| OsString::from("whisper-cli"))
            .into(),
        model,
        language: nonempty_env("CATNAP_WHISPER_LANG"),
        threads: nonempty_env("CATNAP_WHISPER_THREADS"),
        timeout: timeout_from_env()?,
    };
    transcribe_with_config(rel, path, &config)
}

fn nonempty_env(name: &str) -> Option<OsString> {
    env::var_os(name).filter(|value| !value.is_empty())
}

fn timeout_from_env() -> Result<Duration> {
    let Some(value) = env::var_os("CATNAP_MEDIA_TIMEOUT_SECS") else {
        return Ok(DEFAULT_TIMEOUT);
    };
    let value = value
        .into_string()
        .map_err(|_| anyhow!("CATNAP_MEDIA_TIMEOUT_SECS must be a valid UTF-8 integer"))?;
    let seconds = value.parse::<u64>().with_context(|| {
        format!("CATNAP_MEDIA_TIMEOUT_SECS must be a non-negative integer, got {value:?}")
    })?;
    Ok(Duration::from_secs(seconds))
}

fn image_ocr_with_config(rel: &str, path: &Path, config: &OcrConfig) -> Result<Extracted> {
    let args = vec![
        path.as_os_str().to_owned(),
        OsString::from("stdout"),
        OsString::from("-l"),
        config.language.clone(),
    ];
    let result = run_tool(Tool::Tesseract, &config.tesseract, &args, config.timeout)?;
    Ok(extracted_with_lines(rel, Kind::Image, &result.stdout))
}

fn transcribe_with_config(rel: &str, path: &Path, config: &TranscribeConfig) -> Result<Extracted> {
    if config.model.as_os_str().is_empty() {
        bail!("CATNAP_WHISPER_MODEL must name a local whisper.cpp model file");
    }

    // TempDir removes the WAV and transcript files on every return and unwind.
    let dir = tempfile::tempdir().context("create temporary directory for media transcription")?;
    let audio = dir.path().join("audio.wav");
    let prefix = dir.path().join("transcript");

    let ffmpeg_args = vec![
        OsString::from("-v"),
        OsString::from("error"),
        OsString::from("-i"),
        path.as_os_str().to_owned(),
        OsString::from("-vn"),
        OsString::from("-ac"),
        OsString::from("1"),
        OsString::from("-ar"),
        OsString::from("16000"),
        OsString::from("-f"),
        OsString::from("wav"),
        audio.as_os_str().to_owned(),
    ];
    run_tool(Tool::Ffmpeg, &config.ffmpeg, &ffmpeg_args, config.timeout)?;

    let mut whisper_args = vec![
        OsString::from("-m"),
        config.model.as_os_str().to_owned(),
        OsString::from("-f"),
        audio.as_os_str().to_owned(),
        OsString::from("-osrt"),
        OsString::from("-otxt"),
        OsString::from("-of"),
        prefix.as_os_str().to_owned(),
    ];
    if let Some(language) = &config.language {
        whisper_args.push(OsString::from("-l"));
        whisper_args.push(language.clone());
    }
    if let Some(threads) = &config.threads {
        whisper_args.push(OsString::from("-t"));
        whisper_args.push(threads.clone());
    }
    run_tool(
        Tool::Whisper,
        &config.whisper,
        &whisper_args,
        config.timeout,
    )?;

    let transcript = read_transcript(&prefix.with_extension("srt"), &prefix.with_extension("txt"))?;
    Ok(extracted_with_lines(rel, Kind::Media, &transcript))
}

fn extracted_with_lines(rel: &str, kind: Kind, text: &str) -> Extracted {
    let mut output = Output::with_path(rel);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        output.push_str(line);
        output.push_str("\n");
        if output.is_full() {
            break;
        }
    }
    Extracted {
        kind,
        text: output.text,
        sheets: Vec::new(),
    }
}

fn read_transcript(srt_path: &Path, txt_path: &Path) -> Result<String> {
    if let Some(bytes) = read_optional_transcript(srt_path)? {
        let srt = parse_srt(&String::from_utf8_lossy(&bytes));
        if !srt.is_empty() {
            return Ok(srt);
        }
    }
    Ok(read_optional_transcript(txt_path)?
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default())
}

fn read_optional_transcript(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("read whisper.cpp transcript {}", path.display()))
        }
    }
}

/// Convert SRT cues to one search line per cue. Sequence numbers are discarded,
/// timestamps are retained in brackets, and lines within a cue are joined.
fn parse_srt(input: &str) -> String {
    let lines: Vec<&str> = input.lines().collect();
    let mut output = String::new();
    let mut timestamp = None;
    let mut cue_text = String::new();

    for (index, raw_line) in lines.iter().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            flush_cue(&mut output, &mut timestamp, &mut cue_text);
            continue;
        }
        if let Some(next_timestamp) = srt_timestamp(line) {
            flush_cue(&mut output, &mut timestamp, &mut cue_text);
            timestamp = Some(next_timestamp);
            continue;
        }
        if timestamp.is_none() {
            // This includes sequence numbers and any pre-cue header text.
            continue;
        }

        // Be liberal about missing blank lines between numbered cues without
        // confusing an ordinary numeric text line with a sequence number.
        let next_is_timestamp = lines
            .get(index + 1)
            .and_then(|next| srt_timestamp(next.trim()))
            .is_some();
        if next_is_timestamp && line.bytes().all(|byte| byte.is_ascii_digit()) {
            flush_cue(&mut output, &mut timestamp, &mut cue_text);
            continue;
        }

        if !cue_text.is_empty() {
            cue_text.push(' ');
        }
        cue_text.push_str(line);
    }
    flush_cue(&mut output, &mut timestamp, &mut cue_text);
    output
}

fn srt_timestamp(line: &str) -> Option<String> {
    let (start, end) = line.split_once("-->")?;
    let start = start.trim();
    let end = end.trim();
    if !looks_like_srt_timestamp(start) || !looks_like_srt_timestamp(end) {
        return None;
    }
    Some(format!("{start} --> {end}"))
}

fn looks_like_srt_timestamp(value: &str) -> bool {
    let timestamp = value.split_whitespace().next().unwrap_or("");
    let mut parts = timestamp.split([':', ',', '.']);
    let mut count = 0;
    parts.all(|part| {
        count += 1;
        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
    }) && matches!(count, 3 | 4)
}

fn flush_cue(output: &mut String, timestamp: &mut Option<String>, cue_text: &mut String) {
    if let Some(timestamp) = timestamp.take() {
        if !cue_text.is_empty() {
            output.push('[');
            output.push_str(&timestamp);
            output.push_str("] ");
            output.push_str(cue_text);
            output.push('\n');
        }
    }
    cue_text.clear();
}

#[derive(Clone, Copy)]
enum Tool {
    Tesseract,
    Ffmpeg,
    Whisper,
}

impl Tool {
    fn name(self) -> &'static str {
        match self {
            Self::Tesseract => "tesseract",
            Self::Ffmpeg => "ffmpeg",
            Self::Whisper => "whisper-cli",
        }
    }

    fn install_hint(self) -> &'static str {
        match self {
            Self::Tesseract => {
                "install Tesseract OCR and ensure it is on PATH, or set CATNAP_TESSERACT to its executable"
            }
            Self::Ffmpeg => {
                "install FFmpeg and ensure it is on PATH, or set CATNAP_FFMPEG to its executable"
            }
            Self::Whisper => {
                "install whisper.cpp and ensure whisper-cli is on PATH, or set CATNAP_WHISPER to its executable"
            }
        }
    }
}

struct ProcessOutput {
    stdout: String,
}

#[derive(Default)]
struct CaptureBudget {
    remaining: usize,
}

struct Captured {
    bytes: Vec<u8>,
    truncated: bool,
    read_error: Option<io::Error>,
}

impl Captured {
    fn thread_panic(stream: &str) -> Self {
        Self {
            bytes: Vec::new(),
            truncated: false,
            read_error: Some(io::Error::other(format!("{stream} reader thread panicked"))),
        }
    }

    fn diagnostic(&self) -> String {
        let text = String::from_utf8_lossy(&self.bytes);
        let text = text.trim();
        let mut rendered = if text.is_empty() {
            String::from("<empty>")
        } else {
            text.to_owned()
        };
        if self.truncated {
            if text.is_empty() {
                rendered.clear();
            } else {
                rendered.push('\n');
            }
            rendered.push_str("[output truncated after the shared 8 MiB capture limit]");
        }
        if let Some(error) = &self.read_error {
            if !rendered.is_empty() {
                rendered.push('\n');
            }
            rendered.push_str(&format!("[reading captured output failed: {error}]"));
        }
        rendered
    }
}

struct ChildGuard {
    child: Child,
    process_group: u32,
    live: bool,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        let process_group = child.id();
        Self {
            child,
            process_group,
            live: true,
        }
    }

    fn exited(&mut self) {
        self.live = false;
        // A tool may have left a descendant holding a pipe open. It cannot do
        // more useful work after the direct child has exited, so do not let it
        // prolong extraction or leak beyond this command.
        kill_process_group(self.process_group);
    }

    fn kill_and_reap(&mut self) {
        if !self.live {
            return;
        }
        kill_process_group(self.process_group);
        let _ = self.child.kill();
        if self.child.wait().is_ok() {
            self.live = false;
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

fn kill_process_group(process_group: u32) {
    let Ok(process_group) = i32::try_from(process_group) else {
        return;
    };
    // SAFETY: `kill` is called with a negative PID for the child's dedicated
    // process group. No pointers or borrowed memory cross the FFI boundary.
    unsafe {
        libc::kill(-process_group, libc::SIGKILL);
    }
}

fn run_tool(
    tool: Tool,
    program: &Path,
    args: &[OsString],
    timeout: Duration,
) -> Result<ProcessOutput> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            return Err(command_error(
                tool,
                program,
                format!("could not be started: {error}"),
                None,
            ));
        }
    };
    let mut running = ChildGuard::new(child);

    let stdout = running.child.stdout.take();
    let stderr = running.child.stderr.take();
    let (Some(stdout), Some(stderr)) = (stdout, stderr) else {
        running.kill_and_reap();
        return Err(command_error(
            tool,
            program,
            "did not provide the requested stdout/stderr pipes".to_owned(),
            None,
        ));
    };

    let budget = Arc::new(Mutex::new(CaptureBudget {
        remaining: MAX_CAPTURE_BYTES,
    }));
    let stdout_reader = match spawn_reader("catnap-stdout", stdout, Arc::clone(&budget)) {
        Ok(reader) => reader,
        Err(error) => {
            running.kill_and_reap();
            return Err(command_error(
                tool,
                program,
                format!("could not start its stdout reader: {error}"),
                None,
            ));
        }
    };
    let stderr_reader = match spawn_reader("catnap-stderr", stderr, budget) {
        Ok(reader) => reader,
        Err(error) => {
            running.kill_and_reap();
            let _ = stdout_reader.join();
            return Err(command_error(
                tool,
                program,
                format!("could not start its stderr reader: {error}"),
                None,
            ));
        }
    };

    let started = Instant::now();
    let (status, failure) = loop {
        match running.child.try_wait() {
            Ok(Some(status)) => {
                running.exited();
                break (Some(status), None);
            }
            Ok(None) => {}
            Err(error) => {
                running.kill_and_reap();
                break (None, Some(WaitFailure::Wait(error)));
            }
        }
        if started.elapsed() >= timeout {
            running.kill_and_reap();
            break (None, Some(WaitFailure::Timeout));
        }
        thread::sleep(POLL_INTERVAL.min(timeout.saturating_sub(started.elapsed())));
    };

    let stdout = stdout_reader
        .join()
        .unwrap_or_else(|_| Captured::thread_panic("stdout"));
    let stderr = stderr_reader
        .join()
        .unwrap_or_else(|_| Captured::thread_panic("stderr"));

    match failure {
        Some(WaitFailure::Timeout) => {
            return Err(command_error(
                tool,
                program,
                format!("timed out after {timeout:?}; its process group was killed"),
                Some(&stderr),
            ));
        }
        Some(WaitFailure::Wait(error)) => {
            return Err(command_error(
                tool,
                program,
                format!("could not be waited for: {error}; its process group was killed"),
                Some(&stderr),
            ));
        }
        None => {}
    }
    let Some(status) = status else {
        return Err(command_error(
            tool,
            program,
            "ended without an exit status or wait error".to_owned(),
            Some(&stderr),
        ));
    };

    if !status.success() {
        return Err(command_error(
            tool,
            program,
            format!("exited with {status}"),
            Some(&stderr),
        ));
    }
    if let Some(error) = &stdout.read_error {
        return Err(command_error(
            tool,
            program,
            format!("exited with {status}, but reading stdout failed: {error}"),
            Some(&stderr),
        ));
    }
    if let Some(error) = &stderr.read_error {
        return Err(command_error(
            tool,
            program,
            format!("exited with {status}, but reading stderr failed: {error}"),
            Some(&stderr),
        ));
    }

    Ok(ProcessOutput {
        stdout: String::from_utf8_lossy(&stdout.bytes).into_owned(),
    })
}

enum WaitFailure {
    Timeout,
    Wait(io::Error),
}

fn spawn_reader<R>(
    name: &str,
    reader: R,
    budget: Arc<Mutex<CaptureBudget>>,
) -> io::Result<JoinHandle<Captured>>
where
    R: Read + Send + 'static,
{
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || drain_output(reader, budget))
}

fn drain_output<R: Read>(mut reader: R, budget: Arc<Mutex<CaptureBudget>>) -> Captured {
    let mut captured = Captured {
        bytes: Vec::new(),
        truncated: false,
        read_error: None,
    };
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                let mut budget = lock_budget(&budget);
                let keep = read.min(budget.remaining);
                if keep > 0 {
                    captured.bytes.extend_from_slice(&buffer[..keep]);
                    budget.remaining -= keep;
                }
                if keep < read {
                    captured.truncated = true;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                captured.read_error = Some(error);
                break;
            }
        }
    }
    captured
}

fn lock_budget(budget: &Arc<Mutex<CaptureBudget>>) -> MutexGuard<'_, CaptureBudget> {
    // Continue draining even if another reader panicked while holding the lock.
    budget
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn command_error(
    tool: Tool,
    program: &Path,
    detail: String,
    stderr: Option<&Captured>,
) -> anyhow::Error {
    let mut message = format!("{} `{}` {detail}", tool.name(), program.display());
    if let Some(stderr) = stderr {
        message.push_str("; stderr: ");
        message.push_str(&stderr.diagnostic());
    }
    message.push_str("; ");
    message.push_str(tool.install_hint());
    anyhow!(message)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&path, permissions).unwrap();
        path
    }

    fn shell_quote(path: &Path) -> String {
        format!("'{}'", path.to_string_lossy().replace('\'', "'\"'\"'"))
    }

    fn ocr_config(program: PathBuf, timeout: Duration) -> OcrConfig {
        OcrConfig {
            tesseract: program,
            language: OsString::from("eng"),
            timeout,
        }
    }

    #[test]
    fn ocr_runs_direct_argv_and_normalizes_nonempty_lines() {
        let dir = tempfile::tempdir().unwrap();
        let args_path = dir.path().join("tesseract.args");
        let tesseract = script(
            dir.path(),
            "fake-tesseract",
            &format!(
                "printf '%s\\n' \"$@\" > {}\nprintf '  First line  \\n\\nSecond\\tline\\r\\n'\nprintf 'a warning\\n' >&2",
                shell_quote(&args_path)
            ),
        );
        let input = dir.path().join("image with spaces.png");
        fs::write(&input, "not an actual image").unwrap();

        let got = image_ocr_with_config(
            "images/image.png",
            &input,
            &ocr_config(tesseract, Duration::from_secs(2)),
        )
        .unwrap();
        assert_eq!(got.kind, Kind::Image);
        assert_eq!(got.text, "images/image.png\nFirst line\nSecond\tline\n");
        assert!(got.sheets.is_empty());
        assert_eq!(
            fs::read_to_string(args_path).unwrap(),
            format!("{}\nstdout\n-l\neng\n", input.display())
        );
    }

    #[test]
    fn ocr_missing_tool_has_an_install_hint() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing-tesseract");
        let error = image_ocr_with_config(
            "image.png",
            Path::new("unused.png"),
            &ocr_config(missing, Duration::from_secs(1)),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("tesseract"), "{error}");
        assert!(error.contains("could not be started"), "{error}");
        assert!(error.contains("CATNAP_TESSERACT"), "{error}");
    }

    #[test]
    fn ocr_nonzero_status_includes_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let tesseract = script(
            dir.path(),
            "failing-tesseract",
            "printf 'deliberate OCR failure\\n' >&2\nexit 7",
        );
        let error = image_ocr_with_config(
            "image.png",
            Path::new("unused.png"),
            &ocr_config(tesseract, Duration::from_secs(1)),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("exit status: 7"), "{error}");
        assert!(error.contains("deliberate OCR failure"), "{error}");
        assert!(error.contains("CATNAP_TESSERACT"), "{error}");
    }

    #[test]
    fn ocr_timeout_kills_the_process_group() {
        let dir = tempfile::tempdir().unwrap();
        let tesseract = script(
            dir.path(),
            "slow-tesseract",
            "printf 'still working\\n' >&2\nsleep 10",
        );
        let started = Instant::now();
        let error = image_ocr_with_config(
            "image.png",
            Path::new("unused.png"),
            &ocr_config(tesseract, Duration::from_millis(100)),
        )
        .unwrap_err()
        .to_string();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(error.contains("timed out after 100ms"), "{error}");
        assert!(error.contains("process group was killed"), "{error}");
        assert!(error.contains("stderr:"), "{error}");
    }

    #[test]
    fn large_stdout_and_stderr_do_not_deadlock() {
        let dir = tempfile::tempdir().unwrap();
        let tesseract = script(
            dir.path(),
            "verbose-tesseract",
            r#"i=0
while [ "$i" -lt 2000 ]; do
    printf '01234567890123456789012345678901234567890123456789012345678901234567890123456789\n'
    printf '01234567890123456789012345678901234567890123456789012345678901234567890123456789\n' >&2
    i=$((i + 1))
done
printf 'final OCR line\n'"#,
        );
        let got = image_ocr_with_config(
            "image.png",
            Path::new("unused.png"),
            &ocr_config(tesseract, Duration::from_secs(3)),
        )
        .unwrap();
        assert!(got.text.ends_with("final OCR line\n"));
    }

    #[test]
    fn srt_parser_handles_crlf_multiline_cues_and_missing_blank_lines() {
        let srt = concat!(
            "1\r\n",
            "00:00:00,000-->00:00:01,250\r\n",
            "  Hello  \r\n",
            "world\r\n",
            "\r\n",
            "2\r\n",
            "00:00:02,000 --> 00:00:03,000\r\n",
            "\r\n",
            "3\r\n",
            "00:00:04,000 --> 00:00:05,500\r\n",
            "Next cue\r\n",
            "4\r\n",
            "00:00:06,000 --> 00:00:07,000\r\n",
            "without a blank separator\r\n",
        );
        assert_eq!(
            parse_srt(srt),
            concat!(
                "[00:00:00,000 --> 00:00:01,250] Hello world\n",
                "[00:00:04,000 --> 00:00:05,500] Next cue\n",
                "[00:00:06,000 --> 00:00:07,000] without a blank separator\n",
            )
        );
    }

    #[test]
    fn transcript_falls_back_to_txt_for_missing_empty_or_unusable_srt() {
        let dir = tempfile::tempdir().unwrap();
        let srt = dir.path().join("transcript.srt");
        let txt = dir.path().join("transcript.txt");
        fs::write(&txt, "  fallback one  \r\n\r\nfallback two\r\n").unwrap();

        for srt_contents in [None, Some(""), Some("1\n\n")] {
            match srt_contents {
                Some(contents) => fs::write(&srt, contents).unwrap(),
                None => {
                    let _ = fs::remove_file(&srt);
                }
            }
            let transcript = read_transcript(&srt, &txt).unwrap();
            assert_eq!(
                extracted_with_lines("movie.mp4", Kind::Media, &transcript).text,
                "movie.mp4\nfallback one\nfallback two\n"
            );
        }
    }

    #[test]
    fn fake_ffmpeg_and_whisper_produce_timestamped_media_lines() {
        let dir = tempfile::tempdir().unwrap();
        let ffmpeg_args_path = dir.path().join("ffmpeg.args");
        let whisper_args_path = dir.path().join("whisper.args");
        let ffmpeg = script(
            dir.path(),
            "fake-ffmpeg",
            &format!(
                r#"printf '%s\n' "$@" > {}
while [ "$#" -gt 1 ]; do shift; done
printf 'fake wav' > "$1""#,
                shell_quote(&ffmpeg_args_path)
            ),
        );
        let whisper = script(
            dir.path(),
            "fake-whisper",
            &format!(
                r#"printf '%s\n' "$@" > {}
prefix=
while [ "$#" -gt 0 ]; do
    if [ "$1" = "-of" ]; then
        prefix=$2
        shift 2
    else
        shift
    fi
done
printf '1\n00:00:00,000 --> 00:00:02,000\nhello\nfrom whisper\n\n' > "${{prefix}}.srt"
printf 'unused fallback\n' > "${{prefix}}.txt""#,
                shell_quote(&whisper_args_path)
            ),
        );
        let input = dir.path().join("input movie.mp4");
        let model = dir.path().join("model.bin");
        fs::write(&input, "fake video").unwrap();
        fs::write(&model, "fake model").unwrap();
        let config = TranscribeConfig {
            ffmpeg,
            whisper,
            model: model.clone(),
            language: Some(OsString::from("en")),
            threads: Some(OsString::from("4")),
            timeout: Duration::from_secs(2),
        };

        let got = transcribe_with_config("video/movie.mp4", &input, &config).unwrap();
        assert_eq!(got.kind, Kind::Media);
        assert_eq!(
            got.text,
            concat!(
                "video/movie.mp4\n",
                "[00:00:00,000 --> 00:00:02,000] hello from whisper\n"
            )
        );
        assert!(got.sheets.is_empty());

        let ffmpeg_args = fs::read_to_string(&ffmpeg_args_path).unwrap();
        let expected_ffmpeg = format!(
            "-v\nerror\n-i\n{}\n-vn\n-ac\n1\n-ar\n16000\n-f\nwav\n",
            input.display()
        );
        let audio = ffmpeg_args
            .strip_prefix(&expected_ffmpeg)
            .and_then(|rest| rest.strip_suffix('\n'))
            .expect("exact FFmpeg argv");
        assert!(audio.ends_with("/audio.wav"), "{ffmpeg_args}");
        assert_eq!(
            fs::read_to_string(whisper_args_path).unwrap(),
            format!(
                "-m\n{}\n-f\n{audio}\n-osrt\n-otxt\n-of\n{audio_dir}/transcript\n-l\nen\n-t\n4\n",
                model.display(),
                audio_dir = Path::new(audio).parent().unwrap().display()
            )
        );
    }

    #[test]
    fn no_transcript_is_a_valid_path_only_media_document() {
        let got = extracted_with_lines("silence.mp3", Kind::Media, " \n\r\n");
        assert_eq!(got.kind, Kind::Media);
        assert_eq!(got.text, "silence.mp3\n");
    }
}
