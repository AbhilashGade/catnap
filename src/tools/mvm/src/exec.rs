//! `mvm exec`: runs a command in a running microVM through its guest agent.
//!
//! mvm connects straight to the VM's `agent.sock` (guest vsock port 1024), so
//! microvmd is not involved. The wire format matches `src/agent/src/exec.rs`:
//! one JSON request line, one JSON reply line, then frames of a 1-byte kind,
//! a 4-byte big-endian length and the payload.

use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use microvm_types::Paths;

// Host to guest.
const STDIN: u8 = 0x01;
const STDIN_EOF: u8 = 0x02;
const RESIZE: u8 = 0x03;
// Guest to host.
const STDOUT: u8 = 0x11;
const STDERR: u8 = 0x12;
const EXIT: u8 = 0x13;

const MAX_FRAME: usize = 1 << 20;

#[derive(clap::Args)]
pub struct ExecArgs {
    /// Name of a running microVM started through microvmd
    pub name: String,
    /// Send this terminal's stdin to the command
    #[arg(short, long)]
    pub interactive: bool,
    /// Run the command on a terminal in the guest
    #[arg(short, long)]
    pub tty: bool,
    /// Set an environment variable for the command (repeatable)
    #[arg(short, long, value_name = "KEY=VALUE")]
    pub env: Vec<String>,
    /// Working directory inside the guest
    #[arg(short, long)]
    pub workdir: Option<String>,
    /// Command to run, after `--`
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

type Writer = Arc<Mutex<UnixStream>>;

pub fn exec(paths: &Paths, args: ExecArgs) -> Result<ExitCode> {
    microvm_types::validate_name(&args.name).map_err(anyhow::Error::msg)?;
    let socket = paths.vm_dir(&args.name).join("agent.sock");
    let stream = UnixStream::connect(&socket).with_context(|| {
        format!(
            "cannot reach the guest agent of {} at {} (is the microVM running?)",
            args.name,
            socket.display()
        )
    })?;
    let (exec, rest) = args
        .command
        .split_first()
        .context("a command is required")?;
    let mut env = args.env;
    if !env.iter().any(|e| e.starts_with("PATH=")) {
        env.push(crate::DEFAULT_PATH.to_string());
    }
    if args.tty && !env.iter().any(|e| e.starts_with("TERM=")) {
        let term = std::env::var("TERM").unwrap_or_else(|_| "xterm".to_string());
        env.push(format!("TERM={term}"));
    }
    let (rows, cols) = if args.tty {
        window_size().unwrap_or((24, 80))
    } else {
        (0, 0)
    };
    let request = serde_json::json!({
        "op": "exec",
        "exec": exec,
        "args": rest,
        "env": env,
        "workdir": args.workdir,
        "tty": args.tty,
        "rows": rows,
        "cols": cols,
    });
    let mut writer = stream.try_clone()?;
    writeln!(writer, "{request}")?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    if line.is_empty() {
        bail!("the guest agent closed the connection without answering");
    }
    let reply: serde_json::Value =
        serde_json::from_str(&line).context("parsing the guest agent's reply")?;
    if reply["status"] != "ok" {
        bail!(
            "{}",
            reply["message"]
                .as_str()
                .unwrap_or("the guest agent refused the request")
        );
    }

    let writer: Writer = Arc::new(Mutex::new(writer));
    // Restores the terminal when this function returns.
    let _raw = if args.tty { RawMode::enable()? } else { None };
    if args.interactive {
        let writer = Arc::clone(&writer);
        thread::spawn(move || forward_stdin(&writer));
    } else {
        send(&writer, STDIN_EOF, &[])?;
    }
    if args.tty {
        let writer = Arc::clone(&writer);
        thread::spawn(move || forward_resizes(&writer, (rows, cols)));
    }

    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    loop {
        let Some((kind, payload)) = read_frame(&mut reader)? else {
            bail!("the guest agent closed the connection before the command exited");
        };
        match kind {
            STDOUT => {
                stdout.write_all(&payload)?;
                stdout.flush()?;
            }
            STDERR => {
                stderr.write_all(&payload)?;
                stderr.flush()?;
            }
            EXIT => {
                let code: [u8; 4] = payload
                    .as_slice()
                    .try_into()
                    .context("malformed exit frame from the guest agent")?;
                let code = i32::from_be_bytes(code).clamp(0, 255) as u8;
                return Ok(ExitCode::from(code));
            }
            _ => {}
        }
    }
}

fn forward_stdin(writer: &Writer) {
    let mut stdin = io::stdin();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match stdin.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if send(writer, STDIN, &buf[..n]).is_err() {
                    return;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let _ = send(writer, STDIN_EOF, &[]);
}

/// Polls the terminal size and forwards changes, so no SIGWINCH handler is needed.
fn forward_resizes(writer: &Writer, mut last: (u16, u16)) {
    loop {
        thread::sleep(Duration::from_millis(250));
        if let Some(size) = window_size()
            && size != last
        {
            last = size;
            let mut payload = [0u8; 4];
            payload[..2].copy_from_slice(&size.0.to_be_bytes());
            payload[2..].copy_from_slice(&size.1.to_be_bytes());
            if send(writer, RESIZE, &payload).is_err() {
                return;
            }
        }
    }
}

fn window_size() -> Option<(u16, u16)> {
    for fd in [libc::STDIN_FILENO, libc::STDOUT_FILENO] {
        // SAFETY: winsize is plain data; all-zero is a valid value.
        let mut size: libc::winsize = unsafe { std::mem::zeroed() };
        // SAFETY: TIOCGWINSZ writes a winsize into `size`, which outlives the call.
        if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &raw mut size) } == 0 && size.ws_row > 0 {
            return Some((size.ws_row, size.ws_col));
        }
    }
    None
}

/// Puts this terminal in raw mode, so keys like Ctrl-C reach the guest, and
/// restores the previous mode on drop.
struct RawMode {
    original: libc::termios,
}

impl RawMode {
    fn enable() -> Result<Option<Self>> {
        // SAFETY: plain syscall.
        if unsafe { libc::isatty(libc::STDIN_FILENO) } != 1 {
            return Ok(None);
        }
        // SAFETY: termios is plain data; tcgetattr fills it in.
        let mut mode: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `mode` outlives the call.
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &raw mut mode) } < 0 {
            return Err(io::Error::last_os_error()).context("reading terminal mode");
        }
        let original = mode;
        // SAFETY: `mode` is a valid termios.
        unsafe { libc::cfmakeraw(&raw mut mode) };
        // SAFETY: `mode` outlives the call.
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw const mode) } < 0 {
            return Err(io::Error::last_os_error()).context("setting raw terminal mode");
        }
        Ok(Some(Self { original }))
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        // SAFETY: `original` came from tcgetattr and outlives the call.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw const self.original) };
    }
}

fn send(writer: &Writer, kind: u8, payload: &[u8]) -> io::Result<()> {
    let mut header = [0u8; 5];
    header[0] = kind;
    header[1..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    let mut writer = writer.lock().unwrap_or_else(PoisonError::into_inner);
    writer.write_all(&header)?;
    writer.write_all(payload)
}

fn read_frame(reader: &mut impl Read) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut header = [0u8; 5];
    match reader.read_exact(&mut header) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(ErrorKind::InvalidData, "frame too large"));
    }
    let mut payload = vec![0; len];
    reader.read_exact(&mut payload)?;
    Ok(Some((header[0], payload)))
}
