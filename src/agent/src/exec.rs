//! `exec` sessions: run another command in the guest and stream its I/O over
//! the agent connection.
//!
//! After the `{"op":"exec",...}` request line the agent answers with one JSON
//! line (`{"status":"ok"}` or `{"status":"error","message":...}`). From then on
//! both directions carry frames: a 1-byte kind, a 4-byte big-endian payload
//! length, then the payload. The host side is `src/tools/nap/src/exec.rs`; keep
//! the two in sync.

use std::ffi::c_int;
use std::fs::{self, File};
use std::io::{self, BufReader, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use serde::Deserialize;

// Host to guest.
const STDIN: u8 = 0x01;
const STDIN_EOF: u8 = 0x02;
const RESIZE: u8 = 0x03;
// Guest to host.
const STDOUT: u8 = 0x11;
const STDERR: u8 = 0x12;
const EXIT: u8 = 0x13;

const MAX_FRAME: usize = 1 << 20;

#[derive(Deserialize)]
pub struct ExecRequest {
    exec: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: Vec<String>,
    #[serde(default)]
    workdir: Option<String>,
    #[serde(default)]
    tty: bool,
    #[serde(default)]
    rows: u16,
    #[serde(default)]
    cols: u16,
}

type Writer = Arc<Mutex<File>>;
type Sources = Vec<(Box<dyn Read + Send>, u8)>;

enum Input {
    Pipe(Option<ChildStdin>),
    /// The pty master: input is written to it and window-size changes applied to it.
    Tty(File),
}

/// Mounts devpts so the agent can allocate terminals, unless it is already mounted.
pub fn mount_devpts() {
    if Path::new("/dev/pts/ptmx").exists() {
        return;
    }
    let _ = fs::create_dir_all("/dev/pts");
    // SAFETY: all pointers are static C strings. Failure only disables `exec -t`.
    unsafe {
        libc::mount(
            c"devpts".as_ptr(),
            c"/dev/pts".as_ptr(),
            c"devpts".as_ptr(),
            0,
            c"gid=5,mode=620,ptmxmode=666".as_ptr().cast(),
        );
    }
}

pub fn session(req: ExecRequest, reader: BufReader<File>, mut writer: File) {
    let started = if req.tty {
        spawn_tty(&req)
    } else {
        spawn_pipes(&req)
    };
    let (mut child, input, sources) = match started {
        Ok(started) => started,
        Err(err) => {
            let reply = serde_json::json!({
                "status": "error",
                "message": format!("starting {}: {err}", req.exec),
            });
            let _ = writeln!(writer, "{reply}");
            return;
        }
    };
    let pgid = child.id() as i32;
    if writer.write_all(b"{\"status\":\"ok\"}\n").is_err() {
        hang_up(pgid);
        let _ = child.wait();
        return;
    }

    let writer: Writer = Arc::new(Mutex::new(writer));
    let outputs: Vec<JoinHandle<()>> = sources
        .into_iter()
        .map(|(source, kind)| pump(source, kind, &writer))
        .collect();
    let done = Arc::new(AtomicBool::new(false));
    let input_done = Arc::clone(&done);
    thread::spawn(move || forward_input(reader, input, pgid, &input_done));

    let status = child.wait();
    done.store(true, Ordering::SeqCst);
    for output in outputs {
        let _ = output.join();
    }
    let code = match status {
        Ok(status) => status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)),
        Err(_) => 125,
    };
    let _ = write_frame(&writer, EXIT, &code.to_be_bytes());
}

fn hang_up(pgid: i32) {
    // SAFETY: plain syscall; a negative pid signals the command's process group.
    unsafe { libc::kill(-pgid, libc::SIGHUP) };
}

fn command(req: &ExecRequest) -> Command {
    let mut cmd = Command::new(&req.exec);
    cmd.args(&req.args).env_clear();
    for entry in &req.env {
        if let Some((key, value)) = entry.split_once('=') {
            cmd.env(key, value);
        }
    }
    crate::gpu_remote::apply_env(&mut cmd, &req.env);
    if let Some(dir) = &req.workdir {
        cmd.current_dir(dir);
    }
    cmd
}

fn spawn_pipes(req: &ExecRequest) -> io::Result<(Child, Input, Sources)> {
    let mut child = command(req)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()?;
    let stdin = child.stdin.take();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("no stdout pipe"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("no stderr pipe"))?;
    let sources: Sources = vec![
        (Box::new(stdout) as Box<dyn Read + Send>, STDOUT),
        (Box::new(stderr) as Box<dyn Read + Send>, STDERR),
    ];
    Ok((child, Input::Pipe(stdin), sources))
}

fn spawn_tty(req: &ExecRequest) -> io::Result<(Child, Input, Sources)> {
    let (rows, cols) = if req.rows == 0 || req.cols == 0 {
        (24, 80)
    } else {
        (req.rows, req.cols)
    };
    let size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let (mut master, mut slave): (c_int, c_int) = (-1, -1);
    // SAFETY: the out-pointers are valid; the name and termios arguments may be NULL.
    let ret = unsafe {
        libc::openpty(
            &raw mut master,
            &raw mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            &raw const size,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openpty returned two new fds that this function owns.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    set_cloexec(&master)?;
    set_cloexec(&slave)?;

    let mut cmd = command(req);
    cmd.stdin(Stdio::from(slave.try_clone()?))
        .stdout(Stdio::from(slave.try_clone()?))
        .stderr(Stdio::from(slave));
    // SAFETY: only async-signal-safe calls run between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            // New session, with the terminal (already on fds 0-2) as its controlling tty.
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    // Close this process's copies of the terminal side, so reads on the master
    // end once the command and its children have exited.
    drop(cmd);
    let master = File::from(master);
    let output = master.try_clone()?;
    let sources: Sources = vec![(Box::new(output) as Box<dyn Read + Send>, STDOUT)];
    Ok((child, Input::Tty(master), sources))
}

fn set_cloexec(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: fcntl on an fd this process owns.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_window_size(fd: c_int, rows: u16, cols: u16) -> io::Result<()> {
    let size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCSWINSZ reads a winsize that outlives the call.
    if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &raw const size) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn parse_size(payload: &[u8]) -> Option<(u16, u16)> {
    let p: [u8; 4] = payload.try_into().ok()?;
    Some((
        u16::from_be_bytes([p[0], p[1]]),
        u16::from_be_bytes([p[2], p[3]]),
    ))
}

fn forward_input(mut reader: BufReader<File>, mut input: Input, pgid: i32, done: &AtomicBool) {
    loop {
        match read_frame(&mut reader) {
            Ok(Some((STDIN, data))) => match &mut input {
                Input::Pipe(stdin) => {
                    let failed = stdin.as_mut().is_some_and(|p| p.write_all(&data).is_err());
                    if failed {
                        *stdin = None;
                    }
                }
                Input::Tty(master) => {
                    let _ = master.write_all(&data);
                }
            },
            // A terminal has no end of input; the command ends when it exits.
            Ok(Some((STDIN_EOF, _))) => {
                if let Input::Pipe(stdin) = &mut input {
                    *stdin = None;
                }
            }
            Ok(Some((RESIZE, payload))) => {
                if let Input::Tty(master) = &input
                    && let Some((rows, cols)) = parse_size(&payload)
                {
                    let _ = set_window_size(master.as_raw_fd(), rows, cols);
                }
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => {
                // The client went away. Hang up the command unless it already finished.
                if !done.load(Ordering::SeqCst) {
                    hang_up(pgid);
                }
                return;
            }
        }
    }
}

fn pump(mut source: Box<dyn Read + Send>, kind: u8, writer: &Writer) -> JoinHandle<()> {
    let writer = Arc::clone(writer);
    thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match source.read(&mut buf) {
                Ok(0) => return,
                Ok(n) => {
                    if write_frame(&writer, kind, &buf[..n]).is_err() {
                        return;
                    }
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                // A pty master returns EIO once the terminal side is closed.
                Err(_) => return,
            }
        }
    })
}

fn write_frame(writer: &Writer, kind: u8, payload: &[u8]) -> io::Result<()> {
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
