//! microvm-agent: runs inside the guest as the process init.krun starts.
//!
//! It mounts the VM's state directory (virtio-fs tag `microvm`), reads the
//! workload from `spec.json`, runs it in its own process group, and exits with
//! its exit code, which ends the VM. A `{"op":"shutdown"}` line on vsock port
//! 1024 sends SIGTERM to the workload, then SIGKILL after a grace period.
//! `{"op":"exec",...}` runs another command and streams its I/O (see exec.rs).

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, exit};
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::Duration;

use serde::Deserialize;

mod exec;

const SHARE_TAG: &str = "microvm";
const SHARE_DIR: &str = "/run/microvm";
const AGENT_PORT: u32 = 1024;
const GRACE: Duration = Duration::from_secs(5);

/// The fields of the host's VmSpec that the agent needs; the rest are ignored.
#[derive(Deserialize)]
struct Spec {
    exec: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: Vec<String>,
    #[serde(default)]
    workdir: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Shutdown,
    Exec(exec::ExecRequest),
}

/// Process group id of the workload, or 0 before it starts.
static WORKLOAD_PGID: AtomicI32 = AtomicI32::new(0);

fn main() {
    match run() {
        Ok(code) => exit(code),
        Err((code, msg)) => {
            eprintln!("microvm-agent: {msg}");
            exit(code)
        }
    }
}

/// Errors carry init.krun's exit codes: 125 setup failed, 126 cannot execute, 127 not found.
fn run() -> Result<i32, (i32, String)> {
    let setup = |msg: String| (125, msg);
    mount_share().map_err(|e| setup(format!("mounting {SHARE_TAG} at {SHARE_DIR}: {e}")))?;
    let raw = fs::read(format!("{SHARE_DIR}/spec.json"))
        .map_err(|e| setup(format!("reading spec.json: {e}")))?;
    let spec: Spec =
        serde_json::from_slice(&raw).map_err(|e| setup(format!("parsing spec.json: {e}")))?;
    let listener =
        vsock_listen(AGENT_PORT).map_err(|e| setup(format!("vsock port {AGENT_PORT}: {e}")))?;

    let mut cmd = Command::new(&spec.exec);
    cmd.args(&spec.args).env_clear();
    // SAFETY: only async-signal-safe calls run between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            // Own process group, so shutdown can signal the whole workload.
            if libc::setpgid(0, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            // On a terminal (mvm run -i), make the workload the foreground group so
            // an interactive shell can read input. Errors (no controlling tty) are fine.
            if libc::isatty(0) == 1 {
                libc::signal(libc::SIGTTOU, libc::SIG_IGN);
                libc::tcsetpgrp(0, libc::getpid());
                libc::signal(libc::SIGTTOU, libc::SIG_DFL);
            }
            Ok(())
        });
    }
    for entry in &spec.env {
        if let Some((key, value)) = entry.split_once('=') {
            cmd.env(key, value);
        }
    }
    if let Some(dir) = &spec.workdir {
        cmd.current_dir(dir);
    }
    let mut child = cmd.spawn().map_err(|e| {
        let code = if e.kind() == ErrorKind::NotFound {
            127
        } else {
            126
        };
        (code, format!("starting {}: {e}", spec.exec))
    })?;
    WORKLOAD_PGID.store(child.id() as i32, Ordering::SeqCst);
    exec::mount_devpts();
    thread::spawn(move || serve(listener));

    let status = child
        .wait()
        .map_err(|e| setup(format!("waiting for workload: {e}")))?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}

fn mount_share() -> io::Result<()> {
    fs::create_dir_all(SHARE_DIR)?;
    let source = CString::new(SHARE_TAG)?;
    let target = CString::new(SHARE_DIR)?;
    let fstype = CString::new("virtiofs")?;
    // SAFETY: all pointers are valid C strings that outlive the call; data may be NULL.
    let ret = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            0,
            std::ptr::null(),
        )
    };
    if ret < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EBUSY) {
            return Err(err);
        }
    }
    Ok(())
}

fn vsock_listen(port: u32) -> io::Result<OwnedFd> {
    // SAFETY: plain syscall; the result is checked before use.
    let raw = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a new socket this function owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: sockaddr_vm is plain data; all-zero is a valid starting value.
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_cid = libc::VMADDR_CID_ANY;
    addr.svm_port = port;
    let len = size_of::<libc::sockaddr_vm>() as libc::socklen_t;
    // SAFETY: `addr` is a valid sockaddr_vm of `len` bytes.
    if unsafe { libc::bind(fd.as_raw_fd(), (&raw const addr).cast(), len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: plain syscall on a bound socket.
    if unsafe { libc::listen(fd.as_raw_fd(), 4) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn serve(listener: OwnedFd) {
    loop {
        // SAFETY: plain syscall; NULL address arguments are allowed.
        let raw = unsafe {
            libc::accept4(
                listener.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if raw < 0 {
            continue;
        }
        // SAFETY: accept4 returned a new fd that this loop owns.
        let conn = File::from(unsafe { OwnedFd::from_raw_fd(raw) });
        thread::spawn(move || handle(conn));
    }
}

fn handle(conn: File) {
    let Ok(reader) = conn.try_clone() else { return };
    let mut reader = BufReader::new(reader);
    let mut writer = conn;
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let reply = match serde_json::from_str::<Request>(&line) {
            Ok(Request::Shutdown) => {
                thread::spawn(shutdown_workload);
                r#"{"status":"ok"}"#.to_string()
            }
            // The rest of the connection belongs to the exec session.
            Ok(Request::Exec(req)) => return exec::session(req, reader, writer),
            Err(err) => {
                serde_json::json!({ "status": "error", "message": err.to_string() }).to_string()
            }
        };
        if writeln!(writer, "{reply}").is_err() {
            return;
        }
    }
}

fn shutdown_workload() {
    let pgid = WORKLOAD_PGID.load(Ordering::SeqCst);
    if pgid <= 0 {
        return;
    }
    // SAFETY: plain syscalls; a negative pid signals the workload's process group.
    unsafe { libc::kill(-pgid, libc::SIGTERM) };
    thread::sleep(GRACE);
    // If the workload exited, the agent has already exited and this never runs.
    unsafe { libc::kill(-pgid, libc::SIGKILL) };
}
