//! Live remote mounts (S3, WebDAV, SFTP, ...) through one `rclone rcd` per VM.
//!
//! The rclone binary comes from the read-only `catnap-tools` share. The daemon
//! starts on the first remote mount and listens on guest 127.0.0.1 only, so its
//! API needs no auth. Credentials arrive in the request's `env` and are passed to
//! the daemon's environment; they are never written to disk.

use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

const TOOLS_DIR: &str = "/run/catnap-tools";
const RCLONE: &str = "/run/catnap-tools/rclone";
const ADDR: &str = "127.0.0.1:5572";
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

static RCD: Mutex<Option<Child>> = Mutex::new(None);

/// Mounts the guest-tools share. Fails harmlessly when the shim added none.
pub fn mount_tools() {
    let _ = std::fs::create_dir_all(TOOLS_DIR);
    // SAFETY: static C strings that outlive the call.
    unsafe {
        libc::mount(
            c"catnap-tools".as_ptr(),
            c"/run/catnap-tools".as_ptr(),
            c"virtiofs".as_ptr(),
            libc::MS_RDONLY,
            std::ptr::null(),
        );
    }
}

fn post(path: &str, body: &str) -> io::Result<String> {
    let mut stream = TcpStream::connect(ADDR)?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    write!(
        stream,
        "POST {path} HTTP/1.0\r\nHost: {ADDR}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    // Read headers, then exactly Content-Length bytes: over TSI the server's
    // close may not reach us promptly, so waiting for EOF can hang.
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "rclone closed the connection",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let len = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    while buf.len() < header_end + len {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let end = buf.len().min(header_end + len);
    let body = String::from_utf8_lossy(&buf[header_end..end]).into_owned();
    if head.split_whitespace().nth(1) != Some("200") {
        return Err(io::Error::other(format!("rclone: {}", body.trim())));
    }
    Ok(body)
}

fn ensure_rcd(env: &[String]) -> io::Result<()> {
    let mut rcd = RCD.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(child) = rcd.as_mut()
        && child.try_wait()?.is_none()
    {
        return Ok(());
    }
    if !Path::new(RCLONE).exists() {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            "rclone is not available in this VM: run `make rclone` on the host and restart the VM",
        ));
    }
    let mut cmd = Command::new(RCLONE);
    let log = std::fs::File::create("/tmp/catnap-rcd.log")?;
    cmd.args(["rcd", "--rc-no-auth", "--rc-addr", ADDR])
        .env_clear()
        .env("PATH", PATH)
        .env("HOME", "/root")
        .env("RCLONE_CONFIG", "/dev/null")
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    for entry in env {
        if let Some((key, value)) = entry.split_once('=') {
            cmd.env(key, value);
        }
    }
    // SAFETY: only async-signal-safe calls run between fork and exec. Go's
    // os/signal setup hangs if the main thread starts with signals blocked.
    unsafe {
        cmd.pre_exec(|| {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut set);
            if libc::sigprocmask(libc::SIG_SETMASK, &raw const set, std::ptr::null_mut()) < 0 {
                return Err(io::Error::last_os_error());
            }
            for sig in 1..32 {
                if sig != libc::SIGKILL && sig != libc::SIGSTOP {
                    libc::signal(sig, libc::SIG_DFL);
                }
            }
            libc::setsid();
            Ok(())
        });
    }
    *rcd = Some(cmd.spawn()?);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if post("/rc/noop", "{}").is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Err(io::Error::new(
        ErrorKind::TimedOut,
        "rclone rcd did not start",
    ))
}

pub fn mount(remote: &str, target: &str, read_only: bool, env: &[String]) -> io::Result<()> {
    if !target.starts_with('/') {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "target must be absolute",
        ));
    }
    std::fs::create_dir_all(target)?;
    ensure_rcd(env)?;
    let body = serde_json::json!({
        "fs": remote,
        "mountPoint": target,
        "vfsOpt": {"CacheMode": "writes", "WriteBack": "0s", "DirCacheTime": "0s", "ReadOnly": read_only},
        "mountOpt": {"AttrTimeout": "0s"},
    });
    post("/mount/mount", &body.to_string()).map(drop)
}

pub fn unmount(target: &str) -> io::Result<()> {
    let body = serde_json::json!({ "mountPoint": target });
    post("/mount/unmount", &body.to_string()).map(drop)
}
