//! Live remote mounts (S3, WebDAV, SFTP, ...) through `rclone rcd`.
//!
//! The rclone binary comes from the read-only `catnap-tools` share. One daemon
//! runs per distinct set of credentials (the request's `env`), so a mount never
//! sees another mount's credentials or reuses a daemon started with stale ones.
//! Each daemon serves its API on its own Unix socket in a guest-only tmpfs. It
//! must not use TCP: TSI turns guest TCP listeners into host sockets, which would
//! expose the unauthenticated API to every process on the host. Credentials are
//! passed in the daemon's environment and never written to disk.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

const TOOLS_DIR: &str = "/run/catnap-tools";
const RCLONE: &str = "/run/catnap-tools/rclone";
/// tmpfs mounted by the agent (mode 0700), so the sockets stay inside the guest.
const RC_DIR: &str = "/run/catnap-rc";
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

struct Daemon {
    child: Child,
    sock: String,
}

#[derive(Default)]
struct State {
    /// Keyed by a hash of the sorted credential environment.
    daemons: HashMap<u64, Daemon>,
    /// Guest mount point -> key of the daemon that mounted it.
    mounts: HashMap<String, u64>,
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(Mutex::default);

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

fn post(sock: &str, path: &str, body: &str) -> io::Result<String> {
    let mut stream = UnixStream::connect(sock)?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    write!(
        stream,
        "POST {path} HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    // Read headers, then exactly Content-Length bytes instead of waiting for EOF.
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

/// Mounts a private tmpfs at RC_DIR once.
fn prepare_rc_dir() -> io::Result<()> {
    std::fs::create_dir_all(RC_DIR)?;
    let mounted = std::fs::read_to_string("/proc/mounts")?
        .lines()
        .any(|l| l.split_whitespace().nth(1) == Some(RC_DIR));
    if !mounted {
        // SAFETY: static C strings that outlive the call.
        let ret = unsafe {
            libc::mount(
                c"tmpfs".as_ptr(),
                c"/run/catnap-rc".as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                c"mode=0700".as_ptr().cast(),
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn env_key(env: &[String]) -> u64 {
    let mut sorted: Vec<&String> = env.iter().collect();
    sorted.sort();
    let mut h = DefaultHasher::new();
    sorted.hash(&mut h);
    h.finish()
}

/// Returns the socket of a running daemon for `env`, starting one if needed.
fn ensure_rcd(state: &mut State, env: &[String]) -> io::Result<u64> {
    let key = env_key(env);
    if let Some(d) = state.daemons.get_mut(&key) {
        if d.child.try_wait()?.is_none() {
            return Ok(key);
        }
        state.daemons.remove(&key);
    }
    if !Path::new(RCLONE).exists() {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            "rclone is not available in this VM: run `make rclone` on the host and restart the VM",
        ));
    }
    prepare_rc_dir()?;
    let sock = format!("{RC_DIR}/rc-{key:016x}.sock");
    match std::fs::remove_file(&sock) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let log = std::fs::File::create(format!("/tmp/catnap-rcd-{key:016x}.log"))?;
    let mut cmd = Command::new(RCLONE);
    cmd.args(["rcd", "--rc-no-auth", "--rc-addr"])
        .arg(format!("unix://{sock}"))
        // Separate VFS caches, so daemons never share cached files.
        .arg("--cache-dir")
        .arg(format!("/root/.cache/catnap-rclone/{key:016x}"))
        .env_clear()
        .env("PATH", PATH)
        .env("HOME", "/root")
        .env("RCLONE_CONFIG", "/dev/null")
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    for entry in env {
        if let Some((k, v)) = entry.split_once('=') {
            cmd.env(k, v);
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
    let child = cmd.spawn()?;
    state.daemons.insert(
        key,
        Daemon {
            child,
            sock: sock.clone(),
        },
    );
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if post(&sock, "/rc/noop", "{}").is_ok() {
            return Ok(key);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    if let Some(mut d) = state.daemons.remove(&key) {
        let _ = d.child.kill();
        let _ = d.child.wait();
    }
    Err(io::Error::new(
        ErrorKind::TimedOut,
        "rclone rcd did not start",
    ))
}

pub fn mount(
    remote: &str,
    target: &str,
    read_only: bool,
    env: &[String],
    cache: Option<&str>,
    warm_up: bool,
) -> io::Result<()> {
    if !target.starts_with('/') {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "target must be absolute",
        ));
    }
    if let Some(ttl) = cache
        && (ttl.is_empty() || !ttl.chars().all(|c| c.is_ascii_alphanumeric() || c == '.'))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "cache TTL must look like 30s, 10m or 1h",
        ));
    }
    let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    if state.mounts.contains_key(target) {
        return Err(io::Error::new(
            ErrorKind::AlreadyExists,
            format!("{target} already has a remote mount"),
        ));
    }
    std::fs::create_dir_all(target)?;
    let key = ensure_rcd(&mut state, env)?;
    let (vfs_opt, mount_opt) = match cache {
        None => (
            serde_json::json!({"CacheMode": "writes", "WriteBack": "0s", "DirCacheTime": "0s", "ReadOnly": read_only}),
            serde_json::json!({"AttrTimeout": "0s"}),
        ),
        Some(ttl) => (
            serde_json::json!({"CacheMode": "full", "WriteBack": "0s", "DirCacheTime": ttl, "CacheMaxAge": ttl, "ReadOnly": read_only}),
            serde_json::json!({"AttrTimeout": ttl}),
        ),
    };
    let body = serde_json::json!({
        "fs": remote,
        "mountPoint": target,
        "vfsOpt": vfs_opt,
        "mountOpt": mount_opt,
    });
    post(&state.daemons[&key].sock, "/mount/mount", &body.to_string())?;
    state.mounts.insert(target.to_string(), key);
    // Warm without holding the lock, so other mounts aren't blocked.
    drop(state);
    if warm_up {
        warm(target)?;
    }
    Ok(())
}

/// Lists the whole tree, then reads every file with 16 threads. Remote reads are
/// latency-bound, so parallel readers fill the VFS cache much faster than one.
fn warm(target: &str) -> io::Result<u64> {
    let mut files = Vec::new();
    let mut dirs = vec![PathBuf::from(target)];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                dirs.push(entry.path());
            } else if kind.is_file() {
                files.push(entry.path());
            }
        }
    }
    let queue = Mutex::new(files);
    let total = AtomicU64::new(0);
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| {
                loop {
                    let next = queue.lock().unwrap_or_else(PoisonError::into_inner).pop();
                    let Some(path) = next else { break };
                    if let Ok(mut f) = File::open(&path)
                        && let Ok(n) = io::copy(&mut f, &mut io::sink())
                    {
                        total.fetch_add(n, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    Ok(total.load(Ordering::Relaxed))
}

/// Forgets rclone's cached listings for `target` and drops the guest kernel's
/// dentry and page caches, so the next access asks the remote again.
pub fn refresh(target: &str, warm_after: bool) -> io::Result<()> {
    let sock = {
        let state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        let key = state.mounts.get(target).ok_or_else(|| {
            io::Error::new(ErrorKind::NotFound, format!("{target} has no remote mount"))
        })?;
        state
            .daemons
            .get(key)
            .map(|d| d.sock.clone())
            .ok_or_else(|| io::Error::other("the rclone daemon for this mount has exited"))?
    };
    let list = post(&sock, "/mount/listmounts", "{}")?;
    let list: serde_json::Value = serde_json::from_str(&list).map_err(io::Error::other)?;
    let fs = list["mountPoints"]
        .as_array()
        .and_then(|a| a.iter().find(|m| m["MountPoint"] == target))
        .and_then(|m| m["Fs"].as_str())
        .ok_or_else(|| io::Error::other("rclone does not list this mount"))?
        .to_string();
    post(
        &sock,
        "/vfs/forget",
        &serde_json::json!({ "fs": fs }).to_string(),
    )?;
    std::fs::write("/proc/sys/vm/drop_caches", "3")?;
    if warm_after {
        warm(target)?;
    }
    Ok(())
}

pub fn unmount(target: &str) -> io::Result<()> {
    let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    let key = *state.mounts.get(target).ok_or_else(|| {
        io::Error::new(ErrorKind::NotFound, format!("{target} has no remote mount"))
    })?;
    let sock = state
        .daemons
        .get(&key)
        .map(|d| d.sock.clone())
        .ok_or_else(|| io::Error::other("the rclone daemon for this mount has exited"))?;
    let body = serde_json::json!({ "mountPoint": target });
    post(&sock, "/mount/unmount", &body.to_string())?;
    state.mounts.remove(target);
    Ok(())
}
