//! catnap-agent: runs inside the guest as the process init.krun starts or as
//! direct kernel init.
//!
//! With libkrun, it mounts the VM's state directory (virtio-fs tag `catnap`);
//! image-based direct kernel init instead uses a `spec.json` injected into the
//! root filesystem. It reads the workload from `spec.json`, runs it in its own
//! process group, and exits with its exit code, which ends the VM. A
//! `{"op":"shutdown"}` line on vsock port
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
mod gpu_remote;
mod net;
mod remote;

const SHARE_TAG: &str = "catnap";
const SHARE_DIR: &str = "/run/catnap";
const EXIT_CODE_FILE: &str = "/run/catnap/exit-code";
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
    /// Set by `nap run --gpu-remote`: relay SCUDA connections to the host.
    #[serde(default)]
    gpu_remote: Option<String>,
    #[serde(default)]
    name: Option<String>,
    /// Set by `nap run --net`; napd fills in the address.
    #[serde(default)]
    net: Option<net::Net>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Shutdown,
    Exec(exec::ExecRequest),
    /// Bind-mounts `source` (relative to the staging share) at `target`.
    Mount {
        source: String,
        target: String,
        #[serde(default)]
        read_only: bool,
    },
    /// Detaches whatever is mounted at `target`.
    Unmount {
        target: String,
    },
    /// Live rclone mount of `remote` (e.g. `:s3,env_auth=true:bucket`) at `target`.
    RemoteMount {
        remote: String,
        target: String,
        #[serde(default)]
        read_only: bool,
        #[serde(default)]
        env: Vec<String>,
        /// Cache TTL (e.g. `1h`). None keeps the mount live and uncached.
        #[serde(default)]
        cache: Option<String>,
        /// Read every file once after mounting to fill the cache.
        #[serde(default)]
        warm: bool,
    },
    RemoteUnmount {
        target: String,
    },
    /// Drops cached listings of a cached remote mount so remote changes show up.
    RemoteRefresh {
        target: String,
        #[serde(default)]
        warm: bool,
    },
}

/// Host staging directory, shared at boot so folders can be mounted into a running VM.
const STAGING_TAG: &str = "catnap-mnt";
const STAGING_DIR: &str = "/run/catnap-mnt";

fn c_path(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::new(ErrorKind::InvalidInput, "path contains NUL"))
}

fn check_ret(ret: i32) -> io::Result<()> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// When the kernel starts the agent directly as init (Firecracker, QEMU and
/// Cloud Hypervisor), nothing has mounted /proc, /sys or /dev yet; GPU drivers
/// and tools such as nvidia-smi need all three. libkrun's init.krun already
/// mounts them, so only missing ones are mounted.
fn mount_kernel_filesystems() {
    for (source, target, fstype) in [
        (c"proc", "/proc", c"proc"),
        (c"sysfs", "/sys", c"sysfs"),
        (c"devtmpfs", "/dev", c"devtmpfs"),
    ] {
        if is_mount_point(target) {
            continue;
        }
        let _ = fs::create_dir_all(target);
        let Ok(c_target) = CString::new(target) else {
            continue;
        };
        // SAFETY: all pointers are valid C strings that outlive the call; data may be NULL.
        let ret = unsafe {
            libc::mount(
                source.as_ptr(),
                c_target.as_ptr(),
                fstype.as_ptr(),
                0,
                std::ptr::null(),
            )
        };
        if ret < 0 {
            eprintln!(
                "catnap-agent: mounting {target}: {}",
                io::Error::last_os_error()
            );
        }
    }
}

/// A directory is a mount point when it is on a different device than its parent.
fn is_mount_point(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let parent = std::path::Path::new(path)
        .parent()
        .unwrap_or(std::path::Path::new("/"));
    match (fs::metadata(path), fs::metadata(parent)) {
        (Ok(dir), Ok(parent)) => dir.dev() != parent.dev(),
        _ => false,
    }
}

fn mount_staging() {
    let _ = fs::create_dir_all(STAGING_DIR);
    // SAFETY: static C strings. Fails harmlessly when the shim added no staging share.
    unsafe {
        libc::mount(
            c"catnap-mnt".as_ptr(),
            c"/run/catnap-mnt".as_ptr(),
            c"virtiofs".as_ptr(),
            0,
            std::ptr::null(),
        );
    }
    let _ = STAGING_TAG;
}

fn bind_mount(source: &str, target: &str, read_only: bool) -> io::Result<()> {
    let rel = std::path::Path::new(source);
    if source.is_empty()
        || rel.is_absolute()
        || rel
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "source must be a plain relative path inside the staging share",
        ));
    }
    if !target.starts_with('/') {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "target must be absolute",
        ));
    }
    fs::create_dir_all(target)?;
    let src = c_path(&format!("{STAGING_DIR}/{source}"))?;
    let dst = c_path(target)?;
    // SAFETY: valid C strings that outlive the calls; fstype and data may be NULL for binds.
    unsafe {
        check_ret(libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        ))?;
        if read_only {
            let flags = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY;
            if let Err(err) = check_ret(libc::mount(
                std::ptr::null(),
                dst.as_ptr(),
                std::ptr::null(),
                flags,
                std::ptr::null(),
            )) {
                libc::umount2(dst.as_ptr(), libc::MNT_DETACH);
                return Err(err);
            }
        }
    }
    Ok(())
}

fn unmount(target: &str) -> io::Result<()> {
    let dst = c_path(target)?;
    // SAFETY: valid C string. MNT_DETACH returns at once even if files are still open.
    check_ret(unsafe { libc::umount2(dst.as_ptr(), libc::MNT_DETACH) })
}

fn reply(result: io::Result<()>) -> String {
    match result {
        Ok(()) => r#"{"status":"ok"}"#.to_string(),
        Err(err) => {
            serde_json::json!({ "status": "error", "message": err.to_string() }).to_string()
        }
    }
}

/// Process group id of the workload, or 0 before it starts.
static WORKLOAD_PGID: AtomicI32 = AtomicI32::new(0);

fn main() {
    let code = match run() {
        Ok(code) => code,
        Err((code, msg)) => {
            eprintln!("catnap-agent: {msg}");
            code
        }
    };
    write_exit_code(code);
    exit(code)
}

/// Image-based VMMs exit with the VMM's status, not the workload's. Persist the
/// real code in the per-VM root image so the shim can read it with debugfs.
/// libkrun's share is read-only, where this harmlessly fails with EROFS and its
/// native process exit status remains authoritative.
fn write_exit_code(code: i32) {
    if let Err(error) = sync_exit_code(std::path::Path::new(EXIT_CODE_FILE), code)
        && error.raw_os_error() != Some(libc::EROFS)
    {
        eprintln!("catnap-agent: writing exit code failed: {error}");
    }
}

fn sync_exit_code(path: &std::path::Path, code: i32) -> io::Result<()> {
    let mut file = File::create(path)?;
    writeln!(file, "{code}")?;
    file.sync_all()?;
    // The kernel reboots as soon as PID 1 exits. Flush the containing ext4
    // filesystem as well, so the host sees the write even on panic=-1.
    if unsafe { libc::syncfs(file.as_raw_fd()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_is_flushed_as_a_parseable_integer() {
        let directory =
            std::env::temp_dir().join(format!("catnap-agent-test-{}", std::process::id()));
        let path = directory.join("exit-code");
        fs::create_dir_all(&directory).unwrap();
        sync_exit_code(&path, 7).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "7\n");
        assert_eq!(
            fs::read_to_string(&path)
                .unwrap()
                .trim()
                .parse::<i32>()
                .unwrap(),
            7
        );
        fs::remove_dir_all(directory).unwrap();
    }
}

/// Errors carry init.krun's exit codes: 125 setup failed, 126 cannot execute, 127 not found.
fn run() -> Result<i32, (i32, String)> {
    let setup = |msg: String| (125, msg);
    mount_kernel_filesystems();
    mount_share().map_err(|e| setup(format!("mounting {SHARE_TAG} at {SHARE_DIR}: {e}")))?;
    let raw = fs::read(format!("{SHARE_DIR}/spec.json"))
        .map_err(|e| setup(format!("reading spec.json: {e}")))?;
    let spec: Spec =
        serde_json::from_slice(&raw).map_err(|e| setup(format!("parsing spec.json: {e}")))?;
    let listener =
        vsock_listen(AGENT_PORT).map_err(|e| setup(format!("vsock port {AGENT_PORT}: {e}")))?;
    if let Some(net) = &spec.net {
        net::setup(spec.name.as_deref(), net);
    }
    if spec.gpu_remote.is_some()
        && let Err(err) = gpu_remote::start()
    {
        eprintln!("catnap-agent: GPU remoting unavailable: {err}");
    }

    let mut cmd = Command::new(&spec.exec);
    cmd.args(&spec.args).env_clear();
    // SAFETY: only async-signal-safe calls run between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            // Own process group, so shutdown can signal the whole workload.
            if libc::setpgid(0, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            // On a terminal (nap run -i), make the workload the foreground group so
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
    gpu_remote::apply_env(&mut cmd, &spec.env);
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
    mount_staging();
    remote::mount_tools();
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
            // Image-based direct kernel init has no virtiofs share; accept only
            // a spec that was already injected into the root filesystem.
            let spec_is_readable = File::open(format!("{SHARE_DIR}/spec.json"))
                .and_then(|file| file.metadata())
                .map(|metadata| metadata.is_file())
                .unwrap_or(false);
            if !spec_is_readable {
                return Err(err);
            }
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
            Ok(Request::Mount {
                source,
                target,
                read_only,
            }) => reply(bind_mount(&source, &target, read_only)),
            Ok(Request::Unmount { target }) => reply(unmount(&target)),
            Ok(Request::RemoteMount {
                remote,
                target,
                read_only,
                env,
                cache,
                warm,
            }) => reply(remote::mount(
                &remote,
                &target,
                read_only,
                &env,
                cache.as_deref(),
                warm,
            )),
            Ok(Request::RemoteUnmount { target }) => reply(remote::unmount(&target)),
            Ok(Request::RemoteRefresh { target, warm }) => reply(remote::refresh(&target, warm)),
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
