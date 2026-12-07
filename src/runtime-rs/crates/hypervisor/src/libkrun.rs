//! libkrun backend: Hypervisor.framework on macOS, KVM on Linux.
//!
//! A process can boot only one libkrun VM: `krun_start_enter` hands the process
//! over to the VM and never returns on success, so each VM needs its own
//! process (the shim).

use std::ffi::{CString, c_char};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicI32, Ordering};

use krun_ffi as ffi;

use crate::{Error, Hypervisor, Result, VmConfig};

/// The virtio-fs tag libkrun uses for the root filesystem.
const ROOT_TAG: &[u8] = b"/dev/root";

pub struct Libkrun;

impl Hypervisor for Libkrun {
    fn name(&self) -> &'static str {
        "libkrun"
    }

    fn boot(&self, config: &VmConfig) -> Error {
        match configure(config) {
            Ok(ctx) => ctx.start_enter(),
            Err(err) => err,
        }
    }
}

fn configure(config: &VmConfig) -> Result<Context> {
    set_log_level(config.log_level)?;
    let mut ctx = Context::new()?;
    ctx.set_vm_config(config.cpus, config.memory_mib)?;
    ctx.set_root(&config.rootfs)?;
    for file in &config.root_files {
        ctx.add_root_overlay_file(&file.path, file.data, file.mode)?;
    }
    for share in &config.shares {
        ctx.add_virtiofs(&share.tag, &share.host_dir, share.read_only)?;
    }
    for listener in &config.vsock_listeners {
        ctx.add_vsock_port_listen(listener.port, &listener.host_socket)?;
    }
    if !config.ports.is_empty() {
        ctx.set_port_map(&config.ports)?;
    }
    // An explicit empty envp keeps libkrun from copying the host environment.
    ctx.set_exec(&config.init, &[], &[])?;
    if let Some(log) = &config.console_log {
        ctx.set_console_output(log)?;
    }
    #[cfg(target_os = "macos")]
    shutdown_on_sigterm(&ctx)?;
    Ok(ctx)
}

fn check(call: &'static str, ret: i32) -> Result<i32> {
    if ret < 0 {
        Err(Error::Call {
            call,
            source: io::Error::from_raw_os_error(-ret),
        })
    } else {
        Ok(ret)
    }
}

fn c_string(what: &'static str, bytes: &[u8]) -> Result<CString> {
    CString::new(bytes).map_err(|_| Error::Nul { what })
}

/// A NULL-terminated `const char *const[]` that owns its strings.
struct CStringArray {
    _strings: Vec<CString>,
    ptrs: Vec<*const c_char>,
}

impl CStringArray {
    fn new(what: &'static str, items: &[String]) -> Result<Self> {
        let strings = items
            .iter()
            .map(|s| c_string(what, s.as_bytes()))
            .collect::<Result<Vec<_>>>()?;
        let ptrs = strings
            .iter()
            .map(|s| s.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect();
        Ok(Self {
            _strings: strings,
            ptrs,
        })
    }

    fn as_ptr(&self) -> *const *const c_char {
        self.ptrs.as_ptr()
    }
}

fn set_log_level(level: u32) -> Result<()> {
    // SAFETY: no pointers involved.
    check("krun_set_log_level", unsafe {
        ffi::krun_set_log_level(level)
    })
    .map(drop)
}

/// A libkrun configuration context for one microVM.
struct Context {
    id: u32,
}

impl Context {
    fn new() -> Result<Self> {
        // SAFETY: no pointers involved.
        let id = check("krun_create_ctx", unsafe { ffi::krun_create_ctx() })?;
        Ok(Self { id: id as u32 })
    }

    fn set_vm_config(&mut self, cpus: u8, memory_mib: u32) -> Result<()> {
        // SAFETY: no pointers involved.
        let ret = unsafe { ffi::krun_set_vm_config(self.id, cpus, memory_mib) };
        check("krun_set_vm_config", ret).map(drop)
    }

    fn set_root(&mut self, rootfs: &Path) -> Result<()> {
        let path = c_string("rootfs path", rootfs.as_os_str().as_bytes())?;
        // SAFETY: `path` is a valid C string that outlives the call.
        let ret = unsafe { ffi::krun_set_root(self.id, path.as_ptr()) };
        check("krun_set_root", ret).map(drop)
    }

    /// libkrun does not copy `data`, hence `'static`.
    fn add_root_overlay_file(&mut self, path: &str, data: &'static [u8], mode: u32) -> Result<()> {
        let tag = c_string("virtio-fs tag", ROOT_TAG)?;
        let path = c_string("overlay path", path.as_bytes())?;
        // SAFETY: the C strings outlive the call; `data` lives for the whole process.
        let ret = unsafe {
            ffi::krun_fs_add_overlay_file(
                self.id,
                tag.as_ptr(),
                path.as_ptr(),
                data.as_ptr(),
                data.len(),
                mode,
                false,
            )
        };
        check("krun_fs_add_overlay_file", ret).map(drop)
    }

    fn add_virtiofs(&mut self, tag: &str, dir: &Path, read_only: bool) -> Result<()> {
        let tag = c_string("virtio-fs tag", tag.as_bytes())?;
        let dir = c_string("shared directory", dir.as_os_str().as_bytes())?;
        // SAFETY: the C strings outlive the call. shm_size 0 means no DAX window.
        let ret =
            unsafe { ffi::krun_add_virtiofs3(self.id, tag.as_ptr(), dir.as_ptr(), 0, read_only) };
        check("krun_add_virtiofs3", ret).map(drop)
    }

    fn add_vsock_port_listen(&mut self, port: u32, path: &Path) -> Result<()> {
        let path = c_string("vsock socket path", path.as_os_str().as_bytes())?;
        // SAFETY: `path` is a valid C string that outlives the call.
        let ret = unsafe { ffi::krun_add_vsock_port2(self.id, port, path.as_ptr(), true) };
        check("krun_add_vsock_port2", ret).map(drop)
    }

    fn set_port_map(&mut self, ports: &[String]) -> Result<()> {
        let ports = CStringArray::new("port mapping", ports)?;
        // SAFETY: `ports` is a NULL-terminated array of C strings that outlives the call.
        let ret = unsafe { ffi::krun_set_port_map(self.id, ports.as_ptr()) };
        check("krun_set_port_map", ret).map(drop)
    }

    fn set_exec(&mut self, exec: &str, args: &[String], env: &[String]) -> Result<()> {
        let exec = c_string("command", exec.as_bytes())?;
        let args = CStringArray::new("argument", args)?;
        let env = CStringArray::new("environment entry", env)?;
        // SAFETY: all pointers are valid, NULL-terminated where required, and outlive the call.
        let ret =
            unsafe { ffi::krun_set_exec(self.id, exec.as_ptr(), args.as_ptr(), env.as_ptr()) };
        check("krun_set_exec", ret).map(drop)
    }

    fn set_console_output(&mut self, path: &Path) -> Result<()> {
        let path = c_string("console log path", path.as_os_str().as_bytes())?;
        // SAFETY: `path` is a valid C string that outlives the call.
        let ret = unsafe { ffi::krun_set_console_output(self.id, path.as_ptr()) };
        check("krun_set_console_output", ret).map(drop)
    }

    /// On success this never returns: the process exits with the guest's exit code.
    fn start_enter(self) -> Error {
        // SAFETY: no pointers involved.
        let ret = unsafe { ffi::krun_start_enter(self.id) };
        match check("krun_start_enter", ret) {
            Err(err) => err,
            Ok(_) => Error::Call {
                call: "krun_start_enter",
                source: io::Error::other("returned without an error code"),
            },
        }
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: `id` came from krun_create_ctx and is freed only here.
        unsafe { ffi::krun_free_ctx(self.id) };
    }
}

#[cfg(target_os = "macos")]
static SHUTDOWN_FD: AtomicI32 = AtomicI32::new(-1);

#[cfg(target_os = "macos")]
extern "C" fn request_shutdown(_signal: libc::c_int) {
    let fd = SHUTDOWN_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let one: u64 = 1;
        // SAFETY: write(2) is async-signal-safe and `one` outlives the call.
        unsafe { libc::write(fd, (&raw const one).cast(), size_of::<u64>()) };
    }
}

/// Makes SIGTERM press libkrun's guest power key (macOS only in libkrun). The
/// libkrunfw kernel ignores it today; microvmd stops VMs through the guest agent.
#[cfg(target_os = "macos")]
fn shutdown_on_sigterm(ctx: &Context) -> Result<()> {
    // SAFETY: no pointers involved.
    let fd = check("krun_get_shutdown_eventfd", unsafe {
        ffi::krun_get_shutdown_eventfd(ctx.id)
    })?;
    // The fd stays open for the life of the process so the handler can use it.
    SHUTDOWN_FD.store(fd, Ordering::Relaxed);
    let handler = request_shutdown as extern "C" fn(libc::c_int);
    // SAFETY: the handler only performs an async-signal-safe write.
    unsafe { libc::signal(libc::SIGTERM, handler as libc::sighandler_t) };
    Ok(())
}
