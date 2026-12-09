//! libkrun backend: Hypervisor.framework on macOS, KVM on Linux.
//!
//! A process can boot only one libkrun VM: `krun_start_enter` hands the process
//! over to the VM and never returns on success, so each VM needs its own
//! process (the shim).
//!
//! With `VmConfig::gpu` the guest gets a virtio-gpu device using Venus, which
//! forwards Vulkan to the host GPU (Metal through MoltenVK on macOS). This
//! needs a libkrun built with GPU support, as Homebrew's libkrun/krun tap is;
//! the entry point is looked up at run time so builds without it still link.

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

/// virglrenderer flags (`virglrenderer.h`): Venus only, without the OpenGL
/// (virgl) context, as krunkit uses on macOS.
const VIRGLRENDERER_VENUS: u32 = 1 << 6;
const VIRGLRENDERER_NO_VIRGL: u32 = 1 << 7;
const DEFAULT_VIRGL_FLAGS: u32 = VIRGLRENDERER_VENUS | VIRGLRENDERER_NO_VIRGL;
/// Overrides the virglrenderer flags, e.g. to add `VIRGLRENDERER_USE_EGL` on Linux.
const VIRGL_FLAGS_ENV: &str = "CATNAP_VIRGL_FLAGS";
/// Overrides the size of the GPU's host-visible memory window, in MiB.
const GPU_SHM_ENV: &str = "CATNAP_GPU_SHM_MIB";
/// Hypervisor.framework on Apple Silicon gives a VM a 64 GiB guest physical
/// address space; RAM and the GPU window must both fit, with 1 GiB to spare.
const ADDRESS_SPACE_MIB: u64 = 63 * 1024;

fn configure(config: &VmConfig) -> Result<Context> {
    if !config.vfio_devices.is_empty() {
        return Err(Error::Unsupported {
            backend: "libkrun",
            feature: "VFIO device passthrough (--gpu-device); use --gpu for virtio-gpu, or the firecracker backend".to_string(),
        });
    }
    if config.net.is_some() {
        return Err(Error::Unsupported {
            backend: "libkrun",
            feature: "--net: libkrun guests already reach the network through TSI, which napd's bridge and egress policy can't control; use firecracker".to_string(),
        });
    }
    if config.gpu_remote.is_some() {
        return Err(Error::Unsupported {
            backend: "libkrun",
            feature: "--gpu-remote: libkrun guests have networking, so point SCUDA_SERVER at the host's address directly".to_string(),
        });
    }
    set_log_level(config.log_level)?;
    let mut ctx = Context::new()?;
    ctx.set_vm_config(config.cpus, config.memory_mib)?;
    if config.gpu {
        let flags = env_number(VIRGL_FLAGS_ENV)?.map_or(Ok(DEFAULT_VIRGL_FLAGS), |flags| {
            u32::try_from(flags).map_err(|_| Error::Backend {
                backend: "libkrun",
                message: format!("{VIRGL_FLAGS_ENV} does not fit in 32 bits"),
            })
        })?;
        let shm_mib = match env_number(GPU_SHM_ENV)? {
            Some(mib) => mib,
            None => default_gpu_shm_mib(config.memory_mib, host_memory_mib()),
        };
        ctx.set_gpu_options(flags, shm_mib.saturating_mul(1024 * 1024))?;
    }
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

/// Size of the GPU's shared memory window: what is left of the guest address
/// space after RAM, capped at the host's physical memory (as krunkit does).
fn default_gpu_shm_mib(memory_mib: u32, host_memory_mib: Option<u64>) -> u64 {
    let ram = (u64::from(memory_mib) / 1024 + 1) * 1024;
    let window = ADDRESS_SPACE_MIB.saturating_sub(ram);
    host_memory_mib.map_or(window, |host| window.min(host))
}

fn host_memory_mib() -> Option<u64> {
    // SAFETY: sysconf has no pointer arguments.
    let (pages, page_size) = unsafe {
        (
            libc::sysconf(libc::_SC_PHYS_PAGES),
            libc::sysconf(libc::_SC_PAGESIZE),
        )
    };
    let pages = u64::try_from(pages).ok()?;
    let page_size = u64::try_from(page_size).ok()?;
    Some(pages.checked_mul(page_size)? / (1024 * 1024))
}

/// Reads a decimal or `0x` hexadecimal number from the environment.
fn env_number(name: &'static str) -> Result<Option<u64>> {
    let Some(value) = std::env::var_os(name) else {
        return Ok(None);
    };
    let parsed = value
        .to_str()
        .and_then(|text| match text.strip_prefix("0x") {
            Some(hex) => u64::from_str_radix(hex, 16).ok(),
            None => text.parse().ok(),
        });
    parsed.map(Some).ok_or_else(|| Error::Backend {
        backend: "libkrun",
        message: format!("{name} must be a decimal or 0x-prefixed number"),
    })
}

type SetGpuOptions2 = unsafe extern "C" fn(ctx_id: u32, virgl_flags: u32, shm_size: u64) -> i32;

/// Finds `krun_set_gpu_options2` in the already-loaded libkrun. It exists only
/// when libkrun was built with its `gpu` feature.
fn gpu_options_fn() -> Option<SetGpuOptions2> {
    // SAFETY: the name is a valid C string; RTLD_DEFAULT searches loaded objects.
    let symbol = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"krun_set_gpu_options2".as_ptr()) };
    // SAFETY: when present, the symbol has this signature in libkrun.h.
    (!symbol.is_null())
        .then(|| unsafe { std::mem::transmute::<*mut libc::c_void, SetGpuOptions2>(symbol) })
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

    fn set_gpu_options(&mut self, virgl_flags: u32, shm_size: u64) -> Result<()> {
        let set = gpu_options_fn().ok_or(Error::Unsupported {
            backend: "libkrun",
            feature: "virtio-gpu: this libkrun was built without GPU support (krun_set_gpu_options2 is missing)".to_string(),
        })?;
        // SAFETY: no pointers involved; `set` is libkrun's own function.
        let ret = unsafe { set(self.id, virgl_flags, shm_size) };
        check("krun_set_gpu_options2", ret).map(drop)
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
/// libkrunfw kernel ignores it today; napd stops VMs through the guest agent.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpu_window_fills_the_rest_of_the_address_space() {
        // 512 MiB of RAM rounds up to 1 GiB, leaving 62 GiB.
        assert_eq!(default_gpu_shm_mib(512, None), 62 * 1024);
        assert_eq!(default_gpu_shm_mib(512, Some(16 * 1024)), 16 * 1024);
        assert_eq!(default_gpu_shm_mib(8192, Some(128 * 1024)), 54 * 1024);
        assert_eq!(default_gpu_shm_mib(u32::MAX, None), 0);
    }

    #[test]
    fn host_memory_is_known() {
        assert!(host_memory_mib().is_some_and(|mib| mib > 0));
    }

    #[test]
    fn default_flags_select_venus_without_virgl() {
        assert_eq!(DEFAULT_VIRGL_FLAGS, 192);
    }
}
