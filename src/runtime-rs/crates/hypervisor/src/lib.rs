//! Safe wrapper around libkrun, the hypervisor backend.
//!
//! libkrun runs on Hypervisor.framework on macOS. A process can boot only one
//! microVM: [`Context::start_enter`] hands the process over to the VM and never
//! returns on success, so each VM needs its own process (the shim).

use std::ffi::{CString, c_char};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use krun_ffi as ffi;

#[derive(Debug, thiserror::Error)]
pub enum KrunError {
    #[error("{call} failed: {source}")]
    Call {
        call: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("{what} contains a NUL byte")]
    Nul { what: &'static str },
}

pub type Result<T> = std::result::Result<T, KrunError>;

fn check(call: &'static str, ret: i32) -> Result<i32> {
    if ret < 0 {
        Err(KrunError::Call {
            call,
            source: io::Error::from_raw_os_error(-ret),
        })
    } else {
        Ok(ret)
    }
}

fn c_string(what: &'static str, bytes: &[u8]) -> Result<CString> {
    CString::new(bytes).map_err(|_| KrunError::Nul { what })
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

/// Sets libkrun's log level: 0 (off) to 5 (trace).
pub fn set_log_level(level: u32) -> Result<()> {
    // SAFETY: no pointers involved.
    check("krun_set_log_level", unsafe {
        ffi::krun_set_log_level(level)
    })
    .map(drop)
}

/// A libkrun configuration context for one microVM.
pub struct Context {
    id: u32,
}

impl Context {
    pub fn new() -> Result<Self> {
        // SAFETY: no pointers involved.
        let id = check("krun_create_ctx", unsafe { ffi::krun_create_ctx() })?;
        Ok(Self { id: id as u32 })
    }

    pub fn set_vm_config(&mut self, cpus: u8, memory_mib: u32) -> Result<()> {
        // SAFETY: no pointers involved.
        let ret = unsafe { ffi::krun_set_vm_config(self.id, cpus, memory_mib) };
        check("krun_set_vm_config", ret).map(drop)
    }

    /// Shares a host directory with the guest over virtio-fs and boots from it.
    pub fn set_root(&mut self, rootfs: &Path) -> Result<()> {
        let path = c_string("rootfs path", rootfs.as_os_str().as_bytes())?;
        // SAFETY: `path` is a valid C string that outlives the call.
        let ret = unsafe { ffi::krun_set_root(self.id, path.as_ptr()) };
        check("krun_set_root", ret).map(drop)
    }

    /// `HOST:GUEST` TCP port mappings.
    pub fn set_port_map(&mut self, ports: &[String]) -> Result<()> {
        let ports = CStringArray::new("port mapping", ports)?;
        // SAFETY: `ports` is a NULL-terminated array of C strings that outlives the call.
        let ret = unsafe { ffi::krun_set_port_map(self.id, ports.as_ptr()) };
        check("krun_set_port_map", ret).map(drop)
    }

    pub fn set_workdir(&mut self, dir: &str) -> Result<()> {
        let dir = c_string("working directory", dir.as_bytes())?;
        // SAFETY: `dir` is a valid C string that outlives the call.
        let ret = unsafe { ffi::krun_set_workdir(self.id, dir.as_ptr()) };
        check("krun_set_workdir", ret).map(drop)
    }

    /// Sets the guest command. `args` excludes the executable itself.
    pub fn set_exec(&mut self, exec: &str, args: &[String], env: &[String]) -> Result<()> {
        let exec = c_string("command", exec.as_bytes())?;
        let args = CStringArray::new("argument", args)?;
        // Always pass an explicit envp: with NULL, libkrun copies the host environment
        // into the guest.
        let env = CStringArray::new("environment entry", env)?;
        // SAFETY: all pointers are valid, NULL-terminated where required, and outlive the call.
        let ret =
            unsafe { ffi::krun_set_exec(self.id, exec.as_ptr(), args.as_ptr(), env.as_ptr()) };
        check("krun_set_exec", ret).map(drop)
    }

    /// Writes the guest console to `path` and ignores stdin.
    pub fn set_console_output(&mut self, path: &Path) -> Result<()> {
        let path = c_string("console log path", path.as_os_str().as_bytes())?;
        // SAFETY: `path` is a valid C string that outlives the call.
        let ret = unsafe { ffi::krun_set_console_output(self.id, path.as_ptr()) };
        check("krun_set_console_output", ret).map(drop)
    }

    /// Enables the guest shutdown device. Writing a native-endian u64 `1` to the
    /// returned fd asks the guest to shut down in an orderly way.
    pub fn shutdown_eventfd(&mut self) -> Result<OwnedFd> {
        // SAFETY: no pointers involved.
        let fd = check("krun_get_shutdown_eventfd", unsafe {
            ffi::krun_get_shutdown_eventfd(self.id)
        })?;
        // SAFETY: libkrun returns a new fd that the caller owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Boots the microVM in this process. On success this never returns: the
    /// process exits with the guest workload's exit code when the VM shuts down.
    pub fn start_enter(self) -> KrunError {
        // SAFETY: no pointers involved.
        let ret = unsafe { ffi::krun_start_enter(self.id) };
        match check("krun_start_enter", ret) {
            Err(err) => err,
            Ok(_) => KrunError::Call {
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
