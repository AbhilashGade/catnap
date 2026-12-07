//! Hypervisor runtime for microVMs.
//!
//! Callers describe a VM with [`VmConfig`] and boot it through a [`Hypervisor`]
//! backend picked with [`backend`]. This follows Kata's runtime-rs hypervisor
//! crate: one trait, one module per VMM.
//!
//! | Backend | Platforms | Notes |
//! |---|---|---|
//! | `libkrun` | macOS (Hypervisor.framework), Linux (KVM) | default on both |
//!
//! Windows has no backend yet, so [`backend`] returns [`Error::NoBackend`] there.

use std::io;
use std::path::PathBuf;

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod libkrun;

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use libkrun::Libkrun;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{call} failed: {source}")]
    Call {
        call: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("{what} contains a NUL byte")]
    Nul { what: &'static str },
    #[error("no hypervisor backend is available on {os}")]
    NoBackend { os: &'static str },
    #[error("hypervisor backend {name:?} is not available on {os}")]
    UnknownBackend { name: String, os: &'static str },
}

pub type Result<T> = std::result::Result<T, Error>;

/// A file added to the guest root filesystem without changing the host rootfs directory.
pub struct GuestFile {
    /// Path relative to the guest `/`.
    pub path: String,
    /// File contents. Backends may keep a pointer for the life of the VM, hence `'static`.
    pub data: &'static [u8],
    /// Mode bits, including the file type (e.g. `0o100755`).
    pub mode: u32,
}

/// A host directory shared with the guest, mounted there by `tag`.
pub struct Share {
    pub tag: String,
    pub host_dir: PathBuf,
    pub read_only: bool,
}

/// A guest vsock port the guest listens on, exposed as a Unix socket on the host.
pub struct VsockListener {
    pub port: u32,
    pub host_socket: PathBuf,
}

/// Everything a backend needs to boot one microVM.
pub struct VmConfig {
    pub cpus: u8,
    pub memory_mib: u32,
    /// Host directory used as the guest `/`.
    pub rootfs: PathBuf,
    pub root_files: Vec<GuestFile>,
    pub shares: Vec<Share>,
    pub vsock_listeners: Vec<VsockListener>,
    /// `HOST:GUEST` TCP port mappings.
    pub ports: Vec<String>,
    /// First guest process, started with no arguments and an empty environment.
    pub init: String,
    /// File that receives the guest console. `None` keeps it on the caller's terminal.
    pub console_log: Option<PathBuf>,
    /// Backend log verbosity, 0 (off) to 5 (trace).
    pub log_level: u32,
}

pub trait Hypervisor {
    fn name(&self) -> &'static str;

    /// Boots `config` in the calling process. On success the process becomes the
    /// VM and exits with the guest's exit code, so this only ever returns an error.
    fn boot(&self, config: &VmConfig) -> Error;
}

/// Backends compiled into this build, default first.
pub fn available() -> &'static [&'static str] {
    if cfg!(any(target_os = "macos", target_os = "linux")) {
        &["libkrun"]
    } else {
        &[]
    }
}

/// Returns the backend called `name`, or the platform default when `name` is `None`.
pub fn backend(name: Option<&str>) -> Result<Box<dyn Hypervisor>> {
    let os = std::env::consts::OS;
    let name = match name {
        Some(name) => name,
        None => available()
            .first()
            .copied()
            .ok_or(Error::NoBackend { os })?,
    };
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if name == "libkrun" {
        return Ok(Box::new(Libkrun));
    }
    Err(Error::UnknownBackend {
        name: name.to_string(),
        os,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_backend() {
        assert!(matches!(
            backend(Some("nope")),
            Err(Error::UnknownBackend { .. })
        ));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn default_is_libkrun() {
        assert_eq!(backend(None).unwrap().name(), "libkrun");
    }
}
