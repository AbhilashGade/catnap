//! Hypervisor runtime for microVMs.
//!
//! Callers describe a VM with [`VmConfig`] and boot it through a [`Hypervisor`]
//! backend picked with [`backend`]. This follows Kata's runtime-rs hypervisor
//! crate: one trait, one module per VMM.
//!
//! | Backend | Platforms | Guest architectures | Notes |
//! |---|---|---|---|
//! | `libkrun` | macOS (Hypervisor.framework), Linux (KVM) | Host x86_64/aarch64 | default where available |
//! | `firecracker` | Linux (KVM) | Host x86_64/aarch64 | ext4 image root, vsock proxy |
//! | `qemu-riscv64` | Linux (KVM or TCG) | riscv64 | ext4 image root, vsock proxy |
//! | `cloud-hypervisor` | riscv64 Linux (KVM, experimental) | riscv64 | AIA + Smstateen required |
//! | `wasm-kernel` | Linux (no KVM needed) | aarch64, emulated | Linux compiled to WebAssembly (unkernel), run by Node |
//!
//! GPUs: [`VmConfig::gpu`] adds a virtio-gpu device with Venus (Vulkan) on
//! libkrun, and [`VmConfig::vfio_devices`] passes host PCI devices (such as
//! NVIDIA GPUs bound to `vfio-pci`) through on Firecracker, QEMU and Cloud
//! Hypervisor. Backends reject what they cannot do instead of ignoring it.
//!
//! Windows has no backend yet, so [`backend`] returns [`Error::NoBackend`] there.

use std::io;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
mod cloud_hypervisor;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod firecracker;
#[cfg(target_os = "linux")]
mod gpu_remote;
#[cfg(target_os = "linux")]
mod image_cache;
#[cfg(all(
    feature = "libkrun",
    any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )
))]
mod libkrun;
#[cfg(target_os = "linux")]
mod process;
#[cfg(target_os = "linux")]
mod qemu_riscv64;
#[cfg(target_os = "linux")]
mod wasm_kernel;

#[cfg(all(target_os = "linux", target_arch = "riscv64"))]
pub use cloud_hypervisor::CloudHypervisor;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use firecracker::Firecracker;
#[cfg(all(
    feature = "libkrun",
    any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )
))]
pub use libkrun::Libkrun;
#[cfg(target_os = "linux")]
pub use qemu_riscv64::QemuRiscv64;
#[cfg(target_os = "linux")]
pub use wasm_kernel::WasmKernel;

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
    #[error("hypervisor backend {backend} does not support {architecture} on {os}")]
    UnsupportedArchitecture {
        backend: &'static str,
        architecture: &'static str,
        os: &'static str,
    },
    #[error("{backend} does not support {feature}")]
    Unsupported {
        backend: &'static str,
        feature: String,
    },
    #[error("{backend}: {message}")]
    Backend {
        backend: &'static str,
        message: String,
    },
}

pub type Result<T> = std::result::Result<T, Error>;

/// A file added to the guest root filesystem without changing the host rootfs directory.
#[derive(Clone)]
pub struct GuestFile {
    /// Path relative to the guest `/`.
    pub path: String,
    /// File contents. Backends may keep a pointer for the life of the VM, hence `'static`.
    pub data: &'static [u8],
    /// Mode bits, including the file type (e.g. `0o100755`).
    pub mode: u32,
}

/// A host directory shared with the guest, mounted there by `tag`.
#[derive(Clone)]
pub struct Share {
    pub tag: String,
    pub host_dir: PathBuf,
    pub read_only: bool,
}

/// A guest vsock port the guest listens on, exposed as a Unix socket on the host.
#[derive(Clone)]
pub struct VsockListener {
    pub port: u32,
    pub host_socket: PathBuf,
}

/// Everything a backend needs to boot one microVM.
#[derive(Clone)]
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
    /// Add a virtio-gpu device with Venus (Vulkan) backed by the host GPU.
    pub gpu: bool,
    /// Host PCI devices, as full `DDDD:BB:DD.F` addresses, passed through with
    /// VFIO. Each must already be bound to a VFIO driver on the host.
    pub vfio_devices: Vec<String>,
    /// TCP address of a SCUDA server. Guest connections to host vsock port
    /// [`GPU_REMOTE_PORT`] are forwarded to it.
    pub gpu_remote: Option<String>,
    /// A virtio-net interface backed by a host TAP device that napd created.
    pub net: Option<GuestNic>,
}

/// A guest network interface on a host TAP device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestNic {
    pub tap: String,
    pub mac: String,
}

/// Vsock port the guest agent's SCUDA relay connects to on the host (CID 2).
pub const GPU_REMOTE_PORT: u32 = 14833;

pub trait Hypervisor {
    fn name(&self) -> &'static str;

    /// Architecture used to select guest userspace binaries.
    fn architecture(&self) -> &'static str {
        std::env::consts::ARCH
    }

    /// Boots `config` in the calling process. On success the process becomes the
    /// VM (or supervises one VMM process) and exits with the guest's exit code,
    /// so this only ever returns an error.
    fn boot(&self, config: &VmConfig) -> Error;
}

/// Backends compiled into this build, default first.
pub fn available() -> &'static [&'static str] {
    if cfg!(all(feature = "libkrun", target_os = "macos")) {
        &["libkrun"]
    } else if cfg!(all(
        feature = "libkrun",
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )) {
        &["libkrun", "firecracker", "qemu-riscv64", "wasm-kernel"]
    } else if cfg!(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )) {
        &["firecracker", "qemu-riscv64", "wasm-kernel"]
    } else if cfg!(all(target_os = "linux", target_arch = "riscv64")) {
        &["qemu-riscv64", "cloud-hypervisor", "wasm-kernel"]
    } else if cfg!(target_os = "linux") {
        &["qemu-riscv64", "wasm-kernel"]
    } else {
        &[]
    }
}

/// Returns the backend called `name`, or the platform default when `name` is `None`.
pub fn backend(name: Option<&str>) -> Result<Box<dyn Hypervisor>> {
    let os = std::env::consts::OS;
    let architecture = std::env::consts::ARCH;
    let name = match name {
        Some(name) => name,
        None => available()
            .first()
            .copied()
            .ok_or(Error::NoBackend { os })?,
    };
    #[cfg(all(
        feature = "libkrun",
        any(
            target_os = "macos",
            all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    ))]
    if name == "libkrun" {
        return Ok(Box::new(Libkrun));
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if name == "firecracker" {
        return Ok(Box::new(Firecracker));
    }
    #[cfg(target_os = "linux")]
    if name == "qemu-riscv64" {
        return Ok(Box::new(QemuRiscv64));
    }
    #[cfg(target_os = "linux")]
    if name == "wasm-kernel" {
        return Ok(Box::new(WasmKernel));
    }
    #[cfg(all(target_os = "linux", target_arch = "riscv64"))]
    if name == "cloud-hypervisor" {
        return Ok(Box::new(CloudHypervisor));
    }
    if (matches!(name, "firecracker" | "cloud-hypervisor")
        || (name == "libkrun" && cfg!(feature = "libkrun")))
        && cfg!(target_os = "linux")
    {
        return Err(Error::UnsupportedArchitecture {
            backend: match name {
                "libkrun" => "libkrun",
                "firecracker" => "firecracker",
                "cloud-hypervisor" => "cloud-hypervisor",
                _ => unreachable!(),
            },
            architecture,
            os,
        });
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

    #[cfg(all(
        feature = "libkrun",
        any(
            target_os = "macos",
            all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    ))]
    #[test]
    fn default_is_libkrun() {
        assert_eq!(backend(None).unwrap().name(), "libkrun");
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn native_process_backend_has_host_architecture() {
        let backend = backend(Some("firecracker")).unwrap();
        assert_eq!(backend.name(), "firecracker");
        assert_eq!(backend.architecture(), std::env::consts::ARCH);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn qemu_riscv64_selects_riscv_userspace() {
        let backend = backend(Some("qemu-riscv64")).unwrap();
        assert_eq!(backend.name(), "qemu-riscv64");
        assert_eq!(backend.architecture(), "riscv64");
    }

    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "x86_64", target_arch = "aarch64"))
    ))]
    #[test]
    fn unsupported_native_backends_report_architecture() {
        assert!(matches!(
            backend(Some("firecracker")),
            Err(Error::UnsupportedArchitecture { .. })
        ));
    }
}
