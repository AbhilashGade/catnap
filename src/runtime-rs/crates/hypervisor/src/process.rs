//! Shared support for hypervisors implemented by a separate Linux process.
//!
//! The process backends boot from a private ext4 image. The `catnap`,
//! `catnap-mnt`, and `catnap-tools` shares are accepted for compatibility with
//! the shim, but are not hot-pluggable filesystem devices here: all boot-time
//! input (including the nested run files and `spec.json`) must be in
//! `VmConfig::root_files`. Consequently hot mounts and guest tools that are not
//! injected as root files are unavailable. Guest networking and TCP port
//! mappings are unsupported and are rejected rather than silently ignored.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tempfile::{Builder, TempDir};

use crate::{Error, GuestFile, Result, VmConfig};

const MIB: u64 = 1024 * 1024;
const MIN_IMAGE_BYTES: u64 = 64 * MIB;
const IMAGE_EXTRA_BYTES: u64 = 16 * MIB;
// ext4's default bytes-per-inode ratio. Including this in the size estimate
// prevents a tree of tiny files from producing an image with too few inodes.
const EXT4_BYTES_PER_INODE: u64 = 16 * 1024;
const CONNECT_RETRY: Duration = Duration::from_secs(30);
const CONNECT_POLL: Duration = Duration::from_millis(5);
const DEFAULT_SHARES: [&str; 3] = ["catnap", "catnap-mnt", "catnap-tools"];

/// How the host-side Unix socket proxy reaches the guest vsock port.
// Native VMM variants are compiled on disjoint host architectures.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum VsockTransport {
    /// Firecracker's Unix domain socket and `CONNECT PORT\n` handshake.
    Firecracker,
    /// Cloud Hypervisor's Firecracker-compatible userspace vsock UDS.
    CloudHypervisor,
    /// A host `AF_VSOCK` connection to QEMU's vhost-vsock device.
    Qemu,
    /// The wasm-kernel launcher's Firecracker-compatible UDS.
    WasmKernel,
}

/// Owns every resource that must remain alive until the VMM process exits.
///
/// Field order is intentional: stop and unlink the host proxy before removing
/// the temporary state directory and rootfs image.
pub(super) struct ProcessVm {
    _proxy: Proxy,
    _temp_dir: TempDir,
    backend: &'static str,
    state_dir: PathBuf,
    image_path: PathBuf,
    guest_cid: u32,
}

impl ProcessVm {
    /// Validates common restrictions, builds the rootfs image, and starts the
    /// host proxy. The returned value must be passed to [`Self::run`].
    pub(super) fn new(
        config: &VmConfig,
        backend: &'static str,
        transport: VsockTransport,
    ) -> Result<Self> {
        validate_config(config, backend)?;
        reject_nul("rootfs path", config.rootfs.as_os_str().as_bytes())?;
        let metadata = fs::metadata(&config.rootfs).map_err(|err| {
            backend_error(
                backend,
                format!(
                    "cannot access rootfs directory {}: {err}",
                    config.rootfs.display()
                ),
            )
        })?;
        if !metadata.is_dir() {
            return Err(backend_error(
                backend,
                format!("rootfs path {} is not a directory", config.rootfs.display()),
            ));
        }

        // Fail on malformed overlay paths before copying what may be a large
        // root filesystem.
        for file in &config.root_files {
            guest_relative_path(backend, &file.path)?;
        }

        let catnap_dir = config
            .shares
            .iter()
            .find(|share| share.tag == "catnap")
            .map(|share| share.host_dir.as_path());
        let temp_dir = match catnap_dir {
            Some(dir) => Builder::new()
                .prefix(".catnap-vm-")
                .tempdir_in(dir)
                .map_err(|err| {
                    backend_error(
                        backend,
                        format!(
                            "creating temporary VM directory under {} failed: {err}",
                            dir.display()
                        ),
                    )
                })?,
            None => Builder::new()
                .prefix(".catnap-vm-")
                .tempdir()
                .map_err(|err| Error::Call {
                    call: "tempfile::tempdir",
                    source: err,
                })?,
        };

        let image_path = temp_dir.path().join("rootfs.ext4");
        if let Err(error) = crate::image_cache::write_cached_image(
            backend,
            &config.rootfs,
            &image_path,
            &config.root_files,
        ) {
            eprintln!("{backend}: cached rootfs preparation failed ({error}); using uncached path");
            let _ = fs::remove_file(&image_path);
            let copied_root = temp_dir.path().join("rootfs");
            fs::create_dir(&copied_root).map_err(|err| Error::Call {
                call: "creating temporary rootfs directory",
                source: err,
            })?;
            copy_rootfs(backend, &config.rootfs, &copied_root)?;
            for file in &config.root_files {
                inject_guest_file(backend, &copied_root, file)?;
            }

            let (used_bytes, file_count) = measure_tree(backend, &copied_root)?;
            let image_bytes = image_size_bytes(backend, used_bytes, file_count)?;
            create_ext4_image(backend, &copied_root, &image_path, image_bytes)?;
        }

        let state_dir = temp_dir.path().join("state");
        fs::create_dir(&state_dir).map_err(|err| {
            backend_error(
                backend,
                format!(
                    "creating VM state directory {} failed: {err}",
                    state_dir.display()
                ),
            )
        })?;
        let guest_cid = guest_cid_from_pid(std::process::id());
        let listener = &config.vsock_listeners[0];
        let proxy = Proxy::start(
            backend,
            listener.host_socket.clone(),
            listener.port,
            transport,
            state_dir.clone(),
            guest_cid,
        )?;

        Ok(Self {
            _proxy: proxy,
            _temp_dir: temp_dir,
            backend,
            state_dir,
            image_path,
            guest_cid,
        })
    }

    pub(super) fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub(super) fn image_path(&self) -> &Path {
        &self.image_path
    }

    pub(super) fn guest_cid(&self) -> u32 {
        self.guest_cid
    }

    /// Spawns `command` and, on normal child exit, removes temporary resources
    /// and exits the shim with the child's status. This only returns setup
    /// errors; successful VM execution never returns to the caller. A wait
    /// error is logged and exits nonzero after killing/reaping the child.
    pub(super) fn run(self, mut command: Command, console_log: Option<&Path>) -> Result<()> {
        if let Some(path) = console_log {
            reject_nul("console log path", path.as_os_str().as_bytes())?;
            let output = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(path)
                .map_err(|err| {
                    backend_error(
                        self.backend,
                        format!("opening console log {} failed: {err}", path.display()),
                    )
                })?;
            let error_output = output.try_clone().map_err(|err| Error::Call {
                call: "cloning console log file descriptor",
                source: err,
            })?;
            command.stdout(Stdio::from(output));
            command.stderr(Stdio::from(error_output));
        } else {
            command.stdout(Stdio::inherit());
            command.stderr(Stdio::inherit());
        }

        let program = command.get_program().to_string_lossy().into_owned();
        reject_nul(
            "hypervisor executable path",
            command.get_program().as_bytes(),
        )?;
        let shim_pid = std::process::id();
        // SAFETY: the closure only calls async-signal-safe libc functions and
        // constructs an io::Error on failure. It runs after fork and before exec.
        unsafe {
            command.pre_exec(move || {
                if libc::setpgid(0, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                // Close the race where the shim dies between spawn and prctl.
                if libc::getppid() != shim_pid as libc::pid_t {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }

        let mut child = command.spawn().map_err(|err| {
            backend_error(
                self.backend,
                format!("spawning hypervisor executable {program:?} failed: {err}"),
            )
        })?;
        let status = match child.wait() {
            Ok(status) => status,
            Err(err) => {
                kill_and_wait(&mut child);
                eprintln!(
                    "{}: waiting for hypervisor process failed: {err}",
                    self.backend
                );
                drop(self);
                std::process::exit(1);
            }
        };

        let code = match status.code() {
            Some(code) => code,
            None => status.signal().map(|signal| 128 + signal).unwrap_or(1),
        };
        let code =
            match crate::image_cache::read_image_text(self.image_path(), "/run/catnap/exit-code") {
                Ok(Some(text)) => text.parse::<i32>().unwrap_or(code),
                _ => code,
            };
        // process::exit skips destructors, so explicitly release the proxy,
        // host socket, temporary rootfs, configuration, and disk image first.
        drop(self);
        std::process::exit(code);
    }
}

fn validate_config(config: &VmConfig, backend: &'static str) -> Result<()> {
    if config.gpu && backend != "wasm-kernel" {
        return Err(Error::Unsupported {
            backend,
            feature: "virtio-gpu (--gpu, libkrun only); pass a host GPU through with --gpu-device"
                .to_string(),
        });
    }
    if config.gpu_remote.is_some() && !matches!(backend, "firecracker" | "cloud-hypervisor") {
        return Err(Error::Unsupported {
            backend,
            feature: "GPU remoting (--gpu-remote); use firecracker or cloud-hypervisor".to_string(),
        });
    }
    if config.net.is_some()
        && !matches!(backend, "firecracker" | "qemu-riscv64" | "cloud-hypervisor")
    {
        return Err(Error::Unsupported {
            backend,
            feature: "a network interface (--net)".to_string(),
        });
    }
    if let Some(nic) = &config.net {
        reject_nul("TAP device", nic.tap.as_bytes())?;
        if nic.tap.contains(',') || nic.mac.contains(',') {
            return Err(backend_error(
                backend,
                "TAP device and MAC cannot contain commas".into(),
            ));
        }
    }
    if !config.ports.is_empty() {
        return Err(Error::Unsupported {
            backend,
            feature: "TCP port mappings: process backends boot without guest networking"
                .to_string(),
        });
    }
    if config.vsock_listeners.len() != 1 {
        return Err(Error::Unsupported {
            backend,
            feature: format!(
                "exactly one guest vsock listener is required, got {}",
                config.vsock_listeners.len()
            ),
        });
    }
    for share in &config.shares {
        if !DEFAULT_SHARES.contains(&share.tag.as_str()) {
            return Err(Error::Unsupported {
                backend,
                feature: format!(
                    "host directory share {:?}; only the default catnap, catnap-mnt, and catnap-tools shares are recognized",
                    share.tag
                ),
            });
        }
    }
    Ok(())
}

/// Checks that every device in `devices` (full `DDDD:BB:DD.F` addresses) can
/// be handed to a VMM with VFIO: the VFIO container exists, the device is bound
/// to a VFIO driver, and its IOMMU group node is present. Returns the sysfs
/// directory of each device.
pub(super) fn require_vfio_devices(
    backend: &'static str,
    devices: &[String],
) -> Result<Vec<PathBuf>> {
    if devices.is_empty() {
        return Ok(Vec::new());
    }
    require_device(
        backend,
        Path::new("/dev/vfio/vfio"),
        "VFIO device passthrough",
    )?;
    devices
        .iter()
        .map(|device| {
            check_vfio_device(
                backend,
                Path::new("/sys/bus/pci/devices"),
                Path::new("/dev/vfio"),
                device,
            )
        })
        .collect()
}

fn check_vfio_device(
    backend: &'static str,
    sysfs_devices: &Path,
    dev_vfio: &Path,
    device: &str,
) -> Result<PathBuf> {
    let unsupported = |feature: String| Error::Unsupported { backend, feature };
    let dir = sysfs_devices.join(device);
    if !dir.is_dir() {
        return Err(unsupported(format!(
            "PCI device {device}: not present on this host (check lspci -D)"
        )));
    }
    let driver = fs::read_link(dir.join("driver"))
        .ok()
        .and_then(|link| link.file_name().map(|n| n.to_string_lossy().into_owned()));
    match driver.as_deref() {
        Some(name) if name.contains("vfio") => {}
        other => {
            return Err(unsupported(format!(
                "PCI device {device}: bound to {}, not vfio-pci; unbind it from the host driver and bind it to vfio-pci first (see docs/gpu.md)",
                other.map_or_else(|| "no driver".to_string(), |n| format!("driver {n}"))
            )));
        }
    }
    let group = fs::read_link(dir.join("iommu_group"))
        .ok()
        .and_then(|link| link.file_name().map(|n| n.to_owned()))
        .ok_or_else(|| {
            unsupported(format!(
                "PCI device {device}: no IOMMU group; enable the IOMMU (intel_iommu=on or amd_iommu=on)"
            ))
        })?;
    let node = dev_vfio.join(&group);
    if !node.exists() {
        return Err(unsupported(format!(
            "PCI device {device}: {} is missing",
            node.display()
        )));
    }
    Ok(dir)
}

/// Resolves a VMM executable, honoring a path override or searching `PATH` for
/// a bare executable name.
pub(super) fn resolve_executable(
    backend: &'static str,
    env_name: &'static str,
    default: &'static str,
) -> Result<PathBuf> {
    let requested = std::env::var_os(env_name).unwrap_or_else(|| OsString::from(default));
    if requested.is_empty() {
        return Err(backend_error(
            backend,
            format!("{env_name} names an empty executable path"),
        ));
    }
    reject_nul("hypervisor executable path", requested.as_bytes())?;
    let requested = PathBuf::from(requested);
    if requested.is_absolute() || requested.as_os_str().as_bytes().contains(&b'/') {
        require_executable(backend, env_name, &requested)?;
        return Ok(requested);
    }

    let path = std::env::var_os("PATH").unwrap_or_default();
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(&requested);
        if is_executable(&candidate) {
            return Ok(candidate);
        }
    }
    Err(backend_error(
        backend,
        format!(
            "hypervisor executable {:?} was not found or is not executable in PATH; set {env_name} to its path",
            requested
        ),
    ))
}

/// Gets a kernel override or the architecture-specific kernel beside the shim.
pub(super) fn kernel_path(
    backend: &'static str,
    env_name: &'static str,
    architecture: &str,
) -> Result<PathBuf> {
    if let Some(path) = std::env::var_os(env_name) {
        if path.is_empty() {
            return Err(backend_error(
                backend,
                format!("{env_name} names an empty kernel path"),
            ));
        }
        reject_nul("kernel path", path.as_bytes())?;
        return Ok(PathBuf::from(path));
    }
    let executable = std::env::current_exe().map_err(|err| Error::Call {
        call: "std::env::current_exe",
        source: err,
    })?;
    let directory = executable.parent().ok_or_else(|| {
        backend_error(
            backend,
            format!(
                "cannot locate the directory containing {}",
                executable.display()
            ),
        )
    })?;
    Ok(directory.join("kernels").join(architecture).join("vmlinux"))
}

pub(super) fn require_file(
    backend: &'static str,
    description: &'static str,
    path: &Path,
) -> Result<()> {
    reject_nul(description, path.as_os_str().as_bytes())?;
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => Err(backend_error(
            backend,
            format!("{description} {} is not a regular file", path.display()),
        )),
        Err(err) => Err(backend_error(
            backend,
            format!("cannot access {description} {}: {err}", path.display()),
        )),
    }
}

/// Opens a host device read/write to produce a clear setup error before doing
/// expensive rootfs preparation or spawning the VMM.
pub(super) fn require_device(
    backend: &'static str,
    path: &Path,
    purpose: &'static str,
) -> Result<()> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map(drop)
        .map_err(|err| {
            backend_error(
                backend,
                format!(
                    "{purpose} requires read/write access to {}: {err}; check the host kernel modules and device permissions",
                    path.display()
                ),
            )
        })
}

/// Builds the common Linux kernel command line used by Firecracker and QEMU.
pub(super) fn boot_args(backend: &'static str, init: &str) -> Result<String> {
    validate_init(backend, init)?;
    Ok(format!(
        "console=ttyS0 reboot=k panic=-1 quiet root=/dev/vda rw rootfstype=ext4 init={init}"
    ))
}

pub(super) fn validate_init(backend: &'static str, init: &str) -> Result<()> {
    if init.is_empty() || !init.starts_with('/') {
        return Err(backend_error(
            backend,
            format!("guest init path {init:?} must be a non-empty absolute path"),
        ));
    }
    if init.as_bytes().contains(&0) {
        return Err(Error::Nul {
            what: "guest init path",
        });
    }
    if init.chars().any(char::is_whitespace) {
        return Err(backend_error(
            backend,
            format!(
                "guest init path {init:?} contains whitespace and cannot be one kernel command-line argument"
            ),
        ));
    }
    Ok(())
}

pub(super) fn reject_nul(what: &'static str, bytes: &[u8]) -> Result<()> {
    if bytes.contains(&0) {
        Err(Error::Nul { what })
    } else {
        Ok(())
    }
}

pub(super) fn backend_error(backend: &'static str, message: String) -> Error {
    Error::Backend { backend, message }
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

fn require_executable(backend: &'static str, env_name: &'static str, path: &Path) -> Result<()> {
    if is_executable(path) {
        Ok(())
    } else {
        Err(backend_error(
            backend,
            format!(
                "hypervisor executable {} does not exist, is not a regular file, or is not executable; set {env_name} correctly",
                path.display()
            ),
        ))
    }
}

fn copy_rootfs(backend: &'static str, source: &Path, destination: &Path) -> Result<()> {
    let mut command = Command::new("cp");
    command
        .arg("-a")
        .arg("--reflink=auto")
        .arg(source.join("."))
        .arg(destination);
    run_setup_command(backend, command, "copying root filesystem")
}

fn create_ext4_image(backend: &'static str, root: &Path, image: &Path, size: u64) -> Result<()> {
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(image)
        .map_err(|err| {
            backend_error(
                backend,
                format!(
                    "creating sparse rootfs image {} failed: {err}",
                    image.display()
                ),
            )
        })?;
    file.set_len(size).map_err(|err| {
        backend_error(
            backend,
            format!(
                "sizing sparse rootfs image {} to {size} bytes failed: {err}",
                image.display()
            ),
        )
    })?;
    drop(file);

    let mut command = Command::new("mkfs.ext4");
    command.arg("-F").arg("-q").arg("-d").arg(root).arg(image);
    run_setup_command(backend, command, "creating ext4 root filesystem")
}

fn run_setup_command(
    backend: &'static str,
    mut command: Command,
    action: &'static str,
) -> Result<()> {
    let description = format!("{command:?}");
    let output = command.output().map_err(|err| {
        backend_error(
            backend,
            format!("{action}: could not run {description}: {err}"),
        )
    })?;
    if output.status.success() {
        return Ok(());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(backend_error(
        backend,
        format!(
            "{action}: {description} exited with {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            stdout.trim_end(),
            stderr.trim_end()
        ),
    ))
}

/// Returns a lexical guest-relative path, rejecting paths that could escape the
/// temporary rootfs or address its root instead of a file.
fn guest_relative_path(backend: &'static str, path: &str) -> Result<PathBuf> {
    reject_nul("guest file path", path.as_bytes())?;
    if path.is_empty() {
        return Err(backend_error(
            backend,
            "guest file path is empty".to_string(),
        ));
    }
    let path = Path::new(path);
    if path.is_absolute() {
        return Err(backend_error(
            backend,
            format!("guest file path {} must be relative", path.display()),
        ));
    }
    let mut has_file = false;
    for component in path.components() {
        match component {
            Component::Normal(_) => has_file = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(backend_error(
                    backend,
                    format!(
                        "guest file path {} contains an absolute or parent component",
                        path.display()
                    ),
                ));
            }
        }
    }
    if !has_file {
        return Err(backend_error(
            backend,
            format!("guest file path {} does not name a file", path.display()),
        ));
    }
    Ok(path.to_path_buf())
}

fn inject_guest_file(backend: &'static str, root: &Path, file: &GuestFile) -> Result<()> {
    let relative = guest_relative_path(backend, &file.path)?;
    let components: Vec<_> = relative
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    let mut current = root.to_path_buf();
    for parent in &components[..components.len() - 1] {
        current.push(parent);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(backend_error(
                    backend,
                    format!(
                        "cannot inject {}: parent {} is not a real directory in the rootfs copy",
                        file.path,
                        current.display()
                    ),
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(|err| {
                    backend_error(
                        backend,
                        format!(
                            "creating parent directory {} for guest file {} failed: {err}",
                            current.display(),
                            file.path
                        ),
                    )
                })?;
            }
            Err(err) => {
                return Err(backend_error(
                    backend,
                    format!("inspecting {} failed: {err}", current.display()),
                ));
            }
        }
    }
    current.push(components[components.len() - 1]);
    match fs::symlink_metadata(&current) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(backend_error(
                backend,
                format!(
                    "cannot inject {}: destination {} is not a regular file",
                    file.path,
                    current.display()
                ),
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(backend_error(
                backend,
                format!("inspecting {} failed: {err}", current.display()),
            ));
        }
    }

    // O_NOFOLLOW protects against a copied symlink at the final component. The
    // parent checks above similarly avoid writing through a rootfs symlink to a
    // host path outside the temporary copy.
    let mut output = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(file.mode & 0o7777)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&current)
        .map_err(|err| {
            backend_error(
                backend,
                format!("creating guest file {} failed: {err}", current.display()),
            )
        })?;
    output.write_all(file.data).map_err(|err| {
        backend_error(
            backend,
            format!("writing guest file {} failed: {err}", current.display()),
        )
    })?;
    output
        .set_permissions(fs::Permissions::from_mode(file.mode & 0o7777))
        .map_err(|err| {
            backend_error(
                backend,
                format!(
                    "setting mode on guest file {} failed: {err}",
                    current.display()
                ),
            )
        })
}

/// Computes logical file bytes and inode count without following symlinks.
fn measure_tree(backend: &'static str, root: &Path) -> Result<(u64, u64)> {
    let mut pending = vec![root.to_path_buf()];
    let mut used_bytes = 0_u64;
    let mut file_count = 0_u64;
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path).map_err(|err| {
            backend_error(
                backend,
                format!("measuring rootfs entry {} failed: {err}", path.display()),
            )
        })?;
        file_count = file_count.checked_add(1).ok_or_else(|| {
            backend_error(backend, "rootfs file count overflowed u64".to_string())
        })?;
        if metadata.is_file() {
            used_bytes = used_bytes.checked_add(metadata.len()).ok_or_else(|| {
                backend_error(backend, "rootfs byte count overflowed u64".to_string())
            })?;
        }
        if metadata.is_dir() {
            let entries = fs::read_dir(&path).map_err(|err| {
                backend_error(
                    backend,
                    format!("reading rootfs directory {} failed: {err}", path.display()),
                )
            })?;
            for entry in entries {
                let entry = entry.map_err(|err| Error::Call {
                    call: "reading temporary rootfs directory entry",
                    source: err,
                })?;
                pending.push(entry.path());
            }
        }
    }
    Ok((used_bytes, file_count))
}

/// Sizes the sparse image with 25% headroom and fixed filesystem overhead.
/// Inode allowance is included for every directory entry, not just regular
/// files. All intermediate arithmetic is wide and the final conversion is
/// checked, so malicious or corrupt metadata cannot wrap to a tiny image.
fn image_size_bytes(backend: &'static str, used_bytes: u64, file_count: u64) -> Result<u64> {
    let overflow = || {
        backend_error(
            backend,
            "rootfs is too large to size an ext4 image".to_string(),
        )
    };
    let used = (used_bytes as u128)
        .checked_add(
            (file_count as u128)
                .checked_mul(EXT4_BYTES_PER_INODE as u128)
                .ok_or_else(overflow)?,
        )
        .ok_or_else(overflow)?;
    let headroom = used.checked_add(3).ok_or_else(overflow)? / 4;
    let required = used
        .checked_add(headroom)
        .and_then(|bytes| bytes.checked_add(IMAGE_EXTRA_BYTES as u128))
        .ok_or_else(overflow)?;
    let rounded =
        required.checked_add(MIB as u128 - 1).ok_or_else(overflow)? / MIB as u128 * MIB as u128;
    let size = rounded.max(MIN_IMAGE_BYTES as u128);
    u64::try_from(size).map_err(|_| overflow())
}

fn guest_cid_from_pid(pid: u32) -> u32 {
    // Linux assigns 0, 1, and 2 special meanings in AF_VSOCK. PIDs normally
    // start at 1 anyway, but max also makes this helper total for tests.
    pid.max(3)
}

struct Proxy {
    host_socket: PathBuf,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl Proxy {
    fn start(
        backend: &'static str,
        host_socket: PathBuf,
        port: u32,
        transport: VsockTransport,
        state_dir: PathBuf,
        guest_cid: u32,
    ) -> Result<Self> {
        reject_nul("vsock host socket path", host_socket.as_os_str().as_bytes())?;
        let listener = UnixListener::bind(&host_socket).map_err(|err| {
            backend_error(
                backend,
                format!(
                    "binding host vsock proxy socket {} failed: {err}",
                    host_socket.display()
                ),
            )
        })?;
        if let Err(err) = listener.set_nonblocking(true) {
            let _ = fs::remove_file(&host_socket);
            return Err(backend_error(
                backend,
                format!(
                    "configuring host vsock proxy socket {} failed: {err}",
                    host_socket.display()
                ),
            ));
        }
        let target = match transport {
            VsockTransport::Firecracker
            | VsockTransport::CloudHypervisor
            | VsockTransport::WasmKernel => {
                let socket_name = match transport {
                    VsockTransport::Firecracker => "firecracker.vsock",
                    VsockTransport::CloudHypervisor => "cloud-hypervisor.vsock",
                    VsockTransport::WasmKernel => "wasm-kernel.vsock",
                    VsockTransport::Qemu => unreachable!(),
                };
                RemoteTarget::Firecracker {
                    uds_path: state_dir.join(socket_name),
                    port,
                }
            }
            VsockTransport::Qemu => RemoteTarget::Qemu {
                cid: guest_cid,
                port,
            },
        };
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let accept_thread = thread::Builder::new()
            .name(format!("{backend}-vsock-accept"))
            .spawn(move || accept_loop(backend, listener, target, thread_stop))
            .map_err(|err| {
                let _ = fs::remove_file(&host_socket);
                backend_error(
                    backend,
                    format!("starting host vsock proxy thread failed: {err}"),
                )
            })?;
        Ok(Self {
            host_socket,
            stop,
            accept_thread: Some(accept_thread),
        })
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.accept_thread.take() {
            let _ = thread.join();
        }
        match fs::remove_file(&self.host_socket) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {}
        }
    }
}

#[derive(Clone)]
enum RemoteTarget {
    Firecracker { uds_path: PathBuf, port: u32 },
    Qemu { cid: u32, port: u32 },
}

fn accept_loop(
    backend: &'static str,
    listener: UnixListener,
    target: RemoteTarget,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((client, _)) => {
                if stop.load(Ordering::Acquire) {
                    let _ = client.shutdown(Shutdown::Both);
                    break;
                }
                let target = target.clone();
                let stop = Arc::clone(&stop);
                if let Err(err) = thread::Builder::new()
                    .name(format!("{backend}-vsock-client"))
                    .spawn(move || serve_client(backend, client, target, stop))
                {
                    eprintln!("{backend}: starting vsock client proxy failed: {err}");
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => {
                if !stop.load(Ordering::Acquire) {
                    eprintln!("{backend}: accepting host vsock connection failed: {err}");
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }
}

fn serve_client(
    backend: &'static str,
    client: UnixStream,
    target: RemoteTarget,
    stop: Arc<AtomicBool>,
) {
    match connect_remote(&target, &stop) {
        Ok(remote) => relay(client, remote),
        Err(err) => {
            if !stop.load(Ordering::Acquire) {
                eprintln!(
                    "{backend}: connecting guest vsock port {} failed after {:?}: {err}",
                    target.port(),
                    CONNECT_RETRY
                );
            }
            let _ = client.shutdown(Shutdown::Both);
        }
    }
}

impl RemoteTarget {
    fn port(&self) -> u32 {
        match self {
            Self::Firecracker { port, .. } | Self::Qemu { port, .. } => *port,
        }
    }
}

fn connect_remote(target: &RemoteTarget, stop: &AtomicBool) -> io::Result<RemoteStream> {
    let started = Instant::now();
    loop {
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "VM process is shutting down",
            ));
        }
        let error = match connect_remote_once(target) {
            Ok(remote) => return Ok(remote),
            Err(err) => err,
        };
        let elapsed = started.elapsed();
        if elapsed >= CONNECT_RETRY {
            return Err(error);
        }
        thread::sleep(CONNECT_POLL.min(CONNECT_RETRY - elapsed));
    }
}

fn connect_remote_once(target: &RemoteTarget) -> io::Result<RemoteStream> {
    match target {
        RemoteTarget::Firecracker { uds_path, port } => {
            let mut stream = UnixStream::connect(uds_path)?;
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            stream.set_write_timeout(Some(Duration::from_secs(2)))?;
            stream.write_all(format!("CONNECT {port}\n").as_bytes())?;
            let response = read_firecracker_response(&mut stream)?;
            validate_firecracker_response(&response)?;
            stream.set_read_timeout(None)?;
            stream.set_write_timeout(None)?;
            Ok(RemoteStream::Firecracker(stream))
        }
        RemoteTarget::Qemu { cid, port } => {
            VsockStream::connect(*cid, *port).map(RemoteStream::Qemu)
        }
    }
}

/// Reads exactly through the handshake newline. Reading with a buffered reader
/// could consume guest payload bytes and later lose them when that reader is
/// dropped, so one-byte reads here are intentional.
fn read_firecracker_response(stream: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut response = Vec::with_capacity(16);
    loop {
        let mut byte = [0_u8; 1];
        match stream.read(&mut byte) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Firecracker closed the vsock connection before its OK response",
                ));
            }
            Ok(_) => {
                response.push(byte[0]);
                if byte[0] == b'\n' {
                    return Ok(response);
                }
                if response.len() > 64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Firecracker vsock response exceeds 64 bytes",
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
}

fn validate_firecracker_response(response: &[u8]) -> io::Result<()> {
    let valid = response
        .strip_prefix(b"OK ")
        .and_then(|rest| rest.strip_suffix(b"\n"))
        .is_some_and(|port| {
            !port.is_empty()
                && port.iter().all(u8::is_ascii_digit)
                && std::str::from_utf8(port)
                    .ok()
                    .and_then(|port| port.parse::<u32>().ok())
                    .is_some()
        });
    if valid {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid Firecracker vsock response {:?}; expected OK <port>\\n",
                String::from_utf8_lossy(response)
            ),
        ))
    }
}

enum RemoteStream {
    Firecracker(UnixStream),
    Qemu(VsockStream),
}

impl RemoteStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        match self {
            Self::Firecracker(stream) => stream.try_clone().map(Self::Firecracker),
            Self::Qemu(stream) => stream.try_clone_stream().map(Self::Qemu),
        }
    }
}

impl Read for RemoteStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Firecracker(stream) => stream.read(buffer),
            Self::Qemu(stream) => stream.read(buffer),
        }
    }
}

impl Write for RemoteStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Firecracker(stream) => stream.write(buffer),
            Self::Qemu(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Firecracker(stream) => stream.flush(),
            Self::Qemu(stream) => stream.flush(),
        }
    }
}

trait ShutdownStream {
    fn shutdown_stream(&self, how: Shutdown) -> io::Result<()>;
}

impl ShutdownStream for UnixStream {
    fn shutdown_stream(&self, how: Shutdown) -> io::Result<()> {
        self.shutdown(how)
    }
}

impl ShutdownStream for RemoteStream {
    fn shutdown_stream(&self, how: Shutdown) -> io::Result<()> {
        match self {
            Self::Firecracker(stream) => stream.shutdown(how),
            Self::Qemu(stream) => stream.shutdown_stream(how),
        }
    }
}

fn relay(client: UnixStream, remote: RemoteStream) {
    let client_reader = match client.try_clone() {
        Ok(reader) => reader,
        Err(_) => return,
    };
    let remote_reader = match remote.try_clone_stream() {
        Ok(reader) => reader,
        Err(_) => return,
    };
    let upload = match thread::Builder::new()
        .name("catnap-vsock-upload".to_string())
        .spawn(move || copy_half(client_reader, remote))
    {
        Ok(thread) => thread,
        Err(_) => return,
    };
    copy_half(remote_reader, client);
    let _ = upload.join();
}

/// Copies until EOF or error in one direction, then half-closes both sockets.
/// The opposite copy can still drain buffered data before it too reaches EOF.
fn copy_half<S, D>(mut source: S, mut destination: D)
where
    S: Read + ShutdownStream,
    D: Write + ShutdownStream,
{
    let _ = io::copy(&mut source, &mut destination);
    let _ = source.shutdown_stream(Shutdown::Read);
    let _ = destination.shutdown_stream(Shutdown::Write);
}

struct VsockStream {
    fd: OwnedFd,
}

impl VsockStream {
    fn connect(cid: u32, port: u32) -> io::Result<Self> {
        // SAFETY: socket has no pointer arguments and returns a new owned fd.
        let raw = unsafe {
            libc::socket(
                libc::AF_VSOCK,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if raw == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw was just returned by socket and is uniquely owned here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let address = vsock_address(cid, port);
        // SAFETY: address points to a fully initialized sockaddr_vm for the
        // duration of connect, and its length is exact.
        let result = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&raw const address).cast::<libc::sockaddr>(),
                size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if result == 0 {
            return blocking_vsock(fd);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINPROGRESS)
            && error.kind() != io::ErrorKind::WouldBlock
        {
            return Err(error);
        }

        let mut poll_fd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // A short poll keeps each attempt bounded so the outer retry loop's
        // approximately 30-second deadline remains meaningful.
        // SAFETY: poll_fd points to one initialized pollfd for this call.
        let ready = unsafe { libc::poll(&raw mut poll_fd, 1, CONNECT_POLL.as_millis() as i32) };
        if ready == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "AF_VSOCK connection attempt timed out",
            ));
        }
        if ready == -1 {
            return Err(io::Error::last_os_error());
        }
        let mut socket_error: libc::c_int = 0;
        let mut length = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: socket_error and length are valid writable output pointers.
        let result = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut socket_error).cast(),
                &raw mut length,
            )
        };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        if socket_error != 0 {
            return Err(io::Error::from_raw_os_error(socket_error));
        }
        blocking_vsock(fd)
    }

    fn try_clone_stream(&self) -> io::Result<Self> {
        self.fd.try_clone().map(|fd| Self { fd })
    }
}

fn blocking_vsock(fd: OwnedFd) -> io::Result<VsockStream> {
    // SAFETY: fcntl operates on the live socket and has no pointer arguments.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: see above; only clears O_NONBLOCK on this new connection.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(VsockStream { fd })
}

fn vsock_address(cid: u32, port: u32) -> libc::sockaddr_vm {
    libc::sockaddr_vm {
        svm_family: libc::AF_VSOCK as libc::sa_family_t,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: cid,
        svm_zero: [0; 4],
    }
}

impl Read for VsockStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        // SAFETY: buffer is writable for buffer.len() bytes and fd is live.
        let result = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if result == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result as usize)
        }
    }
}

impl Write for VsockStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        // SAFETY: buffer is readable for buffer.len() bytes and fd is live.
        let result =
            unsafe { libc::write(self.fd.as_raw_fd(), buffer.as_ptr().cast(), buffer.len()) };
        if result == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result as usize)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ShutdownStream for VsockStream {
    fn shutdown_stream(&self, how: Shutdown) -> io::Result<()> {
        let how = match how {
            Shutdown::Read => libc::SHUT_RD,
            Shutdown::Write => libc::SHUT_WR,
            Shutdown::Both => libc::SHUT_RDWR,
        };
        // SAFETY: shutdown has no pointers and fd remains live.
        if unsafe { libc::shutdown(self.fd.as_raw_fd(), how) } == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

fn kill_and_wait(child: &mut Child) {
    if let Ok(pid) = i32::try_from(child.id()) {
        // The child called setpgid(0, 0) before exec. Kill the group first so a
        // failed wait cannot leave a VMM helper behind either.
        // SAFETY: kill has no pointers; a negative pid addresses the group.
        unsafe { libc::kill(-pid, libc::SIGKILL) };
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStringExt;

    use crate::{Share, VsockListener};

    const BACKEND: &str = "test-process";

    fn config() -> VmConfig {
        VmConfig {
            cpus: 1,
            memory_mib: 128,
            rootfs: PathBuf::from("/unused"),
            root_files: Vec::new(),
            shares: Vec::new(),
            vsock_listeners: vec![VsockListener {
                port: 1024,
                host_socket: PathBuf::from("agent.sock"),
            }],
            ports: Vec::new(),
            console_log: None,
            init: "/catnap-agent".to_string(),
            log_level: 0,
            gpu: false,
            vfio_devices: Vec::new(),
            gpu_remote: None,
            net: None,
        }
    }

    #[test]
    fn virtio_gpu_is_rejected_by_process_backends() {
        let mut config = config();
        config.gpu = true;
        assert!(matches!(
            validate_config(&config, BACKEND),
            Err(Error::Unsupported { .. })
        ));
    }

    #[test]
    fn vfio_checks_driver_and_iommu_group() {
        let root = tempfile::tempdir().unwrap();
        let sys = root.path().join("sys");
        let dev = root.path().join("dev");
        let drivers = root.path().join("drivers");
        let groups = root.path().join("groups");
        for dir in [
            &sys,
            &dev,
            &drivers.join("vfio-pci"),
            &drivers.join("nvidia"),
            &groups.join("42"),
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        let gpu = sys.join("0000:01:00.0");
        fs::create_dir(&gpu).unwrap();

        let missing = check_vfio_device(BACKEND, &sys, &dev, "0000:02:00.0").unwrap_err();
        assert!(missing.to_string().contains("not present"), "{missing}");

        std::os::unix::fs::symlink(drivers.join("nvidia"), gpu.join("driver")).unwrap();
        let host_driver = check_vfio_device(BACKEND, &sys, &dev, "0000:01:00.0").unwrap_err();
        assert!(
            host_driver.to_string().contains("driver nvidia"),
            "{host_driver}"
        );

        fs::remove_file(gpu.join("driver")).unwrap();
        std::os::unix::fs::symlink(drivers.join("vfio-pci"), gpu.join("driver")).unwrap();
        let no_group = check_vfio_device(BACKEND, &sys, &dev, "0000:01:00.0").unwrap_err();
        assert!(no_group.to_string().contains("IOMMU"), "{no_group}");

        std::os::unix::fs::symlink(groups.join("42"), gpu.join("iommu_group")).unwrap();
        assert!(check_vfio_device(BACKEND, &sys, &dev, "0000:01:00.0").is_err());
        fs::write(dev.join("42"), b"").unwrap();
        assert_eq!(
            check_vfio_device(BACKEND, &sys, &dev, "0000:01:00.0").unwrap(),
            gpu
        );
    }

    #[test]
    fn guest_paths_are_safe_and_relative() {
        assert_eq!(
            guest_relative_path(BACKEND, "catnap-agent").unwrap(),
            PathBuf::from("catnap-agent")
        );
        assert_eq!(
            guest_relative_path(BACKEND, "run/catnap/./spec.json").unwrap(),
            PathBuf::from("run/catnap/./spec.json")
        );
        for path in ["", ".", "./", "/etc/passwd", "../escape", "a/../../escape"] {
            assert!(
                guest_relative_path(BACKEND, path).is_err(),
                "accepted unsafe path {path:?}"
            );
        }
        assert!(matches!(
            guest_relative_path(BACKEND, "bad\0path"),
            Err(Error::Nul {
                what: "guest file path"
            })
        ));
    }

    #[test]
    fn injection_creates_parents_data_and_mode() {
        let temp = tempfile::tempdir().unwrap();
        let file = GuestFile {
            path: "run/catnap/spec.json".to_string(),
            data: br#"{"name":"test"}"#,
            mode: 0o100640,
        };
        inject_guest_file(BACKEND, temp.path(), &file).unwrap();
        let path = temp.path().join("run/catnap/spec.json");
        assert_eq!(fs::read(&path).unwrap(), file.data);
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o7777,
            0o640
        );
    }

    #[test]
    fn injection_overwrites_regular_file_but_not_symlink() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("catnap-agent");
        fs::write(&path, b"old").unwrap();
        let file = GuestFile {
            path: "catnap-agent".to_string(),
            data: b"new",
            mode: 0o100755,
        };
        inject_guest_file(BACKEND, temp.path(), &file).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o755
        );

        let outside = temp.path().join("outside");
        fs::write(&outside, b"unchanged").unwrap();
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&outside, &path).unwrap();
        assert!(inject_guest_file(BACKEND, temp.path(), &file).is_err());
        assert_eq!(fs::read(outside).unwrap(), b"unchanged");
    }

    #[test]
    fn injection_rejects_symlink_parent() {
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), temp.path().join("run")).unwrap();
        let file = GuestFile {
            path: "run/spec.json".to_string(),
            data: b"do not escape",
            mode: 0o100644,
        };
        assert!(inject_guest_file(BACKEND, temp.path(), &file).is_err());
        assert!(!outside.path().join("spec.json").exists());
    }

    #[test]
    fn image_has_minimum_size_headroom_and_mib_rounding() {
        assert_eq!(image_size_bytes(BACKEND, 0, 0).unwrap(), 64 * MIB);
        assert_eq!(image_size_bytes(BACKEND, 48 * MIB, 0).unwrap(), 76 * MIB);
        assert_eq!(
            image_size_bytes(BACKEND, 48 * MIB + 1, 0).unwrap(),
            77 * MIB
        );
        assert_eq!(image_size_bytes(BACKEND, 64 * MIB, 0).unwrap(), 96 * MIB);
    }

    #[test]
    fn image_size_accounts_for_inode_only_trees() {
        assert_eq!(image_size_bytes(BACKEND, 0, 4096).unwrap(), 96 * MIB);
        assert!(image_size_bytes(BACKEND, 0, 32_768).unwrap() > 64 * MIB);
    }

    #[test]
    fn image_size_overflow_is_an_error_not_a_wrap() {
        assert!(image_size_bytes(BACKEND, u64::MAX, 0).is_err());
        assert!(image_size_bytes(BACKEND, 0, u64::MAX).is_err());
        assert!(image_size_bytes(BACKEND, u64::MAX, u64::MAX).is_err());
    }

    #[test]
    fn ext4_builder_preserves_root_and_injected_files() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let copied = temp.path().join("copied");
        fs::create_dir_all(source.join("etc")).unwrap();
        fs::create_dir(&copied).unwrap();
        fs::write(source.join("etc/base"), b"from the rootfs").unwrap();
        fs::write(source.join("catnap-agent"), b"old agent").unwrap();
        copy_rootfs(BACKEND, &source, &copied).unwrap();
        inject_guest_file(
            BACKEND,
            &copied,
            &GuestFile {
                path: "catnap-agent".to_string(),
                data: b"new agent",
                mode: 0o100755,
            },
        )
        .unwrap();
        inject_guest_file(
            BACKEND,
            &copied,
            &GuestFile {
                path: "run/catnap/spec.json".to_string(),
                data: br#"{"name":"image-test"}"#,
                mode: 0o100444,
            },
        )
        .unwrap();

        let (used, files) = measure_tree(BACKEND, &copied).unwrap();
        let image = temp.path().join("rootfs.ext4");
        let size = image_size_bytes(BACKEND, used, files).unwrap();
        create_ext4_image(BACKEND, &copied, &image, size).unwrap();

        let spec = Command::new("debugfs")
            .arg("-R")
            .arg("cat /run/catnap/spec.json")
            .arg(&image)
            .output()
            .unwrap();
        assert!(
            spec.status.success(),
            "debugfs failed: {}",
            String::from_utf8_lossy(&spec.stderr)
        );
        assert_eq!(spec.stdout, br#"{"name":"image-test"}"#);
        let base = Command::new("debugfs")
            .arg("-R")
            .arg("cat /etc/base")
            .arg(&image)
            .output()
            .unwrap();
        assert!(base.status.success());
        assert_eq!(base.stdout, b"from the rootfs");
        let check = Command::new("e2fsck")
            .arg("-fn")
            .arg(&image)
            .status()
            .unwrap();
        assert!(check.success());
    }

    #[test]
    fn measure_tree_counts_entries_without_following_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir(temp.path().join("nested")).unwrap();
        fs::write(temp.path().join("nested/file"), vec![7_u8; 123]).unwrap();
        std::os::unix::fs::symlink("nested/file", temp.path().join("link")).unwrap();
        let (bytes, entries) = measure_tree(BACKEND, temp.path()).unwrap();
        assert_eq!(bytes, 123);
        assert_eq!(entries, 4); // root, nested, file, and symlink
    }

    #[test]
    fn validation_rejects_ports_bad_listeners_and_unknown_shares() {
        let mut value = config();
        value.ports.push("8080:80".to_string());
        assert!(matches!(
            validate_config(&value, BACKEND),
            Err(Error::Unsupported {
                backend: BACKEND,
                ..
            })
        ));

        let mut value = config();
        value.vsock_listeners.clear();
        assert!(validate_config(&value, BACKEND).is_err());
        value.vsock_listeners.push(VsockListener {
            port: 1025,
            host_socket: PathBuf::from("other.sock"),
        });
        value.vsock_listeners.push(VsockListener {
            port: 1026,
            host_socket: PathBuf::from("third.sock"),
        });
        assert!(validate_config(&value, BACKEND).is_err());

        let mut value = config();
        value.shares.push(Share {
            tag: "unknown".to_string(),
            host_dir: PathBuf::from("/tmp"),
            read_only: true,
        });
        assert!(matches!(
            validate_config(&value, BACKEND),
            Err(Error::Unsupported { .. })
        ));
    }

    #[test]
    fn validation_accepts_all_default_shares() {
        let mut value = config();
        for tag in DEFAULT_SHARES {
            value.shares.push(Share {
                tag: tag.to_string(),
                host_dir: PathBuf::from("/tmp"),
                read_only: true,
            });
        }
        validate_config(&value, BACKEND).unwrap();
    }

    #[test]
    fn common_boot_arguments_honor_and_validate_init() {
        assert_eq!(
            boot_args(BACKEND, "/custom-init").unwrap(),
            "console=ttyS0 reboot=k panic=-1 quiet root=/dev/vda rw rootfstype=ext4 init=/custom-init"
        );
        for init in ["", "catnap-agent", "/bad init", "/bad\ninit"] {
            assert!(boot_args(BACKEND, init).is_err());
        }
        assert!(matches!(
            boot_args(BACKEND, "/bad\0init"),
            Err(Error::Nul {
                what: "guest init path"
            })
        ));
    }

    #[test]
    fn cids_come_from_pid_and_avoid_reserved_values() {
        assert_eq!(guest_cid_from_pid(0), 3);
        assert_eq!(guest_cid_from_pid(2), 3);
        assert_eq!(guest_cid_from_pid(3), 3);
        assert_eq!(guest_cid_from_pid(42), 42);
        assert_eq!(guest_cid_from_pid(u32::MAX), u32::MAX);
    }

    #[test]
    fn firecracker_handshake_validation_is_strict() {
        assert!(validate_firecracker_response(b"OK 1073741824\n").is_ok());
        assert!(validate_firecracker_response(b"OK 0\n").is_ok());
        for response in [
            &b"OK 1024"[..],
            &b"OK\n"[..],
            &b"OK \n"[..],
            &b"ERROR no listener\n"[..],
            &b"OK nope\n"[..],
            &b"OK 1024\r\n"[..],
            &b"OK 1024\ngarbage"[..],
            &b"payloadOK 1024\n"[..],
        ] {
            assert!(
                validate_firecracker_response(response).is_err(),
                "accepted {:?}",
                String::from_utf8_lossy(response)
            );
        }
    }

    #[test]
    fn qemu_sockaddr_contains_guest_cid_and_port() {
        let address = vsock_address(1234, 1024);
        assert_eq!(address.svm_family, libc::AF_VSOCK as libc::sa_family_t);
        assert_eq!(address.svm_reserved1, 0);
        assert_eq!(address.svm_cid, 1234);
        assert_eq!(address.svm_port, 1024);
        assert_eq!(address.svm_zero, [0; 4]);
    }

    #[test]
    fn nul_rejection_preserves_the_error_kind() {
        reject_nul("test path", b"valid").unwrap();
        assert!(matches!(
            reject_nul("test path", b"bad\0path"),
            Err(Error::Nul { what: "test path" })
        ));
        assert_eq!(
            OsString::from_vec(b"valid".to_vec()),
            OsString::from("valid")
        );
    }

    #[test]
    fn os_str_import_is_used_for_non_utf8_path_checks() {
        let path = OsStr::from_bytes(b"bad\0path");
        assert!(reject_nul("path", path.as_bytes()).is_err());
    }
}
