#![cfg_attr(not(target_arch = "riscv64"), allow(dead_code))]

//! Cloud Hypervisor's experimental RISC-V 64 process backend.
//!
//! Cloud Hypervisor currently requires a riscv64 Linux/KVM host whose CPU,
//! interrupt controller, and host kernel support AIA and the Smstateen
//! extension. `/dev/kvm` access is checked during setup, but AIA and Smstateen
//! cannot be probed reliably here. If the VMM rejects the machine or exits
//! while creating vCPUs, verify those host prerequisites and the Cloud
//! Hypervisor version in addition to the kernel command line it prints.
//!
//! Its userspace vsock implementation uses Firecracker's UDS `CONNECT PORT\n`
//! and `OK ...\n` protocol, so this backend reuses that proxy rather than host
//! AF_VSOCK. Host PCI devices in `VmConfig::vfio_devices` are passed through
//! with `--device path=/sys/bus/pci/devices/<address>/`. With
//! `VmConfig::net` the guest gets `--net tap=...` on napd's TAP device. Hot
//! mounts and non-default shares remain unsupported.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;

use crate::process::{
    ProcessVm, VsockTransport, backend_error, kernel_path, reject_nul, require_device,
    require_file, require_vfio_devices, resolve_executable, validate_init,
};
use crate::{Error, Hypervisor, Result, VmConfig};

const NAME: &str = "cloud-hypervisor";
const BINARY_ENV: &str = "CATNAP_CLOUD_HYPERVISOR";
const KERNEL_ENV: &str = "CATNAP_CLOUD_HYPERVISOR_KERNEL";

pub struct CloudHypervisor;

impl Hypervisor for CloudHypervisor {
    fn name(&self) -> &'static str {
        NAME
    }

    fn architecture(&self) -> &'static str {
        "riscv64"
    }

    fn boot(&self, config: &VmConfig) -> Error {
        match run(config) {
            Ok(()) => backend_error(
                NAME,
                "Cloud Hypervisor process exited without a wait status".to_string(),
            ),
            Err(err) => err,
        }
    }
}

fn run(config: &VmConfig) -> Result<()> {
    if std::env::consts::ARCH != "riscv64" {
        return Err(Error::Unsupported {
            backend: NAME,
            feature: format!(
                "host architecture {}; Cloud Hypervisor RISC-V requires a riscv64 Linux/KVM host with AIA and Smstateen",
                std::env::consts::ARCH
            ),
        });
    }
    let binary = resolve_executable(NAME, BINARY_ENV, NAME)?;
    // The upstream RISC-V guide often names this image `Image`; catnap uses a
    // common kernels/<arch>/vmlinux layout for every process backend.
    let kernel = kernel_path(NAME, KERNEL_ENV, "riscv64")?;
    require_file(NAME, "Cloud Hypervisor RISC-V kernel image", &kernel)?;
    require_device(
        NAME,
        Path::new("/dev/kvm"),
        "Cloud Hypervisor RISC-V KVM (AIA and Smstateen host support is also required)",
    )?;
    let vfio = require_vfio_devices(NAME, &config.vfio_devices)?;
    let cmdline = cloud_boot_args(&config.init)?;
    let vm = ProcessVm::new(config, NAME, VsockTransport::CloudHypervisor)?;
    let socket = vm.state_dir().join("cloud-hypervisor.vsock");
    let mut arguments = cloud_hypervisor_arguments(
        &kernel,
        vm.image_path(),
        &cmdline,
        config.cpus,
        config.memory_mib,
        vm.guest_cid(),
        &socket,
    )?;
    arguments.extend(vfio_arguments(&vfio)?);
    if let Some(nic) = &config.net {
        arguments.push(OsString::from("--net"));
        arguments.push(OsString::from(format!("tap={},mac={}", nic.tap, nic.mac)));
    }
    if let Some(target) = &config.gpu_remote {
        // Cloud Hypervisor uses Firecracker's `<socket>_<port>` naming for
        // guest-initiated vsock connections.
        let mut listen = socket.as_os_str().to_owned();
        listen.push(format!("_{}", crate::GPU_REMOTE_PORT));
        crate::gpu_remote::forward(NAME, Path::new(&listen), target)?;
    }
    let mut command = Command::new(binary);
    command.args(arguments);
    // Cloud Hypervisor diagnostics and any supported guest console output stay
    // on stdout/stderr so ProcessVm can redirect them to console_log.
    vm.run(command, config.console_log.as_deref())
}

fn cloud_boot_args(init: &str) -> Result<String> {
    validate_init(NAME, init)?;
    Ok(format!(
        "console=hvc0 reboot=k panic=-1 quiet root=/dev/vda rw rootfstype=ext4 init={init}"
    ))
}

fn cloud_hypervisor_arguments(
    kernel: &Path,
    image: &Path,
    cmdline: &str,
    cpus: u8,
    memory_mib: u32,
    guest_cid: u32,
    socket: &Path,
) -> Result<Vec<OsString>> {
    reject_nul(
        "Cloud Hypervisor kernel path",
        kernel.as_os_str().as_bytes(),
    )?;
    reject_nul(
        "Cloud Hypervisor rootfs image path",
        image.as_os_str().as_bytes(),
    )?;
    reject_nul("Cloud Hypervisor kernel command line", cmdline.as_bytes())?;
    reject_nul(
        "Cloud Hypervisor vsock UDS path",
        socket.as_os_str().as_bytes(),
    )?;
    reject_comma("rootfs image", image)?;
    reject_comma("vsock UDS", socket)?;

    let mut disk = OsString::from("path=");
    disk.push(image);
    disk.push(",image_type=raw");
    let mut vsock = OsString::from(format!("cid={guest_cid},socket="));
    vsock.push(socket);
    Ok(vec![
        OsString::from("--kernel"),
        kernel.as_os_str().to_owned(),
        OsString::from("--disk"),
        disk,
        OsString::from("--cmdline"),
        OsString::from(cmdline),
        OsString::from("--cpus"),
        OsString::from(format!("boot={cpus}")),
        OsString::from("--memory"),
        OsString::from(format!("size={memory_mib}M")),
        OsString::from("--vsock"),
        vsock,
    ])
}

/// `--device path=<sysfs dir>/` for each passed-through host PCI device.
fn vfio_arguments(sysfs_dirs: &[std::path::PathBuf]) -> Result<Vec<OsString>> {
    if sysfs_dirs.is_empty() {
        return Ok(Vec::new());
    }
    let mut arguments = vec![OsString::from("--device")];
    for dir in sysfs_dirs {
        reject_comma("VFIO device", dir)?;
        let mut device = OsString::from("path=");
        device.push(dir);
        device.push("/");
        arguments.push(device);
    }
    Ok(arguments)
}

/// Cloud Hypervisor's comma-separated `--disk` and `--vsock` grammars have no
/// portable escaping for a literal comma. Reject such paths instead of letting
/// the VMM interpret part of a path as another option.
fn reject_comma(description: &'static str, path: &Path) -> Result<()> {
    if path.as_os_str().as_bytes().contains(&b',') {
        Err(Error::Unsupported {
            backend: NAME,
            feature: format!(
                "{description} path {} contains a comma, which Cloud Hypervisor cannot safely represent in its comma-separated options",
                path.display()
            ),
        })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    fn strings(arguments: Vec<OsString>) -> Vec<String> {
        arguments
            .into_iter()
            .map(|argument| argument.into_string().unwrap())
            .collect()
    }

    #[test]
    fn arguments_match_the_riscv_cloud_hypervisor_shape() {
        let arguments = cloud_hypervisor_arguments(
            Path::new("/opt/catnap/kernels/riscv64/vmlinux"),
            Path::new("/tmp/vm/rootfs.ext4"),
            "console=hvc0 reboot=k panic=-1 quiet root=/dev/vda rw rootfstype=ext4 init=/custom-agent",
            2,
            1024,
            4321,
            Path::new("/tmp/vm/state/cloud-hypervisor.vsock"),
        )
        .unwrap();
        assert_eq!(
            strings(arguments),
            vec![
                "--kernel",
                "/opt/catnap/kernels/riscv64/vmlinux",
                "--disk",
                "path=/tmp/vm/rootfs.ext4,image_type=raw",
                "--cmdline",
                "console=hvc0 reboot=k panic=-1 quiet root=/dev/vda rw rootfstype=ext4 init=/custom-agent",
                "--cpus",
                "boot=2",
                "--memory",
                "size=1024M",
                "--vsock",
                "cid=4321,socket=/tmp/vm/state/cloud-hypervisor.vsock",
            ]
        );
    }

    #[test]
    fn vfio_devices_use_one_device_option() {
        assert!(vfio_arguments(&[]).unwrap().is_empty());
        let arguments = vfio_arguments(&[
            "/sys/bus/pci/devices/0000:01:00.0".into(),
            "/sys/bus/pci/devices/0000:02:00.0".into(),
        ])
        .unwrap();
        assert_eq!(
            strings(arguments),
            [
                "--device",
                "path=/sys/bus/pci/devices/0000:01:00.0/",
                "path=/sys/bus/pci/devices/0000:02:00.0/"
            ]
        );
    }

    #[test]
    fn riscv_cmdline_uses_hvc0_and_validates_init() {
        assert_eq!(
            cloud_boot_args("/catnap-agent").unwrap(),
            "console=hvc0 reboot=k panic=-1 quiet root=/dev/vda rw rootfstype=ext4 init=/catnap-agent"
        );
        assert!(cloud_boot_args("relative-agent").is_err());
        assert!(cloud_boot_args("/bad agent").is_err());
        assert!(matches!(
            cloud_boot_args("/bad\0agent"),
            Err(Error::Nul {
                what: "guest init path"
            })
        ));
    }

    #[test]
    fn comma_in_disk_or_vsock_path_is_rejected() {
        let base = |image: &Path, socket: &Path| {
            cloud_hypervisor_arguments(
                Path::new("vmlinux"),
                image,
                "console=hvc0 init=/catnap-agent",
                1,
                128,
                3,
                socket,
            )
        };
        assert!(matches!(
            base(Path::new("/tmp/a,b/rootfs.ext4"), Path::new("vsock.sock")),
            Err(Error::Unsupported { backend: NAME, .. })
        ));
        assert!(matches!(
            base(Path::new("rootfs.ext4"), Path::new("/tmp/a,b/vsock.sock")),
            Err(Error::Unsupported { backend: NAME, .. })
        ));
    }

    #[test]
    fn paths_remain_raw_bytes_and_nul_is_rejected() {
        let non_utf8 = OsString::from_vec(vec![b'/', b't', b'm', b'p', b'/', 0xff]);
        let arguments = cloud_hypervisor_arguments(
            Path::new(&non_utf8),
            Path::new("rootfs.ext4"),
            "console=hvc0 init=/catnap-agent",
            1,
            128,
            3,
            Path::new("vsock.sock"),
        )
        .unwrap();
        assert_eq!(arguments[1].as_bytes(), non_utf8.as_bytes());

        let nul = OsString::from_vec(b"/tmp/bad\0vsock".to_vec());
        assert!(matches!(
            cloud_hypervisor_arguments(
                Path::new("vmlinux"),
                Path::new("rootfs.ext4"),
                "console=hvc0 init=/catnap-agent",
                1,
                128,
                3,
                Path::new(&nul),
            ),
            Err(Error::Nul {
                what: "Cloud Hypervisor vsock UDS path"
            })
        ));
    }

    #[test]
    fn comma_check_does_not_reject_unrelated_kernel_path() {
        // The kernel is a standalone argv item, not a comma-separated option.
        let arguments = cloud_hypervisor_arguments(
            Path::new("/tmp/kernel,debug"),
            Path::new("rootfs.ext4"),
            "console=hvc0 init=/catnap-agent",
            1,
            128,
            3,
            Path::new("vsock.sock"),
        )
        .unwrap();
        assert_eq!(arguments[1], "/tmp/kernel,debug");
    }
}
