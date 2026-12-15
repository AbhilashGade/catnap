//! QEMU RISC-V 64 process backend.
//!
//! TCG permits running the RISC-V guest on non-RISC-V Linux hosts. KVM is
//! selected automatically only on a riscv64 host with `/dev/kvm`. This backend
//! uses host AF_VSOCK through vhost-vsock and does not configure a guest NIC,
//! so TCP port mappings and non-default host shares are rejected. Host PCI
//! devices in `VmConfig::vfio_devices` become `vfio-pci` devices on the virt
//! machine's PCIe bus; that needs KVM, so in practice a riscv64 host.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::process::Command;

use crate::process::{
    ProcessVm, VsockTransport, backend_error, boot_args, kernel_path, reject_nul, require_device,
    require_file, require_vfio_devices, resolve_executable,
};
use crate::{Error, Hypervisor, Result, VmConfig};

const NAME: &str = "qemu-riscv64";
const BINARY_ENV: &str = "CATNAP_QEMU_RISCV64";
const KERNEL_ENV: &str = "CATNAP_QEMU_RISCV64_KERNEL";
const ACCEL_ENV: &str = "CATNAP_QEMU_ACCEL";

pub struct QemuRiscv64;

impl Hypervisor for QemuRiscv64 {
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
                "QEMU process exited without a wait status".to_string(),
            ),
            Err(err) => err,
        }
    }
}

fn run(config: &VmConfig) -> Result<()> {
    let binary = resolve_executable(NAME, BINARY_ENV, "qemu-system-riscv64")?;
    let kernel = kernel_path(NAME, KERNEL_ENV, "riscv64")?;
    require_file(NAME, "QEMU RISC-V kernel image", &kernel)?;
    require_device(
        NAME,
        Path::new("/dev/vhost-vsock"),
        "QEMU vhost-vsock networking",
    )?;

    let accel_override = match std::env::var(ACCEL_ENV) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(backend_error(
                NAME,
                format!("{ACCEL_ENV} must contain a valid UTF-8 accelerator name"),
            ));
        }
    };
    let accel = select_accel(
        std::env::consts::ARCH,
        Path::new("/dev/kvm").exists(),
        accel_override.as_deref(),
    )?;
    if !config.vfio_devices.is_empty() && accel != "kvm" {
        return Err(Error::Unsupported {
            backend: NAME,
            feature: format!(
                "VFIO passthrough with the {accel} accelerator; it requires KVM (a riscv64 host)"
            ),
        });
    }
    require_vfio_devices(NAME, &config.vfio_devices)?;
    let boot_args = boot_args(NAME, &config.init)?;
    let vm = ProcessVm::new(config, NAME, VsockTransport::Qemu)?;
    let mut arguments = qemu_arguments(
        &kernel,
        vm.image_path(),
        &boot_args,
        config.cpus,
        config.memory_mib,
        vm.guest_cid(),
        &accel,
    )?;
    arguments.extend(vfio_arguments(&config.vfio_devices));
    if let Some(nic) = &config.net {
        arguments.extend(nic_arguments(nic));
    }
    let mut command = Command::new(binary);
    command.args(arguments);
    vm.run(command, config.console_log.as_deref())
}

fn select_accel(
    host_architecture: &str,
    kvm_exists: bool,
    override_name: Option<&str>,
) -> Result<String> {
    if let Some(name) = override_name {
        if name.is_empty() {
            return Err(backend_error(NAME, format!("{ACCEL_ENV} cannot be empty")));
        }
        if name.as_bytes().contains(&0) {
            return Err(Error::Nul {
                what: "QEMU accelerator",
            });
        }
        if name.chars().any(char::is_whitespace) {
            return Err(backend_error(
                NAME,
                format!("{ACCEL_ENV} contains whitespace: {name:?}"),
            ));
        }
        return Ok(name.to_string());
    }
    if host_architecture == "riscv64" && kvm_exists {
        Ok("kvm".to_string())
    } else {
        Ok("tcg".to_string())
    }
}

fn qemu_arguments(
    kernel: &Path,
    image: &Path,
    boot_args: &str,
    cpus: u8,
    memory_mib: u32,
    guest_cid: u32,
    accel: &str,
) -> Result<Vec<OsString>> {
    reject_nul("QEMU kernel path", kernel.as_os_str().as_bytes())?;
    reject_nul("QEMU rootfs image path", image.as_os_str().as_bytes())?;
    reject_nul("QEMU kernel command line", boot_args.as_bytes())?;
    reject_nul("QEMU accelerator", accel.as_bytes())?;

    let mut drive = OsString::from("file=");
    drive.push(escape_qemu_option_value(image.as_os_str()));
    drive.push(",format=raw,if=virtio");
    Ok(vec![
        OsString::from("-machine"),
        OsString::from("virt"),
        OsString::from("-kernel"),
        kernel.as_os_str().to_owned(),
        OsString::from("-append"),
        OsString::from(boot_args),
        OsString::from("-m"),
        OsString::from(memory_mib.to_string()),
        OsString::from("-smp"),
        OsString::from(cpus.to_string()),
        OsString::from("-drive"),
        drive,
        OsString::from("-device"),
        OsString::from(format!("vhost-vsock-pci,guest-cid={guest_cid}")),
        OsString::from("-display"),
        OsString::from("none"),
        OsString::from("-monitor"),
        OsString::from("none"),
        OsString::from("-serial"),
        OsString::from("stdio"),
        OsString::from("-nic"),
        OsString::from("none"),
        OsString::from("-accel"),
        OsString::from(accel),
    ])
}

/// A virtio-net device on napd's TAP device (which validate_config keeps comma-free).
fn nic_arguments(nic: &crate::GuestNic) -> Vec<OsString> {
    vec![
        OsString::from("-netdev"),
        OsString::from(format!(
            "tap,id=net0,ifname={},script=no,downscript=no",
            nic.tap
        )),
        OsString::from("-device"),
        OsString::from(format!("virtio-net-pci,netdev=net0,mac={}", nic.mac)),
    ]
}

/// `-device vfio-pci,host=...` for each passed-through host PCI device.
fn vfio_arguments(devices: &[String]) -> Vec<OsString> {
    devices
        .iter()
        .flat_map(|sbdf| {
            [
                OsString::from("-device"),
                OsString::from(format!("vfio-pci,host={sbdf}")),
            ]
        })
        .collect()
}

/// QEMU's legacy option parser uses a doubled comma to represent a literal
/// comma in a value. Keep the value as raw Unix bytes so non-UTF-8 paths are
/// not silently changed.
fn escape_qemu_option_value(value: &OsStr) -> OsString {
    let mut escaped = Vec::with_capacity(value.as_bytes().len());
    for &byte in value.as_bytes() {
        escaped.push(byte);
        if byte == b',' {
            escaped.push(b',');
        }
    }
    OsString::from_vec(escaped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(arguments: Vec<OsString>) -> Vec<String> {
        arguments
            .into_iter()
            .map(|argument| argument.into_string().unwrap())
            .collect()
    }

    #[test]
    fn arguments_match_the_riscv_virt_machine_command() {
        let arguments = qemu_arguments(
            Path::new("/opt/catnap/kernels/riscv64/vmlinux"),
            Path::new("/tmp/vm/rootfs.ext4"),
            "console=ttyS0 reboot=k panic=-1 quiet root=/dev/vda rw rootfstype=ext4 init=/custom-agent",
            4,
            2048,
            1234,
            "tcg",
        )
        .unwrap();
        assert_eq!(
            strings(arguments),
            vec![
                "-machine",
                "virt",
                "-kernel",
                "/opt/catnap/kernels/riscv64/vmlinux",
                "-append",
                "console=ttyS0 reboot=k panic=-1 quiet root=/dev/vda rw rootfstype=ext4 init=/custom-agent",
                "-m",
                "2048",
                "-smp",
                "4",
                "-drive",
                "file=/tmp/vm/rootfs.ext4,format=raw,if=virtio",
                "-device",
                "vhost-vsock-pci,guest-cid=1234",
                "-display",
                "none",
                "-monitor",
                "none",
                "-serial",
                "stdio",
                "-nic",
                "none",
                "-accel",
                "tcg",
            ]
        );
    }

    #[test]
    fn nic_uses_the_tap_device() {
        assert_eq!(
            strings(nic_arguments(&crate::GuestNic {
                tap: "cn0a580002".into(),
                mac: "02:ca:0a:58:00:02".into()
            })),
            [
                "-netdev",
                "tap,id=net0,ifname=cn0a580002,script=no,downscript=no",
                "-device",
                "virtio-net-pci,netdev=net0,mac=02:ca:0a:58:00:02"
            ]
        );
    }

    #[test]
    fn vfio_devices_become_vfio_pci_devices() {
        assert!(vfio_arguments(&[]).is_empty());
        assert_eq!(
            strings(vfio_arguments(&[
                "0000:01:00.0".to_string(),
                "0000:01:00.1".to_string()
            ])),
            [
                "-device",
                "vfio-pci,host=0000:01:00.0",
                "-device",
                "vfio-pci,host=0000:01:00.1"
            ]
        );
    }

    #[test]
    fn accel_defaults_to_kvm_only_on_riscv_kvm_hosts() {
        assert_eq!(select_accel("riscv64", true, None).unwrap(), "kvm");
        assert_eq!(select_accel("riscv64", false, None).unwrap(), "tcg");
        assert_eq!(select_accel("x86_64", true, None).unwrap(), "tcg");
        assert_eq!(select_accel("aarch64", true, None).unwrap(), "tcg");
    }

    #[test]
    fn accel_override_wins_on_every_host() {
        assert_eq!(select_accel("x86_64", false, Some("kvm")).unwrap(), "kvm");
        assert_eq!(select_accel("riscv64", true, Some("tcg")).unwrap(), "tcg");
        assert_eq!(
            select_accel("riscv64", false, Some("kvm:tcg")).unwrap(),
            "kvm:tcg"
        );
        assert!(select_accel("riscv64", true, Some("")).is_err());
        assert!(select_accel("riscv64", true, Some("two words")).is_err());
        assert!(matches!(
            select_accel("riscv64", true, Some("bad\0accel")),
            Err(Error::Nul {
                what: "QEMU accelerator"
            })
        ));
    }

    #[test]
    fn drive_argument_escapes_commas_without_utf8_conversion() {
        let arguments = qemu_arguments(
            Path::new("vmlinux"),
            Path::new("/tmp/a,b/rootfs.ext4"),
            "console=ttyS0 init=/catnap-agent",
            1,
            128,
            3,
            "tcg",
        )
        .unwrap();
        let drive_index = arguments.iter().position(|arg| arg == "-drive").unwrap();
        assert_eq!(
            arguments[drive_index + 1].as_bytes(),
            b"file=/tmp/a,,b/rootfs.ext4,format=raw,if=virtio"
        );

        let non_utf8 = OsString::from_vec(vec![b'a', b',', 0xff]);
        assert_eq!(
            escape_qemu_option_value(&non_utf8).as_bytes(),
            &[b'a', b',', b',', 0xff]
        );
    }

    #[test]
    fn arguments_reject_nul_path_and_command_line() {
        let bad_path = OsString::from_vec(b"/tmp/bad\0image".to_vec());
        assert!(matches!(
            qemu_arguments(
                Path::new("vmlinux"),
                Path::new(&bad_path),
                "console=ttyS0 init=/catnap-agent",
                1,
                128,
                3,
                "tcg",
            ),
            Err(Error::Nul {
                what: "QEMU rootfs image path"
            })
        ));
        assert!(matches!(
            qemu_arguments(
                Path::new("vmlinux"),
                Path::new("image"),
                "console=ttyS0\0init=/catnap-agent",
                1,
                128,
                3,
                "tcg",
            ),
            Err(Error::Nul {
                what: "QEMU kernel command line"
            })
        ));
    }
}
