//! Firecracker process backend for Linux x86_64 and aarch64.
//!
//! Host PCI devices in `VmConfig::vfio_devices` (for example NVIDIA GPUs
//! bound to `vfio-pci`) are passed through with Firecracker's VFIO support,
//! which needs `--enable-pci` and a Firecracker build that includes VFIO
//! passthrough (upstream PR firecracker-microvm/firecracker#5870). See
//! `docs/gpu.md` for the guest kernel and driver requirements.
//!
//! With `VmConfig::net`, the guest's `eth0` is attached to the TAP device
//! napd created on its bridge. Hot mounts and non-default host shares are
//! not implemented by this backend. The shim's boot inputs must be injected through `root_files`;
//! see [`super::process`] for the rootfs and share limitations.

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

use crate::process::{
    ProcessVm, VsockTransport, backend_error, boot_args, kernel_path, reject_nul, require_device,
    require_file, require_vfio_devices, resolve_executable,
};
use crate::{Error, Hypervisor, Result, VmConfig};

const NAME: &str = "firecracker";
const BINARY_ENV: &str = "CATNAP_FIRECRACKER";
const KERNEL_ENV: &str = "CATNAP_FIRECRACKER_KERNEL";

pub struct Firecracker;

impl Hypervisor for Firecracker {
    fn name(&self) -> &'static str {
        NAME
    }

    fn architecture(&self) -> &'static str {
        std::env::consts::ARCH
    }

    fn boot(&self, config: &VmConfig) -> Error {
        match run(config) {
            Ok(()) => backend_error(
                NAME,
                "Firecracker process exited without a wait status".to_string(),
            ),
            Err(err) => err,
        }
    }
}

fn run(config: &VmConfig) -> Result<()> {
    let architecture = std::env::consts::ARCH;
    if !matches!(architecture, "x86_64" | "aarch64") {
        return Err(Error::Unsupported {
            backend: NAME,
            feature: format!(
                "host architecture {architecture}; Firecracker requires x86_64 or aarch64"
            ),
        });
    }
    let binary = resolve_executable(NAME, BINARY_ENV, NAME)?;
    let kernel = kernel_path(NAME, KERNEL_ENV, architecture)?;
    require_file(NAME, "Firecracker kernel image", &kernel)?;
    require_device(NAME, Path::new("/dev/kvm"), "Firecracker KVM acceleration")?;
    require_vfio_devices(NAME, &config.vfio_devices)?;
    let boot_args = boot_args(NAME, &config.init)?;

    let vm = ProcessVm::new(config, NAME, VsockTransport::Firecracker)?;
    let vsock_path = vm.state_dir().join("firecracker.vsock");
    let mut json = config_json(
        &kernel,
        vm.image_path(),
        &vsock_path,
        &boot_args,
        config.cpus,
        config.memory_mib,
        vm.guest_cid(),
    )?;
    add_vfio_devices(&mut json, &config.vfio_devices);
    if let Some(nic) = &config.net {
        add_network_interface(&mut json, nic);
    }
    let config_path = vm.state_dir().join("firecracker.json");
    let bytes = serde_json::to_vec_pretty(&json).map_err(|err| {
        backend_error(
            NAME,
            format!("serializing Firecracker configuration failed: {err}"),
        )
    })?;
    fs::write(&config_path, bytes).map_err(|err| {
        backend_error(
            NAME,
            format!(
                "writing Firecracker configuration {} failed: {err}",
                config_path.display()
            ),
        )
    })?;

    if let Some(target) = &config.gpu_remote {
        // Firecracker hands guest connections to host port P to `<uds_path>_P`.
        crate::gpu_remote::forward(NAME, &gpu_remote_socket(&vsock_path), target)?;
    }
    let mut command = Command::new(binary);
    command
        .arg("--config-file")
        .arg(config_path)
        .arg("--no-api");
    if !config.vfio_devices.is_empty() {
        // VFIO devices are PCI devices, so Firecracker must emulate a PCI bus.
        command.arg("--enable-pci");
    }
    // Firecracker's logger is deliberately not configured here: keeping its
    // stdout/stderr attached also preserves the guest serial console.
    vm.run(command, config.console_log.as_deref())
}

fn config_json(
    kernel: &Path,
    image: &Path,
    vsock: &Path,
    boot_args: &str,
    cpus: u8,
    memory_mib: u32,
    guest_cid: u32,
) -> Result<Value> {
    let kernel = json_path("kernel image path", kernel)?;
    let image = json_path("rootfs image path", image)?;
    let vsock = json_path("Firecracker vsock UDS path", vsock)?;
    Ok(json!({
        "boot-source": {
            "kernel_image_path": kernel,
            "boot_args": boot_args,
        },
        "drives": [{
            "drive_id": "rootfs",
            "path_on_host": image,
            "is_root_device": true,
            "is_read_only": false,
            "cache_type": "Unsafe",
        }],
        "machine-config": {
            "vcpu_count": cpus,
            "mem_size_mib": memory_mib,
        },
        "vsock": {
            "guest_cid": guest_cid,
            "uds_path": vsock,
        },
    }))
}

/// Attaches the guest's `eth0` to the host TAP device napd created.
fn add_network_interface(value: &mut Value, nic: &crate::GuestNic) {
    value["network-interfaces"] = json!([{
        "iface_id": "eth0",
        "guest_mac": nic.mac,
        "host_dev_name": nic.tap,
    }]);
}

/// Lists host PCI devices for VFIO passthrough, as `{"id", "sbdf"}` entries.
fn add_vfio_devices(value: &mut Value, devices: &[String]) {
    if !devices.is_empty() {
        value["vfio"] = devices
            .iter()
            .enumerate()
            .map(|(i, sbdf)| json!({ "id": format!("gpu{i}"), "sbdf": sbdf }))
            .collect();
    }
}

/// Where Firecracker connects when the guest dials host vsock port
/// [`crate::GPU_REMOTE_PORT`]: the vsock UDS path with `_<port>` appended.
pub(crate) fn gpu_remote_socket(vsock_uds: &Path) -> std::path::PathBuf {
    let mut path = vsock_uds.as_os_str().to_owned();
    path.push(format!("_{}", crate::GPU_REMOTE_PORT));
    path.into()
}

fn json_path(what: &'static str, path: &Path) -> Result<String> {
    reject_nul(what, path.as_os_str().as_encoded_bytes())?;
    path.as_os_str().to_str().map(str::to_owned).ok_or_else(|| {
        backend_error(
            NAME,
            format!(
                "{what} {} is not valid UTF-8 and cannot be represented in Firecracker JSON",
                path.display()
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn json_matches_the_firecracker_configuration_schema() {
        let value = config_json(
            Path::new("/opt/catnap/kernels/x86_64/vmlinux"),
            Path::new("/tmp/vm/rootfs.ext4"),
            Path::new("/tmp/vm/state/firecracker.vsock"),
            "console=ttyS0 reboot=k panic=-1 quiet root=/dev/vda rw rootfstype=ext4 init=/custom-agent",
            3,
            768,
            4242,
        )
        .unwrap();

        assert_eq!(
            value["boot-source"]["kernel_image_path"],
            "/opt/catnap/kernels/x86_64/vmlinux"
        );
        assert_eq!(
            value["boot-source"]["boot_args"],
            "console=ttyS0 reboot=k panic=-1 quiet root=/dev/vda rw rootfstype=ext4 init=/custom-agent"
        );
        assert_eq!(value["drives"].as_array().unwrap().len(), 1);
        assert_eq!(value["drives"][0]["drive_id"], "rootfs");
        assert_eq!(value["drives"][0]["path_on_host"], "/tmp/vm/rootfs.ext4");
        assert_eq!(value["drives"][0]["is_root_device"], true);
        assert_eq!(value["drives"][0]["is_read_only"], false);
        assert_eq!(value["drives"][0]["cache_type"], "Unsafe");
        assert_eq!(value["machine-config"]["vcpu_count"], 3);
        assert_eq!(value["machine-config"]["mem_size_mib"], 768);
        assert_eq!(value["vsock"]["guest_cid"], 4242);
        assert_eq!(
            value["vsock"]["uds_path"],
            "/tmp/vm/state/firecracker.vsock"
        );
    }

    #[test]
    fn json_lists_vfio_devices_only_when_requested() {
        let mut value = config_json(
            Path::new("vmlinux"),
            Path::new("image"),
            Path::new("vsock"),
            "init=/catnap-agent",
            1,
            128,
            3,
        )
        .unwrap();
        add_vfio_devices(&mut value, &[]);
        assert!(value.get("vfio").is_none());

        add_vfio_devices(
            &mut value,
            &["0000:01:00.0".to_string(), "0000:41:00.0".to_string()],
        );
        assert_eq!(
            value["vfio"],
            json!([
                { "id": "gpu0", "sbdf": "0000:01:00.0" },
                { "id": "gpu1", "sbdf": "0000:41:00.0" },
            ])
        );
    }

    #[test]
    fn network_interface_uses_napds_tap_device() {
        let mut value = json!({});
        add_network_interface(
            &mut value,
            &crate::GuestNic {
                tap: "cn0a580002".into(),
                mac: "02:ca:0a:58:00:02".into(),
            },
        );
        assert_eq!(
            value["network-interfaces"],
            json!([{"iface_id": "eth0", "guest_mac": "02:ca:0a:58:00:02", "host_dev_name": "cn0a580002"}])
        );
    }

    #[test]
    fn gpu_remote_socket_follows_the_guest_initiated_naming() {
        assert_eq!(
            gpu_remote_socket(Path::new("/tmp/vm/state/firecracker.vsock")),
            PathBuf::from("/tmp/vm/state/firecracker.vsock_14833")
        );
    }

    #[test]
    fn json_generation_round_trips_as_json() {
        let value = config_json(
            Path::new("vmlinux"),
            Path::new("rootfs with spaces.ext4"),
            Path::new("vsock with spaces.sock"),
            "console=ttyS0 init=/catnap-agent",
            1,
            128,
            3,
        )
        .unwrap();
        let encoded = serde_json::to_vec(&value).unwrap();
        let decoded: Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, value);
    }

    #[test]
    fn json_rejects_nul_and_non_utf8_paths() {
        use std::ffi::OsString;
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        let nul = OsString::from_vec(b"/tmp/bad\0kernel".to_vec());
        assert!(matches!(
            config_json(
                Path::new(&nul),
                Path::new("image"),
                Path::new("vsock"),
                "init=/catnap-agent",
                1,
                128,
                3,
            ),
            Err(Error::Nul {
                what: "kernel image path"
            })
        ));

        let non_utf8 = OsString::from_vec(vec![b'/', b't', b'm', b'p', b'/', 0xff]);
        assert_eq!(non_utf8.as_os_str().as_bytes().last(), Some(&0xff));
        assert!(matches!(
            config_json(
                Path::new(&non_utf8),
                Path::new("image"),
                Path::new("vsock"),
                "init=/catnap-agent",
                1,
                128,
                3,
            ),
            Err(Error::Backend { backend: NAME, .. })
        ));
    }

    #[test]
    fn executable_and_kernel_environment_names_are_stable() {
        assert_eq!(BINARY_ENV, "CATNAP_FIRECRACKER");
        assert_eq!(KERNEL_ENV, "CATNAP_FIRECRACKER_KERNEL");
        assert_eq!(NAME, "firecracker");
        assert_eq!(
            PathBuf::from("kernels").join("riscv64").join("vmlinux"),
            PathBuf::from("kernels/riscv64/vmlinux")
        );
    }
}
