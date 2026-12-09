//! wasm-kernel backend: boots a Linux kernel compiled to WebAssembly.
//!
//! The kernel is [unkernel](https://github.com/pithings/unkernel): Linux
//! built as one wasm module, with an aarch64 CPU emulator for user programs,
//! run by Node through the unkernel SDK. No KVM or hardware virtualization is
//! needed. As with Firecracker, the shim builds a temporary ext4 image from the
//! rootfs, injects the aarch64 `catnap-agent` and `spec.json`, and boots it
//! as `/dev/wda` with the agent as init.
//!
//! The launcher script (`wasm_kernel.mjs`, embedded here) bridges a Unix
//! socket that speaks Firecracker's vsock `CONNECT` protocol to guest vsock,
//! so the agent, `nap exec`, stop and exit codes work as on Firecracker.
//!
//! With `VmConfig::gpu`, guest Vulkan reaches the host GPU: unkernel's
//! guest Vulkan driver (taken from the kernel's bundled initrd and added to
//! the image) talks over vsock to unkernel's WebGPU renderer, which runs on
//! Dawn's WebGPU for Node (the `webgpu` package) and so on the host's Vulkan
//! driver. The guest needs glibc and the Vulkan loader (`libvulkan1`).
//!
//! Lookup, with overrides:
//! - Node 24+: `CATNAP_NODE`, else `wasm-kernel/node_modules/.bin/node` next
//!   to the shim (`make wasm-kernel`), else `node` on `PATH`.
//! - SDK: `CATNAP_UNKERNEL_SDK` (the `unkernel` package directory), else
//!   `wasm-kernel/node_modules/unkernel` next to the shim.
//! - Kernel: `CATNAP_WASM_KERNEL` for another kernel `.wasm` built for the
//!   same SDK; the SDK's bundled kernel otherwise.
//! - WebGPU (`--gpu` only): `CATNAP_WEBGPU` (the `webgpu` package
//!   directory), else `wasm-kernel/node_modules/webgpu` next to the shim.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::json;

use crate::process::{
    ProcessVm, VsockTransport, backend_error, reject_nul, require_file, resolve_executable,
    validate_init,
};
use crate::{Error, GuestFile, Hypervisor, Result, VmConfig};

const NAME: &str = "wasm-kernel";
const NODE_ENV: &str = "CATNAP_NODE";
const SDK_ENV: &str = "CATNAP_UNKERNEL_SDK";
const KERNEL_ENV: &str = "CATNAP_WASM_KERNEL";
const WEBGPU_ENV: &str = "CATNAP_WEBGPU";
/// Custom section of an unkernel module holding its base system (newc cpio).
const INITRD_SECTION: &[u8] = b"unkernel.initrd";
/// The guest Vulkan driver and its manifest inside that base system, and
/// where they go in the guest (the Vulkan loader's default manifest path).
const VK_FILES: [(&str, &str, u32); 2] = [
    (
        "kw/layer/usr/lib/kw/libvulkan_kw.so",
        "usr/lib/kw/libvulkan_kw.so",
        0o100755,
    ),
    (
        "kw/layer/usr/share/vulkan/icd.d/kw_icd.json",
        "usr/share/vulkan/icd.d/kw_icd.json",
        0o100644,
    ),
];
/// The launcher run by Node, written into the VM's state directory.
const LAUNCHER: &str = include_str!("wasm_kernel.mjs");
/// Directory next to the shim that `make wasm-kernel` installs Node and the SDK into.
const BUNDLE_DIR: &str = "wasm-kernel";

pub struct WasmKernel;

impl Hypervisor for WasmKernel {
    fn name(&self) -> &'static str {
        NAME
    }

    /// unkernel emulates an aarch64 CPU for user programs on every host.
    fn architecture(&self) -> &'static str {
        "aarch64"
    }

    fn boot(&self, config: &VmConfig) -> Error {
        match run(config) {
            Ok(()) => backend_error(NAME, "Node exited without a wait status".to_string()),
            Err(err) => err,
        }
    }
}

fn bundle_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .map(|exe| exe.with_file_name(BUNDLE_DIR))
}

fn node_path(bundle: Option<&Path>) -> Result<PathBuf> {
    if std::env::var_os(NODE_ENV).is_none()
        && let Some(node) = bundle
            .map(|dir| dir.join("node_modules/.bin/node"))
            .filter(|node| node.is_file())
    {
        return Ok(node);
    }
    resolve_executable(NAME, NODE_ENV, "node")
}

fn sdk_path(bundle: Option<&Path>) -> Result<PathBuf> {
    package_path(bundle, SDK_ENV, "unkernel")
}

/// A Node package directory: `$env`, else `node_modules/<name>` in the bundle.
fn package_path(bundle: Option<&Path>, env: &'static str, name: &str) -> Result<PathBuf> {
    let dir = match std::env::var_os(env) {
        Some(dir) => PathBuf::from(dir),
        None => bundle
            .map(|dir| dir.join("node_modules").join(name))
            .ok_or_else(|| backend_error(NAME, "cannot locate the shim executable".into()))?,
    };
    if dir.join("package.json").is_file() {
        Ok(dir)
    } else {
        Err(backend_error(
            NAME,
            format!(
                "{name} package not found at {}; run `make wasm-kernel` or set {env} to the {name} package directory",
                dir.display()
            ),
        ))
    }
}

/// The file a package exports under `key`, e.g. `./unkernel.wasm`.
fn package_export(dir: &Path, key: &str) -> Result<PathBuf> {
    let manifest = fs::read(dir.join("package.json"))
        .ok()
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok());
    let target = manifest.as_ref().and_then(|m| {
        let entry = &m["exports"][key];
        entry
            .as_str()
            .or_else(|| entry["default"].as_str())
            .map(str::to_owned)
    });
    target.map(|file| dir.join(file)).ok_or_else(|| {
        backend_error(
            NAME,
            format!(
                "{} does not export {key}",
                dir.join("package.json").display()
            ),
        )
    })
}

/// Returns the payload of the custom section `name` of a wasm module.
fn custom_section<'a>(module: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    fn leb(bytes: &[u8], at: &mut usize) -> Option<usize> {
        let (mut value, mut shift) = (0_u64, 0);
        loop {
            let byte = *bytes.get(*at)?;
            *at += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return usize::try_from(value).ok();
            }
            shift += 7;
            if shift > 35 {
                return None;
            }
        }
    }
    if module.get(..4)? != b"\0asm" {
        return None;
    }
    let mut at = 8;
    while at < module.len() {
        let id = module[at];
        at += 1;
        let size = leb(module, &mut at)?;
        let end = at.checked_add(size).filter(|&end| end <= module.len())?;
        if id == 0 {
            let mut p = at;
            let len = leb(module, &mut p)?;
            let name_end = p.checked_add(len).filter(|&e| e <= end)?;
            if &module[p..name_end] == name {
                return Some(&module[name_end..end]);
            }
        }
        at = end;
    }
    None
}

/// Returns the regular file `path` from a newc ("070701") cpio archive.
fn cpio_file<'a>(archive: &'a [u8], path: &str) -> Option<&'a [u8]> {
    let hex = |field: &[u8]| {
        std::str::from_utf8(field)
            .ok()
            .and_then(|s| usize::from_str_radix(s, 16).ok())
    };
    let align = |n: usize| n.checked_add(3).map(|n| n & !3);
    let mut at: usize = 0;
    loop {
        let header = archive.get(at..at.checked_add(110)?)?;
        if &header[..6] != b"070701" {
            return None;
        }
        let size = hex(&header[54..62])?;
        let name_size = hex(&header[94..102])?;
        let name_start = at + 110;
        let name = archive.get(name_start..name_start.checked_add(name_size.checked_sub(1)?)?)?;
        let data = align(name_start.checked_add(name_size)?)?;
        if name == b"TRAILER!!!" {
            return None;
        }
        if name == path.as_bytes() {
            return archive.get(data..data.checked_add(size)?);
        }
        at = align(data.checked_add(size)?)?;
    }
}

/// The guest Vulkan driver files from `kernel`'s bundled base system.
fn vulkan_driver_files(kernel: &Path) -> Result<Vec<GuestFile>> {
    let module = fs::read(kernel).map_err(|err| {
        backend_error(NAME, format!("reading {} failed: {err}", kernel.display()))
    })?;
    let initrd = custom_section(&module, INITRD_SECTION).ok_or_else(|| {
        backend_error(
            NAME,
            format!(
                "{} has no bundled base system, so it carries no guest Vulkan driver for --gpu",
                kernel.display()
            ),
        )
    })?;
    VK_FILES
        .iter()
        .map(|(source, guest, mode)| {
            let data = cpio_file(initrd, source).ok_or_else(|| {
                backend_error(
                    NAME,
                    format!(
                        "{} carries no {source}; this kernel was built without guest Vulkan",
                        kernel.display()
                    ),
                )
            })?;
            Ok(GuestFile {
                path: (*guest).to_string(),
                // Backends keep a pointer for the life of the VM.
                data: Box::leak(data.to_vec().into_boxed_slice()),
                mode: *mode,
            })
        })
        .collect()
}

/// True when the rootfs has the Vulkan loader that finds the driver's manifest.
fn has_vulkan_loader(rootfs: &Path) -> bool {
    ["usr/lib", "lib", "usr/lib64"].iter().any(|dir| {
        let dir = rootfs.join(dir);
        dir.join("libvulkan.so.1").exists()
            || fs::read_dir(&dir).is_ok_and(|entries| {
                entries
                    .flatten()
                    .any(|e| e.path().join("libvulkan.so.1").exists())
            })
    })
}

fn kernel_cmdline(init: &str) -> Result<String> {
    validate_init(NAME, init)?;
    Ok(format!(
        "console=hvc0 root=/dev/wda rw rootfstype=ext4 panic=-1 quiet init={init}"
    ))
}

fn run(config: &VmConfig) -> Result<()> {
    if config.net.is_some() {
        return Err(Error::Unsupported {
            backend: NAME,
            feature: "a network interface (--net): the WebAssembly kernel has no TAP device"
                .to_string(),
        });
    }
    if !config.vfio_devices.is_empty() {
        return Err(Error::Unsupported {
            backend: NAME,
            feature:
                "PCI passthrough (--gpu-device): the kernel runs in WebAssembly, with no PCI bus"
                    .to_string(),
        });
    }
    let bundle = bundle_dir();
    let node = node_path(bundle.as_deref())?;
    let sdk = sdk_path(bundle.as_deref())?;
    let kernel = match std::env::var_os(KERNEL_ENV) {
        Some(path) => PathBuf::from(path),
        None => package_export(&sdk, "./unkernel.wasm")?,
    };
    require_file(NAME, "WebAssembly kernel", &kernel)?;
    let cmdline = kernel_cmdline(&config.init)?;

    let mut config = config.clone();
    let gpu = if config.gpu {
        config.root_files.extend(vulkan_driver_files(&kernel)?);
        if !has_vulkan_loader(&config.rootfs) {
            eprintln!(
                "{NAME}: warning: no libvulkan.so.1 in {}; guest Vulkan programs need the Vulkan loader (libvulkan1) and glibc",
                config.rootfs.display()
            );
        }
        let webgpu = package_path(bundle.as_deref(), WEBGPU_ENV, "webgpu")?;
        let shader = package_export(&sdk, "./kwvk-naga.wasm")?;
        Some((webgpu, shader))
    } else {
        None
    };
    let config = &config;

    let vm = ProcessVm::new(config, NAME, VsockTransport::WasmKernel)?;
    let launcher = vm.state_dir().join("wasm_kernel.mjs");
    write(&launcher, LAUNCHER.as_bytes())?;
    let settings = launcher_config(&Launch {
        sdk: &sdk,
        kernel: &kernel,
        gpu: gpu
            .as_ref()
            .map(|(webgpu, shader)| (webgpu.as_path(), shader.as_path())),
        disk: vm.image_path(),
        cmdline: &cmdline,
        memory_mib: config.memory_mib,
        cpus: config.cpus,
        vsock: &vm.state_dir().join("wasm-kernel.vsock"),
    })?;
    let settings_path = vm.state_dir().join("wasm-kernel.json");
    write(&settings_path, settings.as_bytes())?;

    let mut command = Command::new(node);
    command.arg(launcher).arg(settings_path);
    vm.run(command, config.console_log.as_deref())
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes)
        .map_err(|err| backend_error(NAME, format!("writing {} failed: {err}", path.display())))
}

fn utf8<'a>(what: &'static str, path: &'a Path) -> Result<&'a str> {
    reject_nul(what, path.as_os_str().as_encoded_bytes())?;
    path.to_str().ok_or_else(|| {
        backend_error(
            NAME,
            format!("{what} {} is not valid UTF-8", path.display()),
        )
    })
}

/// What the launcher script reads from its JSON config.
#[derive(Clone, Copy)]
struct Launch<'a> {
    sdk: &'a Path,
    kernel: &'a Path,
    /// The `webgpu` package directory and the shader translator, for `--gpu`.
    gpu: Option<(&'a Path, &'a Path)>,
    disk: &'a Path,
    cmdline: &'a str,
    memory_mib: u32,
    cpus: u8,
    vsock: &'a Path,
}

fn launcher_config(launch: &Launch<'_>) -> Result<String> {
    let Launch {
        sdk,
        kernel,
        gpu,
        disk,
        cmdline,
        memory_mib,
        cpus,
        vsock,
    } = *launch;
    let gpu = match gpu {
        Some((webgpu, shader)) => json!({
            "webgpu": utf8("webgpu package path", webgpu)?,
            "shaderWasm": utf8("shader translator path", shader)?,
        }),
        None => serde_json::Value::Null,
    };
    let value = json!({
        "sdk": utf8("SDK path", sdk)?,
        "kernel": utf8("kernel path", kernel)?,
        "gpu": gpu,
        "disk": utf8("rootfs image path", disk)?,
        "cmdline": cmdline,
        "memoryMiB": memory_mib,
        "cpus": cpus,
        "vsockUds": utf8("vsock socket path", vsock)?,
    });
    Ok(value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmdline_boots_the_image_with_the_agent_as_init() {
        assert_eq!(
            kernel_cmdline("/catnap-agent").unwrap(),
            "console=hvc0 root=/dev/wda rw rootfstype=ext4 panic=-1 quiet init=/catnap-agent"
        );
        assert!(kernel_cmdline("catnap-agent").is_err());
        assert!(kernel_cmdline("/a b").is_err());
    }

    #[test]
    fn launcher_config_is_the_json_the_script_reads() {
        let text = launcher_config(&Launch {
            sdk: Path::new("/opt/uk"),
            kernel: Path::new("/opt/uk/dist/unkernel.wasm"),
            gpu: Some((
                Path::new("/opt/webgpu"),
                Path::new("/opt/uk/dist/kwvk-naga.wasm"),
            )),
            disk: Path::new("/tmp/vm/rootfs.ext4"),
            cmdline: "init=/catnap-agent",
            memory_mib: 512,
            cpus: 2,
            vsock: Path::new("/tmp/vm/state/wasm-kernel.vsock"),
        })
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["sdk"], "/opt/uk");
        assert_eq!(value["kernel"], "/opt/uk/dist/unkernel.wasm");
        assert_eq!(value["gpu"]["webgpu"], "/opt/webgpu");
        assert_eq!(value["gpu"]["shaderWasm"], "/opt/uk/dist/kwvk-naga.wasm");
        assert_eq!(value["disk"], "/tmp/vm/rootfs.ext4");
        assert_eq!(value["memoryMiB"], 512);
        assert_eq!(value["cpus"], 2);
        assert_eq!(value["vsockUds"], "/tmp/vm/state/wasm-kernel.vsock");
        for key in [
            "sdk",
            "kernel",
            "gpu",
            "disk",
            "cmdline",
            "vsockUds",
            "memoryMiB",
            "cpus",
        ] {
            assert!(LAUNCHER.contains(&format!("config.{key}")), "{key}");
        }
    }

    #[test]
    fn missing_sdk_names_the_fix() {
        let dir = tempfile::tempdir().unwrap();
        let err = sdk_path(Some(dir.path())).unwrap_err().to_string();
        assert!(err.contains("make wasm-kernel"), "{err}");
    }

    /// A minimal module with one custom section, and a newc archive.
    fn module_with(name: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut section = vec![name.len() as u8];
        section.extend_from_slice(name);
        section.extend_from_slice(payload);
        let mut module = b"\0asm\x01\0\0\0".to_vec();
        module.push(0);
        let mut size = section.len();
        loop {
            let byte = (size & 0x7f) as u8;
            size >>= 7;
            module.push(if size > 0 { byte | 0x80 } else { byte });
            if size == 0 {
                break;
            }
        }
        module.extend_from_slice(&section);
        module
    }

    fn newc(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let pad = |out: &mut Vec<u8>| {
            while out.len() % 4 != 0 {
                out.push(0);
            }
        };
        for (name, data) in entries.iter().chain([&("TRAILER!!!", &b""[..])]) {
            out.extend_from_slice(b"070701");
            for field in 0..13 {
                let value = match field {
                    6 => data.len(),
                    11 => name.len() + 1,
                    _ => 0,
                };
                out.extend_from_slice(format!("{value:08x}").as_bytes());
            }
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            pad(&mut out);
            out.extend_from_slice(data);
            pad(&mut out);
        }
        out
    }

    #[test]
    fn finds_custom_sections_and_cpio_files() {
        let archive = newc(&[("a/b", b"hello"), ("kw/x", b"12345678")]);
        let module = module_with(INITRD_SECTION, &archive);
        let initrd = custom_section(&module, INITRD_SECTION).unwrap();
        assert_eq!(initrd, &archive[..]);
        assert!(custom_section(&module, b"other").is_none());
        assert!(custom_section(b"not wasm", INITRD_SECTION).is_none());
        assert_eq!(cpio_file(initrd, "a/b").unwrap(), b"hello");
        assert_eq!(cpio_file(initrd, "kw/x").unwrap(), b"12345678");
        assert!(cpio_file(initrd, "missing").is_none());
        assert!(cpio_file(&initrd[..50], "kw/x").is_none());
    }

    #[test]
    fn vulkan_driver_comes_from_the_kernel_initrd() {
        let dir = tempfile::tempdir().unwrap();
        let kernel = dir.path().join("k.wasm");
        let archive = newc(&[(VK_FILES[0].0, b"\x7fELF"), (VK_FILES[1].0, b"{}")]);
        fs::write(&kernel, module_with(INITRD_SECTION, &archive)).unwrap();
        let files = vulkan_driver_files(&kernel).unwrap();
        assert_eq!(files[0].path, "usr/lib/kw/libvulkan_kw.so");
        assert_eq!(files[0].data, b"\x7fELF");
        assert_eq!(files[0].mode, 0o100755);
        assert_eq!(files[1].path, "usr/share/vulkan/icd.d/kw_icd.json");

        fs::write(&kernel, module_with(INITRD_SECTION, &newc(&[]))).unwrap();
        let err = vulkan_driver_files(&kernel).err().unwrap().to_string();
        assert!(err.contains("without guest Vulkan"), "{err}");
    }

    #[test]
    fn vulkan_loader_is_found_in_multiarch_dirs() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!has_vulkan_loader(dir.path()));
        let multiarch = dir.path().join("usr/lib/aarch64-linux-gnu");
        fs::create_dir_all(&multiarch).unwrap();
        fs::write(multiarch.join("libvulkan.so.1"), b"").unwrap();
        assert!(has_vulkan_loader(dir.path()));
    }

    #[test]
    fn guest_userspace_is_aarch64() {
        assert_eq!(WasmKernel.architecture(), "aarch64");
        assert_eq!(WasmKernel.name(), "wasm-kernel");
    }
}
