//! Types shared by the CLI, the daemon and the shim: the VM spec, the control
//! protocol (one JSON object per line over a Unix socket) and on-disk paths.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub mod net;

pub const MAX_NAME_LEN: usize = 63;

/// SCUDA's default port. The guest agent listens on 127.0.0.1 at this port and
/// relays to the host over vsock on the same port number.
pub const GPU_REMOTE_PORT: u16 = 14833;

/// The backend that boots a Linux kernel compiled to WebAssembly.
pub const WASM_KERNEL: &str = "wasm-kernel";

/// Everything needed to boot one microVM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmSpec {
    pub name: String,
    /// Host directory used as the guest root filesystem (shared over virtio-fs).
    pub rootfs: PathBuf,
    pub cpus: u8,
    pub memory_mib: u32,
    /// Optional VMM backend. `None` selects the host's default.
    #[serde(default)]
    pub hypervisor: Option<String>,
    /// Executable inside the guest, relative to the rootfs.
    pub exec: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// `KEY=VALUE` pairs. The guest gets only these; the host environment is never copied in.
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub workdir: Option<String>,
    /// `HOST:GUEST` TCP port mappings.
    #[serde(default)]
    pub ports: Vec<String>,
    /// File that receives the guest console. `None` keeps the console on the shim's terminal.
    #[serde(default)]
    pub console_log: Option<PathBuf>,
    /// Give the guest a virtio-gpu device with Venus (Vulkan forwarded to the
    /// host GPU). libkrun only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gpu: bool,
    /// Host PCI devices passed through to the guest with VFIO, such as NVIDIA
    /// GPUs bound to `vfio-pci`. Stored as full `DDDD:BB:DD.F` addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gpu_devices: Vec<String>,
    /// `HOST:PORT` of a SCUDA server on the host side. CUDA calls the guest
    /// makes through libscuda are forwarded to it over vsock, so the guest
    /// needs no GPU device or NVIDIA kernel driver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_remote: Option<String>,
    /// Give the VM a network interface on napd's bridge (image backends).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<net::NetSpec>,
}

impl VmSpec {
    pub fn validate(&self) -> Result<(), String> {
        validate_name(&self.name)?;
        if !self.rootfs.is_absolute() {
            return Err(format!(
                "rootfs {} must be an absolute path",
                self.rootfs.display()
            ));
        }
        if !self.rootfs.is_dir() {
            return Err(format!(
                "rootfs {} is not a directory",
                self.rootfs.display()
            ));
        }
        if self.cpus == 0 {
            return Err("cpus must be at least 1".into());
        }
        if self.memory_mib < 64 {
            return Err("memory must be at least 64 MiB".into());
        }
        if self.hypervisor.as_deref() == Some("") {
            return Err("hypervisor name cannot be empty".into());
        }
        if self.exec.is_empty() {
            return Err("a command to run in the guest is required".into());
        }
        if let Some(bad) = self.env.iter().find(|e| !e.contains('=')) {
            return Err(format!("environment entry {bad:?} must be KEY=VALUE"));
        }
        for mapping in &self.ports {
            validate_port_map(mapping)?;
        }
        for (i, device) in self.gpu_devices.iter().enumerate() {
            let normalized = parse_pci_address(device)?;
            if normalized != *device {
                return Err(format!(
                    "GPU device {device:?} must be written as {normalized:?}"
                ));
            }
            if self.gpu_devices[..i].contains(device) {
                return Err(format!("GPU device {device} is listed twice"));
            }
        }
        if let Some(address) = &self.gpu_remote {
            validate_host_port(address)?;
        }
        if let Some(net) = &self.net {
            net.validate()?;
        }
        Ok(())
    }

    /// The guest command line, for display.
    pub fn command_line(&self) -> String {
        std::iter::once(self.exec.as_str())
            .chain(self.args.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

pub fn validate_name(name: &str) -> Result<(), String> {
    let valid = (1..=MAX_NAME_LEN).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if valid {
        Ok(())
    } else {
        Err(format!(
            "invalid name {name:?}: use 1-{MAX_NAME_LEN} letters, digits, '-' or '_', starting with a letter or digit"
        ))
    }
}

/// Checks a `HOST:PORT` address such as `127.0.0.1:14833` or `[::1]:14833`.
pub fn validate_host_port(address: &str) -> Result<(), String> {
    let err = || format!("address {address:?} must be HOST:PORT, e.g. 127.0.0.1:14833");
    let (host, port) = address.rsplit_once(':').ok_or_else(err)?;
    let host_ok = !host.is_empty()
        && !host.chars().any(|c| c.is_whitespace() || c == '/')
        && (host.contains(']') == host.starts_with('['));
    match port.parse::<u16>() {
        Ok(p) if p != 0 && host_ok => Ok(()),
        _ => Err(err()),
    }
}

fn validate_port_map(mapping: &str) -> Result<(), String> {
    let err = || format!("port mapping {mapping:?} must be HOST:GUEST with ports 1-65535");
    let (host, guest) = mapping.split_once(':').ok_or_else(err)?;
    for port in [host, guest] {
        match port.parse::<u16>() {
            Ok(p) if p != 0 => {}
            _ => return Err(err()),
        }
    }
    Ok(())
}

/// Parses a host PCI address, `DDDD:BB:DD.F` or the short `BB:DD.F`, and
/// returns it in the canonical lowercase form sysfs uses (`0000:01:00.0`).
pub fn parse_pci_address(address: &str) -> Result<String, String> {
    let err =
        || format!("PCI address {address:?} must look like 0000:01:00.0 or 01:00.0 (see lspci -D)");
    let hex = |s: &str, max_len: usize| {
        if s.is_empty() || s.len() > max_len || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            None
        } else {
            u32::from_str_radix(s, 16).ok()
        }
    };
    let (rest, function) = address.rsplit_once('.').ok_or_else(err)?;
    let mut parts: Vec<&str> = rest.split(':').collect();
    if parts.len() == 2 {
        parts.insert(0, "0000");
    }
    let [domain, bus, device] = parts[..] else {
        return Err(err());
    };
    let domain = hex(domain, 8).ok_or_else(err)?;
    let bus = hex(bus, 2).ok_or_else(err)?;
    let device = hex(device, 2).filter(|d| *d <= 0x1f).ok_or_else(err)?;
    let function = hex(function, 1).filter(|f| *f <= 7).ok_or_else(err)?;
    Ok(format!("{domain:04x}:{bus:02x}:{device:02x}.{function:x}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmState {
    Running,
    Stopping,
    /// `code` is `None` when the shim was killed by a signal.
    Exited {
        code: Option<i32>,
    },
}

impl VmState {
    pub fn is_active(self) -> bool {
        matches!(self, Self::Running | Self::Stopping)
    }
}

impl fmt::Display for VmState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Running => f.write_str("running"),
            Self::Stopping => f.write_str("stopping"),
            Self::Exited { code: Some(code) } => write!(f, "exited ({code})"),
            Self::Exited { code: None } => f.write_str("exited (signal)"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmInfo {
    pub name: String,
    pub state: VmState,
    pub pid: Option<u32>,
    pub cpus: u8,
    pub memory_mib: u32,
    pub ports: Vec<String>,
    pub command: String,
    /// The VM's address on napd's bridge, when it has networking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<std::net::Ipv4Addr>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Run {
        spec: Box<VmSpec>,
    },
    List,
    Stop {
        name: String,
        #[serde(default)]
        force: bool,
    },
    Remove {
        name: String,
    },
    /// Mesh members (napd --mesh).
    Peers,
    /// Publish a file or directory (absolute path on the host) as a share.
    SharePut {
        name: String,
        path: PathBuf,
        /// A root filesystem, unpacked into receivers' rootfs directory.
        #[serde(default)]
        image: bool,
        /// Tag selectors of nodes that fetch it right away.
        #[serde(default)]
        to: Vec<String>,
        #[serde(default)]
        group: Option<String>,
    },
    ShareList,
    /// Copy a share (`[NODE/]NAME`) to `dest`, fetching it first if needed.
    ShareGet {
        spec: String,
        dest: PathBuf,
    },
    ShareRemove {
        name: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Response {
    Ok,
    Vm { vm: VmInfo },
    Vms { vms: Vec<VmInfo> },
    Peers { peers: Vec<net::PeerInfo> },
    Shares { shares: Vec<net::ShareInfo> },
    Error { message: String },
}

/// State directory: `$CATNAP_HOME`, or `~/.catnap`.
#[derive(Debug, Clone)]
pub struct Paths {
    root: PathBuf,
}

impl Paths {
    pub fn from_env() -> Result<Self, String> {
        let root = match std::env::var_os("CATNAP_HOME") {
            Some(dir) => PathBuf::from(dir),
            None => dirs::home_dir()
                .ok_or("cannot find the home directory")?
                .join(".catnap"),
        };
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn socket(&self) -> PathBuf {
        self.root.join("napd.sock")
    }

    pub fn vms_dir(&self) -> PathBuf {
        self.root.join("vms")
    }

    pub fn vm_dir(&self, name: &str) -> PathBuf {
        self.vms_dir().join(name)
    }

    pub fn console_log(&self, name: &str) -> PathBuf {
        self.vm_dir(name).join("console.log")
    }

    /// Per-VM roots, kept outside `vms/` because each `vms/<name>/` is shared into its guest.
    pub fn roots_dir(&self) -> PathBuf {
        self.root.join("roots")
    }

    /// The VM's private copy-on-write clone of its base rootfs.
    pub fn vm_root(&self, name: &str) -> PathBuf {
        self.roots_dir().join(name)
    }
}

/// Value for `DYLD_FALLBACK_LIBRARY_PATH` when spawning the shim.
///
/// libkrun loads `libkrunfw.5.dylib` with `dlopen` by bare name, and dyld only
/// searches its fallback paths for that, which don't include Homebrew's lib dir.
/// The directory comes from `$LIBKRUN_LIB_DIR` (default `/opt/homebrew/lib`),
/// followed by dyld's own defaults so other lookups keep working.
pub fn shim_library_fallback_path() -> String {
    let dir = std::env::var("LIBKRUN_LIB_DIR").unwrap_or_else(|_| "/opt/homebrew/lib".to_string());
    format!("{dir}:/usr/local/lib:/usr/lib")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(validate_name("web-1").is_ok());
        assert!(validate_name("a_b").is_ok());
        for bad in ["", "-x", "a/b", "..", "a b", "x".repeat(64).as_str()] {
            assert!(validate_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn port_maps() {
        assert!(validate_port_map("8080:80").is_ok());
        for bad in ["80", "0:80", "80:0", "a:80", "70000:80", "80:80:80"] {
            assert!(validate_port_map(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn allows_double_quotes() {
        let mut spec = VmSpec {
            name: "q".into(),
            rootfs: std::env::temp_dir().canonicalize().unwrap(),
            cpus: 1,
            memory_mib: 128,
            hypervisor: None,
            exec: "/bin/sh".into(),
            args: vec!["-c".into(), "echo 'ok'".into()],
            env: vec![],
            workdir: None,
            ports: vec![],
            console_log: None,
            gpu: false,
            gpu_devices: vec![],
            gpu_remote: None,
            net: None,
        };
        assert!(spec.validate().is_ok());
        // The agent reads the command from spec.json, not the kernel command line.
        spec.args[1] = r#"echo "fine""#.into();
        assert!(spec.validate().is_ok());
        spec.hypervisor = Some("firecracker".into());
        assert!(spec.validate().is_ok());
        spec.hypervisor = Some(String::new());
        assert!(spec.validate().is_err());
    }

    #[test]
    fn pci_addresses() {
        assert_eq!(parse_pci_address("01:00.0").unwrap(), "0000:01:00.0");
        assert_eq!(parse_pci_address("0000:3B:00.1").unwrap(), "0000:3b:00.1");
        assert_eq!(parse_pci_address("10000:e1:1f.7").unwrap(), "10000:e1:1f.7");
        for bad in [
            "",
            "01:00",
            "1:2:3:4.0",
            "0000:01:20.0",
            "0000:01:00.8",
            "0000:001:00.0",
            "zz:00.0",
            "0000:01:00.0 ",
        ] {
            assert!(parse_pci_address(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn gpu_validation() {
        let mut spec = VmSpec {
            name: "g".into(),
            rootfs: std::env::temp_dir().canonicalize().unwrap(),
            cpus: 1,
            memory_mib: 128,
            hypervisor: None,
            exec: "/app.wasm".into(),
            args: vec![],
            env: vec![],
            workdir: None,
            ports: vec![],
            console_log: None,
            gpu: true,
            gpu_devices: vec!["0000:01:00.0".into()],
            gpu_remote: Some("127.0.0.1:14833".into()),
            net: None,
        };
        assert!(spec.validate().is_ok());
        spec.gpu_devices.push("0000:01:00.0".into());
        assert!(spec.validate().unwrap_err().contains("twice"));
        spec.gpu_devices = vec!["01:00.0".into()];
        assert!(spec.validate().unwrap_err().contains("0000:01:00.0"));
        spec.gpu_devices.clear();
        spec.gpu_remote = Some("gpu-host".into());
        assert!(spec.validate().is_err());
    }

    #[test]
    fn host_ports() {
        for good in ["127.0.0.1:14833", "gpu.lan:1", "[::1]:14833"] {
            assert!(validate_host_port(good).is_ok(), "{good}");
        }
        for bad in [
            "", "14833", ":14833", "h:0", "h:70000", "a b:1", "[::1:5", "h:",
        ] {
            assert!(validate_host_port(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn gpu_fields_are_optional_on_the_wire() {
        let spec: VmSpec = serde_json::from_str(
            r#"{"name":"a","rootfs":"/","cpus":1,"memory_mib":128,"exec":"/bin/true"}"#,
        )
        .unwrap();
        assert!(!spec.gpu && spec.gpu_devices.is_empty());
        let json = serde_json::to_string(&spec).unwrap();
        assert!(!json.contains("gpu"), "{json}");
    }

    #[test]
    fn protocol_wire_format() {
        let json = serde_json::to_string(&Request::Stop {
            name: "web".into(),
            force: true,
        })
        .unwrap();
        assert_eq!(json, r#"{"op":"stop","name":"web","force":true}"#);
        let req: Request = serde_json::from_str(r#"{"op":"stop","name":"web"}"#).unwrap();
        assert!(matches!(req, Request::Stop { force: false, .. }));
        let ok = serde_json::to_string(&Response::Ok).unwrap();
        assert_eq!(ok, r#"{"status":"ok"}"#);
    }
}
