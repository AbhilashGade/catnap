//! Types shared by the CLI, the daemon and the shim: the VM spec, the control
//! protocol (one JSON object per line over a Unix socket) and on-disk paths.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const MAX_NAME_LEN: usize = 63;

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
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Response {
    Ok,
    Vm { vm: VmInfo },
    Vms { vms: Vec<VmInfo> },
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
