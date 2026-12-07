//! microvm-shim: boots one microVM described by a spec file.
//!
//! The shim picks a backend from the `hypervisor` crate (libkrun by default on
//! macOS and Linux) and boots the VM in this process, which then exits with the
//! guest workload's exit code.
//!
//! The guest runs `microvm-agent` rather than the workload. The agent binary is
//! added to the guest's `/` without modifying the rootfs directory. The
//! directory holding `spec.json` is shared read-only with tag `microvm`, and the
//! agent reads the workload from it. Guest vsock port 1024 is exposed on the
//! host as `agent.sock` in that directory for shutdown requests.
//!
//! On macOS the binary must be signed with the `com.apple.security.hypervisor`
//! entitlement (see `entitlements.plist` and `make build`).

use std::io::ErrorKind;
use std::path::PathBuf;

use anyhow::{Context as _, Result};
use clap::Parser;
use hypervisor::{GuestFile, Share, VmConfig, VsockListener};
use microvm_types::VmSpec;

const AGENT_GUEST_PATH: &str = "microvm-agent";
const AGENT_PORT: u32 = 1024;
const SHARE_TAG: &str = "microvm";

#[derive(Parser)]
#[command(about = "Boots one microVM; the process becomes the VM")]
struct Args {
    /// VM spec as JSON, named spec.json inside a directory used only by this VM
    #[arg(long)]
    spec: PathBuf,
    /// Static Linux microvm-agent binary. Defaults to the one next to the shim.
    #[arg(long, env = "MICROVM_AGENT")]
    agent: Option<PathBuf>,
    /// Hypervisor backend. Defaults to the platform default (libkrun on macOS and Linux).
    #[arg(long, env = "MICROVM_HYPERVISOR")]
    hypervisor: Option<String>,
    /// Backend log level, 0 (off) to 5 (trace)
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=5))]
    log_level: u32,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let raw =
        std::fs::read(&args.spec).with_context(|| format!("reading {}", args.spec.display()))?;
    let spec: VmSpec = serde_json::from_slice(&raw).context("parsing VM spec")?;
    spec.validate().map_err(anyhow::Error::msg)?;
    if args.spec.file_name().is_none_or(|n| n != "spec.json") {
        anyhow::bail!("the spec file must be named spec.json");
    }
    let spec_dir = std::fs::canonicalize(&args.spec)?
        .parent()
        .context("spec path has no parent directory")?
        .to_path_buf();

    let hv = hypervisor::backend(args.hypervisor.as_deref())?;

    let agent_path = match args.agent {
        Some(path) => path,
        None => std::env::current_exe()?.with_file_name("microvm-agent"),
    };
    let agent = std::fs::read(&agent_path)
        .with_context(|| format!("reading guest agent {}", agent_path.display()))?;
    // Backends may keep a pointer to the bytes for the life of the VM.
    let agent: &'static [u8] = Box::leak(agent.into_boxed_slice());

    let agent_socket = spec_dir.join("agent.sock");
    match std::fs::remove_file(&agent_socket) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("removing {}", agent_socket.display()));
        }
    }

    // The agent applies the command, environment and working directory from spec.json.
    let config = VmConfig {
        cpus: spec.cpus,
        memory_mib: spec.memory_mib,
        rootfs: spec.rootfs.clone(),
        root_files: vec![GuestFile {
            path: AGENT_GUEST_PATH.to_string(),
            data: agent,
            mode: 0o100755,
        }],
        shares: vec![Share {
            tag: SHARE_TAG.to_string(),
            host_dir: spec_dir,
            read_only: true,
        }],
        vsock_listeners: vec![VsockListener {
            port: AGENT_PORT,
            host_socket: agent_socket,
        }],
        ports: spec.ports.clone(),
        init: format!("/{AGENT_GUEST_PATH}"),
        console_log: spec.console_log.clone(),
        log_level: args.log_level,
    };
    let err = hv.boot(&config);
    Err(anyhow::Error::new(err).context(format!(
        "booting microVM {} with {}",
        spec.name,
        hv.name()
    )))
}
