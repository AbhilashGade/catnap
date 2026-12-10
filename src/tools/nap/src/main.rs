//! nap: command-line client for napd.

use std::fs::{self, File, Permissions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use catnap_types::{Paths, Request, Response, VmSpec};
use clap::{Args, Parser, Subcommand};

mod ctl;
mod exec;
mod mesh;
mod mount;
mod share;

const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

#[derive(Parser)]
#[command(name = "nap", about = "Create and manage microVMs")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Boot a microVM from a root filesystem directory
    Run(RunArgs),
    /// List microVMs managed by napd
    Ps,
    /// Stop a microVM. Without --force the guest gets an orderly shutdown request
    Stop {
        name: String,
        #[arg(long)]
        force: bool,
    },
    /// Remove a stopped microVM and its logs
    Rm { name: String },
    /// Print a microVM's console output
    Logs {
        name: String,
        #[arg(short, long)]
        follow: bool,
    },
    /// Run a command in a running microVM (-it for an interactive shell)
    Exec(exec::ExecArgs),
    /// Attach a host folder to a running microVM
    Mount(mount::MountArgs),
    /// Detach a folder attached with `nap mount`
    Unmount(mount::UnmountArgs),
    /// Drop cached data of a remote mounted with --cache, so remote changes show up
    Refresh(mount::RefreshArgs),
    /// Manage a multi-host mesh's certificate authority
    #[command(subcommand)]
    Mesh(mesh::MeshCmd),
    /// List the nodes of napd's mesh
    Peers,
    /// Hand files and directories to other nodes and their VMs
    #[command(subcommand)]
    Share(share::ShareCmd),
    /// Send VM root filesystems to other nodes
    #[command(subcommand)]
    Image(share::ImageCmd),
    /// Save credentials for the control plane (from `nap mesh issue-user`)
    Login(ctl::LoginArgs),
    /// Who the control plane thinks you are
    Whoami,
    /// Control plane status
    #[command(subcommand)]
    Control(ctl::ControlCmd),
    /// Services: replicated VMs the control plane schedules
    #[command(subcommand)]
    Svc(ctl::SvcCmd),
    /// Relationships that decide who may do what (ReBAC)
    #[command(subcommand)]
    Rel(ctl::RelCmd),
}

#[derive(Args)]
struct RunArgs {
    /// Name of the microVM
    #[arg(long)]
    name: String,
    /// Host directory to use as the guest root filesystem
    #[arg(long)]
    rootfs: PathBuf,
    #[arg(long, default_value_t = 1)]
    cpus: u8,
    /// Memory in MiB
    #[arg(long, default_value_t = 512)]
    memory: u32,
    /// VMM backend: libkrun, firecracker, qemu-riscv64, cloud-hypervisor, or
    /// wasm-kernel (a Linux kernel compiled to WebAssembly, run by Node)
    #[arg(long, env = "CATNAP_HYPERVISOR")]
    hypervisor: Option<String>,
    /// Shorthand for --hypervisor wasm-kernel
    #[arg(long, conflicts_with = "hypervisor")]
    wasm: bool,
    /// Give the guest Vulkan on the host GPU: virtio-gpu with Venus (libkrun), or
    /// unkernel's Vulkan driver over WebGPU (wasm-kernel)
    #[arg(long)]
    gpu: bool,
    /// Pass a host PCI GPU bound to vfio-pci through to the guest, e.g. 0000:01:00.0
    /// (firecracker, qemu-riscv64, cloud-hypervisor; repeatable)
    #[arg(long = "gpu-device", value_name = "PCI_ADDRESS")]
    gpu_devices: Vec<String>,
    /// Forward the guest's CUDA calls to a SCUDA server (default 127.0.0.1:14833)
    /// over vsock, with no GPU in the guest (firecracker, cloud-hypervisor)
    #[arg(long, value_name = "HOST:PORT", num_args = 0..=1, default_missing_value = "127.0.0.1:14833")]
    gpu_remote: Option<String>,
    /// Give the VM a network interface on napd's bridge, with outbound access
    /// (firecracker, qemu-riscv64, cloud-hypervisor; napd needs --network)
    #[arg(long)]
    net: bool,
    /// Restrict outbound traffic to this destination (repeatable; implies --net):
    /// api.example.com:443, *.example.com, 10.0.0.0/8:5432, 1.1.1.1:53/udp
    #[arg(long, value_name = "DEST")]
    allow: Vec<String>,
    /// Network interface with no outbound access, only <vm>.catnap names (implies --net)
    #[arg(long, conflicts_with = "allow")]
    no_egress: bool,
    /// Put the VM in a group (repeatable; implies --net). VMs that share a
    /// group can reach each other, on this host or across the mesh
    #[arg(long = "group", value_name = "NAME")]
    groups: Vec<String>,
    /// Publish a guest TCP port on the host (repeatable)
    #[arg(short = 'p', long = "publish", value_name = "HOST:GUEST")]
    ports: Vec<String>,
    /// Set a guest environment variable (repeatable)
    #[arg(short, long, value_name = "KEY=VALUE")]
    env: Vec<String>,
    /// Working directory inside the guest
    #[arg(short, long)]
    workdir: Option<String>,
    /// Run in the foreground with the guest console on this terminal, without napd
    #[arg(short, long)]
    interactive: bool,
    /// Command to run in the guest, after `--`
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

fn main() -> ExitCode {
    match run_cli() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("nap: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli() -> Result<ExitCode> {
    let cli = Cli::parse();
    let paths = Paths::from_env().map_err(anyhow::Error::msg)?;
    match cli.command {
        Cmd::Run(args) => return run(&paths, args),
        Cmd::Ps => ps(&paths)?,
        Cmd::Mesh(cmd) => mesh::run(cmd)?,
        Cmd::Peers => mesh::peers(&paths)?,
        Cmd::Share(cmd) => share::share(&paths, cmd)?,
        Cmd::Image(cmd) => share::image(&paths, cmd)?,
        Cmd::Login(a) => ctl::login(&paths, a)?,
        Cmd::Whoami => ctl::whoami(&paths)?,
        Cmd::Control(cmd) => ctl::control(&paths, cmd)?,
        Cmd::Svc(cmd) => ctl::svc(&paths, cmd)?,
        Cmd::Rel(cmd) => ctl::rel(&paths, cmd)?,
        Cmd::Stop { name, force } => {
            request(
                &paths,
                &Request::Stop {
                    name: name.clone(),
                    force,
                },
            )?;
            println!("stopping {name}");
        }
        Cmd::Rm { name } => {
            request(&paths, &Request::Remove { name: name.clone() })?;
            println!("removed {name}");
        }
        Cmd::Logs { name, follow } => logs(&paths, &name, follow)?,
        Cmd::Exec(args) => return exec::exec(&paths, args),
        Cmd::Mount(args) => mount::mount(&paths, args)?,
        Cmd::Unmount(args) => mount::unmount(&paths, args)?,
        Cmd::Refresh(args) => mount::refresh(&paths, args)?,
    }
    Ok(ExitCode::SUCCESS)
}

fn run(paths: &Paths, args: RunArgs) -> Result<ExitCode> {
    let rootfs = fs::canonicalize(&args.rootfs)
        .with_context(|| format!("rootfs {}", args.rootfs.display()))?;
    let hypervisor = if args.wasm {
        Some(catnap_types::WASM_KERNEL.to_string())
    } else {
        args.hypervisor
    };
    let gpu_devices = args
        .gpu_devices
        .iter()
        .map(|device| catnap_types::parse_pci_address(device))
        .collect::<Result<Vec<_>, _>>()
        .map_err(anyhow::Error::msg)?;
    let mut env = args.env;
    if !env.iter().any(|e| e.starts_with("PATH=")) {
        env.push(DEFAULT_PATH.to_string());
    }
    if args.interactive
        && !env.iter().any(|e| e.starts_with("TERM="))
        && let Ok(term) = std::env::var("TERM")
    {
        env.push(format!("TERM={term}"));
    }
    let (exec, rest) = args
        .command
        .split_first()
        .context("a command is required")?;
    let spec = VmSpec {
        name: args.name,
        rootfs,
        cpus: args.cpus,
        memory_mib: args.memory,
        hypervisor,
        exec: exec.clone(),
        args: rest.to_vec(),
        env,
        workdir: args.workdir,
        ports: args.ports,
        console_log: None,
        gpu: args.gpu,
        gpu_devices,
        gpu_remote: args.gpu_remote,
        net: (args.net || args.no_egress || !args.allow.is_empty() || !args.groups.is_empty())
            .then_some({
                catnap_types::net::NetSpec {
                    egress: if args.no_egress {
                        catnap_types::net::Egress::Off
                    } else if args.allow.is_empty() {
                        catnap_types::net::Egress::Open
                    } else {
                        catnap_types::net::Egress::Restricted
                    },
                    allow: args.allow,
                    groups: args.groups,
                    assigned: None,
                }
            }),
    };
    spec.validate().map_err(anyhow::Error::msg)?;
    if args.interactive {
        if spec.net.is_some() {
            bail!(
                "--net, --allow, --no-egress and --group need napd, which sets up the network; drop -i and use nap logs"
            );
        }
        return run_interactive(paths, &spec);
    }
    match request(
        paths,
        &Request::Run {
            spec: Box::new(spec),
        },
    )? {
        Response::Vm { vm } => {
            let pid = vm.pid.map_or_else(|| "?".to_string(), |p| p.to_string());
            println!("{} started (pid {pid})", vm.name);
        }
        other => bail!("unexpected response from napd: {other:?}"),
    }
    Ok(ExitCode::SUCCESS)
}

/// Runs the shim in the foreground so the guest console uses this terminal.
fn run_interactive(paths: &Paths, spec: &VmSpec) -> Result<ExitCode> {
    let parent = paths.root().join("interactive");
    fs::create_dir_all(&parent)?;
    fs::set_permissions(paths.root(), Permissions::from_mode(0o700))?;
    fs::set_permissions(&parent, Permissions::from_mode(0o700))?;
    // The shim shares this directory with the guest, so it holds only this run's files.
    let dir = parent.join(format!("{}-{}", spec.name, std::process::id()));
    fs::create_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let spec_path = dir.join("spec.json");
    fs::write(&spec_path, serde_json::to_vec_pretty(spec)?)?;
    let mut shim = Command::new(shim_path()?);
    shim.arg("--spec").arg(&spec_path).env(
        "DYLD_FALLBACK_LIBRARY_PATH",
        catnap_types::shim_library_fallback_path(),
    );
    if let Some(hypervisor) = &spec.hypervisor {
        shim.arg("--hypervisor").arg(hypervisor);
    }
    let status = shim.status();
    for file in ["spec.json", "agent.sock"] {
        let _ = fs::remove_file(dir.join(file));
    }
    let _ = fs::remove_dir(&dir);
    let status = status.context("starting catnap-shim")?;
    Ok(ExitCode::from(
        status.code().unwrap_or(1).clamp(0, 255) as u8
    ))
}

fn shim_path() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("CATNAP_SHIM") {
        return Ok(path.into());
    }
    Ok(std::env::current_exe()?.with_file_name("catnap-shim"))
}

pub(crate) fn request(paths: &Paths, req: &Request) -> Result<Response> {
    let socket = paths.socket();
    let stream = UnixStream::connect(&socket)
        .with_context(|| format!("cannot reach napd at {} (is it running?)", socket.display()))?;
    let mut writer = &stream;
    serde_json::to_writer(&mut writer, req)?;
    writer.write_all(b"\n")?;
    let mut line = String::new();
    BufReader::new(&stream).read_line(&mut line)?;
    if line.is_empty() {
        bail!("napd closed the connection without answering");
    }
    match serde_json::from_str(&line).context("parsing napd response")? {
        Response::Error { message } => bail!(message),
        response => Ok(response),
    }
}

fn ps(paths: &Paths) -> Result<()> {
    let Response::Vms { vms } = request(paths, &Request::List)? else {
        bail!("unexpected response from napd");
    };
    println!(
        "{:<20} {:<16} {:>7} {:>4} {:>7}  {:<15} {:<20} COMMAND",
        "NAME", "STATE", "PID", "CPUS", "MEMORY", "ADDRESS", "PORTS"
    );
    for vm in vms {
        let state = vm.state.to_string();
        let pid = vm.pid.map_or_else(|| "-".to_string(), |p| p.to_string());
        let ports = if vm.ports.is_empty() {
            "-".to_string()
        } else {
            vm.ports.join(",")
        };
        let ip = vm.ip.map_or_else(|| "-".to_string(), |ip| ip.to_string());
        println!(
            "{:<20} {:<16} {:>7} {:>4} {:>6}M  {:<15} {:<20} {}",
            vm.name, state, pid, vm.cpus, vm.memory_mib, ip, ports, vm.command
        );
    }
    Ok(())
}

fn logs(paths: &Paths, name: &str, follow: bool) -> Result<()> {
    catnap_types::validate_name(name).map_err(anyhow::Error::msg)?;
    let path = paths.console_log(name);
    let mut file = File::open(&path)
        .with_context(|| format!("no console log for {name} at {}", path.display()))?;
    let mut stdout = io::stdout().lock();
    io::copy(&mut file, &mut stdout)?;
    if follow {
        loop {
            stdout.flush()?;
            thread::sleep(Duration::from_millis(250));
            io::copy(&mut file, &mut stdout)?;
        }
    }
    Ok(())
}
