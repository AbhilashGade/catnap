//! microvmd: the daemon that starts, tracks and stops microVMs.
//!
//! Clients send one JSON `Request` per line over `~/.microvm/microvmd.sock`
//! and get one JSON `Response` line back. Each microVM runs in its own
//! `microvm-shim` process, because libkrun takes over the process that boots it.

use std::collections::HashMap;
use std::fs::{self, File, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use clap::Parser;
use microvm_types::{Paths, Request, Response, VmInfo, VmSpec, VmState};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Command;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Mutex, mpsc};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

/// How long `stop` waits for an orderly shutdown before sending SIGKILL.
const STOP_GRACE: Duration = Duration::from_secs(10);

#[derive(Parser)]
#[command(about = "Starts, tracks and stops libkrun microVMs")]
struct Args {
    /// Signed microvm-shim binary. Defaults to the one next to microvmd.
    #[arg(long, env = "MICROVM_SHIM")]
    shim: Option<PathBuf>,
}

struct Vm {
    spec: VmSpec,
    state: VmState,
    pid: Option<u32>,
    /// Signals for the task that owns the shim process. Going through that task,
    /// instead of calling kill(pid) here, avoids signalling a reused pid.
    signals: mpsc::UnboundedSender<i32>,
}

impl Vm {
    fn info(&self) -> VmInfo {
        VmInfo {
            name: self.spec.name.clone(),
            state: self.state,
            pid: self.pid,
            cpus: self.spec.cpus,
            memory_mib: self.spec.memory_mib,
            ports: self.spec.ports.clone(),
            command: self.spec.command_line(),
        }
    }
}

struct Daemon {
    paths: Paths,
    shim: PathBuf,
    vms: Mutex<HashMap<String, Vm>>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    let paths = Paths::from_env().map_err(anyhow::Error::msg)?;
    let shim = match args.shim {
        Some(path) => path,
        None => std::env::current_exe()?.with_file_name("microvm-shim"),
    };
    if !shim.is_file() {
        bail!("shim binary not found at {}", shim.display());
    }
    create_private_dir(paths.root())?;
    create_private_dir(&paths.vms_dir())?;
    let socket = paths.socket();
    let listener = bind_socket(&socket).await?;
    info!(socket = %socket.display(), shim = %shim.display(), "microvmd listening");

    let daemon = Arc::new(Daemon {
        paths,
        shim,
        vms: Mutex::new(HashMap::new()),
    });
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let daemon = Arc::clone(&daemon);
                    tokio::spawn(async move {
                        if let Err(err) = daemon.serve(stream).await {
                            warn!("client connection failed: {err:#}");
                        }
                    });
                }
                Err(err) => warn!("accept failed: {err}"),
            },
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
        }
    }
    info!("shutting down, stopping running microVMs");
    daemon.stop_all().await;
    let _ = fs::remove_file(&socket);
    Ok(())
}

fn create_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    fs::set_permissions(dir, Permissions::from_mode(0o700))
        .with_context(|| format!("setting permissions on {}", dir.display()))
}

async fn bind_socket(path: &Path) -> Result<UnixListener> {
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            bail!(
                "another microvmd is already listening on {}",
                path.display()
            );
        }
        fs::remove_file(path)
            .with_context(|| format!("removing stale socket {}", path.display()))?;
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Asks the guest agent (vsock port 1024, exposed as `agent.sock`) to stop the workload.
async fn request_agent_shutdown(socket: &Path) -> Result<()> {
    let attempt = async {
        let mut stream = UnixStream::connect(socket).await?;
        stream.write_all(b"{\"op\":\"shutdown\"}\n").await?;
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).await?;
        anyhow::ensure!(line.contains(r#""status":"ok""#), "agent replied {line:?}");
        anyhow::Ok(())
    };
    tokio::time::timeout(Duration::from_secs(2), attempt)
        .await
        .context("timed out waiting for the guest agent")?
}

impl Daemon {
    async fn serve(self: Arc<Self>, stream: UnixStream) -> Result<()> {
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        while let Some(line) = lines.next_line().await? {
            let response = match serde_json::from_str::<Request>(&line) {
                Ok(request) => self.handle(request).await,
                Err(err) => Response::Error {
                    message: format!("invalid request: {err}"),
                },
            };
            let mut out = serde_json::to_vec(&response)?;
            out.push(b'\n');
            writer.write_all(&out).await?;
        }
        Ok(())
    }

    async fn handle(self: &Arc<Self>, request: Request) -> Response {
        let result = match request {
            Request::Run { spec } => self.run(spec).await.map(|vm| Response::Vm { vm }),
            Request::List => Ok(Response::Vms {
                vms: self.list().await,
            }),
            Request::Stop { name, force } => self.stop(&name, force).await.map(|()| Response::Ok),
            Request::Remove { name } => self.remove(&name).await.map(|()| Response::Ok),
        };
        result.unwrap_or_else(|err| Response::Error {
            message: format!("{err:#}"),
        })
    }

    async fn run(self: &Arc<Self>, mut spec: VmSpec) -> Result<VmInfo> {
        spec.validate().map_err(anyhow::Error::msg)?;
        let mut vms = self.vms.lock().await;
        if vms.get(&spec.name).is_some_and(|vm| vm.state.is_active()) {
            bail!("microVM {} is already running", spec.name);
        }
        let dir = self.paths.vm_dir(&spec.name);
        create_private_dir(&dir)?;
        let console_log = self.paths.console_log(&spec.name);
        File::create(&console_log)
            .with_context(|| format!("creating {}", console_log.display()))?;
        spec.console_log = Some(console_log);
        let spec_path = dir.join("spec.json");
        fs::write(&spec_path, serde_json::to_vec_pretty(&spec)?)?;
        let shim_log = File::create(dir.join("shim.log"))?;

        let mut child = Command::new(&self.shim)
            .arg("--spec")
            .arg(&spec_path)
            .env(
                "DYLD_FALLBACK_LIBRARY_PATH",
                microvm_types::shim_library_fallback_path(),
            )
            .stdin(Stdio::null())
            .stdout(shim_log.try_clone()?)
            .stderr(shim_log)
            // Own process group, so Ctrl-C on the daemon's terminal doesn't kill VMs abruptly.
            .process_group(0)
            .spawn()
            .with_context(|| format!("starting {}", self.shim.display()))?;
        let pid = child.id();
        let (signals, mut signal_rx) = mpsc::unbounded_channel::<i32>();
        let name = spec.name.clone();
        info!(%name, ?pid, "microVM started");
        let vm = Vm {
            spec,
            state: VmState::Running,
            pid,
            signals,
        };
        let info = vm.info();
        vms.insert(name.clone(), vm);
        drop(vms);

        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            let status = loop {
                tokio::select! {
                    status = child.wait() => break status,
                    Some(sig) = signal_rx.recv() => {
                        // child.id() is None once the process has been reaped.
                        if let Some(pid) = child.id().and_then(|p| i32::try_from(p).ok()) {
                            // SAFETY: plain syscall on a child we spawned and have not reaped.
                            unsafe { libc::kill(pid, sig) };
                        }
                    }
                }
            };
            let code = match status {
                Ok(status) => status.code(),
                Err(err) => {
                    warn!(%name, "waiting for shim failed: {err}");
                    None
                }
            };
            info!(%name, ?code, "microVM exited");
            if let Some(vm) = daemon.vms.lock().await.get_mut(&name)
                && vm.pid == pid
            {
                vm.state = VmState::Exited { code };
                vm.pid = None;
            }
        });
        Ok(info)
    }

    async fn list(&self) -> Vec<VmInfo> {
        let mut vms: Vec<VmInfo> = self.vms.lock().await.values().map(Vm::info).collect();
        vms.sort_by(|a, b| a.name.cmp(&b.name));
        vms
    }

    async fn stop(self: &Arc<Self>, name: &str, force: bool) -> Result<()> {
        let mut vms = self.vms.lock().await;
        let vm = vms
            .get_mut(name)
            .with_context(|| format!("no microVM named {name}"))?;
        if !vm.state.is_active() {
            bail!("microVM {name} is not running");
        }
        if force {
            vm.signals
                .send(libc::SIGKILL)
                .context("the shim monitor task has exited")?;
        } else if let Err(err) =
            request_agent_shutdown(&self.paths.vm_dir(name).join("agent.sock")).await
        {
            // Fall back to libkrun's power key, which SIGTERM to the shim triggers.
            warn!(%name, "guest agent unreachable ({err:#}), sending SIGTERM");
            vm.signals
                .send(libc::SIGTERM)
                .context("the shim monitor task has exited")?;
        }
        vm.state = VmState::Stopping;
        if !force {
            // The guest may ignore the shutdown request, so escalate after a grace period.
            // The sender only reaches this VM's monitor task, which never signals a
            // reaped pid, so a late SIGKILL can't hit an unrelated process.
            let signals = vm.signals.clone();
            let pid = vm.pid;
            let name = name.to_string();
            let daemon = Arc::clone(self);
            tokio::spawn(async move {
                tokio::time::sleep(STOP_GRACE).await;
                let still_running = daemon
                    .vms
                    .lock()
                    .await
                    .get(&name)
                    .is_some_and(|vm| vm.state.is_active() && vm.pid == pid);
                if still_running {
                    warn!(%name, "no orderly shutdown after {STOP_GRACE:?}, killing");
                    let _ = signals.send(libc::SIGKILL);
                }
            });
        }
        Ok(())
    }

    async fn remove(&self, name: &str) -> Result<()> {
        microvm_types::validate_name(name).map_err(anyhow::Error::msg)?;
        let mut vms = self.vms.lock().await;
        if vms.get(name).is_some_and(|vm| vm.state.is_active()) {
            bail!("microVM {name} is running; stop it first");
        }
        let known = vms.remove(name).is_some();
        let dir = self.paths.vm_dir(name);
        if dir.exists() {
            fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
        } else if !known {
            bail!("no microVM named {name}");
        }
        Ok(())
    }

    async fn signal_active(&self, sig: i32) {
        for vm in self
            .vms
            .lock()
            .await
            .values()
            .filter(|vm| vm.state.is_active())
        {
            let _ = vm.signals.send(sig);
        }
    }

    async fn any_active(&self) -> bool {
        self.vms
            .lock()
            .await
            .values()
            .any(|vm| vm.state.is_active())
    }

    async fn stop_all(&self) {
        self.signal_active(libc::SIGTERM).await;
        for _ in 0..100 {
            if !self.any_active().await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        warn!("microVMs still running after 10s, killing them");
        self.signal_active(libc::SIGKILL).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}
