//! napd: the daemon that starts, tracks and stops microVMs.
//!
//! Clients send one JSON `Request` per line over `~/.catnap/napd.sock`
//! and get one JSON `Response` line back. Each microVM runs in its own
//! `catnap-shim` process, because libkrun takes over the process that boots it.

use std::collections::HashMap;
use std::fs::{self, File, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use catnap_types::{Paths, Request, Response, VmInfo, VmSpec, VmState};
use clap::Parser;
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
    /// Signed catnap-shim binary. Defaults to the one next to napd.
    #[arg(long, env = "CATNAP_SHIM")]
    shim: Option<PathBuf>,
    /// Give VMs started with `nap run --net` an interface on a host bridge,
    /// with NAT, egress policy and a DNS proxy. Linux, as root.
    #[arg(long)]
    network: bool,
    /// Subnet for VM addresses; the bridge takes the first address.
    #[arg(
        long,
        value_name = "CIDR",
        default_value = "10.88.0.0/24",
        requires = "network"
    )]
    subnet: String,
    /// DNS server the proxy forwards to. Defaults to the first nameserver in /etc/resolv.conf.
    #[arg(long, value_name = "IP:PORT")]
    dns_upstream: Option<std::net::SocketAddr>,
    /// Join a multi-host mesh with the node files in DIR (from `nap mesh
    /// issue`). VM addresses then come from the node's slot in the overlay,
    /// and `--subnet` is ignored. Implies --network.
    #[arg(long, value_name = "DIR")]
    mesh: Option<PathBuf>,
    /// Underlay address other nodes reach this one at, for WireGuard
    /// (the cluster's WireGuard port is used if PORT is omitted).
    #[arg(long, value_name = "IP[:PORT]", requires = "mesh")]
    advertise: Option<String>,
    /// Address the join service listens on. Defaults to the advertised IP.
    #[arg(long, value_name = "IP", requires = "mesh")]
    listen: Option<std::net::IpAddr>,
    /// Join service of an existing member (`IP[:PORT]`); repeatable.
    #[arg(long, value_name = "IP[:PORT]", requires = "mesh")]
    join: Vec<String>,
    /// Serve the host's Nix store as a binary cache to VMs (`http://host.catnap/nix`,
    /// configured in their /etc/nix/nix.conf) and, in a mesh, to other nodes;
    /// paths this node lacks are fetched from peers. Needs `nix` on the host.
    #[arg(long)]
    nix_cache: bool,
    /// Nix store to serve (a `--store` URL), instead of /nix/store
    #[arg(long, value_name = "STORE", requires = "nix_cache")]
    nix_store: Option<String>,
    /// Only ask peers with these tags for Nix paths (repeatable; default every peer)
    #[arg(long, value_name = "SELECTOR", requires = "nix_cache")]
    nix_from: Vec<String>,
    /// Largest share this node fetches or accepts from a VM (K, M, G suffixes)
    #[arg(long, value_name = "SIZE", default_value = "1G", value_parser = parse_size)]
    share_max_size: u64,
    /// Most share content this node keeps before it stops fetching (K, M, G suffixes)
    #[arg(long, value_name = "SIZE", default_value = "20G", value_parser = parse_size)]
    share_quota: u64,
    /// Node certificate tag that says where a node is. Gossip, fetches and
    /// the scheduler's spreading prefer peers with the same value.
    #[arg(long, value_name = "TAG", default_value = "zone", requires = "mesh")]
    locality: String,
    /// On control nodes: move replicas off a node that has been down this
    /// many seconds
    #[arg(long, value_name = "SECONDS", default_value_t = 30, requires = "mesh")]
    reschedule_after: u64,
    /// Where a control node serves the control API (default: the advertised
    /// address and the cluster's control port)
    #[arg(long, value_name = "IP:PORT", requires = "mesh")]
    control_listen: Option<std::net::SocketAddr>,
    /// Userspace WireGuard command for kernels without WireGuard, e.g.
    /// "wireguard-go -f"; the interface name is appended.
    #[arg(long, value_name = "COMMAND", requires = "mesh")]
    wg_userspace: Option<String>,
}

/// A byte count with an optional K, M or G (powers of 1024) suffix.
fn parse_size(text: &str) -> Result<u64, String> {
    let (digits, shift) = match text.as_bytes().last() {
        Some(b'K' | b'k') => (&text[..text.len() - 1], 10),
        Some(b'M' | b'm') => (&text[..text.len() - 1], 20),
        Some(b'G' | b'g') => (&text[..text.len() - 1], 30),
        _ => (text, 0),
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(1 << shift))
        .ok_or_else(|| format!("{text:?} is not a size like 512M or 2G"))
}

/// `IP` or `IP:PORT`, with `default_port` for the first form.
#[cfg(target_os = "linux")]
fn socket_addr(text: &str, default_port: u16) -> Result<std::net::SocketAddr> {
    if let Ok(addr) = text.parse() {
        return Ok(addr);
    }
    let ip: std::net::IpAddr = text
        .parse()
        .with_context(|| format!("{text:?} is not IP or IP:PORT"))?;
    Ok((ip, default_port).into())
}

#[cfg(target_os = "linux")]
mod agent;
#[cfg(target_os = "linux")]
mod node;

#[cfg(target_os = "linux")]
struct NetworkParts {
    network: Option<Arc<catnet::Network>>,
    mesh: Option<Arc<catnet::mesh::Mesh>>,
    files: Option<Arc<catnet::files::Files>>,
    control: Option<Arc<control::replica::Replica>>,
    announce: Option<Arc<node::NodeAnnounce>>,
}

#[cfg(target_os = "linux")]
async fn start_network(args: &Args, paths: &Paths) -> Result<NetworkParts> {
    use catnet::files::{Files, FilesConfig, NixConfig};
    use catnet::mesh::{Announce, Identity, Mesh, MeshConfig};
    if !args.network && args.mesh.is_none() {
        if args.nix_cache {
            bail!("--nix-cache needs --network or --mesh");
        }
        return Ok(NetworkParts {
            network: None,
            mesh: None,
            files: None,
            control: None,
            announce: None,
        });
    }
    let id = args.mesh.as_deref().map(Identity::load).transpose()?;
    let config = match &id {
        Some(id) => id.network_config(args.dns_upstream)?,
        None => catnet::Config::new(Some(&args.subnet), args.dns_upstream)?,
    };
    let network = catnet::Network::start(config)
        .await
        .context("setting up VM networking (napd --network and --mesh need root)")?;
    let node = match &id {
        Some(id) => id.cert.body.name.clone(),
        None => hostname(),
    };
    let files = Files::start(
        FilesConfig {
            dir: paths.root().join("files"),
            images_dir: paths.root().join("rootfs"),
            node,
            max_size: args.share_max_size,
            quota: args.share_quota,
            nix: args.nix_cache.then(|| NixConfig {
                store: args.nix_store.clone(),
                from: if args.nix_from.is_empty() {
                    vec!["*".into()]
                } else {
                    args.nix_from.clone()
                },
            }),
        },
        Arc::clone(&network),
    )
    .await
    .context("starting the file service")?;
    let Some(id) = id else {
        return Ok(NetworkParts {
            network: Some(network),
            mesh: None,
            files: Some(files),
            control: None,
            announce: None,
        });
    };
    let dir = args.mesh.clone().expect("mesh dir");
    let Some(advertise) = &args.advertise else {
        bail!("--mesh needs --advertise IP[:PORT], the address other nodes reach this one at");
    };
    let advertise = socket_addr(advertise, id.cluster.wg_port)?;
    let join = args
        .join
        .iter()
        .map(|j| socket_addr(j, id.cluster.gossip_port))
        .collect::<Result<Vec<_>>>()?;
    let wg_userspace = match &args.wg_userspace {
        Some(cmd) => {
            let words: Vec<String> = cmd.split_whitespace().map(String::from).collect();
            if words.is_empty() {
                bail!("--wg-userspace is empty");
            }
            Some(words)
        }
        None => None,
    };
    let config = MeshConfig {
        dir,
        listen: args.listen.unwrap_or(advertise.ip()),
        advertise,
        join,
        wg_userspace,
        locality: Some(args.locality.clone()),
    };
    let node_announce = node::NodeAnnounce::new(Arc::clone(&files));
    let announce: Arc<dyn Announce> = node_announce.clone();
    let mesh = Mesh::start(config, id, Arc::clone(&network), Some(announce))
        .await
        .context("joining the mesh")?;
    files.attach_mesh(Arc::clone(&mesh)).await?;
    let control = start_control(args, paths, &mesh, advertise, &node_announce).await?;
    Ok(NetworkParts {
        network: Some(network),
        mesh: Some(mesh),
        files: Some(files),
        control,
        announce: Some(node_announce),
    })
}

/// On a control slot: the Paxos replica and the control API.
#[cfg(target_os = "linux")]
async fn start_control(
    args: &Args,
    paths: &Paths,
    mesh: &Arc<catnet::mesh::Mesh>,
    advertise: std::net::SocketAddr,
    announce: &Arc<node::NodeAnnounce>,
) -> Result<Option<Arc<control::replica::Replica>>> {
    use control::replica::{Peers, Replica};
    let cluster = mesh.cluster().clone();
    let slot = mesh.cert().body.slot;
    if !cluster.is_control(slot) {
        return Ok(None);
    }
    let dir = args.mesh.as_deref().expect("mesh dir");
    let ca_pem = cluster
        .x509_ca
        .as_deref()
        .context("cluster.json has no X.509 CA (nap mesh x509)")?;
    let read = |name: &str| {
        fs::read_to_string(dir.join(name)).with_context(|| {
            format!("reading {name}; reissue this node's certificate with a CA that has an X.509 certificate")
        })
    };
    let tls = control::pki::server_config(ca_pem, &read("node.crt.pem")?, &read("node.key.pem")?)?;
    let mut addrs = std::collections::BTreeMap::new();
    for &s in &cluster.control {
        addrs.insert(
            u64::from(s),
            std::net::SocketAddr::from((cluster.tunnel_ip(s)?, cluster.paxos_port())),
        );
    }
    let state_dir = paths.root().join("control");
    create_private_dir(&state_dir)?;
    let replica = Replica::start(
        Peers {
            me: u64::from(slot),
            addrs,
        },
        &state_dir.join("paxos.journal"),
    )
    .await?;
    let listen = args
        .control_listen
        .unwrap_or_else(|| std::net::SocketAddr::from((advertise.ip(), cluster.control_port)));
    let crl_mesh = Arc::clone(mesh);
    let (obs_mesh, obs_node) = (Arc::clone(mesh), Arc::clone(announce));
    control::api::Server::start(
        listen,
        tls,
        Arc::clone(&replica),
        Arc::new(move |serial| crl_mesh.revoked(serial)),
        Arc::new(move || node::observed(&obs_mesh, &obs_node)),
    )
    .await?;
    replica.start_scheduler(
        node::MeshNodes::new(Arc::clone(mesh)),
        Duration::from_secs(args.reschedule_after),
    );
    Ok(Some(replica))
}

#[cfg(target_os = "linux")]
fn hostname() -> String {
    let raw = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let name: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    if catnap_types::validate_name(&name).is_ok() {
        name
    } else {
        "node".into()
    }
}

/// Backends that attach a VM to a TAP device on the bridge.
const NETWORKED_BACKENDS: [&str; 3] = ["firecracker", "qemu-riscv64", "cloud-hypervisor"];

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
            ip: self
                .spec
                .net
                .as_ref()
                .and_then(|n| n.assigned.as_ref())
                .filter(|_| self.state.is_active())
                .map(|a| a.ip),
        }
    }
}

struct Daemon {
    paths: Paths,
    shim: PathBuf,
    vms: Mutex<HashMap<String, Vm>>,
    #[cfg(target_os = "linux")]
    network: Option<Arc<catnet::Network>>,
    #[cfg(target_os = "linux")]
    mesh: Option<Arc<catnet::mesh::Mesh>>,
    #[cfg(target_os = "linux")]
    files: Option<Arc<catnet::files::Files>>,
    /// The control-plane replica, on control nodes.
    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    control: Option<Arc<control::replica::Replica>>,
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
    let shim = match args.shim.clone() {
        Some(path) => path,
        None => std::env::current_exe()?.with_file_name("catnap-shim"),
    };
    if !shim.is_file() {
        bail!("shim binary not found at {}", shim.display());
    }
    create_private_dir(paths.root())?;
    create_private_dir(&paths.vms_dir())?;
    let socket = paths.socket();
    let listener = bind_socket(&socket).await?;
    info!(socket = %socket.display(), shim = %shim.display(), "napd listening");

    let vms = load_vms(&paths);
    info!(count = vms.len(), "loaded microVMs from disk");
    #[cfg(target_os = "linux")]
    let NetworkParts {
        network,
        mesh,
        files,
        control,
        announce,
    } = start_network(&args, &paths).await?;
    #[cfg(not(target_os = "linux"))]
    if args.network || args.mesh.is_some() || args.nix_cache {
        bail!("--network, --mesh and --nix-cache are only available on Linux");
    }
    let daemon = Arc::new(Daemon {
        paths,
        shim,
        vms: Mutex::new(vms),
        #[cfg(target_os = "linux")]
        network,
        #[cfg(target_os = "linux")]
        mesh,
        #[cfg(target_os = "linux")]
        files,
        #[cfg(target_os = "linux")]
        control,
    });
    // Every node with a control plane to talk to runs the replicas it's assigned.
    #[cfg(target_os = "linux")]
    if let (Some(mesh), Some(announce), Some(dir)) = (&daemon.mesh, &announce, &args.mesh) {
        if !mesh.cluster().control.is_empty() {
            let agent = agent::Agent::start(
                Arc::clone(&daemon),
                Arc::clone(mesh),
                dir,
                daemon.paths.root().join("rootfs"),
            )?;
            announce.set_agent(agent);
        }
    }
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
    #[cfg(target_os = "linux")]
    if let Some(mesh) = &daemon.mesh {
        mesh.shutdown().await;
    }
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
            bail!("another napd is already listening on {}", path.display());
        }
        fs::remove_file(path)
            .with_context(|| format!("removing stale socket {}", path.display()))?;
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Records a VM's state in `vms/<name>/state.json` (written to a temp file, then renamed).
fn persist_state(paths: &Paths, name: &str, state: VmState) {
    let dir = paths.vm_dir(name);
    let tmp = dir.join("state.json.tmp");
    let result = serde_json::to_vec(&state)
        .map_err(anyhow::Error::from)
        .and_then(|bytes| fs::write(&tmp, bytes).map_err(Into::into))
        .and_then(|()| fs::rename(&tmp, dir.join("state.json")).map_err(Into::into));
    if let Err(err) = result {
        warn!(%name, "saving state failed: {err:#}");
    }
}

/// Rebuilds the VM table from `vms/*/spec.json` and `state.json`. VMs that were
/// active when the previous napd stopped are recorded as killed: their shims
/// can't be reattached.
fn load_vms(paths: &Paths) -> HashMap<String, Vm> {
    let mut vms = HashMap::new();
    let Ok(entries) = fs::read_dir(paths.vms_dir()) else {
        return vms;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        let Ok(raw) = fs::read(dir.join("spec.json")) else {
            continue;
        };
        let Ok(spec) = serde_json::from_slice::<VmSpec>(&raw) else {
            warn!(dir = %dir.display(), "skipping unreadable spec.json");
            continue;
        };
        if catnap_types::validate_name(&spec.name).is_err()
            || entry.file_name().to_str() != Some(spec.name.as_str())
        {
            continue;
        }
        let state = fs::read(dir.join("state.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice::<VmState>(&raw).ok())
            .filter(|state| !state.is_active())
            .unwrap_or(VmState::Exited { code: None });
        let name = spec.name.clone();
        persist_state(paths, &name, state);
        vms.insert(
            name,
            Vm {
                spec,
                state,
                pid: None,
                signals: mpsc::unbounded_channel().0,
            },
        );
    }
    vms
}

/// Clones a directory tree. On APFS this is copy-on-write: one syscall, no data copied.
#[cfg(target_os = "macos")]
fn clone_tree(src: &Path, dst: &Path) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let s = CString::new(src.as_os_str().as_bytes())?;
    let d = CString::new(dst.as_os_str().as_bytes())?;
    // SAFETY: both are valid C strings that outlive the call.
    if unsafe { libc::clonefile(s.as_ptr(), d.as_ptr(), 0) } < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("cloning {} to {}", src.display(), dst.display()));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn clone_tree(src: &Path, dst: &Path) -> Result<()> {
    let status = std::process::Command::new("cp")
        .args(["-a", "--reflink=auto"])
        .arg(src)
        .arg(dst)
        .status()?;
    anyhow::ensure!(
        status.success(),
        "cp {} {} failed",
        src.display(),
        dst.display()
    );
    Ok(())
}

/// Image-based backends only read the source directory while building their
/// temporary disk, so cloning it per VM would be wasted work. libkrun retains
/// its persistent per-VM copy-on-write directory root.
fn uses_temporary_image_root(backend: Option<&str>) -> bool {
    matches!(
        backend,
        Some("firecracker" | "qemu-riscv64" | "cloud-hypervisor" | "wasm-kernel")
    )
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
            Request::Run { spec } => self.run(*spec).await.map(|vm| Response::Vm { vm }),
            Request::List => Ok(Response::Vms {
                vms: self.list().await,
            }),
            Request::Stop { name, force } => self.stop(&name, force).await.map(|()| Response::Ok),
            Request::Remove { name } => self.remove(&name).await.map(|()| Response::Ok),
            Request::Peers => self.peers(),
            Request::SharePut {
                name,
                path,
                image,
                to,
                group,
            } => self
                .share_put(&name, &path, image, to, group)
                .await
                .map(|()| Response::Ok),
            Request::ShareList => self.share_list(),
            Request::ShareGet { spec, dest } => {
                self.share_get(&spec, &dest).await.map(|()| Response::Ok)
            }
            Request::ShareRemove { name } => self.share_remove(&name).map(|()| Response::Ok),
        };
        result.unwrap_or_else(|err| Response::Error {
            message: format!("{err:#}"),
        })
    }

    #[cfg(target_os = "linux")]
    fn files(&self) -> Result<&Arc<catnet::files::Files>> {
        self.files
            .as_ref()
            .context("shares need napd started with --network or --mesh")
    }

    async fn share_put(
        &self,
        name: &str,
        path: &std::path::Path,
        image: bool,
        to: Vec<String>,
        group: Option<String>,
    ) -> Result<()> {
        if !path.is_absolute() {
            bail!("share paths must be absolute");
        }
        #[cfg(target_os = "linux")]
        {
            self.files()?.publish(name, path, image, to, group).await?;
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (name, image, to, group);
            bail!("shares are only available on Linux")
        }
    }

    fn share_list(&self) -> Result<Response> {
        #[cfg(target_os = "linux")]
        {
            let shares = self
                .files()?
                .list()
                .into_iter()
                .map(|s| catnap_types::net::ShareInfo {
                    publisher: s.publisher,
                    name: s.manifest.name,
                    kind: s.manifest.kind.to_string(),
                    size: s.manifest.size,
                    digest: s.manifest.digest,
                    to: s.manifest.to,
                    group: s.manifest.group,
                    here: s.here,
                })
                .collect();
            Ok(Response::Shares { shares })
        }
        #[cfg(not(target_os = "linux"))]
        bail!("shares are only available on Linux")
    }

    async fn share_get(&self, spec: &str, dest: &std::path::Path) -> Result<()> {
        if !dest.is_absolute() {
            bail!("destination paths must be absolute");
        }
        #[cfg(target_os = "linux")]
        {
            self.files()?.get(spec, dest).await?;
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = spec;
            bail!("shares are only available on Linux")
        }
    }

    fn share_remove(&self, name: &str) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.files()?.unpublish(name)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = name;
            bail!("shares are only available on Linux")
        }
    }

    fn peers(&self) -> Result<Response> {
        #[cfg(target_os = "linux")]
        if let Some(mesh) = &self.mesh {
            return Ok(Response::Peers {
                peers: mesh.peers(),
            });
        }
        bail!("napd isn't part of a mesh (start it with --mesh)")
    }

    async fn run(self: &Arc<Self>, mut spec: VmSpec) -> Result<VmInfo> {
        spec.validate().map_err(anyhow::Error::msg)?;
        let vms = self.vms.lock().await;
        if vms.get(&spec.name).is_some_and(|vm| vm.state.is_active()) {
            bail!("microVM {} is already running", spec.name);
        }
        let previous_ip = vms
            .get(&spec.name)
            .and_then(|vm| vm.spec.net.as_ref())
            .and_then(|n| n.assigned.as_ref())
            .map(|a| a.ip);
        let name = spec.name.clone();
        self.attach_network(&mut spec, previous_ip).await?;
        let result = self.start_vm(vms, spec).await;
        if result.is_err() {
            self.detach_network(&name).await;
        }
        result
    }

    /// Gives a `--net` VM its address and TAP device, recorded in its spec.
    async fn attach_network(
        &self,
        spec: &mut VmSpec,
        previous_ip: Option<std::net::Ipv4Addr>,
    ) -> Result<()> {
        let Some(net) = spec.net.as_mut() else {
            return Ok(());
        };
        let backend = spec.hypervisor.as_deref().unwrap_or("the default backend");
        if !NETWORKED_BACKENDS.contains(&backend) {
            bail!(
                "--net needs --hypervisor {} ({backend} has no TAP networking)",
                NETWORKED_BACKENDS.join(", ")
            );
        }
        #[cfg(target_os = "linux")]
        if let Some(network) = &self.network {
            let mut assigned = network.attach(&spec.name, net, previous_ip).await?;
            assigned.nix_cache = self.files.as_ref().and_then(|f| f.nix_cache());
            net.assigned = Some(assigned);
            return Ok(());
        }
        let _ = (net, previous_ip);
        bail!("--net needs napd started with --network")
    }

    async fn detach_network(&self, name: &str) {
        #[cfg(target_os = "linux")]
        if let Some(network) = &self.network {
            network.detach(name).await;
        }
        let _ = name;
    }

    async fn start_vm(
        self: &Arc<Self>,
        mut vms: tokio::sync::MutexGuard<'_, HashMap<String, Vm>>,
        mut spec: VmSpec,
    ) -> Result<VmInfo> {
        let dir = self.paths.vm_dir(&spec.name);
        create_private_dir(&dir)?;
        if !uses_temporary_image_root(spec.hypervisor.as_deref()) {
            create_private_dir(&self.paths.roots_dir())?;
            let root = self.paths.vm_root(&spec.name);
            if !root.exists() {
                clone_tree(&spec.rootfs, &root)?;
                info!(name = %spec.name, base = %spec.rootfs.display(), "cloned rootfs");
            }
            spec.rootfs = root;
        }
        let console_log = self.paths.console_log(&spec.name);
        File::create(&console_log)
            .with_context(|| format!("creating {}", console_log.display()))?;
        spec.console_log = Some(console_log);
        let spec_path = dir.join("spec.json");
        fs::write(&spec_path, serde_json::to_vec_pretty(&spec)?)?;
        let shim_log = File::create(dir.join("shim.log"))?;

        let mut shim = Command::new(&self.shim);
        shim.arg("--spec").arg(&spec_path).env(
            "DYLD_FALLBACK_LIBRARY_PATH",
            catnap_types::shim_library_fallback_path(),
        );
        if let Some(hypervisor) = &spec.hypervisor {
            shim.arg("--hypervisor").arg(hypervisor);
        }
        let mut child = shim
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
        persist_state(&self.paths, &name, VmState::Running);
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
            daemon.detach_network(&name).await;
            if let Some(vm) = daemon.vms.lock().await.get_mut(&name)
                && vm.pid == pid
            {
                vm.state = VmState::Exited { code };
                vm.pid = None;
                persist_state(&daemon.paths, &name, vm.state);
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
        catnap_types::validate_name(name).map_err(anyhow::Error::msg)?;
        let mut vms = self.vms.lock().await;
        if vms.get(name).is_some_and(|vm| vm.state.is_active()) {
            bail!("microVM {name} is running; stop it first");
        }
        let known = vms.remove(name).is_some();
        let root = self.paths.vm_root(name);
        if root.exists() {
            fs::remove_dir_all(&root).with_context(|| format!("removing {}", root.display()))?;
        }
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

#[cfg(test)]
mod backend_tests {
    use super::uses_temporary_image_root;

    #[test]
    fn only_image_backends_skip_the_private_directory_clone() {
        for backend in [
            "firecracker",
            "qemu-riscv64",
            "cloud-hypervisor",
            "wasm-kernel",
        ] {
            assert!(uses_temporary_image_root(Some(backend)));
        }
        for backend in [None, Some("libkrun"), Some("unknown")] {
            assert!(!uses_temporary_image_root(backend));
        }
    }
}
