//! The node agent: runs the replicas the control plane assigns to this node.
//!
//! It long-polls the control API (as `node:<name>`, with the node's X.509
//! certificate) for its assignments and makes the local VMs match:
//!
//! - starts assigned replicas, from `~/.catnap/rootfs/<image>`;
//! - restarts them by policy when they exit, backing off up to 30 s;
//! - restarts them when their health check fails three times in a row;
//! - restarts them with the new spec when the service changes;
//! - stops and removes replicas no longer assigned here.
//!
//! When the control plane can't be reached the agent keeps running what it
//! was last told to, so a site cut off from the control nodes keeps
//! serving. What each replica is doing goes out in the node's gossip
//! record, which is how the scheduler and `nap svc ps` see it.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use catnap_types::net::NetSpec;
use catnap_types::{VmSpec, VmState};
use catnet::mesh::Mesh;
use catnet::mesh::identity::InstanceStatus;
use control::api::{Assignment, Client, ClientConfig, Request, Response};
use control::state::{Health, Restart};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::Daemon;

const RECONCILE_EVERY: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const HEALTH_FAILURES: u32 = 3;
/// Health failures right after a start don't count.
const HEALTH_GRACE: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Local {
    version: u64,
    restarts: u32,
    started: Option<Instant>,
    exited_at: Option<Instant>,
    /// Stopped on purpose (spec change, failed health); start again at once.
    restart_now: bool,
    /// Won't be started again (policy).
    done: bool,
    healthy: bool,
    health_failures: u32,
    last_check: Option<Instant>,
    ip: Option<Ipv4Addr>,
    state: &'static str,
}

pub struct Agent {
    daemon: Arc<Daemon>,
    mesh: Arc<Mesh>,
    images: PathBuf,
    client: ClientConfig,
    desired: Mutex<BTreeMap<String, Assignment>>,
    local: Mutex<BTreeMap<String, Local>>,
    changes: watch::Sender<u64>,
    wake: tokio::sync::Notify,
}

impl Agent {
    pub fn start(
        daemon: Arc<Daemon>,
        mesh: Arc<Mesh>,
        mesh_dir: &std::path::Path,
        images: PathBuf,
    ) -> Result<Arc<Self>> {
        let cluster = mesh.cluster().clone();
        let ca = mesh_dir.join(".x509-ca.pem");
        std::fs::write(
            &ca,
            cluster
                .x509_ca
                .as_deref()
                .context("cluster.json has no X.509 CA")?,
        )?;
        let client = ClientConfig {
            endpoints: Vec::new(),
            ca,
            cert: mesh_dir.join("node.crt.pem"),
            key: mesh_dir.join("node.key.pem"),
        };
        let agent = Arc::new(Self {
            daemon,
            mesh,
            images,
            client,
            desired: Mutex::new(BTreeMap::new()),
            local: Mutex::new(BTreeMap::new()),
            changes: watch::channel(0).0,
            wake: tokio::sync::Notify::new(),
        });
        tokio::spawn(Arc::clone(&agent).poll_loop());
        tokio::spawn(Arc::clone(&agent).reconcile_loop());
        Ok(agent)
    }

    /// Control nodes' API addresses, from their gossip records.
    fn endpoints(&self) -> Vec<String> {
        let cluster = self.mesh.cluster();
        let mut out = Vec::new();
        if cluster.is_control(self.mesh.cert().body.slot) {
            out.push(
                SocketAddr::from((self.mesh.advertise().ip(), cluster.control_port)).to_string(),
            );
        }
        for m in self.mesh.members() {
            if m.alive && cluster.is_control(m.record.cert.body.slot) {
                out.push(
                    SocketAddr::from((m.record.body.endpoint.ip(), cluster.control_port))
                        .to_string(),
                );
            }
        }
        out
    }

    async fn poll_loop(self: Arc<Self>) {
        let mut since = 0;
        loop {
            let mut config = self.client.clone();
            config.endpoints = self.endpoints();
            let result = async {
                let mut client = Client::connect(&config).await?;
                loop {
                    let Response::Assignments { applied, items } =
                        client.call(&Request::Assignments { since }).await?
                    else {
                        anyhow::bail!("unexpected response");
                    };
                    since = applied;
                    let items: BTreeMap<String, Assignment> =
                        items.into_iter().map(|a| (a.id.clone(), a)).collect();
                    let changed = {
                        let mut desired = self.desired.lock().expect("desired");
                        let changed = desired.keys().ne(items.keys())
                            || desired
                                .iter()
                                .zip(items.values())
                                .any(|((_, a), b)| a.version != b.version);
                        *desired = items;
                        changed
                    };
                    if changed {
                        self.wake.notify_one();
                    }
                }
                #[allow(unreachable_code)]
                Ok::<(), anyhow::Error>(())
            }
            .await;
            if let Err(err) = result {
                debug!("control plane: {err:#}; keeping the last assignments");
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    async fn reconcile_loop(self: Arc<Self>) {
        loop {
            tokio::select! {
                () = self.wake.notified() => {}
                () = tokio::time::sleep(RECONCILE_EVERY) => {}
            }
            if let Err(err) = self.reconcile().await {
                warn!("reconciling replicas: {err:#}");
            }
        }
    }

    async fn reconcile(&self) -> Result<()> {
        let desired = self.desired.lock().expect("desired").clone();
        let vms: BTreeMap<String, catnap_types::VmInfo> = self
            .daemon
            .list()
            .await
            .into_iter()
            .map(|v| (v.name.clone(), v))
            .collect();
        let now = Instant::now();

        // Replicas no longer assigned here.
        let gone: Vec<String> = {
            let local = self.local.lock().expect("local");
            local
                .keys()
                .filter(|id| !desired.contains_key(*id))
                .cloned()
                .collect()
        };
        for id in gone {
            match vms.get(&id) {
                Some(vm) if vm.state.is_active() => {
                    info!(replica = %id, "no longer assigned here; stopping");
                    let _ = self.daemon.stop(&id, true).await;
                }
                Some(_) => {
                    let _ = self.daemon.remove(&id).await;
                    self.local.lock().expect("local").remove(&id);
                }
                None => {
                    self.local.lock().expect("local").remove(&id);
                }
            }
        }

        for (id, a) in &desired {
            let vm = vms.get(id);
            let active = vm.is_some_and(|v| v.state.is_active());
            let code = match vm.map(|v| v.state) {
                Some(VmState::Exited { code }) => code,
                _ => None,
            };
            let action = {
                let mut local = self.local.lock().expect("local");
                let l = local.entry(id.clone()).or_default();
                if let Some(vm) = vm {
                    l.ip = vm.ip;
                }
                decide(l, a, active, code, now)
            };
            match action {
                Action::Nothing => {}
                Action::Start => self.start_replica(id, a).await,
                Action::Stop => {
                    info!(replica = %id, "spec changed; restarting");
                    let _ = self.daemon.stop(id, true).await;
                }
            }
        }
        self.check_health(&desired).await;
        self.changes.send_modify(|v| *v += 1);
        Ok(())
    }

    async fn start_replica(&self, id: &str, a: &Assignment) {
        let rootfs = self.images.join(&a.spec.image);
        let mut local_state = "starting";
        if !rootfs.is_dir() {
            local_state = "no-image";
        } else {
            let mut args = a.spec.command.clone();
            let exec = args.remove(0);
            let spec = VmSpec {
                name: id.to_string(),
                rootfs,
                cpus: a.spec.cpus,
                memory_mib: a.spec.memory_mib,
                hypervisor: a.spec.hypervisor.clone(),
                exec,
                args,
                env: a.spec.env.clone(),
                workdir: None,
                ports: Vec::new(),
                console_log: None,
                gpu: false,
                gpu_devices: Vec::new(),
                gpu_remote: None,
                net: Some(NetSpec {
                    egress: a.spec.egress,
                    allow: a.spec.allow.clone(),
                    groups: Vec::new(),
                    assigned: None,
                }),
            };
            // An exited VM of the same name is replaced.
            let _ = self.daemon.remove(id).await;
            match self.daemon.run(spec).await {
                Ok(info) => {
                    info!(replica = %id, ip = ?info.ip, "replica started");
                }
                Err(err) => {
                    warn!(replica = %id, "starting replica: {err:#}");
                    local_state = "failed-start";
                }
            }
        }
        let mut local = self.local.lock().expect("local");
        let l = local.entry(id.to_string()).or_default();
        l.version = a.version;
        l.started = Some(Instant::now());
        l.exited_at = None;
        l.restart_now = false;
        l.healthy = false;
        l.health_failures = 0;
        l.last_check = None;
        l.state = local_state;
    }

    async fn check_health(&self, desired: &BTreeMap<String, Assignment>) {
        let now = Instant::now();
        let due: Vec<(String, Ipv4Addr, Health)> = {
            let local = self.local.lock().expect("local");
            desired
                .iter()
                .filter_map(|(id, a)| {
                    let l = local.get(id)?;
                    let health = a.spec.health.clone()?;
                    let ip = l.ip?;
                    let interval = Duration::from_secs(u64::from(health.interval_secs));
                    (l.state == "running"
                        && l.last_check
                            .is_none_or(|t| now.duration_since(t) >= interval))
                    .then(|| (id.clone(), ip, health))
                })
                .collect()
        };
        for (id, ip, health) in due {
            let ok = probe(ip, &health).await;
            let restart = {
                let mut local = self.local.lock().expect("local");
                let Some(l) = local.get_mut(&id) else {
                    continue;
                };
                l.last_check = Some(now);
                if ok {
                    l.healthy = true;
                    l.health_failures = 0;
                    false
                } else if l
                    .started
                    .is_some_and(|t| now.duration_since(t) < HEALTH_GRACE)
                {
                    false
                } else {
                    l.healthy = false;
                    l.health_failures += 1;
                    l.health_failures >= HEALTH_FAILURES
                }
            };
            if restart {
                warn!(replica = %id, "failed its health check {HEALTH_FAILURES} times; restarting");
                if let Some(l) = self.local.lock().expect("local").get_mut(&id) {
                    l.restart_now = true;
                }
                let _ = self.daemon.stop(&id, true).await;
            }
        }
        // Replicas without a health check count as healthy while running.
        let mut local = self.local.lock().expect("local");
        for (id, a) in desired {
            if a.spec.health.is_none() {
                if let Some(l) = local.get_mut(id) {
                    l.healthy = l.state == "running";
                }
            }
        }
    }

    /// What this node reports about its replicas.
    pub fn statuses(&self) -> Vec<InstanceStatus> {
        let local = self.local.lock().expect("local");
        let desired = self.desired.lock().expect("desired");
        desired
            .keys()
            .filter_map(|id| {
                let l = local.get(id)?;
                Some(InstanceStatus {
                    id: id.clone(),
                    state: l.state.to_string(),
                    healthy: l.healthy,
                    restarts: l.restarts,
                    ip: l.ip,
                })
            })
            .collect()
    }

    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }
}

enum Action {
    Nothing,
    Start,
    Stop,
}

/// What to do about one assigned replica, given its VM's state.
fn decide(l: &mut Local, a: &Assignment, active: bool, code: Option<i32>, now: Instant) -> Action {
    if active {
        if l.version != a.version {
            l.restart_now = true;
            return Action::Stop;
        }
        l.state = "running";
        return Action::Nothing;
    }
    if l.started.is_none() {
        return Action::Start;
    }
    if l.done {
        return Action::Nothing;
    }
    let exited_at = *l.exited_at.get_or_insert(now);
    let changed = l.version != a.version;
    let policy_allows = match a.spec.restart {
        Restart::Always => true,
        Restart::OnFailure => code != Some(0),
        Restart::Never => false,
    };
    if !(l.restart_now || changed || policy_allows) {
        l.done = true;
        l.state = if code == Some(0) {
            "completed"
        } else {
            "failed"
        };
        return Action::Nothing;
    }
    let backoff = if l.restart_now || changed {
        Duration::ZERO
    } else {
        MAX_BACKOFF.min(Duration::from_secs(1 << l.restarts.min(5)))
    };
    if now.duration_since(exited_at) >= backoff {
        l.restarts += 1;
        Action::Start
    } else {
        l.state = "backoff";
        Action::Nothing
    }
}

/// A TCP connect, or an HTTP GET answered 2xx when the check has a path.
async fn probe(ip: Ipv4Addr, health: &Health) -> bool {
    let attempt = async {
        let mut stream = tokio::net::TcpStream::connect((ip, health.port)).await?;
        let Some(path) = &health.path else {
            return Ok::<bool, std::io::Error>(true);
        };
        stream
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        let mut head = [0_u8; 16];
        let n = stream.read(&mut head).await?;
        let line = String::from_utf8_lossy(&head[..n]);
        Ok(line.starts_with("HTTP/1.") && line.as_bytes().get(9) == Some(&b'2'))
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(2), attempt).await,
        Ok(Ok(true))
    )
}
