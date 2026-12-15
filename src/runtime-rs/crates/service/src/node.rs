//! How napd describes its node to the mesh and the scheduler.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use catnet::files::Files;
use catnet::mesh::identity::{Capacity, InstanceStatus};
use catnet::mesh::{Announce, Mesh};
use catnet::share::ShareManifest;
use control::sched::{NodeSource, NodeView};
use tokio::sync::watch;

use crate::agent::Agent;

/// What the node puts in its gossip record: the file service's shares and
/// keys, its capacity, and its replicas' status.
pub struct NodeAnnounce {
    files: Arc<Files>,
    agent: OnceLock<Arc<Agent>>,
    capacity: Capacity,
    changes: watch::Sender<u64>,
}

impl NodeAnnounce {
    pub fn new(files: Arc<Files>) -> Arc<Self> {
        let this = Arc::new(Self {
            agent: OnceLock::new(),
            capacity: host_capacity(),
            changes: watch::channel(0).0,
            files,
        });
        let mut rx = Announce::changes(this.files.as_ref());
        let tx = this.changes.clone();
        tokio::spawn(async move {
            while rx.changed().await.is_ok() {
                tx.send_modify(|v| *v += 1);
            }
        });
        this
    }

    pub fn set_agent(&self, agent: Arc<Agent>) {
        let mut rx = agent.changes();
        let tx = self.changes.clone();
        let watched = Arc::clone(&agent);
        let _ = self.agent.set(agent);
        tokio::spawn(async move {
            let mut last = Vec::new();
            // The agent ticks every second; only real changes are re-signed
            // and gossiped.
            while rx.changed().await.is_ok() {
                let now = watched.statuses();
                if now != last {
                    last = now;
                    tx.send_modify(|v| *v += 1);
                }
            }
        });
    }

    pub fn statuses(&self) -> Vec<InstanceStatus> {
        self.agent.get().map(|a| a.statuses()).unwrap_or_default()
    }
}

impl Announce for NodeAnnounce {
    fn shares(&self) -> Vec<ShareManifest> {
        self.files.shares()
    }
    fn held(&self) -> Vec<String> {
        self.files.held()
    }
    fn nix_key(&self) -> Option<String> {
        self.files.nix_key()
    }
    fn capacity(&self) -> Option<Capacity> {
        Some(self.capacity)
    }
    fn instances(&self) -> Vec<InstanceStatus> {
        self.statuses()
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }
}

/// CPUs and memory of this host.
pub fn host_capacity() -> Capacity {
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get() as u32);
    let memory_mib = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("MemTotal:"))
                .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
        })
        .map_or(1024, |kb| kb / 1024);
    Capacity { cpus, memory_mib }
}

/// The scheduler's view of the mesh: this node and every member, with how
/// long each has been down.
pub struct MeshNodes {
    pub mesh: Arc<Mesh>,
    pub capacity: Capacity,
    down_since: Mutex<HashMap<String, Instant>>,
}

impl MeshNodes {
    pub fn new(mesh: Arc<Mesh>) -> Arc<Self> {
        Arc::new(Self {
            mesh,
            capacity: host_capacity(),
            down_since: Mutex::new(HashMap::new()),
        })
    }
}

impl NodeSource for MeshNodes {
    fn nodes(&self) -> Vec<NodeView> {
        let mut down = self.down_since.lock().expect("down lock");
        let me = self.mesh.cert().body.clone();
        let mut out = vec![NodeView {
            name: me.name,
            tags: me.tags,
            cpus: self.capacity.cpus,
            memory_mib: self.capacity.memory_mib,
            down_for: None,
        }];
        for m in self.mesh.members() {
            let name = m.record.body.node.clone();
            let down_for = if m.alive {
                down.remove(&name);
                None
            } else {
                Some(
                    down.entry(name.clone())
                        .or_insert_with(Instant::now)
                        .elapsed(),
                )
            };
            let cap = m.record.body.capacity.unwrap_or(Capacity {
                cpus: 0,
                memory_mib: 0,
            });
            out.push(NodeView {
                name,
                tags: m.record.cert.body.tags.clone(),
                cpus: cap.cpus,
                memory_mib: cap.memory_mib,
                down_for,
            });
        }
        out
    }
}

/// Replica status reported across the mesh, by VM name.
pub fn observed(mesh: &Mesh, own: &NodeAnnounce) -> HashMap<String, InstanceStatus> {
    let mut out: HashMap<String, InstanceStatus> = HashMap::new();
    for m in mesh.members() {
        for s in m.record.body.instances {
            out.insert(s.id.clone(), s);
        }
    }
    for s in own.statuses() {
        out.insert(s.id.clone(), s);
    }
    out
}
