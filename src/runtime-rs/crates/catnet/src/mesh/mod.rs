//! Multi-host mesh: identity, gossip membership, WireGuard and the VXLAN overlay.
//!
//! Each node runs WireGuard to every other member, using the keys in their
//! CA-signed certificates. Inside the tunnel:
//!
//! - **SWIM** ([Foca](https://docs.rs/foca)) on UDP `gossip_port` decides who
//!   is alive.
//! - **State sync** on TCP `gossip_port + 1` exchanges every member's signed
//!   record (endpoint, VMs, groups) and the CA's revocation list with a
//!   random live member every few seconds.
//!
//! The one service on the underlay is the **join handshake** (TCP
//! `gossip_port`), which takes and returns the same signed records, so a new
//! node can learn its first peers' keys. Nothing a node receives is used
//! until it verifies (see [`identity`]).
//!
//! From the verified, live members each node derives its WireGuard peers,
//! the VXLAN forwarding table, the inner-header filter, and the remote VMs
//! that `<vm>.catnap` names and group rules cover.

pub mod identity;
pub mod overlay;
pub mod state;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use catnap_types::net::PeerInfo;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, mpsc};
use tracing::{debug, info, warn};

use crate::{Config, Network, Runner, Subnet};
use identity::{Cert, Cluster, Crl, NodeKeys, Record, RecordBody, now_millis, now_secs, read_json};
use overlay::{OVERLAY_MTU, PeerPlumbing, VNI, VXLAN_DEV, WG_MTU};
use state::{Merge, Table};

const SYNC_EVERY: Duration = Duration::from_secs(2);
const RESIGN_EVERY: Duration = Duration::from_secs(30);
const CRL_POLL: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_MESSAGE: usize = 16 << 20;

/// How napd joins a mesh.
#[derive(Debug, Clone)]
pub struct MeshConfig {
    /// Holds `cluster.json`, `node.cert.json`, `node.key.json` and, when the
    /// CA has revoked anything, `crl.json`.
    pub dir: PathBuf,
    /// Underlay address for the join service.
    pub listen: IpAddr,
    /// `IP:PORT` other nodes send this node's WireGuard traffic to.
    pub advertise: SocketAddr,
    /// Join services of existing members (`IP:gossip_port`).
    pub join: Vec<SocketAddr>,
    /// Userspace WireGuard command, used when the kernel has no WireGuard;
    /// the interface name is appended (e.g. `wireguard-go -f`).
    pub wg_userspace: Option<Vec<String>>,
    /// Certificate tag that says where a node is (default `zone`). Gossip
    /// and fetches prefer peers with the same value.
    pub locality: Option<String>,
}

/// Share of anti-entropy rounds spent on a peer in the node's own zone,
/// when there is one. The rest go anywhere, so zones still converge.
const LOCAL_SYNC_PERCENT: u8 = 75;

/// What else a node announces in its record besides its VMs: shares,
/// held content and its Nix key. Implemented by [`crate::files::Files`].
pub trait Announce: Send + Sync {
    fn shares(&self) -> Vec<crate::share::ShareManifest>;
    fn held(&self) -> Vec<String>;
    fn nix_key(&self) -> Option<String>;
    fn capacity(&self) -> Option<identity::Capacity> {
        None
    }
    fn instances(&self) -> Vec<identity::InstanceStatus> {
        Vec::new()
    }
    /// Fires when any of the above changes.
    fn changes(&self) -> tokio::sync::watch::Receiver<u64>;
}

/// A member as other parts of napd see it.
#[derive(Debug, Clone)]
pub struct MemberView {
    pub record: Record,
    pub tunnel_ip: Ipv4Addr,
    pub alive: bool,
}

/// A node's mesh files, read and checked.
pub struct Identity {
    pub cluster: Cluster,
    pub cert: Cert,
    keys: NodeKeys,
    crl: Option<Crl>,
}

impl Identity {
    pub fn load(dir: &Path) -> Result<Self> {
        let cluster: Cluster = read_json(&dir.join("cluster.json"))?;
        cluster.validate()?;
        let cert: Cert = read_json(&dir.join("node.cert.json"))?;
        let keys: NodeKeys = read_json(&dir.join("node.key.json"))?;
        let crl_path = dir.join("crl.json");
        let crl = if crl_path.exists() {
            let crl: Crl = read_json(&crl_path)?;
            crl.verify(&cluster)?;
            Some(crl)
        } else {
            None
        };
        let key = cert.verify(&cluster, crl.as_ref(), now_secs())?;
        ensure!(
            key == keys.signing_key()?.verifying_key(),
            "node.key.json doesn't match node.cert.json"
        );
        Ok(Self {
            cluster,
            cert,
            keys,
            crl,
        })
    }

    /// The node's VM network: its slot's /24 inside the overlay.
    pub fn network_config(&self, upstream_dns: Option<SocketAddr>) -> Result<Config> {
        let subnet = self.cluster.node_subnet(self.cert.body.slot)?;
        let mut config = Config::new(Some(&subnet.to_string()), upstream_dns)?;
        config.overlay = Some(self.cluster.overlay()?);
        config.allowed_groups = Some(self.cert.body.groups.clone());
        config.mtu = OVERLAY_MTU;
        Ok(config)
    }
}

/// SWIM identity: the tunnel address plus a bump for rejoins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct NodeId {
    addr: SocketAddr,
    bump: u64,
}

impl foca::Identity for NodeId {
    type Addr = SocketAddr;
    fn renew(&self) -> Option<Self> {
        Some(Self {
            addr: self.addr,
            bump: self.bump.wrapping_add(1),
        })
    }
    fn addr(&self) -> SocketAddr {
        self.addr
    }
    fn win_addr_conflict(&self, adversary: &Self) -> bool {
        self.bump > adversary.bump
    }
}

enum Input {
    Data(Vec<u8>),
    Timer(foca::Timer<NodeId>),
    Announce(NodeId),
}

/// What sync and join exchange.
#[derive(Serialize, Deserialize)]
struct SyncMessage {
    records: Vec<Record>,
    crl: Option<Crl>,
}

#[derive(Default)]
struct Applied {
    peers: Vec<PeerPlumbing>,
    /// WireGuard public key -> (endpoint, tunnel address).
    wg: BTreeMap<String, (SocketAddr, Ipv4Addr)>,
}

pub struct Mesh {
    config: MeshConfig,
    cluster: Cluster,
    cert: Cert,
    sign_key: SigningKey,
    wg: String,
    tunnel_ip: Ipv4Addr,
    table: Mutex<Table>,
    crl: Mutex<Option<Crl>>,
    own: Mutex<Record>,
    network: Arc<Network>,
    applied: tokio::sync::Mutex<Applied>,
    reconcile: Notify,
    swim: mpsc::Sender<Input>,
    announce: Option<Arc<dyn Announce>>,
    /// Slots SWIM currently counts as members.
    swim_known: Mutex<std::collections::HashSet<u8>>,
    /// Bumped whenever the member table has been applied.
    updates: tokio::sync::watch::Sender<u64>,
    _userspace: Mutex<Option<tokio::process::Child>>,
}

fn own_body(
    node: &str,
    version: u64,
    endpoint: SocketAddr,
    network: &Network,
    announce: Option<&Arc<dyn Announce>>,
) -> RecordBody {
    RecordBody {
        node: node.to_string(),
        version,
        endpoint,
        vms: network.local_vms(),
        shares: announce.map(|a| a.shares()).unwrap_or_default(),
        held: announce.map(|a| a.held()).unwrap_or_default(),
        nix_key: announce.and_then(|a| a.nix_key()),
        capacity: announce.and_then(|a| a.capacity()),
        instances: announce.map(|a| a.instances()).unwrap_or_default(),
    }
}

impl Mesh {
    /// Brings up WireGuard and VXLAN, then starts gossip, sync and joining.
    pub async fn start(
        config: MeshConfig,
        id: Identity,
        network: Arc<Network>,
        announce: Option<Arc<dyn Announce>>,
    ) -> Result<Arc<Self>> {
        let slot = id.cert.body.slot;
        let tunnel_ip = id.cluster.tunnel_ip(slot)?;
        let wg = overlay::wg_iface(slot);
        let run = network.runner();
        let userspace = setup_wireguard(run, &config, &id, &wg, tunnel_ip).await?;
        let _ = run.cmd("ip", &["link", "del", VXLAN_DEV]).await;
        let (vni, port, local) = (
            VNI.to_string(),
            overlay::VXLAN_PORT.to_string(),
            tunnel_ip.to_string(),
        );
        run.cmd(
            "ip",
            &[
                "link",
                "add",
                VXLAN_DEV,
                "type",
                "vxlan",
                "id",
                &vni,
                "local",
                &local,
                "dstport",
                &port,
                "nolearning",
                "dev",
                &wg,
            ],
        )
        .await?;
        let mtu = OVERLAY_MTU.to_string();
        run.cmd(
            "ip",
            &[
                "link",
                "set",
                VXLAN_DEV,
                "master",
                &network.config().bridge,
                "mtu",
                &mtu,
                "up",
            ],
        )
        .await?;
        run.nft(&overlay::mesh_ruleset(&wg, id.cluster.gossip_port))
            .await
            .context("installing mesh firewall rules")?;
        run.nft(&overlay::inner_filter(&[])).await?;

        let sign_key = id.keys.signing_key()?;
        let own = Record::sign(
            &id.cert,
            &sign_key,
            own_body(
                &id.cert.body.name,
                now_millis(),
                config.advertise,
                &network,
                announce.as_ref(),
            ),
        );
        let (swim_tx, swim_rx) = mpsc::channel(1024);
        let mesh = Arc::new(Self {
            cluster: id.cluster,
            cert: id.cert,
            sign_key,
            wg,
            tunnel_ip,
            table: Mutex::new(Table::default()),
            crl: Mutex::new(id.crl),
            own: Mutex::new(own),
            network,
            applied: tokio::sync::Mutex::new(Applied::default()),
            reconcile: Notify::new(),
            swim: swim_tx,
            announce,
            swim_known: Mutex::new(std::collections::HashSet::new()),
            updates: tokio::sync::watch::channel(0).0,
            _userspace: Mutex::new(userspace),
            config,
        });
        let gossip = mesh.cluster.gossip_port;
        let swim_socket = Arc::new(
            UdpSocket::bind((tunnel_ip, gossip))
                .await
                .with_context(|| format!("binding SWIM on {tunnel_ip}:{gossip}"))?,
        );
        let sync_listener = TcpListener::bind((tunnel_ip, gossip + 1))
            .await
            .with_context(|| format!("binding state sync on {tunnel_ip}:{}", gossip + 1))?;
        let join_listener = TcpListener::bind((mesh.config.listen, gossip))
            .await
            .with_context(|| {
                format!(
                    "binding the join service on {}:{gossip}",
                    mesh.config.listen
                )
            })?;

        tokio::spawn(Arc::clone(&mesh).swim_loop(swim_rx, Arc::clone(&swim_socket)));
        tokio::spawn(Arc::clone(&mesh).swim_receive(swim_socket));
        tokio::spawn(Arc::clone(&mesh).announce_loop());
        tokio::spawn(Arc::clone(&mesh).serve(sync_listener));
        tokio::spawn(Arc::clone(&mesh).serve(join_listener));
        tokio::spawn(Arc::clone(&mesh).reconcile_loop());
        tokio::spawn(Arc::clone(&mesh).resign_loop());
        tokio::spawn(Arc::clone(&mesh).sync_loop());
        for seed in mesh.config.join.clone() {
            tokio::spawn(Arc::clone(&mesh).join_loop(seed));
        }
        info!(
            node = %mesh.cert.body.name,
            slot,
            tunnel = %tunnel_ip,
            advertise = %mesh.config.advertise,
            "mesh started"
        );
        Ok(mesh)
    }

    fn name(&self) -> &str {
        &self.cert.body.name
    }

    fn swim_id(&self, tunnel_ip: Ipv4Addr, bump: u64) -> NodeId {
        NodeId {
            addr: SocketAddr::from((tunnel_ip, self.cluster.gossip_port)),
            bump,
        }
    }

    /// Takes in records and a revocation list from a peer; returns whether
    /// anything changed.
    fn absorb(&self, msg: SyncMessage) -> bool {
        let now = now_secs();
        let mut changed = false;
        if let Some(crl) = msg.crl {
            match crl.verify(&self.cluster) {
                Ok(()) => {
                    let mut current = self.crl.lock().expect("crl lock");
                    if current
                        .as_ref()
                        .is_none_or(|c| c.body.version < crl.body.version)
                    {
                        info!(
                            version = crl.body.version,
                            "adopting a newer revocation list"
                        );
                        let _ =
                            identity::write_json(&self.config.dir.join("crl.json"), &crl, false);
                        *current = Some(crl);
                        changed = true;
                    }
                }
                Err(err) => warn!("ignoring a revocation list: {err:#}"),
            }
        }
        let crl = self.crl.lock().expect("crl lock").clone();
        let mut table = self.table.lock().expect("table lock");
        for gone in table.prune(&self.cluster, crl.as_ref(), now) {
            warn!(node = %gone, "dropping member: certificate revoked or expired");
            changed = true;
        }
        for record in msg.records {
            let tunnel = self.cluster.tunnel_ip(record.cert.body.slot).ok();
            let node = record.body.node.clone();
            match table.merge(record, self.name(), &self.cluster, crl.as_ref(), now) {
                Ok(Merge::New) => {
                    info!(%node, "new mesh member");
                    changed = true;
                    if let Some(ip) = tunnel {
                        let _ = self.swim.try_send(Input::Announce(self.swim_id(ip, 0)));
                    }
                }
                Ok(Merge::Updated) => changed = true,
                Ok(Merge::Stale | Merge::Ours) => {}
                Err(err) => warn!(%node, "rejected a record: {err:#}"),
            }
        }
        drop(table);
        if changed {
            self.reconcile.notify_one();
        }
        changed
    }

    fn outgoing(&self) -> SyncMessage {
        let mut records = self.table.lock().expect("table lock").records();
        records.push(self.own.lock().expect("own lock").clone());
        SyncMessage {
            records,
            crl: self.crl.lock().expect("crl lock").clone(),
        }
    }

    /// Join and sync servers: read one message, absorb it, answer with ours.
    async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                continue;
            };
            let mesh = Arc::clone(&self);
            tokio::spawn(async move {
                let result = tokio::time::timeout(IO_TIMEOUT, async {
                    let (mut r, mut w) = stream.into_split();
                    let msg: SyncMessage = read_frame(&mut r).await?;
                    mesh.absorb(msg);
                    write_frame(&mut w, &mesh.outgoing()).await
                })
                .await;
                if let Ok(Err(err)) | Err(err) = result.map_err(anyhow::Error::from) {
                    debug!(%peer, "sync exchange failed: {err:#}");
                }
            });
        }
    }

    async fn exchange(&self, addr: SocketAddr) -> Result<()> {
        let reply = tokio::time::timeout(IO_TIMEOUT, async {
            let stream = TcpStream::connect(addr).await?;
            let (mut r, mut w) = stream.into_split();
            write_frame(&mut w, &self.outgoing()).await?;
            read_frame::<SyncMessage>(&mut r).await
        })
        .await
        .context("timed out")??;
        self.absorb(reply);
        Ok(())
    }

    async fn join_loop(self: Arc<Self>, seed: SocketAddr) {
        loop {
            match self.exchange(seed).await {
                Ok(()) => {
                    info!(%seed, "joined the mesh");
                    return;
                }
                Err(err) => {
                    warn!(%seed, "joining failed, retrying: {err:#}");
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            }
        }
    }

    /// Anti-entropy: swap state with one live member, usually one in this
    /// node's zone.
    async fn sync_loop(self: Arc<Self>) {
        loop {
            tokio::time::sleep(SYNC_EVERY).await;
            let [coin, index] = identity::random::<2>();
            let live: Vec<MemberView> = self.members().into_iter().filter(|m| m.alive).collect();
            let local: Vec<&MemberView> = live.iter().filter(|m| self.is_local(m)).collect();
            let candidates: Vec<&MemberView> =
                if !local.is_empty() && coin % 100 < LOCAL_SYNC_PERCENT {
                    local
                } else {
                    live.iter().collect()
                };
            if candidates.is_empty() {
                continue;
            }
            let pick = candidates[usize::from(index) % candidates.len()].tunnel_ip;
            let addr = SocketAddr::from((pick, self.cluster.gossip_port + 1));
            if let Err(err) = self.exchange(addr).await {
                debug!(%addr, "sync failed: {err:#}");
            }
        }
    }

    /// Re-signs our record when local VMs change, and periodically. Also
    /// picks up a newer `crl.json` dropped into the mesh directory.
    async fn resign_loop(self: Arc<Self>) {
        let mut changes = self.network.subscribe();
        let mut extra = self.announce.as_ref().map(|a| a.changes());
        let mut last = tokio::time::Instant::now();
        loop {
            let changed = tokio::select! {
                _ = changes.changed() => true,
                Some(_) = async {
                    match extra.as_mut() {
                        Some(rx) => rx.changed().await.ok(),
                        None => std::future::pending().await,
                    }
                } => true,
                () = tokio::time::sleep(CRL_POLL) => false,
            };
            if let Ok(crl) = read_json::<Crl>(&self.config.dir.join("crl.json")) {
                self.absorb(SyncMessage {
                    records: Vec::new(),
                    crl: Some(crl),
                });
            }
            if !changed && last.elapsed() < RESIGN_EVERY {
                continue;
            }
            last = tokio::time::Instant::now();
            {
                let mut own = self.own.lock().expect("own lock");
                let version = now_millis().max(own.body.version + 1);
                *own = Record::sign(
                    &self.cert,
                    &self.sign_key,
                    own_body(
                        self.name(),
                        version,
                        self.config.advertise,
                        &self.network,
                        self.announce.as_ref(),
                    ),
                );
            }
            if changed {
                // A new VM should be reachable from other nodes right away,
                // not after anti-entropy happens to pick each of them. Every
                // peer in this zone hears at once; other zones get one copy
                // each and spread it among themselves.
                let live: Vec<(Ipv4Addr, Option<String>)> = self
                    .members()
                    .into_iter()
                    .filter(|m| m.alive)
                    .map(|m| (m.tunnel_ip, self.zone_of(&m).map(String::from)))
                    .collect();
                let seed = identity::random::<8>();
                for ip in push_targets(self.locality(), &live, &seed) {
                    let mesh = Arc::clone(&self);
                    tokio::spawn(async move {
                        let addr = SocketAddr::from((ip, mesh.cluster.gossip_port + 1));
                        if let Err(err) = mesh.exchange(addr).await {
                            debug!(%addr, "push failed: {err:#}");
                        }
                    });
                }
            }
        }
    }

    /// Keeps announcing to members SWIM doesn't know yet. The first
    /// announce goes out as soon as a member's record arrives, usually
    /// before its WireGuard peer is set up, so it's often lost; and SWIM
    /// only probes members it knows. Until SWIM knows a member, nothing
    /// would notice it going down.
    async fn announce_loop(self: Arc<Self>) {
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let known = self.swim_known.lock().expect("swim lock").clone();
            for m in self.members() {
                let slot = m.record.cert.body.slot;
                if !known.contains(&slot) {
                    let _ = self
                        .swim
                        .try_send(Input::Announce(self.swim_id(m.tunnel_ip, 0)));
                }
            }
        }
    }

    async fn swim_receive(self: Arc<Self>, socket: Arc<UdpSocket>) {
        let mut buf = vec![0_u8; 65_536];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((n, from)) => {
                    // WireGuard guarantees the source; only members' tunnel addresses count.
                    if !self.is_member_tunnel(from) {
                        continue;
                    }
                    let _ = self.swim.send(Input::Data(buf[..n].to_vec())).await;
                }
                Err(err) => warn!("SWIM receive failed: {err}"),
            }
        }
    }

    fn is_member_tunnel(&self, from: SocketAddr) -> bool {
        let IpAddr::V4(ip) = from.ip() else {
            return false;
        };
        self.table
            .lock()
            .expect("table lock")
            .members()
            .any(|m| self.cluster.tunnel_ip(m.record.cert.body.slot).ok() == Some(ip))
    }

    async fn swim_loop(self: Arc<Self>, mut rx: mpsc::Receiver<Input>, socket: Arc<UdpSocket>) {
        let mut foca = foca::Foca::new(
            self.swim_id(self.tunnel_ip, now_secs()),
            foca::Config::new_wan(NonZeroU32::new(64).expect("nonzero")),
            <rand::rngs::StdRng as rand::SeedableRng>::from_os_rng(),
            foca::PostcardCodec,
        );
        let mut runtime = foca::AccumulatingRuntime::new();
        while let Some(input) = rx.recv().await {
            let result = match input {
                Input::Data(data) => foca.handle_data(&data, &mut runtime),
                Input::Timer(timer) => foca.handle_timer(timer, &mut runtime),
                Input::Announce(dst) => foca.announce(dst, &mut runtime),
            };
            if let Err(err) = result {
                debug!("SWIM: {err}");
            }
            while let Some((dst, data)) = runtime.to_send() {
                let _ = socket.send_to(&data, dst.addr).await;
            }
            while let Some((delay, timer)) = runtime.to_schedule() {
                let tx = self.swim.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = tx.send(Input::Timer(timer)).await;
                });
            }
            while let Some(note) = runtime.to_notify() {
                let (id, alive) = match note {
                    foca::OwnedNotification::MemberUp(id) => (id, true),
                    foca::OwnedNotification::MemberDown(id) => (id, false),
                    _ => continue,
                };
                let IpAddr::V4(ip) = id.addr.ip() else {
                    continue;
                };
                let slot = ip.octets()[3];
                {
                    let mut known = self.swim_known.lock().expect("swim lock");
                    if alive {
                        known.insert(slot);
                    } else {
                        known.remove(&slot);
                    }
                }
                let node = self
                    .table
                    .lock()
                    .expect("table lock")
                    .set_alive_by_slot(slot, alive);
                if let Some(node) = node {
                    info!(%node, alive, "mesh member state changed");
                    self.reconcile.notify_one();
                }
            }
        }
    }

    async fn reconcile_loop(self: Arc<Self>) {
        loop {
            tokio::select! {
                () = self.reconcile.notified() => {}
                () = tokio::time::sleep(Duration::from_secs(10)) => {}
            }
            if let Err(err) = self.reconcile_once().await {
                warn!("applying mesh state: {err:#}");
            }
        }
    }

    /// Makes WireGuard, the forwarding table, the inner filter and the remote
    /// VM list match the member table.
    async fn reconcile_once(&self) -> Result<()> {
        let (members, alive): (Vec<_>, Vec<_>) = {
            let table = self.table.lock().expect("table lock");
            let all: Vec<_> = table.members().cloned().collect();
            let alive = all.iter().filter(|m| m.alive).cloned().collect();
            (all, alive)
        };
        let run = self.network.runner();
        let mut applied = self.applied.lock().await;

        let mut wg = BTreeMap::new();
        for m in &members {
            let tunnel = self.cluster.tunnel_ip(m.record.cert.body.slot)?;
            wg.insert(
                m.record.cert.body.wg_key.clone(),
                (m.record.body.endpoint, tunnel),
            );
        }
        for (key, entry) in &wg {
            if applied.wg.get(key) != Some(entry) {
                let (endpoint, tunnel) = entry;
                run.cmd(
                    "wg",
                    &[
                        "set",
                        &self.wg,
                        "peer",
                        key,
                        "endpoint",
                        &endpoint.to_string(),
                        "allowed-ips",
                        &format!("{tunnel}/32"),
                        "persistent-keepalive",
                        "25",
                    ],
                )
                .await?;
            }
        }
        for key in applied.wg.keys().filter(|k| !wg.contains_key(*k)) {
            run.cmd("wg", &["set", &self.wg, "peer", key, "remove"])
                .await?;
        }
        applied.wg = wg;

        let mut peers = Vec::new();
        let mut remote = HashMap::new();
        for m in &alive {
            let slot = m.record.cert.body.slot;
            peers.push(PeerPlumbing {
                tunnel_ip: self.cluster.tunnel_ip(slot)?,
                subnet: self.cluster.node_subnet(slot)?,
                macs: m.record.body.vms.iter().map(|v| v.mac.clone()).collect(),
            });
            remote.insert(m.record.body.node.clone(), m.record.body.vms.clone());
        }
        peers.sort();
        for args in overlay::fdb_changes(&applied.peers, &peers) {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            if let Err(err) = run.cmd("bridge", &args).await {
                debug!("bridge fdb: {err:#}");
            }
        }
        run.nft(&overlay::inner_filter(&peers)).await?;
        self.network.set_remote(remote).await?;
        applied.peers = peers;
        self.updates.send_modify(|v| *v += 1);
        Ok(())
    }

    /// Stops a userspace WireGuard process. The kernel interface, if any,
    /// stays until the next start replaces it.
    pub async fn shutdown(&self) {
        let child = self._userspace.lock().expect("userspace lock").take();
        if let Some(mut child) = child {
            let _ = child.kill().await;
        }
    }

    /// Whether the CA has revoked this certificate serial (nodes and users
    /// share one serial space).
    pub fn revoked(&self, serial: u64) -> bool {
        self.crl
            .lock()
            .expect("crl lock")
            .as_ref()
            .is_some_and(|c| c.body.serials.contains(&serial))
    }

    /// The underlay address peers reach this node at.
    pub fn advertise(&self) -> SocketAddr {
        self.config.advertise
    }

    pub fn cluster(&self) -> &Cluster {
        &self.cluster
    }

    /// This node's locality: the value of its locality tag.
    pub fn locality(&self) -> Option<&str> {
        let tag = self.config.locality.as_deref().unwrap_or("zone");
        self.cert.body.tags.get(tag).map(String::as_str)
    }

    fn zone_of<'a>(&self, member: &'a MemberView) -> Option<&'a str> {
        let tag = self.config.locality.as_deref().unwrap_or("zone");
        member.record.cert.body.tags.get(tag).map(String::as_str)
    }

    /// Whether a member is in this node's zone.
    pub fn is_local(&self, member: &MemberView) -> bool {
        let tag = self.config.locality.as_deref().unwrap_or("zone");
        self.locality()
            .is_some_and(|z| member.record.cert.body.tags.get(tag).map(String::as_str) == Some(z))
    }

    /// Every member, live or not.
    pub fn members(&self) -> Vec<MemberView> {
        let table = self.table.lock().expect("table lock");
        table
            .members()
            .filter_map(|m| {
                Some(MemberView {
                    tunnel_ip: self.cluster.tunnel_ip(m.record.cert.body.slot).ok()?,
                    record: m.record.clone(),
                    alive: m.alive,
                })
            })
            .collect()
    }

    /// The member whose tunnel address this is. WireGuard only delivers
    /// packets from a peer's own tunnel address, so this identifies callers.
    pub fn member_at(&self, ip: Ipv4Addr) -> Option<MemberView> {
        self.members().into_iter().find(|m| m.tunnel_ip == ip)
    }

    /// Fires after each change to the member table has been applied.
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.updates.subscribe()
    }

    pub fn cert(&self) -> &Cert {
        &self.cert
    }

    pub fn tunnel_ip(&self) -> Ipv4Addr {
        self.tunnel_ip
    }

    /// TCP port of the peer file service inside the tunnel.
    pub fn files_port(&self) -> u16 {
        self.cluster.gossip_port + 2
    }

    /// This node and its members, for `nap peers`.
    pub fn peers(&self) -> Vec<PeerInfo> {
        let own = self.own.lock().expect("own lock").clone();
        let mut out = vec![PeerInfo {
            name: own.body.node.clone(),
            slot: self.cert.body.slot,
            endpoint: own.body.endpoint.to_string(),
            state: "self".into(),
            tags: self.cert.body.tags.clone(),
            vms: own.body.vms.iter().map(|v| v.name.clone()).collect(),
        }];
        for m in self.table.lock().expect("table lock").members() {
            out.push(PeerInfo {
                name: m.record.body.node.clone(),
                slot: m.record.cert.body.slot,
                endpoint: m.record.body.endpoint.to_string(),
                state: if m.alive { "alive" } else { "down" }.into(),
                tags: m.record.cert.body.tags.clone(),
                vms: m.record.body.vms.iter().map(|v| v.name.clone()).collect(),
            });
        }
        out
    }
}

/// Creates the WireGuard interface (kernel, or the userspace command) and
/// gives it the node's key, port and tunnel address.
async fn setup_wireguard(
    run: &Runner,
    config: &MeshConfig,
    id: &Identity,
    wg: &str,
    tunnel_ip: Ipv4Addr,
) -> Result<Option<tokio::process::Child>> {
    let _ = run.cmd("ip", &["link", "del", wg]).await;
    let mut child = None;
    if run
        .cmd("ip", &["link", "add", wg, "type", "wireguard"])
        .await
        .is_err()
    {
        let Some(command) = &config.wg_userspace else {
            bail!(
                "this kernel has no WireGuard; load the wireguard module or pass a userspace implementation (--wg-userspace)"
            );
        };
        let _ = std::fs::remove_file(format!("/var/run/wireguard/{wg}.sock"));
        let mut cmd = tokio::process::Command::new(&command[0]);
        cmd.args(&command[1..])
            .arg(wg)
            .env("WG_SUDO", "1")
            .kill_on_drop(true);
        child = Some(
            cmd.spawn()
                .with_context(|| format!("starting {}", command[0]))?,
        );
        let mut up = false;
        for _ in 0..50 {
            if run.links().await?.iter().any(|l| l == wg) {
                up = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        ensure!(up, "{} didn't create {wg}", command[0]);
        info!(command = %command.join(" "), "using userspace WireGuard");
    }
    // `wg` reads the key from a file; keep it private and short-lived.
    let key_path = config.dir.join(".wg.key");
    identity::write_json(&key_path, &(), true)?;
    std::fs::write(&key_path, format!("{}\n", id.keys.wg))?;
    let port = id.cluster.wg_port.to_string();
    let key = key_path.to_string_lossy().into_owned();
    // A userspace implementation creates the interface before its control
    // socket is ready; give it a moment instead of failing the start.
    let mut result = Ok(());
    for attempt in 0..30 {
        // A userspace implementation that has died leaves a socket nobody
        // answers; don't wait on it forever.
        if let Some(c) = child.as_mut() {
            if let Ok(Some(status)) = c.try_wait() {
                result = Err(anyhow::anyhow!(
                    "the userspace WireGuard process exited ({status})"
                ));
                break;
            }
        }
        result = match tokio::time::timeout(
            Duration::from_secs(5),
            run.cmd(
                "wg",
                &["set", wg, "private-key", &key, "listen-port", &port],
            ),
        )
        .await
        {
            Ok(r) => r,
            Err(_) => Err(anyhow::anyhow!("`wg set {wg}` didn't answer")),
        };
        if result.is_ok() || child.is_none() {
            break;
        }
        debug!(attempt, "WireGuard isn't ready yet");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let _ = std::fs::remove_file(&key_path);
    result?;
    run.cmd(
        "ip",
        &["addr", "replace", &format!("{tunnel_ip}/32"), "dev", wg],
    )
    .await?;
    let mtu = WG_MTU.to_string();
    run.cmd("ip", &["link", "set", wg, "mtu", &mtu, "up"])
        .await?;
    // Tunnel addresses of peers are reached through the interface.
    let tunnel_net = Subnet {
        network: Ipv4Addr::from(u32::from(tunnel_ip) & 0xffff_ff00),
        prefix: 24,
    };
    run.cmd(
        "ip",
        &["route", "replace", &tunnel_net.to_string(), "dev", wg],
    )
    .await?;
    Ok(child)
}

/// Who hears about a change of ours right away: every live peer in our zone,
/// plus one (picked with `seed`) in each other zone. Nodes without a zone
/// count as their own zone, so they are always told.
fn push_targets(
    own: Option<&str>,
    live: &[(Ipv4Addr, Option<String>)],
    seed: &[u8; 8],
) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut zones: BTreeMap<&str, Vec<Ipv4Addr>> = BTreeMap::new();
    for (ip, zone) in live {
        match zone.as_deref() {
            Some(z) if Some(z) != own => zones.entry(z).or_default().push(*ip),
            _ => out.push(*ip),
        }
    }
    for (i, members) in zones.values().enumerate() {
        let pick = usize::from(seed[i % seed.len()]) % members.len();
        out.push(members[pick]);
    }
    out
}

async fn read_frame<T: for<'de> Deserialize<'de>>(
    r: &mut (impl AsyncReadExt + Unpin),
) -> Result<T> {
    let len = r.read_u32().await? as usize;
    ensure!(len <= MAX_MESSAGE, "message too large");
    let mut buf = vec![0_u8; len];
    r.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

async fn write_frame(w: &mut (impl AsyncWriteExt + Unpin), value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(bytes.len() <= MAX_MESSAGE, "message too large");
    w.write_u32(u32::try_from(bytes.len())?).await?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Announcing to a member's address (bump 0) reaches its real identity.
    #[test]
    fn swim_join_reports_member_up() {
        fn foca(
            ip: [u8; 4],
            bump: u64,
        ) -> foca::Foca<NodeId, foca::PostcardCodec, rand::rngs::StdRng, foca::NoCustomBroadcast>
        {
            foca::Foca::new(
                NodeId {
                    addr: SocketAddr::from((Ipv4Addr::from(ip), 7946)),
                    bump,
                },
                foca::Config::new_wan(NonZeroU32::new(64).unwrap()),
                <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(1),
                foca::PostcardCodec,
            )
        }
        let mut a = foca([10, 89, 0, 1], 100);
        let mut b = foca([10, 89, 0, 2], 200);
        let (mut ra, mut rb) = (
            foca::AccumulatingRuntime::new(),
            foca::AccumulatingRuntime::new(),
        );
        a.announce(
            NodeId {
                addr: "10.89.0.2:7946".parse().unwrap(),
                bump: 0,
            },
            &mut ra,
        )
        .unwrap();
        let mut ups = Vec::new();
        for _ in 0..4 {
            while let Some((_, data)) = ra.to_send() {
                b.handle_data(&data, &mut rb).unwrap();
            }
            while let Some((_, data)) = rb.to_send() {
                a.handle_data(&data, &mut ra).unwrap();
            }
            while let Some(n) = ra.to_notify() {
                ups.push(format!("a: {n:?}"));
            }
            while let Some(n) = rb.to_notify() {
                ups.push(format!("b: {n:?}"));
            }
        }
        assert!(ups.iter().any(|u| u.starts_with("a: MemberUp")), "{ups:?}");
    }

    #[test]
    fn pushes_reach_the_whole_zone_and_one_node_per_other_zone() {
        let ip = |n| Ipv4Addr::new(10, 89, 0, n);
        let live = vec![
            (ip(2), Some("fra".to_string())),
            (ip(3), Some("fra".to_string())),
            (ip(4), Some("ams".to_string())),
            (ip(5), Some("ams".to_string())),
            (ip(6), Some("ams".to_string())),
            (ip(7), Some("nyc".to_string())),
            (ip(8), None),
        ];
        let out = push_targets(Some("fra"), &live, &[1; 8]);
        assert!(
            out.contains(&ip(2)) && out.contains(&ip(3)),
            "all of fra: {out:?}"
        );
        assert!(out.contains(&ip(8)), "zoneless nodes are always told");
        assert_eq!(
            out.iter()
                .filter(|i| [ip(4), ip(5), ip(6)].contains(i))
                .count(),
            1
        );
        assert!(out.contains(&ip(7)));
        assert_eq!(out.len(), 5);
        // Without a zone of our own, other zones still get one copy each.
        assert_eq!(push_targets(None, &live, &[0; 8]).len(), 4);
    }
}
