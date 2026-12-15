//! A control-plane replica: OmniPaxos (Sequence Paxos with ballot leader
//! election) over a durable journal, applying decided entries to [`State`].
//!
//! [`Core`] is sans-IO, so tests can drive several replicas through
//! partitions and restarts deterministically. [`Replica`] runs a core on
//! tokio: it ticks it, carries its messages to the other control nodes over
//! TCP inside the WireGuard tunnel, and hands each proposer the outcome of
//! its entry once it's decided and applied.
//!
//! Transport authentication comes from WireGuard: a connection from tunnel
//! address X is from the node holding slot X's key. A message is accepted
//! only if its claimed sender is that slot, so one control node can't speak
//! for another in Paxos.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use omnipaxos::messages::Message;
use omnipaxos::util::{LogEntry, NodeId};
use omnipaxos::{ClusterConfig, OmniPaxos, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, info, warn};

use crate::rebac::Schema;
use crate::sched::NodeSource;
use crate::state::{Command, Entry, Principal, State};
use crate::storage::Journal;

/// One tick; elections time out after `ELECTION_TICKS` of them.
pub const TICK: Duration = Duration::from_millis(50);
const ELECTION_TICKS: u64 = 10;
const RESEND_TICKS: u64 = 20;
const PROPOSE_TIMEOUT: Duration = Duration::from_secs(10);
const SCHEDULE_EVERY: Duration = Duration::from_secs(2);
/// A proposal not applied by then is proposed again (same id).
const REPROPOSE_AFTER: Duration = Duration::from_millis(1500);
const MAX_FRAME: usize = 64 << 20;

pub type Msg = Message<Entry>;

/// The outcome of one applied entry, for whoever proposed it.
pub type Outcome = std::result::Result<String, String>;

pub struct Core {
    op: OmniPaxos<Entry, Journal>,
    pub state: State,
    schema: Schema,
}

impl Core {
    /// `pid` is this node's slot; `nodes` every control slot.
    pub fn open(pid: NodeId, nodes: &[NodeId], journal: &Path) -> Result<Self> {
        let cluster = ClusterConfig {
            configuration_id: 1,
            nodes: nodes.to_vec(),
            flexible_quorum: None,
        };
        let server = ServerConfig {
            pid,
            election_tick_timeout: ELECTION_TICKS,
            resend_message_tick_timeout: RESEND_TICKS,
            ..Default::default()
        };
        let op = cluster
            .build_for_server(server, Journal::open(journal)?)
            .map_err(|e| anyhow::anyhow!("configuring Paxos: {e:?}"))?;
        let mut core = Self {
            op,
            state: State::default(),
            schema: Schema::catnap(),
        };
        // Rebuild the state from what was decided before a restart.
        core.apply();
        Ok(core)
    }

    pub fn tick(&mut self) {
        self.op.tick();
    }

    pub fn handle(&mut self, msg: Msg) {
        self.op.handle_incoming(msg);
    }

    pub fn outgoing(&mut self) -> Vec<Msg> {
        let mut out = Vec::new();
        self.op.take_outgoing_messages(&mut out);
        out
    }

    pub fn propose(&mut self, entry: Entry) -> Result<()> {
        self.op
            .append(entry)
            .map_err(|e| anyhow::anyhow!("the control plane can't take writes right now: {e:?}"))
    }

    pub fn reconnected(&mut self, pid: NodeId) {
        self.op.reconnected(pid);
    }

    pub fn leader(&self) -> Option<NodeId> {
        self.op.get_current_leader().map(|(pid, _)| pid)
    }

    pub fn decided(&self) -> u64 {
        self.op.get_decided_idx() as u64
    }

    /// Applies newly decided entries; returns each one's outcome by id.
    pub fn apply(&mut self) -> Vec<(u64, Outcome)> {
        let from = self.state.applied as usize;
        let Some(entries) = self.op.read_decided_suffix(from) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries {
            let LogEntry::Decided(e) = entry else {
                // Trimming and snapshots aren't used; nothing else is decided.
                warn!("unexpected log entry kind; stopping apply");
                break;
            };
            let result = self
                .state
                .apply(&self.schema, &e)
                .map_err(|err| format!("{err:#}"));
            out.push((e.id, result));
        }
        out
    }

    pub fn schema(&self) -> &Schema {
        &self.schema
    }
}

/// Where the other control replicas are.
#[derive(Debug, Clone)]
pub struct Peers {
    pub me: NodeId,
    /// Every control slot, including this one, and its Paxos address.
    pub addrs: BTreeMap<NodeId, SocketAddr>,
}

pub struct Replica {
    core: Mutex<Core>,
    me: NodeId,
    pending: Mutex<HashMap<u64, oneshot::Sender<Outcome>>>,
    applied: watch::Sender<u64>,
    outboxes: HashMap<NodeId, mpsc::Sender<Msg>>,
}

impl Replica {
    pub async fn start(peers: Peers, journal: &Path) -> Result<Arc<Self>> {
        let nodes: Vec<NodeId> = peers.addrs.keys().copied().collect();
        ensure!(nodes.contains(&peers.me), "this node isn't a control node");
        let core = Core::open(peers.me, &nodes, journal)?;
        let applied = watch::channel(core.state.applied).0;
        let listen = peers.addrs[&peers.me];
        let listener = TcpListener::bind(listen)
            .await
            .with_context(|| format!("binding Paxos on {listen}"))?;
        let mut outboxes = HashMap::new();
        let mut receivers = Vec::new();
        for (&pid, &addr) in &peers.addrs {
            if pid == peers.me {
                continue;
            }
            let (tx, rx) = mpsc::channel(4096);
            outboxes.insert(pid, tx);
            receivers.push((pid, addr, rx));
        }
        let replica = Arc::new(Self {
            core: Mutex::new(core),
            me: peers.me,
            pending: Mutex::new(HashMap::new()),
            applied,
            outboxes,
        });
        for (pid, addr, rx) in receivers {
            tokio::spawn(Arc::clone(&replica).sender(pid, addr, rx));
        }
        let by_ip: HashMap<IpAddr, NodeId> =
            peers.addrs.iter().map(|(p, a)| (a.ip(), *p)).collect();
        tokio::spawn(Arc::clone(&replica).listen(listener, by_ip));
        tokio::spawn(Arc::clone(&replica).ticker());
        info!(
            pid = peers.me,
            replicas = nodes.len(),
            "control replica started"
        );
        Ok(replica)
    }

    /// Runs `f` on the core, then sends what it produced and applies what
    /// got decided.
    fn with_core<R>(&self, f: impl FnOnce(&mut Core) -> R) -> R {
        let (result, out, outcomes, applied) = {
            let mut core = self.core.lock().expect("core lock");
            let result = f(&mut core);
            let out = core.outgoing();
            let outcomes = core.apply();
            (result, out, outcomes, core.state.applied)
        };
        for msg in out {
            if let Some(tx) = self.outboxes.get(&msg.get_receiver()) {
                // Dropped when the queue is full; Paxos resends.
                let _ = tx.try_send(msg);
            }
        }
        if !outcomes.is_empty() {
            let mut pending = self.pending.lock().expect("pending lock");
            for (id, outcome) in outcomes {
                if let Some(tx) = pending.remove(&id) {
                    let _ = tx.send(outcome);
                }
            }
            drop(pending);
            self.applied.send_replace(applied);
        }
        result
    }

    async fn ticker(self: Arc<Self>) {
        let mut interval = tokio::time::interval(TICK);
        loop {
            interval.tick().await;
            self.with_core(Core::tick);
        }
    }

    async fn listen(self: Arc<Self>, listener: TcpListener, by_ip: HashMap<IpAddr, NodeId>) {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                continue;
            };
            let Some(&from) = by_ip.get(&peer.ip()) else {
                debug!(%peer, "Paxos connection from a non-control address");
                continue;
            };
            let replica = Arc::clone(&self);
            tokio::spawn(async move {
                let (mut r, _w) = stream.into_split();
                loop {
                    let msg: Msg = match read_frame(&mut r).await {
                        Ok(m) => m,
                        Err(err) => {
                            debug!(from, "Paxos stream ended: {err:#}");
                            return;
                        }
                    };
                    if msg.get_sender() != from || msg.get_receiver() != replica.me {
                        warn!(
                            from,
                            claimed = msg.get_sender(),
                            "dropping a Paxos message with a forged sender"
                        );
                        continue;
                    }
                    replica.with_core(|c| c.handle(msg));
                }
            });
        }
    }

    async fn sender(self: Arc<Self>, pid: NodeId, addr: SocketAddr, mut rx: mpsc::Receiver<Msg>) {
        let mut connected_before = false;
        loop {
            let mut stream = match TcpStream::connect(addr).await {
                Ok(s) => s,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    // Drop what queued up meanwhile; Paxos resends what matters.
                    while rx.try_recv().is_ok() {}
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            if connected_before {
                self.with_core(|c| c.reconnected(pid));
            }
            connected_before = true;
            while let Some(msg) = rx.recv().await {
                if let Err(err) = write_frame(&mut stream, &msg).await {
                    debug!(pid, "Paxos send failed: {err:#}");
                    break;
                }
            }
        }
    }

    /// Proposes a command as `actor` and waits until it's applied.
    ///
    /// A proposal made at a follower is forwarded to the leader; if that
    /// leader dies first, the proposal is gone. So the entry is proposed
    /// again, with the same id, until it shows up applied; replicas apply
    /// an id only once.
    pub async fn propose(&self, actor: Principal, cmd: Command) -> Result<String> {
        let mut id = 0;
        while id == 0 {
            id = u64::from_le_bytes(catnet::mesh::identity::random::<8>());
        }
        let entry = Entry { id, actor, cmd };
        let (tx, mut rx) = oneshot::channel();
        self.pending.lock().expect("pending lock").insert(id, tx);
        let deadline = tokio::time::Instant::now() + PROPOSE_TIMEOUT;
        let mut last_err: Option<anyhow::Error>;
        let outcome = loop {
            match self.with_core(|c| c.propose(entry.clone())) {
                Ok(()) => last_err = None,
                Err(err) => last_err = Some(err),
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(REPROPOSE_AFTER.min(left), &mut rx).await {
                Ok(result) => break result.ok(),
                Err(_) if tokio::time::Instant::now() >= deadline => break None,
                Err(_) => debug!(id, "not applied yet; proposing again"),
            }
        };
        self.pending.lock().expect("pending lock").remove(&id);
        match outcome {
            Some(Ok(msg)) => Ok(msg),
            Some(Err(msg)) => bail!("{msg}"),
            None => match last_err {
                Some(err) => Err(err),
                None => bail!(
                    "timed out waiting for the control plane (is a majority of control nodes up?)"
                ),
            },
        }
    }

    pub fn read<R>(&self, f: impl FnOnce(&State, &Schema) -> R) -> R {
        let core = self.core.lock().expect("core lock");
        f(&core.state, core.schema())
    }

    /// Waits until more than `since` entries are applied, or `timeout`.
    pub async fn wait_applied(&self, since: u64, timeout: Duration) -> u64 {
        let mut rx = self.applied.subscribe();
        let _ = tokio::time::timeout(timeout, rx.wait_for(|&n| n > since)).await;
        *rx.borrow()
    }

    pub fn status(&self) -> (Option<NodeId>, u64, u64) {
        let core = self.core.lock().expect("core lock");
        (core.leader(), core.decided(), core.state.applied)
    }

    pub fn me(&self) -> NodeId {
        self.me
    }

    /// Runs the scheduler whenever this replica is the Paxos leader: every
    /// few seconds, and after each applied change. Instances on nodes down
    /// for `grace` move.
    pub fn start_scheduler(self: &Arc<Self>, nodes: Arc<dyn NodeSource>, grace: Duration) {
        let replica = Arc::clone(self);
        tokio::spawn(async move {
            let mut applied = replica.applied.subscribe();
            loop {
                tokio::select! {
                    _ = applied.changed() => {}
                    () = tokio::time::sleep(SCHEDULE_EVERY) => {}
                }
                if replica.status().0 != Some(replica.me) {
                    continue;
                }
                let view = nodes.nodes();
                let placement = replica.read(|state, _| crate::sched::plan(state, &view, grace));
                if placement.is_empty() {
                    continue;
                }
                info!(
                    placed = placement.set.len(),
                    removed = placement.remove.len(),
                    "scheduling"
                );
                if let Err(err) = replica
                    .propose(Principal::system(), Command::Place(placement))
                    .await
                {
                    debug!("placement not applied: {err:#}");
                }
            }
        });
    }
}

async fn read_frame(r: &mut (impl AsyncReadExt + Unpin)) -> Result<Msg> {
    let len = r.read_u32().await? as usize;
    ensure!(len <= MAX_FRAME, "frame too large");
    let mut buf = vec![0_u8; len];
    r.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

async fn write_frame(w: &mut (impl AsyncWriteExt + Unpin), msg: &Msg) -> Result<()> {
    let bytes = serde_json::to_vec(msg)?;
    w.write_u32(u32::try_from(bytes.len())?).await?;
    w.write_all(&bytes).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::tests::{spec, user};
    use std::collections::BTreeSet;

    /// Replicas in one process, with a switchable network between them.
    struct Sim {
        dir: std::path::PathBuf,
        nodes: Vec<NodeId>,
        cores: BTreeMap<NodeId, Core>,
        down: BTreeSet<NodeId>,
        outcomes: HashMap<u64, Outcome>,
    }

    impl Sim {
        fn new(nodes: &[NodeId]) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "catnap-paxos-{}",
                catnet::mesh::identity::hex(&catnet::mesh::identity::random::<4>())
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let mut sim = Self {
                dir,
                nodes: nodes.to_vec(),
                cores: BTreeMap::new(),
                down: BTreeSet::new(),
                outcomes: HashMap::new(),
            };
            for &n in nodes {
                sim.boot(n);
            }
            sim
        }

        fn boot(&mut self, n: NodeId) {
            let core = Core::open(n, &self.nodes, &self.dir.join(format!("{n}.journal"))).unwrap();
            self.cores.insert(n, core);
        }

        /// Advances every live replica by `ticks`, delivering messages
        /// between live replicas.
        fn run(&mut self, ticks: usize) {
            for _ in 0..ticks {
                let mut queue = Vec::new();
                for (n, core) in &mut self.cores {
                    if self.down.contains(n) {
                        continue;
                    }
                    core.tick();
                    queue.extend(core.outgoing());
                }
                while !queue.is_empty() {
                    let mut next = Vec::new();
                    for msg in queue {
                        let (from, to) = (msg.get_sender(), msg.get_receiver());
                        if self.down.contains(&from) || self.down.contains(&to) {
                            continue;
                        }
                        let core = self.cores.get_mut(&to).unwrap();
                        core.handle(msg);
                        next.extend(core.outgoing());
                    }
                    queue = next;
                }
                for (n, core) in &mut self.cores {
                    if !self.down.contains(n) {
                        for (id, outcome) in core.apply() {
                            self.outcomes.insert(id, outcome);
                        }
                    }
                }
            }
        }

        fn leader(&self) -> Option<NodeId> {
            let live: Vec<_> = self
                .cores
                .iter()
                .filter(|(n, _)| !self.down.contains(n))
                .collect();
            let l = live.first()?.1.leader()?;
            live.iter().all(|(_, c)| c.leader() == Some(l)).then_some(l)
        }

        fn propose(&mut self, at: NodeId, id: u64, cmd: Command) {
            self.cores
                .get_mut(&at)
                .unwrap()
                .propose(Entry {
                    id,
                    actor: user("root", true),
                    cmd,
                })
                .unwrap();
        }
    }

    #[test]
    fn commits_survive_leader_loss_and_restarts() {
        let mut sim = Sim::new(&[1, 2, 3]);
        sim.run(60);
        let first = sim.leader().expect("a leader is elected");

        // Proposed at a follower: forwarded to the leader and decided.
        let follower = *sim.nodes.iter().find(|&&n| n != first).unwrap();
        sim.propose(follower, 1, Command::PutService(Box::new(spec("prod/api"))));
        sim.run(10);
        assert_eq!(sim.outcomes[&1], Ok("prod/api created".into()));
        for core in sim.cores.values() {
            assert!(core.state.services.contains_key("prod/api"));
        }

        // The leader goes away; the other two elect a new one and go on.
        sim.down.insert(first);
        sim.run(80);
        let second = sim.leader().expect("a new leader");
        assert_ne!(second, first);
        sim.propose(second, 2, Command::PutService(Box::new(spec("prod/db"))));
        sim.run(10);
        assert_eq!(sim.outcomes[&2], Ok("prod/db created".into()));

        // With only one of three up, nothing is decided.
        let last = *sim
            .nodes
            .iter()
            .find(|&&n| n != first && n != second)
            .unwrap();
        sim.down.insert(last);
        sim.propose(second, 3, Command::PutService(Box::new(spec("prod/cache"))));
        sim.run(40);
        assert!(!sim.outcomes.contains_key(&3), "a minority must not decide");

        // The old leader restarts from its journal and catches up.
        sim.down.remove(&first);
        sim.down.remove(&last);
        sim.boot(first);
        sim.run(120);
        for (n, core) in &sim.cores {
            let names: Vec<_> = core.state.services.keys().cloned().collect();
            assert!(
                names.contains(&"prod/api".into()) && names.contains(&"prod/db".into()),
                "{n}: {names:?}"
            );
        }
        // Same log, same state, everywhere.
        let applied: BTreeSet<u64> = sim.cores.values().map(|c| c.state.applied).collect();
        assert_eq!(applied.len(), 1, "replicas disagree: {applied:?}");
        let _ = std::fs::remove_dir_all(&sim.dir);
    }

    #[test]
    fn a_proposal_lost_with_its_leader_is_proposed_again_and_applied_once() {
        let mut sim = Sim::new(&[1, 2, 3]);
        sim.run(60);
        let leader = sim.leader().unwrap();
        let follower = *sim.nodes.iter().find(|&&n| n != leader).unwrap();
        // The leader dies before the follower's forwarded proposal reaches it.
        sim.down.insert(leader);
        sim.propose(follower, 7, Command::PutService(Box::new(spec("prod/api"))));
        sim.run(80);
        assert!(sim.leader().is_some_and(|l| l != leader), "a new leader");
        let lost = !sim.outcomes.contains_key(&7);
        sim.propose(follower, 7, Command::PutService(Box::new(spec("prod/api"))));
        sim.run(20);
        assert_eq!(
            sim.outcomes[&7],
            Ok("prod/api created".into()),
            "lost the first time: {lost}"
        );
        // Proposing it yet again changes nothing.
        let before = sim.cores[&follower].state.services["prod/api"].version;
        sim.propose(follower, 7, Command::PutService(Box::new(spec("prod/api"))));
        sim.run(20);
        assert_eq!(sim.outcomes[&7], Ok("already applied".into()));
        assert_eq!(
            sim.cores[&follower].state.services["prod/api"].version, before,
            "applied twice"
        );
        eprintln!("first proposal lost with the leader: {lost}");
        let _ = std::fs::remove_dir_all(&sim.dir);
    }

    #[test]
    fn journal_tolerates_a_torn_tail() {
        let mut sim = Sim::new(&[1, 2, 3]);
        sim.run(60);
        let l = sim.leader().unwrap();
        sim.propose(l, 1, Command::PutService(Box::new(spec("prod/api"))));
        sim.run(10);
        let path = sim.dir.join("1.journal");
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut f, br#"[{"AppendEntr"#).unwrap();
        drop(f);
        let core = Core::open(1, &[1, 2, 3], &path).unwrap();
        assert!(core.state.services.contains_key("prod/api"));
        let _ = std::fs::remove_dir_all(&sim.dir);
    }
}
