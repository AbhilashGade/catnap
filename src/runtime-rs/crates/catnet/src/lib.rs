//! Host networking for napd.
//!
//! One Linux bridge (`catnap0` by default) carries every networked VM on the
//! node. The bridge holds the subnet's first address and is each VM's
//! gateway and DNS server. Each VM gets a TAP device on the bridge with an
//! address from the node's subnet. VMs reach the gateway and the outside
//! world; frames between VMs pass only when they share a group (see
//! [`nft::group_policy`]). Outbound traffic is masqueraded. Per-VM egress
//! policy, anti-spoofing and the DNS proxy are described in [`nft`] and
//! [`dns`]. In a mesh ([`mesh`]) the bridge also carries the VXLAN overlay,
//! and VMs on other nodes are on-link.
//!
//! Needs root (or CAP_NET_ADMIN), iproute2 and nftables.

pub mod dns;
pub mod files;
pub mod http;
pub mod ipam;
pub mod mesh;
pub mod nft;
pub mod nixcache;
pub mod share;
pub mod store;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result, bail};
use catnap_types::net::{Destination, Egress, Host, NetAssignment, NetSpec};
use mesh::identity::VmRecord;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tracing::{info, warn};

pub use ipam::Subnet;
use ipam::{Ipam, mac_for, tap_for};

/// `host.catnap` is the node itself (its gateway address), where VMs find
/// the file service and Nix cache. No VM may take the name.
pub const HOST_NAME: &str = "host";

/// Settings for a node's VM network.
#[derive(Debug, Clone)]
pub struct Config {
    pub bridge: String,
    pub subnet: Subnet,
    /// Where the DNS proxy forwards names it doesn't answer itself.
    pub upstream_dns: SocketAddr,
    pub mtu: u16,
    /// In a mesh: the whole overlay, which VMs see as on-link.
    pub overlay: Option<Subnet>,
    /// In a mesh: the groups this node's certificate grants. `None` allows any.
    pub allowed_groups: Option<Vec<String>>,
}

impl Config {
    /// Defaults: `catnap0`, `10.88.0.0/24`, the host's first resolv.conf
    /// nameserver, MTU 1500.
    pub fn new(subnet: Option<&str>, upstream_dns: Option<SocketAddr>) -> Result<Self> {
        let subnet = Subnet::parse(subnet.unwrap_or("10.88.0.0/24"))?;
        let upstream_dns = match upstream_dns {
            Some(addr) => addr,
            None => {
                let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
                dns::upstream_from_resolv_conf(&text).context(
                    "no nameserver in /etc/resolv.conf; pass the upstream DNS server explicitly",
                )?
            }
        };
        Ok(Self {
            bridge: "catnap0".into(),
            subnet,
            upstream_dns,
            mtu: 1500,
            overlay: None,
            allowed_groups: None,
        })
    }

    /// Prefix VMs and the bridge use: the overlay's in a mesh.
    fn prefix(&self) -> u8 {
        self.overlay.map_or(self.subnet.prefix, |o| o.prefix)
    }
}

/// How changes reach the kernel: the real tools, or a recorder for tests.
pub(crate) enum Runner {
    System,
    #[cfg_attr(not(test), allow(dead_code))]
    Record(Arc<Mutex<Vec<String>>>),
}

impl Runner {
    pub(crate) async fn nft(&self, batch: &str) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        match self {
            Runner::Record(log) => {
                log.lock().expect("recorder lock").push(batch.to_string());
                Ok(())
            }
            Runner::System => {
                let mut child = Command::new("nft")
                    .args(["-f", "-"])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .context("running nft (is nftables installed?)")?;
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(batch.as_bytes()).await?;
                }
                let output = child.wait_with_output().await?;
                if !output.status.success() {
                    bail!(
                        "nft failed: {}\n{batch}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    );
                }
                Ok(())
            }
        }
    }

    /// Names of the network interfaces in this namespace.
    pub(crate) async fn links(&self) -> Result<Vec<String>> {
        if matches!(self, Runner::Record(_)) {
            return Ok(Vec::new());
        }
        let output = Command::new("ip")
            .args(["-o", "link", "show"])
            .output()
            .await
            .context("running ip (is iproute2 installed?)")?;
        if !output.status.success() {
            bail!(
                "ip link show failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(parse_link_names(&String::from_utf8_lossy(&output.stdout)))
    }

    pub(crate) async fn cmd(&self, program: &str, args: &[&str]) -> Result<()> {
        match self {
            Runner::Record(log) => {
                log.lock()
                    .expect("recorder lock")
                    .push(format!("{program} {}", args.join(" ")));
                Ok(())
            }
            Runner::System => {
                let output = Command::new(program)
                    .args(args)
                    .output()
                    .await
                    .with_context(|| format!("running {program}"))?;
                if !output.status.success() {
                    bail!(
                        "{program} {} failed: {}",
                        args.join(" "),
                        String::from_utf8_lossy(&output.stderr).trim()
                    );
                }
                Ok(())
            }
        }
    }
}

/// Interface names from `ip -o link show` ("2: eth0@if7: <...> ...").
fn parse_link_names(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| line.split(": ").nth(1))
        .map(|name| name.split('@').next().unwrap_or(name).to_string())
        .collect()
}

/// What the DNS proxy needs to know about a VM.
#[derive(Debug, Clone)]
pub(crate) struct VmPolicy {
    pub name: String,
    pub egress: Egress,
    pub dests: Vec<Destination>,
    pub groups: Vec<String>,
}

/// State shared by napd's request handlers and the DNS proxy.
pub(crate) struct Shared {
    pub upstream: SocketAddr,
    /// The node's gateway address, which `host.catnap` names.
    gateway: Option<Ipv4Addr>,
    pub runner: Runner,
    vms: Mutex<HashMap<Ipv4Addr, VmPolicy>>,
    /// VMs on other mesh nodes, by node.
    remote: Mutex<HashMap<String, Vec<VmRecord>>>,
}

impl Shared {
    fn new(upstream: SocketAddr, runner: Runner) -> Self {
        Self {
            upstream,
            gateway: None,
            runner,
            vms: Mutex::new(HashMap::new()),
            remote: Mutex::new(HashMap::new()),
        }
    }

    fn insert(&self, ip: Ipv4Addr, policy: VmPolicy) {
        self.vms.lock().expect("vm table lock").insert(ip, policy);
    }

    fn remove(&self, ip: Ipv4Addr) {
        self.vms.lock().expect("vm table lock").remove(&ip);
    }

    pub(crate) fn policy(&self, ip: Ipv4Addr) -> Option<VmPolicy> {
        self.vms.lock().expect("vm table lock").get(&ip).cloned()
    }

    pub(crate) fn lookup_name(&self, name: &str) -> Option<Ipv4Addr> {
        if name == HOST_NAME {
            return self.gateway;
        }
        let local = self
            .vms
            .lock()
            .expect("vm table lock")
            .iter()
            .find(|(_, p)| p.name == name)
            .map(|(ip, _)| *ip);
        local.or_else(|| {
            self.remote
                .lock()
                .expect("remote table lock")
                .values()
                .flatten()
                .find(|vm| vm.name == name)
                .map(|vm| vm.ip)
        })
    }

    /// Members of each group, local and remote.
    fn groups(&self) -> BTreeMap<String, BTreeSet<Ipv4Addr>> {
        let mut groups: BTreeMap<String, BTreeSet<Ipv4Addr>> = BTreeMap::new();
        for (ip, policy) in self.vms.lock().expect("vm table lock").iter() {
            for g in &policy.groups {
                groups.entry(g.clone()).or_default().insert(*ip);
            }
        }
        for vm in self
            .remote
            .lock()
            .expect("remote table lock")
            .values()
            .flatten()
        {
            for g in &vm.groups {
                groups.entry(g.clone()).or_default().insert(vm.ip);
            }
        }
        groups
    }
}

/// A node's VM network, set up once by napd.
pub struct Network {
    config: Config,
    shared: Arc<Shared>,
    ipam: Mutex<Ipam>,
    /// VM name -> (assignment, egress), for teardown.
    attached: Mutex<HashMap<String, (NetAssignment, Egress)>>,
    /// Group sets currently installed.
    group_sets: tokio::sync::Mutex<BTreeSet<String>>,
    /// Bumped whenever a local VM attaches or detaches.
    changes: tokio::sync::watch::Sender<u64>,
}

impl Network {
    /// Creates the bridge, enables forwarding, installs the base nftables
    /// tables (dropping rules and TAP devices left by an earlier napd) and
    /// starts the DNS proxy.
    pub async fn start(config: Config) -> Result<Arc<Self>> {
        let network = Arc::new(Self::with_runner(config, Runner::System));
        network.setup_host().await?;
        let shared = Arc::clone(&network.shared);
        let addr = SocketAddr::from((network.config.subnet.gateway(), 53));
        // Bind before returning, so a failure stops napd instead of being logged.
        let ready = tokio::spawn(dns::serve(addr, shared));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if ready.is_finished() {
            ready.await??;
            bail!("the DNS proxy stopped unexpectedly");
        }
        info!(
            bridge = %network.config.bridge,
            subnet = %network.config.subnet,
            upstream = %network.config.upstream_dns,
            "VM network ready"
        );
        Ok(network)
    }

    fn with_runner(config: Config, runner: Runner) -> Self {
        let mut shared = Shared::new(config.upstream_dns, runner);
        shared.gateway = Some(config.subnet.gateway());
        let shared = Arc::new(shared);
        Self {
            ipam: Mutex::new(Ipam::new(config.subnet)),
            config,
            shared,
            attached: Mutex::new(HashMap::new()),
            group_sets: tokio::sync::Mutex::new(BTreeSet::new()),
            changes: tokio::sync::watch::channel(0).0,
        }
    }

    async fn setup_host(&self) -> Result<()> {
        let run = &self.shared.runner;
        let bridge = self.config.bridge.as_str();
        let gw = format!("{}/{}", self.config.subnet.gateway(), self.config.prefix());
        let mtu = self.config.mtu.to_string();
        let links = run.links().await?;
        if !links.iter().any(|l| l == bridge) {
            run.cmd("ip", &["link", "add", bridge, "type", "bridge"])
                .await?;
        }
        run.cmd("ip", &["addr", "replace", &gw, "dev", bridge])
            .await?;
        run.cmd("ip", &["link", "set", bridge, "mtu", &mtu, "up"])
            .await?;
        if matches!(run, Runner::System) {
            std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")
                .context("enabling IPv4 forwarding")?;
            // TAP devices from a previous napd: their VMs are gone.
            for name in links {
                if name.len() == 10
                    && name.starts_with("cn")
                    && name[2..].bytes().all(|b| b.is_ascii_hexdigit())
                {
                    let _ = run.cmd("ip", &["link", "del", &name]).await;
                }
            }
        }
        let routed = self.config.overlay.unwrap_or(self.config.subnet);
        run.nft(&nft::base_ruleset(bridge, self.config.subnet, routed))
            .await
            .context("installing nftables rules")?;
        self.group_sets.lock().await.clear();
        Ok(())
    }

    /// Gives `name` an address and a TAP device with its egress policy.
    /// `previous` is the address it had last time, kept when still free.
    pub async fn attach(
        &self,
        name: &str,
        spec: &NetSpec,
        previous: Option<Ipv4Addr>,
    ) -> Result<NetAssignment> {
        spec.validate().map_err(anyhow::Error::msg)?;
        if name == HOST_NAME {
            bail!("the name {HOST_NAME:?} is taken by the node itself ({HOST_NAME}.catnap)");
        }
        if self.attached.lock().expect("lock").contains_key(name) {
            bail!("{name} already has a network interface");
        }
        let dests = spec
            .allow
            .iter()
            .map(|e| Destination::parse(e).map_err(anyhow::Error::msg))
            .collect::<Result<Vec<_>>>()?;
        for dest in &dests {
            if let (Host::Domain(_) | Host::Wildcard(_), Some((lo, hi))) = (&dest.host, dest.ports)
                && u32::from(hi - lo) + 1 > nft::MAX_DOMAIN_PORTS
            {
                bail!(
                    "allow entry for a domain may span at most {} ports",
                    nft::MAX_DOMAIN_PORTS
                );
            }
        }
        if let Some(allowed) = &self.config.allowed_groups
            && let Some(group) = spec.groups.iter().find(|g| !allowed.contains(g))
        {
            bail!("this node's mesh certificate doesn't grant group {group:?}");
        }
        let ip = self.ipam.lock().expect("ipam lock").allocate(previous)?;
        let assignment = NetAssignment {
            ip,
            prefix: self.config.prefix(),
            gateway: self.config.subnet.gateway(),
            dns: self.config.subnet.gateway(),
            mac: mac_for(ip),
            tap: tap_for(ip),
            mtu: self.config.mtu,
            nix_cache: None,
        };
        if let Err(err) = self.plumb(&assignment, spec.egress, &dests).await {
            self.unplumb(&assignment, spec.egress).await;
            self.ipam.lock().expect("ipam lock").release(ip);
            return Err(err);
        }
        self.shared.insert(
            ip,
            VmPolicy {
                name: name.to_string(),
                egress: spec.egress,
                dests,
                groups: spec.groups.clone(),
            },
        );
        self.attached
            .lock()
            .expect("lock")
            .insert(name.to_string(), (assignment.clone(), spec.egress));
        if let Err(err) = self.rebuild_policy().await {
            warn!("updating group policy: {err:#}");
        }
        self.changes.send_modify(|v| *v += 1);
        info!(%name, %ip, tap = %assignment.tap, egress = ?spec.egress, "VM network attached");
        Ok(assignment)
    }

    async fn plumb(&self, a: &NetAssignment, egress: Egress, dests: &[Destination]) -> Result<()> {
        let run = &self.shared.runner;
        let mtu = a.mtu.to_string();
        run.cmd("ip", &["tuntap", "add", "dev", &a.tap, "mode", "tap"])
            .await?;
        run.cmd(
            "ip",
            &[
                "link",
                "set",
                &a.tap,
                "master",
                &self.config.bridge,
                "mtu",
                &mtu,
                "up",
            ],
        )
        .await?;
        run.nft(&nft::add_vm(a.ip, &a.mac, &a.tap, egress, dests))
            .await
    }

    async fn unplumb(&self, a: &NetAssignment, egress: Egress) {
        let run = &self.shared.runner;
        if let Err(err) = run.nft(&nft::remove_vm(a.ip, &a.tap, egress)).await {
            warn!(tap = %a.tap, "removing nftables rules: {err:#}");
        }
        if let Err(err) = run.cmd("ip", &["link", "del", &a.tap]).await {
            warn!(tap = %a.tap, "removing TAP device: {err:#}");
        }
    }

    /// Removes `name`'s TAP device and rules and frees its address.
    pub async fn detach(&self, name: &str) {
        let Some((assignment, egress)) = self.attached.lock().expect("lock").remove(name) else {
            return;
        };
        self.shared.remove(assignment.ip);
        self.unplumb(&assignment, egress).await;
        self.ipam.lock().expect("ipam lock").release(assignment.ip);
        if let Err(err) = self.rebuild_policy().await {
            warn!("updating group policy: {err:#}");
        }
        self.changes.send_modify(|v| *v += 1);
        info!(%name, ip = %assignment.ip, "VM network detached");
    }

    /// Reinstalls the VM-to-VM group rules from the current VM tables.
    async fn rebuild_policy(&self) -> Result<()> {
        let mut installed = self.group_sets.lock().await;
        let (batch, current) = nft::group_policy(&self.shared.groups(), &installed);
        self.shared.runner.nft(&batch).await?;
        *installed = current;
        Ok(())
    }

    /// Replaces the VMs known on other mesh nodes.
    pub async fn set_remote(&self, remote: HashMap<String, Vec<VmRecord>>) -> Result<()> {
        *self.shared.remote.lock().expect("remote table lock") = remote;
        self.rebuild_policy().await
    }

    /// This node's networked VMs, as the mesh announces them.
    pub fn local_vms(&self) -> Vec<VmRecord> {
        let vms = self.shared.vms.lock().expect("vm table lock");
        let mut out: Vec<VmRecord> = vms
            .iter()
            .map(|(ip, p)| VmRecord {
                name: p.name.clone(),
                ip: *ip,
                mac: mac_for(*ip),
                groups: p.groups.clone(),
            })
            .collect();
        out.sort_by_key(|vm| vm.ip);
        out
    }

    /// The local VM at this address: its name and groups.
    pub fn vm_at(&self, ip: Ipv4Addr) -> Option<(String, Vec<String>)> {
        self.shared.policy(ip).map(|p| (p.name, p.groups))
    }

    /// Fires whenever a local VM attaches or detaches.
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }

    pub(crate) fn runner(&self) -> &Runner {
        &self.shared.runner
    }

    pub fn config(&self) -> &Config {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network() -> (Network, Arc<Mutex<Vec<String>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let config = Config {
            bridge: "catnap0".into(),
            subnet: Subnet::parse("10.88.0.0/24").unwrap(),
            upstream_dns: "127.0.0.1:53".parse().unwrap(),
            mtu: 1500,
            overlay: None,
            allowed_groups: None,
        };
        (
            Network::with_runner(config, Runner::Record(Arc::clone(&log))),
            log,
        )
    }

    #[tokio::test]
    async fn attach_and_detach_plumb_and_clean_up() {
        let (net, log) = network();
        let spec = NetSpec {
            egress: Egress::Restricted,
            allow: vec!["api.example.com:443".into()],
            groups: vec![],
            assigned: None,
        };
        let a = net.attach("agent", &spec, None).await.unwrap();
        assert_eq!(a.ip, Ipv4Addr::new(10, 88, 0, 2));
        assert_eq!(a.gateway, Ipv4Addr::new(10, 88, 0, 1));
        assert_eq!(a.tap, "cn0a580002");
        assert!(net.attach("agent", &spec, None).await.is_err());
        assert_eq!(net.shared.lookup_name("agent"), Some(a.ip));
        {
            let log = log.lock().unwrap();
            assert_eq!(log[0], "ip tuntap add dev cn0a580002 mode tap");
            assert!(log[2].contains("add chain inet catnap v0a580002"));
            assert!(log[3].starts_with("flush chain bridge catnap vm_forward"));
        }
        net.detach("agent").await;
        assert!(net.shared.policy(a.ip).is_none());
        assert!(
            log.lock()
                .unwrap()
                .iter()
                .any(|l| l == "ip link del cn0a580002")
        );
        // The address is free again and kept as the preference.
        assert_eq!(
            net.attach("agent", &spec, Some(a.ip)).await.unwrap().ip,
            a.ip
        );
    }

    #[test]
    fn parses_link_names() {
        let text = "1: lo: <LOOPBACK,UP> mtu 65536\n2: eth0@if7: <BROADCAST> mtu 1500\n5: cn0a580002: <NO-CARRIER>\n";
        assert_eq!(parse_link_names(text), ["lo", "eth0", "cn0a580002"]);
    }

    #[tokio::test]
    async fn rejects_wide_domain_port_ranges() {
        let (net, _) = network();
        let spec = NetSpec {
            egress: Egress::Restricted,
            allow: vec!["api.example.com:1000-2000".into()],
            groups: vec![],
            assigned: None,
        };
        assert!(net.attach("x", &spec, None).await.is_err());
        // Nothing was allocated.
        let ok = NetSpec::default();
        assert_eq!(
            net.attach("y", &ok, None).await.unwrap().ip,
            Ipv4Addr::new(10, 88, 0, 2)
        );
    }
}

/// Runs the real `ip`, `bridge` and `nft` tools. Needs root; run it in a
/// throwaway network namespace: `CATNET_REAL=1 unshare -n cargo test -p catnet real_`.
#[cfg(test)]
mod real {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn real_kernel_accepts_the_rules() {
        if std::env::var_os("CATNET_REAL").is_none() {
            return;
        }
        let config = Config {
            bridge: "catnap0".into(),
            subnet: Subnet::parse("10.88.0.0/24").unwrap(),
            upstream_dns: "127.0.0.1:53".parse().unwrap(),
            mtu: 1500,
            overlay: None,
            allowed_groups: None,
        };
        let net = Network::with_runner(config, Runner::System);
        net.setup_host().await.unwrap();
        // Twice: the base ruleset must replace itself cleanly.
        net.setup_host().await.unwrap();
        let restricted = NetSpec {
            egress: Egress::Restricted,
            allow: vec![
                "api.example.com:443".into(),
                "*.example.org".into(),
                "10.0.0.0/8:5432".into(),
                "1.1.1.1:53/udp".into(),
                "192.0.2.0/24".into(),
                "203.0.113.7:8000-8100/tcp".into(),
            ],
            groups: vec![],
            assigned: None,
        };
        let a = net.attach("r", &restricted, None).await.unwrap();
        let open = net.attach("o", &NetSpec::default(), None).await.unwrap();
        let off = NetSpec {
            egress: Egress::Off,
            ..NetSpec::default()
        };
        net.attach("f", &off, None).await.unwrap();
        for dest in ["api.example.com:443", "*.example.org"] {
            let d = Destination::parse(dest).unwrap();
            let batch = nft::pin(
                a.ip,
                &d,
                &[Ipv4Addr::new(203, 0, 113, 9)],
                Duration::from_secs(90),
            );
            net.shared.runner.nft(&batch).await.unwrap();
            // Pinning the same answer again must not fail.
            net.shared.runner.nft(&batch).await.unwrap();
        }
        let out = std::process::Command::new("nft")
            .args(["list", "ruleset"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("10.88.0.2 : jump v0a580002"), "{text}");
        assert!(text.contains("203.0.113.9 . tcp . 443"), "{text}");
        net.detach("r").await;
        net.detach("o").await;
        net.detach("f").await;
        let out = std::process::Command::new("nft")
            .args(["list", "ruleset"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(!text.contains("v0a5800"), "{text}");
        let links = Runner::System.links().await.unwrap();
        assert!(!links.contains(&open.tap), "{links:?}");
    }
}
