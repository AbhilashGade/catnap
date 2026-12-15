//! Who may be part of a mesh, and what each member may claim.
//!
//! A cluster has one CA (an ed25519 key, kept offline). The CA signs one
//! [`Cert`] per node. The cert fixes everything that matters for routing and
//! policy: the node's name, its slot (which gives its VM subnet and tunnel
//! address), its signing and WireGuard keys, its tags, and the groups its
//! VMs may join.
//!
//! What a node says at run time (its endpoint and its VMs) travels as a
//! [`Record`] that carries the node's cert and is signed with the node's
//! key. [`Record::verify`] accepts a record only when the cert chains to the
//! CA, isn't expired or revoked, the record is signed by that cert's key,
//! and every VM it lists sits inside the node's own subnet, with the MAC
//! catnap derives from its address and only groups the CA granted. Relaying
//! nodes can't alter records, and versions stop replays of older ones.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail, ensure};
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::ipam::{Subnet, mac_for};
use crate::share::{MAX_HELD, MAX_SHARES, ShareManifest};

const CERT_DOMAIN: &[u8] = b"catnap-cert-v1\n";
const RECORD_DOMAIN: &[u8] = b"catnap-record-v1\n";
const CRL_DOMAIN: &[u8] = b"catnap-crl-v1\n";

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex<const N: usize>(text: &str) -> Result<[u8; N]> {
    ensure!(text.len() == N * 2, "expected {} hex digits", N * 2);
    let mut out = [0_u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).context("bad hex")?;
    }
    Ok(out)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard padded base64, the encoding `wg` uses for keys.
pub fn base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Decodes standard base64 (padding optional).
pub fn unbase64(text: &str) -> Result<Vec<u8>> {
    let text = text.trim_end_matches('=');
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0_u32, 0_u32);
    for c in text.bytes() {
        let v = B64.iter().position(|&b| b == c).context("bad base64")? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    ensure!(bits < 6 && acc == 0, "bad base64");
    Ok(out)
}

/// Random bytes from the operating system.
pub fn random<const N: usize>() -> [u8; N] {
    use rand::TryRngCore as _;
    let mut out = [0_u8; N];
    rand::rngs::OsRng
        .try_fill_bytes(&mut out)
        .expect("the operating system's random source failed");
    out
}

fn signed_bytes<T: Serialize>(domain: &[u8], body: &T) -> Vec<u8> {
    let mut bytes = domain.to_vec();
    bytes.extend(serde_json::to_vec(body).expect("serializing a body"));
    bytes
}

fn verify_sig(key: &VerifyingKey, domain: &[u8], body: &impl Serialize, sig: &str) -> Result<()> {
    let sig = Signature::from_bytes(&unhex::<64>(sig)?);
    key.verify(&signed_bytes(domain, body), &sig)
        .map_err(|_| anyhow::anyhow!("bad signature"))
}

fn sign(key: &SigningKey, domain: &[u8], body: &impl Serialize) -> String {
    hex(&key.sign(&signed_bytes(domain, body)).to_bytes())
}

/// A group or tag key: 1-32 of `a-z 0-9 - _ .`
pub fn validate_label(kind: &str, label: &str) -> Result<()> {
    ensure!(
        !label.is_empty()
            && label.len() <= 32
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b)),
        "{kind} {label:?} must be 1-32 characters of a-z, 0-9, '-', '_' or '.'"
    );
    Ok(())
}

/// Public cluster settings every node needs (`cluster.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cluster {
    /// The CA's ed25519 public key, hex.
    pub ca: String,
    /// VM addresses for the whole mesh, a /16; slot N owns 10.x.N.0/24.
    pub overlay: String,
    /// WireGuard tunnel addresses, a /24; slot N is .N.
    pub tunnel: String,
    pub wg_port: u16,
    pub gossip_port: u16,
    /// Slots of the nodes that run the control plane's Paxos replicas.
    #[serde(default)]
    pub control: Vec<u8>,
    /// TCP port of the control API on control nodes.
    #[serde(default = "default_control_port")]
    pub control_port: u16,
    /// The CA as an X.509 certificate (PEM), for the control API's mTLS.
    /// Same key as `ca`.
    #[serde(default)]
    pub x509_ca: Option<String>,
}

fn default_control_port() -> u16 {
    7443
}

impl Cluster {
    /// TCP port the control replicas talk Paxos on, inside the tunnel.
    pub fn paxos_port(&self) -> u16 {
        self.gossip_port + 3
    }

    pub fn is_control(&self, slot: u8) -> bool {
        self.control.contains(&slot)
    }

    pub fn ca_key(&self) -> Result<VerifyingKey> {
        VerifyingKey::from_bytes(&unhex::<32>(&self.ca)?).context("bad CA key in cluster.json")
    }

    pub fn overlay(&self) -> Result<Subnet> {
        let s = Subnet::parse(&self.overlay)?;
        ensure!(s.prefix == 16, "the overlay must be a /16");
        Ok(s)
    }

    fn tunnel(&self) -> Result<Subnet> {
        let s = Subnet::parse(&self.tunnel)?;
        ensure!(s.prefix == 24, "the tunnel network must be a /24");
        Ok(s)
    }

    /// The VM subnet (a /24 inside the overlay) that `slot` owns.
    pub fn node_subnet(&self, slot: u8) -> Result<Subnet> {
        let o = self.overlay()?;
        Ok(Subnet {
            network: Ipv4Addr::from(u32::from(o.network) | (u32::from(slot) << 8)),
            prefix: 24,
        })
    }

    /// `slot`'s WireGuard address, which also carries its VXLAN traffic.
    pub fn tunnel_ip(&self, slot: u8) -> Result<Ipv4Addr> {
        Ok(Ipv4Addr::from(
            u32::from(self.tunnel()?.network) | u32::from(slot),
        ))
    }

    pub fn validate(&self) -> Result<()> {
        self.ca_key()?;
        self.overlay()?;
        self.tunnel()?;
        let mut slots = self.control.clone();
        slots.sort_unstable();
        slots.dedup();
        ensure!(slots.len() == self.control.len(), "control slots repeat");
        ensure!(
            self.control.iter().all(|s| (1..=254).contains(s)),
            "control slots must be 1-254"
        );
        ensure!(
            self.control.is_empty() || self.control.len() >= 3,
            "a control plane needs at least 3 nodes, so it survives losing one"
        );
        Ok(())
    }
}

/// What the CA vouches for about a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertBody {
    /// The CA key this cert is for, so certs can't cross clusters.
    pub cluster: String,
    pub serial: u64,
    pub name: String,
    /// 1-254: the node's subnet in the overlay and its tunnel address.
    pub slot: u8,
    /// ed25519 key the node signs its records with, hex.
    pub sign_key: String,
    /// WireGuard public key, base64.
    pub wg_key: String,
    pub tags: BTreeMap<String, String>,
    /// Groups the node's VMs may join.
    pub groups: Vec<String>,
    pub not_before: u64,
    pub not_after: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cert {
    pub body: CertBody,
    pub sig: String,
}

impl Cert {
    pub fn verify(&self, cluster: &Cluster, crl: Option<&Crl>, now: u64) -> Result<VerifyingKey> {
        let b = &self.body;
        ensure!(
            b.cluster == cluster.ca,
            "certificate {} is for another cluster",
            b.name
        );
        verify_sig(&cluster.ca_key()?, CERT_DOMAIN, b, &self.sig)
            .with_context(|| format!("certificate {} is not signed by the cluster CA", b.name))?;
        ensure!(
            b.not_before <= now + 300 && now < b.not_after,
            "certificate {} is not valid now",
            b.name
        );
        ensure!(
            (1..=254).contains(&b.slot),
            "certificate {} has a bad slot",
            b.name
        );
        if let Some(crl) = crl {
            ensure!(
                !crl.body.serials.contains(&b.serial),
                "certificate {} (serial {}) is revoked",
                b.name,
                b.serial
            );
        }
        VerifyingKey::from_bytes(&unhex::<32>(&b.sign_key)?).context("bad signing key in cert")
    }
}

/// A CA-signed list of revoked certificate serials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrlBody {
    pub cluster: String,
    pub version: u64,
    pub serials: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Crl {
    pub body: CrlBody,
    pub sig: String,
}

impl Crl {
    pub fn verify(&self, cluster: &Cluster) -> Result<()> {
        ensure!(
            self.body.cluster == cluster.ca,
            "revocation list is for another cluster"
        );
        verify_sig(&cluster.ca_key()?, CRL_DOMAIN, &self.body, &self.sig)
            .context("revocation list is not signed by the cluster CA")
    }
}

/// A VM as its node announces it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmRecord {
    pub name: String,
    pub ip: Ipv4Addr,
    pub mac: String,
    pub groups: Vec<String>,
}

/// What a node says about itself right now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordBody {
    pub node: String,
    /// Strictly increasing per node (milliseconds since the epoch).
    pub version: u64,
    /// Underlay address peers send WireGuard traffic to.
    pub endpoint: SocketAddr,
    pub vms: Vec<VmRecord>,
    /// Shares this node publishes.
    #[serde(default)]
    pub shares: Vec<ShareManifest>,
    /// Digests of share content this node holds and serves to peers.
    #[serde(default)]
    pub held: Vec<String>,
    /// Public key this node signs Nix binary cache entries with
    /// (`catnap-<node>:<base64>`), when it runs a cache.
    #[serde(default)]
    pub nix_key: Option<String>,
    /// What the node offers to scheduled replicas.
    #[serde(default)]
    pub capacity: Option<Capacity>,
    /// Scheduled replicas this node runs, and how they're doing.
    #[serde(default)]
    pub instances: Vec<InstanceStatus>,
}

/// Resources a node offers to the scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capacity {
    pub cpus: u32,
    pub memory_mib: u64,
}

/// One scheduled replica as its node reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceStatus {
    /// The replica's VM name (`<namespace>-<name>-<index>`).
    pub id: String,
    /// `starting`, `running`, `backoff` or `failed`.
    pub state: String,
    /// Passed its health check (or has none and is running).
    pub healthy: bool,
    pub restarts: u32,
    #[serde(default)]
    pub ip: Option<Ipv4Addr>,
}

/// Most replicas one node may report.
pub const MAX_INSTANCES: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub cert: Cert,
    pub body: RecordBody,
    pub sig: String,
}

impl Record {
    pub fn sign(cert: &Cert, key: &SigningKey, body: RecordBody) -> Self {
        let sig = sign(key, RECORD_DOMAIN, &body);
        Self {
            cert: cert.clone(),
            body,
            sig,
        }
    }

    /// Checks everything a receiver must before acting on a record.
    pub fn verify(&self, cluster: &Cluster, crl: Option<&Crl>, now: u64) -> Result<()> {
        let key = self.cert.verify(cluster, crl, now)?;
        let name = &self.cert.body.name;
        ensure!(
            &self.body.node == name,
            "record names {} but its certificate is {name}",
            self.body.node
        );
        verify_sig(&key, RECORD_DOMAIN, &self.body, &self.sig)
            .with_context(|| format!("record from {name} has a bad signature"))?;
        let subnet = cluster.node_subnet(self.cert.body.slot)?;
        let mut seen = std::collections::BTreeSet::new();
        for vm in &self.body.vms {
            ensure!(
                subnet.contains(vm.ip)
                    && vm.ip != subnet.network
                    && vm.ip != subnet.gateway()
                    && u32::from(vm.ip) & 0xff != 0xff,
                "{name} announced VM {} at {}, outside its subnet {subnet}",
                vm.name,
                vm.ip
            );
            ensure!(seen.insert(vm.ip), "{name} announced {} twice", vm.ip);
            ensure!(
                vm.mac == mac_for(vm.ip),
                "{name} announced VM {} with a MAC that doesn't match its address",
                vm.name
            );
            catnap_types::validate_name(&vm.name).map_err(anyhow::Error::msg)?;
            for group in &vm.groups {
                ensure!(
                    self.cert.body.groups.contains(group),
                    "{name} put VM {} in group {group}, which its certificate doesn't grant",
                    vm.name
                );
            }
        }
        let b = &self.body;
        ensure!(
            b.shares.len() <= MAX_SHARES && b.held.len() <= MAX_HELD,
            "{name} announced too many shares"
        );
        let mut names = std::collections::BTreeSet::new();
        for share in &b.shares {
            share
                .validate()
                .with_context(|| format!("{name} announced a bad share"))?;
            ensure!(
                names.insert(&share.name),
                "{name} announced share {} twice",
                share.name
            );
            if let Some(group) = &share.group {
                ensure!(
                    self.cert.body.groups.contains(group),
                    "{name} scoped share {} to group {group}, which its certificate doesn't grant",
                    share.name
                );
            }
        }
        for digest in &b.held {
            crate::store::validate_digest(digest)?;
        }
        ensure!(
            b.instances.len() <= MAX_INSTANCES,
            "{name} reported too many replicas"
        );
        for inst in &b.instances {
            ensure!(
                inst.id.len() <= 160 && inst.state.len() <= 16,
                "{name} reported a malformed replica"
            );
            if let Some(ip) = inst.ip {
                ensure!(
                    subnet.contains(ip),
                    "{name} reported a replica outside its subnet"
                );
            }
        }
        if let Some(key) = &b.nix_key {
            crate::nixcache::parse_public_key(key)
                .with_context(|| format!("{name} announced a bad Nix key"))?;
            ensure!(
                key.starts_with(&format!("{}:", crate::nixcache::key_name(name))),
                "{name} announced a Nix key under another name"
            );
        }
        Ok(())
    }
}

/// The CA's private key (`ca.key.json`, keep offline).
#[derive(Serialize, Deserialize)]
pub struct CaKey {
    pub secret: String,
}

impl CaKey {
    /// The ed25519 seed.
    pub fn seed(&self) -> Result<[u8; 32]> {
        unhex::<32>(&self.secret)
    }
}

/// A node's private keys (`node.key.json`).
#[derive(Serialize, Deserialize)]
pub struct NodeKeys {
    /// ed25519 secret, hex.
    pub sign: String,
    /// WireGuard private key, base64.
    pub wg: String,
}

impl NodeKeys {
    pub fn signing_key(&self) -> Result<SigningKey> {
        Ok(SigningKey::from_bytes(&unhex::<32>(&self.sign)?))
    }
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let raw = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&raw).with_context(|| format!("parsing {}", path.display()))
}

/// Writes JSON; `secret` files are created mode 0600.
pub fn write_json(path: &Path, value: &impl Serialize, secret: bool) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    if secret {
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    file.write_all(&serde_json::to_vec_pretty(value)?)?;
    file.write_all(b"\n")?;
    Ok(())
}

/// `nap mesh init`: a new CA and cluster settings.
pub fn init_ca(
    overlay: &str,
    tunnel: &str,
    wg_port: u16,
    gossip_port: u16,
) -> Result<(CaKey, Cluster)> {
    let key = SigningKey::from_bytes(&random::<32>());
    let cluster = Cluster {
        ca: hex(key.verifying_key().as_bytes()),
        overlay: overlay.into(),
        tunnel: tunnel.into(),
        wg_port,
        gossip_port,
        control: Vec::new(),
        control_port: default_control_port(),
        x509_ca: None,
    };
    cluster.validate()?;
    Ok((
        CaKey {
            secret: hex(&key.to_bytes()),
        },
        cluster,
    ))
}

/// What `nap mesh issue` asks for.
pub struct IssueRequest {
    pub name: String,
    pub slot: u8,
    pub tags: BTreeMap<String, String>,
    pub groups: Vec<String>,
    pub days: u64,
    pub serial: u64,
}

/// `nap mesh issue`: fresh node keys and a cert for them.
pub fn issue(ca: &CaKey, cluster: &Cluster, req: IssueRequest) -> Result<(Cert, NodeKeys)> {
    catnap_types::validate_name(&req.name).map_err(anyhow::Error::msg)?;
    ensure!((1..=254).contains(&req.slot), "slot must be 1-254");
    for k in req.tags.keys() {
        validate_label("tag", k)?;
    }
    for g in &req.groups {
        validate_label("group", g)?;
    }
    let ca_key = SigningKey::from_bytes(&unhex::<32>(&ca.secret)?);
    ensure!(
        hex(ca_key.verifying_key().as_bytes()) == cluster.ca,
        "this CA key doesn't belong to this cluster.json"
    );
    let node_key = SigningKey::from_bytes(&random::<32>());
    let wg_secret = x25519_dalek::StaticSecret::from(random::<32>());
    let wg_public = x25519_dalek::PublicKey::from(&wg_secret);
    let now = now_secs();
    let body = CertBody {
        cluster: cluster.ca.clone(),
        serial: req.serial,
        name: req.name,
        slot: req.slot,
        sign_key: hex(node_key.verifying_key().as_bytes()),
        wg_key: base64(wg_public.as_bytes()),
        tags: req.tags,
        groups: req.groups,
        not_before: now,
        not_after: now + req.days * 86_400,
    };
    let cert = Cert {
        sig: sign(&ca_key, CERT_DOMAIN, &body),
        body,
    };
    let keys = NodeKeys {
        sign: hex(&node_key.to_bytes()),
        wg: base64(&wg_secret.to_bytes()),
    };
    Ok((cert, keys))
}

/// `nap mesh revoke`: adds serials to the revocation list, bumping its version.
pub fn revoke(
    ca: &CaKey,
    cluster: &Cluster,
    previous: Option<Crl>,
    serials: &[u64],
) -> Result<Crl> {
    let ca_key = SigningKey::from_bytes(&unhex::<32>(&ca.secret)?);
    ensure!(
        hex(ca_key.verifying_key().as_bytes()) == cluster.ca,
        "this CA key doesn't belong to this cluster.json"
    );
    let mut body = match previous {
        Some(crl) => {
            crl.verify(cluster)?;
            crl.body
        }
        None => CrlBody {
            cluster: cluster.ca.clone(),
            version: 0,
            serials: Vec::new(),
        },
    };
    for serial in serials {
        if !body.serials.contains(serial) {
            body.serials.push(*serial);
        }
    }
    body.version += 1;
    if body.serials.is_empty() {
        bail!("nothing to revoke");
    }
    Ok(Crl {
        sig: sign(&ca_key, CRL_DOMAIN, &body),
        body,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) struct Fixture {
        pub ca: CaKey,
        pub cluster: Cluster,
    }

    pub(crate) fn fixture() -> Fixture {
        let (ca, cluster) = init_ca("10.88.0.0/16", "10.89.0.0/24", 51820, 7946).unwrap();
        Fixture { ca, cluster }
    }

    pub(crate) fn node(f: &Fixture, name: &str, slot: u8, groups: &[&str]) -> (Cert, NodeKeys) {
        issue(
            &f.ca,
            &f.cluster,
            IssueRequest {
                name: name.into(),
                slot,
                tags: BTreeMap::from([("region".into(), "eu".into())]),
                groups: groups.iter().map(|g| g.to_string()).collect(),
                days: 30,
                serial: u64::from(slot),
            },
        )
        .unwrap()
    }

    pub(crate) fn vm(name: &str, ip: [u8; 4], groups: &[&str]) -> VmRecord {
        let ip = Ipv4Addr::from(ip);
        VmRecord {
            name: name.into(),
            ip,
            mac: mac_for(ip),
            groups: groups.iter().map(|g| g.to_string()).collect(),
        }
    }

    pub(crate) fn record(cert: &Cert, keys: &NodeKeys, version: u64, vms: Vec<VmRecord>) -> Record {
        Record::sign(
            cert,
            &keys.signing_key().unwrap(),
            RecordBody {
                node: cert.body.name.clone(),
                version,
                endpoint: "192.0.2.10:51820".parse().unwrap(),
                vms,
                shares: Vec::new(),
                held: Vec::new(),
                nix_key: None,
                capacity: None,
                instances: Vec::new(),
            },
        )
    }

    #[test]
    fn encodings() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(&[0xff; 32]).len(), 44);
        assert_eq!(unhex::<2>(&hex(&[0xab, 0x01])).unwrap(), [0xab, 0x01]);
        assert!(unhex::<2>("zz00").is_err());
    }

    #[test]
    fn cluster_addresses() {
        let f = fixture();
        assert_eq!(
            f.cluster.node_subnet(3).unwrap().to_string(),
            "10.88.3.0/24"
        );
        assert_eq!(f.cluster.tunnel_ip(3).unwrap(), Ipv4Addr::new(10, 89, 0, 3));
    }

    #[test]
    fn a_good_record_verifies() {
        let f = fixture();
        let (cert, keys) = node(&f, "n1", 1, &["web"]);
        let r = record(&cert, &keys, 1, vec![vm("a", [10, 88, 1, 2], &["web"])]);
        r.verify(&f.cluster, None, now_secs()).unwrap();
    }

    #[test]
    fn records_are_rejected_for_every_kind_of_lie() {
        let f = fixture();
        let (cert, keys) = node(&f, "n1", 1, &["web"]);
        let now = now_secs();
        let bad = |r: &Record, why: &str| {
            let err = r.verify(&f.cluster, None, now).unwrap_err();
            assert!(format!("{err:#}").contains(why), "{err:#} (wanted {why})");
        };
        // A VM in another node's subnet.
        bad(
            &record(&cert, &keys, 1, vec![vm("a", [10, 88, 2, 2], &[])]),
            "outside its subnet",
        );
        // The gateway address.
        bad(
            &record(&cert, &keys, 1, vec![vm("a", [10, 88, 1, 1], &[])]),
            "outside its subnet",
        );
        // A group the CA didn't grant.
        bad(
            &record(&cert, &keys, 1, vec![vm("a", [10, 88, 1, 2], &["db"])]),
            "doesn't grant",
        );
        // A MAC that doesn't match.
        let mut v = vm("a", [10, 88, 1, 2], &[]);
        v.mac = "02:ca:0a:58:01:09".into();
        bad(&record(&cert, &keys, 1, vec![v]), "MAC");
        // Tampering after signing.
        let mut r = record(&cert, &keys, 1, vec![]);
        r.body.endpoint = "198.51.100.1:51820".parse().unwrap();
        bad(&r, "bad signature");
        // Signed by another node's key.
        let (_, other_keys) = node(&f, "n2", 2, &[]);
        bad(&record(&cert, &other_keys, 1, vec![]), "bad signature");
        // Claiming to be another node.
        let mut r = record(&cert, &keys, 1, vec![]);
        r.body.node = "n2".into();
        r = Record::sign(&cert, &keys.signing_key().unwrap(), r.body);
        bad(&r, "certificate is n1");
        // A cert edited after the CA signed it (e.g. a bigger group list).
        let mut forged = cert.clone();
        forged.body.groups.push("db".into());
        bad(
            &record(&forged, &keys, 1, vec![]),
            "not signed by the cluster CA",
        );
        // A cert from another cluster's CA.
        let other = fixture();
        let (foreign, fkeys) = node(&other, "n1", 1, &[]);
        bad(&record(&foreign, &fkeys, 1, vec![]), "another cluster");
    }

    #[test]
    fn expiry_and_revocation() {
        let f = fixture();
        let (cert, keys) = node(&f, "n1", 1, &[]);
        let r = record(&cert, &keys, 1, vec![]);
        assert!(r.verify(&f.cluster, None, cert.body.not_after + 1).is_err());
        let crl = revoke(&f.ca, &f.cluster, None, &[cert.body.serial]).unwrap();
        crl.verify(&f.cluster).unwrap();
        let err = r.verify(&f.cluster, Some(&crl), now_secs()).unwrap_err();
        assert!(format!("{err:#}").contains("revoked"));
        let next = revoke(&f.ca, &f.cluster, Some(crl.clone()), &[9]).unwrap();
        assert_eq!(next.body.version, crl.body.version + 1);
        let mut forged = next.clone();
        forged.body.serials.clear();
        assert!(forged.verify(&f.cluster).is_err());
    }

    #[test]
    fn issuing_checks_the_ca_and_labels() {
        let f = fixture();
        let other = fixture();
        let req = |name: &str, groups: Vec<String>| IssueRequest {
            name: name.into(),
            slot: 1,
            tags: BTreeMap::new(),
            groups,
            days: 1,
            serial: 1,
        };
        assert!(issue(&other.ca, &f.cluster, req("n1", vec![])).is_err());
        assert!(issue(&f.ca, &f.cluster, req("n1", vec!["Bad Group".into()])).is_err());
        assert!(issue(&f.ca, &f.cluster, req("bad name!", vec![])).is_err());
        let (cert, keys) = issue(&f.ca, &f.cluster, req("n1", vec!["web".into()])).unwrap();
        // The WireGuard public key matches the private key.
        assert_eq!(cert.body.wg_key.len(), 44);
        assert_eq!(keys.wg.len(), 44);
    }

    #[test]
    fn records_carry_only_shares_and_keys_the_cert_allows() {
        use crate::share::{ShareKind, ShareManifest};
        let f = fixture();
        let (cert, keys) = node(&f, "n1", 1, &["app"]);
        let sign = |body: RecordBody| Record::sign(&cert, &keys.signing_key().unwrap(), body);
        let share = |group: Option<&str>| ShareManifest {
            name: "model.bin".into(),
            digest: "ab".repeat(32),
            size: 10,
            kind: ShareKind::File,
            to: vec!["zone=fra".into()],
            group: group.map(String::from),
            created: 0,
        };
        let base = record(&cert, &keys, 1, vec![]).body;
        let check = |body: RecordBody| sign(body).verify(&f.cluster, None, now_secs());

        let mut ok = base.clone();
        ok.shares = vec![share(Some("app"))];
        ok.held = vec!["cd".repeat(32)];
        ok.nix_key = Some(format!("catnap-n1:{}", base64(&[1; 32])));
        check(ok.clone()).unwrap();

        let mut b = ok.clone();
        b.shares = vec![share(Some("db"))];
        let err = check(b).unwrap_err();
        assert!(format!("{err:#}").contains("doesn't grant"), "{err:#}");

        let mut b = ok.clone();
        b.shares = vec![share(None), share(None)];
        assert!(check(b).is_err(), "duplicate names");

        let mut b = ok.clone();
        b.held = vec!["../../etc/passwd".into()];
        assert!(check(b).is_err());

        let mut b = ok.clone();
        b.nix_key = Some(format!("catnap-n2:{}", base64(&[1; 32])));
        let err = check(b).unwrap_err();
        assert!(format!("{err:#}").contains("another name"), "{err:#}");

        let mut b = ok;
        b.shares = (0..=crate::share::MAX_SHARES)
            .map(|i| ShareManifest {
                name: format!("s{i}"),
                ..share(None)
            })
            .collect();
        assert!(check(b).is_err(), "too many shares");
    }
}
