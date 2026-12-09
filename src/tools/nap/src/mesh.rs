//! `nap mesh`: the certificate authority for a multi-host mesh, and `nap peers`.
//!
//! The CA directory holds the CA's private key. Keep it on one trusted
//! machine (ideally offline); nodes only ever need `cluster.json`, their own
//! cert and key, and the revocation list.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use catnap_types::{Paths, Request, Response};
use catnet::mesh::identity::{
    CaKey, Cert, Cluster, Crl, IssueRequest, init_ca, issue, read_json, revoke, write_json,
};
use clap::{Args, Subcommand};

#[derive(Subcommand)]
pub enum MeshCmd {
    /// Create a certificate authority and cluster settings in a new directory
    Init(InitArgs),
    /// Issue a node's certificate and keys into a directory for its `napd --mesh`
    Issue(IssueArgs),
    /// Revoke node certificates by name or serial; copy the resulting crl.json
    /// into any member's mesh directory and gossip spreads it
    Revoke(RevokeArgs),
}

#[derive(Args)]
pub struct InitArgs {
    /// Directory for the CA (created; must not exist)
    dir: PathBuf,
    /// VM addresses for the whole mesh (a /16; node slot N gets the Nth /24)
    #[arg(long, default_value = "10.88.0.0/16")]
    overlay: String,
    /// WireGuard tunnel addresses (a /24; slot N gets .N)
    #[arg(long, default_value = "10.89.0.0/24")]
    tunnel: String,
    #[arg(long, default_value_t = 51820)]
    wg_port: u16,
    /// SWIM gossip (UDP) and join (TCP) port; state sync uses the next port
    #[arg(long, default_value_t = 7946)]
    gossip_port: u16,
}

#[derive(Args)]
pub struct IssueArgs {
    /// CA directory from `nap mesh init`
    #[arg(long)]
    ca: PathBuf,
    /// Node name
    #[arg(long)]
    name: String,
    /// Node slot, 1-254: picks its VM subnet and tunnel address
    #[arg(long)]
    slot: u8,
    /// Label the node (repeatable): KEY=VALUE
    #[arg(long = "tag", value_name = "KEY=VALUE")]
    tags: Vec<String>,
    /// Group the node may put its VMs in (repeatable). VMs in the same group
    /// can reach each other across the mesh; nothing else can
    #[arg(long = "group", value_name = "NAME")]
    groups: Vec<String>,
    /// Certificate lifetime
    #[arg(long, default_value_t = 365)]
    days: u64,
    /// Output directory for the node (created; must not exist)
    #[arg(long)]
    out: PathBuf,
}

#[derive(Args)]
pub struct RevokeArgs {
    #[arg(long)]
    ca: PathBuf,
    /// Node names or certificate serials
    #[arg(required = true)]
    nodes: Vec<String>,
}

pub fn run(cmd: MeshCmd) -> Result<()> {
    match cmd {
        MeshCmd::Init(a) => init(a),
        MeshCmd::Issue(a) => issue_node(a),
        MeshCmd::Revoke(a) => revoke_nodes(a),
    }
}

fn create_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("creating {}", dir.display()))
}

fn init(a: InitArgs) -> Result<()> {
    let (key, cluster) = init_ca(&a.overlay, &a.tunnel, a.wg_port, a.gossip_port)?;
    create_dir(&a.dir)?;
    create_dir(&a.dir.join("issued"))?;
    write_json(&a.dir.join("ca.key.json"), &key, true)?;
    write_json(&a.dir.join("cluster.json"), &cluster, false)?;
    println!("CA created in {}", a.dir.display());
    println!("Keep ca.key.json secret: anyone holding it can add nodes to the mesh.");
    Ok(())
}

fn load_ca(dir: &Path) -> Result<(CaKey, Cluster)> {
    Ok((
        read_json(&dir.join("ca.key.json"))?,
        read_json(&dir.join("cluster.json"))?,
    ))
}

fn issued(dir: &Path) -> Result<Vec<Cert>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir.join("issued"))? {
        out.push(read_json(&entry?.path())?);
    }
    Ok(out)
}

fn issue_node(a: IssueArgs) -> Result<()> {
    let (key, cluster) = load_ca(&a.ca)?;
    let crl: Option<Crl> = read_json(&a.ca.join("crl.json")).ok();
    let revoked = |c: &Cert| {
        crl.as_ref()
            .is_some_and(|l| l.body.serials.contains(&c.body.serial))
    };
    let existing = issued(&a.ca)?;
    for cert in existing.iter().filter(|c| !revoked(c)) {
        ensure!(
            cert.body.name != a.name,
            "{} already has certificate {}; revoke it first",
            a.name,
            cert.body.serial
        );
        ensure!(
            cert.body.slot != a.slot,
            "slot {} belongs to {} (certificate {}); revoke it first",
            a.slot,
            cert.body.name,
            cert.body.serial
        );
    }
    let mut tags = BTreeMap::new();
    for tag in &a.tags {
        let Some((k, v)) = tag.split_once('=') else {
            bail!("--tag {tag:?} isn't KEY=VALUE");
        };
        tags.insert(k.to_string(), v.to_string());
    }
    let serial = existing.iter().map(|c| c.body.serial).max().unwrap_or(0) + 1;
    let (cert, keys) = issue(
        &key,
        &cluster,
        IssueRequest {
            name: a.name.clone(),
            slot: a.slot,
            tags,
            groups: a.groups,
            days: a.days,
            serial,
        },
    )?;
    create_dir(&a.out)?;
    write_json(&a.out.join("cluster.json"), &cluster, false)?;
    write_json(&a.out.join("node.cert.json"), &cert, false)?;
    write_json(&a.out.join("node.key.json"), &keys, true)?;
    if let Some(crl) = &crl {
        write_json(&a.out.join("crl.json"), crl, false)?;
    }
    write_json(
        &a.ca.join("issued").join(format!("{serial}.json")),
        &cert,
        false,
    )?;
    let subnet = cluster.node_subnet(a.slot)?;
    println!(
        "issued certificate {serial} for {} (slot {}, VMs in {subnet}) into {}",
        a.name,
        a.slot,
        a.out.display()
    );
    Ok(())
}

fn revoke_nodes(a: RevokeArgs) -> Result<()> {
    let (key, cluster) = load_ca(&a.ca)?;
    let certs = issued(&a.ca)?;
    let mut serials = Vec::new();
    for node in &a.nodes {
        let matched: Vec<u64> = certs
            .iter()
            .filter(|c| c.body.name == *node || c.body.serial.to_string() == *node)
            .map(|c| c.body.serial)
            .collect();
        ensure!(!matched.is_empty(), "no certificate issued for {node:?}");
        serials.extend(matched);
    }
    let path = a.ca.join("crl.json");
    let previous: Option<Crl> = if path.exists() {
        Some(read_json(&path)?)
    } else {
        None
    };
    let crl = revoke(&key, &cluster, previous, &serials)?;
    write_json(&path, &crl, false)?;
    println!(
        "revocation list version {} written to {}; copy it to a member's mesh directory",
        crl.body.version,
        path.display()
    );
    Ok(())
}

pub fn peers(paths: &Paths) -> Result<()> {
    let Response::Peers { peers } = crate::request(paths, &Request::Peers)? else {
        bail!("unexpected response from napd");
    };
    println!(
        "{:<20} {:>4} {:<22} {:<6} {:<30} VMS",
        "NODE", "SLOT", "ENDPOINT", "STATE", "TAGS"
    );
    for p in peers {
        let tags = if p.tags.is_empty() {
            "-".to_string()
        } else {
            p.tags
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let vms = if p.vms.is_empty() {
            "-".to_string()
        } else {
            p.vms.join(",")
        };
        println!(
            "{:<20} {:>4} {:<22} {:<6} {:<30} {}",
            p.name, p.slot, p.endpoint, p.state, tags, vms
        );
    }
    Ok(())
}
