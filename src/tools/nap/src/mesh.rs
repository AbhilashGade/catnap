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
    /// Revoke certificates by node name, user:NAME or serial; copy the
    /// resulting crl.json into any member's mesh directory and gossip spreads it
    Revoke(RevokeArgs),
    /// Issue a user's certificate for the control API
    IssueUser(IssueUserArgs),
    /// Add the X.509 CA (for the control API) to a CA made before it existed
    X509 {
        #[arg(long)]
        ca: PathBuf,
    },
}

#[derive(Args)]
pub struct IssueUserArgs {
    #[arg(long)]
    ca: PathBuf,
    /// User name: their ReBAC subject is user:NAME
    #[arg(long)]
    name: String,
    /// Mark the certificate as an administrator's: allowed everything,
    /// which is how the first relationships get written
    #[arg(long)]
    admin: bool,
    #[arg(long, default_value_t = 30)]
    days: u64,
    /// Output directory (created; must not exist)
    #[arg(long)]
    out: PathBuf,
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
    /// Slots of the control-plane nodes, e.g. 1,2,3 (at least 3; a majority
    /// must be up to change anything)
    #[arg(long, value_delimiter = ',', value_name = "SLOTS")]
    control: Vec<u8>,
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
    /// Node names, user:NAME, or certificate serials
    #[arg(required = true)]
    nodes: Vec<String>,
}

pub fn run(cmd: MeshCmd) -> Result<()> {
    match cmd {
        MeshCmd::Init(a) => init(a),
        MeshCmd::Issue(a) => issue_node(a),
        MeshCmd::Revoke(a) => revoke_nodes(a),
        MeshCmd::IssueUser(a) => issue_user(a),
        MeshCmd::X509 { ca } => {
            let (key, mut cluster) = load_ca(&ca)?;
            ensure!(
                cluster.x509_ca.is_none(),
                "this CA already has an X.509 certificate"
            );
            cluster.x509_ca = Some(control::pki::ca_cert_pem(&key, &cluster)?);
            write_json(&ca.join("cluster.json"), &cluster, false)?;
            println!(
                "added; copy the new cluster.json to every node and reissue node certificates"
            );
            Ok(())
        }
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
    let (key, mut cluster) = init_ca(&a.overlay, &a.tunnel, a.wg_port, a.gossip_port)?;
    cluster.control = a.control;
    cluster.validate()?;
    cluster.x509_ca = Some(control::pki::ca_cert_pem(&key, &cluster)?);
    create_dir(&a.dir)?;
    create_dir(&a.dir.join("issued"))?;
    create_dir(&a.dir.join("issued-users"))?;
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

/// A user certificate the CA issued.
#[derive(serde::Serialize, serde::Deserialize)]
struct IssuedUser {
    name: String,
    serial: u64,
    admin: bool,
    not_after: u64,
}

fn issued_users(dir: &Path) -> Result<Vec<IssuedUser>> {
    let Ok(entries) = std::fs::read_dir(dir.join("issued-users")) else {
        return Ok(Vec::new());
    };
    entries.map(|e| read_json(&e?.path())).collect()
}

/// Node and user certificates share one serial space, so one revocation
/// list covers both.
fn next_serial(dir: &Path) -> Result<u64> {
    let nodes = issued(dir)?
        .iter()
        .map(|c| c.body.serial)
        .max()
        .unwrap_or(0);
    let users = issued_users(dir)?
        .iter()
        .map(|u| u.serial)
        .max()
        .unwrap_or(0);
    Ok(nodes.max(users) + 1)
}

fn issue_user(a: IssueUserArgs) -> Result<()> {
    let (key, cluster) = load_ca(&a.ca)?;
    let serial = next_serial(&a.ca)?;
    let cert = control::pki::issue_user(&key, &cluster, &a.name, a.admin, serial, a.days)?;
    create_dir(&a.out)?;
    std::fs::write(a.out.join("user.crt.pem"), &cert.cert_pem)?;
    write_secret(&a.out.join("user.key.pem"), &cert.key_pem)?;
    std::fs::write(
        a.out.join("ca.crt.pem"),
        cluster.x509_ca.as_deref().unwrap_or_default(),
    )?;
    std::fs::create_dir_all(a.ca.join("issued-users"))?;
    write_json(
        &a.ca.join("issued-users").join(format!("{serial}.json")),
        &IssuedUser {
            name: a.name.clone(),
            serial,
            admin: a.admin,
            not_after: catnet::mesh::identity::now_secs() + a.days * 86_400,
        },
        false,
    )?;
    println!(
        "issued user certificate {serial} for {}{} into {}; use it with `nap login --cert-dir {}`",
        a.name,
        if a.admin { " (administrator)" } else { "" },
        a.out.display(),
        a.out.display()
    );
    Ok(())
}

fn write_secret(path: &Path, text: &str) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    f.write_all(text.as_bytes())?;
    Ok(())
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
    let serial = next_serial(&a.ca)?;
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
    if cluster.x509_ca.is_some() {
        let x = control::pki::issue_node(&key, &cluster, &a.name, a.slot, serial, a.days)?;
        std::fs::write(a.out.join("node.crt.pem"), &x.cert_pem)?;
        write_secret(&a.out.join("node.key.pem"), &x.key_pem)?;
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
    let users = issued_users(&a.ca)?;
    let mut serials = Vec::new();
    for node in &a.nodes {
        // `user:NAME` for a user; a bare name or serial matches either.
        let (want_user, name) = match node.strip_prefix("user:") {
            Some(n) => (true, n),
            None => (false, node.as_str()),
        };
        let mut matched: Vec<u64> = Vec::new();
        if !want_user {
            matched.extend(
                certs
                    .iter()
                    .filter(|c| c.body.name == name || c.body.serial.to_string() == name)
                    .map(|c| c.body.serial),
            );
        }
        matched.extend(
            users
                .iter()
                .filter(|u| u.name == name || (!want_user && u.serial.to_string() == name))
                .map(|u| u.serial),
        );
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
