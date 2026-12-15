//! The node's file service: shares, images and the Nix binary cache.
//!
//! Two HTTP endpoints:
//!
//! - **Gateway** (`http://host.catnap/`, the bridge address, port 80) for
//!   this node's VMs. `GET /shares` lists what a VM may read, `GET
//!   /shares/[NODE/]NAME` downloads it (fetching it from peers first if
//!   needed), and `PUT /shares/NAME?group=G` publishes a file to the VMs of
//!   group G on every node. `/nix/` is a Nix binary cache.
//! - **Peer** (tunnel address, `gossip_port + 2`, only reachable through
//!   WireGuard) for other nodes: `GET /blob/DIGEST` and `/nix/` without the
//!   peer fan-out, so a lookup never bounces between nodes.
//!
//! Callers are identified by address: VMs by their (anti-spoofed) bridge
//! address, peers by their WireGuard tunnel address.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::Network;
use crate::http::{self, Request, query_param};
use crate::mesh::identity::{now_secs, random, read_json, write_json};
use crate::mesh::{Announce, MemberView, Mesh};
use crate::nft::GATEWAY_HTTP_PORT;
use crate::nixcache::{self, LocalStore, NixKey, PathInfo, validate_hash_part};
use crate::share::{
    MAX_HELD, MAX_SHARES, Selector, ShareKind, ShareManifest, pack_dir, unpack,
    validate_share_name, visible_to_node, visible_to_vm, wanted_by,
};
use crate::store::{Store, validate_digest};

const PEER_TIMEOUT: Duration = Duration::from_secs(5);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(3600);
const NIX_MISS_TTL: Duration = Duration::from_secs(30);
const PULL_EVERY: Duration = Duration::from_secs(15);
/// Content nobody announces any more is removed after this long.
const ORPHAN_GRACE: Duration = Duration::from_secs(600);

#[derive(Debug, Clone)]
pub struct FilesConfig {
    /// Blobs, NARs fetched from peers, and state.
    pub dir: PathBuf,
    /// Where received images are unpacked (`~/.catnap/rootfs`).
    pub images_dir: PathBuf,
    /// This node's name (its certificate's, in a mesh).
    pub node: String,
    /// Largest share this node fetches or accepts from a VM.
    pub max_size: u64,
    /// Most bytes of shares this node holds before it stops fetching.
    pub quota: u64,
    pub nix: Option<NixConfig>,
}

#[derive(Debug, Clone)]
pub struct NixConfig {
    /// `--store` for the local store; `None` for `/nix/store`.
    pub store: Option<String>,
    /// Peers asked for paths this node lacks: tag selectors, `*` for all.
    pub from: Vec<String>,
}

struct NixSide {
    store: LocalStore,
    key: NixKey,
    from: Vec<Selector>,
    dir: PathBuf,
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    published: BTreeMap<String, ShareManifest>,
    /// Images unpacked here from shares: name -> (publisher, digest).
    images: BTreeMap<String, (String, String)>,
}

/// A share and who published it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownShare {
    pub publisher: String,
    pub manifest: ShareManifest,
}

/// A share as `nap share ls` shows it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareStatus {
    pub publisher: String,
    pub manifest: ShareManifest,
    /// Whether this node holds the content.
    pub here: bool,
}

pub struct Files {
    cfg: FilesConfig,
    store: Store,
    nix: Option<NixSide>,
    state: Mutex<State>,
    changes: watch::Sender<u64>,
    network: Arc<Network>,
    mesh: OnceLock<Arc<Mesh>>,
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    nix_misses: Mutex<HashMap<String, Instant>>,
    orphans: Mutex<HashMap<String, Instant>>,
}

impl Files {
    /// Opens the store and starts the gateway service.
    pub async fn start(cfg: FilesConfig, network: Arc<Network>) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&cfg.dir)?;
        let store = Store::open(&cfg.dir)?;
        let nix = match &cfg.nix {
            Some(n) => {
                let dir = cfg.dir.join("nix");
                std::fs::create_dir_all(&dir)?;
                let from = n
                    .from
                    .iter()
                    .map(|s| Selector::parse(s))
                    .collect::<Result<Vec<_>>>()?;
                let key = NixKey::load_or_create(&cfg.dir.join("nix-cache.key"), &cfg.node)?;
                info!(key = %key.public(), "serving a Nix binary cache");
                Some(NixSide {
                    store: LocalStore::new(n.store.clone()),
                    key,
                    from,
                    dir,
                })
            }
            None => None,
        };
        let state: State = read_json(&cfg.dir.join("state.json")).unwrap_or_default();
        let files = Arc::new(Self {
            store,
            nix,
            state: Mutex::new(state),
            changes: watch::channel(0).0,
            network,
            mesh: OnceLock::new(),
            locks: Mutex::new(HashMap::new()),
            nix_misses: Mutex::new(HashMap::new()),
            orphans: Mutex::new(HashMap::new()),
            cfg,
        });
        let gw = files.network.config().subnet.gateway();
        let listener = TcpListener::bind((gw, GATEWAY_HTTP_PORT))
            .await
            .with_context(|| format!("binding the file service on {gw}:{GATEWAY_HTTP_PORT}"))?;
        tokio::spawn(Arc::clone(&files).serve(listener, Side::Gateway));
        tokio::spawn(Arc::clone(&files).sweep_loop());
        Ok(files)
    }

    /// Joins the mesh: starts the peer service and fetching by tag.
    pub async fn attach_mesh(self: &Arc<Self>, mesh: Arc<Mesh>) -> Result<()> {
        let addr = (mesh.tunnel_ip(), mesh.files_port());
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding the peer file service on {}:{}", addr.0, addr.1))?;
        ensure!(self.mesh.set(mesh).is_ok(), "already attached to a mesh");
        tokio::spawn(Arc::clone(self).serve(listener, Side::Peer));
        tokio::spawn(Arc::clone(self).pull_loop());
        Ok(())
    }

    /// The substituter a VM on this node should use.
    pub fn nix_cache(&self) -> Option<catnap_types::net::NixCache> {
        let nix = self.nix.as_ref()?;
        Some(catnap_types::net::NixCache {
            url: format!("http://{}/nix", self.network.config().subnet.gateway()),
            public_key: nix.key.public(),
        })
    }

    fn save(&self, state: &State) {
        if let Err(err) = write_json(&self.cfg.dir.join("state.json"), state, false) {
            warn!("saving file service state: {err:#}");
        }
    }

    fn changed(&self) {
        self.changes.send_modify(|v| *v += 1);
    }

    fn lock_for(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(
            self.locks
                .lock()
                .expect("locks")
                .entry(key.to_string())
                .or_default(),
        )
    }

    /// Tags and granted groups of this node; `None` outside a mesh, where
    /// nothing is restricted by group.
    fn identity(&self) -> Option<(BTreeMap<String, String>, Vec<String>)> {
        let mesh = self.mesh.get()?;
        let body = &mesh.cert().body;
        Some((body.tags.clone(), body.groups.clone()))
    }

    fn node_may_hold(&self, share: &ShareManifest) -> bool {
        self.identity()
            .is_none_or(|(_, groups)| visible_to_node(share, &groups))
    }

    fn members(&self) -> Vec<MemberView> {
        self.mesh.get().map(|m| m.members()).unwrap_or_default()
    }

    /// Every share this node knows of: its own and its members'.
    pub fn known(&self) -> Vec<KnownShare> {
        let mut out: Vec<KnownShare> = self
            .state
            .lock()
            .expect("state")
            .published
            .values()
            .map(|m| KnownShare {
                publisher: self.cfg.node.clone(),
                manifest: m.clone(),
            })
            .collect();
        for member in self.members() {
            for m in &member.record.body.shares {
                out.push(KnownShare {
                    publisher: member.record.body.node.clone(),
                    manifest: m.clone(),
                });
            }
        }
        out
    }

    pub fn list(&self) -> Vec<ShareStatus> {
        self.known()
            .into_iter()
            .map(|k| ShareStatus {
                here: self.store.has(&k.manifest.digest),
                publisher: k.publisher,
                manifest: k.manifest,
            })
            .collect()
    }

    /// Finds `[NODE/]NAME` among the shares `visible` allows.
    fn resolve(&self, spec: &str, visible: impl Fn(&ShareManifest) -> bool) -> Result<KnownShare> {
        let (publisher, name) = match spec.split_once('/') {
            Some((p, n)) => (Some(p), n),
            None => (None, spec),
        };
        let matches: Vec<KnownShare> = self
            .known()
            .into_iter()
            .filter(|k| k.manifest.name == name && publisher.is_none_or(|p| p == k.publisher))
            .filter(|k| visible(&k.manifest))
            .collect();
        match matches.len() {
            0 => bail!("no share named {spec}"),
            1 => Ok(matches.into_iter().next().expect("one")),
            _ => {
                // Our own copy wins; otherwise the caller has to say whose.
                if let Some(own) = matches.iter().find(|k| k.publisher == self.cfg.node) {
                    return Ok(own.clone());
                }
                let who: Vec<_> = matches
                    .iter()
                    .map(|k| format!("{}/{name}", k.publisher))
                    .collect();
                bail!(
                    "{name} is published by several nodes; use one of {}",
                    who.join(", ")
                )
            }
        }
    }

    /// Publishes a file or directory (`image`: a root filesystem).
    pub async fn publish(
        &self,
        name: &str,
        path: &Path,
        image: bool,
        to: Vec<String>,
        group: Option<String>,
    ) -> Result<ShareManifest> {
        validate_share_name(name)?;
        for sel in &to {
            Selector::parse(sel)?;
        }
        if let (Some(g), Some((_, groups))) = (&group, self.identity()) {
            ensure!(
                groups.contains(g),
                "this node's certificate doesn't grant group {g}"
            );
        }
        let meta =
            std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
        let kind = match (image, meta.is_dir()) {
            (true, true) => ShareKind::Image,
            (true, false) => bail!("an image must be a directory (a root filesystem)"),
            (false, true) => ShareKind::Dir,
            (false, false) => ShareKind::File,
        };
        let (digest, size) = if meta.is_dir() {
            let tmp = self.store.temp_path();
            let (src, out) = (path.to_path_buf(), tmp.clone());
            tokio::task::spawn_blocking(move || pack_dir(&src, &out)).await??;
            self.store.ingest_file(&tmp, u64::MAX).await?
        } else {
            let file = tokio::fs::File::open(path).await?;
            self.store.ingest(file, u64::MAX, None).await?
        };
        let manifest = ShareManifest {
            name: name.to_string(),
            digest,
            size,
            kind,
            to,
            group,
            created: now_secs(),
        };
        manifest.validate()?;
        self.put_published(manifest.clone())?;
        info!(share = name, %kind, size, digest = %manifest.digest, "published");
        Ok(manifest)
    }

    fn put_published(&self, manifest: ShareManifest) -> Result<()> {
        {
            let mut state = self.state.lock().expect("state");
            ensure!(
                state.published.contains_key(&manifest.name) || state.published.len() < MAX_SHARES,
                "a node may publish at most {MAX_SHARES} shares"
            );
            state.published.insert(manifest.name.clone(), manifest);
            self.save(&state);
        }
        self.changed();
        Ok(())
    }

    pub fn unpublish(&self, name: &str) -> Result<()> {
        {
            let mut state = self.state.lock().expect("state");
            ensure!(
                state.published.remove(name).is_some(),
                "this node publishes no share named {name}"
            );
            self.save(&state);
        }
        // The content goes with the orphan sweep, once peers have stopped
        // asking for it.
        self.changed();
        Ok(())
    }

    /// Makes sure the share's content is here, fetching it from a node
    /// that holds it.
    pub async fn ensure_local(&self, share: &KnownShare) -> Result<()> {
        let m = &share.manifest;
        if self.store.has(&m.digest) {
            return Ok(());
        }
        ensure!(
            self.node_may_hold(m),
            "share {} is for group {}, which this node isn't granted",
            m.name,
            m.group.as_deref().unwrap_or("-")
        );
        let lock = self.lock_for(&m.digest);
        let _guard = lock.lock().await;
        if self.store.has(&m.digest) {
            return Ok(());
        }
        ensure!(
            m.size <= self.cfg.max_size,
            "share {} is larger than this node accepts ({} bytes)",
            m.name,
            self.cfg.max_size
        );
        let mut holders: Vec<MemberView> = self
            .members()
            .into_iter()
            .filter(|p| p.alive)
            .filter(|p| {
                p.record.body.node == share.publisher || p.record.body.held.contains(&m.digest)
            })
            .collect();
        ensure!(!holders.is_empty(), "no live node holds share {}", m.name);
        // Spread the load (the publisher isn't always asked first), but try
        // holders in this node's zone before anyone farther away.
        let start = usize::from(random::<1>()[0]) % holders.len();
        holders.rotate_left(start);
        if let Some(mesh) = self.mesh.get() {
            holders.sort_by_key(|h| !mesh.is_local(h));
        }
        let port = self.mesh.get().map(|m| m.files_port()).unwrap_or_default();
        let mut last = None;
        for holder in holders {
            let addr = SocketAddr::from((holder.tunnel_ip, port));
            let result = async {
                let resp = http::get(addr, &format!("/blob/{}", m.digest), PEER_TIMEOUT).await?;
                ensure!(resp.status == 200, "HTTP {}", resp.status);
                tokio::time::timeout(
                    TRANSFER_TIMEOUT,
                    self.store
                        .ingest(resp.body(), m.size, Some((&m.digest, m.size))),
                )
                .await
                .context("transfer timed out")?
            }
            .await;
            match result {
                Ok(_) => {
                    info!(share = %m.name, from = %holder.record.body.node, size = m.size, "fetched");
                    self.changed();
                    return Ok(());
                }
                Err(err) => {
                    debug!(share = %m.name, from = %holder.record.body.node, "fetch failed: {err:#}");
                    last = Some(err);
                }
            }
        }
        Err(last.expect("at least one attempt")).context(format!("fetching share {}", m.name))
    }

    /// `nap share get`: the share's content at `dest` (a file, or a
    /// directory for directory and image shares).
    pub async fn get(&self, spec: &str, dest: &Path) -> Result<KnownShare> {
        let share = self.resolve(spec, |m| self.node_may_hold(m))?;
        self.ensure_local(&share).await?;
        let blob = self.store.path(&share.manifest.digest);
        let dest = dest.to_path_buf();
        match share.manifest.kind {
            ShareKind::File => {
                ensure!(!dest.exists(), "{} already exists", dest.display());
                tokio::fs::copy(&blob, &dest).await?;
            }
            ShareKind::Dir | ShareKind::Image => {
                tokio::task::spawn_blocking(move || unpack(&blob, &dest)).await??;
            }
        }
        Ok(share)
    }

    /// Unpacks an image share into the images directory, replacing an
    /// earlier version that also came from a share but never a directory
    /// someone made by hand.
    async fn install_image(&self, share: &KnownShare) -> Result<()> {
        let name = &share.manifest.name;
        let dest = self.cfg.images_dir.join(name);
        let previous = self.state.lock().expect("state").images.get(name).cloned();
        if previous
            .as_ref()
            .is_some_and(|(_, d)| *d == share.manifest.digest)
        {
            return Ok(());
        }
        if dest.exists() && previous.is_none() {
            bail!(
                "{} exists and didn't come from a share; leaving it alone",
                dest.display()
            );
        }
        let blob = self.store.path(&share.manifest.digest);
        let staged = self.cfg.images_dir.join(format!(".{name}.new"));
        let old = self.cfg.images_dir.join(format!(".{name}.old"));
        let dest2 = dest.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let _ = std::fs::remove_dir_all(&staged);
            let _ = std::fs::remove_dir_all(&old);
            unpack(&blob, &staged)?;
            if dest2.exists() {
                std::fs::rename(&dest2, &old)?;
            }
            std::fs::rename(&staged, &dest2)?;
            let _ = std::fs::remove_dir_all(&old);
            Ok(())
        })
        .await??;
        let mut state = self.state.lock().expect("state");
        state.images.insert(
            name.clone(),
            (share.publisher.clone(), share.manifest.digest.clone()),
        );
        self.save(&state);
        info!(image = %name, from = %share.publisher, path = %dest.display(), "image installed");
        Ok(())
    }

    /// Fetches what this node's tags ask for, installs images, and drops
    /// content nobody announces any more.
    async fn pull_loop(self: Arc<Self>) {
        let Some(mut updates) = self.mesh.get().map(|m| m.subscribe()) else {
            return;
        };
        loop {
            tokio::select! {
                _ = updates.changed() => {}
                () = tokio::time::sleep(PULL_EVERY) => {}
            }
            let Some((tags, groups)) = self.identity() else {
                continue;
            };
            let known = self.known();
            for share in &known {
                if share.publisher == self.cfg.node || !wanted_by(&share.manifest, &tags, &groups) {
                    continue;
                }
                let m = &share.manifest;
                if !self.store.has(&m.digest) {
                    if m.size > self.cfg.max_size {
                        debug!(share = %m.name, "larger than --share-max-size; not fetching");
                        continue;
                    }
                    if self.store.usage() + m.size > self.cfg.quota {
                        warn!(share = %m.name, "the share quota is full; not fetching");
                        continue;
                    }
                    if let Err(err) = self.ensure_local(share).await {
                        warn!("{err:#}");
                        continue;
                    }
                }
                if m.kind == ShareKind::Image {
                    if let Err(err) = self.install_image(share).await {
                        warn!(image = %m.name, "{err:#}");
                    }
                }
            }
        }
    }

    async fn sweep_loop(self: Arc<Self>) {
        loop {
            tokio::time::sleep(PULL_EVERY).await;
            self.sweep_orphans(&self.known());
        }
    }

    fn sweep_orphans(&self, known: &[KnownShare]) {
        let mut orphans = self.orphans.lock().expect("orphans");
        let referenced: std::collections::HashSet<&str> =
            known.iter().map(|k| k.manifest.digest.as_str()).collect();
        let mut removed = false;
        for digest in self.store.digests() {
            if referenced.contains(digest.as_str()) {
                orphans.remove(&digest);
                continue;
            }
            let since = *orphans.entry(digest.clone()).or_insert_with(Instant::now);
            if since.elapsed() >= ORPHAN_GRACE {
                debug!(%digest, "removing content no share refers to");
                self.store.remove(&digest);
                orphans.remove(&digest);
                removed = true;
            }
        }
        drop(orphans);
        if removed {
            self.changed();
        }
    }

    async fn serve(self: Arc<Self>, listener: TcpListener, side: Side) {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let files = Arc::clone(&self);
            tokio::spawn(async move {
                let req = match tokio::time::timeout(PEER_TIMEOUT, http::read_request(stream)).await
                {
                    Ok(Ok(req)) => req,
                    Ok(Err(err)) => return debug!("bad request: {err:#}"),
                    Err(_) => return,
                };
                let (peer, method, path) = (req.peer, req.method.clone(), req.path.clone());
                if let Err(err) = files.handle(req, side).await {
                    debug!(%peer, %method, %path, "file service: {err:#}");
                }
            });
        }
    }

    async fn handle(&self, req: Request, side: Side) -> Result<()> {
        let IpAddr::V4(ip) = req.peer.ip() else {
            return req.respond(403, "IPv4 only\n").await;
        };
        let path = req.path.clone();
        if let Some(rest) = path.strip_prefix("/nix/") {
            if side == Side::Peer && self.mesh.get().and_then(|m| m.member_at(ip)).is_none() {
                return req.respond(403, "not a mesh member\n").await;
            }
            return self.handle_nix(req, rest, side == Side::Gateway).await;
        }
        match side {
            Side::Peer => {
                let Some(member) = self.mesh.get().and_then(|m| m.member_at(ip)) else {
                    return req.respond(403, "not a mesh member\n").await;
                };
                let Some(digest) = path.strip_prefix("/blob/") else {
                    return req.respond(404, "not found\n").await;
                };
                if req.method != "GET"
                    || validate_digest(digest).is_err()
                    || !self.store.has(digest)
                {
                    return req.respond(404, "not found\n").await;
                }
                // Only content of a share the asking node may hold.
                let groups = &member.record.cert.body.groups;
                if !self
                    .known()
                    .iter()
                    .any(|k| k.manifest.digest == digest && visible_to_node(&k.manifest, groups))
                {
                    return req.respond(404, "not found\n").await;
                }
                self.send_file(req, &self.store.path(digest)).await
            }
            Side::Gateway => {
                let Some((vm, groups)) = self.network.vm_at(ip) else {
                    return req
                        .respond(403, "only VMs on this node use the file service\n")
                        .await;
                };
                self.handle_vm(req, &vm, &groups).await
            }
        }
    }

    async fn send_file(&self, req: Request, path: &Path) -> Result<()> {
        let file = tokio::fs::File::open(path).await?;
        let len = file.metadata().await?.len();
        req.respond_stream(len, "application/octet-stream", file)
            .await
    }

    async fn handle_vm(&self, mut req: Request, vm: &str, groups: &[String]) -> Result<()> {
        let visible = |m: &ShareManifest| visible_to_vm(m, groups) && self.node_may_hold(m);
        let path = req.path.clone();
        if path == "/shares" || path == "/shares/" {
            let mut out = String::new();
            for k in self.known().into_iter().filter(|k| visible(&k.manifest)) {
                let m = &k.manifest;
                out.push_str(&format!(
                    "{}/{}\t{}\t{}\t{}\n",
                    k.publisher,
                    m.name,
                    m.kind,
                    m.size,
                    m.group.as_deref().unwrap_or("-")
                ));
            }
            return req.respond(200, &out).await;
        }
        let Some(spec) = path.strip_prefix("/shares/") else {
            return req.respond(404, "not found\n").await;
        };
        match req.method.as_str() {
            "GET" | "HEAD" => {
                let share = match self.resolve(spec, visible) {
                    Ok(s) => s,
                    Err(err) => return req.respond(404, &format!("{err:#}\n")).await,
                };
                if let Err(err) = self.ensure_local(&share).await {
                    return req.respond(502, &format!("{err:#}\n")).await;
                }
                self.send_file(req, &self.store.path(&share.manifest.digest))
                    .await
            }
            "PUT" => {
                let group = match query_param(&req.query, "group") {
                    Some(g) => g.to_string(),
                    None if groups.len() == 1 => groups[0].clone(),
                    None => {
                        return req
                            .respond(
                                400,
                                "name the group to share with: PUT /shares/NAME?group=G\n",
                            )
                            .await;
                    }
                };
                if !groups.contains(&group) {
                    return req
                        .respond(403, &format!("{vm} is not in group {group}\n"))
                        .await;
                }
                if validate_share_name(spec).is_err() {
                    return req.respond(400, "bad share name\n").await;
                }
                // A VM may replace a share of its own group, never anything else.
                let existing = self
                    .state
                    .lock()
                    .expect("state")
                    .published
                    .get(spec)
                    .cloned();
                if existing.is_some_and(|m| m.group.as_ref() != Some(&group)) {
                    return req
                        .respond(403, &format!("share {spec} belongs to someone else\n"))
                        .await;
                }
                let Some(len) = req.content_length else {
                    return req.respond(400, "Content-Length required\n").await;
                };
                if len > self.cfg.max_size {
                    return req.respond(413, "too large\n").await;
                }
                let (digest, size) = match self.store.ingest(req.body(), len, None).await {
                    Ok(x) => x,
                    Err(err) => return req.respond(400, &format!("{err:#}\n")).await,
                };
                ensure!(size == len, "short upload");
                let manifest = ShareManifest {
                    name: spec.to_string(),
                    digest,
                    size,
                    kind: ShareKind::File,
                    to: Vec::new(),
                    group: Some(group.clone()),
                    created: now_secs(),
                };
                if let Err(err) = self.put_published(manifest) {
                    return req.respond(400, &format!("{err:#}\n")).await;
                }
                info!(share = spec, %vm, %group, size, "a VM published a share");
                req.respond(201, &format!("{}/{spec}\n", self.cfg.node))
                    .await
            }
            _ => req.respond(405, "method not allowed\n").await,
        }
    }

    async fn handle_nix(&self, req: Request, rest: &str, ask_peers: bool) -> Result<()> {
        let Some(nix) = &self.nix else {
            return req.respond(404, "this node has no Nix cache\n").await;
        };
        if req.method != "GET" && req.method != "HEAD" {
            return req.respond(405, "method not allowed\n").await;
        }
        if rest == "nix-cache-info" {
            return req.respond(200, &nixcache::cache_info()).await;
        }
        if let Some(hash) = rest.strip_suffix(".narinfo") {
            if validate_hash_part(hash).is_err() {
                return req.respond(404, "not found\n").await;
            }
            return match self.narinfo(nix, hash, ask_peers).await {
                Ok(Some(info)) => {
                    req.respond(200, &info.narinfo(&format!("nar/{hash}.nar")))
                        .await
                }
                Ok(None) => req.respond(404, "not found\n").await,
                Err(err) => {
                    warn!(%hash, "Nix lookup: {err:#}");
                    req.respond(404, "not found\n").await
                }
            };
        }
        if let Some(hash) = rest
            .strip_prefix("nar/")
            .and_then(|n| n.strip_suffix(".nar"))
        {
            if validate_hash_part(hash).is_err() {
                return req.respond(404, "not found\n").await;
            }
            if let Some(path) = nix.store.find(hash).await {
                let info = nix.store.info(&path).await?;
                let mut child = nix.store.dump(&path).spawn()?;
                let stdout = child.stdout.take().context("no stdout")?;
                let result = req
                    .respond_stream(info.nar_size, "application/x-nix-nar", stdout)
                    .await;
                let _ = child.wait().await;
                return result;
            }
            let cached = nix.dir.join(format!("{hash}.nar"));
            if cached.is_file() {
                return self.send_file(req, &cached).await;
            }
            return req.respond(404, "not found\n").await;
        }
        req.respond(404, "not found\n").await
    }

    /// The signed path info for `hash`: from the local store, from NARs
    /// fetched before, or (for VMs) from peers.
    async fn narinfo(
        &self,
        nix: &NixSide,
        hash: &str,
        ask_peers: bool,
    ) -> Result<Option<PathInfo>> {
        if let Some(path) = nix.store.find(hash).await {
            if let Ok(mut info) = nix.store.info(&path).await {
                info.sign(&nix.key);
                return Ok(Some(info));
            }
        }
        let meta = nix.dir.join(format!("{hash}.json"));
        if let Ok(info) = read_json::<PathInfo>(&meta) {
            return Ok(Some(info));
        }
        if !ask_peers || self.mesh.get().is_none() {
            return Ok(None);
        }
        if self
            .nix_misses
            .lock()
            .expect("misses")
            .get(hash)
            .is_some_and(|t| t.elapsed() < NIX_MISS_TTL)
        {
            return Ok(None);
        }
        let lock = self.lock_for(&format!("nix:{hash}"));
        let _guard = lock.lock().await;
        if let Ok(info) = read_json::<PathInfo>(&meta) {
            return Ok(Some(info));
        }
        let found = self.nix_from_peers(nix, hash).await;
        if found.is_none() {
            self.nix_misses
                .lock()
                .expect("misses")
                .insert(hash.to_string(), Instant::now());
        }
        Ok(found)
    }

    /// Asks eligible peers in this node's zone at once, then the rest if
    /// none of them has it; takes the first answer that is signed by that
    /// peer and whose NAR matches.
    async fn nix_from_peers(&self, nix: &NixSide, hash: &str) -> Option<PathInfo> {
        let mesh = self.mesh.get()?;
        let (local, remote): (Vec<MemberView>, Vec<MemberView>) = self
            .members()
            .into_iter()
            .filter(|p| p.alive)
            .partition(|p| mesh.is_local(p));
        for peers in [local, remote] {
            if let Some(info) = self.nix_from(nix, hash, peers).await {
                return Some(info);
            }
        }
        None
    }

    async fn nix_from(
        &self,
        nix: &NixSide,
        hash: &str,
        peers: Vec<MemberView>,
    ) -> Option<PathInfo> {
        let port = self.mesh.get()?.files_port();
        let mut asks = tokio::task::JoinSet::new();
        for peer in peers {
            let Some(key) = peer.record.body.nix_key.clone() else {
                continue;
            };
            if !nix
                .from
                .iter()
                .any(|s| s.matches(&peer.record.cert.body.tags))
            {
                continue;
            }
            let addr = SocketAddr::from((peer.tunnel_ip, port));
            let node = peer.record.body.node.clone();
            let hash = hash.to_string();
            asks.spawn(async move {
                let resp = http::get(addr, &format!("/nix/{hash}.narinfo"), PEER_TIMEOUT).await?;
                ensure!(resp.status == 200, "HTTP {}", resp.status);
                let (info, url) = PathInfo::parse_narinfo(&resp.text(64 * 1024).await?)?;
                ensure!(info.hash_part() == hash, "answered for another path");
                info.verify(&key)?;
                Ok::<_, anyhow::Error>((node, addr, info, url))
            });
        }
        while let Some(joined) = asks.join_next().await {
            let Ok(Ok((node, addr, info, url))) = joined else {
                continue;
            };
            match self.fetch_nar(nix, hash, addr, &url, info).await {
                Ok(info) => {
                    info!(path = %info.store_path, from = %node, size = info.nar_size, "fetched from a peer's Nix store");
                    return Some(info);
                }
                Err(err) => warn!(%hash, from = %node, "NAR fetch failed: {err:#}"),
            }
        }
        None
    }

    async fn fetch_nar(
        &self,
        nix: &NixSide,
        hash: &str,
        addr: SocketAddr,
        url: &str,
        mut info: PathInfo,
    ) -> Result<PathInfo> {
        ensure!(info.nar_size <= self.cfg.quota, "NAR larger than the quota");
        let tmp = nix.dir.join(format!(
            ".{}.tmp",
            crate::mesh::identity::hex(&random::<8>())
        ));
        let result = async {
            let resp = http::get(addr, &format!("/nix/{url}"), PEER_TIMEOUT).await?;
            ensure!(resp.status == 200, "HTTP {}", resp.status);
            let mut body = resp.body();
            let mut file = tokio::fs::File::create(&tmp).await?;
            let mut hasher = Sha256::new();
            let mut total = 0_u64;
            let mut buf = vec![0_u8; 256 * 1024];
            tokio::time::timeout(TRANSFER_TIMEOUT, async {
                loop {
                    let n = tokio::io::AsyncReadExt::read(&mut body, &mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    total += n as u64;
                    ensure!(total <= info.nar_size, "NAR longer than announced");
                    hasher.update(&buf[..n]);
                    file.write_all(&buf[..n]).await?;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("transfer timed out")??;
            file.sync_all().await?;
            ensure!(total == info.nar_size, "NAR shorter than announced");
            ensure!(
                hasher.finalize().as_slice() == info.nar_hash,
                "NAR doesn't match its hash"
            );
            tokio::fs::rename(&tmp, nix.dir.join(format!("{hash}.nar"))).await?;
            info.sign(&nix.key);
            write_json(&nix.dir.join(format!("{hash}.json")), &info, false)?;
            Ok(info)
        }
        .await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(&tmp).await;
        }
        result
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Gateway,
    Peer,
}

impl Announce for Files {
    fn shares(&self) -> Vec<ShareManifest> {
        self.state
            .lock()
            .expect("state")
            .published
            .values()
            .cloned()
            .collect()
    }

    fn held(&self) -> Vec<String> {
        let mut held = self.store.digests();
        held.truncate(MAX_HELD);
        held
    }

    fn nix_key(&self) -> Option<String> {
        self.nix.as_ref().map(|n| n.key.public())
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }
}
