//! A Nix binary cache served from the node's own store, with peers as a
//! second tier.
//!
//! Each node signs the narinfo it serves with its own key
//! (`catnap-<node>`); the public half travels in its signed mesh record, so
//! a node asking a peer can check the answer came from that peer. When a
//! node doesn't have a path, it asks its peers, verifies the peer's
//! signature and the NAR's hash and size, keeps the NAR, and serves it
//! re-signed with its own key. Signatures the path already carries (say
//! `cache.nixos.org-1`) are passed along too, so clients that only trust
//! upstream keys can still use the mesh to fetch.
//!
//! This module holds the formats and the local store; the HTTP side and
//! peer fan-out live in [`crate::files`].

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::mesh::identity::{base64, random, unbase64};

const NIX32: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";
pub const STORE_DIR: &str = "/nix/store";

/// Nix's base-32 encoding of a hash.
pub fn nix32(bytes: &[u8]) -> String {
    let len = (bytes.len() * 8).div_ceil(5);
    let mut out = String::with_capacity(len);
    for n in (0..len).rev() {
        let b = n * 5;
        let (i, j) = (b / 8, b % 8);
        let lo = u16::from(bytes[i]) >> j;
        let hi = bytes.get(i + 1).map_or(0, |&x| u16::from(x) << (8 - j));
        out.push(NIX32[usize::from((lo | hi) & 0x1f)] as char);
    }
    out
}

pub fn unnix32(text: &str, size: usize) -> Result<Vec<u8>> {
    ensure!(
        text.len() == (size * 8).div_ceil(5),
        "wrong length for nix32"
    );
    let mut out = vec![0_u8; size];
    for (n, c) in text.bytes().rev().enumerate() {
        let digit = NIX32
            .iter()
            .position(|&x| x == c)
            .context("bad nix32 digit")? as u16;
        let b = n * 5;
        let (i, j) = (b / 8, b % 8);
        out[i] |= (digit << j) as u8;
        let carry = (digit << j) >> 8;
        if i + 1 < size {
            out[i + 1] |= carry as u8;
        } else {
            ensure!(carry == 0, "nix32 value out of range");
        }
    }
    Ok(out)
}

/// A sha256 hash in any of Nix's notations: `sha256:<nix32>`,
/// `sha256:<hex>` or `sha256-<base64>`.
pub fn parse_hash(text: &str) -> Result<[u8; 32]> {
    let bytes = if let Some(rest) = text.strip_prefix("sha256:") {
        if rest.len() == 64 {
            crate::mesh::identity::unhex::<32>(rest)?.to_vec()
        } else {
            unnix32(rest, 32)?
        }
    } else if let Some(rest) = text.strip_prefix("sha256-") {
        unbase64(rest)?
    } else {
        bail!("unsupported hash {text:?}");
    };
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("not a sha256 hash"))
}

/// The key name a node signs with.
pub fn key_name(node: &str) -> String {
    format!("catnap-{node}")
}

/// `name:base64(public key)`, Nix's public key format.
pub fn parse_public_key(text: &str) -> Result<(String, VerifyingKey)> {
    let (name, key) = text.split_once(':').context("expected NAME:KEY")?;
    ensure!(!name.is_empty(), "empty key name");
    let bytes: [u8; 32] = unbase64(key)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("not an ed25519 key"))?;
    Ok((name.into(), VerifyingKey::from_bytes(&bytes)?))
}

/// A node's Nix signing key, kept in Nix's secret key format so
/// `nix store sign` can use it too.
pub struct NixKey {
    pub name: String,
    key: SigningKey,
}

impl NixKey {
    pub fn load_or_create(path: &Path, node: &str) -> Result<Self> {
        let name = key_name(node);
        if path.exists() {
            let text = std::fs::read_to_string(path)?;
            let (file_name, secret) = text.trim().split_once(':').context("bad Nix key file")?;
            ensure!(
                file_name == name,
                "{} holds a key for {file_name}, not {name}",
                path.display()
            );
            let bytes = unbase64(secret)?;
            ensure!(bytes.len() == 64, "bad Nix key file");
            let seed: [u8; 32] = bytes[..32].try_into().expect("32 bytes");
            return Ok(Self {
                name,
                key: SigningKey::from_bytes(&seed),
            });
        }
        let key = SigningKey::from_bytes(&random::<32>());
        let mut secret = key.to_bytes().to_vec();
        secret.extend(key.verifying_key().as_bytes());
        crate::mesh::identity::write_json(path, &(), true)?;
        std::fs::write(path, format!("{name}:{}\n", base64(&secret)))?;
        Ok(Self { name, key })
    }

    pub fn public(&self) -> String {
        format!(
            "{}:{}",
            self.name,
            base64(self.key.verifying_key().as_bytes())
        )
    }

    fn sign(&self, fingerprint: &str) -> String {
        format!(
            "{}:{}",
            self.name,
            base64(&self.key.sign(fingerprint.as_bytes()).to_bytes())
        )
    }
}

/// What a narinfo says about a store path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathInfo {
    pub store_path: String,
    pub nar_hash: [u8; 32],
    pub nar_size: u64,
    /// Full store paths, sorted.
    pub references: Vec<String>,
    pub deriver: Option<String>,
    /// Signatures over the fingerprint (`name:base64`).
    pub sigs: Vec<String>,
}

/// The 32-character hash part of a store path's base name.
pub fn validate_hash_part(text: &str) -> Result<()> {
    ensure!(
        text.len() == 32 && text.bytes().all(|b| NIX32.contains(&b)),
        "{text:?} is not a store path hash"
    );
    Ok(())
}

fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn full_path(name: &str) -> String {
    if name.starts_with('/') {
        name.to_string()
    } else {
        format!("{STORE_DIR}/{name}")
    }
}

impl PathInfo {
    pub fn hash_part(&self) -> &str {
        &base_name(&self.store_path)[..32.min(base_name(&self.store_path).len())]
    }

    /// What Nix signs: `1;path;sha256:nix32;size;ref,ref`.
    pub fn fingerprint(&self) -> String {
        format!(
            "1;{};sha256:{};{};{}",
            self.store_path,
            nix32(&self.nar_hash),
            self.nar_size,
            self.references.join(",")
        )
    }

    /// Adds `key`'s signature, replacing an older one by the same name.
    pub fn sign(&mut self, key: &NixKey) {
        let prefix = format!("{}:", key.name);
        self.sigs.retain(|s| !s.starts_with(&prefix));
        self.sigs.push(key.sign(&self.fingerprint()));
    }

    /// Checks that `public` (`name:key`) signed this path.
    pub fn verify(&self, public: &str) -> Result<()> {
        let (name, key) = parse_public_key(public)?;
        let prefix = format!("{name}:");
        let sig = self
            .sigs
            .iter()
            .find_map(|s| s.strip_prefix(&prefix))
            .with_context(|| format!("no signature by {name}"))?;
        let sig: [u8; 64] = unbase64(sig)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("bad signature"))?;
        key.verify(self.fingerprint().as_bytes(), &Signature::from_bytes(&sig))
            .map_err(|_| anyhow::anyhow!("signature by {name} doesn't match"))
    }

    /// A narinfo whose NAR lives at `url` (relative to the cache), uncompressed.
    pub fn narinfo(&self, url: &str) -> String {
        let mut out = format!(
            "StorePath: {}\nURL: {url}\nCompression: none\nNarHash: sha256:{}\nNarSize: {}\nReferences: {}\n",
            self.store_path,
            nix32(&self.nar_hash),
            self.nar_size,
            self.references
                .iter()
                .map(|r| base_name(r))
                .collect::<Vec<_>>()
                .join(" ")
        );
        if let Some(d) = &self.deriver {
            out.push_str(&format!("Deriver: {}\n", base_name(d)));
        }
        for sig in &self.sigs {
            out.push_str(&format!("Sig: {sig}\n"));
        }
        out
    }

    /// Parses a narinfo; returns the info and the NAR's URL. Only
    /// uncompressed NARs are accepted, so the NAR hash covers the transfer.
    pub fn parse_narinfo(text: &str) -> Result<(Self, String)> {
        let mut info = Self {
            store_path: String::new(),
            nar_hash: [0; 32],
            nar_size: 0,
            references: Vec::new(),
            deriver: None,
            sigs: Vec::new(),
        };
        let (mut url, mut compression, mut have_hash) = (None, None, false);
        for line in text.lines() {
            let Some((key, value)) = line.split_once(": ") else {
                continue;
            };
            match key {
                "StorePath" => info.store_path = value.to_string(),
                "URL" => url = Some(value.to_string()),
                "Compression" => compression = Some(value.to_string()),
                "NarHash" => {
                    info.nar_hash = parse_hash(value)?;
                    have_hash = true;
                }
                "NarSize" => info.nar_size = value.parse().context("bad NarSize")?,
                "References" => {
                    info.references = value.split_whitespace().map(full_path).collect();
                }
                "Deriver" if value != "unknown-deriver" => info.deriver = Some(full_path(value)),
                "Sig" => info.sigs.push(value.to_string()),
                _ => {}
            }
        }
        ensure!(
            info.store_path.starts_with(&format!("{STORE_DIR}/")),
            "narinfo without a store path"
        );
        validate_hash_part(info.hash_part())?;
        ensure!(have_hash, "narinfo without NarHash");
        ensure!(
            compression.as_deref().unwrap_or("bzip2") == "none",
            "only uncompressed NARs are relayed"
        );
        info.references.sort();
        let url = url.context("narinfo without URL")?;
        ensure!(
            !url.contains("..") && !url.starts_with('/') && !url.contains("://"),
            "narinfo URL {url:?} isn't a plain relative path"
        );
        Ok((info, url))
    }
}

/// The node's Nix store: `/nix/store`, or another local store given as
/// a `--store` URL (`/path` or `local?root=/path`).
#[derive(Debug, Clone)]
pub struct LocalStore {
    store: Option<String>,
}

impl LocalStore {
    pub fn new(store: Option<String>) -> Self {
        Self { store }
    }

    /// Where the store's files are on disk.
    fn real_dir(&self) -> PathBuf {
        let root = match self.store.as_deref() {
            Some(s) if s.starts_with('/') => Some(s.to_string()),
            Some(s) => s
                .split_once('?')
                .and_then(|(_, q)| q.split('&').find_map(|kv| kv.strip_prefix("root=")))
                .map(String::from),
            None => None,
        };
        match root {
            Some(root) => Path::new(&root).join(STORE_DIR.trim_start_matches('/')),
            None => PathBuf::from(STORE_DIR),
        }
    }

    fn nix(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new("nix");
        cmd.args(["--extra-experimental-features", "nix-command"]);
        cmd.args(args);
        if let Some(store) = &self.store {
            cmd.args(["--store", store]);
        }
        cmd.kill_on_drop(true);
        cmd
    }

    /// The store path with this hash part, if the store has it.
    pub async fn find(&self, hash_part: &str) -> Option<String> {
        validate_hash_part(hash_part).ok()?;
        let prefix = format!("{hash_part}-");
        let mut entries = tokio::fs::read_dir(self.real_dir()).await.ok()?;
        while let Ok(Some(entry)) = entries.next_entry().await {
            let name = entry.file_name().into_string().ok()?;
            if name.starts_with(&prefix) && !name.ends_with(".lock") {
                return Some(format!("{STORE_DIR}/{name}"));
            }
        }
        None
    }

    pub async fn info(&self, path: &str) -> Result<PathInfo> {
        let out = self
            .nix(&["path-info", "--json", path])
            .stderr(std::process::Stdio::null())
            .output()
            .await
            .context("running nix path-info")?;
        ensure!(out.status.success(), "{path} is not valid in the store");
        let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        parse_path_info(path, &json)
    }

    /// `nix store dump-path`: the path as a NAR on stdout.
    pub fn dump(&self, path: &str) -> Command {
        let mut cmd = self.nix(&["store", "dump-path", path]);
        cmd.stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        cmd
    }
}

/// `nix path-info --json` in either shape: `{path: {...}}` or `[{path, ...}]`.
fn parse_path_info(path: &str, json: &serde_json::Value) -> Result<PathInfo> {
    let entry = match json {
        serde_json::Value::Object(map) => map.get(path).or_else(|| map.values().next()),
        serde_json::Value::Array(items) => items.first(),
        _ => None,
    }
    .filter(|v| !v.is_null())
    .with_context(|| format!("no path info for {path}"))?;
    let hash = entry["narHash"].as_str().context("no narHash")?;
    let names = |v: &serde_json::Value| -> Vec<String> {
        v.as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str()).map(full_path).collect())
            .unwrap_or_default()
    };
    let mut references = names(&entry["references"]);
    references.sort();
    Ok(PathInfo {
        store_path: full_path(entry["path"].as_str().unwrap_or(path)),
        nar_hash: parse_hash(hash)?,
        nar_size: entry["narSize"].as_u64().context("no narSize")?,
        references,
        deriver: entry["deriver"].as_str().map(full_path),
        sigs: entry["signatures"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
    })
}

/// `nix-cache-info` for clients: store dir, and a priority below
/// cache.nixos.org's 40 so the mesh is tried first.
pub fn cache_info() -> String {
    format!("StoreDir: {STORE_DIR}\nWantMassQuery: 1\nPriority: 30\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nix32_matches_nix() {
        // `nix hash convert --hash-algo sha256 --to nix32` of sha256("").
        let empty = crate::mesh::identity::unhex::<32>(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .unwrap();
        assert_eq!(
            nix32(&empty),
            "0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73"
        );
        assert_eq!(unnix32(&nix32(&empty), 32).unwrap(), empty);
        let sri = format!("sha256-{}", base64(&empty));
        assert_eq!(parse_hash(&sri).unwrap(), empty);
        assert_eq!(
            parse_hash("sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73").unwrap(),
            empty
        );
        assert!(unnix32("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", 32).is_err());
    }

    fn info() -> PathInfo {
        PathInfo {
            store_path: "/nix/store/0a0y1r2nhq7gxg00s9hm6h9ncv8qb38f-hello-2.12".into(),
            nar_hash: [7; 32],
            nar_size: 1234,
            references: vec!["/nix/store/0p8b2lqk47fvxm9hc6c8mnln5l8x51q1-glibc".into()],
            deriver: Some("/nix/store/rhhvg7qyf55ijjsl3sjrzaxsvi4b1ckl-hello.drv".into()),
            sigs: vec!["cache.nixos.org-1:abc".into()],
        }
    }

    #[test]
    fn narinfo_round_trip_and_signatures() {
        let dir = std::env::temp_dir().join(format!(
            "catnet-nix-{}",
            crate::mesh::identity::hex(&random::<4>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key = NixKey::load_or_create(&dir.join("k"), "n1").unwrap();
        let again = NixKey::load_or_create(&dir.join("k"), "n1").unwrap();
        assert_eq!(key.public(), again.public());
        assert!(NixKey::load_or_create(&dir.join("k"), "n2").is_err());

        let mut i = info();
        i.sign(&key);
        i.verify(&key.public()).unwrap();
        let text = i.narinfo("nar/0a0y1r2nhq7gxg00s9hm6h9ncv8qb38f.nar");
        let (parsed, url) = PathInfo::parse_narinfo(&text).unwrap();
        assert_eq!(parsed, i);
        assert_eq!(url, "nar/0a0y1r2nhq7gxg00s9hm6h9ncv8qb38f.nar");
        parsed.verify(&key.public()).unwrap();

        // Any change to what was signed breaks the signature.
        let mut tampered = parsed.clone();
        tampered.nar_size += 1;
        assert!(tampered.verify(&key.public()).is_err());
        let other = NixKey::load_or_create(&dir.join("o"), "n1").unwrap();
        assert!(parsed.verify(&other.public()).is_err());

        for bad in [
            text.replace("Compression: none", "Compression: xz"),
            text.replace("URL: nar/", "URL: ../"),
            text.replace("/nix/store/0a0y", "/etc/0a0y"),
        ] {
            assert!(PathInfo::parse_narinfo(&bad).is_err(), "{bad}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn path_info_json_shapes() {
        let path = "/nix/store/0a0y1r2nhq7gxg00s9hm6h9ncv8qb38f-hello-2.12";
        let entry = serde_json::json!({
            "narHash": format!("sha256-{}", base64(&[7; 32])),
            "narSize": 1234,
            "references": ["/nix/store/0p8b2lqk47fvxm9hc6c8mnln5l8x51q1-glibc"],
            "deriver": "/nix/store/rhhvg7qyf55ijjsl3sjrzaxsvi4b1ckl-hello.drv",
            "signatures": ["cache.nixos.org-1:abc"],
        });
        let keyed = serde_json::json!({ path: entry.clone() });
        assert_eq!(parse_path_info(path, &keyed).unwrap(), info());
        let mut item = entry;
        item["path"] = path.into();
        assert_eq!(
            parse_path_info(path, &serde_json::json!([item])).unwrap(),
            info()
        );
    }

    #[test]
    fn store_dirs() {
        assert_eq!(
            LocalStore::new(None).real_dir(),
            PathBuf::from("/nix/store")
        );
        assert_eq!(
            LocalStore::new(Some("/tmp/s".into())).real_dir(),
            PathBuf::from("/tmp/s/nix/store")
        );
        assert_eq!(
            LocalStore::new(Some("local?root=/tmp/s".into())).real_dir(),
            PathBuf::from("/tmp/s/nix/store")
        );
    }
}
