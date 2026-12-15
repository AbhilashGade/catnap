//! Shares: named files, directories and VM images that nodes hand to each
//! other by tag.
//!
//! A node publishes a [`ShareManifest`] in its signed record. The manifest
//! names the content by sha256, so any node that already holds it can serve
//! it and the receiver checks every byte. Nodes whose certificate tags
//! match one of the manifest's selectors (`--to zone=fra`) fetch it on their
//! own; other nodes fetch it only when a VM asks. A manifest with a group
//! is for VMs in that group only: only nodes granted the group receive it,
//! and only their VMs in the group can read it.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::mesh::identity::validate_label;
use crate::store::validate_digest;

/// What a share holds; directories and images travel as tar archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShareKind {
    File,
    Dir,
    /// A root filesystem, unpacked into the receiving node's rootfs directory.
    Image,
}

impl std::fmt::Display for ShareKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::Image => "image",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareManifest {
    pub name: String,
    pub digest: String,
    pub size: u64,
    pub kind: ShareKind,
    /// Tag selectors of the nodes that should fetch it right away.
    #[serde(default)]
    pub to: Vec<String>,
    /// When set, only VMs in this group may read it.
    #[serde(default)]
    pub group: Option<String>,
    /// Seconds since the epoch.
    pub created: u64,
}

/// The most shares one node may publish, and the most blobs it may list as held.
pub const MAX_SHARES: usize = 256;
pub const MAX_HELD: usize = 4096;

/// 1-64 of `A-Z a-z 0-9 . _ -`, not starting with `.`.
pub fn validate_share_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 64
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "share name {name:?} must be 1-64 characters of A-Z, a-z, 0-9, '.', '_' or '-', not starting with '.'"
    );
    Ok(())
}

impl ShareManifest {
    pub fn validate(&self) -> Result<()> {
        validate_share_name(&self.name)?;
        validate_digest(&self.digest)?;
        ensure!(
            self.to.len() <= 16,
            "share {} has too many selectors",
            self.name
        );
        for sel in &self.to {
            Selector::parse(sel)?;
        }
        if let Some(group) = &self.group {
            validate_label("group", group)?;
        }
        Ok(())
    }
}

/// Which nodes a share goes to: `*` for every node, or `key=value` pairs
/// that must all match the node's certificate tags (`zone=fra,gpu=yes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    All,
    Tags(Vec<(String, String)>),
}

impl Selector {
    pub fn parse(text: &str) -> Result<Self> {
        if text == "*" {
            return Ok(Self::All);
        }
        let mut pairs = Vec::new();
        for part in text.split(',') {
            let Some((k, v)) = part.split_once('=') else {
                bail!("selector {text:?}: expected KEY=VALUE[,KEY=VALUE...] or *");
            };
            validate_label("tag", k)?;
            ensure!(
                !v.is_empty() && v.len() <= 64 && !v.contains([',', '=']),
                "selector {text:?}: bad value {v:?}"
            );
            pairs.push((k.to_string(), v.to_string()));
        }
        Ok(Self::Tags(pairs))
    }

    pub fn matches(&self, tags: &BTreeMap<String, String>) -> bool {
        match self {
            Self::All => true,
            Self::Tags(pairs) => pairs.iter().all(|(k, v)| tags.get(k) == Some(v)),
        }
    }
}

/// Whether a node with these tags and granted groups should fetch the share
/// as soon as it hears of it.
pub fn wanted_by(
    share: &ShareManifest,
    tags: &BTreeMap<String, String>,
    groups: &[String],
) -> bool {
    if share.group.as_ref().is_some_and(|g| !groups.contains(g)) {
        return false;
    }
    share
        .to
        .iter()
        .filter_map(|s| Selector::parse(s).ok())
        .any(|s| s.matches(tags))
}

/// Whether a node granted `groups` may receive the share at all.
pub fn visible_to_node(share: &ShareManifest, groups: &[String]) -> bool {
    share.group.as_ref().is_none_or(|g| groups.contains(g))
}

/// Whether a VM in `groups` may read the share.
pub fn visible_to_vm(share: &ShareManifest, groups: &[String]) -> bool {
    share.group.as_ref().is_none_or(|g| groups.contains(g))
}

/// Writes `dir` as a tar archive to `out` (symlinks kept as links, owners
/// and modes preserved).
pub fn pack_dir(dir: &Path, out: &Path) -> Result<()> {
    ensure!(dir.is_dir(), "{} is not a directory", dir.display());
    let file = std::fs::File::create(out)?;
    let mut builder = tar::Builder::new(std::io::BufWriter::new(file));
    builder.follow_symlinks(false);
    builder.mode(tar::HeaderMode::Complete);
    builder
        .append_dir_all(".", dir)
        .with_context(|| format!("archiving {}", dir.display()))?;
    builder.into_inner()?.into_inner()?.sync_all()?;
    Ok(())
}

/// Unpacks a tar archive into `dest`, which must not exist yet. Unpacks
/// next to it first and renames, so a half-unpacked tree never shows up
/// under the final name. Entries can't escape `dest`.
pub fn unpack(archive: &Path, dest: &Path) -> Result<()> {
    ensure!(!dest.exists(), "{} already exists", dest.display());
    let parent = dest.parent().context("destination has no parent")?;
    std::fs::create_dir_all(parent)?;
    let staging = parent.join(format!(
        ".{}.partial",
        dest.file_name().and_then(|n| n.to_str()).unwrap_or("share")
    ));
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir(&staging)?;
    let result = (|| {
        let mut ar = tar::Archive::new(std::io::BufReader::new(std::fs::File::open(archive)?));
        ar.set_preserve_permissions(true);
        ar.set_preserve_ownerships(is_root());
        ar.set_overwrite(false);
        for entry in ar.entries()? {
            let mut entry = entry?;
            // unpack_in refuses paths with `..` and anything that would
            // land outside the directory through a symlink.
            if !entry.unpack_in(&staging)? {
                bail!("archive entry {:?} points outside the share", entry.path()?);
            }
        }
        std::fs::rename(&staging, dest)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    result
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn manifest(to: &[&str], group: Option<&str>) -> ShareManifest {
        ShareManifest {
            name: "model.bin".into(),
            digest: "a".repeat(64),
            size: 1,
            kind: ShareKind::File,
            to: to.iter().map(|s| s.to_string()).collect(),
            group: group.map(String::from),
            created: 0,
        }
    }

    #[test]
    fn selectors() {
        let t = tags(&[("zone", "fra"), ("gpu", "yes")]);
        assert!(Selector::parse("*").unwrap().matches(&t));
        assert!(Selector::parse("zone=fra").unwrap().matches(&t));
        assert!(Selector::parse("zone=fra,gpu=yes").unwrap().matches(&t));
        assert!(!Selector::parse("zone=fra,gpu=no").unwrap().matches(&t));
        assert!(!Selector::parse("zone=ams").unwrap().matches(&t));
        for bad in ["", "zone", "Zone=x", "zone=", "a=b,"] {
            assert!(Selector::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn who_gets_what() {
        let fra = tags(&[("zone", "fra")]);
        assert!(wanted_by(&manifest(&["zone=fra"], None), &fra, &[]));
        assert!(!wanted_by(&manifest(&["zone=ams"], None), &fra, &[]));
        assert!(!wanted_by(&manifest(&[], None), &fra, &[]));
        // A group share only goes to nodes granted the group.
        let g = manifest(&["*"], Some("app"));
        assert!(!wanted_by(&g, &fra, &[]));
        assert!(wanted_by(&g, &fra, &["app".into()]));
        assert!(!visible_to_vm(&g, &["web".into()]));
        assert!(visible_to_vm(&manifest(&[], None), &[]));
    }

    #[test]
    fn names_and_manifests() {
        assert!(validate_share_name("model-v2.bin").is_ok());
        for bad in ["", ".hidden", "a/b", "a b", &"x".repeat(65)] {
            assert!(validate_share_name(bad).is_err(), "{bad}");
        }
        assert!(manifest(&["zone=fra"], Some("app")).validate().is_ok());
        let mut m = manifest(&["nope"], None);
        assert!(m.validate().is_err());
        m.to.clear();
        m.digest = "../x".into();
        assert!(m.validate().is_err());
    }

    #[test]
    fn pack_and_unpack_round_trip() {
        let base = std::env::temp_dir().join(format!(
            "catnet-share-{}",
            crate::mesh::identity::hex(&crate::mesh::identity::random::<4>())
        ));
        let src = base.join("src");
        std::fs::create_dir_all(src.join("etc")).unwrap();
        std::fs::write(src.join("etc/os-release"), "ID=test\n").unwrap();
        std::os::unix::fs::symlink("/etc/os-release", src.join("link")).unwrap();
        let archive = base.join("a.tar");
        pack_dir(&src, &archive).unwrap();
        let dest = base.join("out/img");
        unpack(&archive, &dest).unwrap();
        assert_eq!(
            std::fs::read_to_string(dest.join("etc/os-release")).unwrap(),
            "ID=test\n"
        );
        assert_eq!(
            std::fs::read_link(dest.join("link")).unwrap(),
            Path::new("/etc/os-release")
        );
        assert!(
            unpack(&archive, &dest).is_err(),
            "won't unpack over an existing tree"
        );

        // An archive with a path that climbs out is refused.
        let evil = base.join("evil.tar");
        {
            let mut b = tar::Builder::new(std::fs::File::create(&evil).unwrap());
            let mut h = tar::Header::new_gnu();
            h.set_size(1);
            h.set_mode(0o644);
            h.as_gnu_mut().unwrap().name[..9].copy_from_slice(b"../escape");
            h.set_cksum();
            b.append(&h, &b"x"[..]).unwrap();
            b.finish().unwrap();
        }
        assert!(unpack(&evil, &base.join("out/evil")).is_err());
        assert!(!base.join("out/escape").exists());
        assert!(!base.join("out/evil").exists());
        let _ = std::fs::remove_dir_all(base);
    }
}
