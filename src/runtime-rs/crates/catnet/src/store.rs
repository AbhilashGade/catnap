//! Content-addressed blob store: `blobs/<sha256 hex>`.
//!
//! Everything goes in through [`Store::ingest`], which hashes while it
//! writes to a temporary file and only renames it into place once the hash
//! (and, for downloads, the expected hash and size) check out. A blob's
//! name is therefore always its content's hash.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};

use crate::mesh::identity::{hex, random};

pub struct Store {
    dir: PathBuf,
}

/// A sha256 digest in lowercase hex.
pub fn validate_digest(digest: &str) -> Result<()> {
    ensure!(
        digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{digest:?} is not a sha256 digest"
    );
    Ok(())
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        for sub in ["blobs", "tmp"] {
            std::fs::create_dir_all(dir.join(sub))
                .with_context(|| format!("creating {}", dir.join(sub).display()))?;
        }
        // Interrupted transfers.
        if let Ok(entries) = std::fs::read_dir(dir.join("tmp")) {
            for entry in entries.flatten() {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    pub fn path(&self, digest: &str) -> PathBuf {
        self.dir.join("blobs").join(digest)
    }

    pub fn has(&self, digest: &str) -> bool {
        validate_digest(digest).is_ok() && self.path(digest).is_file()
    }

    /// A fresh path for temporary files that may end up in the store.
    pub fn temp_path(&self) -> PathBuf {
        self.dir.join("tmp").join(hex(&random::<8>()))
    }

    /// Copies `reader` into the store, up to `limit` bytes. With `expect`,
    /// the content must have exactly that digest and size.
    pub async fn ingest(
        &self,
        mut reader: impl AsyncRead + Unpin,
        limit: u64,
        expect: Option<(&str, u64)>,
    ) -> Result<(String, u64)> {
        if let Some((digest, size)) = expect {
            validate_digest(digest)?;
            ensure!(size <= limit, "{size} bytes is over the limit of {limit}");
        }
        let tmp = self.temp_path();
        let result = async {
            let mut file = tokio::fs::File::create(&tmp).await?;
            let mut hasher = Sha256::new();
            let mut total = 0_u64;
            let mut buf = vec![0_u8; 256 * 1024];
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                if total > limit {
                    bail!("more than {limit} bytes");
                }
                hasher.update(&buf[..n]);
                file.write_all(&buf[..n]).await?;
            }
            file.sync_all().await?;
            let digest = hex(&hasher.finalize());
            if let Some((want, size)) = expect {
                ensure!(total == size, "got {total} bytes, expected {size}");
                ensure!(digest == want, "content hash {digest} doesn't match {want}");
            }
            tokio::fs::rename(&tmp, self.path(&digest)).await?;
            Ok((digest, total))
        }
        .await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(&tmp).await;
        }
        result
    }

    /// Moves a file already written under [`Store::temp_path`] into the store.
    pub async fn ingest_file(&self, path: &Path, limit: u64) -> Result<(String, u64)> {
        let file = tokio::fs::File::open(path).await?;
        let result = self.ingest(file, limit, None).await;
        let _ = tokio::fs::remove_file(path).await;
        result
    }

    pub fn remove(&self, digest: &str) {
        if validate_digest(digest).is_ok() {
            let _ = std::fs::remove_file(self.path(digest));
        }
    }

    pub fn digests(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(self.dir.join("blobs")) else {
            return Vec::new();
        };
        let mut out: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| validate_digest(n).is_ok())
            .collect();
        out.sort();
        out
    }

    /// Bytes held.
    pub fn usage(&self) -> u64 {
        self.digests()
            .iter()
            .filter_map(|d| std::fs::metadata(self.path(d)).ok())
            .map(|m| m.len())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ingest_hashes_and_checks_expectations() {
        let dir = std::env::temp_dir().join(format!("catnet-store-{}", hex(&random::<4>())));
        let store = Store::open(&dir).unwrap();
        let (digest, size) = store.ingest(&b"hello"[..], 100, None).await.unwrap();
        assert_eq!(
            digest,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert_eq!(size, 5);
        assert!(store.has(&digest));
        assert_eq!(store.digests(), vec![digest.clone()]);
        // Wrong content for the expected digest leaves nothing behind.
        let err = store
            .ingest(&b"hellO"[..], 100, Some((&digest, 5)))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("doesn't match"), "{err}");
        assert!(store.ingest(&b"toolong"[..], 3, None).await.is_err());
        assert_eq!(std::fs::read_dir(dir.join("tmp")).unwrap().count(), 0);
        store.remove(&digest);
        assert!(!store.has(&digest));
        assert!(!store.has("../etc/passwd"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
