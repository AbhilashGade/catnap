//! `nap mount` / `nap unmount`: attach a host folder to a running microVM.
//!
//! libkrun can't hot-plug virtio-fs, so the shim shares `vms/<name>/mnt` at boot
//! (tag `catnap-mnt`). `nap mount` clones the source into that staging directory
//! with clonefile(2) (copy-on-write, point in time), then asks the guest agent to
//! bind-mount it at the target. A source already inside the staging directory
//! (for example an S3 FUSE mount) is used as-is and stays live.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use catnap_types::Paths;

#[derive(clap::Args)]
pub struct MountArgs {
    /// Name of a running microVM
    pub name: String,
    /// Host directory to attach
    pub source: PathBuf,
    /// Absolute path inside the guest
    pub target: String,
    /// Treat SOURCE as an rclone remote (e.g. `:s3,env_auth=true:bucket`) and mount it
    /// live. RCLONE_* and AWS_* variables from this shell are passed to the guest in memory.
    #[arg(long)]
    pub remote: bool,
    /// Cache listings, attributes and file contents in the guest for TTL (default 1h,
    /// e.g. --cache=10m). Remote changes show up after TTL or `nap refresh`.
    #[arg(long, value_name = "TTL", num_args = 0..=1, require_equals = true, default_missing_value = "1h", requires = "remote")]
    pub cache: Option<String>,
    /// With --cache: read every file once while mounting, so the first read is warm
    #[arg(long, requires = "cache")]
    pub warm: bool,
    /// Mount read-only in the guest
    #[arg(long)]
    pub read_only: bool,
}

#[derive(clap::Args)]
pub struct UnmountArgs {
    pub name: String,
    /// Absolute path inside the guest
    pub target: String,
    /// The target was mounted with `nap mount --remote`
    #[arg(long)]
    pub remote: bool,
}

#[derive(clap::Args)]
pub struct RefreshArgs {
    pub name: String,
    /// Guest path of a remote mounted with --cache
    pub target: String,
    /// Read every file again after refreshing
    #[arg(long)]
    pub warm: bool,
}

pub fn refresh(paths: &Paths, args: RefreshArgs) -> Result<()> {
    let req = serde_json::json!({"op": "remote_refresh", "target": args.target, "warm": args.warm});
    agent(paths, &args.name, req)
}

/// Staging entry name for a guest target: `/work/src` becomes `work_src`.
fn slot(target: &str) -> Result<String> {
    if !target.starts_with('/') || target.contains("..") {
        bail!("target {target:?} must be an absolute guest path without '..'");
    }
    let s: String = target
        .trim_matches('/')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() {
        bail!("cannot mount over /");
    }
    Ok(s)
}

/// Staging entries for a target are `<slot>.<nanos>`. Each mount gets a fresh name
/// because the guest's virtio-fs cache can resolve a reused name to the deleted
/// directory of the previous mount. `slot` never contains '.', so prefixes don't collide.
fn entries(staging: &Path, slot: &str) -> Result<Vec<PathBuf>> {
    let prefix = format!("{slot}.");
    let mut out = Vec::new();
    for entry in fs::read_dir(staging)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with(&prefix))
        {
            out.push(entry.path());
        }
    }
    Ok(out)
}

fn agent(paths: &Paths, name: &str, req: serde_json::Value) -> Result<()> {
    catnap_types::validate_name(name).map_err(anyhow::Error::msg)?;
    let socket = paths.vm_dir(name).join("agent.sock");
    let mut stream = UnixStream::connect(&socket)
        .with_context(|| format!("cannot reach the guest agent of {name} (is it running?)"))?;
    writeln!(stream, "{req}")?;
    let mut line = String::new();
    BufReader::new(&stream).read_line(&mut line)?;
    let reply: serde_json::Value = serde_json::from_str(&line).context("parsing agent reply")?;
    if reply["status"] != "ok" {
        bail!(
            "{}",
            reply["message"]
                .as_str()
                .unwrap_or("agent refused the request")
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn clone_tree(src: &Path, dst: &Path) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let s = CString::new(src.as_os_str().as_bytes())?;
    let d = CString::new(dst.as_os_str().as_bytes())?;
    // SAFETY: valid C strings that outlive the call.
    if unsafe { libc::clonefile(s.as_ptr(), d.as_ptr(), 0) } < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("cloning {} into staging", src.display()));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn clone_tree(src: &Path, dst: &Path) -> Result<()> {
    let ok = std::process::Command::new("cp")
        .args(["-a", "--reflink=auto"])
        .arg(src)
        .arg(dst)
        .status()?
        .success();
    anyhow::ensure!(ok, "copying {} into staging failed", src.display());
    Ok(())
}

pub fn mount(paths: &Paths, args: MountArgs) -> Result<()> {
    if args.remote {
        let env: Vec<String> = std::env::vars()
            .filter(|(k, _)| k.starts_with("RCLONE_") || k.starts_with("AWS_"))
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let req = serde_json::json!({
            "op": "remote_mount",
            "remote": args.source.to_string_lossy(),
            "target": args.target,
            "read_only": args.read_only,
            "env": env,
            "cache": args.cache,
            "warm": args.warm,
        });
        return agent(paths, &args.name, req);
    }
    let staging = fs::canonicalize(paths.vm_dir(&args.name).join("mnt"))
        .with_context(|| format!("{} has no staging directory (restart it once)", args.name))?;
    let source = fs::canonicalize(&args.source)
        .with_context(|| format!("source {}", args.source.display()))?;
    let mut cloned = None;
    let rel = if let Ok(inside) = source.strip_prefix(&staging) {
        inside.to_string_lossy().into_owned()
    } else {
        let s = slot(&args.target)?;
        if !entries(&staging, &s)?.is_empty() {
            bail!("{} is already mounted in {}", args.target, args.name);
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let name = format!("{s}.{nanos}");
        let dst = staging.join(&name);
        clone_tree(&source, &dst)?;
        cloned = Some(dst);
        name
    };
    let req = serde_json::json!({"op": "mount", "source": rel, "target": args.target, "read_only": args.read_only});
    if let Err(err) = agent(paths, &args.name, req) {
        if let Some(dst) = cloned {
            let _ = fs::remove_dir_all(dst);
        }
        return Err(err);
    }
    Ok(())
}

pub fn unmount(paths: &Paths, args: UnmountArgs) -> Result<()> {
    if args.remote {
        let req = serde_json::json!({"op": "remote_unmount", "target": args.target});
        return agent(paths, &args.name, req);
    }
    let s = slot(&args.target)?;
    agent(
        paths,
        &args.name,
        serde_json::json!({"op": "unmount", "target": args.target}),
    )?;
    let staging = paths.vm_dir(&args.name).join("mnt");
    if staging.is_dir() {
        for clone in entries(&staging, &s)? {
            fs::remove_dir_all(&clone).with_context(|| format!("removing {}", clone.display()))?;
        }
    }
    Ok(())
}
