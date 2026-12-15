//! `nap share` and `nap image`: files, directories and images handed
//! between nodes (and their VMs) by tag.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use catnap_types::{Paths, Request, Response};
use clap::{Args, Subcommand};

#[derive(Subcommand)]
pub enum ShareCmd {
    /// Publish a file or directory. Nodes whose tags match --to fetch it at
    /// once; any node can fetch it on demand
    Put(PutArgs),
    /// List shares this node knows of
    Ls,
    /// Copy a share here, fetching it from a peer if needed
    Get {
        /// NAME, or NODE/NAME when several nodes publish that name
        share: String,
        /// Destination: a file, or a new directory for directory shares
        dest: PathBuf,
    },
    /// Stop publishing a share
    Rm { name: String },
}

#[derive(Args)]
pub struct PutArgs {
    /// File or directory to publish
    path: PathBuf,
    /// Share name (default: the file or directory name)
    #[arg(long)]
    name: Option<String>,
    /// Nodes that fetch it right away: KEY=VALUE[,KEY=VALUE] matched
    /// against node tags, or * for all (repeatable)
    #[arg(long = "to", value_name = "SELECTOR")]
    to: Vec<String>,
    /// Only VMs in this group (on any node) may read it
    #[arg(long)]
    group: Option<String>,
}

#[derive(Subcommand)]
pub enum ImageCmd {
    /// Send a root filesystem from ~/.catnap/rootfs/NAME to other nodes,
    /// which unpack it into their own rootfs directory
    Push {
        name: String,
        /// Nodes that receive it: KEY=VALUE[,KEY=VALUE] or * (repeatable)
        #[arg(long = "to", value_name = "SELECTOR", required = true)]
        to: Vec<String>,
    },
}

fn absolute(path: &Path) -> Result<PathBuf> {
    Ok(if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    })
}

pub fn share(paths: &Paths, cmd: ShareCmd) -> Result<()> {
    match cmd {
        ShareCmd::Put(a) => {
            let path = absolute(&a.path)?
                .canonicalize()
                .with_context(|| format!("reading {}", a.path.display()))?;
            let name = match a.name {
                Some(n) => n,
                None => path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .context("name the share with --name")?
                    .to_string(),
            };
            ok(crate::request(
                paths,
                &Request::SharePut {
                    name: name.clone(),
                    path,
                    image: false,
                    to: a.to,
                    group: a.group,
                },
            )?)?;
            println!("published {name}");
        }
        ShareCmd::Ls => {
            let Response::Shares { shares } = crate::request(paths, &Request::ShareList)? else {
                bail!("unexpected response from napd");
            };
            println!(
                "{:<36} {:<6} {:>10} {:<12} {:<20} {:<10} HERE",
                "SHARE", "KIND", "SIZE", "DIGEST", "TO", "GROUP"
            );
            for s in shares {
                let to = if s.to.is_empty() {
                    "-".to_string()
                } else {
                    s.to.join(" ")
                };
                println!(
                    "{:<36} {:<6} {:>10} {:<12} {:<20} {:<10} {}",
                    format!("{}/{}", s.publisher, s.name),
                    s.kind,
                    human(s.size),
                    &s.digest[..12],
                    to,
                    s.group.as_deref().unwrap_or("-"),
                    if s.here { "yes" } else { "no" }
                );
            }
        }
        ShareCmd::Get { share, dest } => {
            let dest = absolute(&dest)?;
            ok(crate::request(
                paths,
                &Request::ShareGet {
                    spec: share,
                    dest: dest.clone(),
                },
            )?)?;
            println!("{}", dest.display());
        }
        ShareCmd::Rm { name } => ok(crate::request(paths, &Request::ShareRemove { name })?)?,
    }
    Ok(())
}

pub fn image(paths: &Paths, cmd: ImageCmd) -> Result<()> {
    let ImageCmd::Push { name, to } = cmd;
    let path = paths.root().join("rootfs").join(&name);
    if !path.is_dir() {
        bail!("no image at {}", path.display());
    }
    ok(crate::request(
        paths,
        &Request::SharePut {
            name: name.clone(),
            path,
            image: true,
            to,
            group: None,
        },
    )?)?;
    println!("published image {name}");
    Ok(())
}

fn ok(response: Response) -> Result<()> {
    match response {
        Response::Ok => Ok(()),
        Response::Error { message } => bail!("{message}"),
        _ => bail!("unexpected response from napd"),
    }
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "K", "M", "G"];
    let mut value = bytes as f64;
    for unit in UNITS {
        if value < 1024.0 || unit == "G" {
            return if unit == "B" {
                format!("{bytes}B")
            } else {
                format!("{value:.1}{unit}")
            };
        }
        value /= 1024.0;
    }
    unreachable!()
}
