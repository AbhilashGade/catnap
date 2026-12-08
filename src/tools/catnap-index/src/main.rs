use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use catnap_index::index::Index;
use catnap_index::plan::Query;
use catnap_index::server;
use catnap_index::watch::{self, Options, Watcher};
use clap::{Parser, Subcommand};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Parser)]
#[command(
    name = "catnap-index",
    about = "Search live text and spreadsheet directories"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Index ROOT and keep it current while serving searches on a Unix socket.
    Serve {
        root: PathBuf,
        #[arg(long)]
        socket: PathBuf,
        #[arg(long, default_value_t = 30)]
        debounce_ms: u64,
        #[arg(long)]
        threads: Option<usize>,
    },
    /// Search a running index.
    Search {
        #[arg(long)]
        socket: PathBuf,
        #[arg(short = 'F')]
        fixed: bool,
        #[arg(long)]
        path: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
        pattern: String,
    },
    /// Print index statistics.
    Stats {
        #[arg(long)]
        socket: PathBuf,
    },
    /// Reconcile the index with the filesystem.
    Rescan {
        #[arg(long)]
        socket: PathBuf,
    },
    /// Build an ephemeral index, run one search, and exit.
    Once {
        root: PathBuf,
        #[arg(short = 'F')]
        fixed: bool,
        #[arg(long)]
        path: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        pattern: String,
    },
}

#[derive(Serialize)]
struct SearchRequest<'a> {
    op: &'static str,
    q: &'a str,
    fixed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
    limit: usize,
}

fn request(socket: &Path, value: &impl Serialize) -> Result<Value> {
    let mut stream =
        UnixStream::connect(socket).with_context(|| format!("connect to {}", socket.display()))?;
    stream
        .write_all(serde_json::to_string(value)?.as_bytes())
        .context("write request")?;
    stream.write_all(b"\n").context("finish request")?;
    stream.shutdown(std::net::Shutdown::Write).ok();
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .context("read response")?;
    let reply: Value = serde_json::from_str(&line).context("decode response")?;
    if reply.get("status").and_then(Value::as_str) == Some("error") {
        bail!(
            "{}",
            reply
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("index server error")
        );
    }
    Ok(reply)
}

fn print_hits(reply: &Value) {
    let Some(hits) = reply.get("hits").and_then(Value::as_array) else {
        return;
    };
    for hit in hits {
        println!(
            "{}:{}:{}",
            hit.get("path").and_then(Value::as_str).unwrap_or(""),
            hit.get("at").and_then(Value::as_str).unwrap_or(""),
            hit.get("text").and_then(Value::as_str).unwrap_or("")
        );
    }
    if reply.get("truncated").and_then(Value::as_bool) == Some(true) {
        eprintln!("results truncated");
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve {
            root,
            socket,
            debounce_ms,
            threads,
        } => {
            if !root.is_dir() {
                bail!("{} is not a directory", root.display());
            }
            if socket.exists() {
                if UnixStream::connect(&socket).is_ok() {
                    bail!("{} is already serving an index", socket.display());
                }
                fs::remove_file(&socket)
                    .with_context(|| format!("remove stale socket {}", socket.display()))?;
            }
            if threads == Some(0) {
                bail!("--threads must be at least 1");
            }
            if let Some(parent) = socket.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)
                    .with_context(|| format!("create {}", parent.display()))?;
            }
            let listener = UnixListener::bind(&socket)
                .with_context(|| format!("bind {}", socket.display()))?;
            let index = Index::new();
            let options = Options {
                debounce: Duration::from_millis(debounce_ms),
                threads: threads.unwrap_or_else(|| {
                    std::thread::available_parallelism()
                        .map(usize::from)
                        .unwrap_or(1)
                }),
            };
            let watcher = Watcher::start(root, index.clone(), options)?;
            server::serve(listener, index, watcher)
        }
        Command::Search {
            socket,
            fixed,
            path,
            limit,
            json: as_json,
            pattern,
        } => {
            let reply = request(
                &socket,
                &SearchRequest {
                    op: "search",
                    q: &pattern,
                    fixed,
                    path: path.as_deref(),
                    limit,
                },
            )?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&reply)?);
            } else {
                print_hits(&reply);
            }
            Ok(())
        }
        Command::Stats { socket } => {
            let reply = request(&socket, &json!({"op":"stats"}))?;
            println!("{}", serde_json::to_string_pretty(&reply)?);
            Ok(())
        }
        Command::Rescan { socket } => {
            let reply = request(&socket, &json!({"op":"rescan"}))?;
            println!("{}", serde_json::to_string_pretty(&reply)?);
            Ok(())
        }
        Command::Once {
            root,
            fixed,
            path,
            limit,
            pattern,
        } => {
            let index = Index::new();
            let threads = std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(1);
            index.set_bulk(true);
            watch::rescan(&root, &index, threads)?;
            index.set_bulk(false);
            index.compact();
            let query = Query::new(&pattern, fixed, path.as_deref(), limit)?;
            let reply = index.search(&query);
            print_hits(&serde_json::to_value(reply)?);
            Ok(())
        }
    }
}
