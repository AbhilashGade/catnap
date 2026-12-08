use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::watch::Watcher;
use crate::{Index, Query};

const DEFAULT_LIMIT: usize = 50;

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum Request {
    Search {
        q: String,
        #[serde(default)]
        fixed: bool,
        #[serde(default)]
        path: Option<String>,
        #[serde(default = "default_limit")]
        limit: usize,
    },
    Stats,
    Rescan,
}

fn default_limit() -> usize {
    DEFAULT_LIMIT
}

/// Serve one JSON request and one JSON reply per Unix-stream connection.
///
/// Searches run independently on connection threads. Rescans are serialized by
/// the watcher worker and this call waits for their completion before replying.
pub fn serve(listener: UnixListener, index: Index, watcher: Watcher) -> Result<()> {
    loop {
        let (stream, _) = match listener.accept() {
            Ok(connection) => connection,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error).context("accept index socket connection"),
        };
        let index = index.clone();
        let watcher = watcher.clone();
        if let Err(error) = thread::Builder::new()
            .name("catnap-index-client".into())
            .spawn(move || handle_connection(stream, index, watcher))
        {
            eprintln!("catnap-index: spawn connection thread: {error}");
        }
    }
}

fn handle_connection(stream: UnixStream, index: Index, watcher: Watcher) {
    let reply = match request(&stream, &index, &watcher) {
        Ok(reply) => reply,
        Err(error) => json!({
            "status": "error",
            "message": format!("{error:#}"),
        }),
    };

    let mut stream = stream;
    let write = (|| -> Result<()> {
        serde_json::to_writer(&mut stream, &reply).context("encode response")?;
        stream.write_all(b"\n").context("finish response")?;
        stream.flush().context("flush response")?;
        Ok(())
    })();
    if let Err(error) = write {
        eprintln!("catnap-index: write client response: {error:#}");
    }
}

fn request(stream: &UnixStream, index: &Index, watcher: &Watcher) -> Result<Value> {
    let mut line = String::new();
    let read = BufReader::new(stream)
        .read_line(&mut line)
        .context("read request")?;
    if read == 0 {
        anyhow::bail!("empty request");
    }

    let request: Request = serde_json::from_str(line.trim_end()).context("decode JSON request")?;
    match request {
        Request::Search {
            q,
            fixed,
            path,
            limit,
        } => {
            let query = Query::new(&q, fixed, path.as_deref(), limit).context("build query")?;
            flat_ok(index.search(&query))
        }
        Request::Stats => flat_ok(index.stats()),
        Request::Rescan => {
            watcher.rescan().context("rescan index")?;
            Ok(json!({"status": "ok"}))
        }
    }
}

fn flat_ok(value: impl Serialize) -> Result<Value> {
    match serde_json::to_value(value).context("encode result")? {
        Value::Object(mut object) => {
            object.insert("status".into(), Value::String("ok".into()));
            Ok(Value::Object(object))
        }
        value => Ok(json!({"status": "ok", "result": value})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_defaults_match_the_protocol() {
        let request: Request = serde_json::from_str(r#"{"op":"search","q":"invoice"}"#).unwrap();
        match request {
            Request::Search {
                q,
                fixed,
                path,
                limit,
            } => {
                assert_eq!(q, "invoice");
                assert!(!fixed);
                assert!(path.is_none());
                assert_eq!(limit, DEFAULT_LIMIT);
            }
            _ => panic!("wrong request variant"),
        }
    }

    #[test]
    fn unknown_operations_are_errors_not_panics() {
        assert!(serde_json::from_str::<Request>(r#"{"op":"unknown"}"#).is_err());
        assert!(serde_json::from_str::<Request>("not json").is_err());
    }
}
