//! Just enough HTTP/1.1 for the file services: one request per connection,
//! `Content-Length` bodies, no chunking. Nix's and curl's clients both
//! cope with `Connection: close`.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWriteExt as _, BufReader,
};
use tokio::net::TcpStream;

const MAX_HEAD: usize = 16 * 1024;

pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub content_length: Option<u64>,
    pub peer: SocketAddr,
    stream: BufReader<TcpStream>,
}

/// Reads one header line, failing on lines past the limit.
async fn read_line(stream: &mut BufReader<TcpStream>, used: &mut usize) -> Result<String> {
    let mut line = Vec::new();
    let n = (&mut *stream)
        .take((MAX_HEAD - *used) as u64 + 1)
        .read_until(b'\n', &mut line)
        .await?;
    *used += n;
    ensure!(*used <= MAX_HEAD, "request head too large");
    ensure!(n > 0, "connection closed");
    Ok(String::from_utf8(line)
        .context("request head isn't UTF-8")?
        .trim_end_matches(['\r', '\n'])
        .to_string())
}

/// Reads a request's head; the body stays in the stream.
pub async fn read_request(stream: TcpStream) -> Result<Request> {
    let peer = stream.peer_addr()?;
    let mut stream = BufReader::new(stream);
    let mut used = 0;
    let line = read_line(&mut stream, &mut used).await?;
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(_version)) = (parts.next(), parts.next(), parts.next())
    else {
        bail!("bad request line");
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut content_length = None;
    loop {
        let header = read_line(&mut stream, &mut used).await?;
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = Some(value.trim().parse().context("bad Content-Length")?);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                bail!("chunked bodies aren't supported");
            }
        }
    }
    Ok(Request {
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        content_length,
        peer,
        stream,
    })
}

/// `key=value` from a query string (no percent-decoding: values are labels).
pub fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find_map(|(k, v)| (k == key).then_some(v))
}

impl Request {
    /// The request body, limited to its Content-Length.
    pub fn body(&mut self) -> impl AsyncRead + Unpin + '_ {
        let len = self.content_length.unwrap_or(0);
        (&mut self.stream).take(len)
    }

    async fn head(&mut self, status: u16, length: u64, content_type: &str) -> Result<()> {
        let reason = match status {
            200 => "OK",
            201 => "Created",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            413 => "Payload Too Large",
            502 => "Bad Gateway",
            _ => "Error",
        };
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {length}\r\nContent-Type: {content_type}\r\nConnection: close\r\n\r\n"
        );
        self.stream.get_mut().write_all(head.as_bytes()).await?;
        Ok(())
    }

    pub async fn respond(mut self, status: u16, body: &str) -> Result<()> {
        self.head(status, body.len() as u64, "text/plain").await?;
        if self.method != "HEAD" {
            self.stream.get_mut().write_all(body.as_bytes()).await?;
        }
        self.stream.get_mut().shutdown().await?;
        Ok(())
    }

    /// Sends `length` bytes from `body`; fails if it ends early.
    pub async fn respond_stream(
        mut self,
        length: u64,
        content_type: &str,
        body: impl AsyncRead + Unpin,
    ) -> Result<()> {
        self.head(200, length, content_type).await?;
        if self.method != "HEAD" {
            let sent = tokio::io::copy(&mut body.take(length), self.stream.get_mut()).await?;
            ensure!(sent == length, "body ended after {sent} of {length} bytes");
        }
        self.stream.get_mut().shutdown().await?;
        Ok(())
    }
}

pub struct Response {
    pub status: u16,
    pub length: Option<u64>,
    body: BufReader<TcpStream>,
}

impl Response {
    /// The body, limited to its Content-Length when there is one.
    pub fn body(self) -> impl AsyncRead + Unpin {
        let limit = self.length.unwrap_or(u64::MAX);
        self.body.take(limit)
    }

    pub async fn text(self, limit: u64) -> Result<String> {
        if let Some(len) = self.length {
            ensure!(len <= limit, "response too large");
        }
        let mut out = String::new();
        self.body().take(limit).read_to_string(&mut out).await?;
        Ok(out)
    }
}

/// `GET path` from `addr`; returns once the response head has arrived.
pub async fn get(addr: SocketAddr, path: &str, timeout: Duration) -> Result<Response> {
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(addr).await?;
        stream
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        let mut stream = BufReader::new(stream);
        let mut used = 0;
        let status_line = read_line(&mut stream, &mut used).await?;
        let status = status_line
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .context("bad status line")?;
        let mut length = None;
        loop {
            let header = read_line(&mut stream, &mut used).await?;
            if header.is_empty() {
                break;
            }
            if let Some((name, value)) = header.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = Some(value.trim().parse().context("bad Content-Length")?);
                }
            }
        }
        Ok(Response {
            status,
            length,
            body: stream,
        })
    })
    .await
    .context("timed out")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let req = read_request(s).await.unwrap();
            assert_eq!(req.method, "GET");
            assert_eq!(req.path, "/blob/x");
            assert_eq!(query_param(&req.query, "group"), Some("app"));
            req.respond_stream(5, "application/octet-stream", &b"hello world"[..])
                .await
                .unwrap();
        });
        let resp = get(addr, "/blob/x?group=app", Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.length, Some(5));
        assert_eq!(resp.text(100).await.unwrap(), "hello");
    }

    #[tokio::test]
    async fn oversized_head_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            read_request(s).await.map(|_| ())
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        let big = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
        let _ = c.write_all(big.as_bytes()).await;
        assert!(server.await.unwrap().is_err());
    }
}
