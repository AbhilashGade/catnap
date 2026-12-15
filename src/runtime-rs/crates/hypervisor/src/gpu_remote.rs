//! Host side of GPU remoting (`--gpu-remote`): forwards the guest's
//! SCUDA connections to a SCUDA server.
//!
//! In the guest, catnap-agent listens on `127.0.0.1:14833` and relays each
//! connection to host vsock port [`crate::GPU_REMOTE_PORT`]. Firecracker and
//! Cloud Hypervisor turn those into connections on a host Unix socket, which
//! this module accepts and forwards over TCP to the SCUDA server. The threads
//! live as long as the shim, which is as long as the VM.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::thread;

use crate::Result;
use crate::process::backend_error;

/// Listens on `socket` and forwards every connection to `target` (`HOST:PORT`).
pub(crate) fn forward(backend: &'static str, socket: &Path, target: &str) -> Result<()> {
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket).map_err(|err| {
        backend_error(
            backend,
            format!(
                "listening for GPU remoting on {} failed: {err}",
                socket.display()
            ),
        )
    })?;
    let target = target.to_string();
    thread::Builder::new()
        .name("gpu-remote-accept".into())
        .spawn(move || {
            for guest in listener.incoming().flatten() {
                let target = target.clone();
                let _ = thread::Builder::new()
                    .name("gpu-remote".into())
                    .spawn(move || match TcpStream::connect(&target) {
                        Ok(server) => {
                            let _ = server.set_nodelay(true);
                            relay(guest, server);
                        }
                        Err(err) => eprintln!(
                            "{backend}: GPU remoting: cannot reach the SCUDA server at {target}: {err}"
                        ),
                    });
            }
        })
        .map_err(|err| backend_error(backend, format!("starting GPU remoting failed: {err}")))?;
    Ok(())
}

/// Copies both ways until each side has finished sending, passing half-closes on.
fn relay(guest: UnixStream, server: TcpStream) {
    let (Ok(guest_reader), Ok(server_writer)) = (guest.try_clone(), server.try_clone()) else {
        return;
    };
    let upstream = thread::spawn(move || {
        copy(guest_reader, &server_writer);
        let _ = server_writer.shutdown(Shutdown::Write);
    });
    copy(&server, &guest);
    let _ = guest.shutdown(Shutdown::Write);
    let _ = upstream.join();
}

fn copy(mut from: impl Read, mut to: impl Write) {
    let mut buffer = vec![0_u8; 256 * 1024];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return,
            Ok(n) => {
                if to.write_all(&buffer[..n]).is_err() {
                    return;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn forwards_both_directions_with_half_close() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap().to_string();
        let echo = thread::spawn(move || {
            let (mut conn, _) = server.accept().unwrap();
            let mut request = Vec::new();
            conn.read_to_end(&mut request).unwrap();
            conn.write_all(b"reply:").unwrap();
            conn.write_all(&request).unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("firecracker.vsock_14833");
        forward("test", &socket, &address).unwrap();

        let mut guest = UnixStream::connect(&socket).unwrap();
        let payload = vec![7_u8; 1 << 20];
        guest.write_all(&payload).unwrap();
        // The relay may perform the same half-close after the echo server
        // finishes. A duplicate shutdown must not fail an otherwise valid test.
        let _ = guest.shutdown(Shutdown::Write);
        let mut reply = Vec::new();
        guest.read_to_end(&mut reply).unwrap();
        echo.join().unwrap();
        assert_eq!(&reply[..6], b"reply:");
        assert_eq!(&reply[6..], &payload[..]);
    }

    #[test]
    fn unreachable_server_closes_the_guest_connection() {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = closed.local_addr().unwrap().to_string();
        drop(closed);
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s");
        forward("test", &socket, &address).unwrap();
        let mut guest = UnixStream::connect(&socket).unwrap();
        let mut reply = Vec::new();
        assert_eq!(guest.read_to_end(&mut reply).unwrap(), 0);
    }
}
