//! Guest side of GPU remoting (`nap run --gpu-remote`).
//!
//! SCUDA's client library (`libscuda.so`, preloaded into CUDA programs)
//! connects to `SCUDA_SERVER` over TCP. Image-based guests have no network,
//! so the agent brings up the loopback interface, listens on
//! `127.0.0.1:14833` and relays each connection to the host (vsock CID 2,
//! port 14833), where the shim forwards it to the SCUDA server.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::OnceLock;
use std::thread;

/// Must match `hypervisor::GPU_REMOTE_PORT` and `catnap_types::GPU_REMOTE_PORT`.
pub const PORT: u16 = 14833;
const HOST_CID: u32 = 2;
/// Where images usually install SCUDA's client library.
const LIBSCUDA_PATHS: [&str; 3] = [
    "/usr/local/lib/libscuda.so",
    "/usr/lib/libscuda.so",
    "/opt/scuda/libscuda.so",
];

/// Variables added to the workload's and every `exec`'s environment when
/// they don't set them themselves. Empty unless GPU remoting is on.
static EXTRA_ENV: OnceLock<Vec<(String, String)>> = OnceLock::new();

/// Starts the relay and records the SCUDA variables to add to environments.
pub fn start() -> io::Result<()> {
    bring_up_loopback()?;
    let listener = TcpListener::bind(("127.0.0.1", PORT))?;
    let _ = EXTRA_ENV.set(extra_env(|path| std::path::Path::new(path).is_file()));
    thread::Builder::new()
        .name("gpu-remote".into())
        .spawn(move || {
            for client in listener.incoming().flatten() {
                thread::spawn(move || match vsock_connect(HOST_CID, PORT.into()) {
                    Ok(host) => relay(client, host),
                    Err(err) => {
                        eprintln!("catnap-agent: GPU remoting: connecting to the host: {err}")
                    }
                });
            }
        })?;
    Ok(())
}

fn extra_env(exists: impl Fn(&str) -> bool) -> Vec<(String, String)> {
    let mut env = vec![("SCUDA_SERVER".to_string(), format!("127.0.0.1:{PORT}"))];
    if let Some(lib) = LIBSCUDA_PATHS.iter().find(|path| exists(path)) {
        env.push(("LD_PRELOAD".to_string(), (*lib).to_string()));
    }
    env
}

/// Adds the SCUDA variables to `cmd` unless `env` (`KEY=VALUE`) sets them.
pub fn apply_env(cmd: &mut std::process::Command, env: &[String]) {
    for (key, value) in EXTRA_ENV.get().into_iter().flatten() {
        if !env
            .iter()
            .any(|e| e.split_once('=').is_some_and(|(k, _)| k == key))
        {
            cmd.env(key, value);
        }
    }
}

/// `ip link set lo up`: the kernel then answers on 127.0.0.1.
fn bring_up_loopback() -> io::Result<()> {
    // SAFETY: plain syscall; the result is checked before use.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a new socket this function owns.
    let sock = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: ifreq is plain data; all-zero is a valid starting value.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in req.ifr_name.iter_mut().zip(b"lo\0") {
        *dst = *src as libc::c_char;
    }
    // SAFETY: `req` is a valid ifreq for these ioctls and outlives them.
    unsafe {
        if libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS, &mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
        req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        if libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS, &req) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn vsock_connect(cid: u32, port: u32) -> io::Result<File> {
    // SAFETY: plain syscall; the result is checked before use.
    let raw = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a new socket this function owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: sockaddr_vm is plain data; all-zero is a valid starting value.
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_cid = cid;
    addr.svm_port = port;
    // SAFETY: `addr` is a valid sockaddr_vm and its size is passed with it.
    let ret = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw const addr).cast(),
            size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(File::from(fd))
}

/// Copies both ways, passing each side's end of stream on as a half-close.
fn relay(client: TcpStream, host: File) {
    let _ = client.set_nodelay(true);
    let (Ok(client_reader), Ok(host_writer)) = (client.try_clone(), host.try_clone()) else {
        return;
    };
    let upstream = thread::spawn(move || {
        copy(client_reader, &host_writer);
        // SAFETY: plain syscall on a socket this thread holds open.
        unsafe { libc::shutdown(host_writer.as_raw_fd(), libc::SHUT_WR) };
    });
    copy(&host, &client);
    let _ = client.shutdown(Shutdown::Write);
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

    #[test]
    fn scuda_server_always_and_preload_when_the_library_exists() {
        assert_eq!(
            extra_env(|_| false),
            [("SCUDA_SERVER".to_string(), "127.0.0.1:14833".to_string())]
        );
        let env = extra_env(|path| path == "/usr/lib/libscuda.so");
        assert_eq!(env[1], ("LD_PRELOAD".into(), "/usr/lib/libscuda.so".into()));
    }

    #[test]
    fn relay_passes_bytes_and_half_close_both_ways() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (left, right) = std::os::unix::net::UnixStream::pair().unwrap();
        let host_side = thread::spawn(move || {
            let mut right = right;
            let mut request = Vec::new();
            right.read_to_end(&mut request).unwrap();
            right.write_all(b"ok:").unwrap();
            right.write_all(&request).unwrap();
        });
        let relay_thread = thread::spawn(move || {
            let (client, _) = listener.accept().unwrap();
            relay(client, File::from(OwnedFd::from(left)));
        });
        let mut app = TcpStream::connect(address).unwrap();
        app.write_all(b"cudaMalloc").unwrap();
        app.shutdown(Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        app.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"ok:cudaMalloc");
        host_side.join().unwrap();
        relay_thread.join().unwrap();
    }
}
