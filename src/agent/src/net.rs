//! Guest network setup for `nap run --net`.
//!
//! napd writes the VM's address into the spec's `net.assigned`. Before
//! starting the workload the agent configures `eth0` from it (address,
//! netmask, MTU, default route), points `/etc/resolv.conf` at napd's DNS
//! proxy and sets the hostname. Failures are reported on the console and
//! the workload still starts.

use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;

/// The part of the spec's `net` section the agent uses.
#[derive(Deserialize)]
pub struct Net {
    #[serde(default)]
    pub assigned: Option<Assigned>,
}

#[derive(Deserialize)]
pub struct Assigned {
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Ipv4Addr,
    pub dns: Ipv4Addr,
    pub mtu: u16,
    #[serde(default)]
    pub nix_cache: Option<NixCache>,
}

/// The node's Nix binary cache.
#[derive(Deserialize)]
pub struct NixCache {
    pub url: String,
    pub public_key: String,
}

const NIX_CONF: &str = "/etc/nix/nix.conf";
const NIX_BEGIN: &str = "# catnap: the node's binary cache (rewritten at boot)";
const NIX_END: &str = "# catnap end";

/// `existing` nix.conf with catnap's block replaced (or added). Uses the
/// `extra-` settings so the image's own substituters and keys stay.
fn nix_conf(existing: &str, cache: &NixCache) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in existing.lines() {
        if line == NIX_BEGIN {
            skipping = true;
        } else if skipping && line == NIX_END {
            skipping = false;
        } else if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!(
        "{NIX_BEGIN}\nextra-substituters = {}\nextra-trusted-public-keys = {}\n{NIX_END}\n",
        cache.url, cache.public_key
    ));
    out
}

fn setup_nix(cache: &NixCache) -> std::io::Result<()> {
    let existing = fs::read_to_string(NIX_CONF).unwrap_or_default();
    fs::create_dir_all("/etc/nix")?;
    // Images often link nix.conf into the store; replace the link with a file.
    let _ = fs::remove_file(NIX_CONF);
    fs::write(NIX_CONF, nix_conf(&existing, cache))
}

/// The guest NIC napd's TAP device appears as.
const IFACE: &str = "eth0";

/// `ioctl` takes `c_int` requests on musl and `c_ulong` on glibc; libc's
/// `SIOC*` constants are `c_ulong` on both.
#[allow(clippy::unnecessary_cast)]
pub fn request(code: libc::c_ulong) -> libc::Ioctl {
    code as libc::Ioctl
}

fn socket() -> io::Result<OwnedFd> {
    // SAFETY: plain syscall; the result is checked before use.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a new socket owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn ifreq(name: &str) -> libc::ifreq {
    // SAFETY: ifreq is plain data; all-zero is a valid starting value.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in req
        .ifr_name
        .iter_mut()
        .zip(name.bytes())
        .take(libc::IFNAMSIZ - 1)
    {
        *dst = src as libc::c_char;
    }
    req
}

fn sockaddr(addr: Ipv4Addr) -> libc::sockaddr {
    let sin = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from(addr).to_be(),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: sockaddr_in and sockaddr have the same size; this is how the
    // kernel's SIOC* ioctls take IPv4 addresses.
    unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(sin) }
}

fn ioctl<T>(fd: &OwnedFd, code: libc::c_ulong, arg: &mut T, what: &str) -> io::Result<()> {
    // SAFETY: `arg` points at the struct type each request expects and outlives the call.
    if unsafe { libc::ioctl(fd.as_raw_fd(), request(code), std::ptr::from_mut(arg)) } < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(err.kind(), format!("{what}: {err}")));
    }
    Ok(())
}

/// Sets IFF_UP (and IFF_RUNNING) on `name`.
pub fn link_up(name: &str) -> io::Result<()> {
    let sock = socket()?;
    let mut req = ifreq(name);
    ioctl(
        &sock,
        libc::SIOCGIFFLAGS,
        &mut req,
        "reading interface flags",
    )?;
    // SAFETY: SIOCGIFFLAGS filled the flags member of the union.
    unsafe {
        req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    }
    ioctl(
        &sock,
        libc::SIOCSIFFLAGS,
        &mut req,
        "setting interface flags",
    )
}

/// Linux's `struct rtentry`, which libc only defines for musl.
#[repr(C)]
struct RtEntry {
    rt_pad1: libc::c_ulong,
    rt_dst: libc::sockaddr,
    rt_gateway: libc::sockaddr,
    rt_genmask: libc::sockaddr,
    rt_flags: libc::c_ushort,
    rt_pad2: libc::c_short,
    rt_pad3: libc::c_ulong,
    rt_pad4: *mut libc::c_void,
    rt_metric: libc::c_short,
    rt_dev: *mut libc::c_char,
    rt_mtu: libc::c_ulong,
    rt_window: libc::c_ulong,
    rt_irtt: libc::c_ushort,
}

fn netmask(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix.min(32)))
    })
}

fn configure_eth0(a: &Assigned) -> io::Result<()> {
    let sock = socket()?;
    // The virtio-net driver may still be probing when init starts.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut req = ifreq(IFACE);
        match ioctl(&sock, libc::SIOCGIFINDEX, &mut req, "finding eth0") {
            Ok(()) => break,
            Err(err) if Instant::now() >= deadline => return Err(err),
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
    let mut req = ifreq(IFACE);
    req.ifr_ifru.ifru_mtu = libc::c_int::from(a.mtu);
    ioctl(&sock, libc::SIOCSIFMTU, &mut req, "setting the MTU")?;
    let mut req = ifreq(IFACE);
    req.ifr_ifru.ifru_addr = sockaddr(a.ip);
    ioctl(&sock, libc::SIOCSIFADDR, &mut req, "setting the address")?;
    let mut req = ifreq(IFACE);
    req.ifr_ifru.ifru_netmask = sockaddr(netmask(a.prefix));
    ioctl(&sock, libc::SIOCSIFNETMASK, &mut req, "setting the netmask")?;
    link_up(IFACE)?;
    let mut route = RtEntry {
        rt_pad1: 0,
        rt_dst: sockaddr(Ipv4Addr::UNSPECIFIED),
        rt_gateway: sockaddr(a.gateway),
        rt_genmask: sockaddr(Ipv4Addr::UNSPECIFIED),
        rt_flags: libc::RTF_UP | libc::RTF_GATEWAY,
        rt_pad2: 0,
        rt_pad3: 0,
        rt_pad4: std::ptr::null_mut(),
        rt_metric: 0,
        rt_dev: std::ptr::null_mut(),
        rt_mtu: 0,
        rt_window: 0,
        rt_irtt: 0,
    };
    match ioctl(
        &sock,
        libc::SIOCADDRT,
        &mut route,
        "adding the default route",
    ) {
        Err(err) if err.kind() != io::ErrorKind::AlreadyExists => Err(err),
        _ => Ok(()),
    }
}

/// Files the guest resolver and tools read.
fn config_files(name: &str, a: &Assigned) -> [(&'static str, String); 3] {
    [
        (
            "/etc/resolv.conf",
            format!("nameserver {}\nsearch catnap\n", a.dns),
        ),
        (
            "/etc/hosts",
            format!(
                "127.0.0.1\tlocalhost\n::1\tlocalhost\n{}\t{name} {name}.catnap\n",
                a.ip
            ),
        ),
        ("/etc/hostname", format!("{name}\n")),
    ]
}

/// Configures networking from the spec; logs and carries on when it fails.
pub fn setup(name: Option<&str>, net: &Net) {
    let Some(assigned) = &net.assigned else {
        return;
    };
    let name = name.unwrap_or("catnap");
    if let Err(err) = link_up("lo") {
        eprintln!("catnap-agent: bringing up lo: {err}");
    }
    if let Err(err) = configure_eth0(assigned) {
        eprintln!("catnap-agent: configuring {IFACE}: {err}");
    }
    let _ = fs::create_dir_all("/etc");
    for (path, text) in config_files(name, assigned) {
        // resolv.conf is often a symlink into a resolver daemon's runtime dir.
        let _ = fs::remove_file(path);
        if let Err(err) = fs::write(path, text) {
            eprintln!("catnap-agent: writing {path}: {err}");
        }
    }
    if let Some(cache) = &assigned.nix_cache {
        if let Err(err) = setup_nix(cache) {
            eprintln!("catnap-agent: writing {NIX_CONF}: {err}");
        }
    }
    // SAFETY: the pointer and length describe `name`'s bytes.
    if unsafe { libc::sethostname(name.as_ptr().cast(), name.len()) } < 0 {
        eprintln!(
            "catnap-agent: setting the hostname: {}",
            io::Error::last_os_error()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nix_conf_block_is_replaced_not_repeated() {
        let cache = NixCache {
            url: "http://10.88.1.1/nix".into(),
            public_key: "catnap-n1:AAAA".into(),
        };
        let once = nix_conf("experimental-features = nix-command\n", &cache);
        assert!(once.starts_with("experimental-features = nix-command\n"));
        assert!(once.contains("extra-substituters = http://10.88.1.1/nix\n"));
        assert!(once.contains("extra-trusted-public-keys = catnap-n1:AAAA\n"));
        let moved = NixCache {
            url: "http://10.88.2.1/nix".into(),
            public_key: "catnap-n2:BBBB".into(),
        };
        let twice = nix_conf(&once, &moved);
        assert_eq!(twice.matches(NIX_BEGIN).count(), 1);
        assert!(!twice.contains("10.88.1.1"));
        assert!(twice.contains("10.88.2.1"));
    }

    #[test]
    fn netmasks() {
        assert_eq!(netmask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(netmask(16), Ipv4Addr::new(255, 255, 0, 0));
        assert_eq!(netmask(0), Ipv4Addr::UNSPECIFIED);
        assert_eq!(netmask(32), Ipv4Addr::BROADCAST);
    }

    #[test]
    fn rtentry_matches_the_kernel_layout() {
        // x86_64 and aarch64: 120 bytes, flags at 56, dev at 88.
        assert_eq!(size_of::<RtEntry>(), 120);
        assert_eq!(std::mem::offset_of!(RtEntry, rt_flags), 56);
        assert_eq!(std::mem::offset_of!(RtEntry, rt_dev), 88);
    }

    #[test]
    fn sockaddr_carries_the_address_in_network_order() {
        let sa = sockaddr(Ipv4Addr::new(10, 88, 0, 5));
        assert_eq!(sa.sa_family, libc::AF_INET as libc::sa_family_t);
        assert_eq!(
            &sa.sa_data[2..6],
            &[10, 88, 0, 5].map(|b: u8| b as libc::c_char)
        );
    }

    #[test]
    fn spec_section_parses_and_files_render() {
        let net: Net = serde_json::from_str(
            r#"{"egress":"restricted","allow":["x.com:443"],"assigned":{"ip":"10.88.0.5","prefix":24,"gateway":"10.88.0.1","dns":"10.88.0.1","mac":"02:ca:0a:58:00:05","tap":"cn0a580005","mtu":1500}}"#,
        )
        .unwrap();
        let a = net.assigned.unwrap();
        let files = config_files("agent", &a);
        assert_eq!(files[0].1, "nameserver 10.88.0.1\nsearch catnap\n");
        assert!(files[1].1.contains("10.88.0.5\tagent agent.catnap"));
    }
}
