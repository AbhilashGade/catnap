//! VM networking settings shared by `nap`, napd, the shim and the agent.
//!
//! A spec asks for networking with [`NetSpec`]; napd fills in
//! [`NetSpec::assigned`] (address, TAP device, MAC) before the VM boots.

use std::fmt;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// What a VM may reach outside its host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Egress {
    /// Anything, except the cloud metadata address.
    #[default]
    Open,
    /// Only the destinations in [`NetSpec::allow`].
    Restricted,
    /// Nothing but the host's DNS proxy.
    Off,
}

/// Networking requested for a VM.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NetSpec {
    #[serde(default)]
    pub egress: Egress,
    /// Allow-list entries (see [`Destination::parse`]); only with [`Egress::Restricted`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// VMs that share a group may reach each other, on this host or across
    /// the mesh. In a mesh, the node's certificate lists the groups allowed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Filled in by napd.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned: Option<NetAssignment>,
}

/// The address napd gave a VM and the host device behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetAssignment {
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Ipv4Addr,
    /// DNS server for the guest (napd's proxy on the gateway).
    pub dns: Ipv4Addr,
    pub mac: String,
    /// Host TAP device the VMM attaches to.
    pub tap: String,
    pub mtu: u16,
    /// The node's Nix binary cache, when napd runs one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nix_cache: Option<NixCache>,
}

/// A Nix substituter for the guest's `/etc/nix/nix.conf`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NixCache {
    pub url: String,
    /// `name:base64` key that signs what the cache serves.
    pub public_key: String,
}

impl NetSpec {
    pub fn validate(&self) -> Result<(), String> {
        match (self.egress, self.allow.is_empty()) {
            (Egress::Restricted, true) => {
                return Err("restricted egress needs at least one --allow entry".into());
            }
            (Egress::Open | Egress::Off, false) => {
                return Err("--allow entries need restricted egress".into());
            }
            _ => {}
        }
        for entry in &self.allow {
            Destination::parse(entry)?;
        }
        for group in &self.groups {
            validate_group(group)?;
        }
        Ok(())
    }
}

/// A group name: 1-32 of `a-z 0-9 - _ .`
pub fn validate_group(group: &str) -> Result<(), String> {
    if group.is_empty()
        || group.len() > 32
        || !group
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
    {
        return Err(format!(
            "group {group:?} must be 1-32 characters of a-z, 0-9, '-', '_' or '.'"
        ));
    }
    Ok(())
}

/// One mesh node as `nap peers` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub name: String,
    pub slot: u8,
    pub endpoint: String,
    /// `self`, `alive` or `down`.
    pub state: String,
    pub tags: std::collections::BTreeMap<String, String>,
    pub vms: Vec<String>,
}

/// A share, for `nap share ls`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareInfo {
    pub publisher: String,
    pub name: String,
    /// `file`, `dir` or `image`.
    pub kind: String,
    pub size: u64,
    pub digest: String,
    pub to: Vec<String>,
    pub group: Option<String>,
    /// Whether this node holds the content.
    pub here: bool,
}

/// Transport protocol of an allow-list entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        })
    }
}

/// Where an allow-list entry points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    /// `10.0.0.0/8`, or one address as `/32`.
    Net { addr: Ipv4Addr, prefix: u8 },
    /// `api.example.com`, matching that name exactly.
    Domain(String),
    /// `*.example.com`, matching any name below `example.com` (not the apex).
    Wildcard(String),
}

/// One parsed allow-list entry: `HOST[:PORT[-PORT]][/tcp|/udp]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub host: Host,
    /// Inclusive port range; `None` means every port.
    pub ports: Option<(u16, u16)>,
    /// `None` means both TCP and UDP.
    pub proto: Option<Proto>,
}

impl Destination {
    /// Parses `api.openai.com:443`, `*.github.com`, `10.0.0.0/8:5432`,
    /// `1.1.1.1:53/udp` or `203.0.113.7:8000-8100/tcp`. With no port, every
    /// port is allowed; with a port and no protocol, TCP is assumed.
    pub fn parse(entry: &str) -> Result<Self, String> {
        let err = |why: &str| format!("allow entry {entry:?}: {why}");
        let (rest, proto) = match entry.rsplit_once('/') {
            Some((rest, "tcp")) => (rest, Some(Proto::Tcp)),
            Some((rest, "udp")) => (rest, Some(Proto::Udp)),
            _ => (entry, None),
        };
        // A CIDR suffix is also a '/', so split host and port after it.
        let (host_part, port_part) = match rest.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() => (host, Some(port)),
            Some(_) => return Err(err("empty port")),
            None => (rest, None),
        };
        let ports = match port_part {
            None => None,
            Some(text) => {
                let parse = |p: &str| p.parse::<u16>().ok().filter(|p| *p != 0);
                let (lo, hi) = match text.split_once('-') {
                    Some((lo, hi)) => (parse(lo), parse(hi)),
                    None => (parse(text), parse(text)),
                };
                match (lo, hi) {
                    (Some(lo), Some(hi)) if lo <= hi => Some((lo, hi)),
                    _ => return Err(err("port must be 1-65535 or a range like 8000-8100")),
                }
            }
        };
        let proto = match (proto, ports) {
            (Some(p), _) => Some(p),
            (None, Some(_)) => Some(Proto::Tcp),
            (None, None) => None,
        };
        let host = parse_host(host_part).map_err(|why| err(&why))?;
        Ok(Self { host, ports, proto })
    }

    /// True when a DNS name is covered by this entry.
    pub fn matches_name(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        match &self.host {
            Host::Domain(domain) => name == *domain,
            Host::Wildcard(suffix) => name
                .strip_suffix(suffix.as_str())
                .is_some_and(|head| !head.is_empty() && !head.ends_with('.')),
            Host::Net { .. } => false,
        }
    }
}

fn parse_host(text: &str) -> Result<Host, String> {
    if let Some((addr, prefix)) = text.split_once('/') {
        let addr: Ipv4Addr = addr.parse().map_err(|_| "bad IPv4 network".to_string())?;
        let prefix: u8 = prefix
            .parse()
            .ok()
            .filter(|p| *p <= 32)
            .ok_or("prefix must be 0-32")?;
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        if u32::from(addr) & !mask != 0 {
            return Err(format!("{text} has host bits set"));
        }
        return Ok(Host::Net { addr, prefix });
    }
    if let Ok(addr) = text.parse::<Ipv4Addr>() {
        return Ok(Host::Net { addr, prefix: 32 });
    }
    let (wildcard, name) = match text.strip_prefix("*.") {
        Some(name) => (true, name),
        None => (false, text),
    };
    let name = name.to_ascii_lowercase();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    if name.len() > 253 || !name.contains('.') || !name.split('.').all(label_ok) {
        return Err("host must be an IPv4 address, a CIDR, a domain or *.domain".into());
    }
    Ok(if wildcard {
        Host::Wildcard(format!(".{name}"))
    } else {
        Host::Domain(name)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_allow_entries() {
        let d = Destination::parse("api.openai.com:443").unwrap();
        assert_eq!(d.host, Host::Domain("api.openai.com".into()));
        assert_eq!((d.ports, d.proto), (Some((443, 443)), Some(Proto::Tcp)));

        let d = Destination::parse("*.GitHub.com").unwrap();
        assert_eq!(d.host, Host::Wildcard(".github.com".into()));
        assert_eq!((d.ports, d.proto), (None, None));

        let d = Destination::parse("10.0.0.0/8:5432").unwrap();
        assert_eq!(
            d.host,
            Host::Net {
                addr: Ipv4Addr::new(10, 0, 0, 0),
                prefix: 8
            }
        );
        assert_eq!(d.ports, Some((5432, 5432)));

        let d = Destination::parse("1.1.1.1:53/udp").unwrap();
        assert_eq!(
            (d.host, d.proto),
            (
                Host::Net {
                    addr: Ipv4Addr::new(1, 1, 1, 1),
                    prefix: 32
                },
                Some(Proto::Udp)
            )
        );
        let d = Destination::parse("203.0.113.7:8000-8100/tcp").unwrap();
        assert_eq!(d.ports, Some((8000, 8100)));

        for bad in [
            "",
            "x",
            "example.com:",
            "example.com:0",
            "example.com:70000",
            "10.0.0.1/8",
            "10.0.0.0/33",
            "a..b",
            "-a.com",
            "example.com:9-1",
            "http://x.com",
        ] {
            assert!(Destination::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn name_matching() {
        let exact = Destination::parse("api.example.com:443").unwrap();
        assert!(exact.matches_name("API.example.com."));
        assert!(!exact.matches_name("x.api.example.com"));
        let wild = Destination::parse("*.example.com").unwrap();
        assert!(wild.matches_name("a.example.com"));
        assert!(wild.matches_name("a.b.example.com."));
        assert!(!wild.matches_name("example.com"));
        assert!(!wild.matches_name("badexample.com"));
        assert!(
            !Destination::parse("10.0.0.0/8")
                .unwrap()
                .matches_name("10.0.0.1")
        );
    }

    #[test]
    fn egress_and_allow_must_agree() {
        let mut net = NetSpec::default();
        assert!(net.validate().is_ok());
        net.allow = vec!["example.com:443".into()];
        assert!(net.validate().is_err());
        net.egress = Egress::Restricted;
        assert!(net.validate().is_ok());
        net.allow.clear();
        assert!(net.validate().is_err());
        net.allow = vec!["nope".into()];
        assert!(net.validate().is_err());
        let groups = |g: &str| NetSpec {
            groups: vec![g.into()],
            ..NetSpec::default()
        };
        assert!(groups("web").validate().is_ok());
        assert!(groups("Web").validate().is_err());
        assert!(groups("").validate().is_err());
    }
}
