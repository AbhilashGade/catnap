//! Address allocation inside the node's VM subnet.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use anyhow::{Result, bail};

/// An IPv4 network such as `10.88.0.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl Subnet {
    pub fn parse(text: &str) -> Result<Self> {
        let (addr, prefix) = text
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("subnet {text:?} must look like 10.88.0.0/24"))?;
        let network: Ipv4Addr = addr.parse()?;
        let prefix: u8 = prefix.parse()?;
        if !(8..=29).contains(&prefix) {
            bail!("subnet {text}: the prefix must be between /8 and /29");
        }
        let subnet = Self { network, prefix };
        if u32::from(network) & !subnet.mask() != 0 {
            bail!("subnet {text} has host bits set");
        }
        Ok(subnet)
    }

    pub fn mask(self) -> u32 {
        u32::MAX << (32 - self.prefix)
    }

    pub fn contains(self, addr: Ipv4Addr) -> bool {
        u32::from(addr) & self.mask() == u32::from(self.network)
    }

    /// The first host address, which the bridge (gateway) takes.
    pub fn gateway(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) + 1)
    }

    fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) | !self.mask())
    }
}

impl std::fmt::Display for Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// Hands out VM addresses from a subnet, skipping the gateway and broadcast.
#[derive(Debug)]
pub struct Ipam {
    subnet: Subnet,
    used: BTreeSet<Ipv4Addr>,
}

impl Ipam {
    pub fn new(subnet: Subnet) -> Self {
        Self {
            subnet,
            used: BTreeSet::new(),
        }
    }

    fn usable(&self, addr: Ipv4Addr) -> bool {
        self.subnet.contains(addr)
            && addr != self.subnet.network
            && addr != self.subnet.gateway()
            && addr != self.subnet.broadcast()
            && !self.used.contains(&addr)
    }

    /// Takes `preferred` when it is free (a VM keeps its address across
    /// restarts), else the lowest free address.
    pub fn allocate(&mut self, preferred: Option<Ipv4Addr>) -> Result<Ipv4Addr> {
        let addr = match preferred.filter(|a| self.usable(*a)) {
            Some(addr) => addr,
            None => {
                let first = u32::from(self.subnet.gateway()) + 1;
                let last = u32::from(self.subnet.broadcast());
                (first..last)
                    .map(Ipv4Addr::from)
                    .find(|a| self.usable(*a))
                    .ok_or_else(|| anyhow::anyhow!("subnet {} is full", self.subnet))?
            }
        };
        self.used.insert(addr);
        Ok(addr)
    }

    pub fn release(&mut self, addr: Ipv4Addr) {
        self.used.remove(&addr);
    }
}

/// A locally administered MAC derived from the address, so it is unique
/// wherever the address is: `02:ca:` followed by the four address bytes.
pub fn mac_for(addr: Ipv4Addr) -> String {
    let [a, b, c, d] = addr.octets();
    format!("02:ca:{a:02x}:{b:02x}:{c:02x}:{d:02x}")
}

/// Host TAP device name for an address: `cn` + 8 hex digits (under IFNAMSIZ).
pub fn tap_for(addr: Ipv4Addr) -> String {
    format!("cn{:08x}", u32::from(addr))
}

/// Short id used to name a VM's nftables chains and sets.
pub fn rule_id(addr: Ipv4Addr) -> String {
    format!("v{:08x}", u32::from(addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnets() {
        let s = Subnet::parse("10.88.0.0/24").unwrap();
        assert_eq!(s.gateway(), Ipv4Addr::new(10, 88, 0, 1));
        assert!(s.contains(Ipv4Addr::new(10, 88, 0, 200)));
        assert!(!s.contains(Ipv4Addr::new(10, 88, 1, 1)));
        for bad in [
            "10.88.0.0",
            "10.88.0.1/24",
            "10.0.0.0/7",
            "10.0.0.0/30",
            "x/24",
        ] {
            assert!(Subnet::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn allocation_skips_reserved_and_honours_preference() {
        let mut ipam = Ipam::new(Subnet::parse("10.88.0.0/29").unwrap());
        let first = ipam.allocate(None).unwrap();
        assert_eq!(first, Ipv4Addr::new(10, 88, 0, 2));
        assert_eq!(
            ipam.allocate(Some(Ipv4Addr::new(10, 88, 0, 6))).unwrap(),
            Ipv4Addr::new(10, 88, 0, 6)
        );
        // Taken, gateway or outside: fall back to the lowest free one.
        for bad in [
            first,
            Ipv4Addr::new(10, 88, 0, 1),
            Ipv4Addr::new(10, 9, 9, 9),
        ] {
            let got = ipam.allocate(Some(bad)).unwrap();
            assert_ne!(got, bad);
            ipam.release(got);
        }
        // .2 .3 .4 .5 .6 usable in a /29 (.7 is broadcast).
        for _ in 0..3 {
            ipam.allocate(None).unwrap();
        }
        assert!(ipam.allocate(None).is_err());
        ipam.release(first);
        assert_eq!(ipam.allocate(None).unwrap(), first);
    }

    #[test]
    fn names_derive_from_the_address() {
        let ip = Ipv4Addr::new(10, 88, 0, 5);
        assert_eq!(mac_for(ip), "02:ca:0a:58:00:05");
        assert_eq!(tap_for(ip), "cn0a580005");
        assert!(tap_for(ip).len() < 16);
        assert_eq!(rule_id(ip), "v0a580005");
    }
}
