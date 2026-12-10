//! Host plumbing for the mesh: the WireGuard interface, the VXLAN device on
//! the bridge, forwarding entries and the inner-header filter.
//!
//! Everything here builds command lines or nftables batches from the member
//! table, so it can be tested without root; [`super::Mesh`] runs them.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use crate::ipam::Subnet;

/// VXLAN network id of the overlay.
pub const VNI: u32 = 4242;
pub const VXLAN_PORT: u16 = 4789;
/// WireGuard adds up to 80 bytes, VXLAN 50 more.
pub const WG_MTU: u16 = 1420;
pub const OVERLAY_MTU: u16 = 1370;

/// The VXLAN device, named like catnap's other bridge ports (see `nft::PORT_PREFIX`).
pub const VXLAN_DEV: &str = "cnvx0";

/// WireGuard interface name for a slot (unique per node, which keeps the
/// userspace implementation's control sockets apart when nodes share a host).
pub fn wg_iface(slot: u8) -> String {
    format!("cnwg{slot}")
}

/// A peer as the plumbing sees it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PeerPlumbing {
    pub tunnel_ip: Ipv4Addr,
    pub subnet: Subnet,
    /// MACs of the peer's VMs, for static forwarding entries.
    pub macs: Vec<String>,
}

impl PartialOrd for Subnet {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Subnet {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.network, self.prefix).cmp(&(other.network, other.prefix))
    }
}

/// `bridge fdb` commands that move the forwarding table from `old` to `new`:
/// one all-zero entry per live peer (floods ARP and broadcasts to it) and one
/// static entry per remote VM MAC (so unicast goes straight to its node).
pub fn fdb_changes(old: &[PeerPlumbing], new: &[PeerPlumbing]) -> Vec<Vec<String>> {
    let entries = |peers: &[PeerPlumbing]| {
        let mut out = std::collections::BTreeSet::new();
        for p in peers {
            out.insert(("00:00:00:00:00:00".to_string(), p.tunnel_ip));
            for mac in &p.macs {
                out.insert((mac.clone(), p.tunnel_ip));
            }
        }
        out
    };
    let (old, new) = (entries(old), entries(new));
    let mut cmds = Vec::new();
    for (mac, dst) in old.difference(&new) {
        cmds.push(
            ["fdb", "del", mac, "dev", VXLAN_DEV, "dst", &dst.to_string()]
                .map(String::from)
                .to_vec(),
        );
    }
    for (mac, dst) in new.difference(&old) {
        let verb = if mac == "00:00:00:00:00:00" {
            "append"
        } else {
            "replace"
        };
        cmds.push(
            [
                "fdb",
                verb,
                mac,
                "dev",
                VXLAN_DEV,
                "dst",
                &dst.to_string(),
                "self",
                "permanent",
            ]
            .map(String::from)
            .to_vec(),
        );
    }
    cmds
}

/// The `mesh_in` chain: overlay traffic from a peer must carry, inside the
/// VXLAN header, a source address from that peer's own subnet, so even a
/// member with valid keys can't inject frames as another node's VMs.
/// WireGuard already guarantees the outer source address is the peer's.
pub fn inner_filter(peers: &[PeerPlumbing]) -> String {
    let mut b = String::new();
    let _ = writeln!(b, "flush chain inet catnap mesh_in");
    for p in peers {
        let (src, net) = (p.tunnel_ip, p.subnet);
        let _ = writeln!(
            b,
            "add rule inet catnap mesh_in ip saddr {src} udp dport {VXLAN_PORT} vxlan ether type ip vxlan ip saddr != {net} drop"
        );
        let _ = writeln!(
            b,
            "add rule inet catnap mesh_in ip saddr {src} udp dport {VXLAN_PORT} vxlan ether type arp vxlan arp saddr ip != {net} drop"
        );
        let _ = writeln!(
            b,
            "add rule inet catnap mesh_in ip saddr {src} udp dport {VXLAN_PORT} vxlan ether type != {{ ip, arp }} drop"
        );
        let _ = writeln!(b, "add rule inet catnap mesh_in ip saddr {src} accept");
    }
    // Overlay traffic from anything that isn't a live member.
    let _ = writeln!(b, "add rule inet catnap mesh_in drop");
    b
}

/// Base rules for the mesh, added after the network's base ruleset. VXLAN
/// is accepted only from the WireGuard interface, through `mesh_in`. SWIM
/// (UDP `gossip_port`), state sync (TCP `gossip_port + 1`) and the peer
/// file service (TCP `gossip_port + 2`) and control-plane Paxos (TCP
/// `gossip_port + 3`) only arrive
/// through the tunnel; the join handshake (TCP `gossip_port`) is the one
/// service on the underlay, and it accepts nothing but CA-signed records.
pub fn mesh_ruleset(wg_iface: &str, gossip_port: u16) -> String {
    let sync_port = gossip_port + 1;
    let files_port = gossip_port + 2;
    let paxos_port = gossip_port + 3;
    format!(
        "add chain inet catnap mesh_in\n\
         add chain inet catnap mesh_guard {{ type filter hook input priority filter - 1; policy accept; }}\n\
         add rule inet catnap mesh_guard udp dport {VXLAN_PORT} iifname \"{wg_iface}\" jump mesh_in\n\
         add rule inet catnap mesh_guard udp dport {VXLAN_PORT} drop\n\
         add rule inet catnap mesh_guard iifname != \"{wg_iface}\" udp dport {gossip_port} drop\n\
         add rule inet catnap mesh_guard iifname != \"{wg_iface}\" tcp dport {sync_port} drop\n\
         add rule inet catnap mesh_guard iifname != \"{wg_iface}\" tcp dport {files_port} drop\n\
         add rule inet catnap mesh_guard iifname != \"{wg_iface}\" tcp dport {paxos_port} drop\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(slot: u8, macs: &[&str]) -> PeerPlumbing {
        PeerPlumbing {
            tunnel_ip: Ipv4Addr::new(10, 89, 0, slot),
            subnet: Subnet::parse(&format!("10.88.{slot}.0/24")).unwrap(),
            macs: macs.iter().map(|m| m.to_string()).collect(),
        }
    }

    #[test]
    fn fdb_diff_adds_and_removes_only_what_changed() {
        let old = vec![peer(2, &["02:ca:0a:58:02:02"]), peer(3, &[])];
        let new = vec![peer(2, &["02:ca:0a:58:02:05"]), peer(4, &[])];
        let cmds: Vec<String> = fdb_changes(&old, &new)
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert!(cmds.contains(&"fdb del 02:ca:0a:58:02:02 dev cnvx0 dst 10.89.0.2".to_string()));
        assert!(cmds.contains(&"fdb del 00:00:00:00:00:00 dev cnvx0 dst 10.89.0.3".to_string()));
        assert!(cmds.contains(
            &"fdb replace 02:ca:0a:58:02:05 dev cnvx0 dst 10.89.0.2 self permanent".to_string()
        ));
        assert!(cmds.contains(
            &"fdb append 00:00:00:00:00:00 dev cnvx0 dst 10.89.0.4 self permanent".to_string()
        ));
        // The flood entry for peer 2 stays.
        assert!(
            !cmds
                .iter()
                .any(|c| c.contains("00:00:00:00:00:00 dev cnvx0 dst 10.89.0.2"))
        );
        assert!(fdb_changes(&new, &new).is_empty());
    }

    #[test]
    fn inner_filter_ties_each_peer_to_its_subnet() {
        let text = inner_filter(&[peer(2, &[])]);
        assert!(text.starts_with("flush chain inet catnap mesh_in\n"));
        assert!(text.contains(
            "ip saddr 10.89.0.2 udp dport 4789 vxlan ether type ip vxlan ip saddr != 10.88.2.0/24 drop"
        ));
        assert!(text.contains("vxlan arp saddr ip != 10.88.2.0/24 drop"));
        assert!(
            text.trim_end()
                .ends_with("add rule inet catnap mesh_in drop")
        );
    }

    #[test]
    fn names() {
        assert_eq!(wg_iface(7), "cnwg7");
        assert!(VXLAN_DEV.starts_with(crate::nft::PORT_PREFIX));
        let rules = mesh_ruleset("cnwg1", 7946);
        assert!(rules.contains("iifname \"cnwg1\" jump mesh_in"));
        assert!(rules.contains("iifname != \"cnwg1\" tcp dport 7947 drop"));
        assert!(rules.contains("iifname != \"cnwg1\" tcp dport 7948 drop"));
        assert!(rules.contains("iifname != \"cnwg1\" tcp dport 7949 drop"));
    }
}
