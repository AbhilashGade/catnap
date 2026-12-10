//! nftables rules for catnap's bridge: NAT, egress policy and anti-spoofing.
//!
//! Everything lives in two tables, `inet catnap` and `bridge catnap`, which
//! napd recreates at startup. Each VM gets its own chain and sets, reached
//! through verdict maps keyed by its address (inet) and TAP device (bridge),
//! so adding and removing a VM never touches another VM's rules.

use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::time::Duration;

use catnap_types::net::{Destination, Egress, Host, Proto};

use crate::ipam::{Subnet, rule_id};

/// Port of the file service and Nix cache on the gateway (`host.catnap`).
pub const GATEWAY_HTTP_PORT: u16 = 80;

/// Link-local address of cloud instance metadata services; VMs never reach it.
pub const METADATA: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);

/// Widest port range a domain entry may have: its pinned addresses are stored
/// per port, because nftables sets with timeouts can't hold ranges.
pub const MAX_DOMAIN_PORTS: u32 = 64;

/// The base tables, replacing any left over from a previous napd. `local`
/// is this node's VM subnet (its first address is the gateway); `routed` is
/// the range that stays on the bridge without NAT (the overlay in a mesh).
pub fn base_ruleset(bridge: &str, local: Subnet, routed: Subnet) -> String {
    let gw = local.gateway();
    let subnet = routed;
    format!(
        r#"table inet catnap
delete table inet catnap
table inet catnap {{
    map vm_policy {{ type ipv4_addr : verdict; }}
    chain input {{
        type filter hook input priority filter; policy accept;
        iifname "{bridge}" ct state established,related accept
        iifname "{bridge}" ip daddr {gw} udp dport 53 accept
        iifname "{bridge}" ip daddr {gw} tcp dport 53 accept
        iifname "{bridge}" ip daddr {gw} tcp dport {GATEWAY_HTTP_PORT} accept
        iifname "{bridge}" icmp type echo-request accept
        iifname "{bridge}" drop
    }}
    chain forward {{
        type filter hook forward priority filter; policy accept;
        # Frames switched between bridge ports also come through here when
        # br_netfilter is loaded (as on most Docker or Kubernetes hosts). The
        # bridge table decides those; routing back onto the bridge is
        # stopped in its input chain.
        iifname "{bridge}" oifname "{bridge}" accept
        oifname "{bridge}" ct state established,related accept
        oifname "{bridge}" drop
        iifname "{bridge}" ct state established,related accept
        iifname "{bridge}" ip daddr {METADATA} drop
        iifname "{bridge}" ip saddr vmap @vm_policy
        iifname "{bridge}" drop
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr {subnet} ip daddr != {subnet} oifname != "{bridge}" masquerade
    }}
}}
table bridge catnap
delete table bridge catnap
table bridge catnap {{
    map port_policy {{ type ifname : verdict; }}
    chain prerouting {{
        type filter hook prerouting priority filter; policy accept;
        iifname vmap @port_policy
    }}
    chain input {{
        type filter hook input priority filter; policy accept;
        # A VM may talk to the gateway, and through it to the outside, but
        # not route through it to another VM: that would skip vm_forward.
        iifname "{PORT_PREFIX}*" ip daddr {subnet} ip daddr != {gw} drop
    }}
    chain forward {{
        type filter hook forward priority filter; policy accept;
        iifname "{PORT_PREFIX}*" jump vm_forward
        oifname "{PORT_PREFIX}*" jump vm_forward
    }}
    chain vm_forward {{
        ether type arp accept
        drop
    }}
}}
"#
    )
}

/// Every bridge port catnap creates (VM TAP devices, the VXLAN device) starts
/// with this, which is how the bridge rules leave other bridges alone.
pub const PORT_PREFIX: &str = "cn";

/// nftables set name for a group (names may contain characters sets can't).
pub fn group_set(group: &str) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for b in group.bytes() {
        hash = (hash ^ u32::from(b)).wrapping_mul(0x0100_0193);
    }
    format!("g{hash:08x}")
}

/// Rebuilds the bridge's VM-to-VM policy: frames between VMs (local, or
/// across the overlay) pass only when both addresses share a group; ARP
/// passes (anti-spoofing already pins each VM's ARP source); everything else
/// is dropped. Sets for groups in `previous` that are gone are deleted.
pub fn group_policy(
    groups: &std::collections::BTreeMap<String, std::collections::BTreeSet<Ipv4Addr>>,
    previous: &std::collections::BTreeSet<String>,
) -> (String, std::collections::BTreeSet<String>) {
    let mut b = String::new();
    let mut current = std::collections::BTreeSet::new();
    let _ = writeln!(b, "flush chain bridge catnap vm_forward");
    let _ = writeln!(b, "add rule bridge catnap vm_forward ether type arp accept");
    for (group, members) in groups {
        if members.len() < 2 {
            continue;
        }
        let set = group_set(group);
        let _ = writeln!(b, "add set bridge catnap {set} {{ type ipv4_addr; }}");
        let _ = writeln!(b, "flush set bridge catnap {set}");
        let list: Vec<String> = members.iter().map(ToString::to_string).collect();
        let _ = writeln!(
            b,
            "add element bridge catnap {set} {{ {} }}",
            list.join(", ")
        );
        let _ = writeln!(
            b,
            "add rule bridge catnap vm_forward ip saddr @{set} ip daddr @{set} accept"
        );
        current.insert(set);
    }
    let _ = writeln!(b, "add rule bridge catnap vm_forward drop");
    for gone in previous.difference(&current) {
        let _ = writeln!(b, "delete set bridge catnap {gone}");
    }
    (b, current)
}

/// Elements of a VM's static allow sets, from its CIDR entries.
#[derive(Debug, Default, PartialEq, Eq)]
struct StaticAllow {
    /// `addr/prefix . proto . port[-port]`
    with_ports: Vec<String>,
    /// `addr/prefix`: every protocol and port.
    any: Vec<String>,
}

fn protos(proto: Option<Proto>) -> Vec<Proto> {
    match proto {
        Some(p) => vec![p],
        None => vec![Proto::Tcp, Proto::Udp],
    }
}

fn port_text((lo, hi): (u16, u16)) -> String {
    if lo == hi {
        lo.to_string()
    } else {
        format!("{lo}-{hi}")
    }
}

fn static_allow(dests: &[Destination]) -> StaticAllow {
    let mut out = StaticAllow::default();
    for dest in dests {
        let Host::Net { addr, prefix } = dest.host else {
            continue;
        };
        let net = format!("{addr}/{prefix}");
        match dest.ports {
            None => out.any.push(net),
            Some(ports) => {
                for proto in protos(dest.proto) {
                    out.with_ports
                        .push(format!("{net} . {proto} . {}", port_text(ports)));
                }
            }
        }
    }
    out
}

/// nft commands that install a VM's policy and anti-spoofing rules.
pub fn add_vm(ip: Ipv4Addr, mac: &str, tap: &str, egress: Egress, dests: &[Destination]) -> String {
    let id = rule_id(ip);
    let mut b = String::new();
    let _ = writeln!(b, "add chain inet catnap {id}");
    match egress {
        Egress::Open => {
            let _ = writeln!(b, "add rule inet catnap {id} accept");
        }
        Egress::Off => {
            let _ = writeln!(
                b,
                "add rule inet catnap {id} reject with icmpx type admin-prohibited"
            );
        }
        Egress::Restricted => {
            let allow = static_allow(dests);
            let _ = writeln!(
                b,
                "add set inet catnap a_{id} {{ type ipv4_addr . inet_proto . inet_service; flags interval; }}"
            );
            let _ = writeln!(
                b,
                "add set inet catnap aa_{id} {{ type ipv4_addr; flags interval; }}"
            );
            let _ = writeln!(
                b,
                "add set inet catnap d_{id} {{ type ipv4_addr . inet_proto . inet_service; flags timeout; }}"
            );
            let _ = writeln!(
                b,
                "add set inet catnap da_{id} {{ type ipv4_addr; flags timeout; }}"
            );
            if !allow.with_ports.is_empty() {
                let _ = writeln!(
                    b,
                    "add element inet catnap a_{id} {{ {} }}",
                    allow.with_ports.join(", ")
                );
            }
            if !allow.any.is_empty() {
                let _ = writeln!(
                    b,
                    "add element inet catnap aa_{id} {{ {} }}",
                    allow.any.join(", ")
                );
            }
            for rule in [
                format!("ip daddr . meta l4proto . th dport @a_{id} accept"),
                format!("ip daddr @aa_{id} accept"),
                format!("ip daddr . meta l4proto . th dport @d_{id} accept"),
                format!("ip daddr @da_{id} accept"),
                "reject with icmpx type admin-prohibited".to_string(),
            ] {
                let _ = writeln!(b, "add rule inet catnap {id} {rule}");
            }
        }
    }
    let _ = writeln!(
        b,
        "add element inet catnap vm_policy {{ {ip} : jump {id} }}"
    );
    // Anti-spoofing: a VM may only send from its own MAC and address.
    let _ = writeln!(b, "add chain bridge catnap {id}");
    for rule in [
        format!("ether saddr != {mac} drop"),
        format!("ether type arp arp saddr ip != {ip} drop"),
        format!("ether type ip ip saddr != {ip} drop"),
        "ether type ip6 drop".to_string(),
    ] {
        let _ = writeln!(b, "add rule bridge catnap {id} {rule}");
    }
    let _ = writeln!(
        b,
        "add element bridge catnap port_policy {{ \"{tap}\" : jump {id} }}"
    );
    b
}

/// nft commands that remove what [`add_vm`] installed.
pub fn remove_vm(ip: Ipv4Addr, tap: &str, egress: Egress) -> String {
    let id = rule_id(ip);
    let mut b = String::new();
    let _ = writeln!(b, "delete element inet catnap vm_policy {{ {ip} }}");
    let _ = writeln!(b, "flush chain inet catnap {id}");
    let _ = writeln!(b, "delete chain inet catnap {id}");
    if egress == Egress::Restricted {
        for set in ["a", "aa", "d", "da"] {
            let _ = writeln!(b, "delete set inet catnap {set}_{id}");
        }
    }
    let _ = writeln!(
        b,
        "delete element bridge catnap port_policy {{ \"{tap}\" }}"
    );
    let _ = writeln!(b, "flush chain bridge catnap {id}");
    let _ = writeln!(b, "delete chain bridge catnap {id}");
    b
}

/// nft commands that let a VM reach addresses a DNS answer gave for a name
/// that matched `dest`, for `ttl`.
pub fn pin(ip: Ipv4Addr, dest: &Destination, addrs: &[Ipv4Addr], ttl: Duration) -> String {
    let id = rule_id(ip);
    let secs = ttl.as_secs().clamp(60, 86_400);
    let mut elements = Vec::new();
    let any = dest.ports.is_none();
    for addr in addrs {
        match dest.ports {
            None => elements.push(format!("{addr} timeout {secs}s")),
            Some((lo, hi)) => {
                for proto in protos(dest.proto) {
                    for port in lo..=hi {
                        elements.push(format!("{addr} . {proto} . {port} timeout {secs}s"));
                    }
                }
            }
        }
    }
    if elements.is_empty() {
        return String::new();
    }
    let set = if any { "da" } else { "d" };
    // "add" keeps an existing element's timeout; "update"-style refresh
    // isn't needed because answers are re-pinned on every lookup.
    format!(
        "add element inet catnap {set}_{id} {{ {} }}\n",
        elements.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dests(entries: &[&str]) -> Vec<Destination> {
        entries
            .iter()
            .map(|e| Destination::parse(e).unwrap())
            .collect()
    }

    #[test]
    fn base_ruleset_scopes_everything_to_the_bridge() {
        let subnet = Subnet::parse("10.88.0.0/24").unwrap();
        let text = base_ruleset("catnap0", subnet, subnet);
        assert!(text.contains("delete table inet catnap"));
        assert!(text.contains("ip daddr 10.88.0.1 udp dport 53 accept"));
        assert!(text.contains("ip daddr 169.254.169.254 drop"));
        assert!(text.contains(
            "ip saddr 10.88.0.0/24 ip daddr != 10.88.0.0/24 oifname != \"catnap0\" masquerade"
        ));
        assert!(text.contains("iifname vmap @port_policy"));
        assert!(text.contains("iifname \"cn*\" jump vm_forward"));
    }

    #[test]
    fn mesh_nat_excludes_the_whole_overlay() {
        let text = base_ruleset(
            "catnap0",
            Subnet::parse("10.88.3.0/24").unwrap(),
            Subnet::parse("10.88.0.0/16").unwrap(),
        );
        assert!(text.contains("ip daddr 10.88.3.1 udp dport 53 accept"));
        assert!(text.contains("ip saddr 10.88.0.0/16 ip daddr != 10.88.0.0/16"));
    }

    #[test]
    fn group_policy_allows_only_shared_groups() {
        use std::collections::{BTreeMap, BTreeSet};
        let a = Ipv4Addr::new(10, 88, 1, 2);
        let b = Ipv4Addr::new(10, 88, 2, 2);
        let groups = BTreeMap::from([
            ("web".to_string(), BTreeSet::from([a, b])),
            ("lonely".to_string(), BTreeSet::from([a])),
        ]);
        let old = BTreeSet::from(["gdeadbeef".to_string()]);
        let (text, current) = group_policy(&groups, &old);
        let web = group_set("web");
        assert_eq!(current, BTreeSet::from([web.clone()]));
        assert!(text.contains(&format!(
            "add element bridge catnap {web} {{ 10.88.1.2, 10.88.2.2 }}"
        )));
        assert!(text.contains(&format!("ip saddr @{web} ip daddr @{web} accept")));
        assert!(!text.contains(&group_set("lonely")));
        assert!(
            text.trim_end()
                .ends_with("delete set bridge catnap gdeadbeef")
        );
        let drop_at = text.find("add rule bridge catnap vm_forward drop").unwrap();
        assert!(drop_at > text.find(&format!("ip saddr @{web}")).unwrap());
    }

    #[test]
    fn restricted_vm_gets_sets_and_a_final_reject() {
        let ip = Ipv4Addr::new(10, 88, 0, 5);
        let text = add_vm(
            ip,
            "02:ca:0a:58:00:05",
            "cn0a580005",
            Egress::Restricted,
            &dests(&[
                "10.0.0.0/8:5432",
                "1.1.1.1:53/udp",
                "192.0.2.0/24",
                "api.example.com:443",
            ]),
        );
        assert!(text.contains(
            "add element inet catnap a_v0a580005 { 10.0.0.0/8 . tcp . 5432, 1.1.1.1/32 . udp . 53 }"
        ));
        assert!(text.contains("add element inet catnap aa_v0a580005 { 192.0.2.0/24 }"));
        assert!(
            text.trim_end()
                .lines()
                .any(|l| l
                    == "add rule inet catnap v0a580005 reject with icmpx type admin-prohibited")
        );
        assert!(text.contains("add element inet catnap vm_policy { 10.88.0.5 : jump v0a580005 }"));
        assert!(text.contains("ether saddr != 02:ca:0a:58:00:05 drop"));
        assert!(
            text.contains(
                "add element bridge catnap port_policy { \"cn0a580005\" : jump v0a580005 }"
            )
        );
        // Domain entries are pinned at lookup time, not installed up front.
        assert!(!text.contains("api.example.com"));
    }

    #[test]
    fn open_and_off_need_no_sets() {
        let ip = Ipv4Addr::new(10, 88, 0, 6);
        let open = add_vm(ip, "m", "t", Egress::Open, &[]);
        assert!(open.contains("add rule inet catnap v0a580006 accept"));
        assert!(!open.contains("add set"));
        let off = add_vm(ip, "m", "t", Egress::Off, &[]);
        assert!(off.contains("reject with icmpx"));
        assert!(!remove_vm(ip, "t", Egress::Off).contains("delete set"));
        assert!(
            remove_vm(ip, "t", Egress::Restricted).contains("delete set inet catnap da_v0a580006")
        );
    }

    #[test]
    fn pins_respect_ports_protocols_and_ttl_floor() {
        let ip = Ipv4Addr::new(10, 88, 0, 5);
        let addrs = [Ipv4Addr::new(203, 0, 113, 7), Ipv4Addr::new(203, 0, 113, 8)];
        let d = Destination::parse("api.example.com:443").unwrap();
        assert_eq!(
            pin(ip, &d, &addrs, Duration::from_secs(5)),
            "add element inet catnap d_v0a580005 { 203.0.113.7 . tcp . 443 timeout 60s, 203.0.113.8 . tcp . 443 timeout 60s }\n"
        );
        let any = Destination::parse("*.example.com").unwrap();
        assert_eq!(
            pin(ip, &any, &addrs[..1], Duration::from_secs(300)),
            "add element inet catnap da_v0a580005 { 203.0.113.7 timeout 300s }\n"
        );
        assert_eq!(pin(ip, &d, &[], Duration::from_secs(300)), "");
    }
}
