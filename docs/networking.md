# VM networking and egress control

libkrun guests reach the network through TSI without any setup (see the
README). The image-based backends — Firecracker, QEMU and Cloud Hypervisor —
boot with no network interface unless napd gives them one:

```sh
sudo napd --network                 # once per host, as root
nap run --net        --hypervisor firecracker --name web   --rootfs … -- …   # full outbound access
nap run --allow api.openai.com:443 --allow '*.github.com' \
                     --hypervisor firecracker --name agent --rootfs … -- …   # allow-list only
nap run --no-egress  --hypervisor firecracker --name box   --rootfs … -- …   # nothing out
nap ps                              # ADDRESS column shows each VM's address
```

`--allow` and `--no-egress` imply `--net`. Networking needs napd, so it can't
be combined with `nap run -i`.

## What napd sets up

- A bridge, `catnap0`, holding the first address of the VM subnet
  (`--subnet`, default `10.88.0.0/24`). It is every VM's gateway and DNS
  server.
- One TAP device per VM on the bridge (`cn` + the address in hex). The VM's
  `eth0` gets the next free address, with a MAC derived from it
  (`02:ca:` + address bytes). A VM keeps its address across restarts when
  it is still free.
- Outbound traffic is masqueraded behind the host's address.
- A DNS proxy on the gateway, forwarding to the host's resolver
  (`--dns-upstream` to override). It answers `<vm>.catnap` with the address
  of any networked VM on this host.
- Two nftables tables, `inet catnap` and `bridge catnap`, recreated whenever
  napd starts. Rules and TAP devices left by an earlier napd are removed
  then, and a VM's rules and device go away when it exits.

Inside the guest, catnap-agent configures `eth0` (address, netmask, MTU,
default route), writes `/etc/resolv.conf`, `/etc/hosts` and `/etc/hostname`,
and sets the hostname to the VM's name. The guest kernel needs virtio-net and
IPv4. VMs get no IPv6.

## Egress policy

| Flag | Outbound traffic | DNS |
|---|---|---|
| `--net` | anything | everything resolves |
| `--allow DEST` (repeatable) | only the listed destinations | only listed names resolve; others get REFUSED |
| `--no-egress` | nothing | only `<vm>.catnap` names |

These hold whatever the policy:

- **No cloud metadata.** The metadata address, `169.254.169.254`, is always
  blocked.
- **No inbound connections.** Nothing outside the host can open a connection
  to a VM; replies to the VM's own connections still come back. Use the host
  as a relay if you need to reach a service in a VM.
- **VMs are isolated from each other** unless they share a group (below).
  `<vm>.catnap` names still resolve, but connecting fails.
- **No spoofing.** A VM may only send from its own MAC and address. Packets
  with any other source, including another VM's address, are dropped at the
  bridge, and IPv6 frames are dropped too.
- **Refusals fail fast.** A blocked connection is rejected with
  "administratively prohibited", so programs fail at once instead of timing
  out.

### Allow-list entries

`--allow` takes `HOST[:PORT[-PORT]][/tcp|/udp]`:

| Entry | Allows |
|---|---|
| `api.openai.com:443` | that name, TCP 443 |
| `*.github.com` | any name under github.com (not github.com itself), every port |
| `10.0.0.0/8:5432` | that network, TCP 5432 |
| `1.1.1.1:53/udp` | that address, UDP 53 |
| `203.0.113.7:8000-8100` | that address, TCP 8000–8100 |
| `192.0.2.0/24` | that network, every port and protocol |

A port without a protocol means TCP. No port means every port, both TCP and
UDP for names, every protocol for networks. A domain entry may span at most
64 ports.

**How domain entries work.** napd's DNS proxy forwards the lookup, then adds
the addresses in the answer to the VM's allow sets, for the answer's TTL but
at least 60 seconds. It does this before replying, so the VM's first
connection goes through. Two consequences:

- The VM must resolve the name through the proxy, which is the default
  resolver. Connecting to a hard-coded address only works when that address
  was allowed some other way.
- The allowance is per address, not per name. If an allowed name shares an
  address with other sites, as on a CDN, the VM can reach those other sites
  on the same port while the pin lasts. Tighter control needs TLS SNI
  inspection, which catnap doesn't do.

## Groups

`--group NAME` (repeatable; implies `--net`) puts a VM in a group. VMs that
share a group can reach each other on any port, on this host or, in a mesh,
on any other node. Every other VM-to-VM packet is dropped at the bridge.
Groups only open traffic between VMs; egress policy still decides what a VM
can reach outside.

```sh
nap run --name db  --group app --no-egress … -- postgres
nap run --name api --group app --allow api.stripe.com:443 … -- ./api   # reaches db.catnap:5432
nap run --name job --net … -- ./job                                    # can't reach db or api
```

A VM can't get around this by sending to the gateway's MAC and letting the
host route the packet back onto the bridge: the host drops anything a VM
hands it that is addressed to another overlay address.

## Multi-host mesh

Several hosts running napd can join one network. VMs on every node get
addresses in one overlay (default `10.88.0.0/16`, a `/24` per node),
resolve each other as `<vm>.catnap`, and reach each other when they share a
group.

```sh
# On a trusted machine (keep the CA directory offline if you can):
nap mesh init ./ca
nap mesh issue --ca ./ca --name edge-1 --slot 1 --tag zone=fra --group app --out ./edge-1
nap mesh issue --ca ./ca --name edge-2 --slot 2 --tag zone=ams --group app --out ./edge-2
# Copy each node's directory to it, then:
sudo napd --mesh ./edge-1 --advertise 203.0.113.10
sudo napd --mesh ./edge-2 --advertise 203.0.113.11 --join 203.0.113.10
nap peers                     # nodes, their state, tags and VMs
```

**How it works.**

- **Identity.** Every node holds a certificate signed by the cluster's CA.
  The certificate fixes its name, slot (and so its VM subnet and tunnel
  address), signing key, WireGuard key, tags, and the groups its VMs may
  join.
- **Underlay.** Nodes talk over WireGuard (UDP 51820) using the keys in
  their certificates. Without the kernel module, pass a userspace
  implementation, e.g. `--wg-userspace "wireguard-go -f"` or
  `--wg-userspace "boringtun-cli -f --disable-drop-privileges"`.
- **Membership.** SWIM gossip ([Foca](https://docs.rs/foca)) runs inside the
  tunnel on UDP 7946 and tracks who is alive. Every 2 seconds each node also
  swaps its full state with a random live member over TCP 7947, and pushes
  its own record to every member as soon as its VMs change.
- **Joining.** `--join` contacts an existing member's join service on TCP
  7946 on the underlay. It takes and returns only signed records, so a new
  node learns its first peers' keys without trusting the network.
- **Overlay.** A VXLAN device, `cnvx0` (VNI 4242), sits on the bridge and
  runs over WireGuard. Its forwarding table gets a flood entry per live peer
  and an entry per remote VM's MAC. The VM MTU drops to 1370 to fit both
  headers.

**Locality.** Gossip and transfers prefer nearby nodes. A node's zone is
its certificate's `zone` tag; `napd --locality TAG` picks another tag.
- **Anti-entropy:** three in four rounds pick a peer in the node's own zone
  when there is one. The rest pick any peer, so zones still converge.
- **Change pushes:** a node's changes go at once to every peer in its zone
  and to one random peer in each other zone. That peer passes it on within
  its zone.
- **Shares and Nix:** holders in the node's own zone are asked first,
  others only if none of them has it.

Nodes without the tag count as their own zone and are always told
directly.

**What a node can and can't claim.** Each node publishes one record: its
endpoint and its VMs (name, address, MAC, groups). The node signs it with
the key in its certificate, and every other node checks it before using it:

- The signature must match the certificate, and the certificate must be
  signed by the CA, current, and not revoked. A relaying node can pass a
  record on but can't change it.
- Every VM address must be inside the node's own `/24`. Each MAC must
  match the address it belongs to, and each group must be one the
  certificate grants.
- Versions only go up, so an old record can't be replayed over a newer one.
  Two certificates for the same slot are refused (`nap mesh issue` won't
  issue them either).
- Inside the tunnel, frames from a peer must carry source addresses from
  that peer's subnet, so a member can't put frames on the overlay as
  another node's VMs.

So a stolen node key lets an attacker lie only about that node's own VMs,
within its own subnet and granted groups, until the certificate is revoked.
The CA key is the root of trust: whoever holds it can add nodes.

**Revoking a node.**

```sh
nap mesh revoke --ca ./ca edge-2          # by name or serial; writes ./ca/crl.json
cp ./ca/crl.json <any member's mesh dir>/  # picked up within seconds
```

The revocation list is signed by the CA and spreads through sync. Each
member drops the revoked node, removes its WireGuard peer and forwarding
entries, and refuses its records from then on. Certificates also expire
(`--days`, default 365).

**Ports.** Allow UDP 51820 (WireGuard) and TCP 7946 (join) between nodes on
the underlay. Gossip, sync and the peer file service only run inside the
tunnel.

**Files.** Nodes also hand each other files, VM images and Nix store paths,
and VMs exchange files within their groups through `host.catnap`. See
[Files, images and Nix](files.md).

## Requirements and interactions

- **Tools:** root (or `CAP_NET_ADMIN`), iproute2, and nftables with the
  `nft` command. napd turns on IPv4 forwarding
  (`net.ipv4.ip_forward=1`).
- **br_netfilter:** when it is loaded (as on most Docker and Kubernetes
  hosts), traffic switched across the bridge also passes the IP firewall
  hooks. catnap's rules account for that.
- **Other firewalls:** another firewall with a dropping `FORWARD` policy,
  such as Docker's or some distributions' defaults, also sees VM traffic.
  nftables accepts a packet only if every base chain accepts it. Allow
  `catnap0` there, for example with
  `iptables -I FORWARD -i catnap0 -j ACCEPT` and
  `iptables -I FORWARD -o catnap0 -m state --state RELATED,ESTABLISHED -j ACCEPT`.
- **Ports 53 and 80:** the DNS proxy and the file service listen on the
  gateway address only, so they don't conflict with services on the host's
  other addresses. VMs may always reach both, whatever their egress
  policy. `host.catnap` names the gateway, and no VM may be called `host`.
- **Backends:** libkrun and wasm-kernel refuse `--net`. libkrun guests
  already have outbound networking through TSI, and catnap can't restrict
  it.

## Testing without KVM

`tests/net/run.sh` (run as root) exercises everything above on any Linux host.
It builds a "host" and an "internet" network namespace, runs napd, and starts
VMs through a stand-in Firecracker that relays napd's real TAP devices into a
namespace standing in for the guest. The bridge, nftables rules, NAT and DNS
proxy under test are the real ones.

`tests/net/mesh.sh` does the same for the mesh with three namespaces as three
nodes. It checks membership, cross-host traffic by group, shares, images,
files between VMs, the Nix cache, the control plane (logins, permissions,
Paxos failover and catch-up, revoked users), overlay source filtering, and
revocation.
Point `WG_USERSPACE` at a userspace WireGuard if the kernel has none.
