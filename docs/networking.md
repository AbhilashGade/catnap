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
- **VMs are isolated from each other.** Bridge ports are isolated, so one VM
  can't reach another, even by name. Cross-host overlay networking and
  tag-based rules between VMs are the next stage.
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

## Requirements and interactions

- **Tools:** root (or `CAP_NET_ADMIN`), iproute2, and nftables with the
  `nft` command. napd turns on IPv4 forwarding
  (`net.ipv4.ip_forward=1`).
- **Other firewalls:** another firewall with a dropping `FORWARD` policy,
  such as Docker's or some distributions' defaults, also sees VM traffic.
  nftables accepts a packet only if every base chain accepts it. Allow
  `catnap0` there, for example with
  `iptables -I FORWARD -i catnap0 -j ACCEPT` and
  `iptables -I FORWARD -o catnap0 -m state --state RELATED,ESTABLISHED -j ACCEPT`.
- **Port 53:** the DNS proxy listens on the gateway address only, so it
  doesn't conflict with a resolver on `127.0.0.53`.
- **Backends:** libkrun and wasm-kernel refuse `--net`. libkrun guests
  already have outbound networking through TSI, and catnap can't restrict
  it.

## Testing without KVM

`tests/net/run.sh` (run as root) exercises everything above on any Linux host.
It builds a "host" and an "internet" network namespace, runs napd, and starts
VMs through a stand-in Firecracker that relays napd's real TAP devices into a
namespace standing in for the guest. The bridge, nftables rules, NAT and DNS
proxy under test are the real ones.
