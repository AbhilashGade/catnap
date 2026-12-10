# Files, images and Nix between nodes and VMs

napd's file service moves content three ways:

- **Shares:** files and directories that nodes hand to each other by tag.
- **Images:** VM root filesystems pushed to the nodes that should run them.
- **A Nix binary cache:** each node serves its own store, and asks its peers
  for paths it doesn't have.

VMs reach all of it at `http://host.catnap/`, even VMs with no outbound
access. The service starts whenever napd runs with `--network` or `--mesh`.
On a single host, shares and the Nix cache stay local; in a mesh they move
between nodes over WireGuard.

## Shares

```sh
nap share put ./model.bin --to zone=fra          # zone=fra nodes fetch it now
nap share put ./dataset/ --to 'gpu=yes,zone=fra' # a directory, travels as tar
nap share put ./notes.txt                         # any node can fetch it when asked
nap share put ./secrets.env --group app           # only for VMs in group app
nap share ls                                      # everything known, and what's here
nap share get model.bin ./model.bin               # NAME, or NODE/NAME if ambiguous
nap share rm model.bin
```

`--to` takes tag selectors, matched against node certificate tags.
`KEY=VALUE` pairs separated by commas must all match, and `*` matches every
node. Give `--to` several times to target several sets of nodes. Nodes
whose tags match fetch the share as soon as they hear of it. Any other node
fetches it the first time someone runs `nap share get` there or a VM asks
for it.

**How content moves.** The publishing node puts a manifest in its signed
record: the name, the sha256 of the content, its size, kind, selectors and
group. Every node lists the content it holds in its record too. A node
that needs a share fetches it from any live node that holds it, not only
the publisher, so popular content spreads peer to peer. The receiving node
hashes the content as it arrives and keeps it only if the hash and size
match the signed manifest. A node that serves altered content gets the
transfer refused, and the receiver tries another holder.

Content no share refers to any more, for example after `nap share rm`, is
deleted ten minutes later.

## Images

```sh
nap image push alpine --to zone=fra     # sends ~/.catnap/rootfs/alpine
```

An image is a directory share that receivers unpack into their own
`~/.catnap/rootfs/<name>`, ready for `nap run --rootfs`. A newer version
of the same image is unpacked beside the old one and then swapped in, so a
half-unpacked tree never appears under the image's name. A directory you
made yourself under that name is never overwritten; the node logs a
warning and leaves it alone.

## Files between VMs

Inside a VM, its node's gateway is `host.catnap`:

```sh
curl -T report.pdf 'http://host.catnap/shares/report.pdf?group=app'   # publish to group app
curl http://host.catnap/shares                                        # what this VM may read
curl -O http://host.catnap/shares/report.pdf                          # download (or NODE/NAME)
```

A VM may publish only to a group it is in. `?group=` can be left out when
the VM is in exactly one group. VMs in that group read the file from any
node in the mesh, and every other VM gets 404. A VM may replace a share of
its own group, but never one published by the operator or by another group.

Shares published with `nap share put` and no `--group` are readable by
every networked VM on the nodes that know of them.

## Nix binary cache

```sh
sudo napd --network --nix-cache                  # serve /nix/store to this node's VMs
sudo napd --mesh ./edge-1 … --nix-cache          # …and to other nodes
sudo napd --mesh ./edge-1 … --nix-cache --nix-from role=builder   # only ask builder nodes
```

Each node serves its store at `http://host.catnap/nix` and signs what it
serves with its own key, `catnap-<node>`. VMs need no setup: catnap-agent
adds the substituter and the node's key to `/etc/nix/nix.conf`, so
`nix profile install`, `nix copy` and builds inside a VM pull through the
node. That works even with `--no-egress`. The mesh cache has priority 30,
so Nix tries it before cache.nixos.org.

When a VM asks for a path the node doesn't have, the node asks its peers
in parallel and checks the first answer:

- The narinfo must be signed by that peer's key. The key is in the peer's
  signed record, so only that member could have produced the signature.
- The NAR's sha256 and size must match the signed narinfo.

The node keeps the NAR and serves it signed with its own key. Signatures
the path already had, such as `cache.nixos.org-1`, are passed along. Peers
only answer from their own store and their cache, never by asking further
peers, so lookups don't bounce around the mesh. A path no peer has is
remembered as missing for 30 seconds.

**What you trust.** Trusting a node's key means trusting that node's Nix
store, and through it the stores of the peers it fetches from. Peers prove
which member answered, but not that the member's store is clean. A
compromised member could serve a modified build under a real store path. To
narrow this:

- Use `--nix-from` to ask only nodes you control closely, such as builders.
- Or don't trust the node key in VMs at all. Relayed paths keep their
  upstream signatures, so a VM that trusts only `cache.nixos.org-1` still
  fetches through the mesh, but accepts only paths upstream signed.

`--nix-store` serves another local store (a `--store` URL such as
`local?root=/srv/nix`). Only uncompressed NARs are served and relayed.

## Limits and flags

| napd flag | Default | Meaning |
|---|---|---|
| `--share-max-size` | 1G | Largest share this node fetches, or accepts from a VM |
| `--share-quota` | 20G | Fetching by tag stops once held content reaches this |
| `--nix-cache` | off | Serve the Nix store (needs `nix` on the host) |
| `--nix-store` | `/nix/store` | Store to serve |
| `--nix-from` | `*` | Tag selector for the peers asked for missing paths (repeatable) |

A node publishes at most 256 shares. Share names are 1–64 characters of
`A-Z a-z 0-9 . _ -`.

## Who can reach what

- **Gateway service** (port 80 on the gateway address): only this node's
  VMs. They are identified by their source address, which the bridge's
  anti-spoofing guarantees. The host can use `/nix` too.
- **Peer service** (TCP `gossip_port + 2`, 7948 by default, on the tunnel
  address): only mesh members, through WireGuard. A member gets a group's
  content only if its certificate grants that group, and only content
  that some share refers to. The firewall drops the port on every other
  interface.
- **Records** carry share manifests and Nix keys, and receivers verify them
  like the rest of the record. A node can only scope shares to groups its
  certificate grants, and its Nix key must be named after the node.
