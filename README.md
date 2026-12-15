<p align="center">
  <img src="docs/assets/icon.png" alt="catnap icon" width="160">
</p>

# catnap

Linux microVMs on Apple Silicon and Linux hosts, managed from Rust. Backends
include [libkrun](https://github.com/containers/libkrun), Firecracker, QEMU,
and Cloud Hypervisor, plus a Linux kernel compiled to WebAssembly that runs
anywhere Node does. Guests can use a GPU. The layout follows Kata Containers
(`src/libs`, `src/runtime-rs/crates`, `src/tools`).

| Path | Contents |
|---|---|
| `src/libs/krun-ffi` | Hand-written FFI for the libkrun C API, linked from `/opt/homebrew/lib` (override with `LIBKRUN_LIB_DIR`) |
| `src/libs/catnap-types` | VM spec, control protocol, state paths |
| `src/runtime-rs/crates/hypervisor` | `Hypervisor` trait and backends: libkrun on macOS/Linux, Firecracker on Linux x86_64/ARM64, QEMU or Cloud Hypervisor for RISC-V 64, and wasm-kernel (unkernel under Node) |
| `src/runtime-rs/crates/shim` | `catnap-shim`: one process per VM, which becomes the VM |
| `src/runtime-rs/crates/service` | `napd`: daemon listening on `~/.catnap/napd.sock` |
| `src/agent` | `catnap-agent`: static Linux binary in the guest that runs the workload and handles stop and `exec` requests over vsock |
| `src/tools/nap` | `nap`: the CLI |
| `src/tools/catnap-index` | Live trigram search over text and spreadsheets, with a Unix-socket CLI and benchmark |
| `src/tools/osbuilder` | Builds a rootfs from the Alpine minirootfs |

## Build

Requires libkrun and Zig (for RISC-V musl libc). On macOS:

```sh
brew install libkrun/krun/libkrun zig
```

Then:

```sh
make build   # release host/guest binaries, then signs catnap-shim
```

Use `make build` rather than plain `cargo build`: a rebuilt shim loses the
entitlement, and Hypervisor.framework refuses to start it. The build produces
a host `catnap-index`, static musl agents for aarch64/x86_64/RISC-V 64, and
matching indexers under `target/release/guest-tools/<architecture>/`. See
`src/tools/catnap-index/README.md` for search and benchmark commands.

## Use

```sh
make rootfs                      # Alpine rootfs in ~/.catnap/rootfs/alpine
target/release/napd &
nap=target/release/nap
$nap run --name hello --rootfs ~/.catnap/rootfs/alpine -- /bin/sh -c 'uname -a; sleep 600'
$nap ps
$nap logs hello
$nap exec hello -- uname -a       # run a command in the running VM
$nap exec -it hello -- /bin/sh    # interactive shell in the running VM
$nap stop hello                  # orderly shutdown; --force kills it
$nap rm hello

# Interactive shell on this terminal, no daemon needed
$nap run -i --name sh --rootfs ~/.catnap/rootfs/alpine -- /bin/sh
```

Guests reach the network through the host using libkrun's transparent socket
impersonation (TSI). Publish a guest port with `-p HOST:GUEST`. Without `-p`,
libkrun exposes every port the guest listens on.

Firecracker, QEMU and Cloud Hypervisor guests get a network interface when
napd runs with `--network`. Each VM gets an address on a host bridge, NAT, a
DNS proxy and an egress policy:

```sh
sudo napd --network
nap run --net --hypervisor firecracker --name web --rootfs ~/.catnap/rootfs/alpine -- wget -qO- example.com
nap run --allow api.openai.com:443 --hypervisor firecracker --name agent --rootfs … -- ./agent
nap run --no-egress --hypervisor firecracker --name box --rootfs … -- ./untrusted
```

VMs can't reach the cloud metadata address or spoof addresses, and reach
each other only when they share a `--group`. Hosts can join a mesh
(`napd --mesh`): WireGuard between nodes with CA-signed identities, gossip
membership, and a VXLAN overlay so VMs on different hosts share groups and
`<vm>.catnap` names. See [VM networking and egress control](docs/networking.md).

Nodes hand each other files and VM images by tag (`nap share put --to
zone=fra`, `nap image push`), verified against signed sha256 digests and
fetched from whichever node already holds them. `napd --nix-cache` serves the
host's Nix store to VMs and to other nodes, and VMs exchange files within
their groups at `http://host.catnap/`. See
[Files, images and Nix](docs/files.md).

A mesh can run a control plane: Paxos-replicated desired state on three or
more control nodes, users authenticated with CA-issued certificates over
mutual TLS, and relationship-based access control (`nap rel add
'namespace:prod#deployer@group:ops#member'`) checked on every write. See
[Control plane](docs/control-plane.md).

## Hypervisor and architecture selection

libkrun remains the default on macOS and Linux x86_64/ARM64. Choose another
backend per VM; the selection is stored in `spec.json`:

```sh
# Native Linux x86_64/ARM64 with Firecracker (requires KVM and a guest kernel).
export CATNAP_FIRECRACKER_KERNEL=/path/to/vmlinux
$nap run --name fc --hypervisor firecracker --rootfs ~/.catnap/rootfs/alpine -- /bin/true

# RISC-V 64 through QEMU (KVM on RISC-V hosts, TCG emulation otherwise).
make rootfs-riscv64
export CATNAP_QEMU_RISCV64_KERNEL=/path/to/riscv64/vmlinux
$nap run --name rv --hypervisor qemu-riscv64 --rootfs ~/.catnap/rootfs/alpine-riscv64 -- /bin/true

# Experimental RISC-V 64 Cloud Hypervisor (requires RISC-V KVM, AIA, Smstateen).
export CATNAP_CLOUD_HYPERVISOR_KERNEL=/path/to/riscv64/Image
$nap run --name ch --hypervisor cloud-hypervisor --rootfs ~/.catnap/rootfs/alpine-riscv64 -- /bin/true
```

The image-based backends support boot, logs, agent exec, exit codes, and stop.
They cache unmodified base images (1 GiB default LRU-style limit), avoid a
redundant rootfs clone, and reduce serial/vsock waits to speed warm boots. With
`napd --network` they get networking with egress control (`--net`, `--allow`,
`--no-egress`). They don't yet support hot mounts or published ports. See
[hypervisor requirements and limitations](docs/hypervisors.md).

## GPUs

```sh
# libkrun: virtio-gpu with Vulkan forwarded to the host GPU (Metal on Apple Silicon).
$nap run --gpu --name vk --rootfs ~/.catnap/rootfs/ubuntu-26.04 -- vulkaninfo --summary

# Firecracker: pass a whole NVIDIA GPU bound to vfio-pci through to the guest.
$nap run --hypervisor firecracker --gpu-device 0000:01:00.0 --memory 16384 \
    --name cuda --rootfs ~/.catnap/rootfs/ubuntu-cuda -- nvidia-smi

# Stock Firecracker: forward CUDA calls over vsock to a SCUDA server on the host.
$nap run --hypervisor firecracker --gpu-remote --name cuda --rootfs ~/.catnap/rootfs/ubuntu-scuda -- ./matmul
```

`--gpu-device` also works with QEMU and Cloud Hypervisor. Passthrough with
Firecracker needs a Firecracker build that includes its VFIO support, which is
still in review upstream; `--gpu-remote` works with stock Firecracker but is
slower and covers only the CUDA calls SCUDA implements. See
[GPUs in catnap guests](docs/gpu.md) for host setup, guest requirements and
trade-offs.

## Linux compiled to WebAssembly

```sh
make wasm-kernel   # Node 24 and the unkernel SDK, once
$nap run --wasm --name hello --rootfs ~/.catnap/rootfs/alpine -- uname -a
```

`--wasm` (short for `--hypervisor wasm-kernel`) boots
[unkernel](https://github.com/pithings/unkernel), a Linux kernel compiled
to WebAssembly, under Node, with no KVM or hardware virtualization. The
guest runs aarch64 programs on an emulated CPU and gets the usual agent,
so `logs`, `exec`, `stop` and exit codes work. With `--gpu`, guest Vulkan
runs on the host GPU through WebGPU. See
[Linux compiled to WebAssembly](docs/wasm-kernel.md).

## Live file and spreadsheet search

`catnap-index` watches a directory and provides grep-like, smart-case regex
search over file names, text, CSV/TSV rows, and spreadsheet cells. Normal editor
saves replace the indexed version, including Excel and LibreOffice's atomic
temp-file-and-rename saves. A spreadsheet hit includes its cell address, such as
`'Q1 2025'!B2540`.

```sh
index=target/release/catnap-index
$index serve /path/to/files --socket /tmp/catnap-index.sock &

# Fixed-string search (-F), and regex search (the default).
$index search --socket /tmp/catnap-index.sock -F 'Overdue'
$index search --socket /tmp/catnap-index.sock 'INV-2024-\d+'

# Restrict paths, return full counters as JSON, or reconcile remote-side edits.
$index search --socket /tmp/catnap-index.sock --path '\.xlsx$' --json 'Acme'
$index rescan --socket /tmp/catnap-index.sock
$index stats --socket /tmp/catnap-index.sock

# One search without starting a server.
$index once /path/to/files -F 'Overdue'
```

The index uses per-chunk trigrams, tiered immutable segments, tombstoned file
versions, and regex verification. It is in memory and rebuilds after restart.
The host binary is `target/release/catnap-index`; `make build` also produces a
static Linux binary at `target/release/guest-tools/catnap-index`.

| Format | Content search after editing |
|---|---|
| XLSX, XLSM, XLSB, XLS, ODS | Yes, with sheet and cell locations |
| CSV, TSV, text, Markdown | Yes, with row or line locations |
| PDF | Yes, embedded text by page |
| DOCX | Yes, main-document paragraphs and tables |
| PNG, JPEG, TIFF, BMP, GIF, WebP | Yes, through local Tesseract OCR |
| MP4, MOV, MKV, WebM, AVI, MP3, WAV, M4A, FLAC, OGG, AIFF | Yes, audio transcript through FFmpeg + local whisper.cpp |

OCR and transcription need external local tools and are slower than the 200 ms
file-update target. Transcription requires `CATNAP_WHISPER_MODEL`; scanned PDFs
do not automatically run page OCR, and video search covers the audio track, not
visual content. See [document and media extraction](docs/media-extraction.md)
for setup, supported extensions, environment variables, and resource limits.

The 1,242-file release benchmark on an M3 Max measured these save-to-searchable
latencies with one scan thread on local APFS:

| Change | p50 | p95 | 200 ms target |
|---|---:|---:|---|
| Invoice XLSX (14.5 KiB) | 11.08 ms | 12.18 ms | Met |
| Ledger XLSX (512.2 KiB) | 55.03 ms | 56.75 ms | Met |
| Export XLSX (2.49 MiB) | 239.88 ms | 272.42 ms | Missed; parsing dominates |
| CSV rewritten | 11.52 ms | 11.58 ms | Met |
| Markdown saved | 11.51 ms | 11.57 ms | Met |
| File deleted | 11.32 ms | 12.04 ms | Met |

An indexed `Overdue` search returned 1,142 files, including 1,042 XLSX files, in
0.919 ms at p50. `grep -rlF Overdue` took 365.512 ms, returned only the 100 CSV
files, and could not read the workbooks. These are local Mac measurements, not a
one-vCPU Linux or rclone/FUSE guarantee. Remote-side changes can require
`rescan`; filesystem events only observe writes through the mounted kernel.

See the [search guide](src/tools/catnap-index/README.md),
[implementation overview](docs/catnap-index.md), and
[full benchmark report](docs/benchmarks/catnap-index-m3-max-local.json). The
standalone CLI is available now; `nap mount --index` and `nap search`
convenience integration are not wired up yet.

## Limitations

- napd keeps VM state in memory. Restarting it forgets VMs, and stopping it stops running VMs.
- The rootfs directory is shared with the guest as-is, so VMs on the same directory see each other's writes.
- `nap stop` asks the guest agent to stop the workload: SIGTERM, then SIGKILL 5 seconds later inside the guest. If the agent can't be reached, napd kills the shim after 10 seconds.
