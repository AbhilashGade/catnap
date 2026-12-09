# Hypervisor backends and guest architectures

libkrun remains the default on macOS and Linux x86_64/aarch64. Select another
backend per VM with `nap run --hypervisor`; the choice is persisted in
`spec.json`, so one `napd` can manage VMs using different VMMs.

| Backend | Host requirements | Guest architecture | Root device |
|---|---|---|---|
| `libkrun` (default) | macOS Hypervisor.framework, or Linux KVM on x86_64/aarch64 | Host architecture | Directory over virtio-fs |
| `firecracker` | Linux KVM on x86_64/aarch64, `/dev/kvm` | Host architecture | Temporary ext4 image |
| `qemu-riscv64` | Linux; KVM on a riscv64 host or TCG emulation elsewhere | riscv64 | Temporary ext4 image |
| `cloud-hypervisor` | Experimental: riscv64 Linux/KVM, AIA and Smstateen | riscv64 | Temporary ext4 image |
| `wasm-kernel` | Linux with Node 24 (no KVM needed) | aarch64, emulated | Temporary ext4 image |

GPU support differs by backend. libkrun offers virtio-gpu with Venus
(`--gpu`), and wasm-kernel offers Vulkan over WebGPU (`--gpu`). Firecracker, QEMU and Cloud Hypervisor pass host PCI devices
through with VFIO (`--gpu-device`). Firecracker and Cloud Hypervisor can
also forward CUDA calls to a SCUDA server over vsock (`--gpu-remote`). See [gpu.md](gpu.md). The `wasm-kernel`
backend is described in [wasm-kernel.md](wasm-kernel.md).

Firecracker does not support RISC-V. Cloud Hypervisor's RISC-V support is
experimental and hardware-specific; QEMU is the portable RISC-V development
option. None of the process-based backends is available on Windows.

## Common image-based setup

Firecracker, QEMU, and Cloud Hypervisor need:

- `cp`, `mkfs.ext4`, and `debugfs` (normally from e2fsprogs) on the host;
- an uncompressed guest kernel with serial console, ext4, virtio-block, and
  virtio-vsock support;
- a rootfs directory and workload binaries built for the guest architecture.

The shim creates a temporary sparse ext4 image without modifying the source
rootfs, then injects the matching static `catnap-agent` and `spec.json` with
`debugfs`. Changes to that per-VM image are discarded when the VM exits. This
differs from libkrun's persistent per-VM directory root.

Unmodified base images are cached by a SHA-256 fingerprint of the source tree's
paths, types, modes, owners, sizes, timestamps, and symlink targets. A cache hit
uses a reflink-capable sparse copy when the filesystem supports it and applies
only the guest-specific files. Source changes during a build invalidate that
build. If cache preparation fails, the shim falls back to the original full
copy-and-format path.

- `CATNAP_IMAGE_CACHE` overrides the cache directory. The default is
  `$CATNAP_HOME/image-cache`, or `~/.catnap/image-cache`.
- `CATNAP_IMAGE_CACHE_MAX_BYTES` sets the logical cache limit (default 1 GiB).
  Older entries are pruned, and cache hits refresh their timestamps.
- The kernel boots with `quiet`; workload console output remains available.
  `panic=-1` avoids a one-second reboot delay after PID 1 exits.
- The guest agent flushes its real exit code into the per-VM image, and the shim
  reads it after the VMM exits rather than returning Firecracker/QEMU's status.

Build all guest agents and indexers with `make build`. ARM64 and x86_64 use
Rust's bundled `rust-lld`; RISC-V static linking additionally requires Zig on
`PATH` because Rust's RISC-V musl target does not ship a complete libc. Set
`ZIG=/path/to/zig` to override the executable.

```sh
make build
```

On a Linux host without libkrun, a process-backend-only shim can be built with
`cargo build --release -p shim --no-default-features`. The normal build keeps
libkrun enabled by default.

The resulting agents are `target/release/catnap-agent-aarch64`,
`catnap-agent-x86_64`, and `catnap-agent-riscv64`. `CATNAP_AGENT` overrides the
selected path when using a custom agent.

Build an Alpine rootfs for another architecture with:

```sh
make rootfs-x86_64
make rootfs-riscv64
```

## Firecracker on x86_64 or ARM64 Linux

Install Firecracker and give the user read/write access to `/dev/kvm`. Set the
kernel path, then select the backend per VM:

```sh
export CATNAP_FIRECRACKER_KERNEL=/path/to/aarch64-or-x86_64/vmlinux
# Optional when the binary is not on PATH:
export CATNAP_FIRECRACKER=/path/to/firecracker

target/release/napd &
target/release/nap run --name fc \
  --hypervisor firecracker \
  --rootfs ~/.catnap/rootfs/alpine \
  -- /bin/sh -c 'uname -m; sleep 600'
```

`CATNAP_FIRECRACKER_KERNEL` defaults to `kernels/<host-arch>/vmlinux` next to
`catnap-shim`. Firecracker's userspace vsock UDS is proxied to catnap's normal
`agent.sock`, so `nap exec` and orderly `nap stop` use the existing protocol.

## QEMU RISC-V 64

Install `qemu-system-riscv64` and a RISC-V kernel. QEMU uses KVM on a riscv64
host when `/dev/kvm` exists and TCG otherwise. Override that selection with
`CATNAP_QEMU_ACCEL=kvm` or `CATNAP_QEMU_ACCEL=tcg`.

```sh
export CATNAP_QEMU_RISCV64_KERNEL=/path/to/riscv64/vmlinux
# Optional when the executable has a different name/location:
export CATNAP_QEMU_RISCV64=/path/to/qemu-system-riscv64

target/release/napd &
target/release/nap run --name rv \
  --hypervisor qemu-riscv64 \
  --rootfs ~/.catnap/rootfs/alpine-riscv64 \
  -- /bin/sh -c 'uname -m; sleep 600'
```

QEMU's `vhost-vsock-pci` device requires `/dev/vhost-vsock` on the host, including
under TCG. The default kernel path is `kernels/riscv64/vmlinux` next to the shim.

## Cloud Hypervisor RISC-V 64 (experimental)

Cloud Hypervisor requires a riscv64 Linux host with KVM, the AIA interrupt
controller, and the Smstateen extension. It does not emulate RISC-V on x86_64 or
ARM64 hosts. Follow [Cloud Hypervisor's RISC-V
instructions](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/riscv.md)
to build a compatible VMM and guest kernel.

```sh
export CATNAP_CLOUD_HYPERVISOR=/path/to/cloud-hypervisor
export CATNAP_CLOUD_HYPERVISOR_KERNEL=/path/to/riscv64/Image

target/release/napd &
target/release/nap run --name ch \
  --hypervisor cloud-hypervisor \
  --rootfs ~/.catnap/rootfs/alpine-riscv64 \
  -- /bin/sh -c 'uname -m; sleep 600'
```

Cloud Hypervisor's userspace vsock socket uses the same host protocol as
Firecracker, and is likewise proxied to `agent.sock`.

## Current process-backend limits

The first Firecracker/QEMU/Cloud Hypervisor implementation covers boot, console
logs, the guest agent, `nap exec`, workload exit codes, and orderly/forced stop.
It deliberately rejects explicit port mappings and unknown directory shares.

- No `nap mount`, remote rclone mounts, or live directory hotplugging yet.
- No `-p/--publish`. Without `--net` the VMs boot with no network
  interface. With `napd --network` and `--net`, `--allow` or `--no-egress`,
  they get a TAP device on napd's bridge with NAT and egress policy (see
  [networking.md](networking.md)).
- One agent vsock listener per VM.
- No virtio-gpu (`--gpu`). Use VFIO passthrough (`--gpu-device`) instead.
- Temporary image-root changes are not copied back to the host directory.

Use libkrun when you need the existing virtio-fs, mount, or TSI networking
features; use these backends with `--net` when outbound traffic must be
controlled. Kernel/KVM boot integration requires a compatible Linux host; macOS
CI performs compile and configuration tests only.
