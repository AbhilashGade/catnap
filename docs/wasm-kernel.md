# Linux compiled to WebAssembly (`wasm-kernel`)

`--hypervisor wasm-kernel` (or `--wasm`) boots
[unkernel](https://github.com/pithings/unkernel), a Linux 7.x kernel built
as one WebAssembly module, under Node. The kernel's own code runs as wasm.
User programs are aarch64 Linux binaries, run by an aarch64 CPU emulator
linked into the kernel, with a JIT for hot code. No KVM,
Hypervisor.framework or nested virtualization is needed, so it runs on
any Linux host, including CI runners and other VMs.

```sh
make wasm-kernel                 # Node 24 and the unkernel SDK into target/release/wasm-kernel/
make rootfs                      # the aarch64 Alpine rootfs
$nap run --wasm --name hello --rootfs ~/.catnap/rootfs/alpine -- /bin/sh -c 'uname -a'
$nap logs hello
$nap exec -it hello -- /bin/sh
$nap run --wasm -i --name sh --rootfs ~/.catnap/rootfs/alpine -- /bin/sh
```

## How it boots

It works like the Firecracker backend, with Node in place of the VMM:

1. The shim builds the usual temporary ext4 image from the rootfs, using
   the same image cache, and injects the aarch64 `catnap-agent` and
   `spec.json`.
2. It writes an embedded launcher script and starts Node with it. The
   launcher attaches the image as `/dev/wda` and boots the kernel with
   `console=hvc0 root=/dev/wda rw init=/catnap-agent`.
3. The launcher serves Firecracker's vsock protocol on a Unix socket and
   opens guest vsock connections for it. So the agent, `nap exec`,
   `nap stop` and exit codes work exactly as on Firecracker.

The guest is always aarch64, whatever the host. Use an aarch64 rootfs; the
shim injects `catnap-agent-aarch64`, which `make build` already produces.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `CATNAP_NODE` | `target/release/wasm-kernel/node_modules/.bin/node`, then `node` on `PATH` | Node 24 or newer, which the kernel needs for JSPI |
| `CATNAP_UNKERNEL_SDK` | `target/release/wasm-kernel/node_modules/unkernel` | The unkernel npm package directory |
| `CATNAP_WEBGPU` | `target/release/wasm-kernel/node_modules/webgpu` | Dawn's WebGPU for Node, used by `--gpu` |
| `CATNAP_WASM_KERNEL` | the SDK's bundled `unkernel.wasm` | Another kernel `.wasm` built for the same SDK, such as your own build with a different kernel config |

`make wasm-kernel` pins the SDK version (`UNKERNEL_VERSION` in the
Makefile), because its API still changes between releases.

## Limits

- **Speed.** Kernel paths (syscalls, fork, file I/O) run at about wasm
  speed, but user code is emulated: expect CPU-heavy programs to run
  several times slower than on Firecracker.
- **Startup.** The first boot can take a few seconds while Node compiles
  the 13 MB kernel. In testing, later boots, image build included, took
  well under a second.
- **GPU.** `--gpu` gives the guest Vulkan 1.2 on the host GPU through
  WebGPU; see [GPUs in catnap guests](gpu.md#vulkan-in-a-wasm-kernel-guest---gpu-with-wasm-kernel).
  `--gpu-device` and `--gpu-remote` are refused.
- **Not supported.** Networking and `-p/--publish`, hot mounts and macOS
  hosts. The macOS limit
  is because the image is built with Linux e2fsprogs, as for the other
  image backends.
- **Memory.** Guest memory is allocated by Node as the guest touches it, and
  it is not returned until the VM exits.
