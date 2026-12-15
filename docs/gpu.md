# GPUs in catnap guests

catnap gives a guest a GPU in one of four ways, depending on the backend:

| Flag | Backends | What the guest sees | Host |
|---|---|---|---|
| `--gpu` | `libkrun` | A virtio-gpu device; Vulkan calls are forwarded to the host GPU (Venus) | macOS on Apple Silicon (Metal through MoltenVK), Linux with a Vulkan driver |
| `--gpu` | `wasm-kernel` | Vulkan 1.2 from unkernel's guest driver, rendered on the host GPU through WebGPU (Dawn) | Linux with a Vulkan driver |
| `--gpu-device ADDR` | `firecracker`, `qemu-riscv64`, `cloud-hypervisor` | The real PCI device, such as an NVIDIA GPU, passed through with VFIO | Linux with an IOMMU |
| `--gpu-remote [HOST:PORT]` | `firecracker`, `cloud-hypervisor` | No device: CUDA calls go over vsock to a [SCUDA](https://github.com/kevmo314/scuda) server that holds the GPU | Any Linux host with an NVIDIA driver; works with stock Firecracker |

The backends reject a flag they cannot honor instead of booting without
the GPU.

## Shared Vulkan on libkrun (`--gpu`)

```sh
$nap run --gpu --memory 4096 --name vk --rootfs ~/.catnap/rootfs/ubuntu-26.04 -- vulkaninfo --summary
```

- libkrun must be built with GPU support. Homebrew's `libkrun/krun/libkrun`
  is. If it is not, the VM fails to start with "this libkrun was built
  without GPU support".
- The guest needs Mesa's Venus Vulkan driver (`mesa-vulkan-drivers` on
  Ubuntu and Debian). The Alpine minirootfs does not include it. Use
  `make rootfs-ubuntu`, or install Mesa in your own rootfs.
- Only Vulkan is forwarded. OpenGL works through Zink on top of Venus. CUDA
  is not available this way.
- The GPU's host-visible memory window fills the rest of the guest's 63 GiB
  address space after RAM, capped at host RAM. This is how krunkit sizes it.
  Override it with `CATNAP_GPU_SHM_MIB`.
- `CATNAP_VIRGL_FLAGS` replaces the virglrenderer flags. The default is
  `192`, which is `VIRGLRENDERER_VENUS | VIRGLRENDERER_NO_VIRGL`. On some Linux
  hosts you may need to add `VIRGLRENDERER_USE_EGL` (`1`), giving `193`.

## PCI passthrough with VFIO (`--gpu-device`)

The guest gets exclusive use of the whole device, with its native driver:
the NVIDIA driver, CUDA and `nvidia-smi` work as on bare metal. The device is
gone from the host while the VM runs.

### 1. Prepare the host (once)

1. Enable the IOMMU in firmware (VT-d or AMD-Vi) and on the kernel command
   line: `intel_iommu=on iommu=pt` (AMD enables it by default).
2. Find the GPU and every function in its IOMMU group. NVIDIA cards usually
   have an audio function at `.1`, and the whole group must go to VFIO:

   ```sh
   lspci -Dnn | grep -i nvidia
   ls /sys/bus/pci/devices/0000:01:00.0/iommu_group/devices
   ```

3. Bind those functions to `vfio-pci`. Stop anything that holds the GPU
   first (Xorg, `nvidia-persistenced`, DCGM):

   ```sh
   sudo modprobe vfio-pci
   for dev in 0000:01:00.0 0000:01:00.1; do
     echo "$dev" | sudo tee /sys/bus/pci/devices/$dev/driver/unbind
     echo vfio-pci | sudo tee /sys/bus/pci/devices/$dev/driver_override
     echo "$dev" | sudo tee /sys/bus/pci/drivers_probe
   done
   ```

   To make this permanent, use `vfio-pci.ids=10de:xxxx,10de:yyyy` on the
   kernel command line.
4. Give the user that runs napd access to `/dev/vfio/vfio` and
   `/dev/vfio/<group>`. Also raise its locked-memory limit: VFIO pins all
   guest RAM (`ulimit -l unlimited`, or `LimitMEMLOCK=infinity` in a
   systemd unit).

Before booting, catnap checks that each device exists, is bound to a VFIO
driver, and has an IOMMU group node, and names the device that fails.

### 2. Prepare the guest

- **Kernel**: the image-based backends boot your own kernel. It needs PCI
  (`CONFIG_PCI`, `CONFIG_PCI_MSI`) and loadable module support, plus the
  usual catnap requirements in [hypervisors.md](hypervisors.md). Firecracker's
  stock microVM kernel configs leave PCI out.
- **Rootfs**: install the NVIDIA driver built for that exact guest kernel,
  for example the open kernel modules plus the user-space libraries. Include
  `nvidia-smi` and any CUDA libraries you need.
- **Memory**: give the guest more RAM than the workload needs on its own. The
  driver and the GPU's BAR mappings use some of it.

The agent mounts `/proc`, `/sys` and `/dev` when the kernel starts it
directly, so the driver can be loaded from the workload command:

```sh
$nap run --name cuda --hypervisor firecracker --gpu-device 0000:01:00.0 \
    --cpus 8 --memory 16384 --rootfs ~/.catnap/rootfs/ubuntu-cuda -- \
    /bin/sh -c 'modprobe nvidia && nvidia-modprobe -u -c=0 && nvidia-smi'
```

Repeat `--gpu-device` for several GPUs, or for the GPU's other functions.

### Backend notes

**Firecracker.** Upstream Firecracker releases do not include VFIO
passthrough yet. It is in review as
[firecracker-microvm/firecracker#5870](https://github.com/firecracker-microvm/firecracker/pull/5870).
catnap uses that PR's interface: it starts Firecracker with `--enable-pci` and
lists each device under `"vfio": [{"id": "gpu0", "sbdf": "0000:01:00.0"}]`
in the config file. Point `CATNAP_FIRECRACKER` at a Firecracker built from
that branch. A stock release fails at startup with an unknown-field or
unknown-flag error. Limits in that PR: only MSI-X devices (no INTx), no
option ROMs, no BAR relocation, and no snapshots of VMs with VFIO devices.
Current NVIDIA data-center and recent GeForce GPUs use MSI-X.

**QEMU (`qemu-riscv64`).** Each device becomes `-device vfio-pci,host=ADDR`
on the virt machine's PCIe bus. Passthrough needs KVM, so in practice a
riscv64 host. catnap refuses VFIO with TCG.

**Cloud Hypervisor.** Each device becomes `--device
path=/sys/bus/pci/devices/ADDR/`. The backend is still riscv64-only in
catnap.

**libkrun.** libkrun has no PCI passthrough. Use `--gpu` there, or use
Firecracker on Linux.

**wasm-kernel.** The kernel runs in WebAssembly and has no PCI bus, so
`--gpu-device` and `--gpu-remote` don't apply. Use `--gpu`, below.

## Vulkan in a wasm-kernel guest (`--gpu` with `wasm-kernel`)

```text
guest Vulkan app -> Vulkan loader -> unkernel's driver (libvulkan_kw.so)
  -> vsock port 1018 -> unkernel's WebGPU renderer in Node
  -> Dawn (the webgpu package) -> host Vulkan driver -> GPU
```

```sh
make wasm-kernel   # also installs the webgpu package (Dawn)
$nap run --wasm --gpu --memory 2048 --name vk --rootfs ~/.catnap/rootfs/ubuntu-26.04 -- vulkaninfo --summary
```

- The guest gets a Vulkan 1.2 device named `kwvk (WebGPU: <host GPU>)`, for
  compute and rendering (headless, or X11/Wayland with frames read back).
  There is no CUDA or OpenCL on this path.
- catnap copies unkernel's guest driver and its manifest out of the kernel
  `.wasm` it boots into the guest image, so they always match the kernel. The
  rootfs must provide glibc and the Vulkan loader (`libvulkan1`, plus
  `vulkan-tools` for `vulkaninfo`); Alpine's musl will not load the driver.
  catnap warns when the rootfs has no `libvulkan.so.1`.
- The host needs a Vulkan driver: NVIDIA's proprietary driver, or Mesa for
  AMD and Intel (Mesa's llvmpipe works with no GPU at all, slowly). The
  launcher prints the adapter it picked and fails if there is none.
- unkernel ships this renderer in its browser entry only. catnap runs that
  entry under Node with Dawn providing `navigator.gpu`, which unkernel does
  not document for Node. The pinned SDK and `webgpu` versions in the
  Makefile are the ones this was tested with.
- Every Vulkan call crosses vsock to the host, and the program around it runs
  on unkernel's emulated CPU, so expect far less speed than native Vulkan.
  `CATNAP_WEBGPU` points at another `webgpu` package directory.

## CUDA over vsock with SCUDA (`--gpu-remote`)

Use this to give a stock Firecracker guest CUDA. The guest gets no PCI device
and needs no NVIDIA kernel driver: SCUDA's client library intercepts CUDA
calls in the guest and sends them to `scuda-server`, a host process that holds
the GPU. Several VMs can share one GPU this way, which passthrough cannot do.

```text
guest: CUDA app + libscuda.so ──TCP──▶ catnap-agent 127.0.0.1:14833
       ──vsock port 14833──▶ host: catnap-shim ──TCP──▶ scuda-server ──▶ GPU
```

1. On the host, build SCUDA and start its server where it can see the GPU.
   It listens on port 14833 unless `SCUDA_PORT` says otherwise:

   ```sh
   scuda-server   # or: docker run --gpus all -p 14833:14833 <your scuda image>
   ```

2. In the guest rootfs, install `libscuda.so` built from the same SCUDA
   version as the server, and the CUDA user-space libraries your program
   links. Put the library at `/usr/local/lib/libscuda.so`, `/usr/lib/libscuda.so`
   or `/opt/scuda/libscuda.so` and catnap preloads it. Anywhere else, pass
   `-e LD_PRELOAD=/path/to/libscuda.so`.
3. Boot with `--gpu-remote`, optionally followed by the server's address
   (default `127.0.0.1:14833`):

   ```sh
   $nap run --hypervisor firecracker --gpu-remote --name cuda \
       --rootfs ~/.catnap/rootfs/ubuntu-scuda -- ./matmul
   $nap exec cuda -- ./bench           # exec sessions get the same setup
   ```

The agent brings up the guest's loopback interface, listens on
`127.0.0.1:14833`, and relays each connection to host vsock port 14833. The
shim forwards it to the server. The workload and every `nap exec` get
`SCUDA_SERVER=127.0.0.1:14833`, plus `LD_PRELOAD` when the library is found,
unless they set those themselves.

Trade-offs:

- **Speed.** Every CUDA call is a round trip and every copy crosses vsock and
  TCP, so programs that make many small calls or move a lot of memory run far
  slower than on a passed-through GPU. Large kernels on data already on the
  GPU suffer least.
- **Coverage.** Only the calls SCUDA implements work. Check its test folder
  for working examples before relying on a framework.
- **Isolation.** The guest talks to a host process that holds the GPU, so
  `scuda-server` is part of the trust boundary. Run one per tenant if VMs
  must not share state.
- **libkrun.** libkrun guests already have networking, so `--gpu-remote` is
  refused there: set `SCUDA_SERVER` to an address of the host that the guest
  can reach, and preload the library yourself.
