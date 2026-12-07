<p align="center">
  <img src="docs/assets/icon.png" alt="catnap icon" width="160">
</p>

# catnap

Linux microVMs on Apple Silicon, managed from Rust. VMs boot with
[libkrun](https://github.com/containers/libkrun) on Hypervisor.framework.
The layout follows Kata Containers (`src/libs`, `src/runtime-rs/crates`, `src/tools`).

| Path | Contents |
|---|---|
| `src/libs/krun-ffi` | Hand-written FFI for the libkrun C API, linked from `/opt/homebrew/lib` (override with `LIBKRUN_LIB_DIR`) |
| `src/libs/catnap-types` | VM spec, control protocol, state paths |
| `src/runtime-rs/crates/hypervisor` | `Hypervisor` trait and backends. `libkrun` (macOS, Linux) is the only one so far; Windows has none yet |
| `src/runtime-rs/crates/shim` | `catnap-shim`: one process per VM, which becomes the VM |
| `src/runtime-rs/crates/service` | `napd`: daemon listening on `~/.catnap/napd.sock` |
| `src/agent` | `catnap-agent`: static Linux binary in the guest that runs the workload and handles stop and `exec` requests over vsock |
| `src/tools/nap` | `nap`: the CLI |
| `src/tools/osbuilder` | Builds a rootfs from the Alpine minirootfs |

## Build

Requires `brew install libkrun/krun/libkrun`.

```sh
make build   # cargo build --release, then signs catnap-shim with the hypervisor entitlement
```

Use `make build` rather than plain `cargo build`: a rebuilt shim loses the
entitlement, and Hypervisor.framework refuses to start it.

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

## Limitations

- napd keeps VM state in memory. Restarting it forgets VMs, and stopping it stops running VMs.
- The rootfs directory is shared with the guest as-is, so VMs on the same directory see each other's writes.
- `nap stop` asks the guest agent to stop the workload: SIGTERM, then SIGKILL 5 seconds later inside the guest. If the agent can't be reached, napd kills the shim after 10 seconds.
