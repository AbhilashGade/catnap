# microvm

Linux microVMs on Apple Silicon, managed from Rust. VMs boot with
[libkrun](https://github.com/containers/libkrun) on Hypervisor.framework.
The layout follows Kata Containers (`src/libs`, `src/runtime-rs/crates`, `src/tools`).

| Path | Contents |
|---|---|
| `src/libs/krun-ffi` | Hand-written FFI for the libkrun C API, linked from `/opt/homebrew/lib` (override with `LIBKRUN_LIB_DIR`) |
| `src/libs/microvm-types` | VM spec, control protocol, state paths |
| `src/runtime-rs/crates/hypervisor` | Safe wrapper around a libkrun context |
| `src/runtime-rs/crates/shim` | `microvm-shim`: one process per VM, which becomes the VM |
| `src/runtime-rs/crates/service` | `microvmd`: daemon listening on `~/.microvm/microvmd.sock` |
| `src/tools/mvm` | `mvm`: the CLI |
| `src/tools/osbuilder` | Builds a rootfs from the Alpine minirootfs |

## Build

Requires `brew install libkrun/krun/libkrun`.

```sh
make build   # cargo build --release, then signs microvm-shim with the hypervisor entitlement
```

Use `make build` rather than plain `cargo build`: a rebuilt shim loses the
entitlement, and Hypervisor.framework refuses to start it.

## Use

```sh
make rootfs                      # Alpine rootfs in ~/.microvm/rootfs/alpine
target/release/microvmd &
mvm=target/release/mvm
$mvm run --name hello --rootfs ~/.microvm/rootfs/alpine -- /bin/sh -c 'uname -a; sleep 600'
$mvm ps
$mvm logs hello
$mvm stop hello                  # orderly shutdown; --force kills it
$mvm rm hello

# Interactive shell on this terminal, no daemon needed
$mvm run -i --name sh --rootfs ~/.microvm/rootfs/alpine -- /bin/sh
```

Guests reach the network through the host using libkrun's transparent socket
impersonation (TSI). Publish a guest port with `-p HOST:GUEST`. Without `-p`,
libkrun exposes every port the guest listens on.

## Limitations

- microvmd keeps VM state in memory. Restarting it forgets VMs, and stopping it stops running VMs.
- The rootfs directory is shared with the guest as-is, so VMs on the same directory see each other's writes.
- `mvm stop` can't shut a guest down cleanly yet. libkrun presses a virtual GPIO power key, but the libkrunfw 5.6.4 kernel has no gpio-keys input driver, so the guest never sees it. microvmd sends SIGKILL after 10 seconds.
- Guest commands and environment values can't contain double quotes: libkrun passes them on the kernel command line. Use single quotes instead.
