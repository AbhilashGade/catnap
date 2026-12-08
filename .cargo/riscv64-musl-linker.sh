#!/usr/bin/env bash
# Rust's riscv64 musl target does not ship a complete self-contained libc.
# Zig provides libc and compiler-rt (called libunwind rather than libgcc_s).
args=()
for arg in "$@"; do
  if [[ "$arg" == "-lgcc_s" ]]; then
    args+=("-lunwind")
  elif [[ "$arg" != "-Wl,-O1" ]]; then
    args+=("$arg")
  fi
done
exec "${ZIG:-zig}" cc -target riscv64-linux-musl -static "${args[@]}"
