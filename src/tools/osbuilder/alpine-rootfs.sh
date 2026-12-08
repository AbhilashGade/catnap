#!/usr/bin/env bash
# Builds a microVM root filesystem from the latest stable Alpine Linux
# minirootfs for the selected architecture (aarch64 by default). The tarball
# is checked against the SHA-256 that Alpine publishes next to it.
set -euo pipefail

dest="${1:?usage: $0 <destination-dir> [aarch64|x86_64|riscv64]}"
arch="${2:-aarch64}"
case "$arch" in
  aarch64 | x86_64 | riscv64) ;;
  *)
    echo "usage: $0 <destination-dir> [aarch64|x86_64|riscv64]" >&2
    exit 2
    ;;
esac
base="https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/$arch"

if [ -d "$dest" ] && [ -n "$(ls -A "$dest")" ]; then
  echo "error: $dest already exists and is not empty" >&2
  exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fsSL "$base/latest-releases.yaml" -o "$tmp/releases.yaml"
file="$(awk -v arch="$arch" '$1 == "file:" && $2 ~ ("^alpine-minirootfs-.*-" arch "\\.tar\\.gz$") { print $2; exit }' "$tmp/releases.yaml")"
if [ -z "$file" ]; then
  echo "error: no minirootfs entry in $base/latest-releases.yaml" >&2
  exit 1
fi

echo "downloading $file"
curl -fsSL "$base/$file" -o "$tmp/$file"
curl -fsSL "$base/$file.sha256" -o "$tmp/$file.sha256"
(cd "$tmp" && shasum -a 256 -c "$file.sha256")

mkdir -p "$dest"
tar -xzf "$tmp/$file" -C "$dest"
# Guest sockets go out through the host (libkrun TSI), so a public resolver works.
[ -s "$dest/etc/resolv.conf" ] || echo "nameserver 1.1.1.1" > "$dest/etc/resolv.conf"
echo "rootfs ready at $dest"
