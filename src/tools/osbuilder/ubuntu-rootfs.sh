#!/usr/bin/env bash
# Builds a microVM root filesystem from an Ubuntu Base tarball for the selected
# architecture (arm64 by default). SHA256SUMS is verified against Ubuntu's CD
# image signing key (pinned by fingerprint, checked in a throwaway keyring),
# then the tarball against SHA256SUMS.
set -euo pipefail

dest="${1:?usage: $0 <destination-dir> [version] [arm64|amd64|x86_64|riscv64]}"
version="${2:-26.04.1}"
arch="${3:-arm64}"
case "$arch" in
  arm64 | amd64 | riscv64) ;;
  x86_64) arch=amd64 ;;
  *)
    echo "usage: $0 <destination-dir> [version] [arm64|amd64|x86_64|riscv64]" >&2
    exit 2
    ;;
esac
series="$(echo "$version" | cut -d. -f1,2)"
base="https://cdimage.ubuntu.com/ubuntu-base/releases/$series/release"
file="ubuntu-base-$version-base-$arch.tar.gz"
# Ubuntu CD Image Automatic Signing Key (2012) <cdimage@ubuntu.com>
fpr="843938DF228D22F7B3742BC0D94AA3F0EFE21092"

if [ -d "$dest" ] && [ -n "$(ls -A "$dest")" ]; then
  echo "error: $dest already exists and is not empty" >&2
  exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export GNUPGHOME="$tmp/gnupg"
mkdir -m 700 "$GNUPGHOME"

echo "downloading $file"
curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
curl -fsSL "$base/SHA256SUMS.gpg" -o "$tmp/SHA256SUMS.gpg"
curl -fsSL "$base/$file" -o "$tmp/$file"
curl -fsSL "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$fpr" -o "$tmp/key.asc"

gpg -q --import "$tmp/key.asc" 2>/dev/null
if ! grep -qx "$fpr" <<< "$(gpg --with-colons --fingerprint | awk -F: '$1 == "fpr" { print $10 }')"; then
  echo "error: downloaded key does not have fingerprint $fpr" >&2
  exit 1
fi
if ! grep -q "^\[GNUPG:\] VALIDSIG $fpr " <<< "$(gpg --status-fd 1 --verify "$tmp/SHA256SUMS.gpg" "$tmp/SHA256SUMS" 2>/dev/null)"; then
  echo "error: SHA256SUMS signature is not valid for key $fpr" >&2
  exit 1
fi
echo "SHA256SUMS signature: OK"
(cd "$tmp" && grep " \*\{0,1\}$file\$" SHA256SUMS | shasum -a 256 -c -)

mkdir -p "$dest"
tar -xzf "$tmp/$file" -C "$dest"
# /etc/resolv.conf points at systemd-resolved, which isn't running. Guest sockets
# go out through the host (libkrun TSI), so a public resolver works.
rm -f -- "$dest/etc/resolv.conf"
echo "nameserver 1.1.1.1" > "$dest/etc/resolv.conf"
echo "rootfs ready at $dest"
