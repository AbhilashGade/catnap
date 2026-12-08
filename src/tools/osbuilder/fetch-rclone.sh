#!/usr/bin/env bash
# Downloads an official rclone release for `nap mount --remote` (arm64 by
# default). SHA256SUMS must carry a valid signature from rclone's release key
# (pinned fingerprint, checked in a throwaway keyring), and the zip must match it.
set -euo pipefail

version=v1.76.0
fpr=FBF737ECE9F8AB18604BD2AC93935E02FF3B54FA
out=${1:?usage: fetch-rclone.sh OUTDIR [arm64|amd64|x86_64|riscv64]}
arch=${2:-arm64}
case "$arch" in
  arm64 | amd64) ;;
  riscv64)
    echo "error: rclone $version has no official linux-riscv64 binary; build it from source with Go instead" >&2
    exit 1
    ;;
  x86_64) arch=amd64 ;;
  *)
    echo "usage: fetch-rclone.sh OUTDIR [arm64|amd64|x86_64|riscv64]" >&2
    exit 2
    ;;
esac
base=https://downloads.rclone.org/$version
dir=rclone-$version-linux-$arch
file=$dir.zip

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GNUPGHOME=$tmp/gnupg
mkdir -m 700 "$GNUPGHOME"

curl -fsSL "$base/$file" -o "$tmp/$file"
curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
curl -fsSL "$base/SHA256SUMS.gpg" -o "$tmp/SHA256SUMS.gpg"
curl -fsSL https://rclone.org/KEYS -o "$tmp/KEYS"

gpg -q --import "$tmp/KEYS" 2>/dev/null
if ! grep -q "^\[GNUPG:\] VALIDSIG $fpr " <<< "$(gpg --status-fd 1 --verify "$tmp/SHA256SUMS.gpg" "$tmp/SHA256SUMS" 2>/dev/null)"; then
  echo "error: SHA256SUMS signature is not valid for key $fpr" >&2
  exit 1
fi
(cd "$tmp" && grep " $file\$" SHA256SUMS | shasum -a 256 -c -)

unzip -q -o "$tmp/$file" -d "$tmp"
mkdir -p "$out"
install -m 0755 "$tmp/$dir/rclone" "$out/rclone"
echo "installed verified rclone $version in $out"
