#!/usr/bin/env bash
# The weekly refresh, the release and the Windows check use the same pinned version.
set -euo pipefail
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
version=0.77.6
# Hashes of the unpacked binaries on https://docs.velociraptor.app/downloads/
if [[ "${OS:-}" == Windows_NT ]]; then
  build=windows-amd64.exe
  sha256=7b7e345f920fdb5cce6929f65be94e581d292d6f9d834d9c65b9cacbad732863
else
  build=linux-amd64-musl
  sha256=ebe1cb211a04037bd232c1f6e4931b5b57caf55506c653e4c8d2a515e062b29d
fi
curl -fsSL --retry 3 --max-time 120 \
  "https://github.com/Velocidex/velociraptor/releases/download/v$version/velociraptor-v$version-$build.gz" \
  -o "$tmp/vr.gz"
gzip -dc "$tmp/vr.gz" > "$tmp/vr"
echo "$sha256  $tmp/vr" | sha256sum -c -
mv "$tmp/vr" "$1"
chmod 700 "$1"
