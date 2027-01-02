#!/usr/bin/env bash
# The weekly refresh and the release use the same pinned Linux verifier.
set -euo pipefail
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
version=0.77.6
# Hash of the unpacked binary on https://docs.velociraptor.app/downloads/
sha256=ebe1cb211a04037bd232c1f6e4931b5b57caf55506c653e4c8d2a515e062b29d
curl -fsSL --retry 3 --max-time 120 \
  "https://github.com/Velocidex/velociraptor/releases/download/v$version/velociraptor-v$version-linux-amd64-musl.gz" \
  -o "$tmp/vr.gz"
gzip -dc "$tmp/vr.gz" > "$tmp/vr"
echo "$sha256  $tmp/vr" | sha256sum -c -
mv "$tmp/vr" "$1"
chmod 700 "$1"
