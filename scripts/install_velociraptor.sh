#!/usr/bin/env bash
# The weekly refresh and the release use the same pinned Linux verifier.
set -euo pipefail
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
asset=velociraptor-v0.77.3-linux-amd64-musl.gz
sha256=b4699d7ecfd5c0d656d86379e41f0eb34b0f12c3cb45398f1e747f10844d7930
curl -fsSL --retry 3 --max-time 120 \
  "https://github.com/Velocidex/velociraptor/releases/download/v0.77.3/$asset" -o "$tmp/vr.gz"
echo "$sha256  $tmp/vr.gz" | sha256sum -c -
gzip -dc "$tmp/vr.gz" > "$1"
chmod 700 "$1"
