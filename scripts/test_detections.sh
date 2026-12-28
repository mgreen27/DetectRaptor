#!/usr/bin/env bash
# Run the same positive and negative controls before either release path commits.
set -euo pipefail

cd "$(dirname "$0")/.."
if [[ -z "${VELOCIRAPTOR_BIN:-}" ]]; then
  if [[ -x ./velociraptor ]]; then
    VELOCIRAPTOR_BIN="$PWD/velociraptor"
  elif [[ "$(uname -s)-$(uname -m)" == Linux-x86_64 ]]; then
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    asset=velociraptor-v0.77.3-linux-amd64-musl.gz
    sha256=b4699d7ecfd5c0d656d86379e41f0eb34b0f12c3cb45398f1e747f10844d7930
    curl -fsSL --retry 3 --max-time 120 \
      "https://github.com/Velocidex/velociraptor/releases/download/v0.77.3/$asset" -o "$tmp/vr.gz"
    echo "$sha256  $tmp/vr.gz" | sha256sum -c -
    VELOCIRAPTOR_BIN="$tmp/velociraptor"
    gzip -dc "$tmp/vr.gz" > "$VELOCIRAPTOR_BIN"
    chmod 700 "$VELOCIRAPTOR_BIN"
  else
    echo "Set VELOCIRAPTOR_BIN to a host-compatible executable." >&2
    exit 1
  fi
fi
export VELOCIRAPTOR_BIN
"$VELOCIRAPTOR_BIN" version
python -m unittest discover -s tests -v
python scripts/replay_mft.py --check
