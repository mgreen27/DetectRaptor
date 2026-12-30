#!/usr/bin/env bash
# Run the same positive and negative controls before either release path commits.
set -euo pipefail

cd "$(dirname "$0")/.."
if [[ $# -eq 2 && "$1" == --refresh-weekly ]]; then
  weekly="$2"
elif [[ $# -gt 1 || ( $# -eq 1 && "$1" != --refresh-driver-yara ) ]]; then
  echo "Usage: $0 [--refresh-driver-yara | --refresh-weekly {projects,webshell,process,file}]" >&2
  exit 2
fi

if [[ -z "${VELOCIRAPTOR_BIN:-}" ]]; then
  if [[ -x ./velociraptor ]]; then
    VELOCIRAPTOR_BIN="$PWD/velociraptor"
  elif [[ "$(uname -s)-$(uname -m)" == Linux-x86_64 ]]; then
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    VELOCIRAPTOR_BIN="$tmp/velociraptor"
    bash scripts/install_velociraptor.sh "$VELOCIRAPTOR_BIN"
  else
    echo "Set VELOCIRAPTOR_BIN to a host-compatible executable." >&2
    exit 1
  fi
fi
export VELOCIRAPTOR_BIN
"$VELOCIRAPTOR_BIN" version

# Each project and Forge family stages, replays and verifies its own output.
unset DETECTRAPTOR_DRIVER_CANDIDATE
if [[ "${1:-}" == --refresh-weekly ]]; then
  python scripts/weekly_feeds.py "$weekly"
  if [[ "$weekly" != projects && "$weekly" != driver ]]; then
    exit 0
  fi
fi
if [[ "${1:-}" == --refresh-driver-yara || "${2:-}" == projects ]]; then
  python scripts/weekly_feeds.py driver
fi

# The shipped artifact (new or retained) and every other detection must pass.
python -m unittest discover -s tests -v
python scripts/replay_mft.py --check
