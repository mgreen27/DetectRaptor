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

# Keep the candidate out of the commit and ZIP globs until native replay passes.
# This function runs in an if condition, so every failure is checked explicitly.
refresh_driver_yara() (
  stage="$(mktemp -d "$PWD/vql/.driver-yara.XXXXXXXX")" || exit 1
  trap 'rm -rf "$stage"' EXIT
  candidate="$stage/LolDriversYara.yaml"
  (cd scripts && python loldrivers_yara.py --output "$candidate") || exit 1
  [[ -f "$candidate" && -s "$candidate" ]] || exit 1
  DETECTRAPTOR_DRIVER_CANDIDATE="$candidate" PYTHONPATH="$PWD/tests${PYTHONPATH:+:$PYTHONPATH}" \
    python -m unittest -v test_loldrivers_yara || exit 1
  mv "$candidate" vql/LolDriversYara.yaml
)

unset DETECTRAPTOR_DRIVER_CANDIDATE
if [[ "${1:-}" == --refresh-weekly ]]; then
  python scripts/weekly_feeds.py "$weekly"
  # Each Forge workflow publishes just its own verified family.
  if [[ "$weekly" != projects ]]; then
    exit 0
  fi
fi
if [[ $# -gt 0 ]] && ! refresh_driver_yara; then
  if [[ ! -f vql/LolDriversYara.yaml || ! -s vql/LolDriversYara.yaml ]]; then
    echo "::error::Driver YARA refresh failed and no previous artifact is available." >&2
    exit 1
  fi
  warning="Driver YARA refresh failed. Keeping the previous LolDriversYara.yaml for full validation. Its indicators may be stale."
  echo "::warning file=vql/LolDriversYara.yaml::$warning" >&2
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    echo "**$warning**" >> "$GITHUB_STEP_SUMMARY" || echo "Could not write the job summary." >&2
  fi
fi

# The shipped artifact (new or retained) and every other detection must pass.
python -m unittest discover -s tests -v
python scripts/replay_mft.py --check
