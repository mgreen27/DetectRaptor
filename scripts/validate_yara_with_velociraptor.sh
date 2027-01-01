#!/usr/bin/env bash
# Keep the existing workflow entry point. Validation never extracts a rules file.
set -euo pipefail
binary="${1:-${VELOCIRAPTOR_BIN:-./velociraptor}}"
if [[ ! -x "$binary" ]]; then
  echo "Velociraptor binary is not executable: $binary" >&2
  exit 1
fi
exec python3 "$(dirname "${BASH_SOURCE[0]}")/validate_yara_golden.py" "$binary"
