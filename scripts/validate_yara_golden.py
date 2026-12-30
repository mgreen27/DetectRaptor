"""Verify the six golden self-matches directly from the shipped rule bundles."""

import gzip
import json
from pathlib import Path
import subprocess
import sys
import zlib


ROOT = Path(__file__).resolve().parents[1]
BUNDLES = {
    "windows_file_bundle": "full_windows_file.yar.gz",
    "linux_file_bundle": "full_linux_file.yar.gz",
    "macos_file_bundle": "full_macos_file.yar.gz",
    "windows_process_bundle": "full_windows_process.yar",
    "linux_process_bundle": "full_linux_process.yar",
    "webshell_bundle": "webshells.yar",
}
MAX_BYTES = 30_000_000
# Data is both the original rules and their scan target. A match must come from
# the bundle itself, independently of the weekly positive-control rule.
QUERY = f"""
    LET Body <= read_file(filename=Bundle, accessor=Accessor, length={MAX_BYTES})
    SELECT basename(path=Bundle) AS Filename, Rule, len(list=Body) AS Bytes
    FROM yara(rules=Body, accessor='data', files=Body, number=10)
    LIMIT 1
"""


def self_match(binary, path):
    compressed = path.suffix == ".gz"
    if compressed:
        # Independently verify the uncompressed length and gzip checksum.
        with gzip.open(path, "rb") as stream:
            size = len(stream.read(MAX_BYTES + 1))
    else:
        size = path.stat().st_size
    if not 0 < size <= MAX_BYTES:
        raise ValueError(f"Invalid bundle length for {path.name}: {size}")

    result = subprocess.run(
        [binary, "-v", "query", "--timeout=120", "--format=jsonl",
         "--env", f"Bundle={path}", "--env", "Accessor=" + ("gzip" if compressed else "file"),
         QUERY], capture_output=True, text=True, timeout=130, check=True)
    hits = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    # Velociraptor can log a YARA error even when the command exits zero.
    if ("[ERROR]" in result.stderr or "ERROR:" in result.stderr
            or len(hits) != 1 or not isinstance(hits[0], dict)
            or hits[0].get("Filename") != path.name or not hits[0].get("Rule")
            or hits[0].get("Bytes") != size):
        raise ValueError(f"Expected one full-length YARA self-match for {path.name}")
    return [{"Filename": hits[0]["Filename"].removesuffix(".gz")}]


def _expected(root):
    expected = json.loads((root / "golden/validate_yara.json").read_text(encoding="utf-8"))
    if not isinstance(expected, dict):
        raise ValueError("Invalid YARA golden file.")
    return expected


def validate_feed(root, outputs, binary):
    """Apply the release self-matches owned by one weekly feed."""
    # The checkout supplies the expectations, even for a candidate in staging.
    expected = _expected(ROOT)
    for key, filename in BUNDLES.items():
        if f"yara/{filename}" in outputs:
            if self_match(binary, root / "yara" / filename) != expected.get(key):
                raise ValueError(f"{filename} did not match the golden file.")


def validate(root, binary):
    expected = _expected(root)
    actual = {}
    for key, filename in BUNDLES.items():
        print(f"=== {key.replace('_', ' ')} ===", flush=True)
        actual[key] = self_match(binary, root / "yara" / filename)
        print(json.dumps(actual[key], indent=2))
    if actual != expected:
        raise ValueError("YARA validation did not match the golden file.")


if __name__ == "__main__":
    try:
        validate(ROOT, sys.argv[1])
    except (OSError, EOFError, ValueError, zlib.error, subprocess.SubprocessError) as error:
        sys.exit(f"YARA validation failed: {error}")
    print("YARA validation passed.")
