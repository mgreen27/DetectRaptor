"""Check shipped YARA bundles in place using self-matches and inert positive and negative probes."""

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
    "macos_process_bundle": "full_macos_process.yar",
    "webshell_bundle": "webshells.yar",
}
# Review these pairs when a rule is retired. Never derive the expected
# signature or input from the candidate. All seven fixtures are plain text.
PROBES = {
    "full_windows_file.yar.gz": (
        "BINARYALERT_Malware_Windows_Moonlightmaze_Custom_Sniffer", "/var/tmp/gogo"),
    "full_linux_file.yar.gz": (
        "JPCERTCC_Elf_Plead", "ioctl TIOCSWINSZ error\nCPortForwardManager\nCFileManager"),
    "full_macos_file.yar.gz": (
        "VOLEXITY_Apt_Malware_Macos_Lightspy_Plist",
        "com.apple.update_tmp_agent\n/Applications/AppleUpdates/update\n<key>RunAtLoad</key>"),
    "webshells.yar": (
        "VOLEXITY_Webshell_Aspx_Regeorg", "every office needs a tool like Georg"),
    "full_windows_process.yar": (
        "VOLEXITY_Apt_Malware_Win_Applejeus_Oct22", "HijackingLib.dll"),
    "full_linux_process.yar": (
        "VOLEXITY_Apt_Malware_Elf_Verdantbamboo_Paths", "bin/Release/net8.0/linux-x64/native/server"),
    "full_macos_process.yar": (
        "VOLEXITY_Apt_Malware_Macos_Vpnclient_Cc_Oct23",
        "New file imported successfully.\nError in importing the File."),
}
PROCESS_BENIGN = ("DetectRaptor weekly validation\nLibrary.dll\nbin/Release/net8.0/linux-x64/native/client\n"
                  "New file imported successfully.")
FILE_BENIGN = "Quarterly office supplies and expenses. Estimated paper cost per month."
MAX_BYTES = 30_000_000
# Data is both the original rules and their scan target. A match must come from
# the bundle itself, independently of the weekly positive-control rule.
QUERY = f"""
    LET Body <= read_file(filename=Bundle, accessor=Accessor, length={MAX_BYTES})
    SELECT basename(path=Bundle) AS Filename, Rule, len(list=Body) AS Bytes
    FROM yara(rules=Body, accessor='data', files=Body, number=10)
    LIMIT 1
"""

# Scan the unmodified bundle. An injected rule would mask a false positive
# on the benign text. Multiple strings from the same rule count once.
PROBE_QUERY = f"""
    LET Body <= read_file(filename=Bundle, accessor=Accessor, length={MAX_BYTES})
    LET Hits(Target) = SELECT Rule
        FROM yara(rules=Body, accessor='data', files=Target, number=100)
        GROUP BY Rule
    LET PositiveHits <= SELECT * FROM Hits(Target=Probe)
    LET BenignHits <= SELECT * FROM Hits(Target=Benign)
    SELECT len(list=Body) AS Bytes, PositiveHits.Rule AS Positive, BenignHits.Rule AS Benign
    FROM scope()
"""


def _scan(binary, path, query, label, *args):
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
         *args, query], capture_output=True, text=True, timeout=130, check=True)
    hits = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    # Velociraptor can log a YARA error even when the command exits zero.
    if ("[ERROR]" in result.stderr or "ERROR:" in result.stderr
            or len(hits) != 1 or not isinstance(hits[0], dict) or hits[0].get("Bytes") != size):
        raise ValueError(f"Expected one full-length YARA {label} for {path.name}")
    return hits[0]


def self_match(binary, path):
    hit = _scan(binary, path, QUERY, "self-match")
    if hit.get("Filename") != path.name or not hit.get("Rule"):
        raise ValueError(f"Expected one full-length YARA self-match for {path.name}")
    return [{"Filename": hit["Filename"].removesuffix(".gz")}]


def probe_match(binary, path):
    """Require the reviewed rule alone on its fixture and silence on benign text."""
    expected, probe = PROBES[path.name]
    if path.name.endswith("_process.yar"):
        label, benign = "process probe", PROCESS_BENIGN
    else:
        label = "webshell probe" if path.name == "webshells.yar" else "file probe"
        benign = FILE_BENIGN
    hit = _scan(binary, path, PROBE_QUERY, label,
                "--env", f"Probe={probe}", "--env", f"Benign={benign}")
    if hit.get("Positive") != [expected] or hit.get("Benign") != []:
        raise ValueError(f"YARA {label} failed for {path.name}. Expected {expected} "
                         f"on positive text only. Observed {hit}")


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
        path = root / "yara" / filename
        actual[key] = self_match(binary, path)
        probe_match(binary, path)
        print(json.dumps(actual[key], indent=2))
    if actual != expected:
        raise ValueError("YARA validation did not match the golden file.")


if __name__ == "__main__":
    try:
        validate(ROOT, sys.argv[1])
    except (OSError, EOFError, ValueError, zlib.error, subprocess.SubprocessError) as error:
        sys.exit(f"YARA validation failed: {error}")
    print("YARA validation passed.")
