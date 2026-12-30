"""Check one YARA Forge feed independently before promoting its outputs."""

import base64
import gzip
import json
import re
import subprocess
import zlib

import yaml

import validate_yara_golden


# Uncompressed read limits in the static vql/YaraFile.yaml.
FILE_LIMITS = {"windows": 30_000_000, "linux": 2_000_000, "macos": 1_000_000}
PROCESS = {"windows": "Win", "linux": "Linux", "macos": "Macos"}
RULE = re.compile(rb"(?m)^(?:(?:private|global)\s+)*rule\s+(\w+)")
PUBLIC = re.compile(rb"(?m)^(?:global\s+)?rule\s+(\w+)")


def file_rules(path):
    limit = FILE_LIMITS[path.name.split("_")[1]]
    try:
        with gzip.open(path, "rb") as stream:
            data = stream.read(limit + 1)
    except (EOFError, zlib.error) as error:
        raise ValueError(f"Invalid file output: {path.name}") from error
    if len(data) > limit:
        raise ValueError(f"Oversized file bundle {path.name}")
    return data


def public_rules(path):
    data = file_rules(path) if path.suffix == ".gz" else path.read_bytes()
    return set(PUBLIC.findall(data))


def public_count(path):
    return len(public_rules(path))


def source_rules(path):
    """The first count is for the package. Later counts are per contributor."""
    raw = path.read_bytes()
    count = re.search(rb"(?m)^\s*\* Number of Rules:\s*(\d+)", raw)
    names = RULE.findall(raw)
    if not names or not count or len(names) != int(count[1]):
        raise ValueError(f"Missing or incomplete YARA Forge source in {path.name}")
    return set(names)


def _replay(binary, path, data):
    if not PUBLIC.search(data):
        raise ValueError(f"No public YARA rule in {path.name}")
    # A bad YARA module can log an error and still exit zero. Put a positive
    # control first so an existing match cannot consume the first hit.
    accessor = "gzip" if path.suffix == ".gz" else "file"
    query = rf"""
        LET Body <= read_file(filename=Bundle, accessor='{accessor}', length={len(data)})
        SELECT Rule, len(list=Body) AS Bytes
        FROM yara(rules='rule DetectRaptor_Weekly_Control {{ condition: true }}\n' + Body,
                  vars=dict(filepath='weekly-fixture'), accessor='data',
                  files='DetectRaptor weekly validation', number=1)
        WHERE Rule = 'DetectRaptor_Weekly_Control'
        LIMIT 1
    """
    result = subprocess.run(
        [binary, "-v", "query", "--format=jsonl", "--env", f"Bundle={path}", query],
        capture_output=True, text=True, timeout=120, check=True)
    hits = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    if ("ERROR:yara:" in result.stderr or "[ERROR]" in result.stderr
            or hits != [{"Rule": "DetectRaptor_Weekly_Control", "Bytes": len(data)}]):
        raise ValueError(f"Native YARA replay failed for {path.name}: {result.stderr[-1200:]}")
    if path.name.endswith("_process.yar"):
        validate_yara_golden.process_match(binary, path)


def validate(root, feed, binary):
    """Check the output files from a single job without requiring other feeds."""
    try:
        _validate(root, feed, binary)
    except (yaml.YAMLError, KeyError, IndexError, TypeError, EOFError, zlib.error) as error:
        raise ValueError(f"Invalid {feed} output: {error}") from error


def _validate(root, feed, binary):
    directory = root / "yara"
    if feed == "file":
        source = source_rules(directory / "yara-rules-full.yar")
        for platform in FILE_LIMITS:
            path = directory / f"full_{platform}_file.yar.gz"
            data = file_rules(path)
            names = set(RULE.findall(data))
            if not names <= source:
                raise ValueError(f"Inconsistent file bundle {path.name}")
            _replay(binary, path, data)
    elif feed == "process":
        for platform, label in PROCESS.items():
            path = directory / f"full_{platform}_process.yar"
            data = path.read_bytes()
            yaml_path = root / "vql" / f"YaraProcess{label}.yaml"
            parameters = yaml.safe_load(yaml_path.read_bytes())["parameters"]
            embedded, = [p["default"] for p in parameters if p["name"] == "YaraRule"]
            # Match the whitespace normalization applied by yaraprocess.py.
            expected = "".join(line.rstrip() + "\n" for line in data.decode().splitlines())
            if embedded != expected:
                raise ValueError(f"Empty or inconsistent process rules in {yaml_path.name}")
            _replay(binary, path, data)
    elif feed == "webshell":
        path = directory / "webshells.yar"
        data = path.read_bytes()
        artifact = yaml.safe_load((root / "vql/YaraWebshell.yaml").read_bytes())
        encoded, = re.findall(r'base64decode\(string="([^"]+)"\)', artifact["sources"][0]["query"])
        if gzip.decompress(base64.b64decode(encoded, validate=True)) != data:
            raise ValueError("Empty or inconsistent webshell rules")
        _replay(binary, path, data)
    else:
        raise ValueError(f"Unknown YARA Forge feed: {feed}")
