#!/usr/bin/env python3
"""Compile LOLDrivers' raw-file hash rules into an index for native VQL hash()."""

import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path
import re
import tempfile
import zlib

import requests
import yaml

from base_functions import record_source


ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "templates" / "YaraLolDrivers.template"
OUTPUT = ROOT / "vql" / "LolDriversYara.yaml"
SOURCE = "https://raw.githubusercontent.com/magicsword-io/LOLDrivers/refs/heads/main/detections/yara/"
INVENTORY = "https://api.github.com/repos/magicsword-io/LOLDrivers/contents/detections/yara?ref=main"
FEEDS = {
    "malicious": "yara-rules_mal_drivers.yar",
    "vulnerable driver": "yara-rules_vuln_drivers_strict.yar",
}
LENGTHS = {"SHA256": 64, "SHA1": 40, "MD5": 32}

# Accept only the exact, single raw-file comparison used by the upstream
# generator. Reject additional conditions or any unrecognised rule.
HEADER = re.compile(r'\s*import\s+"hash"\s*(?://[^\n]*\n\s*)*')
RULE = re.compile(
    r'rule\s+(?P<name>LOLDrivers_\w+)\s*\{\s*meta:\s*'
    r'source\s*=\s*"(?P<source>yaml/[\w-]+\.yaml)"\s*'
    r'category\s*=\s*"(?P<category>[^"]+)"\s*'
    r'digest_type\s*=\s*"raw-file-(?P<algorithm>SHA256|SHA1|MD5)"\s*'
    r'hash\s*=\s*"(?P<digest>[0-9a-fA-F]+)"\s*condition:\s*'
    r'hash\.(?P<function>sha256|sha1|md5)\(0,\s*filesize\)\s*==\s*"(?P=digest)"\s*\}\s*'
)


def parse_rules(text, category):
    header = HEADER.match(text)
    if not header or header.end() == len(text):
        raise ValueError(f"Empty or unexpected {category} rules")
    offset = header.end()
    while offset < len(text):
        match = RULE.match(text, offset)
        if not match:
            raise ValueError(f"Unsupported {category} rule at offset {offset}")
        digest = match["digest"].lower()
        algorithm = match["algorithm"]
        if (match["category"] != category or match["function"] != algorithm.lower()
                or len(digest) != LENGTHS[algorithm]):
            raise ValueError(f"Inconsistent metadata in {match['name']}")
        yield {
            "Rule": match["name"],
            "Meta": {"source": match["source"], "category": category,
                     "digest_type": "raw-file-" + algorithm, "hash": digest},
        }
        offset = match.end()


def render(feeds):
    index = {}
    for category in FEEDS:
        for row in parse_rules(feeds[category], category):
            # Different driver records can have the same digest.
            index.setdefault(row["Meta"]["hash"], []).append(row)
    payload = json.dumps(index, separators=(",", ":"), sort_keys=True).encode()
    encoded = base64.b64encode(gzip.compress(payload, compresslevel=9, mtime=0)).decode()
    template = TEMPLATE.read_text(encoding="utf-8")
    if template.count("%digest_index%") != 1:
        raise ValueError("Expected one LOLDrivers digest index")
    result = template.replace("%digest_index%", encoded)
    if yaml.safe_load(result)["name"] != "DetectRaptor.Windows.Detection.Yara.LolDrivers":
        raise ValueError("Unexpected driver scan artifact name")
    return result


def associations(artifact):
    """Map each category and digest to its distinct source/rule pairs."""
    try:
        encoded, = re.findall(r'base64decode\(string="([^"]+)"\)', artifact)
        index = json.loads(gzip.decompress(base64.b64decode(encoded, validate=True)))
        groups = {category: {} for category in FEEDS}
        for digest, entries in index.items():
            if not entries:
                raise ValueError("Missing driver attribution")
            for entry in entries:
                meta = entry["Meta"]
                if meta["hash"] != digest or not meta["source"] or not entry["Rule"]:
                    raise ValueError("Mismatched driver attribution")
                pairs = groups[meta["category"]].setdefault(digest, set())
                pairs.add((meta["source"], entry["Rule"]))
    except (AttributeError, KeyError, TypeError, ValueError, EOFError, OSError, zlib.error) as error:
        raise ValueError("Invalid LOLDrivers digest index") from error
    if not all(groups.values()):
        raise ValueError("Missing LOLDrivers digest category")
    return groups


def digest_sets(artifact):
    """Keep a shared digest once in each applicable category."""
    return {category: set(items) for category, items in associations(artifact).items()}


def digest_counts(artifact):
    return {category: len(items) for category, items in associations(artifact).items()}


def check_coverage(previous, candidate):
    # Whole digests may retire. Losing an attribution on a retained digest
    # is invisible to the per-category count, even when a new source replaces it.
    before, after = associations(previous), associations(candidate)
    for category in FEEDS:
        old, new = before[category], after[category]
        if len(new) * 4 < len(old) * 3:
            raise ValueError(f"{category} driver coverage fell from {len(old)} "
                             f"to {len(new)} distinct digests")
        lost = sum(len(old[digest] - new[digest]) for digest in old.keys() & new.keys())
        if lost:
            raise ValueError(f"{category} lost {lost} rule/source associations on retained digests")


def download_rules():
    # A truncated response can end cleanly after a complete rule. Check both
    # raw files against one Git tree listing, including their actual blob IDs.
    listing = requests.get(INVENTORY, timeout=60)
    listing.raise_for_status()
    files = {entry["name"]: entry for entry in listing.json() if entry["type"] == "file"}
    feeds = {}
    for category, filename in FEEDS.items():
        if filename not in files:
            raise ValueError(f"Missing {filename} in LOLDrivers directory")
        entry = files[filename]
        response = requests.get(SOURCE + filename, timeout=60)
        response.raise_for_status()
        data = response.content
        blob_id = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
        if len(data) != entry["size"] or blob_id != entry["sha"]:
            raise ValueError(f"Download differs from the listed LOLDrivers blob for {filename}")
        record_source(filename, data)
        feeds[category] = data.decode("utf-8")
        print(f"{filename}: {len(data)} bytes, blob {blob_id}")
    return feeds


def main(output=None):
    output = output or OUTPUT
    artifact = render(download_rules())
    if output.is_file():
        check_coverage(output.read_text(encoding="utf-8"), artifact)
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        staged = Path(directory) / output.name
        staged.write_text(artifact, encoding="utf-8")
        staged.replace(output)
    print(f"Wrote {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT,
                        help="Write a candidate to this path instead of the shipped artifact")
    main(parser.parse_args().output)
