#!/usr/bin/env python3
"""Generate the LOLDrivers Amcache tables and three matching artifacts."""

import argparse
import csv
import io
import json
from pathlib import Path
import re
import tempfile
from textwrap import indent

import requests
import yaml


ROOT = Path(__file__).resolve().parents[1]
URL = "https://www.loldrivers.io/api/drivers.json"
CATEGORIES = {
    "malicious": "Malicious",
    "malicious driver": "Malicious",
    "vulnerable": "Vulnerable",
    "vulnerable driver": "Vulnerable",
}
METADATA = ("Product", "Description", "ProductVersion", "FileVersion", "MachineType")
FIELDS = ("Name", "SHA1", *METADATA, "Category", "Usecase", "LolDriversUrl", "AdditionalSources")


def flatten(data):
    """Keep one row per SHA1 and source. Missing SHA1s are normal for this feed."""
    if not isinstance(data, list) or not data:
        raise ValueError("Empty or invalid LOLDrivers response")
    groups = {"Malicious": {}, "Vulnerable": {}}
    skipped = 0
    for item in data:
        if not isinstance(item, dict):
            raise ValueError("Invalid LOLDrivers record")
        category = str(item.get("Category") or "").strip().lower()
        if category not in CATEGORIES:
            raise ValueError(f"Unknown LOLDrivers category: {category!r}")
        group = groups[CATEGORIES[category]]
        source = str(item.get("Id") or "").strip().lower()
        samples = item.get("KnownVulnerableSamples")
        if not re.fullmatch(r"[a-z0-9_-]+", source) or not isinstance(samples, list):
            raise ValueError(f"Invalid LOLDrivers ID or samples for {source!r}")
        tags = item.get("Tags") or []
        if not isinstance(tags, list):
            raise ValueError(f"Invalid tags for {source}")
        for sample in samples:
            if not isinstance(sample, dict):
                raise ValueError(f"Invalid sample for {source}")
            sha1 = str(sample.get("SHA1") or "").strip().lower()
            if not re.fullmatch(r"[0-9a-f]{40}", sha1):
                skipped += 1
                continue
            # Older releases kept these fields directly on the sample.
            evidence = sample.get("ResearchEvidence") or {}
            name = ((tags and tags[0]) or evidence.get("Filename")
                    or evidence.get("OriginalFilename") or sample.get("Filename") or source)
            group[sha1, source] = {
                "Name": name,
                "SHA1": sha1,
                **{key: evidence.get(key) or sample.get(key) or "" for key in METADATA},
                "Category": category,
                "Usecase": (item.get("Commands") or {}).get("Usecase", ""),
                "LolDriversUrl": f"https://www.loldrivers.io/drivers/{source}/",
            }
    print(f"Skipped {skipped} samples without a valid SHA1")
    for suffix, group in groups.items():
        if not group:
            raise ValueError(f"No valid {suffix} driver SHA1s")
    return groups


def unique_hashes(*groups):
    """Prefer malicious in the union and retain all other source attributions."""
    by_hash = {}
    for group in groups:
        for (sha1, _), row in sorted(group.items()):
            if sha1 in by_hash:
                by_hash[sha1]["AdditionalSources"].append({
                    key: row[key] for key in ("Name", "Category", "LolDriversUrl")
                })
            else:
                by_hash[sha1] = dict(row, AdditionalSources=[])
    for row in by_hash.values():
        row["AdditionalSources"] = json.dumps(row["AdditionalSources"], separators=(",", ":"))
    return list(by_hash.values())


def table(rows, *, embedded=False):
    stream = io.StringIO()
    writer = csv.DictWriter(stream, fieldnames=FIELDS, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        # parse_csv treats numeric-looking hashes as floats unless the quoted
        # field has Velociraptor's leading space marker for string values.
        if embedded and re.fullmatch(r"[0-9]+(?:e[0-9]+)?", row["SHA1"]):
            csv.DictWriter(stream, fieldnames=FIELDS, quoting=csv.QUOTE_ALL,
                           lineterminator="\n").writerow(dict(row, SHA1=" " + row["SHA1"]))
        else:
            writer.writerow(row)
    return stream.getvalue()


def build(data, root=ROOT):
    groups = flatten(data)
    template = (root / "templates/LolDrivers.template").read_text(encoding="utf-8")
    outputs = {}
    for suffix in ("Malicious", "Vulnerable", ""):
        rows = unique_hashes(groups[suffix]) if suffix else unique_hashes(*groups.values())
        if suffix:
            path = root / "csv" / f"drivers_{suffix.lower()}.csv"
            # Reject apparently truncated snapshots even when both lists are nonempty.
            if path.exists():
                with path.open(encoding="utf-8", newline="") as stream:
                    previous = len({row["SHA1"] for row in csv.DictReader(stream)})
                if len(rows) < previous * 0.75:
                    raise ValueError(f"{suffix} driver SHA1 count fell from {previous} to {len(rows)}")
            outputs[path] = table(rows)

        name = f"LolDrivers{suffix}"
        content = table(rows, embedded=True)
        artifact = template.replace("%category%", suffix).replace(
            "%splitme%", indent(content.rstrip("\n"), " " * 8))
        definition = yaml.safe_load(artifact)
        iocs = next(p["default"] for p in definition["parameters"] if p["name"] == "IOCs")
        if definition["name"] != "DetectRaptor.Windows.Detection." + name or iocs != content:
            raise ValueError(f"Invalid {name} name or IOC table")
        outputs[root / "vql" / f"{name}.yaml"] = artifact
        print(f"{name}: {len(rows)} distinct SHA1s")

    # All feed, count and artifact checks must pass before replacing any input.
    with tempfile.TemporaryDirectory(dir=root) as staging:
        for path, content in outputs.items():
            (Path(staging) / path.name).write_text(content, encoding="utf-8")
        for path in outputs:
            (Path(staging) / path.name).replace(path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="Replay a saved drivers.json instead of downloading")
    args = parser.parse_args()
    if args.input:
        data = json.loads(args.input.read_text(encoding="utf-8"))
    else:
        response = requests.get(URL, timeout=60)
        response.raise_for_status()
        data = response.json()
    build(data)
