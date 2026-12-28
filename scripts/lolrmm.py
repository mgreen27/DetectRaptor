#!/usr/bin/env python3
"""Build and validate the LOLRMM indicator CSV used by DetectRaptor."""

import csv
import re
import tempfile
from pathlib import Path

import requests

from base_functions import sha256sum


URL = "https://lolrmm.io/api/rmm_tools.json"
OUTPUT = Path(__file__).resolve().parents[1] / "csv" / "lolrmm.csv"
FIELDS = ("Name", "Description", "LolRMMLink", "PathRegex", "DomainRegex")
PATTERN_FIELDS = ("Name", "PathRegex", "DomainRegex")


def path_pattern(path):
    # Controlio's launcher glob contains a reversed ASCII character range.
    path = path.replace("[a-Z0-9]", "[a-zA-Z0-9]")
    path = path.replace("\\", "\\\\").replace(".", r"\.").replace("*", ".*")
    path = path.replace("(", r"\(").replace(")", r"\)")
    path = path.replace("<string ID>", ".*").replace("(Random", "(.*")
    if ".exe" in path and "\\\\" not in path:
        path = "^" + path
    if path.endswith(".exe"):
        path += "$"
    return path


def domain_pattern(domain):
    pattern = domain.replace(".", r"\.").replace("*", ".*")
    if not pattern.endswith("$"):
        pattern += "$"
    if re.match(r"(\d{1,3}(\\\.\d{1,3}){3})\$", pattern):
        pattern = "^" + pattern
    return pattern


def build_row(item):
    name = item["Name"]
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Missing LOLRMM product name")
    paths = item["Details"].get("InstallationPaths") or []
    if not isinstance(paths, list):
        raise ValueError(f"{name}: expected an InstallationPaths list")
    domains = set()
    for network in item.get("Artifacts", {}).get("Network", []):
        values = network.get("Domains", [])
        if not isinstance(values, list):
            raise ValueError(f"{name}: expected a Domains list")
        domains.update(domain_pattern(d) for d in values if d != "user_managed")
    return {
        "Name": name,
        "Description": item.get("Description", ""),
        "LolRMMLink": "https://lolrmm.io/tools/" + re.sub(r"[ ()]", "_", name.lower()),
        "PathRegex": "|".join(sorted({path_pattern(p) for p in paths})),
        "DomainRegex": "|".join(sorted(domains)),
    }


def validate_pattern(pattern, label):
    try:
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error as error:
        raise ValueError(f"{label}: invalid regex: {error}") from error
    if compiled.search(""):
        raise ValueError(f"{label}: regex matches empty input")


def validate_rows(rows):
    # The artifact uses combined expressions as prefilters. One invalid row
    # can silence the entire source, even when the collection exits normally.
    for field in PATTERN_FIELDS:
        patterns = []
        for row in rows:
            pattern = row[field]
            if pattern:
                validate_pattern(pattern, f"{row['Name']} {field}")
                if not pattern.startswith("$"):
                    patterns.append(pattern)
        if not patterns:
            raise ValueError(f"Empty LOLRMM {field} feed")
        validate_pattern("|".join(patterns), f"combined {field}")


def build_csv(data, output=OUTPUT):
    if not isinstance(data, list) or not data:
        raise ValueError("Expected a non-empty LOLRMM feed")
    rows = [build_row(item) for item in data]
    validate_rows(rows)
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        staged = Path(directory) / output.name
        with staged.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        staged.replace(output)


if __name__ == "__main__":
    print("Building LolRMM CSV")
    response = requests.get(URL, timeout=60)
    response.raise_for_status()
    build_csv(response.json())
    print(f"{OUTPUT} SHA256: {sha256sum(OUTPUT)}")
