#!/usr/bin/env python3
"""Build the EFI Bootloaders indicator table and matching Velociraptor artifact."""

import csv
from pathlib import Path
import re

from base_functions import build_vql, download_feed


ROOT = Path(__file__).resolve().parents[1]
URL = "https://www.bootloaders.io/api/bootloaders.json"
FIELDS = ("Name", "Category", "Filename", "MachineType", "SHA256", "AuthentiSHA256",
          "BootloadersUrl")


def flatten(data):
    if not isinstance(data, list) or not data:
        raise ValueError("Empty or invalid Bootloaders response")
    rows = []
    for number, item in enumerate(data, 1):
        if not isinstance(item, dict):
            raise ValueError(f"Invalid Bootloaders record {number}")
        samples = item.get("KnownVulnerableSamples")
        names = item.get("CVE")
        if (not isinstance(samples, list) or not samples
                or not isinstance(names, list) or not names
                or not all(isinstance(s, str) and s.strip() for s in names)
                or not all(isinstance(item.get(k), str) and item[k].strip()
                           for k in ("Category", "Id"))):
            raise ValueError(f"Incomplete Bootloaders record {number}")
        for index, sample in enumerate(samples, 1):
            # A malformed sample used to discard the rest of its record silently.
            try:
                raw = sample["SHA256"]
                auth = sample["Authentihash"]["SHA256"]
                filename = sample["Filename"]
                machine = sample["MachineType"]
            except (KeyError, TypeError) as exc:
                raise ValueError(f"Incomplete Bootloaders sample {number}/{index}") from exc
            if (not isinstance(filename, str) or not isinstance(machine, str)
                    or not (raw or auth) or not all(
                        isinstance(h, str) and (not h or re.fullmatch("[0-9a-fA-F]{64}", h))
                        for h in (raw, auth))):
                raise ValueError(f"Invalid Bootloaders sample {number}/{index}")
            rows.append(("|".join(names), item["Category"], filename, machine,
                         raw.lower(), auth.lower(),
                         f"https://www.bootloaders.io/bootloaders/{item['Id'].lower()}/"))
    return rows


def build_artifact(root=ROOT):
    """Render the validated CSV without requiring a new feed download."""
    table = root / "csv/bootloaders.csv"
    template = (root / "templates/Bootloaders.template").read_text(encoding="utf-8")
    lookup = "".join("        " + line for line in table.read_text(encoding="utf-8").splitlines(True))
    build_vql(lookup, template, str(root / "vql") + "/")


def main(root=ROOT):
    print("Building Bootloaders artifact")
    rows = flatten(download_feed(URL).json())
    with (root / "csv/bootloaders.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(FIELDS)
        writer.writerows(rows)
    build_artifact(root)


if __name__ == "__main__":
    main()
