#!/usr/bin/env python3
"""Build HijackLibs MFT indicators. Environment-variable entries are excluded."""

import csv
import io
from pathlib import Path
import re

from base_functions import build_vql, download_feed


ROOT = Path(__file__).resolve().parents[1]
URL = "https://hijacklibs.net/api/hijacklibs.csv"
HEADER = (
    "Name", "Author", "Created", "Vendor", "CVE", "ExpectedLocations",
    "VulnerableExecutablePath", "VulnerableExecutableType", "VulnerableExecutableAutoElevated",
    "VulnerableExecutablePrivilegeEscalation", "VulnerableExecutableCondition",
    "VulnerableExecutableSHA256", "VulnerableExecutableEnvironmentVariable", "Resources",
    "Acknowledgements", "URL",
)
FIELDS = ("DllName", "Vendor", "ExpectedLocation", "ExecutablePath", "Type",
          "ExecutableSHA256", "Url")


def convert_env(variable):
    variable = re.sub(r'\\', r'\\\\', variable)
    variable = re.sub(r'\.', '\\.', variable)
    variable = re.sub(r'\(', '\\(', variable)
    variable = re.sub(r'\)', '\\)', variable)
    variable = re.sub(r'\+', '\\+', variable)
    variable = re.sub('%WINDIR%', r'\\\\Windows', variable)
    variable = re.sub('%SYSTEM32%', r'\\\\Windows\\\\System32', variable)
    variable = re.sub('%SYSWOW64%', r'\\\\Windows\\\\SysWOW64', variable)
    variable = re.sub('%VERSION%', r'[^\\\\]+', variable)
    variable = re.sub('%PROGRAMFILES%', r'\\\\Program Files( \\(x86\\))?', variable)
    variable = re.sub('%PROGRAMDATA%', r'\\\\Programdata', variable)
    variable = re.sub('%APPDATA%', r'\\\\(Users\\\\[^\\\\]+|windows\\\\(System32|SysWOW64)\\\\config\\\\systemprofile)\\\\AppData\\\\[^\\\\]+', variable)
    variable = re.sub('%LOCALAPPDATA%', r'\\\\(Users\\\\[^\\\\]+|windows\\\\(System32|SysWOW64)\\\\config\\\\systemprofile)\\\\AppData\\\\[^\\\\]+', variable)

    return variable


def parse_feed(text):
    reader = csv.DictReader(io.StringIO(text), strict=True)
    if tuple(reader.fieldnames or ()) != HEADER:
        raise ValueError("Unexpected HijackLibs CSV header")

    required = ("Name", "Vendor", "VulnerableExecutablePath", "VulnerableExecutableType", "URL")
    grouped = {}
    for row in reader:
        if (None in row or None in row.values()
                or any(not row[key].strip() for key in required)):
            raise ValueError(f"Incomplete HijackLibs row {reader.line_num}")
        if row["VulnerableExecutableType"] == "Environment Variable":
            continue

        if not all(name.strip() for name in row["Vendor"].split("|")):
            raise ValueError(f"Empty HijackLibs vendor alternative at row {reader.line_num}")

        name = row["Name"]
        if re.search(r"[\\/]", name):
            raise ValueError(f"HijackLibs DLL name contains a path separator at row {reader.line_num}")

        hashes = row["VulnerableExecutableSHA256"]
        if hashes and not all(re.fullmatch("[0-9a-fA-F]{64}", h.strip()) for h in hashes.split(",")):
            raise ValueError(f"Invalid HijackLibs hash at row {reader.line_num}")

        # Preserve the first occurrence of each value within a DLL group.
        # No expected location means no path exclusion. Joining an empty
        # alternative with real paths would suppress every location.
        expected = [convert_env(path.strip()) for path in row["ExpectedLocations"].split(",")
                    if path.strip()]
        if name not in grouped:
            grouped[name] = [dict() for _ in FIELDS[1:]]
        values = (
            [row["Vendor"]],
            expected,
            convert_env(row["VulnerableExecutablePath"]).split(","),
            [row["VulnerableExecutableType"]],
            [hashes],
            [row["URL"]],
        )
        for column, parts in zip(grouped[name], values, strict=True):
            for part in parts:
                if len(parts) > 1 and not part.strip():
                    raise ValueError(f"Empty HijackLibs path at row {reader.line_num}")
                column[part.lstrip() if len(parts) > 1 else part] = None

    if not grouped:
        raise ValueError("No usable HijackLibs MFT indicators")
    return [[name, *("|".join(column) for column in grouped[name])] for name in sorted(grouped)]


def build_artifact(root=ROOT):
    """Render the validated CSV without requiring a new feed download."""
    table = root / "csv/hijacklibs.csv"
    template = (root / "templates/Hijacklibs.template").read_text(encoding="utf-8")
    lookup = "".join("        " + line for line in table.read_text(encoding="utf-8").splitlines(True))
    build_vql(lookup, template, str(root / "vql") + "/")


def main(root=ROOT):
    print("Building HijackLibs artifact")
    rows = parse_feed(download_feed(URL).content.decode("utf-8-sig"))
    with (root / "csv/hijacklibs.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(FIELDS)
        writer.writerows(rows)
    build_artifact(root)


if __name__ == "__main__":
    main()
