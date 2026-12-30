#!/usr/bin/env python3
"""Generate StartHunts in catalog order with the existing five-column schema."""

from pathlib import Path

from artifact_catalog import read_catalog
from base_functions import build_vql


def hunt_list(root):
    rows = read_catalog(root, building_hunt_list=True)
    lines = ["Artifact,Tag,Timeout,CpuLimit,IopsLimit"]
    lines.extend(row["name"] + ",,,," for row in rows if row["cost"] != "server")
    return "".join(f"        {line}\n" for line in lines)


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    template = (root / "templates/StartHunts.template").read_text(encoding="utf-8")
    build_vql(hunt_list(root), template, str(root / "vql") + "/")
