#!/usr/bin/env python3
"""Build the five-column operator list and its independent catalog of costs."""

import json
from pathlib import Path

from artifact_catalog import read_catalog


def client_costs(root):
    rows = read_catalog(root, building_hunt_list=True)
    return {r["name"]: r["cost"] for r in rows if r["cost"] != "server"}


def hunt_list(root, *, costs=None):
    if costs is None:
        costs = client_costs(root)
    lines = ["Artifact,Tag,Timeout,CpuLimit,IopsLimit"]
    lines.extend(name + ",,,," for name in costs)
    return "".join(f"        {line}\n" for line in lines)


def render(root):
    template = (root / "templates/StartHunts.template").read_text(encoding="utf-8")
    costs = client_costs(root)
    catalog = json.dumps(costs, indent=2).replace("\n", "\n      ")
    return (template.replace("%splitme%", hunt_list(root, costs=costs))
            .replace("%catalog%", catalog))


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    (root / "vql/StartHunts.yaml").write_text(render(root), encoding="utf-8")
