"""Read the reviewed release and hunt inventory."""

import csv
import re
from pathlib import Path

import yaml


def read_catalog(root: Path, *, building_hunt_list: bool = False) -> list[dict[str, str]]:
    """Require a one-to-one mapping between release definitions and the catalog."""
    manifest = root / "catalog" / "artifacts.csv"
    filenames = set()
    names = set()
    with manifest.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        if reader.fieldnames != ["file", "name", "cost"]:
            raise ValueError(f"{manifest}: expected file,name,cost")
        rows = list(reader)
    if not rows:
        raise ValueError(f"{manifest}: empty catalog")
    for row in rows:
        filename, name, cost = row["file"], row["name"], row["cost"]
        if (None in row or not re.fullmatch(r"[A-Za-z0-9_-]+\.yaml", filename or "")
                or not re.fullmatch(r"DetectRaptor(?:\.[A-Za-z0-9_]+)+", name or "")
                or cost not in {"standard", "extended", "expensive", "server"}):
            raise ValueError(f"{manifest}: invalid catalog entry {row}")
        if filename.casefold() in filenames or name.casefold() in names:
            raise ValueError(f"{manifest}: duplicate file or artifact name in {row}")
        filenames.add(filename.casefold())
        names.add(name.casefold())

        path = root / "vql" / filename
        if building_hunt_list and filename == "StartHunts.yaml":
            # Read the input on the first build, when the output may not exist.
            path = root / "templates" / "StartHunts.template"
            source = path.read_text(encoding="utf-8").replace("%splitme%", "")
        else:
            if path.is_symlink():
                raise ValueError(f"{path}: symlinks are not release inputs")
            source = path.read_text(encoding="utf-8")
        artifact = yaml.safe_load(source)
        if not isinstance(artifact, dict) or artifact.get("name") != name:
            raise ValueError(f"{path}: expected artifact {name}")
        expected_types = {"SERVER", "SERVER_EVENT"} if cost == "server" else {"CLIENT"}
        if artifact.get("type", "CLIENT") not in expected_types:
            raise ValueError(f"{path}: artifact type is incompatible with cost {cost}")
    reviewed = {row["file"] for row in rows}
    extras = sorted(p.name for p in (root / "vql").glob("*.yaml") if p.name not in reviewed)
    if extras:
        raise ValueError(f"Unreviewed artifacts in vql/: {extras}")
    return rows
