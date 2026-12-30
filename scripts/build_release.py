"""Build the reviewed DetectRaptor artifact pack from one checkout."""

import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

import yaml

from artifact_catalog import read_catalog
import feed_health
import validate_weekly_yara
from weekly_feeds import FEEDS

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY_TOOL = "https://github.com/mgreen27/DetectRaptor/raw/master/"
RUNTIME_FILES = {
    "LolRMM.yaml": {"DetectRaptorLolRMM": "csv/lolrmm.csv"},
    "YaraFile.yaml": {
        "FileYaraWindows": "yara/full_windows_file.yar.gz",
        "FileYaraLinux": "yara/full_linux_file.yar.gz",
        "FileYaraMacOS": "yara/full_macos_file.yar.gz",
    },
}
IMPORTER_SHA256 = "16acb92b6d9667ae7632b798ab4f322bf70d0933e7a16dff74e11a8f54beb163"


def digest(content):
    return hashlib.sha256(content).hexdigest()


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def package_artifact(row, revision, repository):
    source = (ROOT / "vql" / row["file"]).read_bytes().decode("utf-8")
    required = RUNTIME_FILES.get(row["file"], {})
    dependencies = []
    for tool in yaml.safe_load(source).get("tools", []):
        url = tool["url"]
        entry = {"name": tool["name"], "url": url}
        if url.startswith(REPOSITORY_TOOL):
            relative = url.removeprefix(REPOSITORY_TOOL)
            if required.get(tool["name"]) != relative or (ROOT / relative).is_symlink():
                raise ValueError(f"Unreviewed repository tool: {url}")
            expected = digest(git("show", f"{revision}:{relative}"))
            if digest((ROOT / relative).read_bytes()) != expected:
                raise ValueError(f"Tool bytes differ from the commit: {relative}")
            pinned = f"https://raw.githubusercontent.com/{repository}/{revision}/{relative}"
            # Preserve comments and block-scalar VQL exactly in the released definition.
            pattern = r"^( +)url: " + re.escape(url) + r"$"
            source, count = re.subn(
                pattern,
                rf"\g<1>url: {pinned}\n\g<1>expected_hash: {expected}\n"
                rf"\g<1>version: 0.0.0-h{expected}",
                source,
                flags=re.MULTILINE,
            )
            if count != 1:
                raise ValueError(f"Cannot unambiguously pin {url} in {row['file']}")
            entry.update(url=pinned, sha256=expected)
        dependencies.append(entry)
    if required:
        tools = yaml.safe_load(source)["tools"]
        if len(tools) != len(required) or {t["name"] for t in tools} != set(required):
            raise ValueError(f"Unexpected tool inventory for {row['file']}")
        for tool, entry in zip(tools, dependencies, strict=True):
            if ("sha256" not in entry or tool["url"] != entry["url"]
                    or tool.get("expected_hash") != entry["sha256"]
                    or tool.get("version") != "0.0.0-h" + entry["sha256"]):
                raise ValueError(f"Unpinned dependency: {tool['name']}")
    data = source.encode("utf-8")
    record = {
        "path": "vql/" + row["file"], "name": row["name"], "cost": row["cost"],
        "sha256": digest(data), "tools": dependencies,
    }
    return record, data


def write_member(archive, name, data):
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def validate_archive(path, expected, binary, importer):
    """Read back the actual zip and submit its complete YAML definitions to Velociraptor."""
    with tempfile.TemporaryDirectory() as temp:
        definitions = Path(temp) / "definitions"
        definitions.mkdir()
        with zipfile.ZipFile(path) as archive:
            manifest = json.loads(archive.read("manifest.json"))
            if manifest != expected:
                raise ValueError("Archive manifest differs from the reviewed build")
            entries = {item["path"]: item for item in manifest["artifacts"]}
            if (not entries or len(entries) != len(manifest["artifacts"])
                    or sorted(archive.namelist()) != sorted([*entries, "manifest.json"])):
                raise ValueError("Archive membership differs from the release manifest")
            for name, entry in entries.items():
                data = archive.read(name)
                if digest(data) != entry["sha256"]:
                    raise ValueError(f"Archive digest mismatch for {name}")
                artifact = yaml.safe_load(data)
                if artifact["name"] != entry["name"]:
                    raise ValueError(f"Artifact name mismatch for {name}")
                if name == "vql/StartHunts.yaml":
                    table, = [p["default"] for p in artifact["parameters"] if p["name"] == "HuntList"]
                    selected = sorted(r["Artifact"] for r in csv.DictReader(io.StringIO(table)))
                    clients = sorted(r["name"] for r in entries.values() if r["cost"] != "server")
                    if selected != clients:
                        raise ValueError("Packaged hunt list differs from the client catalog")
                (definitions / Path(name).name).write_bytes(data)
        # Exchange prepends its namespace on installation. Load the pinned
        # real declaration for reference resolution without executing the importer.
        importer_bytes = Path(importer).read_bytes()
        if digest(importer_bytes) != IMPORTER_SHA256:
            raise ValueError("Unexpected Exchange importer revision")
        extra = definitions / "upstream"
        extra.mkdir()
        (extra / "ExchangeImport.yaml").write_bytes(importer_bytes.replace(
            b"name: Server.Import.DetectRaptor", b"name: Exchange.Server.Import.DetectRaptor", 1
        ))
        query = r"""
          LET Files = SELECT Name, Size, read_file(filename=OSPath, length=Size) AS Data
                      FROM glob(globs=Defs + '/*.yaml')
          LET Reports = SELECT Name, Size, len(list=Data) AS Bytes,
                          verify(artifact=Data) AS V FROM Files
          SELECT Name, Bytes, Size, len(list=V.Artifact) AS VerifiedBytes,
                 V.Errors AS Errors, V.Warnings AS Warnings FROM Reports
        """
        result = subprocess.run(
            [str(binary), "--definitions", str(definitions), "query", "--format", "jsonl",
             "--env", f"Defs={definitions}", query],
            capture_output=True, text=True, check=True, timeout=180,
        )
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        if sorted(row["Name"] for row in rows) != sorted(Path(p).name for p in entries):
            raise ValueError("Native verifier did not return every packaged artifact")
        for row in rows:
            size = (definitions / row["Name"]).stat().st_size
            if not size or row["Bytes"] != size or row["Size"] != size or row["VerifiedBytes"] != size or row["Errors"]:
                raise ValueError(f"Native verification failed: {row}")
            for warning in row["Warnings"] or []:
                print(f"{row['Name']}: {warning}")
        print(f"Verified all {len(rows)} complete definitions in the ZIP")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--velociraptor", type=Path, required=True)
    parser.add_argument("--exchange-importer", type=Path, required=True)
    parser.add_argument("--repository", default="mgreen27/DetectRaptor")
    parser.add_argument("--require-clean", action="store_true", help="Require committed, clean inputs for publication")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repository):
        parser.error("Invalid GitHub repository")
    revision = git("rev-parse", "HEAD").decode().strip()
    dirty = bool(git("status", "--porcelain", "--untracked-files=normal"))
    if args.require_clean and dirty:
        parser.error("Commit generated outputs and all release inputs before publishing")
    binary = args.velociraptor.resolve()
    catalog = read_catalog(ROOT)
    health = feed_health.manifest(ROOT, FEEDS, require_coverage=True)
    for feed in ("process", "file", "webshell"):
        validate_weekly_yara.validate(ROOT, feed, binary)
        print(f"Verified {feed} YARA")
    engine = yaml.safe_load(subprocess.check_output([str(binary), "version"]))
    verifier = {"velociraptor_version": engine["version"], "commit": engine["commit"],
                "exchange_importer_sha256": IMPORTER_SHA256}
    manifest = {"schema_version": 1, "repository": args.repository, "verifier": verifier,
                "feed_health": health,
                "revision": revision, "dirty_worktree": dirty, "artifacts": []}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output.parent) as staging:
        path = Path(staging) / "DetectRaptorVQL.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for row in sorted(catalog, key=lambda row: row["file"]):
                entry, data = package_artifact(row, revision, args.repository)
                manifest["artifacts"].append(entry)
                write_member(archive, entry["path"], data)
            write_member(archive, "manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        validate_archive(path, manifest, binary, args.exchange_importer)
        print(f"{digest(path.read_bytes())}  {args.output}")
        os.replace(path, args.output)


if __name__ == "__main__":
    main()
