#!/usr/bin/env python3
"""Build one weekly feed at a time and promote only its validated output set."""

import argparse
import csv
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from base_functions import sha256sum
import feed_health

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Feed:
    generators: tuple[str, ...]
    outputs: tuple[str, ...]
    tests: tuple[str, ...] = ()
    inputs: tuple[str, ...] = ()
    csv_keys: tuple[tuple[str, ...], ...] = ()

    def coverage(self, root, *, allow_missing=False):
        """Use the same units for live comparisons and saved recovery baselines."""
        counts = {}
        for relative in self.outputs:
            path = root / relative
            if allow_missing and not path.is_file():
                continue
            if relative.startswith("csv/") and not relative.startswith("csv/MFT"):
                counts[relative] = csv_counts(path, self.csv_keys)
            elif relative.startswith("yara/") and relative != "yara/yara-rules-full.yar":
                from validate_weekly_yara import public_count
                counts[relative] = {"public rules": public_count(path)}
            elif self == DRIVER_YARA:
                from loldrivers_yara import associations
                for category, entries in associations(path.read_text(encoding="utf-8")).items():
                    counts[category] = {"distinct digests": len(entries)}
        return counts


# Each producer owns its derived files. Never publish a new CSV with an old query.
PROJECTS = {
    "bootloaders": Feed(
        ("bootloaders",), ("csv/bootloaders.csv", "vql/Bootloaders.yaml"),
        ("test_weekly_iocs.BootloaderTests",),
        csv_keys=(("SHA256",), ("AuthentiSHA256",))),
    "hijacklibs": Feed(
        ("hijacklibs",), ("csv/hijacklibs.csv", "vql/HijackLibsMFT.yaml"),
        ("test_weekly_iocs.HijackLibsTests",),
        csv_keys=(("DllName",), ("DllName", "ExpectedLocation"))),
    "loldrivers": Feed(
        ("loldrivers",),
        ("csv/drivers_malicious.csv", "csv/drivers_vulnerable.csv",
         "vql/LolDrivers.yaml", "vql/LolDriversMalicious.yaml", "vql/LolDriversVulnerable.yaml"),
        ("test_loldrivers",),
        csv_keys=(("SHA1",),)),
    "lolrmm": Feed(
        ("lolrmm", "sync_mft_lolrmm", "normalize_mft_metadata",
         "build_mft_replay_coverage", "mft", "amcache", "execution"),
        ("csv/lolrmm.csv", "csv/MFT.csv", "csv/MFT_RMM_IDs.csv",
         "csv/MFT_RMM_Coverage.csv", "csv/MFT_Metadata_Summary.csv",
         "csv/MFT_Replay_Coverage.csv", "vql/MFT.yaml", "vql/Amcache.yaml",
         "vql/Execution.yaml"),
        ("test_lolrmm", "test_mft", "test_mft_replay", "test_amcache_dates", "test_execution"),
        ("csv/MFT.csv", "csv/MFT_RMM_IDs.csv", "csv/MFT_RMM_Overrides.csv",
         "csv/MFT_RMM_Exclusions.csv", "csv/MFT_Whitelist.csv", "vql/LolRMM.yaml"),
        csv_keys=(("Name",), ("PathRegex",), ("DomainRegex",),
                  ("Name", "PathRegex"), ("Name", "DomainRegex"))),
}

DRIVER_YARA = Feed(("loldrivers_yara",), ("vql/LolDriversYara.yaml",), ("test_loldrivers_yara",))

FORGE = {
    "webshell": Feed(
        ("get_webshell_yara", "yarawebshell"),
        ("yara/webshells.yar", "vql/YaraWebshell.yaml")),
    "process": Feed(
        ("get_memory_yara", "yaraprocess"),
        ("yara/full_windows_process.yar", "yara/full_linux_process.yar",
         "yara/full_macos_process.yar", "vql/YaraProcessWin.yaml",
         "vql/YaraProcessLinux.yaml", "vql/YaraProcessMacos.yaml")),
    "file": Feed(
        ("get_file_yara",),
        ("yara/full_windows_file.yar.gz", "yara/full_linux_file.yar.gz",
         "yara/full_macos_file.yar.gz", "yara/yara-rules-full.yar")),
}


FEEDS = {**PROJECTS, "driver": DRIVER_YARA, **FORGE}


def build(root, stage, feed):
    # Generators resolve paths relative to their script or working directory.
    # Never seed output-only files or previously downloaded Forge archives.
    for folder in ("scripts", "csv", "vql", "yara"):
        (stage / folder).mkdir()
    for script in (root / "scripts").glob("*.py"):
        shutil.copyfile(script, stage / "scripts" / script.name)
    shutil.copytree(root / "templates", stage / "templates")
    if feed.tests:
        shutil.copytree(root / "tests", stage / "tests", ignore=shutil.ignore_patterns("__pycache__"))
    for name in feed.inputs:
        shutil.copyfile(root / name, stage / name)
    log = stage / "sources.jsonl"
    for generator in feed.generators:
        subprocess.run([sys.executable, generator + ".py"], cwd=stage / "scripts",
                       check=True, timeout=900,
                       env=dict(os.environ, DETECTRAPTOR_SOURCE_LOG=str(log)))
    if log.is_file():
        return dict(json.loads(line) for line in log.read_text(encoding="utf-8").splitlines())
    return {}


def csv_counts(path, keys):
    """Measure each detection field independently so duplicates cannot pad a feed."""
    from validate_mft import _split_top_level_alternatives

    distinct = {key: set() for key in keys}
    rows = 0
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        missing = {field for key in keys for field in key} - set(reader.fieldnames or ())
        if missing:
            raise ValueError(f"{path.name} missing columns: {sorted(missing)}")
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f"Malformed {path.name} record at line {reader.line_num}")
            rows += 1
            for key, seen in distinct.items():
                values = tuple(row[field].strip().casefold() for field in key)
                if all(values):
                    seen.add(values)
    counts = {"rows": rows}
    for key, seen in distinct.items():
        label = "distinct " + "/".join(key)
        counts[label] = len(seen)
        if key[-1] in ("PathRegex", "DomainRegex", "ExpectedLocation"):
            # A product can keep a populated field but lose most of its indicators.
            # Split only the outer alternatives, preserving their product or DLL.
            counts[label + " alternatives"] = len({
                (*values[:-1], pattern.strip())
                for values in seen
                for pattern in _split_top_level_alternatives(values[-1])
                if pattern.strip()
            })
    return counts


def check_counts(root, stage, feed):
    # A manually replaced checkout cannot redefine the minimum for a fresh
    # candidate. An exact restoration still goes through full native validation.
    key = next((name for name, group in FEEDS.items() if group == feed), None)
    if key and feed_health.check_recorded_coverage(root, stage, key, feed):
        return
    # A 25% drop is allowed. Optional fields may be empty in both snapshots.
    if feed == DRIVER_YARA:
        from loldrivers_yara import check_coverage
        name, = feed.outputs
        check_coverage((root / name).read_text(encoding="utf-8"),
                       (stage / name).read_text(encoding="utf-8"))
        return

    feed_health.check_fields(feed.coverage(root, allow_missing=True), feed.coverage(stage))
    if key == "loldrivers":
        from loldrivers import check_associations
        check_associations(feed_health.inventory(root, key, feed, allow_missing=True),
                           feed_health.inventory(stage, key, feed))


def verify_yaml(root, outputs, binary):
    files = [dict(Path=str(root / name), Size=(root / name).stat().st_size)
             for name in outputs if name.endswith(".yaml")]
    if not files:
        return
    # Some generated tables exceed Velociraptor's default read limit.
    query = """
        LET Contents = SELECT Path, Size, read_file(filename=Path, length=Size) AS Data
            FROM parse_json_array(data=Files)
        LET Reports = SELECT Path, Size, len(list=Data) AS Bytes, verify(artifact=Data) AS V
            FROM Contents
        SELECT Path, Bytes, len(list=V.Artifact) AS Verified, V.Errors AS Errors FROM Reports
    """
    result = subprocess.run([binary, "query", "--format=jsonl", "--env",
                             "Files=" + json.dumps(files), query],
                            capture_output=True, text=True, check=True, timeout=120)
    rows = [json.loads(line) for line in result.stdout.splitlines() if line]
    if len(rows) != len(files):
        raise ValueError(f"Incomplete artifact verification: {result.stderr}")
    for item, row in zip(files, rows):
        if (not isinstance(row, dict) or row.get("Path") != item["Path"]
                or row.get("Bytes") != item["Size"] or row.get("Verified") != item["Size"]
                or "Errors" not in row or row["Errors"]):
            raise ValueError(f"Artifact verification failed: {row}")


def validate(root, name, feed, binary):
    for output in feed.outputs:
        path = root / output
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"Missing or empty output {output}")
    verify_yaml(root, feed.outputs, binary)
    if name in FORGE:
        import validate_weekly_yara
        import validate_yara_golden
        validate_weekly_yara.validate(root, name, binary)
        validate_yara_golden.validate_feed(root, feed.outputs, binary)
    if feed.tests:
        subprocess.run([sys.executable, "-m", "unittest", *feed.tests], cwd=root / "tests",
                       env=dict(os.environ, VELOCIRAPTOR_BIN=str(binary)), check=True, timeout=300)
    if name == "lolrmm":
        subprocess.run([sys.executable, "scripts/replay_mft.py", "--check"],
                       cwd=root, check=True, timeout=120)


def promote(root, stage, outputs):
    # The stage is on the checkout's filesystem. Roll back earlier replacements
    # if a later rename fails, before the next feed or the release checks run.
    backup = stage / "previous"
    installed = []
    previous = {}
    expected = {name: sha256sum(stage / name) for name in outputs}
    try:
        for name in outputs:
            target = root / name
            if target.exists():
                previous[name] = sha256sum(target)
                if previous[name] == expected[name]:
                    continue
                (backup / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(target, backup / name)
                if sha256sum(backup / name) != previous[name]:
                    raise OSError(f"Backup changed during promotion: {name}")
            (stage / name).replace(target)
            installed.append(name)
        # A replacement may disappear or become unreadable after a successful rename.
        for name in outputs:
            if sha256sum(root / name) != expected[name]:
                raise OSError(f"Installed output changed during promotion: {name}")
    except OSError:
        try:
            for name in reversed(installed):
                if name in previous:
                    (backup / name).replace(root / name)
                else:
                    (root / name).unlink(missing_ok=True)
            for name in installed:
                if name in previous and sha256sum(root / name) != previous[name]:
                    raise OSError(f"Restored output differs from original: {name}")
        except OSError as error:
            raise RuntimeError("Could not restore previous feed files. Stop publication.") from error
        raise


def refresh(root, name, feed, binary):
    key = "driver" if feed == DRIVER_YARA else name
    before = feed_health.snapshot(root, key, feed)
    sources = {}
    status = "failed"
    try:
        refreshed = _refresh(root, name, feed, binary, sources)
        status = "healthy" if refreshed else "retained"
        return refreshed
    finally:
        # Preserve the original failure if the runner cannot save a report.
        try:
            path = feed_health.update(root, key, feed, before, status, sources)
            if status == "failed" or (status == "retained" and key in FORGE):
                if output := os.getenv("GITHUB_OUTPUT"):
                    with open(output, "a", encoding="utf-8") as stream:
                        print(f"health_only={path}", file=stream)
        except (OSError, ValueError) as error:
            print(f"::warning::Could not record {key} health: {error}", file=sys.stderr)
            if output := os.getenv("GITHUB_OUTPUT"):
                with open(output, "a", encoding="utf-8") as stream:
                    print("health_error=true", file=stream)


def _refresh(root, name, feed, binary, sources):
    print(f"Refreshing {name}", flush=True)
    with tempfile.TemporaryDirectory(dir=root, prefix=".weekly-") as directory:
        stage = Path(directory)
        try:
            sources.update(build(root, stage, feed) or {})
            check_counts(root, stage, feed)
            validate(stage, name, feed, binary)
            promote(root, stage, feed.outputs)
            return True
        except (OSError, ValueError, csv.Error, subprocess.SubprocessError) as error:
            print(f"{name} refresh failed: {error}", file=sys.stderr)
    # Invalid fallback files must still fail the release.
    try:
        validate(root, name, feed, binary)
        feed_health.check_fallback(root, "driver" if feed == DRIVER_YARA else name, feed)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"::error::No valid fallback for {name}: {error}", file=sys.stderr)
        raise
    message = f"Weekly {name} refresh failed. Retained the previous validated files. Indicators may be stale."
    print(f"::warning::{message}", file=sys.stderr)
    if summary := os.getenv("GITHUB_STEP_SUMMARY"):
        try:
            with open(summary, "a", encoding="utf-8") as stream:
                print(f"- {message}", file=stream)
        except OSError as error:
            print(f"Could not write the job summary: {error}", file=sys.stderr)
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=["projects", "driver", *FORGE])
    args = parser.parse_args()
    binary = shutil.which(os.environ.get("VELOCIRAPTOR_BIN", str(ROOT / "velociraptor")))
    if not binary:
        parser.error("Set VELOCIRAPTOR_BIN to a host-compatible executable")
    binary = str(Path(binary).resolve())
    # A scheduled run must not silently recreate deleted history from the
    # very files it is meant to guard. Baselines ship with the checkout.
    def has_history(name):
        saved = feed_health.read_state(ROOT, name)
        return bool(feed_health.last_validated(ROOT, name, saved).get("current"))

    if args.group == "projects":
        missing = []
        for name, feed in PROJECTS.items():
            if has_history(name):
                refresh(ROOT, name, feed, binary)
            else:
                missing.append(name)
                print(f"::error::Skipping {name} without a reviewed baseline", file=sys.stderr)
        if missing:
            parser.error(f"Restore reviewed baselines before publishing: {', '.join(missing)}")
    elif not has_history(args.group):
        parser.error(f"Restore the reviewed {args.group} baseline before refreshing")
    elif args.group == "driver":
        refresh(ROOT, "Driver YARA (LolDriversYara.yaml)", DRIVER_YARA, binary)
    else:
        refreshed = refresh(ROOT, args.group, FORGE[args.group], binary)
        if output := os.getenv("GITHUB_OUTPUT"):
            with open(output, "a", encoding="utf-8") as stream:
                print(f"refreshed={str(refreshed).lower()}", file=stream)


if __name__ == "__main__":
    main()
