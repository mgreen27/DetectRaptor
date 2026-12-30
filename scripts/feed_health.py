"""Summarize installed weekly data. Never put raw indicators in health records."""

from collections import Counter
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import tempfile
import zlib

from base_functions import sha256sum


# Count signatures in a category/platform separately. A rule losing a platform
# should remain visible even when its name still exists in another bundle.
CSV_FIELDS = {
    "bootloaders": ("SHA256", "AuthentiSHA256"),
    "hijacklibs": ("DllName", "ExpectedLocation", "ExecutablePath", "ExecutableSHA256"),
    "loldrivers": ("SHA1",),
    "lolrmm": ("Name", "PathRegex", "DomainRegex"),
}
HEALTH = Path("catalog/feed-health")


def inventory(root, name, feed):
    """Track row-level changes, including repeats, separately from per-field coverage."""
    items = Counter()
    if name == "driver":
        from loldrivers_yara import digest_sets
        groups = digest_sets((root / feed.outputs[0]).read_text(encoding="utf-8"))
        for category, digests in groups.items():
            items.update((category, digest) for digest in digests)
    elif name in CSV_FIELDS:
        for relative in feed.outputs:
            if not relative.startswith("csv/") or relative.startswith("csv/MFT"):
                continue
            with (root / relative).open(encoding="utf-8-sig", newline="") as stream:
                for row in csv.DictReader(stream, strict=True):
                    items[(relative, *(row[field] for field in CSV_FIELDS[name]))] += 1
    else:
        from validate_weekly_yara import public_rules
        for relative in feed.outputs:
            if relative.startswith("yara/") and relative != "yara/yara-rules-full.yar":
                items.update((relative, rule) for rule in public_rules(root / relative))
    return items


def snapshot(root, name, feed):
    # The initial checkout or a failed fallback can itself be unreadable.
    try:
        return inventory(root, name, feed)
    except (ValueError, OSError, csv.Error, KeyError, EOFError, zlib.error) as error:
        print(f"Cannot measure {name} inventory: {error}", file=sys.stderr)
        return None


def read_state(root, name):
    path = root / HEALTH / f"{name}.json"
    if not path.is_file():
        return {}
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError) as error:
        print(f"::warning::Cannot read {path}: {error}", file=sys.stderr)
        return {}
    if (not isinstance(state, dict) or state.get("feed") != name
            or state.get("status") not in ("healthy", "retained", "failed")
            or not isinstance(state.get("output_sha256"), dict)
            or not isinstance(state.get("source_sha256"), dict)
            or not isinstance(state.get("consecutive_failures"), int)
            or state["consecutive_failures"] < 0):
        print(f"::warning::Invalid health report {path}", file=sys.stderr)
        return {}
    return state


def output_hashes(root, feed):
    return {path: sha256sum(root / path) for path in feed.outputs}


def update(root, name, feed, before, status, sources):
    previous = read_state(root, name)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    ok = status == "healthy"
    valid = status != "failed"
    after = snapshot(root, name, feed) if valid else None
    comparable = before is not None and after is not None
    row = {
        "feed": name, "status": status, "checked_at": now,
        "last_success_at": now if ok else previous.get("last_success_at"),
        "consecutive_failures": 0 if ok else previous.get("consecutive_failures", 0) + 1,
        "validation": "passed" if valid else "failed",
        "previous": before.total() if before is not None else None,
        "current": after.total() if after is not None else None,
        "added": (after - before).total() if comparable else None,
        "removed": (before - after).total() if comparable else None,
        "source_sha256": sources if ok else previous.get("source_sha256", {}),
        "output_sha256": output_hashes(root, feed) if valid else {},
    }
    if not ok and (not valid or row["output_sha256"] != previous.get("output_sha256")):
        row["source_sha256"] = {}
    directory = root / HEALTH
    directory.mkdir(parents=True, exist_ok=True)
    path = HEALTH / f"{name}.json"
    with tempfile.TemporaryDirectory(dir=directory) as stage:
        temp = Path(stage) / path.name
        temp.write_text(json.dumps(row, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        temp.replace(root / path)

    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        def show(field):
            return row[field] if row[field] is not None else "unknown"
        try:
            with open(summary, "a", encoding="utf-8") as stream:
                print(f"- **{name}** {status}. Validation {row['validation']}. "
                      f"Indicators {show('previous')} → {show('current')} "
                      f"(+{show('added')} / −{show('removed')}). "
                      f"Last success {show('last_success_at')}. "
                      f"Consecutive failures {row['consecutive_failures']}.", file=stream)
                for source, digest in row["source_sha256"].items():
                    print(f"  - {source} SHA-256 `{digest}`", file=stream)
        except OSError as error:
            print(f"Cannot write health summary: {error}", file=sys.stderr)
    return path


def manifest(root, feeds):
    """Do not attach old freshness claims to manually replaced files."""
    report = {}
    for name, feed in feeds.items():
        saved = read_state(root, name)
        if not all((root / p).is_file() for p in feed.outputs):
            report[name] = {"status": "unavailable"}
            continue
        outputs = output_hashes(root, feed)
        if saved and (saved["status"] == "failed" or saved["output_sha256"] == outputs):
            report[name] = saved
        else:
            report[name] = {
                "status": "changed" if saved else "unknown",
                "last_success_at": None, "consecutive_failures": None,
                "current": inventory(root, name, feed).total(), "output_sha256": outputs,
            }
    return report
