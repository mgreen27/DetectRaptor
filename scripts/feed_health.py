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
        from loldrivers_yara import associations
        groups = associations((root / feed.outputs[0]).read_text(encoding="utf-8"))
        for category, digests in groups.items():
            for digest, pairs in digests.items():
                items.update((category, digest, source, rule) for source, rule in pairs)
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


def _valid_snapshot(snapshot):
    def valid_count(data):
        count = data.get("current", -1) if isinstance(data, dict) else -1
        return count is None or (type(count) is int and count >= 0)

    return (valid_count(snapshot)
            and isinstance(snapshot.get("output_sha256"), dict)
            and isinstance(snapshot.get("source_sha256"), dict)
            and ("associations" not in snapshot or valid_count(snapshot["associations"])))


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
            or not _valid_snapshot(state)
            or ("last_validated" in state and not _valid_snapshot(state["last_validated"]))
            or not isinstance(state.get("consecutive_failures"), int)
            or state["consecutive_failures"] < 0):
        print(f"::warning::Invalid health report {path}", file=sys.stderr)
        return {}
    return state


def output_hashes(root, feed):
    return {path: sha256sum(root / path) for path in feed.outputs}


def changes(before, after):
    comparable = before is not None and after is not None
    return {
        "previous": before.total() if before is not None else None,
        "current": after.total() if after is not None else None,
        "added": (after - before).total() if comparable else None,
        "removed": (before - after).total() if comparable else None,
    }


def metrics(name, before, after):
    if name != "driver":
        return changes(before, after)

    def digests(items):
        return Counter({key[:2] for key in items}) if items is not None else None

    # Keep the original digest unit for consumers of the health manifest.
    return {**changes(digests(before), digests(after)), "associations": changes(before, after)}


def last_validated(root, name, state):
    """Keep the last validated fingerprint through failed attempts, including legacy reports."""
    if state.get("status") in ("healthy", "retained"):
        return {key: state[key] for key in ("output_sha256", "source_sha256", "last_success_at",
                                            "current", "associations") if key in state}
    if state.get("last_validated"):
        return state["last_validated"]
    # A corrupt report or an older failed record that lost the last successful
    # hashes is not a first run. A successful candidate must repair the history.
    if state.get("last_success_at") or (not state and (root / HEALTH / f"{name}.json").exists()):
        return {"output_sha256": {}, "source_sha256": {}, "current": None}
    return {}


def check_recorded_coverage(root, stage, name, feed):
    """Check a drifted baseline and return True only for an exact verified restoration."""
    trusted = last_validated(root, name, read_state(root, name))
    if trusted.get("current") is None:
        return False
    try:
        if output_hashes(root, feed) == trusted["output_sha256"]:
            return False  # The normal, per-field coverage check has an intact baseline.
    except OSError:
        pass  # Missing installed files can still be restored.
    if output_hashes(stage, feed) == trusted["output_sha256"]:
        return True
    candidate = metrics(name, None, snapshot(stage, name, feed))
    if candidate["current"] is None:
        raise ValueError(f"Cannot measure {name} candidate against the last validated snapshot")
    if candidate["current"] * 4 < trusted["current"] * 3:
        raise ValueError(f"{name} fell from {trusted['current']} last validated indicators "
                         f"to {candidate['current']}")
    if (name == "driver" and trusted.get("associations", {}).get("current") is not None
            and candidate["current"] >= trusted["current"]
            and candidate["associations"]["current"] < trusted["associations"]["current"]):
        raise ValueError("Driver rule/source coverage fell below the last validated snapshot")
    return False


def check_fallback(root, name, feed):
    """An internally consistent pair can still be a truncated or edited snapshot."""
    trusted = last_validated(root, name, read_state(root, name))
    if not trusted:
        return  # No previous verified files. Require normal full validation to bootstrap.
    if trusted["output_sha256"] != output_hashes(root, feed):
        raise ValueError(f"{name} outputs differ from the last validated snapshot")
    counts = metrics(name, None, snapshot(root, name, feed))
    if (counts["current"] != trusted["current"]
            or ("associations" in trusted
                and counts.get("associations", {}).get("current") != trusted["associations"]["current"])):
        raise ValueError(f"{name} coverage differs from the last validated snapshot")


def update(root, name, feed, before, status, sources):
    previous = read_state(root, name)
    trusted = last_validated(root, name, previous)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    ok = status == "healthy"
    valid = status != "failed"
    after = snapshot(root, name, feed) if valid else None
    row = {
        "feed": name, "status": status, "checked_at": now,
        "last_success_at": now if ok else None,
        "consecutive_failures": 0 if ok else previous.get("consecutive_failures", 0) + 1,
        "validation": "passed" if valid else "failed",
        **metrics(name, before, after),
        "source_sha256": sources if ok else {},
        "output_sha256": output_hashes(root, feed) if valid else {},
    }
    if status == "retained" and trusted:
        if row["output_sha256"] != trusted["output_sha256"]:
            raise ValueError(f"{name} changed after fallback validation")
        row["source_sha256"] = trusted["source_sha256"]
        row["last_success_at"] = trusted.get("last_success_at")
    elif not valid and trusted:
        row["last_validated"] = trusted
    directory = root / HEALTH
    directory.mkdir(parents=True, exist_ok=True)
    path = HEALTH / f"{name}.json"
    with tempfile.TemporaryDirectory(dir=directory) as stage:
        temp = Path(stage) / path.name
        temp.write_text(json.dumps(row, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        temp.replace(root / path)

    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        def show(value):
            return value if value is not None else "unknown"

        def delta(counts):
            return (f"{show(counts['previous'])} → {show(counts['current'])} "
                    f"(+{show(counts['added'])} / −{show(counts['removed'])}). ")

        try:
            with open(summary, "a", encoding="utf-8") as stream:
                detail = "Associations " + delta(row["associations"]) if name == "driver" else ""
                print(f"- **{name}** {status}. Validation {row['validation']}. "
                      f"Indicators {delta(row)}{detail}"
                      f"Last success {show(row['last_success_at'])}. "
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
        trusted = last_validated(root, name, saved)
        if saved and (not trusted or trusted["output_sha256"] == outputs):
            report[name] = saved
        else:
            report[name] = {
                "status": "changed" if saved else "unknown",
                "last_success_at": None, "consecutive_failures": None,
                **metrics(name, None, inventory(root, name, feed)), "output_sha256": outputs,
            }
    return report
