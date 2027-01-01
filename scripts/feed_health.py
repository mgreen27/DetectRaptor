"""Summarize installed weekly data. Never put raw indicators in health records."""

from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import zlib

from base_functions import sha256sum


# Count signatures in a category/platform separately. A rule losing a platform
# should remain visible even when its name still exists in another bundle.
CSV_FIELDS = {
    "bootloaders": ("SHA256", "AuthentiSHA256"),
    "hijacklibs": ("DllName", "ExpectedLocation", "ExecutablePath", "ExecutableSHA256"),
    "loldrivers": ("SHA1", "Category", "LolDriversUrl", "AdditionalSources"),
    "lolrmm": ("Name", "PathRegex", "DomainRegex"),
}
HEALTH = Path("catalog/feed-health")


def inventory(root, name, feed, *, allow_missing=False):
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
            if allow_missing and not (root / relative).is_file():
                continue
            with (root / relative).open(encoding="utf-8-sig", newline="") as stream:
                rows = csv.DictReader(stream, strict=True)
                if name == "loldrivers":
                    from loldrivers import associations
                    category = Path(relative).stem.removeprefix("drivers_").capitalize()
                    items.update(associations(rows, category))
                    continue
                for row in rows:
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

    def valid_fields(coverage):
        return (isinstance(coverage, dict)
                and all(isinstance(fields, dict) and
                        all(type(value) is int and value >= 0 for value in fields.values())
                        for fields in coverage.values()))

    return (valid_count(snapshot)
            and isinstance(snapshot.get("output_sha256"), dict)
            and all(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest)
                    for digest in snapshot["output_sha256"].values())
            and isinstance(snapshot.get("source_sha256"), dict)
            and ("coverage" not in snapshot or valid_fields(snapshot["coverage"]))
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
            or state.get("status") not in ("baseline", "healthy", "retained", "failed")
            or (state["status"] == "baseline"
                and (not state.get("coverage") or state.get("last_success_at") is not None
                     or state.get("source_sha256")
                     or (name in ("driver", "loldrivers") and not state.get("associations"))))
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


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()


def source_index(items):
    """One sorted fingerprint pair per distinct (category, digest, source[, rule])."""
    entries = sorted(f"{fingerprint(key[:2])}:{fingerprint(key)}" for key in items)
    return {"entries": entries, "sha256": fingerprint(entries)}


def check_driver_sources(trusted, items, *, exact):
    """An association may disappear only when its category and digest retire together."""
    if "source_index" not in trusted:
        if exact:
            return  # Upgrade older records using the byte-identical installed data.
        raise ValueError("Restore the last validated driver files to recover source identities")

    old = trusted["source_index"]
    new = source_index(items)
    if exact:
        if old != new:
            raise ValueError("Driver source identities differ from the last validated snapshot")
        return
    entries = old.get("entries") if isinstance(old, dict) else None
    if (not isinstance(entries, list)
            or len(entries) != trusted.get("associations", {}).get("current")
            or not all(isinstance(v, str) and re.fullmatch("[0-9a-f]{64}:[0-9a-f]{64}", v)
                       for v in entries)
            or len({v.split(":")[0] for v in entries}) != trusted["current"]
            or entries != sorted(set(entries)) or old.get("sha256") != fingerprint(entries)):
        raise ValueError("Invalid driver source index in the last validated snapshot")

    retained = {v.split(":")[0] for v in new["entries"]}
    lost = sum(v.split(":")[0] in retained for v in set(entries).difference(new["entries"]))
    if lost:
        raise ValueError(f"Driver rule/source coverage lost {lost} associations on retained digests")


def amcache_categories(items):
    """Keep compact comparison keys for a drifted checkout, without recording indicators."""
    groups = {}
    for category, digest, source in items:
        groups.setdefault(category, set()).add((digest, source))
    result = {}
    for category, pairs in groups.items():
        digests = {digest for digest, _ in pairs}
        result[category] = {
            "digests": len(digests), "sources": len(pairs),
            "digests_sha256": fingerprint(sorted(digests)), "sources_sha256": fingerprint(sorted(pairs)),
        }
    return result


def metrics(name, before, after):
    if name not in ("driver", "loldrivers"):
        return changes(before, after)

    def digests(items):
        return Counter({key[:2] for key in items}) if items is not None else None

    # Keep the original digest unit for consumers of the health manifest.
    associations = changes(before, after)
    if name == "loldrivers" and after is not None:
        associations["categories"] = amcache_categories(after)
    return {**changes(digests(before), digests(after)), "associations": associations}


def recorded_metrics(name, before, after):
    """Keep the detailed driver comparison data in the catalog only."""
    counts = metrics(name, before, after)
    if name in ("driver", "loldrivers") and after is not None:
        counts["source_index"] = source_index(after)
    return counts


def baseline(root, name, feed):
    """Propose a reviewed starting point without claiming a successful download."""
    current = recorded_metrics(name, None, inventory(root, name, feed))
    coverage = feed.coverage(root)
    check_fields({}, coverage)
    if not current["current"] or not coverage:
        raise ValueError(f"Cannot establish an empty {name} baseline")
    return {
        "feed": name, "status": "baseline", "consecutive_failures": 0,
        "last_success_at": None, "source_sha256": {},
        "output_sha256": output_hashes(root, feed), "coverage": coverage, **current,
    }


def last_validated(root, name, state):
    """Keep the last validated fingerprint through failed attempts, including legacy reports."""
    if state.get("status") in ("baseline", "healthy", "retained"):
        return {key: state[key] for key in ("output_sha256", "source_sha256", "last_success_at",
                                            "current", "associations", "coverage", "source_index") if key in state}
    if state.get("last_validated"):
        return state["last_validated"]
    # A corrupt report or an older failed record that lost the last successful
    # hashes is not a first run. Restore its verified history before promotion.
    if state.get("last_success_at") or (not state and (root / HEALTH / f"{name}.json").exists()):
        return {"output_sha256": {}, "source_sha256": {}, "current": None}
    return {}


def check_fields(previous, current):
    """Permit at most a quarter loss in each field, including each platform."""
    for path, fields in current.items():
        for unit, count in fields.items():
            before = previous.get(path, {}).get(unit, 0)
            if count * 4 < before * 3 or (not count and unit in ("rows", "public rules", "distinct digests")):
                raise ValueError(f"{path} fell from {before} to {count} {unit}")


def check_amcache_history(trusted, counts, *, exact):
    """Check compact category summaries independently of per-digest provenance."""
    previous = trusted.get("associations", {}).get("categories")
    current = counts["associations"]["categories"]
    if exact:
        # Legacy snapshots can be upgraded from their byte-identical CSVs.
        if previous is not None and previous != current:
            raise ValueError("LOLDrivers source coverage differs from the last validated snapshot")
        return
    if not isinstance(previous, dict) or previous.keys() != current.keys():
        raise ValueError("Restore the last validated LOLDrivers files to recover source coverage")
    for category, old in previous.items():
        if (not isinstance(old, dict)
                or any(type(old.get(key)) is not int for key in ("digests", "sources"))
                or not 0 < old["digests"] <= old["sources"]
                or any(not isinstance(old.get(key), str) or not re.fullmatch("[0-9a-f]{64}", old[key])
                       for key in ("digests_sha256", "sources_sha256"))):
            raise ValueError(f"Invalid {category} driver source coverage in the last validated snapshot")
    if (sum(row["sources"] for row in previous.values()) != trusted["associations"]["current"]
            or sum(row["digests"] for row in previous.values()) != trusted["current"]):
        raise ValueError("Inconsistent LOLDrivers source coverage in the last validated snapshot")


def _check_snapshot(root, name, feed, trusted, *, exact):
    """Apply the same recorded baseline to a staged candidate and a direct release."""
    if not trusted.get("current") or set(trusted["output_sha256"]) != set(feed.outputs):
        raise ValueError(f"Cannot verify {name} against the last validated snapshot")
    items = snapshot(root, name, feed)
    counts = metrics(name, None, items)
    if not counts["current"]:
        raise ValueError(f"Cannot measure {name} against the last validated snapshot")
    previous = trusted.get("coverage")
    fields = feed.coverage(root)
    if name == "loldrivers":
        check_amcache_history(trusted, counts, exact=exact)
    if exact:
        if name in ("driver", "loldrivers"):
            check_driver_sources(trusted, items, exact=True)
        # Intact legacy files can still establish the per-field baseline.
        if (counts["current"] != trusted["current"]
                or (previous is not None and previous != fields)
                or ("associations" in trusted and counts.get("associations", {}).get("current")
                    != trusted["associations"]["current"])):
            raise ValueError(f"{name} coverage differs from the last validated snapshot")
        return
    if (not previous or previous.keys() != fields.keys()
            or any(previous[path].keys() != values.keys() for path, values in fields.items())):
        raise ValueError(f"Restore the last validated {name} files to recover missing coverage counts")
    if counts["current"] * 4 < trusted["current"] * 3:
        raise ValueError(f"{name} fell from {trusted['current']} last validated indicators "
                         f"to {counts['current']}")
    check_fields(previous, fields)
    if name in ("driver", "loldrivers"):
        # The older Amcache category fingerprints also prove exact, unchanged
        # associations when only driver display metadata has changed.
        same_sources = (name == "loldrivers" and "source_index" not in trusted
                        and trusted["associations"]["categories"] == counts["associations"]["categories"])
        check_driver_sources(trusted, items, exact=same_sources)


def coverage_inputs_match(root, name, feed, trusted, *, outputs=None):
    # Amcache source attribution lives in the CSVs. A regenerated query must
    # not prevent the weekly runner from comparing byte-identical CSV inputs.
    paths = feed.outputs
    if name == "loldrivers":
        paths = [p for p in paths if p.endswith(".csv")]
    return all((outputs[p] if outputs is not None else sha256sum(root / p))
               == trusted["output_sha256"].get(p) for p in paths)


def check_recorded_coverage(root, stage, name, feed):
    """Only an intact installation may supply the ordinary per-field baseline."""
    trusted = last_validated(root, name, read_state(root, name))
    if not trusted:
        return False
    try:
        intact = coverage_inputs_match(root, name, feed, trusted)
    except OSError:
        intact = False
    if intact:
        _check_snapshot(root, name, feed, trusted, exact=True)
        return False
    exact = coverage_inputs_match(stage, name, feed, trusted)
    _check_snapshot(stage, name, feed, trusted, exact=exact)
    return True  # Never compare recovery candidates with untrusted installed data.


def check_fallback(root, name, feed):
    """An internally consistent pair can still be a truncated or edited snapshot."""
    trusted = last_validated(root, name, read_state(root, name))
    if not trusted:
        return  # No previous verified files. Require normal full validation to bootstrap.
    if trusted["output_sha256"] != output_hashes(root, feed):
        raise ValueError(f"{name} outputs differ from the last validated snapshot")
    _check_snapshot(root, name, feed, trusted, exact=True)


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
        **recorded_metrics(name, before, after),
        "source_sha256": sources if ok else {},
        "output_sha256": output_hashes(root, feed) if valid else {},
    }
    if after is not None:
        row["coverage"] = feed.coverage(root)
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
                detail = "Associations " + delta(row["associations"]) if "associations" in row else ""
                print(f"- **{name}** {status}. Validation {row['validation']}. "
                      f"Indicators {delta(row)}{detail}"
                      f"Last success {show(row['last_success_at'])}. "
                      f"Consecutive failures {row['consecutive_failures']}.", file=stream)
                for source, digest in row["source_sha256"].items():
                    print(f"  - {source} SHA-256 `{digest}`", file=stream)
        except OSError as error:
            print(f"Cannot write health summary: {error}", file=sys.stderr)
    return path


def manifest(root, feeds, *, require_coverage=False):
    """Do not attach old freshness claims to manually replaced files."""
    report = {}
    for name, feed in feeds.items():
        saved = read_state(root, name)
        trusted = last_validated(root, name, saved)
        # Missing history must never make the candidate its own release baseline.
        if require_coverage and not trusted:
            raise ValueError(f"No validated {name} snapshot for release. Restore its reviewed baseline.")
        if not all((root / p).is_file() for p in feed.outputs):
            if require_coverage:
                raise ValueError(f"Missing {name} release files")
            report[name] = {"status": "unavailable"}
            continue
        outputs = output_hashes(root, feed)
        if require_coverage:
            exact = coverage_inputs_match(root, name, feed, trusted, outputs=outputs)
            _check_snapshot(root, name, feed, trusted, exact=exact)
        if saved and (not trusted or trusted["output_sha256"] == outputs):
            # The baseline protects coverage. Only a real refresh can establish freshness.
            # The detailed fingerprint index is for the updater, not ZIP consumers.
            saved.pop("source_index", None)
            saved.get("last_validated", {}).pop("source_index", None)
            report[name] = dict(saved, status="unknown") if saved["status"] == "baseline" else saved
        else:
            report[name] = {
                "status": "changed" if saved else "unknown",
                "last_success_at": None, "consecutive_failures": None,
                **metrics(name, None, inventory(root, name, feed)), "output_sha256": outputs,
            }
    return report
