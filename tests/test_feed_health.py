"""Offline checks for inventory deltas, source provenance and fallback persistence."""

import contextlib
import gzip
import io
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

from native_vql import ROOT

sys.path.insert(0, str(ROOT / "scripts"))
import feed_health as health
import feed_baseline
import weekly_feeds as weekly


class HealthTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        for name in ("csv", "vql", "scripts", "templates", "tests", "yara"):
            (self.root / name).mkdir()
        self.output = self.root / "output"
        self.summary = self.root / "summary"
        env = patch.dict(os.environ, GITHUB_OUTPUT=str(self.output), GITHUB_STEP_SUMMARY=str(self.summary))
        env.start()
        self.addCleanup(env.stop)
        capture = contextlib.ExitStack()
        self.addCleanup(capture.close)
        capture.enter_context(contextlib.redirect_stderr(io.StringIO()))
        capture.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.feed = weekly.PROJECTS["bootloaders"]
        self.csv = self.root / self.feed.outputs[0]
        self.csv.write_text("SHA256,AuthentiSHA256\nA,X\nB,Y\n")
        (self.root / self.feed.outputs[1]).write_text("original")
        self.feeds = {"bootloaders": self.feed}

    def refresh(self):
        return weekly.refresh(self.root, "bootloaders", self.feed, "unused")

    def report(self):
        return health.manifest(self.root, self.feeds)["bootloaders"]

    def test_release_requires_all_eight_reviewed_feeds(self):
        self.assertEqual(set(weekly.FEEDS), {"bootloaders", "hijacklibs", "loldrivers", "lolrmm",
                                              "driver", "file", "process", "webshell"})
        unavailable = health.manifest(self.root / "empty", weekly.FEEDS)
        self.assertTrue(all(row["status"] == "unavailable" for row in unavailable.values()))
        reports = health.manifest(ROOT, weekly.FEEDS, require_coverage=True)
        for name, feed in weekly.FEEDS.items():
            with self.subTest(name=name):
                state = health.read_state(ROOT, name)
                self.assertTrue(state)
                self.assertGreater(reports[name]["current"], 0)
                if state["status"] == "baseline":
                    self.assertIsNone(reports[name]["last_success_at"])
                    self.assertIn(reports[name]["status"], ("unknown", "changed"))
                with self.assertRaisesRegex(ValueError, name):
                    health.manifest(self.root, {name: feed}, require_coverage=True)

    def test_baseline_retention_and_first_refresh_preserve_real_history(self):
        path = self.root / health.HEALTH / "bootloaders.json"
        path.parent.mkdir(parents=True)
        baseline = health.baseline(self.root, "bootloaders", self.feed)
        path.write_text(json.dumps(baseline))
        self.assertEqual(self.report()["status"], "unknown")
        with patch.object(weekly, "build", side_effect=OSError("offline")), patch.object(weekly, "validate"):
            self.assertFalse(self.refresh())
        self.assertEqual(self.report()["status"], "retained")
        self.assertIsNone(self.report()["last_success_at"])

        def build(root, stage, feed):
            (stage / "csv").mkdir()
            (stage / "vql").mkdir()
            (stage / feed.outputs[0]).write_text("SHA256,AuthentiSHA256\nA,X\nB,Y\nC,Z\nD,W\n")
            (stage / feed.outputs[1]).write_text("updated")

        with patch.object(weekly, "build", build), patch.object(weekly, "validate"):
            self.assertTrue(self.refresh())
        self.assertEqual(self.report()["current"], 4)
        self.assertIsNotNone(self.report()["last_success_at"])
        self.csv.write_text("SHA256,AuthentiSHA256\nA,X\nB,Y\n")
        with self.assertRaisesRegex(ValueError, "4 last validated"):
            health.manifest(self.root, self.feeds, require_coverage=True)
        path.unlink()
        with self.assertRaisesRegex(ValueError, "bootloaders"):
            health.manifest(self.root, self.feeds, require_coverage=True)

    def test_baseline_requires_coverage_and_cannot_assert_freshness(self):
        path = self.root / health.HEALTH / "bootloaders.json"
        path.parent.mkdir(parents=True)
        record = health.baseline(self.root, "bootloaders", self.feed)
        for broken in (dict(record, last_success_at="2025-01-01"), dict(record, coverage={}),
                       dict(record, output_sha256={}), dict(record, current=1)):
            path.write_text(json.dumps(broken))
            with self.subTest(record=broken), self.assertRaisesRegex(ValueError, "bootloaders"):
                health.manifest(self.root, self.feeds, require_coverage=True)

    def test_baseline_proposal_cannot_replace_history_or_bless_drift(self):
        path = self.root / health.update(self.root, "bootloaders", self.feed, None, "healthy", {})
        before = path.read_bytes()
        proposal = self.root.parent / (self.root.name + "-proposal.json")
        self.addCleanup(proposal.unlink, missing_ok=True)
        cmd = ["feed_baseline", "bootloaders", "--velociraptor", "unused", "--output"]
        with patch.object(feed_baseline, "ROOT", self.root), patch.object(feed_baseline, "validate") as validate:
            for target in (path, self.root / "new.json"):
                with patch.object(sys, "argv", cmd + [str(target)]), self.assertRaises(SystemExit):
                    feed_baseline.main()
            validate.assert_not_called()
            with patch.object(sys, "argv", cmd + [str(proposal)]):
                original = self.csv.read_bytes()
                validate.side_effect = lambda *args: self.csv.write_bytes(original + b"C,Z\n")
                with self.assertRaisesRegex(ValueError, "changed during validation"):
                    feed_baseline.main()
                self.assertFalse(proposal.exists())
                validate.side_effect = None
                feed_baseline.main()
                self.assertEqual(json.loads(proposal.read_text()), health.baseline(self.root, "bootloaders", self.feed))
                with self.assertRaises(SystemExit):
                    feed_baseline.main()
        self.assertEqual(path.read_bytes(), before)

    def test_source_hash_equal_count_replacement_and_unchanged_success(self):
        shutil.copyfile(ROOT / "scripts/base_functions.py", self.root / "scripts/base_functions.py")
        (self.root / "scripts/bootloaders.py").write_text(
            "from pathlib import Path\n"
            "from base_functions import record_source\n"
            "record_source('https://example.invalid/seed.json', b'fixture')\n"
            "Path('../csv/bootloaders.csv').write_text('SHA256,AuthentiSHA256\\nB,Y\\nC,Z\\n')\n"
            "Path('../vql/Bootloaders.yaml').write_text('updated')\n")
        with patch.object(weekly, "validate"):
            self.assertTrue(self.refresh())
            row = self.report()
            self.assertEqual((row["previous"], row["current"], row["added"], row["removed"]), (2, 2, 1, 1))
            self.assertEqual(row["source_sha256"], {"seed.json": hashlib.sha256(b"fixture").hexdigest()})
            self.assertEqual(row["last_success_at"], row["checked_at"])
            self.assertEqual(row["status"], "healthy")
            self.assertTrue(self.refresh())
            self.assertEqual((self.report()["added"], self.report()["removed"]), (0, 0))
        self.assertIn("Indicators 2 → 2 (+1 / −1)", self.summary.read_text())
        self.assertFalse(self.output.exists())

    def test_valid_retention_preserves_last_success_and_recovery_resets_failures(self):
        before = health.snapshot(self.root, "bootloaders", self.feed)
        source = {"original": "a" * 64}
        health.update(self.root, "bootloaders", self.feed, before, "healthy", source)
        last = self.report()["last_success_at"]
        with patch.object(weekly, "build", side_effect=OSError("blocked")), patch.object(weekly, "validate"):
            for count in (1, 2):
                self.assertFalse(self.refresh())
                row = self.report()
                self.assertEqual((row["status"], row["consecutive_failures"]), ("retained", count))
                self.assertEqual(row["last_success_at"], last)
                self.assertEqual(row["source_sha256"], source)
                self.assertEqual((row["added"], row["removed"]), (0, 0))
        health.update(self.root, "bootloaders", self.feed, before, "healthy", source)
        self.assertEqual(self.report()["consecutive_failures"], 0)
        self.assertFalse(self.output.exists())

    def test_altered_fallback_never_inherits_a_success_even_on_retry(self):
        before = health.snapshot(self.root, "bootloaders", self.feed)
        source = {"seed": "a" * 64}
        health.update(self.root, "bootloaders", self.feed, before, "healthy", source)
        verified = self.report()
        original = self.csv.read_bytes()
        with patch.object(weekly, "build", side_effect=OSError("offline")), patch.object(weekly, "validate"):
            # Both a smaller pair and a same-count substitution can pass internal validation.
            for count, rows in enumerate(("A,X\n", "A,X\nC,Z\n"), start=1):
                self.csv.write_text("SHA256,AuthentiSHA256\n" + rows)
                with self.assertRaisesRegex(ValueError, "last validated"):
                    self.refresh()
                state = health.read_state(self.root, "bootloaders")
                self.assertEqual((state["status"], state["consecutive_failures"]), ("failed", count))
                self.assertEqual(state["last_validated"]["output_sha256"], verified["output_sha256"])
                self.assertIsNone(state["removed"])
                self.assertEqual(self.report()["status"], "changed")
                self.assertIsNone(self.report()["last_success_at"])
                self.assertNotIn("source_sha256", self.report())
            self.csv.write_bytes(original)
            self.assertFalse(self.refresh())
            restored = self.report()
            self.assertEqual((restored["status"], restored["consecutive_failures"]), ("retained", 3))
            self.assertEqual(restored["last_success_at"], verified["last_success_at"])
            self.assertEqual(restored["source_sha256"], source)

    def test_depleted_install_cannot_lower_the_next_candidate_guard(self):
        original = self.csv.read_bytes()
        reduced = b"SHA256,AuthentiSHA256\nA,X\n"
        health.update(self.root, "bootloaders", self.feed, None, "healthy", {})

        def build(root, stage, feed):
            (stage / "csv").mkdir()
            (stage / "vql").mkdir()
            (stage / feed.outputs[0]).write_bytes(candidate)
            (stage / feed.outputs[1]).write_text("original")

        with patch.object(weekly, "build", build), patch.object(weekly, "validate"):
            candidate = reduced
            self.csv.write_bytes(reduced)
            with self.assertRaisesRegex(ValueError, "last validated"):
                self.refresh()
            self.assertEqual(self.report()["status"], "changed")
            # Even an inflated or unreadable install must not prevent an exact
            # verified restoration. The restored candidate still runs validation.
            self.csv.write_bytes(original + b"C,Z\nD,W\n")
            candidate = original
            self.assertTrue(self.refresh())
            self.assertEqual(self.csv.read_bytes(), original)
            self.assertEqual(self.report()["status"], "healthy")

    def test_equal_row_count_collapse_cannot_replace_drifted_install_even_after_failed_retry(self):
        header = "SHA256,AuthentiSHA256\n"
        original = header + "".join(f"{n % 517:064x},{1000 + n % 517:064x}\n" for n in range(520))
        repeated = header + f"{1:064x},{1001:064x}\n" * 520
        self.csv.write_text(original)
        health.update(self.root, "bootloaders", self.feed, None, "healthy", {})

        def build(root, stage, feed):
            (stage / "csv").mkdir()
            (stage / "vql").mkdir()
            (stage / feed.outputs[0]).write_text(candidate)
            (stage / feed.outputs[1]).write_text("updated")

        with patch.object(weekly, "validate"), patch.object(weekly, "build", build):
            candidate = repeated
            self.assertFalse(self.refresh())
            self.assertEqual(self.csv.read_text(), original)
            self.csv.write_text(repeated)
            with patch.object(weekly, "build", side_effect=OSError("offline")), \
                    self.assertRaisesRegex(ValueError, "last validated"):
                self.refresh()
            with self.assertRaisesRegex(ValueError, "last validated"):
                self.refresh()
            state = health.read_state(self.root, "bootloaders")
            self.assertEqual((state["status"], state["consecutive_failures"]), ("failed", 3))
            self.assertEqual(state["last_validated"]["coverage"][self.feed.outputs[0]],
                             {"rows": 520, "distinct SHA256": 517, "distinct AuthentiSHA256": 517})
            self.assertEqual((self.root / self.feed.outputs[1]).read_text(), "original")
            candidate = original.replace(f"{1:064x},", f"{800:064x},")
            self.assertTrue(self.refresh())
            self.assertEqual(self.csv.read_text(), candidate)
            self.assertEqual(self.report()["status"], "healthy")

    def test_first_validated_retention_pins_both_members_without_claiming_freshness(self):
        with patch.object(weekly, "build", side_effect=OSError("offline")), patch.object(weekly, "validate"):
            self.assertFalse(self.refresh())
            self.assertIsNone(self.report()["last_success_at"])
            (self.root / self.feed.outputs[1]).write_text("altered")
            with self.assertRaisesRegex(ValueError, "last validated"):
                self.refresh()
            self.assertEqual(self.report()["status"], "changed")

    def test_legacy_report_allows_exact_restoration_but_cannot_validate_drift(self):
        report = self.root / health.update(self.root, "bootloaders", self.feed, None, "healthy", {})
        legacy = json.loads(report.read_text())
        del legacy["coverage"]
        report.write_text(json.dumps(legacy))
        health.manifest(self.root, self.feeds, require_coverage=True)
        stage = self.root / "stage"
        for path in self.feed.outputs:
            (stage / path).parent.mkdir(parents=True)
            shutil.copyfile(self.root / path, stage / path)
        self.csv.write_text("SHA256,AuthentiSHA256\nA,X\nA,X\n")
        with self.assertRaisesRegex(ValueError, "missing coverage"):
            health.manifest(self.root, self.feeds, require_coverage=True)
        weekly.check_counts(self.root, stage, self.feed)
        (stage / self.feed.outputs[0]).write_bytes(self.csv.read_bytes())
        with self.assertRaisesRegex(ValueError, "missing coverage"):
            weekly.check_counts(self.root, stage, self.feed)

    def test_corrupt_or_incomplete_coverage_cannot_be_used_for_release_or_fallback(self):
        report = self.root / health.update(self.root, "bootloaders", self.feed, None, "healthy", {})
        valid = json.loads(report.read_text())
        damaged = dict(valid["output_sha256"], **{self.feed.outputs[0]: "invalid"})
        for bad in ("{", json.dumps(dict(valid, output_sha256=damaged)),
                    json.dumps(dict(valid, coverage={self.feed.outputs[0]: {"rows": 2}})),
                    json.dumps(dict(valid, coverage={self.feed.outputs[0]: {"rows": True}}))):
            with self.subTest(report=bad):
                report.write_text(bad)
                with self.assertRaisesRegex(ValueError, "last validated"):
                    health.manifest(self.root, self.feeds, require_coverage=True)
                with self.assertRaisesRegex(ValueError, "last validated"):
                    health.check_fallback(self.root, "bootloaders", self.feed)
                with self.assertRaisesRegex(ValueError, "last validated"):
                    weekly.check_counts(self.root, self.root, self.feed)
        report.write_text(json.dumps(valid))
        self.csv.unlink()
        with self.assertRaisesRegex(ValueError, "Missing bootloaders"):
            health.manifest(self.root, self.feeds, require_coverage=True)

    def test_drifted_forge_platform_cannot_borrow_coverage_from_another_platform(self):
        feed = weekly.FORGE["process"]

        def install(counts):
            for relative, size in zip(feed.outputs, counts):
                (self.root / relative).write_text(
                    "".join(f"rule Fixture{i} {{ condition: false }}\n" for i in range(size)))
            for relative in feed.outputs[3:]:
                (self.root / relative).write_text("fixture")

        install([4, 4, 4])
        health.update(self.root, "process", feed, None, "healthy", {})
        install([6, 2, 4])
        with self.assertRaisesRegex(ValueError, "linux.*4 to 2 public rules"):
            health.manifest(self.root, {"process": feed}, require_coverage=True)
        with self.assertRaisesRegex(ValueError, "linux.*4 to 2 public rules"):
            weekly.check_counts(self.root, self.root, feed)

    def test_corrupt_history_or_inconsistent_counts_do_not_reset_trust(self):
        path = self.root / health.HEALTH / "bootloaders.json"
        with patch.object(weekly, "build", side_effect=OSError("offline")), patch.object(weekly, "validate"):
            health.update(self.root, "bootloaders", self.feed, None, "healthy", {})
            report = json.loads(path.read_text())
            path.write_text(json.dumps(dict(report, current=520)))
            with self.assertRaisesRegex(ValueError, "coverage differs"):
                self.refresh()
            for corrupt in ("{", json.dumps(dict(report, current="invalid"))):
                path.write_text(corrupt)
                for attempt in (1, 2):
                    with self.assertRaisesRegex(ValueError, "last validated"):
                        self.refresh()
                    state = health.read_state(self.root, "bootloaders")
                    self.assertEqual(state["consecutive_failures"], attempt)
            health.update(self.root, "bootloaders", self.feed, None, "healthy", {})
            self.assertFalse(self.refresh())

    def test_driver_association_deltas_are_separate_from_distinct_digest_counts(self):
        from test_loldrivers_yara import drivers, coverage_feed
        feed = weekly.DRIVER_YARA
        path = self.root / feed.outputs[0]
        path.write_text(drivers.render(coverage_feed(4, 4, copies=2)))
        before = health.snapshot(self.root, "driver", feed)
        path.write_text(drivers.render(coverage_feed(4, 4)))
        health.update(self.root, "driver", feed, before, "healthy", {})
        row = health.manifest(self.root, {"driver": feed})["driver"]
        self.assertEqual((row["previous"], row["current"], row["added"], row["removed"]), (8, 8, 0, 0))
        self.assertEqual(row["associations"], {"previous": 16, "current": 8, "added": 0, "removed": 8})
        self.assertIn("Associations 16 → 8 (+0 / −8)", self.summary.read_text())
        self.assertNotIn("LOLDrivers_", json.dumps(row))

    def test_driver_category_and_attribution_guards_survive_drift(self):
        from test_loldrivers_yara import drivers, coverage_feed
        feed = weekly.DRIVER_YARA
        path = self.root / feed.outputs[0]
        path.write_text(drivers.render(coverage_feed(4, 4, copies=2)))
        health.update(self.root, "driver", feed, None, "healthy", {})
        for candidate, reason in ((coverage_feed(6, 2, copies=2), "4 to 2 distinct digests"),
                                  (coverage_feed(4, 4), "rule/source coverage")):
            path.write_text(drivers.render(candidate))
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(ValueError, reason):
                    health.manifest(self.root, {"driver": feed}, require_coverage=True)
                with self.assertRaisesRegex(ValueError, reason):
                    weekly.check_counts(self.root, self.root, feed)

    def amcache_files(self, directory, groups):
        """Build two category tables with distinct primary and additional IDs."""
        import loldrivers
        for folder in ("csv", "templates", "vql"):
            (directory / folder).mkdir(exist_ok=True, parents=True)
        shutil.copyfile(ROOT / "templates/LolDrivers.template", directory / "templates/LolDrivers.template")
        data = [dict(Id=source, Category=category, KnownVulnerableSamples=[{"SHA1": f"{digest:040x}"}])
                for category, entries in zip(("malicious", "vulnerable driver"), groups)
                for digest, sources in entries.items() for source in sources]
        # Model independently generated or manually replaced snapshots.
        for name in weekly.PROJECTS["loldrivers"].outputs[:2]:
            (directory / name).unlink(missing_ok=True)
        loldrivers.build(data, directory)

    def test_amcache_secondary_source_collapse_isolated_despite_unchanged_hashes(self):
        feed = weekly.PROJECTS["loldrivers"]
        # Mirror the audited loss without pinning the changing feed size.
        groups = [{i: ["original", "secondary"] for i in range(n)} for n in (17, 68)]
        self.amcache_files(self.root, groups)
        installed = {name: (self.root / name).read_bytes() for name in feed.outputs}
        reduced = [{i: ["original"] for i in entries} for entries in groups]

        def build(root, stage, group):
            self.amcache_files(stage, reduced)
            counts = health.metrics("loldrivers", health.inventory(root, "loldrivers", group),
                                    health.inventory(stage, "loldrivers", group))
            self.assertEqual((counts["current"], counts["removed"]), (85, 0))
            self.assertEqual(counts["associations"]["removed"], 85)

        with patch.object(weekly, "build", build), patch.object(weekly, "validate") as validate:
            self.assertFalse(weekly.refresh(self.root, "loldrivers", feed, "unused"))
            validate.assert_called_once_with(self.root, "loldrivers", feed, "unused")
        self.assertEqual(installed, {name: (self.root / name).read_bytes() for name in feed.outputs})
        row = health.read_state(self.root, "loldrivers")
        self.assertEqual((row["status"], row["current"], row["associations"]["current"]),
                         ("retained", 85, 170))
        self.assertIn("Associations 170 → 170 (+0 / −0)", self.summary.read_text())
        self.assertNotIn("/drivers/", json.dumps(row))

    def test_amcache_sources_are_per_digest_and_category_with_real_retirements(self):
        feed = weekly.PROJECTS["loldrivers"]
        groups = [{1: ["b", "c", "c"], 2: ["d"], 3: ["e"], 4: ["f"]}, {1: ["b"]}]
        self.amcache_files(self.root, groups)
        before = health.inventory(self.root, "loldrivers", feed)
        stage = self.root / "stage"
        # Reassign one source to a different digest or replace the primary.
        for changed in ({**groups[0], 1: ["b"], 2: ["d", "c"]}, {**groups[0], 1: ["a", "c"]}):
            self.amcache_files(stage, (changed, groups[1]))
            with self.assertRaisesRegex(ValueError, "source"):
                weekly.check_counts(self.root, stage, feed)
        # A new alphabetically earlier primary preserves both old sources.
        self.amcache_files(stage, ({1: ["a", "b", "c"], 2: ["d"], 3: ["e"]}, groups[1]))
        weekly.check_counts(self.root, stage, feed)
        counts = health.metrics("loldrivers", before, health.inventory(stage, "loldrivers", feed))
        self.assertEqual((counts["previous"], counts["current"], counts["removed"]), (5, 4, 1))
        self.assertEqual((counts["associations"]["added"], counts["associations"]["removed"]), (1, 1))

    def test_amcache_direct_release_retry_and_legacy_history_check_source_coverage(self):
        feed = weekly.PROJECTS["loldrivers"]
        groups = [{1: ["a", "b"]}, {1: ["c"]}]
        baseline = self.root / "baseline"
        self.amcache_files(baseline, groups)
        self.amcache_files(self.root, groups)
        report = self.root / health.update(self.root, "loldrivers", feed, None, "healthy", {})
        saved = json.loads(report.read_text())
        # Intact legacy reports upgrade on the next retention or successful run.
        legacy = dict(saved)
        legacy.pop("associations", None)
        report.write_text(json.dumps(legacy))
        health.check_fallback(self.root, "loldrivers", feed)
        health.update(self.root, "loldrivers", feed, None, "retained", {})
        for changed in (({1: ["a"]}, {1: ["c", "d"]}), ({1: ["a", "d"]}, {1: ["c"]})):
            self.amcache_files(self.root, changed)
            with self.assertRaisesRegex(ValueError, "source"):
                health.manifest(self.root, {"loldrivers": feed}, require_coverage=True)
            with self.assertRaisesRegex(ValueError, "last validated"):
                health.check_fallback(self.root, "loldrivers", feed)
            health.update(self.root, "loldrivers", feed, None, "failed", {})
            with self.assertRaisesRegex(ValueError, "source"):
                weekly.check_counts(self.root, self.root, feed)
            weekly.check_counts(self.root, baseline, feed)
        self.amcache_files(self.root, ({1: ["a", "b", "d"]}, groups[1]))
        weekly.check_counts(self.root, self.root, feed)
        del saved["associations"]["categories"]["Malicious"]["sources_sha256"]
        report.write_text(json.dumps(saved))
        with self.assertRaisesRegex(ValueError, "source"):
            health.manifest(self.root, {"loldrivers": feed}, require_coverage=True)
        report.write_text(json.dumps(legacy))
        with self.assertRaisesRegex(ValueError, "source"):
            weekly.check_counts(self.root, self.root, feed)
        weekly.check_counts(self.root, baseline, feed)

    def test_driver_source_or_rule_swap_fails_release_and_retry_even_with_growth(self):
        from test_loldrivers_yara import drivers, coverage_feed
        feed = weekly.DRIVER_YARA
        path = self.root / feed.outputs[0]
        path.write_text(drivers.render(coverage_feed(4, 4, copies=2)))
        health.update(self.root, "driver", feed, None, "healthy", {})
        for field in ("yaml/test_0_1_1.yaml", "LOLDrivers_test_0_1_1"):
            for count in (4, 5):
                candidate = coverage_feed(count, 4, copies=2)
                text = candidate["malicious"]
                self.assertIn(field, text)
                candidate["malicious"] = text.replace(field, field.replace("_1_1", "_1_9"))
                path.write_text(drivers.render(candidate))
                with self.subTest(field=field, count=count):
                    with self.assertRaisesRegex(ValueError, "rule/source"):
                        health.manifest(self.root, {"driver": feed}, require_coverage=True)
                    health.update(self.root, "driver", feed, None, "failed", {})
                    with self.assertRaisesRegex(ValueError, "rule/source"):
                        weekly.check_counts(self.root, self.root, feed)
        # Removing an entire digest in one category does not remove it from the other.
        path.write_text(drivers.render(coverage_feed(3, 4, copies=3)))
        weekly.check_counts(self.root, self.root, feed)
        result = health.manifest(self.root, {"driver": feed}, require_coverage=True)
        self.assertEqual(result["driver"]["status"], "changed")

    def test_driver_source_fingerprints_survive_failure_and_allow_repair(self):
        from test_loldrivers_yara import drivers, coverage_feed
        feed = weekly.DRIVER_YARA
        path = self.root / feed.outputs[0]
        path.write_text(drivers.render(coverage_feed(4, 4)))
        record = self.root / health.update(self.root, "driver", feed, None, "healthy", {})
        saved = json.loads(record.read_text())
        self.assertNotIn("LOLDrivers_", record.read_text())
        self.assertNotIn("yaml/test", record.read_text())
        self.assertNotIn(hashlib.sha256(b"fixture1").hexdigest(), record.read_text())
        self.assertIn("source_index", saved)
        self.assertNotIn("source_index", health.manifest(self.root, {"driver": feed})["driver"])
        health.update(self.root, "driver", feed, None, "failed", {})
        failed = json.loads(record.read_text())
        self.assertEqual(failed["last_validated"]["source_index"], saved["source_index"])
        self.assertNotIn("source_index", json.dumps(health.manifest(self.root, {"driver": feed})))
        stage = self.root / "candidate"
        (stage / "vql").mkdir(parents=True)
        (stage / feed.outputs[0]).write_text(drivers.render(coverage_feed(5, 4)))
        path.write_text("unreadable")
        weekly.check_counts(self.root, stage, feed)
        for index in (None, {}, dict(saved["source_index"], sha256="0" * 64)):
            with self.subTest(index=index):
                damaged = dict(saved)
                if index is None:
                    del damaged["source_index"]
                else:
                    damaged["source_index"] = index
                record.write_text(json.dumps(damaged))
                with self.assertRaisesRegex(ValueError, "source"):
                    weekly.check_counts(self.root, stage, feed)

    def test_amcache_trusted_csvs_still_compared_if_only_generated_yaml_changed(self):
        feed = weekly.PROJECTS["loldrivers"]
        groups = [{1: ["a", "b"], 2: ["c"]}, {3: ["d"]}]
        self.amcache_files(self.root, groups)
        record = self.root / health.update(self.root, "loldrivers", feed, None, "healthy", {})
        # An older snapshot can still compare the exact, trusted CSVs directly.
        saved = json.loads(record.read_text())
        saved.pop("source_index", None)
        record.write_text(json.dumps(saved))
        stage = self.root / "candidate"
        yaml = self.root / "vql/LolDrivers.yaml"
        yaml.write_bytes(yaml.read_bytes() + b"\n")
        for changed in ({1: ["a"], 2: ["c", "x", "y"]}, {1: ["a"], 2: ["c"], 4: ["z"]}):
            self.amcache_files(stage, (changed, groups[1]))
            with self.assertRaisesRegex(ValueError, "Lost 1 LOLDrivers source"):
                weekly.check_counts(self.root, stage, feed)
        self.amcache_files(stage, ({**groups[0], 4: ["z"]}, groups[1]))
        weekly.check_counts(self.root, stage, feed)
        with self.assertRaisesRegex(ValueError, "last validated"):
            health.check_fallback(self.root, "loldrivers", feed)

    def test_amcache_replacements_cannot_hide_behind_added_sources_or_hashes(self):
        feed = weekly.PROJECTS["loldrivers"]
        groups = [{1: ["a", "b"], 2: ["c"], 3: ["d"], 4: ["e"]}, {5: ["f"]}]
        self.amcache_files(self.root, groups)
        health.update(self.root, "loldrivers", feed, None, "healthy", {})
        for replacement in ({2: ["c", "x", "y"]}, {6: ["z"]}):
            self.amcache_files(self.root, ({**groups[0], 1: ["a"], **replacement}, groups[1]))
            with self.assertRaisesRegex(ValueError, "source"):
                health.manifest(self.root, {"loldrivers": feed}, require_coverage=True)
            with self.assertRaisesRegex(ValueError, "source"):
                weekly.check_counts(self.root, self.root, feed)
        # Both sources retire with SHA-1 #1. Adding #6 must still be allowed.
        self.amcache_files(self.root, ({2: ["c"], 3: ["d"], 4: ["e"], 6: ["z"]}, groups[1]))
        weekly.check_counts(self.root, self.root, feed)
        health.manifest(self.root, {"loldrivers": feed}, require_coverage=True)

    def test_invalid_fallback_fails_job_and_only_names_its_health_record(self):
        with patch.object(weekly, "build", side_effect=OSError("blocked")), \
                patch.object(weekly, "validate", side_effect=ValueError("broken fallback")):
            with self.assertRaisesRegex(ValueError, "broken fallback"):
                self.refresh()
        row = self.report()
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["validation"], "failed")
        self.assertIsNone(row["last_success_at"])
        self.assertIsNone(row["current"])
        self.assertEqual(self.output.read_text(), "health_only=catalog/feed-health/bootloaders.json\n")

    def test_missing_corrupt_and_stale_history_cannot_assert_freshness(self):
        self.assertEqual(self.report()["status"], "unknown")
        self.assertIsNone(self.report()["last_success_at"])
        path = self.root / health.HEALTH / "bootloaders.json"
        path.parent.mkdir(parents=True)
        path.write_text("{")
        self.assertEqual(self.report()["status"], "unknown")
        health.update(self.root, "bootloaders", self.feed, None, "healthy", {"seed": "b" * 64})
        self.csv.write_text("SHA256,AuthentiSHA256\nC,Z\n")
        row = self.report()
        self.assertEqual((row["status"], row["current"]), ("changed", 1))
        self.assertIsNone(row["last_success_at"])
        self.assertNotIn("source_sha256", row)

    def test_unwritable_history_signals_publication_gate_and_permits_next_refresh(self):
        with patch.object(weekly, "build", side_effect=OSError("offline")), patch.object(weekly, "validate"):
            with patch.object(health, "update", side_effect=PermissionError("denied")):
                self.assertFalse(self.refresh())
            self.assertEqual(self.output.read_text(), "health_error=true\n")
            self.assertFalse(self.refresh())
            self.assertEqual(self.report()["status"], "retained")

    def test_coverage_is_counted_by_category_and_platform(self):
        feed = weekly.FORGE["file"]
        for name in feed.outputs[:3]:
            (self.root / name).write_bytes(gzip.compress(b"rule Shared { condition: true }\n"))
        before = health.inventory(self.root, "file", feed)
        (self.root / feed.outputs[1]).write_bytes(gzip.compress(b"rule Replacement { condition: true }\n"))
        after = health.inventory(self.root, "file", feed)
        self.assertEqual((before.total(), (after - before).total(), (before - after).total()), (3, 1, 1))
        self.amcache_files(self.root, ({1: ["shared"]}, {1: ["shared"]}))
        self.assertEqual(health.inventory(self.root, "loldrivers", weekly.PROJECTS["loldrivers"]).total(), 2)
