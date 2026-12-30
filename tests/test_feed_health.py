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
        for name in weekly.PROJECTS["loldrivers"].outputs[:2]:
            (self.root / name).write_text("SHA1\nshared\n")
        self.assertEqual(health.inventory(self.root, "loldrivers", weekly.PROJECTS["loldrivers"]).total(), 2)
