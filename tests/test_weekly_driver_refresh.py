"""Exercise the release runner in disposable checkouts without downloads or nested full suites."""

import contextlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

from test_loldrivers_yara import coverage_feed, drivers


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import weekly_feeds as weekly

RUNNER = "scripts/test_detections.sh"
WEEKLY = "--refresh-driver-yara"


# Test doubles for the external refresh and replay processes. A failed generator
# can leave a complete-looking output, so exit status and staged bytes both matter.
GENERATOR = """
import os
from pathlib import Path

from driver_source import associations, check_coverage

if __name__ == "__main__":
    root = Path(os.environ["FIXTURE"])
    (root / "attempted").touch()
    mode = os.environ["REFRESH"]
    if mode != "missing":
        Path("../vql/LolDriversYara.yaml").write_bytes((root / "new").read_bytes())
    if mode == "fail":
        raise SystemExit(1)
"""

# Verify the complete file is still present after generation.
VERIFIER = """#!/usr/bin/env python
import json, sys
from pathlib import Path

if sys.argv[1] == "query":
    for item in json.loads(sys.argv[sys.argv.index("--env")+1].removeprefix("Files=")):
        size = len(Path(item["Path"]).read_bytes())
        print(json.dumps(dict(Path=item["Path"], Bytes=size, Verified=size, Errors=None)))
"""

DRIVER_TEST = """
import os
from pathlib import Path
import unittest

class DriverReplay(unittest.TestCase):
    def test_selected_artifact(self):
        root = Path(os.environ["FIXTURE"]).resolve()
        checkout = Path(__file__).resolve().parents[1]
        name = "vql/LolDriversYara.yaml"
        old, new = (root / "old").read_bytes(), (root / "new").read_bytes()
        if checkout != root:
            (root / "candidate-replayed").touch()
            self.assertEqual((root / name).read_bytes(), old)
            self.assertNotIn(checkout / name, (root / "vql").glob("*.yaml"))
            self.assertNotEqual(os.environ["REFRESH"], "reject")
        elif Path.cwd().resolve() == root:
            (root / "full-suite-ran").touch()
        else:
            (root / "fallback-replayed").touch()
        self.assertIn((checkout / name).read_bytes(), (old, new))
"""


class WeeklyDriverRefreshTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        for name in ("scripts", "tests", "templates", "vql"):
            (self.root / name).mkdir()
        for name in (RUNNER, "scripts/weekly_feeds.py", "scripts/base_functions.py", "scripts/feed_health.py"):
            shutil.copyfile(ROOT / name, self.root / name)
        shutil.copyfile(ROOT / "scripts/loldrivers_yara.py", self.root / "scripts/driver_source.py")
        self.verifier = self.root / "verifier"
        self.verifier.write_text(VERIFIER)
        self.verifier.chmod(0o700)
        (self.root / "scripts/loldrivers_yara.py").write_text(GENERATOR)
        (self.root / "tests/test_loldrivers_yara.py").write_text(DRIVER_TEST)
        (self.root / "scripts/replay_mft.py").write_text(
            "from pathlib import Path\nPath('mft-ran').touch()\n")
        self.artifact = self.root / "vql/LolDriversYara.yaml"
        self.old = drivers.render(coverage_feed(4, 4)).encode()
        self.new = drivers.render(coverage_feed(3, 3)).encode()
        (self.root / "old").write_bytes(self.old)
        (self.root / "new").write_bytes(self.new)
        self.artifact.write_bytes(self.old)
        weekly.feed_health.update(self.root, "driver", weekly.DRIVER_YARA, None, "healthy", {})
        self.summary = self.root / "summary"

    def run_release(self, mode, *args):
        env = dict(os.environ, REFRESH=mode, GITHUB_STEP_SUMMARY=str(self.summary),
                   GITHUB_OUTPUT=str(self.root / "output"),
                   VELOCIRAPTOR_BIN=str(self.verifier), FIXTURE=str(self.root),
                   PATH=str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"])
        result = subprocess.run(["bash", RUNNER, *args], cwd=self.root, env=env,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(list(self.root.glob(".weekly-*")), [])
        return result

    def test_weekly_uses_isolation_before_auto_commit_and_push_stays_offline(self):
        def steps(name):
            path = ROOT / ".github/workflows" / name
            return yaml.safe_load(path.read_text())["jobs"]["build"]["steps"]

        weekly = steps("OtherProjects.yaml")
        runs = [step.get("run", "") for step in weekly]
        self.assertNotIn("loldrivers_yara.py", "\n".join(runs))
        gate = runs.index(f"bash {RUNNER} --refresh-weekly projects")
        commit = next(i for i, step in enumerate(weekly) if "git-auto-commit" in step.get("uses", ""))
        self.assertFalse(weekly[gate].get("continue-on-error"))
        self.assertLess(gate, commit)
        self.assertEqual(weekly[gate]["id"], "refresh")
        self.assertEqual(weekly[commit]["with"]["file_pattern"], "${{ steps.refresh.outputs.health_only }}")
        self.assertEqual(weekly[commit+1]["if"], "steps.refresh.outputs.health_error == 'true'")
        self.assertEqual(weekly[commit+1]["run"], "exit 1")
        self.assertEqual(set(weekly[commit+2]["with"]["file_pattern"].split()),
                         {"vql/*.yaml", "csv/*.csv", *("catalog/feed-health/" + name + ".json"
                          for name in ("driver", "bootloaders", "loldrivers", "hijacklibs", "lolrmm"))})
        self.assertNotIn("python loldrivers.py", "\n".join(runs[:gate]))
        self.assertIn(f"bash {RUNNER}", [step.get("run") for step in steps("ZipVQL.yaml")])

    def test_failed_refresh_cannot_publish_even_a_valid_looking_candidate(self):
        result = self.run_release("fail", WEEKLY)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::warning", result.stderr)
        self.assertIn("LolDriversYara.yaml", self.summary.read_text())
        self.assertEqual(self.artifact.read_bytes(), self.old)
        self.assertFalse((self.root / "candidate-replayed").exists())
        self.assertTrue((self.root / "full-suite-ran").exists())
        self.assertTrue((self.root / "mft-ran").exists())

    def test_replay_rejection_retains_previous_and_validates_release(self):
        result = self.run_release("reject", WEEKLY)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.root / "candidate-replayed").exists())
        self.assertIn("::warning", result.stderr)
        self.assertEqual(self.artifact.read_bytes(), self.old)
        self.assertTrue((self.root / "full-suite-ran").exists())
        self.assertTrue((self.root / "mft-ran").exists())

    def test_valid_but_depleted_candidate_retains_previous_and_replays_fallback(self):
        (self.root / "new").write_text(drivers.render(coverage_feed(2, 2, copies=5)))
        result = self.run_release("success", WEEKLY)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("coverage fell from 4 to 2", result.stderr)
        self.assertIn("::warning", result.stderr)
        self.assertEqual(self.artifact.read_bytes(), self.old)
        self.assertFalse((self.root / "candidate-replayed").exists())
        self.assertTrue((self.root / "fallback-replayed").exists())
        self.assertTrue((self.root / "full-suite-ran").exists())
        self.assertTrue((self.root / "mft-ran").exists())

    def test_shared_digest_source_loss_rejects_refresh_and_keeps_verified_file(self):
        self.old = drivers.render(coverage_feed(4, 4, copies=2)).encode()
        self.artifact.write_bytes(self.old)
        weekly.feed_health.update(self.root, "driver", weekly.DRIVER_YARA, None, "healthy", {})
        (self.root / "old").write_bytes(self.old)
        (self.root / "new").write_text(drivers.render(coverage_feed(4, 4)))
        result = self.run_release("success", WEEKLY)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("rule/source", result.stderr)
        self.assertFalse((self.root / "candidate-replayed").exists())
        self.assertTrue((self.root / "fallback-replayed").exists())
        self.assertTrue((self.root / "full-suite-ran").exists())
        self.assertEqual(self.artifact.read_bytes(), self.old)
        report = weekly.feed_health.read_state(self.root, "driver")
        self.assertEqual((report["status"], report["current"]), ("retained", 8))
        self.assertEqual(report["associations"]["current"], 16)

    def test_driver_promotion_reads_back_and_recovers_from_interference(self):
        replace = Path.replace

        def candidate(root, stage, feed):
            (stage / "vql").mkdir()
            (stage / feed.outputs[0]).write_bytes(self.new)

        def intercept(source, target):
            # Only corrupt the driver. The health record has its own atomic rename.
            if target != self.artifact:
                return replace(source, target)
            if source.parent.parent.name == "previous":
                if mode == "rollback denied":
                    raise PermissionError("rollback denied")
                replace(source, target)
                if mode == "rollback changed":
                    target.write_bytes(self.new)
                return
            if mode == "denied":
                raise PermissionError("blocked replacement")
            replace(source, target)
            if mode == "removed":
                target.unlink()
            else:
                target.write_bytes(b"changed on disk")

        for mode in ("denied", "removed", "changed", "rollback denied", "rollback changed"):
            self.artifact.write_bytes(self.old)
            with self.subTest(mode=mode), patch.object(weekly, "build", candidate), \
                    patch.object(Path, "replace", intercept), patch.object(weekly, "validate") as validate, \
                    patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(self.summary), GITHUB_OUTPUT=""), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                if mode.startswith("rollback"):
                    with self.assertRaisesRegex(RuntimeError, "Stop publication"):
                        weekly.refresh(self.root, "driver", weekly.DRIVER_YARA, "unused")
                    self.assertEqual(validate.call_count, 1)
                else:
                    self.assertFalse(weekly.refresh(self.root, "driver", weekly.DRIVER_YARA, "unused"))
                    self.assertEqual(validate.call_args.args[0], self.root)
                    self.assertEqual(self.artifact.read_bytes(), self.old)

    def test_missing_candidate_and_unwritable_summary_do_not_block_valid_fallback(self):
        self.summary.mkdir()
        result = self.run_release("missing", WEEKLY)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::warning", result.stderr)
        self.assertEqual(self.artifact.read_bytes(), self.old)
        self.assertTrue((self.root / "mft-ran").exists())

    def test_promotes_only_after_replay_and_tests_promoted_bytes_again(self):
        result = self.run_release("success", WEEKLY)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("::warning", result.stderr)
        self.assertTrue((self.root / "candidate-replayed").exists())
        self.assertEqual(self.artifact.read_bytes(), self.new)
        self.assertTrue((self.root / "full-suite-ran").exists())
        self.assertTrue((self.root / "mft-ran").exists())

    def test_missing_or_corrupt_fallback_blocks_release(self):
        self.artifact.unlink()
        result = self.run_release("fail", WEEKLY)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("::error", result.stderr)
        self.assertFalse(self.artifact.exists())
        self.artifact.write_bytes(b"corrupt")
        result = self.run_release("fail", WEEKLY)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.root / "fallback-replayed").exists())
        self.assertFalse((self.root / "full-suite-ran").exists())
        self.assertFalse((self.root / "mft-ran").exists())

    def test_unrelated_failure_stays_fatal_even_on_fallback(self):
        (self.root / "scripts/replay_mft.py").write_text("raise SystemExit(42)\n")
        result = self.run_release("fail", WEEKLY)
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertEqual(self.artifact.read_bytes(), self.old)

    def test_ordinary_replay_never_refreshes(self):
        result = self.run_release("success")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "attempted").exists())
        self.assertEqual(self.artifact.read_bytes(), self.old)
        self.assertTrue((self.root / "mft-ran").exists())
