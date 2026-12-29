"""Exercise the release runner in disposable checkouts without downloads or nested full suites."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
RUNNER = "scripts/test_detections.sh"
WEEKLY = "--refresh-driver-yara"


# Test doubles for the external refresh and replay processes. A failed generator
# can leave a complete-looking output, so exit status and staged bytes both matter.
GENERATOR = """
import argparse
import os
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument('--output', type=Path, required=True)
output = parser.parse_args().output
Path('../attempted').touch()
mode = os.environ['REFRESH']
if mode != 'missing':
    output.write_bytes(b'rejected' if mode == 'reject' else b'new')
if mode == 'fail':
    raise SystemExit(1)
"""

DRIVER_TEST = """
import os
from pathlib import Path
import unittest

class DriverReplay(unittest.TestCase):
    def test_selected_artifact(self):
        shipped = Path('vql/LolDriversYara.yaml')
        candidate = os.environ.get('DETECTRAPTOR_DRIVER_CANDIDATE')
        if candidate:
            Path('candidate-replayed').touch()
            self.assertEqual(shipped.read_bytes(), b'old')
            self.assertNotIn(Path(candidate), Path('vql').resolve().glob('*.yaml'))
        else:
            Path('full-suite-ran').touch()
        self.assertIn(Path(candidate or shipped).read_bytes(), (b'old', b'new'))
"""


class WeeklyDriverRefreshTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name in ("scripts", "tests", "vql"):
            (self.root / name).mkdir()
        shutil.copyfile(ROOT / RUNNER, self.root / RUNNER)
        (self.root / "scripts/loldrivers_yara.py").write_text(GENERATOR)
        (self.root / "tests/test_loldrivers_yara.py").write_text(DRIVER_TEST)
        (self.root / "scripts/replay_mft.py").write_text(
            "from pathlib import Path\nPath('mft-ran').touch()\n")
        self.artifact = self.root / "vql/LolDriversYara.yaml"
        self.artifact.write_bytes(b"old")
        self.summary = self.root / "summary"

    def run_release(self, mode, *args):
        env = dict(os.environ, REFRESH=mode, GITHUB_STEP_SUMMARY=str(self.summary),
                   VELOCIRAPTOR_BIN=shutil.which("true"),
                   PATH=str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"])
        result = subprocess.run(["bash", RUNNER, *args], cwd=self.root, env=env,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(list((self.root / "vql").glob(".driver-yara.*")), [])
        return result

    def test_weekly_uses_isolation_before_auto_commit_and_push_stays_offline(self):
        def steps(name):
            path = ROOT / ".github/workflows" / name
            return yaml.safe_load(path.read_text())["jobs"]["build"]["steps"]

        weekly = steps("OtherProjects.yaml")
        runs = [step.get("run", "") for step in weekly]
        self.assertNotIn("loldrivers_yara.py", "\n".join(runs))
        gate = runs.index(f"bash {RUNNER} {WEEKLY}")
        commit = next(i for i, step in enumerate(weekly) if "git-auto-commit" in step.get("uses", ""))
        self.assertFalse(weekly[gate].get("continue-on-error"))
        self.assertLess(gate, commit)
        for generator in ("loldrivers", "lolrmm", "mft", "amcache"):
            self.assertIn(f"python {generator}.py", "\n".join(runs[:gate]))
        self.assertIn(f"bash {RUNNER}", [step.get("run") for step in steps("ZipVQL.yaml")])

    def test_failed_refresh_cannot_publish_even_a_valid_looking_candidate(self):
        result = self.run_release("fail", WEEKLY)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::warning", result.stderr)
        self.assertIn("LolDriversYara.yaml", self.summary.read_text())
        self.assertEqual(self.artifact.read_bytes(), b"old")
        self.assertFalse((self.root / "candidate-replayed").exists())
        self.assertTrue((self.root / "full-suite-ran").exists())
        self.assertTrue((self.root / "mft-ran").exists())

    def test_replay_rejection_retains_previous_and_validates_release(self):
        result = self.run_release("reject", WEEKLY)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.root / "candidate-replayed").exists())
        self.assertIn("::warning", result.stderr)
        self.assertEqual(self.artifact.read_bytes(), b"old")
        self.assertTrue((self.root / "full-suite-ran").exists())
        self.assertTrue((self.root / "mft-ran").exists())

    def test_missing_candidate_and_unwritable_summary_do_not_block_valid_fallback(self):
        self.summary.mkdir()
        result = self.run_release("missing", WEEKLY)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::warning", result.stderr)
        self.assertEqual(self.artifact.read_bytes(), b"old")
        self.assertTrue((self.root / "mft-ran").exists())

    def test_promotes_only_after_replay_and_tests_promoted_bytes_again(self):
        result = self.run_release("success", WEEKLY)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("::warning", result.stderr)
        self.assertTrue((self.root / "candidate-replayed").exists())
        self.assertEqual(self.artifact.read_bytes(), b"new")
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
        self.assertTrue((self.root / "full-suite-ran").exists())
        self.assertFalse((self.root / "mft-ran").exists())

    def test_unrelated_failure_stays_fatal_even_on_fallback(self):
        (self.root / "scripts/replay_mft.py").write_text("raise SystemExit(42)\n")
        result = self.run_release("fail", WEEKLY)
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertEqual(self.artifact.read_bytes(), b"old")

    def test_ordinary_replay_never_refreshes(self):
        result = self.run_release("success")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "attempted").exists())
        self.assertEqual(self.artifact.read_bytes(), b"old")
        self.assertTrue((self.root / "mft-ran").exists())
