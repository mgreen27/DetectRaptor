"""Offline golden YARA checks. Only inert fixtures are created on disk."""

from contextlib import redirect_stdout
import gzip
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from native_vql import BINARY, ROOT

sys.path.insert(0, str(ROOT / "scripts"))
import validate_yara_golden as golden


RULE = b'rule SelfCheck { strings: $a = "inert fixture" condition: $a }\n'


class GoldenYaraTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "yara").mkdir()
        (self.root / "golden").mkdir()
        self.expected = self.root / "golden/validate_yara.json"
        self.expected.write_bytes((ROOT / "golden/validate_yara.json").read_bytes())
        for name in golden.BUNDLES.values():
            path = self.root / "yara" / name
            path.write_bytes(gzip.compress(RULE) if path.suffix == ".gz" else RULE)
        self.bundle = self.root / "yara/full_linux_file.yar.gz"

    @patch.object(golden.subprocess, "run")
    def test_all_six_original_paths_and_labels_are_checked_in_place(self, run):
        seen = []

        def query(command, **options):
            env = dict(command[i + 1].split("=", 1) for i, value in enumerate(command) if value == "--env")
            path = Path(env["Bundle"])
            seen.append(path)
            self.assertEqual(env["Accessor"], "gzip" if path.suffix == ".gz" else "file")
            self.assertTrue(options["check"])
            return Mock(stderr="", stdout=json.dumps(dict(Rule="SelfCheck", Bytes=len(RULE), Filename=path.name)))

        run.side_effect = query
        with redirect_stdout(io.StringIO()):
            golden.validate(self.root, "unused")
            self.assertCountEqual(seen, list((self.root / "yara").iterdir()))
            self.assertEqual(len(seen), 6)
            self.expected.write_text("{}")
            with self.assertRaisesRegex(ValueError, "golden file"):
                golden.validate(self.root, "unused")

    @patch.object(golden.subprocess, "run")
    def test_missing_denied_or_invalid_input_fails_before_scan(self, run):
        with patch.object(golden.gzip, "open", side_effect=PermissionError("blocked")):
            with self.assertRaises(PermissionError):
                golden.self_match("unused", self.bundle)
        for data in (gzip.compress(b""), gzip.compress(RULE)[:-1], b"invalid"):
            self.bundle.write_bytes(data)
            with self.assertRaises((ValueError, EOFError, OSError)):
                golden.self_match("unused", self.bundle)
        self.bundle.unlink()
        with self.assertRaises(FileNotFoundError):
            golden.self_match("unused", self.bundle)
        run.assert_not_called()

    @patch.object(golden.subprocess, "run")
    def test_zero_exit_requires_one_complete_native_match_without_errors(self, run):
        row = dict(Rule="SelfCheck", Bytes=len(RULE), Filename=self.bundle.name)
        for rows, stderr in (([], ""), ([row, row], ""), ([row], "ERROR:yara: invalid rule"),
                             ([dict(row, Bytes=len(RULE) - 1)], ""), ([dict(row, Rule=None)], ""),
                             ([dict(row, Filename="other.yar")], "")):
            run.return_value = Mock(returncode=0, stderr=stderr, stdout="\n".join(map(json.dumps, rows)))
            with self.subTest(rows=rows, stderr=stderr), self.assertRaisesRegex(ValueError, "self-match"):
                golden.self_match("unused", self.bundle)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native golden replay")
    def test_native_golden_replay_requires_a_real_self_match(self):
        with redirect_stdout(io.StringIO()):
            golden.validate(self.root, BINARY)
        for rule in (b"rule NoHit { condition: false }", b"rule Broken { condition: MissingHelper }"):
            self.bundle.write_bytes(gzip.compress(rule))
            with self.subTest(rule=rule), self.assertRaises((ValueError, subprocess.CalledProcessError)):
                golden.self_match(BINARY, self.bundle)
