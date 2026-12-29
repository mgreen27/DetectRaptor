"""Offline YARA Forge update controls. Use inert rules and no live processes."""

import base64
import gzip
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

import requests
import yaml

from native_vql import BINARY, ROOT

sys.path.insert(0, str(ROOT / "scripts"))
import base_functions_yara as forge
import validate_weekly_yara as check


RULE = b'rule Example { strings: $a = "fixture" condition: $a }\n'
PACKAGE = b"/*\n * Number of Rules: 1\n */\n" + RULE


class WeeklyYaraTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.rules = self.root / "yara"
        self.rules.mkdir()
        self.vql = self.root / "vql"
        self.vql.mkdir()

    @patch.object(requests, "get")
    def test_download_rejects_http_error_missing_and_truncated_packages(self, get):
        url = "https://example.invalid/fixture.zip"
        get.return_value.raise_for_status.side_effect = requests.HTTPError("outage")
        with self.assertRaises(requests.HTTPError):
            forge.download_rules([url], self.root)
        get.assert_called_once_with(url, timeout=120)
        get.return_value.raise_for_status.side_effect = None
        get.return_value.status_code = 206
        with self.assertRaisesRegex(ValueError, "HTTP 206"):
            forge.download_rules([url], self.root)
        get.return_value.status_code = 200
        for name, data in (("other.txt", PACKAGE),
                           ("yara-rules-full.yar", PACKAGE.replace(b"Rules: 1", b"Rules: 2"))):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr(name, data)
            get.return_value.content = buffer.getvalue()
            with self.subTest(name=name), self.assertRaises(ValueError):
                forge.download_rules([url], self.root)

    def test_process_rules_keep_only_referenced_private_helpers_in_order(self):
        def rule(name, *terms):
            return {"rule_name": name, "condition_terms": list(terms)}

        primary = rule("Memory", "Helper", "and", "Base")
        base = rule("Base", "true")
        helper = rule("Helper", "Base")
        self.assertEqual(forge.include_private_dependencies(
            [primary, base], [helper, base, rule("Unused")]), [base, helper, primary])

    def process(self, platform, data):
        (self.rules / f"full_{platform}_process.yar").write_bytes(data)
        params = [{"name": "YaraRule", "default": data.decode()}]
        (self.vql / f"YaraProcess{check.PROCESS[platform]}.yaml").write_text(
            yaml.safe_dump({"parameters": params}))

    def webshell(self, data):
        (self.rules / "webshells.yar").write_bytes(data)
        payload = base64.b64encode(gzip.compress(data)).decode()
        query = f'LET YaraRules = gunzip(string=base64decode(string="{payload}"))'
        (self.vql / "YaraWebshell.yaml").write_text(yaml.safe_dump({"sources": [{"query": query}]}))

    def files(self):
        (self.rules / "yara-rules-full.yar").write_bytes(PACKAGE)
        for platform in check.FILE_LIMITS:
            (self.rules / f"full_{platform}_file.yar.gz").write_bytes(gzip.compress(RULE))

    @patch.object(check, "_replay")
    def test_reject_mismatched_embedded_rules(self, replay):
        self.webshell(RULE)
        (self.rules / "webshells.yar").write_bytes(RULE.replace(b"Example", b"Other"))
        with self.assertRaisesRegex(ValueError, "webshell rules"):
            check.validate(self.root, "webshell", "unused")
        for platform in check.PROCESS:
            self.process(platform, RULE)
        (self.rules / "full_macos_process.yar").write_bytes(RULE.replace(b"Example", b"Other"))
        with self.assertRaisesRegex(ValueError, "YaraProcessMacos"):
            check.validate(self.root, "process", "unused")

    @patch.object(check, "_replay")
    def test_reject_corrupt_missing_and_wrong_file_bundle(self, replay):
        self.files()
        target = self.rules / "full_macos_file.yar.gz"
        target.unlink()
        with self.assertRaises(FileNotFoundError):
            check.validate(self.root, "file", "unused")
        target.write_bytes(gzip.compress(RULE)[:-2])
        with self.assertRaisesRegex(ValueError, "Invalid file output"):
            check.validate(self.root, "file", "unused")
        target.write_bytes(gzip.compress(RULE.replace(b"Example", b"Unknown")))
        with self.assertRaisesRegex(ValueError, "full_macos_file"):
            check.validate(self.root, "file", "unused")

    def test_control_does_not_mask_an_empty_bundle_or_a_zero_exit_error(self):
        self.webshell(b"private rule Helper { condition: true }\n")
        with self.assertRaisesRegex(ValueError, "No public YARA"):
            check.validate(self.root, "webshell", "unused")
        self.webshell(RULE)
        with patch.object(check.subprocess, "run", return_value=Mock(
                returncode=0, stdout="", stderr="ERROR:yara: invalid rule")):
            with self.assertRaisesRegex(ValueError, "Native YARA replay failed"):
                check.validate(self.root, "webshell", "unused")

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_native_replay_covers_all_platforms_and_missing_private_helper(self):
        self.webshell(b'rule ExistingHit { condition: true }\n')
        check.validate(self.root, "webshell", BINARY)
        self.files()
        check.validate(self.root, "file", BINARY)
        for platform in check.PROCESS:
            self.process(platform, RULE)
        check.validate(self.root, "process", BINARY)
        self.process("macos", b"rule Example { condition: MissingHelper }\n")
        with self.assertRaisesRegex(ValueError, "full_macos_process"):
            check.validate(self.root, "process", BINARY)
