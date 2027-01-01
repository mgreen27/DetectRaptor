"""Offline YARA Forge update controls. Use inert rules and no live processes."""

import base64
import contextlib
import gzip
import io
import os
from pathlib import Path
import sys
import tempfile
from textwrap import indent
import unittest
from unittest.mock import Mock, patch
import zipfile

import requests

from native_vql import BINARY, ROOT

sys.path.insert(0, str(ROOT / "scripts"))
import base_functions_yara as forge
import validate_weekly_yara as check
import validate_yara_golden as golden
import weekly_feeds as weekly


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

    def process(self, platform, data, root=None):
        root = root or self.root
        (root / f"yara/full_{platform}_process.yar").write_bytes(data)
        name = f"YaraProcess{check.PROCESS[platform]}"
        template = (ROOT / f"templates/{name}.template").read_text()
        (root / f"vql/{name}.yaml").write_text(template.replace("%splitme%", indent(data.decode(), "        ")))

    def webshell(self, data, root=None):
        root = root or self.root
        (root / "yara/webshells.yar").write_bytes(data)
        payload = base64.b64encode(gzip.compress(data)).decode()
        template = (ROOT / "templates/YaraWebshell.template").read_text()
        (root / "vql/YaraWebshell.yaml").write_text(template.replace("%splitme%", payload))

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

    def test_weekly_validation_scopes_release_self_matches_to_each_feed(self):
        self.webshell(RULE)
        self.files()
        for platform in check.PROCESS:
            self.process(platform, RULE)

        def match(binary, path):
            return [{"Filename": path.name.removesuffix(".gz")}]

        # Staging has no trusted golden manifest. The checkout defines the
        # seven self-matches, including the macOS process bundle.
        with patch.object(weekly, "verify_yaml"), patch.object(check, "_replay") as replay, \
                patch.object(golden, "self_match", side_effect=match) as self_match:
            for name, feed in weekly.FORGE.items():
                self_match.reset_mock()
                weekly.validate(self.root, name, feed, "unused")
                expected = [self.rules / f for f in golden.BUNDLES.values()
                            if f"yara/{f}" in feed.outputs]
                self.assertCountEqual([c.args[1] for c in self_match.call_args_list], expected)
            self.assertEqual(replay.call_count, 7)

    def test_staged_webshell_cannot_override_checkout_golden_expectations(self):
        manifest = Path("golden/validate_yara.json")
        stage = self.root / "stage"
        (self.root / manifest).parent.mkdir()
        (self.root / manifest).write_text("{}")
        (stage / manifest).parent.mkdir(parents=True)
        (stage / manifest).write_bytes((ROOT / manifest).read_bytes())
        with patch.object(golden, "ROOT", self.root), \
                patch.object(golden, "self_match", return_value=[{"Filename": "webshells.yar"}]), \
                self.assertRaisesRegex(ValueError, "golden file"):
            golden.validate_feed(stage, weekly.FORGE["webshell"].outputs, "unused")

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_webshell_refresh_requires_self_match_before_promotion_and_on_fallback(self):
        # Both candidates have the named positive hit and no benign hits.
        # Only the good one also matches its own bundle text.
        good = self.probe_fixture("webshells.yar")
        _, probe = golden.PROBES["webshells.yar"]
        bad = self.probe_fixture("webshells.yar", f"filesize == {len(probe)}")
        feed = weekly.FORGE["webshell"]

        def build(root, stage, group):
            (stage / "yara").mkdir()
            (stage / "vql").mkdir()
            self.webshell(candidate, stage)

        previous_good = good + b"\n"
        for installed, candidate, status in ((previous_good, bad, "retained"), (bad, bad, "failed"),
                                             (previous_good, good, "healthy")):
            self.webshell(installed)
            previous = [(self.root / name).read_bytes() for name in feed.outputs]
            with self.subTest(status=status), patch.object(weekly, "build", build), \
                    patch.object(weekly, "promote", wraps=weekly.promote) as promote, \
                    patch.dict(os.environ, GITHUB_OUTPUT="", GITHUB_STEP_SUMMARY=""), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as log:
                if status == "failed":
                    with self.assertRaisesRegex(ValueError, "self-match"):
                        weekly.refresh(self.root, "webshell", feed, BINARY)
                else:
                    updated = weekly.refresh(self.root, "webshell", feed, BINARY)
                    self.assertEqual(updated, status == "healthy", log.getvalue())
                self.assertEqual(weekly.feed_health.read_state(self.root, "webshell")["status"], status)
                if status == "healthy":
                    promote.assert_called_once()
                    self.assertEqual((self.rules / "webshells.yar").read_bytes(), good)
                else:
                    self.assertIn("self-match", log.getvalue())
                    promote.assert_not_called()
                    self.assertEqual([(self.root / name).read_bytes() for name in feed.outputs], previous)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_native_replay_covers_all_platforms_and_missing_private_helper(self):
        self.webshell(self.probe_fixture("webshells.yar"))
        check.validate(self.root, "webshell", BINARY)
        self.file_fixtures(self.root)
        check.validate(self.root, "file", BINARY)
        for platform in check.PROCESS:
            self.process(platform, self.probe_fixture(f"full_{platform}_process.yar"))
        check.validate(self.root, "process", BINARY)
        self.process("macos", b"rule Example { condition: MissingHelper }\n")
        with self.assertRaisesRegex(ValueError, "full_macos_process"):
            check.validate(self.root, "process", BINARY)

    @staticmethod
    def probe_fixture(filename, condition=None):
        # Preserve every public name while replacing the source with inert
        # test conditions. Never copy a shipped YARA bundle to a temp file.
        path = ROOT / "yara" / filename
        expected, probe = golden.PROBES[path.name]
        names = sorted(n.decode() for n in check.public_rules(path))
        names.remove(expected)
        condition = condition or f"filesize == {len(probe)} or filesize > 256"
        rules = [f"rule {expected} {{ condition: {condition} }}"]
        rules.extend(f"rule {name} {{ condition: false }}" for name in names)
        return ("\n".join(rules) + "\n").encode()

    def file_fixtures(self, root, rejected=None):
        # Keep a matching inert source package, including rules that occur
        # on several platforms. No original rule body is copied to staging.
        package = {}
        for platform in check.FILE_LIMITS:
            name = f"full_{platform}_file.yar.gz"
            data = self.probe_fixture(name, "filesize > 256" if name == rejected else None)
            (root / "yara" / name).write_bytes(gzip.compress(data))
            package.update((line.split()[1], line) for line in data.splitlines())
        header = f"/*\n * Number of Rules: {len(package)}\n */\n".encode()
        (root / "yara/yara-rules-full.yar").write_bytes(header + b"\n".join(package.values()))

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_file_and_webshell_reject_generic_hits_and_missing_named_hits(self):
        names = [f"full_{p}_file.yar.gz" for p in check.FILE_LIMITS] + ["webshells.yar"]
        for name in names:
            for condition in ("filesize > 0", "filesize > 256"):
                with self.subTest(bundle=name, condition=condition):
                    path = self.rules / name
                    data = self.probe_fixture(name, condition)
                    path.write_bytes(gzip.compress(data) if path.suffix == ".gz" else data)
                    self.assertEqual(check.public_rules(path), check.public_rules(ROOT / "yara" / name))
                    golden.self_match(BINARY, path)
                    with self.assertRaisesRegex(ValueError, "probe failed"):
                        check._replay(BINARY, path, data)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_file_and_webshell_preserve_whole_group_after_probe_failure(self):
        self.file_fixtures(self.root)
        self.webshell(self.probe_fixture("webshells.yar"))

        def build(root, stage, group):
            (stage / "yara").mkdir()
            (stage / "vql").mkdir()
            if group == weekly.FORGE["file"]:
                self.file_fixtures(stage, rejected="full_linux_file.yar.gz")
            else:
                self.webshell(self.probe_fixture("webshells.yar", "true"), stage)

        for name in ("file", "webshell"):
            feed = weekly.FORGE[name]
            previous = {path: (self.root / path).read_bytes() for path in feed.outputs}
            with self.subTest(feed=name), patch.object(weekly, "build", build), \
                    patch.object(weekly, "promote") as promote, \
                    patch.dict(os.environ, GITHUB_OUTPUT="", GITHUB_STEP_SUMMARY=""), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as log:
                self.assertFalse(weekly.refresh(self.root, name, feed, BINARY))
                self.assertIn(f"{name} probe failed", log.getvalue())
                self.assertEqual(weekly.feed_health.read_state(self.root, name)["status"], "retained")
                promote.assert_not_called()
                self.assertEqual({path: (self.root / path).read_bytes() for path in feed.outputs}, previous)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_count_preserving_always_matching_candidates_fail_for_every_platform(self):
        for platform in check.PROCESS:
            self.process(platform, self.probe_fixture(f"full_{platform}_process.yar"))
        for platform in check.PROCESS:
            with self.subTest(platform=platform):
                self.process(platform, self.probe_fixture(f"full_{platform}_process.yar", "true"))
                path = f"yara/full_{platform}_process.yar"
                self.assertEqual(check.public_rules(self.root / path), check.public_rules(ROOT / path))
                golden.self_match(BINARY, self.root / path)
                with self.assertRaisesRegex(ValueError, "process probe"):
                    check.validate(self.root, "process", BINARY)
                self.process(platform, self.probe_fixture(f"full_{platform}_process.yar"))

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_process_refresh_keeps_all_previous_outputs_if_one_platform_loses_its_hit(self):
        feed = weekly.FORGE["process"]
        for platform in check.PROCESS:
            self.process(platform, self.probe_fixture(f"full_{platform}_process.yar"))
        previous = {name: (self.root / name).read_bytes() for name in feed.outputs}

        def build(root, stage, group):
            (stage / "yara").mkdir()
            (stage / "vql").mkdir()
            # macOS still matches its own rule text, but loses its positive fixture.
            for platform in check.PROCESS:
                condition = "filesize > 256" if platform == "macos" else None
                self.process(platform, self.probe_fixture(f"full_{platform}_process.yar", condition), stage)

        with patch.object(weekly, "build", build), patch.object(weekly, "promote") as promote, \
                patch.dict(os.environ, GITHUB_OUTPUT="", GITHUB_STEP_SUMMARY=""), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertFalse(weekly.refresh(self.root, "process", feed, BINARY))
        self.assertIn("process probe failed for full_macos_process.yar", log.getvalue())
        self.assertEqual(weekly.feed_health.read_state(self.root, "process")["status"], "retained")
        promote.assert_not_called()
        self.assertEqual({name: (self.root / name).read_bytes() for name in feed.outputs}, previous)
