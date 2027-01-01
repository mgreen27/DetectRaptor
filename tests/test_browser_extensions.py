"""Exercise BrowserExtensions target selection and ID attribution without network access."""

import csv
import io
import json
from pathlib import Path
import tempfile
import unittest

import yaml

from native_vql import BINARY, ROOT, collect, stub


def definition(platform):
    artifact = yaml.safe_load((ROOT / "vql/BrowserExtensions.yaml").read_text())
    artifact.pop("tools")
    source, = artifact["sources"]
    host = json.dumps([{"OS": platform}])
    source["query"] = source["query"].replace("FROM info()", f"FROM parse_json_array(data='{host}')")
    targets, = [p for p in artifact["parameters"] if p["name"] == "ExtensionTargets"]
    return artifact, source, targets


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class BrowserExtensionsTests(unittest.TestCase):
    def selected_targets(self, platform, table=None):
        artifact, source, targets = definition(platform)
        if table is not None:
            targets["default"] = table
        # Stop before glob() so default paths never reach a real profile.
        prefix, marker, _ = source["query"].partition("LET Extensions <=")
        self.assertTrue(marker)
        source["query"] = prefix + "SELECT * FROM TargetGlobs"
        return [{key: row[key] for key in ("Glob", "Description", "OS")} for row in collect(artifact)]

    def test_default_targets_are_isolated_by_platform(self):
        for platform, label, count in (("darwin", "macos", 6), ("macos", "macos", 6),
                                       ("linux", "linux", 12), ("windows", "windows", 6),
                                       ("freebsd", "freebsd", 0)):
            with self.subTest(platform=platform):
                _, _, targets = definition(platform)
                expected = [r for r in csv.DictReader(io.StringIO(targets["default"])) if r["OS"] == label]
                self.assertEqual(len(expected), count)
                self.assertCountEqual(self.selected_targets(platform), expected)

    def test_macos_alias_preserves_custom_darwin_targets(self):
        table = ("Glob,Description,OS\n"
                 "shared,Chrome,linux|darwin\n"
                 'shared2,Chrome,"darwin,linux"\n'
                 "native,Firefox,darwin\n"
                 "alias,Chrome,macOS\n"
                 "other,Chrome,windows\n"
                 "near,Chrome,macos-extra\n")
        rows = self.selected_targets("darwin", table)
        self.assertCountEqual([r["Glob"] for r in rows], ["shared", "shared2", "native", "alias"])

    def test_macos_profiles_match_only_complete_extension_ids(self):
        chrome = "abcdefghijklmnopabcdefghijklmnop"
        firefox = "example@fixture.invalid"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "Extensions" / chrome / "1.2" / "manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(json.dumps({"name": "Fixture", "version": "1.2"}))
            profile = root / "extensions.json"
            profile.write_text(json.dumps({"addons": [
                {"id": firefox, "version": "3.4"}, {"id": "unrelated@fixture.invalid", "version": "1"}]}))
            # The real feed is replaced by a local list with exact hits and near misses.
            feed = root / "indicators.json"
            feed.write_text(json.dumps({"indicators": [
                {"extension_id": value, "extension_name": "fixture", "category": "test",
                 "threat_type": "", "reference_url": "", "description": "", "crx_sha256": "",
                 "chrome_webstore_url": ""}
                for value in (chrome, firefox, chrome[:-1], "ample@fixture.invalid", "absent", "")
            ]}))
            fetch = stub("Generic.Utils.FetchBinary", ["ToolName", "IsExecutable"], [{"OSPath": str(feed)}])
            for os_label in ("macos", "darwin"):
                with self.subTest(target=os_label):
                    artifact, _, targets = definition("darwin")
                    targets["default"] = (
                        "Glob,Description,OS\n"
                        f"{root}/Extensions/*/*/manifest.json,Chrome,{os_label}\n"
                        f"{profile},Firefox,{os_label}\n")
                    rows = collect(artifact, fetch)
                    self.assertCountEqual(
                        [(r["extension_id"], Path(r["OSPath"]).name, r["version"]) for r in rows],
                        [(chrome, "manifest.json", "1.2"), (firefox, "extensions.json", "3.4")])
