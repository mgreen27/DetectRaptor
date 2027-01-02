"""Exercise the static File YARA artifact with local, inert bundles only."""

import base64
import gzip
import os
from pathlib import Path
import re
import tempfile
import unittest

import yaml

from native_vql import BINARY, ROOT, collect, stub


SOURCE = ROOT / "vql/YaraFile.yaml"
PLATFORMS = {
    "Windows": ("FileYaraWindows", 30_000_000),
    "Linux": ("FileYaraLinux", 2_000_000),
    "darwin": ("FileYaraMacOS", 1_000_000),
}
RULE = b"""
rule FileYaraFixture : inert {
    meta:
        kind = "fixture"
    strings:
        $sample = "DEMO"
    condition:
        $sample and filepath contains ".dat"
}
"""


class FileYaraTests(unittest.TestCase):
    def test_rules_are_materialized_before_the_file_loop(self):
        source = yaml.safe_load(SOURCE.read_bytes())["sources"][0]["query"]
        before, loop = source.split("FROM foreach(row=files", 1)
        self.assertRegex(before, r"LET RuleText <= read_file\(")
        self.assertNotIn("read_file(", loop)
        self.assertIn("FROM RuleHits", loop)
        self.assertIn("rules=RuleText", before)
        self.assertIn("vars=dict(filepath=str(str=OSPath))", before)

    def replay(self, platform, *, uploads=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            bundle = root / "fixture.gz"
            bundle.write_bytes(gzip.compress(RULE))
            for name in ("first.dat", "second.dat", "excluded.txt"):
                (root / name).write_bytes(b"ABCDEMOGHIDEMOEND")
            (root / "benign.dat").write_bytes(b"ordinary text")
            (root / "folder.dat").mkdir()
            if os.name != "nt":
                (root / "alias.dat").symlink_to(root / "first.dat")

            artifact = yaml.safe_load(SOURCE.read_bytes())
            artifact.pop("tools")
            provider = stub("Generic.Utils.FetchBinary", ["ToolName", "IsExecutable"],
                            [{"OSPath": str(bundle)}])
            source = artifact["sources"][0]
            query = source["query"].replace("SELECT OS FROM info()", f"SELECT '{platform}' AS OS FROM scope()")
            # Count native evaluations of the real gzip read across the file loop.
            query, replacements = re.subn(r"(read_file\([^)]+\))", r"Metered(Value=\1)", query)
            self.assertEqual(replacements, 1)
            query = query.replace("File.Size as Size,", "Probe.Reads AS Reads, ToolName AS Platform, "
                                  "Length AS ReadLimit, File.Size as Size,")
            # Test upload selection without invoking the server-side upload function.
            query = query.replace("upload(file=OSPath,name=OSPath)", "dict(FixturePath=OSPath)")
            self.assertNotIn("upload(", query)
            source["query"] = """
                LET Probe <= dict(Reads=0)
                LET Metered(Value) = if(
                    condition=set(item=Probe,field='Reads',value=Probe.Reads + 1),
                    then=Value)
            """ + query
            args = {"PathGlob": str(root / "*.dat")}
            if uploads:
                args.update(UploadHits="Y", NumberOfHits=2, ContextBytes=2)
            return collect(artifact, provider, args=args)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_native_platform_selection_one_read_and_default_hit_limit_per_file(self):
        for platform, expected in PLATFORMS.items():
            with self.subTest(platform=platform):
                hits = self.replay(platform)
                self.assertCountEqual([Path(hit["OSPath"]).name for hit in hits], ["first.dat", "second.dat"])
                for hit in hits:
                    self.assertEqual((hit["Platform"], hit["ReadLimit"]), expected)
                    self.assertEqual(hit["Reads"], 1)
                    self.assertEqual(hit["Size"], 17)
                    self.assertEqual(hit["Rule"], "FileYaraFixture")
                    self.assertEqual(hit["Tags"], ["inert"])
                    self.assertEqual(hit["Meta"], {"kind": "fixture"})
                    self.assertEqual(hit["YaraString"], "$sample")
                    self.assertEqual(hit["HitOffset"], 3)
                    self.assertNotIn("Upload", hit)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_native_multiple_hits_context_and_upload_selection(self):
        hits = self.replay("Windows", uploads=True)
        self.assertEqual(len(hits), 4)
        for filename in ("first.dat", "second.dat"):
            self.assertEqual(
                [(hit["HitOffset"], base64.b64decode(hit["HitContext"])) for hit in hits
                 if Path(hit["OSPath"]).name == filename],
                [(3, b"BCDEMOGH"), (10, b"HIDEMOEN")])
        for hit in hits:
            self.assertEqual(hit["Reads"], 1)
            self.assertEqual(hit["Upload"], {"FixturePath": hit["OSPath"]})
