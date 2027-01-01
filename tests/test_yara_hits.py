"""Check which rules the YARA scans report for a file or process that matches several."""

import gzip
import os
from pathlib import Path
import re
import tempfile
import unittest

import yaml

from native_vql import BINARY, ROOT, collect, query, stub


# One file matches the first three rules. The rule names and markers are inert.
RULES = "\n".join(
    f'rule {name} : inert {{ meta: kind = "fixture" strings: $a = "{marker}" condition: $a }}'
    for name, marker in (("First", "MARK_ONE"), ("Second", "MARK_TWO"),
                         ("Third", "MARK_THREE"), ("Absent", "MARK_FOUR")))
CONTENT = b"xxMARK_ONE MARK_ONE MARK_TWO MARK_TWO MARK_THREE MARK_ONE"
ONE_HIT = [("First", 2), ("Second", 20), ("Third", 38)]
TWO_HITS = [("First", 2), ("First", 11), ("Second", 20), ("Second", 29), ("Third", 38)]
SCANS = ("YaraFile", "YaraWebshell", "YaraProcessWin", "YaraProcessLinux", "YaraProcessMacos")


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class YaraHitTests(unittest.TestCase):
    def scan(self, name, **args):
        """Run one shipped scan on local files. Only its inputs and uploads are replaced."""
        artifact = yaml.safe_load((ROOT / f"vql/{name}.yaml").read_text(encoding="utf-8"))
        artifact.pop("tools", None)
        source, = artifact["sources"]
        source.pop("precondition", None)
        query_text = source["query"]
        others = []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            target = root / "sample.php"
            target.write_bytes(CONTENT)
            (root / "benign.php").write_bytes(b"ordinary text")
            if name.startswith("YaraProcess"):
                # Scan the file in place of the memory of this test process.
                plugin = "yara(" if name == "YaraProcessWin" else "proc_yara("
                source_args = (r"""files=format\(format="/%d", args=Pid\), accessor='process',"""
                               if name == "YaraProcessWin" else r"pid=Pid,")
                query_text, count = re.subn(
                    re.escape(f"FROM {plugin}") + r"\s*" + source_args,
                    "FROM yara(files=Fixture,", query_text)
                self.assertEqual(count, 1)
                query_text = query_text.replace('version(plugin="proc_yara")', 'version(plugin="yara")')
                artifact["parameters"].append(dict(name="Fixture", default=str(target)))
                args.update(PidRegex=f"^{os.getpid()}$", YaraRule=RULES)
            else:
                args.update(PathGlob=str(root / "*.php"))
            if name == "YaraWebshell":
                query_text, count = re.subn(r"LET YaraRules = gunzip\([^\n]+", "LET YaraRules = RuleText", query_text)
                self.assertEqual(count, 1)
                artifact["parameters"].append(dict(name="RuleText", default=RULES))
            elif name == "YaraFile":
                bundle = root / "rules.gz"
                bundle.write_bytes(gzip.compress(RULES.encode()))
                others.append(stub("Generic.Utils.FetchBinary", ["ToolName", "IsExecutable"],
                                   [dict(OSPath=str(bundle))]))
            source["query"] = re.sub(r"\bupload\(", "dict(", query_text)
            return collect(artifact, *others, args={k: str(v) for k, v in args.items()})

    def test_every_matching_rule_is_reported_once_by_default(self):
        for name in SCANS:
            with self.subTest(artifact=name):
                rows = self.scan(name)
                self.assertEqual([(r["Rule"], r["HitOffset"]) for r in rows], ONE_HIT)
                for row in rows:
                    self.assertEqual(row["Tags"], ["inert"])
                    self.assertEqual(row["Meta"], {"kind": "fixture"})
                    self.assertEqual(row["YaraString"], "$a")

    def test_hit_limit_applies_to_each_rule(self):
        version = query('SELECT version(plugin="yara") AS Version FROM scope()')[0]["Version"]
        if version <= 2:
            self.skipTest("This client only reports the first matching rule above one hit")
        for name in SCANS:
            for limit, expected in ((2, TWO_HITS), (0, ONE_HIT)):
                with self.subTest(artifact=name, limit=limit):
                    rows = self.scan(name, NumberOfHits=limit)
                    self.assertEqual([(r["Rule"], r["HitOffset"]) for r in rows], expected)


if __name__ == "__main__":
    unittest.main()
