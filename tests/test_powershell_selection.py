"""Exercise custom PowerShell selectors and the scope of the match list."""

from pathlib import Path
import tempfile
import unittest

import yaml

from native_vql import BINARY, ROOT, collect, stub


CUSTOM = """eventlog,id,name,eventid,rule,ignore
powershell,win_sample,Test rule,.,alpha|bet(a)|gamma,skip
powershell,win_second,win_sample,.,gamma,
security,win_only_security,Other source,.,alpha,
"""
LINES = ["alpha beta alpha ALPHA gamma", "beta gamma skip", "gamma alpha", "gamma alpha"]


def artifact(name):
    definition = yaml.safe_load((ROOT / "vql" / f"{name}.yaml").read_text())
    definition["sources"][0].pop("precondition")
    table = next(p for p in definition["parameters"] if p["name"] == "IOCs")
    table["default"] = CUSTOM
    return definition


def history():
    stat = dict(OSPath="history.txt", Size=124, Mtime=1, Ctime=2, Btime=3)
    return stub("Windows.System.Powershell.PSReadline", ["SearchStrings"], [
        dict(LineNum=i, Line=line, Username="fixture", Stat=stat) for i, line in enumerate(LINES)
    ])


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class PowerShellSelectionTests(unittest.TestCase):
    def test_history_passes_only_selected_patterns_and_keeps_repeated_lines(self):
        source = history()
        source["sources"][0]["query"] += """
          WHERE (SearchStrings = 'alpha|bet(a)|gamma'
                 OR log(level='ERROR', message='Unexpected history filter'))
            AND Line =~ SearchStrings
        """
        rows = collect(artifact("PSReadline"), source, args={"DetectionRegex": "^WIN_SAMPLE$"})
        self.assertCountEqual(
            [(r["LineNum"], r["Detection"]["ID"], r["Detection"]["HitString"]) for r in rows],
            [(0, "win_sample", ["alpha", "beta", "ALPHA", "gamma"]),
             (2, "win_sample", ["gamma", "alpha"]),
             (3, "win_sample", ["gamma", "alpha"])])
        for row in rows:
            self.assertEqual(row["Username"], "fixture")
            self.assertEqual(row["Line"], LINES[row["LineNum"]])
            self.assertEqual(row["FileInfo"], dict(OSPath="history.txt", Size=124, Mtime=1, Ctime=2, Btime=3))
            self.assertEqual(row["Detection"]["IgnoreRegex"], "skip")
            self.assertFalse({"RuleID", "RuleName", "RuleRegex", "HitString"} & row.keys())

    def test_autosave_deduplicates_across_lines_but_never_across_files(self):
        files = {"one": "beta alpha\nbeta ALPHA gamma\nalpha", "two": "gamma alpha",
                 "ignored": "gamma alpha\nskip"}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            for key, content in files.items():
                (root / f"{key}.txt").write_text(content, encoding="utf-8")
            args = {"AutoSaveFiles": root / "*.txt", "DetectionRegex": ""}
            rows = collect(artifact("ISEAutoSave"), args=args)
            selected = collect(artifact("ISEAutoSave"), args=dict(args, DetectionRegex="^WIN_SAMPLE$"))
        observed = []
        for row in rows:
            key = Path(row["FileInfo"]["OSPath"]).stem
            self.assertEqual(row["Content"], files[key])
            observed.append((key, row["Detection"]["ID"], row["Detection"]["HitString"]))
        self.assertCountEqual(observed, [
            ("one", "win_sample", ["beta", "alpha", "ALPHA", "gamma"]),
            ("two", "win_sample", ["gamma", "alpha"]),
            ("one", "win_second", ["gamma"]), ("two", "win_second", ["gamma"]),
            ("ignored", "win_second", ["gamma"])])
        self.assertCountEqual([r["Detection"] for r in selected],
                              [r["Detection"] for r in rows if r["Detection"]["ID"] == "win_sample"])

    def test_inline_case_flag_does_not_disable_another_rule(self):
        entries = ["powershell,strict,Exact,.,(?-i)Alpha,",
                   "powershell,other,Other,.,GAMMA,skip"]
        source = history()
        source["sources"][0]["query"] += " WHERE Line =~ SearchStrings"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "test.txt").write_text("gamma alpha", encoding="utf-8")
            for name in ("PSReadline", "ISEAutoSave"):
                for order in (entries, entries[::-1]):
                    definition = artifact(name)
                    table = next(p for p in definition["parameters"] if p["name"] == "IOCs")
                    table["default"] = "\n".join([CUSTOM.splitlines()[0], *order, ""])
                    with self.subTest(name=name, first=order[0]):
                        if name == "PSReadline":
                            rows = collect(definition, source)
                            self.assertCountEqual([row["LineNum"] for row in rows], [0, 2, 3])
                        else:
                            rows = collect(definition, args={"AutoSaveFiles": root / "*.txt"})
                            self.assertEqual(len(rows), 1)
                        for row in rows:
                            self.assertEqual(row["Detection"]["ID"], "other")
                            self.assertEqual(row["Detection"]["Regex"], "GAMMA")
                            self.assertEqual(row["Detection"]["HitString"], ["gamma"])

    def test_no_eligible_rule_skips_history_and_autosave_io(self):
        # Trip the guard on source entry, even if all rows would later be dropped.
        guard = "log(level='ERROR', message='Unexpected source scan')"
        source = history()
        source["sources"][0]["query"] += " WHERE " + guard
        ise = artifact("ISEAutoSave")
        query = ise["sources"][0]
        query["query"] = query["query"].replace(
            "globs=AutoSaveFiles", f"globs=if(condition={guard}, then=AutoSaveFiles)")
        for definition, sources in [(artifact("PSReadline"), [source]), (ise, [])]:
            with self.subTest(name=definition["name"]):
                # The positive control ensures both guards really fire.
                with self.assertRaisesRegex(AssertionError, "Unexpected source scan"):
                    collect(definition, *sources)
                for pattern in ("^missing$", "^win_only_security$", "^Test rule$"):
                    self.assertEqual(collect(definition, *sources, args={"DetectionRegex": pattern}), [])
                with self.assertRaisesRegex(AssertionError, "error parsing regexp"):
                    collect(definition, *sources, args={"DetectionRegex": "["})
