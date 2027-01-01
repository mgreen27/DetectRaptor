"""Keep each operator-supplied RE2 expression independent in the source filter."""

import csv
import io
from pathlib import Path
import tempfile
import unittest

import yaml

from native_vql import BINARY, ROOT, collect, collect_evtx, query, stub
import test_evtx_differential as evtx
import test_mft_replay as mft
import test_webhistory as web
import test_zoneidentifier as zone


# The last expression quotes a literal through the end of the pattern. Neither
# the next rule nor a closing parenthesis belongs to that literal.
PATTERNS = (("alpha", r"(?-i)fixture-alpha\.org"), ("beta", r"\Qfixture-beta.org"))
WORDS = ("fixture-alpha.org", "fixture-beta.org", "fixture-betaXorg", "FIXTURE-ALPHA.org")


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class RegexCompositionTests(unittest.TestCase):
    def test_literal_quotes_and_escaped_backslashes(self):
        helper = (ROOT / "templates/regex_prefilter.vql").read_text(encoding="utf-8")
        # Only an open quote needs a terminator. A literal slash before Q
        # or a backslash in a quoted literal must retain its original meaning.
        cases = [
            (r"\Qfile.exe", True), (r"\\Quote", False), (r"\\\Qfile.exe", True),
            (r"\Qfile.exe\E", False), (r"\Qfile.exe\\E", False),
            (r"\Qa\E\Qb", True), (r"\Qone\Qtwo\E", False), (r"\Qone\e", True),
        ]
        for pattern, open_quote in cases:
            with self.subTest(pattern=pattern):
                row, = query(helper + """
                    SELECT CandidateRegex(Patterns=(Probe, 'other')) AS Combined,
                           CandidateRegex(Patterns=(Probe,)) AS Single FROM scope()
                """, Probe=pattern)
                term = pattern + (r"\E" if open_quote else "")
                self.assertEqual(row["Combined"], "(?:" + term + ")|(?:other)")
                self.assertEqual(row["Single"], pattern)

    def test_file_filters_preserve_stock_detections_and_custom_literal(self):
        for name in ("MFT", "Amcache"):
            with self.subTest(artifact=name):
                cases = [dict(OSPath="C:\\Fixture\\" + file, EntryType="File")
                         for file in ("AnyDesk.exe", "Beta.exe", "BetaXexe")]
                definition, reader, key = mft.MFTReplayTests.native_inputs(name, cases)
                table = next(p for p in definition["parameters"] if p["name"] == "IOCs")
                first = next(csv.DictReader(io.StringIO(table["default"])))
                data = io.StringIO()
                csv.DictWriter(data, fieldnames=first.keys()).writerow(dict(
                    first, RuleID="CUSTOM", KeywordRegex=r"^\QBeta.exe", Scope="Both",
                    EntryType="File", PathRegex=".", IgnoreRegex=""))
                table["default"] = table["default"].rstrip() + "\n" + data.getvalue()
                rows = collect(definition, reader)
                self.assertCountEqual([(r[key], r["RuleID"]) for r in rows],
                                      [(0, "DR-MFT-RMM-012"), (1, "CUSTOM")])

    def test_command_filters_keep_original_rule_and_hit(self):
        source = evtx.event_source({str(i): evtx.event("powershell", 4104, text)
                                    for i, text in enumerate(WORDS)})
        history = stub("Windows.System.Powershell.PSReadline", ["SearchStrings"], [
            dict(LineNum=i, Line=text, Username="fixture",
                 Stat=dict(OSPath="history.txt", Size=1, Mtime=1, Ctime=1, Btime=1))
            for i, text in enumerate(WORDS)])
        history["sources"][0]["query"] += " WHERE Line =~ SearchStrings"
        with tempfile.TemporaryDirectory() as folder:
            for i, text in enumerate(WORDS):
                (Path(folder) / f"{i}.txt").write_text(text, encoding="utf-8")
            for name, replay, stubs, args in (
                ("Evtx", collect_evtx, [source],
                 dict(DateAfter="2025-01-01", DateBefore="2025-01-02", VSSAnalysisAge="7")),
                ("PSReadline", collect, [history], {}),
                ("ISEAutoSave", collect, [], dict(AutoSaveFiles=Path(folder) / "*.txt")),
            ):
                definition = yaml.safe_load((ROOT / f"vql/{name}.yaml").read_text())
                definition["sources"][0].pop("precondition")
                table = next(p for p in definition["parameters"] if p["name"] == "IOCs")
                for entries in (PATTERNS, PATTERNS[::-1]):
                    with self.subTest(artifact=name, first=entries[0][0]):
                        table["default"] = "eventlog,id,name,eventid,rule,ignore\n" + "".join(
                            f"powershell,{key},{key},^4104$,{expr},\n" for key, expr in entries)
                        detections = [r["Detection"] for r in replay(definition, *stubs, args=args)]
                        self.assertCountEqual([(d["ID"], d["Regex"], d["HitString"]) for d in detections],
                                              [(key, expr, [WORDS[i]]) for i, (key, expr) in enumerate(PATTERNS)])

    def test_browser_and_zone_filters_keep_literal_boundaries(self):
        urls = [f"https://{host}/tool.exe" for host in WORDS]
        for entries in (PATTERNS, PATTERNS[::-1]):
            table = "Category,DomainRegex,AllowRegex,Comment\n" + "".join(
                f"{key},{expr},,fixture\n" for key, expr in entries)
            with self.subTest(artifact="ZoneIdentifier", first=entries[0][0]):
                rows = zone.ZoneIdentifierReplayTests().replay(
                    [zone.download(i, u) for i, u in enumerate(urls)], IOCs=table)
                self.assertCountEqual([(r["Category"], r["DomainRegex"]) for r in rows], PATTERNS)
            for name in web.ARTIFACTS:
                with self.subTest(artifact=name, first=entries[0][0]):
                    rows = web.WebhistoryReplayTests().replay(name, urls, IOCs=table)
                    self.assertCountEqual([r["Category"] for r in rows], ["alpha", "beta"] * 2)
