"""Replay the shipped notebook queries with local PSReadLine rows."""

import json
import re
import unittest

import yaml

from native_vql import BINARY, ROOT, query


PSREADLINE = "DetectRaptor.Windows.Detection.Powershell.PSReadline"


def replay_notebook(artifact, title, rows):
    definition = yaml.safe_load((ROOT / "vql" / f"{artifact}.yaml").read_text())
    cell, = [cell for source in definition["sources"] for cell in source.get("notebook", [])
             if cell["name"] == title]

    # Keep the original chain, projections and ordering. Only replace server I/O.
    def source(match):
        if match[1] == PSREADLINE:
            return "parse_json_array(data=HistoryRows)"
        return "parse_json_array(data='[]')"

    vql = re.sub(r"""source\(\s*artifact=['"]([^'"]+)['"]\)""", source, cell["template"])
    return query(vql, HistoryRows=json.dumps(rows))


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class PSReadLineNotebookTests(unittest.TestCase):
    def setUp(self):
        self.context = dict(Username="fixture", LineNum=7, Line="alpha beta alpha",
                            FileInfo=dict(OSPath="history.txt", Size=32, Mtime=10, Ctime=2, Btime=1))
        self.current = dict(self.context, Detection=dict(
            ID="win_sample", Name="Example", Regex="alpha|beta", IgnoreRegex="skip",
            HitString=["alpha", "beta"]))

    def test_legacy_export_preserves_columns_and_ordered_hits(self):
        rows = replay_notebook("PSReadline", "Legacy PSReadLine columns", [self.current])
        self.assertEqual(rows, [dict(self.context, RuleID="win_sample", RuleName="Example",
                                     RuleRegex="alpha|beta", HitString=["alpha", "beta"])])

    def test_mft_pivot_accepts_both_history_schemas(self):
        older = dict(self.context, RuleID="win_old", RuleName="Previous", Fqdn="test.invalid",
                     FileInfo=dict(OSPath="old.txt", Mtime=20), Line="older result")
        rows = replay_notebook("MFT", "Cross-artifact correlation pivots", [older, self.current])
        self.assertEqual(
            [(r["Artifact"], r["RuleID"], r["DetectionName"], r["OSPath"],
              r["EventTime"], r["Context"], r["Fqdn"]) for r in rows],
            [("PSReadLine", "win_sample", "Example", "history.txt", 10, self.context["Line"], None),
             ("PSReadLine", "win_old", "Previous", "old.txt", 20, "older result", "test.invalid")])
