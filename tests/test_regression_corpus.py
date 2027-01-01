"""Offline acceptance replay. Never derive expected detections from generated artifacts."""

import csv
import hashlib
import json
from collections import Counter
from pathlib import Path
import tempfile
import unittest

import yaml

from native_vql import BINARY, ROOT, collect, collect_evtx, stub
from test_evtx_differential import event, event_source
from test_zoneidentifier import download


CORPUS = ROOT / "tests/fixtures/regression-v1"
DIGESTS = {
    "commands.jsonl": "ee33c98805aa51e2e2445ac0d6bd9c0402d08cb9e2e3d8312e90c51d027b1007",
    "downloads.csv": "32a1bfce2a5642015c1d14f4805dbbda12b942a629788a9d9ffa7a1f378b0d8b",
    "event_ids.csv": "ac1e2566a70184f1d2392dd5ac7c69a2648f8b4a9b9c04f5f6be59208b1ef5e1",
}
HUNT_ARGS = dict(DateAfter="2025-01-01", DateBefore="2025-01-02", VSSAnalysisAge="7")


def fixtures(name):
    with (CORPUS / name).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def artifact(name):
    definition = yaml.safe_load((ROOT / "vql" / f"{name}.yaml").read_text(encoding="utf-8"))
    definition["sources"][0].pop("precondition", None)
    return definition


def command_event(case):
    security = case["event"] == 4688
    channel = "security" if security else "powershell"
    if case["suite"] == "rendered":
        return event(channel, case["event"], message=case["text"])
    field = "CommandLine" if security else "ScriptBlockText"
    return event(channel, case["event"], data={field: case["text"]})


def replay_commands(name, cases):
    definition = artifact(name)
    if name == "Evtx":
        logs = event_source({str(i): command_event(c) for i, c in cases.items()})
        for row in collect_evtx(definition, logs, args=HUNT_ARGS):
            yield int(row["OSPath"]), row["Detection"]
    elif name == "PSReadline":
        history = stub("Windows.System.Powershell.PSReadline", ["SearchStrings"], [
            dict(LineNum=i, Line=c["text"], Username="fixture",
                 Stat=dict(OSPath="history.txt", Size=1, Mtime=1, Ctime=1, Btime=1))
            for i, c in cases.items()
        ])
        history["sources"][0]["query"] += " WHERE Line =~ SearchStrings"
        for row in collect(definition, history):
            yield row["LineNum"], row["Detection"]
    else:
        with tempfile.TemporaryDirectory() as temp:
            for i, case in cases.items():
                (Path(temp) / f"{i}.txt").write_text(case["text"], encoding="utf-8")
            for row in collect(definition, args={"AutoSaveFiles": Path(temp) / "*.txt"}):
                yield int(Path(row["FileInfo"]["OSPath"]).stem), row["Detection"]


class CorpusIntegrity(unittest.TestCase):
    def test_frozen_inputs_and_expectations(self):
        for name, expected in DIGESTS.items():
            with self.subTest(file=name):
                self.assertEqual(hashlib.sha256((CORPUS / name).read_bytes()).hexdigest(), expected)


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for frozen native replay")
class FrozenRegressionTests(unittest.TestCase):
    def test_command_ids_and_unique_evidence(self):
        with (CORPUS / "commands.jsonl").open(encoding="utf-8") as stream:
            cases = [json.loads(line) for line in stream]
        self.assertEqual(len(cases), 1170)
        for name in ("Evtx", "PSReadline", "ISEAutoSave"):
            selected = {i: c for i, c in enumerate(cases, 1) if c["artifact"] == name}
            seen = Counter()
            for i, detection in replay_commands(name, selected):
                seen[i] += 1
                case = selected[i]
                with self.subTest(artifact=name, line=i, case=case):
                    self.assertEqual(detection["ID"], case["expected"])
                    hits = detection["HitString"]
                    self.assertTrue(hits)
                    self.assertEqual(len(hits), len(set(hits)))
                    if "hits" in case:
                        self.assertEqual(len(hits), case["hits"])
            # All cases in this fixture have either zero or one intended rule.
            for i, case in selected.items():
                with self.subTest(artifact=name, line=i, case=case):
                    self.assertEqual(seen[i], int(case["expected"] is not None))

    def test_event_ids_grouped_and_separate(self):
        rows = fixtures("event_ids.csv")
        self.assertEqual(len(rows), 168)
        patterns = {row["Rule"]: row["Pattern"] for row in rows}
        sample = {}
        for row in rows:
            key = row["Sample"]
            text = {"excluded": "alpha skip", "unrelated": "missing"}.get(key, "alpha ALPHA alpha")
            sample[key] = event("powershell" if key == "other" else "security", int(row["EventID"]), text)
        logs = event_source(sample)
        definition = artifact("Evtx")
        table = next(p for p in definition["parameters"] if p["name"] == "IOCs")
        for mode, keys in [("grouped", list(patterns))] + [("alone", [k]) for k in patterns]:
            table["default"] = "eventlog,id,name,eventid,rule,ignore\n" + "".join(
                f"security,{k},{k},{patterns[k]},alpha,skip\n" for k in keys)
            results = collect_evtx(definition, logs, args=HUNT_ARGS)
            expected = Counter((x["Sample"], x["Rule"]) for x in rows
                               if x["Mode"] == mode and x["Rule"] in keys and x["Expected"] == "1")
            self.assertEqual(Counter((r["OSPath"], r["Detection"]["ID"]) for r in results), expected)
            for result in results:
                self.assertEqual(result["Detection"]["HitString"], ["alpha", "ALPHA"])

    def test_download_fields_and_original_urls(self):
        rows = fixtures("downloads.csv")
        self.assertEqual(len(rows), 3043)
        definition = artifact("ZoneIdentifier")
        seen = Counter()
        for start in range(0, len(rows), 300):
            inputs = [download(i, case["HostUrl"], case["ReferrerUrl"])
                      for i, case in enumerate(rows[start:start + 300], start)]
            source = stub("Windows.NTFS.ADSHunter", ["TargetGlob", "AdsContentRegex", "AdsNameGlob"], inputs)
            for result in collect(definition, source):
                i = result["Inode"]
                seen[i] += 1
                with self.subTest(line=i + 2):
                    self.assertEqual(result["MatchedField"], rows[i]["ExpectedField"])
                    self.assertEqual(result["MatchedDomain"], "rclone.org")
                    self.assertEqual(result["AdsContent"]["HostUrl"], rows[i]["HostUrl"])
        for i, case in enumerate(rows):
            with self.subTest(line=i + 2, case=case):
                self.assertEqual(seen[i], int(bool(case["ExpectedField"])))
