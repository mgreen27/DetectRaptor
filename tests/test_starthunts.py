"""Exercise StartHunts selection with an inert replacement for the hunt call."""

import csv
import io
import json
import re
import sys
import unittest

import yaml

from native_vql import BINARY, ROOT, collect

sys.path.insert(0, str(ROOT / "scripts"))
import starthunts


HEADER = "Artifact,Tag,Timeout,CpuLimit,IopsLimit"
STANDARD = "DetectRaptor.Windows.Detection.Applications"
EXPENSIVE = "DetectRaptor.Windows.Detection.Evtx"
COMBINED = "DetectRaptor.Windows.Detection.LolDrivers"
MALICIOUS = COMBINED + "Malicious"
VULNERABLE = COMBINED + "Vulnerable"


def artifact():
    return yaml.safe_load((ROOT / "vql/StartHunts.yaml").read_text())


def catalog():
    with (ROOT / "catalog/artifacts.csv").open(newline="") as stream:
        return {r["name"]: r["cost"] for r in csv.DictReader(stream) if r["cost"] != "server"}


class HuntGenerationTests(unittest.TestCase):
    def test_catalog_matches_operator_table_and_trusted_costs(self):
        self.assertEqual(starthunts.render(ROOT), (ROOT / "vql/StartHunts.yaml").read_text())
        definition = artifact()
        parameters = {p["name"]: p for p in definition["parameters"]}
        self.assertEqual(parameters["TargetCost"]["default"], "standard")
        self.assertEqual(parameters["TargetCost"]["choices"], ["standard", "extended", "expensive", "all"])
        self.assertEqual(parameters["TestTargeting"]["type"], "choices")
        self.assertEqual(parameters["TestTargeting"]["choices"], ["Y", "N"])
        self.assertEqual(parameters["TestTargeting"]["default"], "Y")
        table = csv.DictReader(io.StringIO(parameters["HuntList"]["default"]))
        self.assertEqual(table.fieldnames, HEADER.split(","))
        self.assertEqual([row["Artifact"] for row in table], list(catalog()))
        query = definition["sources"][0]["query"]
        costs, = re.findall(r"parse_json\(data='''(.*?)'''\)", query, re.DOTALL)
        self.assertEqual(json.loads(costs), catalog())


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class StartHuntsTests(unittest.TestCase):
    def replay(self, **args):
        # Expose the requested hunt arguments as a dictionary. Never call the
        # server-side function, including when testing explicit execution.
        definition = artifact()
        source, = definition["sources"]
        self.assertEqual(source["query"].count("else=hunt("), 1)
        source["query"] = source["query"].replace("else=hunt(", "else=dict(")
        self.assertNotRegex(source["query"], r"(?i)\bhunt\s*\(")
        return collect(definition, args=args)

    def test_default_is_standard_preview_even_with_just_run(self):
        expected = [name for name, cost in catalog().items() if cost == "standard"]
        for args in ({}, {"JustRun": "Y"}):
            rows = self.replay(**args)
            self.assertEqual([r["Artifact"] for r in rows], expected)
            self.assertTrue(all(r["RunHunt"] == "Only testing" for r in rows))

    def test_documented_collection_group_previews(self):
        guide = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
        groups = [
            ("all", r"^DetectRaptor\.Windows\.Detection\.(Evtx|Powershell\.(PSReadline|ISEAutoSave))$",
             [("DetectRaptor.Windows.Detection.Evtx", "expensive"),
              ("DetectRaptor.Windows.Detection.Powershell.PSReadline", "extended"),
              ("DetectRaptor.Windows.Detection.Powershell.ISEAutoSave", "standard")]),
            ("expensive", r"^DetectRaptor\.(Windows\.Detection\.YaraProcessWin|"
             r"Linux\.Detection\.YaraProcessLinux|Macos\.Detection\.YaraProcessMacos)$",
             [("DetectRaptor.Windows.Detection.YaraProcessWin", "expensive"),
              ("DetectRaptor.Linux.Detection.YaraProcessLinux", "expensive"),
              ("DetectRaptor.Macos.Detection.YaraProcessMacos", "expensive")]),
        ]
        for target, selector, expected in groups:
            with self.subTest(selector=selector):
                self.assertIn(f"TestTargeting=Y\nTargetCost={target}\nArtifactRegex={selector}", guide)
                rows = self.replay(TestTargeting="Y", TargetCost=target, ArtifactRegex=selector)
                self.assertCountEqual([(r["Artifact"], r["CostClass"]) for r in rows], expected)
                self.assertTrue(all(r["RunHunt"] == "Only testing" for r in rows))
                self.assertEqual([r["Artifact"] for r in self.replay(ArtifactRegex=selector)],
                                 [name for name, cost in expected if cost == "standard"])

    def test_unrecognized_preview_values_cannot_create_hunts(self):
        # The CLI can supply values outside the UI choices. Only a deliberate
        # negative preview selection may reach the inert creation branch.
        selection = HEADER + "\n" + STANDARD + ",,,,\n"
        for value in ("1", "yes", "y", "true", "True", "ON", "enabled", "invalid", "N ", "", "0"):
            with self.subTest(value=value):
                row, = self.replay(HuntList=selection, TestTargeting=value, JustRun="Y")
                self.assertEqual(row["RunHunt"], "Only testing")
        for value in ("N", "false", "False"):
            with self.subTest(value=value):
                row, = self.replay(HuntList=selection, TestTargeting=value)
                self.assertEqual(row["RunHunt"]["pause"], "Y")

    def test_filter_each_class_and_preserve_all_legacy_targets(self):
        costs = catalog()
        legacy = HEADER + "\n" + "".join(name + ",,,,\n" for name in costs)
        for target in ("standard", "extended", "expensive", "all"):
            with self.subTest(target=target):
                rows = self.replay(TargetCost=target, HuntList=legacy)
                self.assertEqual([(r["Artifact"], r["CostClass"]) for r in rows],
                                 [(n, c) for n, c in costs.items() if target in (c, "all")])
                self.assertTrue(all(r["RunHunt"] == "Only testing" for r in rows))
        self.assertFalse(self.replay(TargetCost="standard", ArtifactRegex=r"\.Evtx$"))
        only, = self.replay(TargetCost="expensive", ArtifactRegex=r"\.Evtx$")
        self.assertEqual(only["Artifact"], EXPENSIVE)

    def test_unknown_server_and_forged_columns_cannot_bypass_settings(self):
        names = (STANDARD, EXPENSIVE, COMBINED, "Unknown.Client",
                 "DetectRaptor.Server.StartHunts", STANDARD.lower(), STANDARD + ".suffix")
        injected = HEADER + ",Cost,CostClass,TargetCost,ArtifactRegex,TestTargeting,JustRun,CreateHunts\n"
        injected += "".join(n + ",,,,,standard,standard,all,.*,N,Y,Y\n" for n in names)
        row, = self.replay(HuntList=injected)
        self.assertEqual((row["Artifact"], row["RunHunt"]), (STANDARD, "Only testing"))
        rows = self.replay(HuntList=injected, TargetCost="all", TestTargeting="N")
        self.assertEqual([(r["Artifact"], r["CostClass"]) for r in rows],
                         [(n, catalog()[n]) for n in names[:3]])
        self.assertTrue(all(r["RunHunt"]["pause"] == "Y" for r in rows))

    def test_explicit_submission_preserves_resource_limits_tag_and_pause(self):
        options = dict(HuntList=HEADER + f"\n{EXPENSIVE},Example,90,30,120\n",
                       TestTargeting="N", TargetCost="expensive")
        for start, expected_pause in (("N", "Y"), ("Y", None)):
            row, = self.replay(JustRun=start, **options)
            params = row["RunHunt"]
            self.assertEqual(params["artifacts"], EXPENSIVE)
            self.assertEqual(params["description"], "DetectRaptor: Windows.Detection.Evtx - Example")
            self.assertEqual((params["timeout"], params["cpu_limit"], params["iops_limit"]), (90, 30, 120))
            self.assertEqual(params["pause"], expected_pause)

    def test_overlap_warning_only_for_selected_combined_and_split_drivers(self):
        rows = self.replay(TargetCost="all")
        self.assertCountEqual([r["Artifact"] for r in rows if r["Warning"]],
                              [COMBINED, MALICIOUS, VULNERABLE])
        for choice in (MALICIOUS, VULNERABLE):
            pair = self.replay(TargetCost="extended", HuntList=HEADER + f"\n{COMBINED},,,,\n{choice},,,,\n")
            self.assertEqual(len(pair), 2)
            self.assertTrue(all(r["Warning"] for r in pair))
        for regex in (r"\.LolDrivers$", r"\.LolDrivers(Malicious|Vulnerable)$"):
            filtered = self.replay(TargetCost="all", ArtifactRegex=regex)
            self.assertTrue(filtered)
            self.assertFalse(any(r["Warning"] for r in filtered))
