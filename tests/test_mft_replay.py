import csv
import io
import json
import re
import sys
import unittest
from pathlib import Path, PureWindowsPath

import yaml

from native_vql import BINARY, collect, stub


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import build_mft_replay_coverage
import benchmark_mft_replay
import replay_mft
import validate_mft_whitelist


class MFTReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = replay_mft.read_csv(
            REPO_ROOT / "csv" / "MFT.csv")
        cls.cases = replay_mft.read_csv(
            REPO_ROOT / "tests" / "fixtures" / "mft_replay.csv")
        cls.expected = replay_mft.read_csv(
            REPO_ROOT / "tests" / "fixtures" / "mft_expected.csv")
        cls.whitelists = replay_mft.read_csv(
            REPO_ROOT / "csv" / "MFT_Whitelist.csv")
        cls.coverage = replay_mft.read_csv(
            REPO_ROOT / "csv" / "MFT_Replay_Coverage.csv")
        cls.raw_matches = replay_mft.replay(cls.rules, cls.cases)
        cls.matches, cls.suppressed = replay_mft.apply_whitelists(
            cls.raw_matches, cls.whitelists)

    def test_manual_replay_expectations(self):
        self.assertEqual(
            [], replay_mft.validate_case_inventory(
                self.cases, self.expected))
        self.assertEqual(
            [], replay_mft.validate_expected(
                self.matches, self.expected))

        summary = replay_mft.summarize(self.cases, self.matches)
        self.assertEqual(summary["Cases"], 37)
        self.assertEqual(summary["RuleMatches"], 25)
        self.assertEqual(summary["MultiMatchCases"], 2)
        self.assertEqual(summary["UniqueFiles"], 23)
        self.assertEqual(summary["MultiMatchFiles"], 2)
        self.assertEqual(summary["UniquePaths"], 23)
        self.assertEqual(summary["MultiMatchPaths"], 2)

    def test_path_aware_whitelist_suppresses_only_targeted_match(self):
        suppressed = {
            (row["CaseID"], row["RuleID"], row["WhitelistID"])
            for row in self.suppressed
        }
        retained = {
            (row["CaseID"], row["RuleID"])
            for row in self.matches
        }

        self.assertEqual(
            {
                ("MFT-008", "DR-MFT-RMM-099", "DR-MFT-WL-001"),
                ("MFT-031", "DR-MFT-CRED-007", "DR-MFT-WL-002"),
                ("MFT-032", "DR-MFT-CRED-007", "DR-MFT-WL-002"),
                ("MFT-033", "DR-MFT-CRED-007", "DR-MFT-WL-002"),
                ("MFT-037", "DR-MFT-CRED-007", "DR-MFT-WL-002"),
            },
            suppressed,
        )
        self.assertIn(("MFT-009", "DR-MFT-RMM-099"), retained)
        self.assertIn(("MFT-010", "DR-MFT-RMM-098"), retained)

        unrelated = dict(self.suppressed[0])
        unrelated["RuleID"] = "DR-MFT-SLOC-007"
        retained_other, suppressed_other = replay_mft.apply_whitelists(
            [unrelated], self.whitelists)
        self.assertEqual(1, len(retained_other))
        self.assertEqual([], suppressed_other)

    def test_whitelist_policy_is_valid_and_rule_specific(self):
        self.assertEqual(
            [],
            validate_mft_whitelist.validate_whitelist(
                REPO_ROOT / "csv" / "MFT_Whitelist.csv",
                REPO_ROOT / "csv" / "MFT.csv",
            ),
        )
        self.assertEqual(
            len(self.whitelists),
            len({
                (row["RuleID"], row["Artifact"])
                for row in self.whitelists
            }),
        )

    def test_replay_inventory_rejects_missing_and_duplicate_cases(self):
        cases = self.cases + [dict(self.cases[0])]
        expected = self.expected[1:]
        issues = replay_mft.validate_case_inventory(cases, expected)

        self.assertTrue(
            any("Duplicate replay CaseIDs" in issue for issue in issues))
        self.assertTrue(
            any("Replay cases without expectations" in issue
                for issue in issues))

    def test_committed_rule_coverage_is_current(self):
        generated = build_mft_replay_coverage.build_coverage(
            self.rules)
        self.assertEqual(self.coverage, generated)
        expected = []
        for rule in self.rules:
            if rule["Scope"] in ("MFT", "Both"):
                expected.append((rule["RuleID"], "MFT"))
            if rule["Scope"] in ("Amcache", "Both") and rule["EntryType"] != "Directory":
                expected.append((rule["RuleID"], "Amcache"))
        self.assertCountEqual(expected, [(r["RuleID"], r["Artifact"]) for r in generated])
        self.assertEqual(len(generated), len({r["CaseID"] for r in generated}))
        for row in generated:
            with self.subTest(case=row["CaseID"]):
                path = PureWindowsPath(row["OSPath"])
                self.assertTrue(path.is_absolute())
                self.assertFalse(row["OSPath"].endswith("\\"))
                self.assertEqual(path.name, row["FileName"])
                self.assertEqual(row["Verified"], "True")

    def test_impossible_or_ignored_filename_path_pair_is_rejected(self):
        rule = dict(self.rules[0], Scope="Both", KeywordRegex=r"^fixture\.exe$",
                    PathRegex=r"^C:\\Only\\other\.exe$", IgnoreRegex="")
        for invalid in (rule, dict(rule, PathRegex=r"\\Only\\", IgnoreRegex=r"fixture\.exe$"),
                        dict(rule, KeywordRegex=".", PathRegex="."),
                        dict(rule, KeywordRegex=r"^file[?]name$", PathRegex="."),
                        dict(rule, Scope="Amcache", EntryType="Directory")):
            with self.subTest(rule=invalid), self.assertRaisesRegex(ValueError, rule["RuleID"]):
                build_mft_replay_coverage.build_coverage([invalid])

    @staticmethod
    def native_inputs(name, cases):
        artifact = yaml.safe_load((REPO_ROOT / f"vql/{name}.yaml").read_text())
        artifact["sources"][0].pop("precondition")
        # Carry the fixture index through an output column so repeated
        # paths and matching file/directory names remain distinguishable.
        if name == "MFT":
            timestamps = {field + suffix: None for suffix in ("0x10", "0x30")
                          for field in ("Created", "LastModified", "LastRecordChange",
                                        "LastAccess")}
            reader = stub("Windows.NTFS.MFT",
                          ["FileRegex", "DateBefore", "DateAfter", "AllDrives"], [
                # By default larger than the small ntds.dit files that are ignored.
                dict(EntryNumber=i, OSPath=c["OSPath"], InUse=True,
                     FileSize=c.get("FileSize", 20 << 20),
                     FileName=PureWindowsPath(c["OSPath"]).name,
                     IsDir=c["EntryType"] == "Directory", **timestamps)
                for i, c in enumerate(cases)])
            reader["sources"][0]["query"] += " WHERE FileName =~ FileRegex"
            key = "EntryNumber"
        else:
            reader = stub("Windows.Detection.Amcache", ["KeyPathGlob", "NameRegex"], [
                dict(Publisher=i, EntryPath=c["OSPath"],
                     EntryName=PureWindowsPath(c["OSPath"]).name,
                     SHA1="", KeyMTime=None, OriginalFileName=c.get("OriginalFileName", ""))
                for i, c in enumerate(cases)])
            reader["sources"][0]["query"] += (
                " WHERE (EntryName =~ NameRegex OR OriginalFileName =~ NameRegex)")
            key = "Publisher"
        return artifact, reader, key

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_filename_filter_scopes_inline_flags_to_each_custom_rule(self):
        patterns = {"strict": r"(?-i)^Strict\.exe$", "other": r"^alpha\.exe$"}
        cases = [dict(OSPath="C:\\Fixture\\" + filename, EntryType="File")
                 for filename in ("Strict.exe", "STRICT.EXE", "ALPHA.EXE", "unrelated.exe")]
        cases[-1]["OriginalFileName"] = "Alpha.Exe"
        for name, parameter in (("MFT", "FileRegex"), ("Amcache", "NameRegex")):
            artifact, reader, key = self.native_inputs(name, cases)
            # An overbroad source filter could hide behind correct per-rule filtering.
            reader["sources"][0]["query"] += (
                f" AND (NOT 'STRICT.EXE' =~ {parameter} OR log(level='ERROR', message='Unscoped filter'))")
            table = next(p for p in artifact["parameters"] if p["name"] == "IOCs")
            expected = [(0, "strict"), (2, "other")]
            if name == "Amcache":
                expected.append((3, "other"))
            for order in (list(patterns), list(reversed(patterns))):
                with self.subTest(artifact=name, order=order):
                    data = io.StringIO()
                    writer = csv.DictWriter(data, fieldnames=self.rules[0].keys())
                    writer.writeheader()
                    for rule_id in order:
                        writer.writerow(dict(self.rules[0], RuleID=rule_id,
                                             KeywordRegex=patterns[rule_id], Scope="Both",
                                             EntryType="File", PathRegex=".", IgnoreRegex=""))
                    table["default"] = data.getvalue()
                    rows = collect(artifact, reader)
                    self.assertCountEqual([(r[key], r["RuleID"]) for r in rows], expected)
                    for row in rows:
                        self.assertEqual(row["Detection"]["KeywordRegex"], patterns[row["RuleID"]])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_native_mft_and_amcache_replay(self):
        # Exercise both shipped queries including their aggregate name filters.
        # Only substitute the Windows reader. Derive names from the supplied paths
        # so an inconsistent fixture cannot conceal a missing match.
        for name in ("MFT", "Amcache"):
            with self.subTest(artifact=name):
                cases = [row for row in self.coverage + self.cases if row["Artifact"] == name]
                artifact, reader, key = self.native_inputs(name, cases)
                results = collect(artifact, reader)
                observed = [(cases[r[key]]["CaseID"], r["RuleID"]) for r in results]
                expected = [(row["CaseID"], row["RuleID"])
                            for row in self.matches if row["Artifact"] == name]
                for row in self.coverage:
                    if row["Artifact"] == name:
                        expected.append((row["CaseID"], row["RuleID"]))
                        expected.extend((row["CaseID"], rule_id) for rule_id in
                                        replay_mft.split_rule_ids(row["AdditionalRuleIDs"]))
                self.assertCountEqual(observed, expected)

    def mft_with_rules(self, rules, cases):
        return self.with_rules("MFT", rules, cases)

    def with_rules(self, name, rules, cases):
        artifact, reader, key = self.native_inputs(name, cases)
        table = next(p for p in artifact["parameters"] if p["name"] == "IOCs")
        data = io.StringIO()
        writer = csv.DictWriter(data, fieldnames=self.rules[0].keys())
        writer.writeheader()
        writer.writerows(rules)
        table["default"] = data.getvalue()
        return artifact, reader, key

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_mft_compacts_only_provably_covered_filename_choices(self):
        cover = next(r for r in self.rules if r["RuleID"] == "DR-MFT-SLOC-003")
        simple = r"^alpha\.exe$|^setup.*\.dll$"
        mixed = r"^other\.exe$|\.kirbi$"
        rules = [
            dict(cover, Criticality="High"),
            dict(cover, RuleID="simple", Criticality="Medium", KeywordRegex=simple,
                 PathRegex=".", IgnoreRegex=""),
            dict(cover, RuleID="mixed", Criticality="Medium", KeywordRegex=mixed,
                 PathRegex=".", IgnoreRegex=""),
        ]
        cases = [dict(OSPath="C:\\Test\\" + name, EntryType="File")
                 for name in ("ALPHA.EXE", "setup64.dll", "a.kirbi", "other.exe", "extra.dll")]
        artifact, reader, key = self.mft_with_rules(rules, cases)
        for level, covered in ((".", True), ("^Medium$", False)):
            with self.subTest(level=level):
                # Check the actual expression passed to the reader. Correct output
                # alone cannot distinguish a compact filter from a full scan.
                query = reader["sources"][0]["query"]
                condition = "NOT " if covered else ""
                query += f" AND {condition}(FileRegex =~ 'alpha')"
                probe = dict(reader, sources=[dict(query=query)])
                result = collect(artifact, probe, args={"CriticalityLevel": level})
                self.assertCountEqual([(row[key], row["RuleID"]) for row in result],
                                      [(0, "simple"), (1, "simple"), (2, "mixed"), (3, "mixed")])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_mft_group_filter_keeps_every_rule_and_record(self):
        # Two full groups and a final single rule. Repeated names must still
        # be evaluated independently by path, ignore expression and entry type.
        rules = [dict(self.rules[0], RuleID=f"rule-{i}", Scope="MFT", EntryType="File",
                      KeywordRegex=f"^unused{i}$", PathRegex=".", IgnoreRegex="")
                 for i in range(49)]
        for i in (0, 22, 24, 25, 48):
            rules[i]["KeywordRegex"] = r"^alpha\.exe$"
        rules[22]["IgnoreRegex"] = r"\\Approved\\"
        rules[23]["KeywordRegex"] = r"\QBeta.exe"
        rules[24]["EntryType"] = "Directory"
        rules[25]["PathRegex"] = r"\\Approved\\"
        cases = [
            dict(OSPath=r"C:\Test\alpha.exe", EntryType="File"),
            dict(OSPath=r"C:\Approved\ALPHA.EXE", EntryType="File"),
            dict(OSPath=r"C:\Test\alpha.exe", EntryType="Directory"),
            dict(OSPath=r"C:\Test\Beta.exe", EntryType="File"),
            dict(OSPath=r"C:\Test\BetaXexe", EntryType="File"),
        ]
        artifact, reader, key = self.mft_with_rules(rules, cases)
        result = collect(artifact, reader)
        self.assertCountEqual(
            [(r[key], r["RuleID"]) for r in result],
            [(0, "rule-0"), (0, "rule-22"), (0, "rule-48"), (1, "rule-0"),
             (1, "rule-25"), (1, "rule-48"), (2, "rule-24"), (3, "rule-23")])
        patterns = {rule["RuleID"]: rule["KeywordRegex"] for rule in rules}
        for row in result:
            self.assertEqual(row["Detection"]["KeywordRegex"], patterns[row["RuleID"]])
            # The open literal of rule-23 must not hide the matched text.
            self.assertEqual(row["Detection"]["StringHit"].lower(),
                             "beta.exe" if row["RuleID"] == "rule-23" else "alpha.exe")

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_mft_custom_table_above_stored_row_limit_still_matches(self):
        # One rule more than Velociraptor keeps in memory by default.
        rules = [dict(self.rules[0], RuleID=f"rule-{i}", Scope="MFT", EntryType="File",
                      KeywordRegex=f"^unused{i}$", PathRegex=".", IgnoreRegex="")
                 for i in range(1001)]
        for i in (0, 1000):
            rules[i]["KeywordRegex"] = r"^alpha\.exe$"
        artifact, reader, key = self.mft_with_rules(
            rules, [dict(OSPath=r"C:\Test\alpha.exe", EntryType="File")])
        result = collect(artifact, reader)
        self.assertCountEqual([(r[key], r["RuleID"]) for r in result],
                              [(0, "rule-0"), (0, "rule-1000")])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_active_directory_database_of_the_host_is_suppressed(self):
        shadow = "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy2"
        cases = {
            "\\\\.\\D:\\AD (live)\\ntds.dit": "Suppressed",
            shadow + "\\AD (live)\\ntds.dit": "Suppressed",
            # A copy with the same folder name, and one next to the database.
            "\\\\.\\C:\\AD (live)\\ntds.dit": "Retained",
            "\\\\.\\D:\\AD (live)\\copy\\ntds.dit": "Retained",
        }
        artifact, reader, _ = self.native_inputs(
            "MFT", [dict(OSPath=path, EntryType="File") for path in cases])
        # Linux has no registry.
        registry = json.dumps([{"Data": {"value": "d:\\AD (live)\\NTDS.dit"}}])
        source = artifact["sources"][0]
        source["query"], count = re.subn(
            r"glob\(accessor='registry',[^)]+\)",
            lambda _: f"parse_json_array(data='''{registry}''')", source["query"])
        self.assertEqual(count, 1)

        rows = collect(artifact, reader, args={"SuppressWhitelisted": "N"})
        self.assertEqual({row["OSPath"]: row["Disposition"] for row in rows}, cases)
        rows = collect(artifact, reader)
        self.assertEqual({row["OSPath"] for row in rows},
                         {path for path, state in cases.items() if state == "Retained"})

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_active_directory_template_is_suppressed_by_size_and_path(self):
        # The template up to Server 2022 and since Server 2025, and the smallest
        # real database, the one of a new domain on Server 2022.
        template, template_2025, database = 12582912, 41943040, 16777216
        lost = r"\\.\C:\<Err>\<Parent 1234-44 need 43>\ntds.dit"
        public = r"\\.\C:\Users\Public\ntds.dit"
        system = r"\\.\C:\Windows\System32\ntds.dit"
        cases = [
            # A small file is no database. Updates also leave deleted ones behind.
            (public, 55, "Suppressed"),
            (lost, template, "Suppressed"),
            (public, template + 1, "Retained"),
            (lost, database, "Retained"),
            # The MFT artifact shows this size for very fragmented files.
            (public, 0, "Retained"),
            # The larger template is only normal in the folders of Windows.
            (system, template_2025, "Suppressed"),
            (system, template_2025 + 1, "Retained"),
            (public, template_2025, "Retained"),
        ]
        for folder in (r"Windows\WinSxS\Temp", r"Windows\servicing\LCU", r"Windows\CbsTemp",
                       r"Windows\SoftwareDistribution\Download", r"Windows.old\Windows\WinSxS"):
            path = f"\\\\.\\C:\\{folder}\\package\\ntds.dit"
            cases += [(path, template_2025, "Suppressed"), (path, template_2025 + 1, "Retained")]
        artifact, reader, key = self.native_inputs("MFT", [
            dict(OSPath=path, FileSize=size, EntryType="File") for path, size, _ in cases])
        rows = collect(artifact, reader, args={"SuppressWhitelisted": "N"})
        self.assertCountEqual([(*cases[row[key]][:2], row["Disposition"]) for row in rows], cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_level_without_rules_logs_an_error_and_skips_the_reader(self):
        # No shipped rule is Critical. An empty result must not pass for a clean host.
        for name in ("MFT", "Amcache"):
            with self.subTest(artifact=name):
                artifact, reader, _ = self.native_inputs(
                    name, [dict(OSPath=r"C:\Test\mimikatz.exe", EntryType="File")])
                reader["sources"][0]["query"] += (
                    " AND log(level='ERROR', message='Unexpected reader call')")
                with self.assertRaises(AssertionError) as raised:
                    collect(artifact, reader, args={"CriticalityLevel": "^Critical$"})
                self.assertIn(f"No {name} rule matches CriticalityLevel ^Critical$", str(raised.exception))
                self.assertNotIn("Unexpected reader call", str(raised.exception))

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_amcache_custom_table_above_stored_row_limit_still_matches(self):
        # A stored result on disk counts as false in a condition.
        rules = [dict(self.rules[0], RuleID=f"rule-{i}", Scope="Amcache", EntryType="File",
                      KeywordRegex=f"^unused{i}$", PathRegex=".", IgnoreRegex="")
                 for i in range(1001)]
        for i in (0, 1000):
            rules[i]["KeywordRegex"] = r"^alpha\.exe$"
        artifact, reader, key = self.with_rules(
            "Amcache", rules, [dict(OSPath=r"C:\Test\alpha.exe", EntryType="File")])
        result = collect(artifact, reader)
        self.assertCountEqual([(r[key], r["RuleID"]) for r in result],
                              [(0, "rule-0"), (0, "rule-1000")])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_amcache_group_filter_keeps_every_rule_and_both_names(self):
        # Two full groups and a final single rule. The entry name and the
        # original name of one record can match rules in different groups.
        rules = [dict(self.rules[0], RuleID=f"rule-{i}", Scope="Amcache", EntryType="File",
                      KeywordRegex=f"^unused{i}$", PathRegex=".", IgnoreRegex="")
                 for i in range(49)]
        for i in (0, 22, 24, 48):
            rules[i]["KeywordRegex"] = r"^alpha\.exe$"
        rules[22]["IgnoreRegex"] = r"\\Approved\\"
        rules[23]["KeywordRegex"] = r"\QBeta.exe"
        rules[24]["PathRegex"] = r"\\Approved\\"
        rules[25]["KeywordRegex"] = r"(?-i)^Gamma\.exe$"
        cases = [
            dict(OSPath=r"C:\Test\alpha.exe", EntryType="File"),
            dict(OSPath=r"C:\Approved\renamed.exe", OriginalFileName="ALPHA.EXE", EntryType="File"),
            dict(OSPath=r"C:\Test\Beta.exe", OriginalFileName="alpha.exe", EntryType="File"),
            dict(OSPath=r"C:\Test\BetaXexe", OriginalFileName="GAMMA.EXE", EntryType="File"),
            dict(OSPath=r"C:\Test\other.exe", OriginalFileName="Gamma.exe", EntryType="File"),
            dict(OSPath=r"C:\Test\Gamma.exe", OriginalFileName=None, EntryType="File"),
        ]
        artifact, reader, key = self.with_rules("Amcache", rules, cases)
        result = collect(artifact, reader)
        self.assertCountEqual(
            [(r[key], r["RuleID"]) for r in result],
            [(0, "rule-0"), (0, "rule-22"), (0, "rule-48"), (1, "rule-0"), (1, "rule-24"),
             (1, "rule-48"), (2, "rule-0"), (2, "rule-22"), (2, "rule-23"), (2, "rule-48"),
             (4, "rule-25"), (5, "rule-25")])
        patterns = {rule["RuleID"]: rule["KeywordRegex"] for rule in rules}
        for row in result:
            self.assertEqual(row["Detection"]["KeywordRegex"], patterns[row["RuleID"]])

    def check_filenames(self, expected, entry_type="File"):
        """Replay a {file name: matching rule IDs} table in Python and VQL."""
        names = list(expected)
        pairs = [(name, rule_id) for name in names for rule_id in expected[name]]
        artifacts = ("MFT", "Amcache") if entry_type == "File" else ("MFT",)
        for artifact_name in artifacts:
            cases = [
                dict(CaseID=str(i), Artifact=artifact_name, EntryType=entry_type,
                     FileName=name, OSPath="C:\\Replay\\" + name)
                for i, name in enumerate(names)
            ]
            with self.subTest(artifact=artifact_name):
                matches = replay_mft.replay(self.rules, cases)
                self.assertCountEqual(
                    [(row["FileName"], row["RuleID"]) for row in matches], pairs)
                if BINARY:
                    artifact, reader, key = self.native_inputs(artifact_name, cases)
                    rows = collect(artifact, reader)
                    self.assertCountEqual(
                        [(names[row[key]], row["RuleID"]) for row in rows], pairs)

    def check_literal_filename(self, rule_id, positives, negatives, entry_type="File"):
        self.check_filenames({**{name: (rule_id,) for name in positives},
                              **{name: () for name in negatives}}, entry_type)

    def test_versioned_and_renamed_tools_match(self):
        # Names from release pages and sandbox reports, and common renames.
        # Supporting files, longer words and names kept exact stay quiet.
        defender_control = ("DR-MFT-TOOL-008", "DR-MFT-EVA-001")
        for tool, expected in {
            "CrackMapExec": {
                "crackmapexec_x64.exe": ("DR-MFT-TOOL-006",), "cme.exe": ("DR-MFT-TOOL-006",),
                "cme_helper.exe": (), "crackmapexec-notes.txt": (), "libcrackmapexec.exe": ()},
            "DeadPotato": {
                "DeadPotato-NET4.exe": ("DR-MFT-TOOL-007",),
                "DeadPotato.cs": (), "NotDeadPotato.exe": ()},
            "Defender Control": {
                "DefenderControl.exe": defender_control, "Defender_Control.exe": defender_control,
                "DefenderControl v2.1.exe": defender_control, "dControl.exe": defender_control,
                "DefenderControl v1.6.rar": ("DR-MFT-TOOL-008",),
                "DefenderControl_v2.1.zip": ("DR-MFT-TOOL-008",),
                "DefenderControl.ini": (), "WindowsDefenderControl.exe": ()},
            "Mimikatz": {
                "mimikatz_x64.exe": ("DR-MFT-TOOL-039",), "mimikatz_trunk.zip": ("DR-MFT-TOOL-039",),
                "mimikatz_trunk.7z": ("DR-MFT-TOOL-039",), "Invoke-Mimikatz.ps1": ("DR-MFT-TOOL-039",),
                "mimikatz.log": (), "win_mimikatz.yml": ()},
            "LaZagne and Rubeus": {
                "laZagne_x64.exe": ("DR-MFT-CRED-001",), "Rubeus_v4.5.exe": ("DR-MFT-CRED-001",),
                "Rubeus.exe.config": (), "lazagne.txt": (), "hydra-gtk.exe": ()},
            "ProcDump": {
                "procdump64a.exe": ("DR-MFT-CRED-002",), "procdump64.exe": ("DR-MFT-CRED-002",),
                "procdump64b.exe": (), "procdumper.exe": ()},
            "PetitPotam": {
                "PetitPotam_x64.exe": ("DR-MFT-CRED-005",), "PetitPotam.vcxproj": ()},
            "Restic": {
                "restic.exe": ("DR-MFT-XFER-004",),
                "restic_0.18.0_windows_amd64.exe": ("DR-MFT-XFER-004",),
                "resticprofile.exe": (), "restic_notes.txt": ()},
            "Process Hacker, now System Informer": {
                "processhacker-2.39-setup.exe": ("DR-MFT-EVA-002",),
                "SystemInformer.exe": ("DR-MFT-EVA-002",),
                "systeminformer-3.2.25011-release-setup.exe": ("DR-MFT-EVA-002",),
                "SystemInformation.exe": (), "SystemInformer.sig": (),
                "processhacker.exe.config": (), "processhacker.sys": ()},
            "EDRSilencer": {
                "EDRSilencer_x64.exe": ("DR-MFT-EVA-003",), "EDRSilencer.c": ()},
            "Scanners": {
                "fscan32.exe": ("DR-MFT-DISC-002",), "fscan64.exe": ("DR-MFT-DISC-002",),
                "fscan_2.2.2_windows_x64.exe": ("DR-MFT-DISC-002",),
                "Advanced_IP_Scanner_2.5.4594.1.exe": ("DR-MFT-DISC-002",),
                "Advanced_Port_Scanner_2.5.3869.exe": ("DR-MFT-DISC-002",),
                "advanced_ip_scanner_console.exe": ("DR-MFT-DISC-002",),
                "ipscan-3.12.2-setup.exe": ("DR-MFT-DISC-002",),
                "ipscan-3.12.2-win.exe": ("DR-MFT-DISC-002",), "ipscan221.exe": ("DR-MFT-DISC-002",),
                "fscanner.exe": (), "ipscanner.exe": (), "advanced_ip_scanner_de_de.qm": ()},
            "SharpHound": {
                "SharpHound_v2.7.2_windows_x86.zip": ("DR-MFT-DISC-003",),
                "SharpHound-v2.0.1.exe": ("DR-MFT-DISC-003",), "SharpHound.pdb": ()},
            "Nmap": {
                "nmap-7.993-setup.exe": ("DR-MFT-DISC-004",), "nmapper.exe": (),
                "brand-nmap.svg": (), "Everything-1.4.1.1026.x64-Setup.exe": ()},
            "ExtraPuTTY": {
                "ExtraPuTTY-0.30-2016-01-28-installer.exe": ("DR-MFT-RMM-053",),
                "ExtraPuTTY-0.29-RC2-installer.exe": ("DR-MFT-RMM-053",), "ExtraPuTTY.chm": ()},
        }.items():
            with self.subTest(tool=tool):
                self.check_filenames(expected)

    def test_gosecretsdump_matches_any_version(self):
        # Release builds carry a version. Building from source gives the bare name.
        self.check_literal_filename(
            "DR-MFT-CRED-006",
            ["gosecretsdump_win_v0.3.1.exe", "gosecretsdump_win_v0.2.0.exe",
             "GoSecretsDump.exe", "gosecretsdump (1).exe"],
            ["gosecretsdumpXexe", "gosecretsdump.go", "gosecretsdump.exe.config",
             "secretsdump.exe"])

    def test_jwrapper_config_and_ip_require_literal_dots(self):
        # Keep the existing port digits directly after the last octet.
        self.check_literal_filename(
            "DR-MFT-RMM-083",
            ["serviceconfig.xml", "http192.0.2.180", "https192.0.2.1443"],
            ["serviceconfigXxml", "http0A0A0A00", "http1x2x3x480", "http192x0.2.180",
             "http192.0x2.180", "http192.0.2x180"])

    def test_techinline_directory_requires_literal_dot(self):
        self.check_literal_filename(
            "DR-MFT-RMM-193", ["TechInline", "FixMe.it"], ["fixmeXit"], "Directory")

    def test_replay_benchmark_reports_expansion_and_path_metrics(self):
        cases = benchmark_mft_replay.build_cases(self.rules)
        result = benchmark_mft_replay.benchmark(
            self.rules, self.whitelists, cases, iterations=1)

        # Include one synthetic positive for each applicable rule and artifact.
        expected_rules = len(self.rules)
        expected_cases = len(self.cases) + len(self.coverage)
        self.assertEqual(expected_cases, result["Cases"])
        self.assertEqual(expected_rules, result["Rules"])
        self.assertEqual(
            expected_cases * expected_rules,
            result["EstimatedRuleEvaluationsPerIteration"])
        self.assertEqual(5, result["SuppressedMatches"])
        self.assertEqual(
            result["RawRuleMatches"] - result["SuppressedMatches"],
            result["RetainedRuleMatches"])
        self.assertGreater(
            result["RetainedRuleMatches"], result["UniqueFiles"])
        self.assertEqual(
            result["MatchedCases"], result["UniqueFiles"])
        self.assertEqual(
            result["MultiMatchCases"], result["MultiMatchFiles"])
        self.assertGreater(result["RuleEvaluationsPerSecond"], 0)

    def test_replay_comparison_reports_added_and_removed_matches(self):
        reduced_rules = [
            rule for rule in self.rules
            if rule["RuleID"] != "DR-MFT-MASQ-002"
        ]
        reduced = replay_mft.replay(reduced_rules, self.cases)

        comparison = replay_mft.compare_matches(self.matches, reduced)

        added = {
            (row["CaseID"], row["RuleID"])
            for row in comparison if row["Change"] == "Added"
        }
        self.assertIn(("MFT-004", "DR-MFT-MASQ-002"), added)

        reverse_comparison = replay_mft.compare_matches(
            reduced, self.matches)
        removed = {
            (row["CaseID"], row["RuleID"])
            for row in reverse_comparison if row["Change"] == "Removed"
        }
        self.assertIn(("MFT-004", "DR-MFT-MASQ-002"), removed)

    def test_fixture_paths_use_only_synthetic_or_standard_users(self):
        allowed_users = {"analyst", "public"}
        for case in self.cases:
            match = re.search(
                r"\\Users\\([^\\]+)", case["OSPath"], re.IGNORECASE)
            if match:
                self.assertIn(match.group(1).casefold(), allowed_users)


if __name__ == "__main__":
    unittest.main()
