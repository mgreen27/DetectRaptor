import csv
import io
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
        self.assertEqual(summary["Cases"], 31)
        self.assertEqual(summary["RuleMatches"], 23)
        self.assertEqual(summary["MultiMatchCases"], 2)
        self.assertEqual(summary["UniqueFiles"], 21)
        self.assertEqual(summary["MultiMatchFiles"], 2)
        self.assertEqual(summary["UniquePaths"], 21)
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
                dict(EntryNumber=i, OSPath=c["OSPath"], InUse=True, FileSize=1,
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
        self.assertEqual(1, result["SuppressedMatches"])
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
