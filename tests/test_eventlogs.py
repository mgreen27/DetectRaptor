import csv
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

from native_vql import BINARY, LOG_FILES, collect, collect_evtx, evtx_hunter, query, stub


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import psreadline


# Inert command text for the rule matcher. No command is executed.
RECOVERY = "win_vssadmin_execution"
DEFENDER = "win_powershell_tamper_with_windows_defender"
VERSION = "win_powershell_downgrade"
CASES = [
    ("security", 4688, "vssadmin.exe list shadows", None),
    ("security", 4688, "bcdedit.exe /enum", None),
    ("security", 4688, "bcdedit /set {default} recoveryenabled yes", None),
    ("security", 4688, "vssadmin.exe", None),
    ("security", 4688, "vssadmin delete shadows /all", RECOVERY),
    ("security", 4688, r'"C:\Windows\System32\VSSADMIN.EXE" resize shadowstorage /for=C:', RECOVERY),
    ("security", 4688, "bcdedit /set {default} recoveryenabled no", RECOVERY),
    ("security", 4688, 'BCDEDIT.exe /set "{current}" bootstatuspolicy IgnoreAllFailures', RECOVERY),
    ("powershell", 4104, "Set-MpPreference -DisableRealtimeMonitoring $false", None),
    ("powershell", 4104, "Set-MpPreference -DisableScriptScanning:0", None),
    ("powershell", 4104, "Set-MpPreference -DisableBlockAtFirstSeen 10", None),
    ("powershell", 4104, "Set-MpPreference -Force; Write-Output -DisableScriptScanning 1", None),
    ("powershell", 4104, r"Remove-MpPreference -ExclusionPath C:\Lab", None),
    ("powershell", 4104, "Set-MpPreference -DisableRealtimeMonitoring $true", DEFENDER),
    ("powershell", 4104, "Write-Output 'test'\nSet-MpPreference -DisableScriptScanning 1", DEFENDER),
    ("powershell", 4103, 'ParameterBinding(Set-MpPreference): name="DisableRealtimeMonitoring"; value="True"', DEFENDER),
    ("powershell", 4103, 'ParameterBinding(Set-MpPreference): name="DisableRealtimeMonitoring"; value="False"', None),
    ("powershell", 4103, "Set-MpPreference -Force -DisableBehaviorMonitoring:$True", DEFENDER),
    ("powershell", 4104, "Set-MpPreference -DisableScriptScanning 1", DEFENDER),
    ("powershell", 4104, "Set-MpPreference -DisableBlockAtFirstSeen $true", DEFENDER),
    ("powershell", 4104, r'Add-MpPreference -ExclusionPath "C:\Lab"', DEFENDER),
    ("powershell", 4104, r"Set-MpPreference -ExclusionPath C:\Lab", DEFENDER),
    ("powershell", 4104, "powershell -version 5", None),
    ("powershell", 4103, "powershell.exe -Version 20", None),
    ("powershell", 4104, "powershell -version 2.1", None),
    ("powershell", 4104, "powershell -Command 'other.exe -v 2'", None),
    ("powershell", 4104, "other.exe -Version 2.0", None),
    ("powershell", 4104, "powershell -version 2", VERSION),
    ("powershell", 4103, 'PowerShell.exe -NoProfile -Ver "2.0" -NoLogo', VERSION),
    ("powershell", 4104, r'"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -v 2', VERSION),
    # Explicit requests seen in alternate event representations.
    ("powershell", 4104, "powershell.exe -ExecutionPolicy RemoteSigned -Version 2.0", VERSION),
    ("powershell", 4104, "powershell.exe -WindowStyle Normal -Version 2.0", VERSION),
    ("powershell", 4104, "powershell.exe -InputFormat Text -Version 2.0", VERSION),
    ("powershell", 4104, "powershell.exe -OutputFormat Text -Version 2.0", VERSION),
    ("powershell", 4104, "powershell.exe -EP RemoteSigned -Version 2.0", VERSION),
    ("powershell", 4104, "powershell.exe -W Normal -Version 2.0", VERSION),
    ("powershell", 4104, 'powershell.exe -ExecutionPolicy "RemoteSigned" -Version 2.0', VERSION),
    ("powershell", 4104, "powershell.exe -OutputFormat Text -File test.ps1 -Version 2.0", None),
    ("powershell", 4104, 'powershell.exe -EP RemoteSigned -Command "other.exe -Version 2.0"', None),
    ("powershell", 4104, "Set-MpPreference -DisableRealtimeMonitoring ($True)", DEFENDER),
    ("powershell", 4104, "Set-MpPreference -DisableRealtimeMonitoring ([bool]1)", DEFENDER),
    ("powershell", 4104, "Set-MpPreference -DisableRealtimeMonitoring\t$true", DEFENDER),
    ("powershell", 4104, "Set-MpPreference -DisableRealtimeMonitoring $true\t-Force", DEFENDER),
    ("powershell", 4104, "Set-MpPreference -DisableRealtimeMonitoring $true\n", DEFENDER),
    ("powershell", 4103, 'CommandInvocation(Set-MpPreference)\r\n'
                         'ParameterBinding(Set-MpPreference): name="DisableRealtimeMonitoring"; value="True"', DEFENDER),
    ("powershell", 4104, "if ($result) {Set-MpPreference -DisableRealtimeMonitoring $true}", DEFENDER),
    ("powershell", 4104, "if ($result) {powershell.exe -Version 2.0}", VERSION),
    ("security", 4688, 'bcdedit.exe /set "{default}" recoveryenabled "No"', RECOVERY),
    ("security", 4688, 'bcdedit.exe /set "{default}" recoveryenabled No', RECOVERY),
    ("security", 4688, 'bcdedit.exe /set {current} bootstatuspolicy "IgnoreAllFailures"', RECOVERY),
    ("security", 4688, "vssadmin.exe\tdelete shadows /all", RECOVERY),
    ("security", 4688, "vssadmin.exe\tlist shadows", None),
    ("security", 4688, 'bcdedit.exe /set "{default}" recoveryenabled "Yes"', None),
    ("powershell", 4104, "powershell.exe -ExecutionPolicy RemoteSigned -Version 5.1", None),
    ("powershell", 4104, "powershell.exe -WindowStyle Normal -Command 'other.exe -Version 2'", None),
    ("powershell", 4104, "Set-MpPreference -DisableRealtimeMonitoring ($false)", None),
    ("powershell", 4104, "Set-MpPreference -DisableRealtimeMonitoring ([bool]0)", None),
    ("powershell", 4104, "if ($result) {Set-MpPreference -DisableRealtimeMonitoring $false}", None),
]


class EventlogsDetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with (REPO_ROOT / "csv" / "Eventlogs.csv").open(
                newline="", encoding="utf-8") as handle:
            cls.rows = list(csv.DictReader(handle))
        cls.rules = {row["id"]: row for row in cls.rows}

    def test_action_and_argument_matching(self):
        for source, code, text, expected in CASES:
            with self.subTest(text=text):
                hits = [rule["id"] for rule in self.rows
                        if source in rule["eventlog"].lower()
                        and re.search(rule["eventid"], str(code))
                        and re.search(rule["rule"], text, re.IGNORECASE)
                        and not (rule["ignore"] and re.search(rule["ignore"], text, re.IGNORECASE))]
                self.assertEqual(hits, [expected] if expected else [])

    def test_generated_rule_tables(self):
        helpers = (REPO_ROOT / "templates/unique_hits.vql").read_text(encoding="utf-8").strip()
        for name in ("Evtx", "PSReadline", "ISEAutoSave"):
            with self.subTest(name=name):
                artifact = yaml.safe_load((REPO_ROOT / "vql" / (name + ".yaml")).read_text())
                self.assertEqual(artifact["sources"][0]["query"].count(helpers), 1)
                table = next(p["default"] for p in artifact["parameters"] if p["name"] == "IOCs")
                expected = [r for r in self.rows
                            if name == "Evtx" or "powershell" in r["eventlog"].lower()]
                self.assertEqual(list(csv.DictReader(io.StringIO(table))), expected)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native rule replay")
    def test_native_action_and_argument_matching(self):
        # Exercise both raw PowerShell input and EvtxHunter's formatted EventData.
        with tempfile.TemporaryDirectory() as tmp:
            cases = Path(tmp) / "cases.jsonl"
            cases.write_text("".join(json.dumps(dict(Idx=i, Log=log, Code=str(code), Text=text))
                                     + "\n" for i, (log, code, text, _) in enumerate(CASES)))
            matches = query("""
                LET rules <= SELECT * FROM parse_csv(filename=RulesPath)
                LET samples = SELECT *,
                    format(format='%v %v %v', args=[dict(CommandLine=Text), Null, Null]) AS Rendered
                    FROM parse_jsonl(filename=CasesPath)
                SELECT * FROM foreach(row=samples, query={
                    SELECT Idx, id AS RuleID,
                        Text =~ rule AND NOT (ignore AND Text =~ ignore) AS RawHit,
                        Rendered =~ rule AND NOT (ignore AND Rendered =~ ignore) AS EventHit
                    FROM rules
                    WHERE eventlog =~ Log AND Code =~ eventid AND (RawHit OR EventHit)
                })
            """, RulesPath=str(REPO_ROOT / "csv" / "Eventlogs.csv"), CasesPath=str(cases))
        self.assertCountEqual(
            [(r["Idx"], r["RuleID"], r["RawHit"], r["EventHit"]) for r in matches],
            [(i, expected, True, True) for i, (_, _, _, expected) in enumerate(CASES) if expected])

    def shipped(self, name):
        artifact = yaml.safe_load((REPO_ROOT / "vql" / (name + ".yaml")).read_text())
        artifact["sources"][0].pop("precondition")
        return artifact

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_shipped_evtx_detection_identity(self):
        self.assert_evtx_matches(CASES)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_defender_parenthesized_values_require_an_affirmative_literal(self):
        cases = [
            ("powershell", 4104, f"Set-MpPreference -DisableRealtimeMonitoring {value}", expected)
            for value, expected in (
                ("( $true )", DEFENDER), ("([bool] $true)", DEFENDER),
                ("(\t[bool]\t1\t)", DEFENDER), ("( [bool] $True )", DEFENDER),
                ("( $false )", None), ("([bool] $false)", None), ("(\t[bool]\t0\t)", None),
                ("( 10 )", None), ("( $trueValue )", None), ("( $true -and $false )", None),
                ("( $true", None), ("( $true )suffix", None),
            )
        ]
        self.assert_evtx_matches(cases)
        self.assert_powershell_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_defender_multiline_affirmative_literals(self):
        cases = []
        for newline in ("\n", "\r\n"):
            for value, expected in (
                ("$true", DEFENDER), ("[bool]" + newline + "1", DEFENDER),
                ("$false", None), ("[bool]" + newline + "0", None),
                ("$true -and $false", None), ("10", None),
            ):
                text = "Set-MpPreference -DisableRealtimeMonitoring (" + newline + value + newline + ")"
                cases.append(("powershell", 4104, text, expected))
            cases.append(("powershell", 4104, "Set-MpPreference -Force" + newline +
                          "-DisableRealtimeMonitoring $true", None))
        self.assert_evtx_matches(cases)
        self.assert_powershell_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_defender_quoted_invocation_and_preceding_arguments(self):
        cases = []
        for prefix in (
            '& "Set-MpPreference"', "& 'Set-MpPreference'",
            r'Set-MpPreference -ExclusionProcess "C:\Windows\Example.exe"',
            r"Set-MpPreference -ExclusionProcess 'C:\Program Files\Example.exe'",
            r'Set-MpPreference -ExclusionProcess C:\Windows\Example.exe',
            r'Set-MpPreference -ExclusionProcess:"C:\Program Files\Example.exe"',
        ):
            for value, expected in (("$true", DEFENDER), ("$false", None), ("10", None)):
                cases.append(("powershell", 4104, prefix + " -DisableRealtimeMonitoring " + value, expected))
        for prefix in ('Write-Output "Set-MpPreference"', 'Set-MpPreference -Force; Write-Output',
                       'Set-MpPreference -Force #', 'Set-MpPreference -Force | Write-Output'):
            cases.append(("powershell", 4104, prefix + " -DisableRealtimeMonitoring $true", None))
        self.assert_evtx_matches(cases)
        self.assert_powershell_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_defender_drive_argument_stops_at_the_next_statement(self):
        cases = []
        for path in (r"C:\Windows\Example.exe", r"C:\reports\notes\Example.exe"):
            prefix = "Set-MpPreference -ExclusionProcess " + path
            for switch in ("-DisableRealtimeMonitoring $true", r"-ExclusionPath C:\Example"):
                for separator, expected in ((" ", DEFENDER), ("\t", DEFENDER),
                                            ("\n ", None), ("\r\n ", None), ("\r ", None)):
                    cases.append(("powershell", 4104, prefix + separator + switch, expected))
        self.assert_evtx_matches(cases)
        self.assert_powershell_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_defender_continuations_require_a_backtick(self):
        cases = []
        for newline in ("\n", "\r\n"):
            for join, continued in (("`" + newline, True), (newline, False), ("` " + newline, False)):
                for value, affirmative in (("$true", True), ("$false", False)):
                    expected = DEFENDER if continued and affirmative else None
                    for text in (
                        f"Set-MpPreference {join}  -DisableRealtimeMonitoring {value}",
                        f"Set-MpPreference -DisableRealtimeMonitoring {join}  {value}",
                    ):
                        cases.append(("powershell", 4104, text, expected))
                cases.append(("powershell", 4104, f"Add-MpPreference -ExclusionPath {join}  C:\\Lab",
                              DEFENDER if continued else None))
        self.assert_evtx_matches(cases)
        # Real PSReadLine history can be split at physical line breaks.
        # This exercises only text available together in a single record.
        self.assert_powershell_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_defender_previous_paths_do_not_join_statements(self):
        cases = []
        for path in (r"\\server\dir\example.exe", r"$env:SystemRoot\example.exe",
                     r".\example.exe", r"..\example.exe", r"\SystemRoot\example.exe",
                     r"\reports\notes\example.exe", r"C:\Windows\test.exe"):
            prefix = "Set-MpPreference -ExclusionProcess " + path
            for gap in (" ", "\t", "\n ", "\r\n ", "; ", "& ", " | ", " # "):
                for tail, expected in (("-DisableRealtimeMonitoring $true", DEFENDER),
                                       ("-DisableRealtimeMonitoring $false", None),
                                       (r"-ExclusionPath C:\Lab", DEFENDER)):
                    cases.append(("powershell", 4104, prefix + gap + tail,
                                  expected if gap in (" ", "\t") else None))
        self.assert_evtx_matches(cases)
        self.assert_powershell_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_defender_boolean_followed_by_serialized_break_is_not_a_path(self):
        first = "Set-MpPreference -DisableRealtimeMonitoring $true"
        second = "Set-MpPreference -DisableBlockAtFirstSeen $true"
        cases = [("powershell", 4104, first + gap + second, DEFENDER)
                 for gap in ("\r\n", "\n  ")]
        expected = [
            ['"' + first + r"\r", r"\n" + second + '"'],
            ['"' + first + r"\n", " " + second + '"'],
        ]
        for row in self.assert_evtx_matches(cases):
            self.assertEqual(row["Detection"]["HitString"], expected[int(row["OSPath"])])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_defender_empty_path_does_not_consume_another_statement(self):
        cases = []
        for command in ("Add-MpPreference", "Set-MpPreference -Force"):
            prefix = command + " -ExclusionPath "
            for sep in ("\n", "\r\n", "\r"):
                for statement in ("Write-Output test", "return", "  Write-Output test"):
                    cases.append(("powershell", 4104, prefix + sep + statement, None))
            for arg in ("@()", "@( )", "@(\t)", "@( \t\t )", "${null}", '"$null"', '"${null}"', '" $Null "', "($null)"):
                cases.append(("powershell", 4104, prefix + arg, None))
            for arg in (r"\notes", r"\reports", r"\temp", "${nulls}", '"$folder"', '"$nulls"',
                        r'"${env:TEMP}\file"', "'$null'", r"@('C:\Lab')"):
                cases.append(("powershell", 4104, prefix + arg, DEFENDER))
        self.assert_evtx_matches(cases)
        self.assert_powershell_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_defender_exclusion_requires_a_value(self):
        cases = []
        for command in ("Set-MpPreference -Force", "Add-MpPreference"):
            for arg in ("", " ", "  ", "\t", ":", ": ", ' ""', " ''", ' "  "', " $null",
                        ' "\t"', " '\t'", " ' \t\t '", " ($null)", " -Force", " -Confirm:$false",
                        " # comment", " & other", " ; Write-Output test"):
                cases.append(("powershell", 4104, command + " -ExclusionPath" + arg, None))
            for arg in (r' C:\Example', r':"C:\Test Folder"', r" 'C:\Test Folder'",
                        r' \\server\share', " $Folder", r' $env:TEMP\Example', r' ${env:TEMP}\Example',
                        r' .\Example', r' \temp\Example', r' \reports', r' \users', r' \notes', " ($Folder)",
                        r' $(Join-Path $HOME Example)'):
                cases.append(("powershell", 4104, command + " -ExclusionPath" + arg, DEFENDER))
        self.assert_evtx_matches(cases)
        self.assert_powershell_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_defender_exclusion_hit_includes_quoted_path(self):
        path = r'C:\Test Folder\Example'
        text = f'Add-MpPreference -ExclusionPath "{path}"'
        cases = [("powershell", 4104, text, DEFENDER)]
        evtx, = self.assert_evtx_matches(cases)
        history, autosave = self.assert_powershell_matches(cases)
        for row in (history[0], autosave[0]):
            self.assertEqual(row["Detection"]["HitString"], [text])
        hit, = evtx["Detection"]["HitString"]
        self.assertIn(json.dumps(text)[1:-1], hit)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_exclusion_arrays_and_parentheses_require_a_real_path(self):
        cases = []
        for cmdlet in ("Add-MpPreference", "Set-MpPreference -Force"):
            prefix = cmdlet + " -ExclusionPath "
            for gap in ("", "\n  ", "\r\n  "):
                for wrap in ("(", "@("):
                    for arg, expected in (
                        (r'"C:\Users\User Name\test"', DEFENDER),
                        (r'"\\server\docs"', DEFENDER),
                        (r'"$env:TEMP\example"', DEFENDER),
                        ("$null", None), ('""', None), ("''", None), ('" ",""', None),
                    ):
                        text = prefix + wrap + gap + arg + gap + ")"
                        cases.append(("powershell", 4104, text, expected))
            for arg in ('"$($null)"', '"$( $null )"', '2> $null', '> $null'):
                cases.append(("powershell", 4104, prefix + arg, None))
            for arg in (r'@("", "C:\Lab")', r'@($null, "C:\Lab")', r'2Reports', r'2024\test'):
                cases.append(("powershell", 4104, prefix + arg, DEFENDER))
        self.assert_evtx_matches(cases)
        self.assert_powershell_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_defender_quoted_lists_and_boolean_literals(self):
        cases = []
        for prior in ("", r'-ExclusionProcess "C:\Lab\One.exe","C:\Lab\Two.exe" ',
                      r'-ExclusionProcess @("C:\Lab\One.exe", "C:\Lab\Two.exe") ',
                      "-ExclusionExtension '.abc','.xyz' "):
            prefix = "Set-MpPreference " + prior + "-DisableRealtimeMonitoring "
            for value, expected in (
                ("$true", DEFENDER), ("${true}", DEFENDER), ("(${true})", DEFENDER),
                ("([bool]${true})", DEFENDER), ("([System.Boolean]1)", DEFENDER),
                ("([System.Boolean]$true)", DEFENDER), ("$false", None),
                ("${false}", None), ("(${false})", None), ("([System.Boolean]0)", None),
                ("([System.Boolean]$false)", None),
            ):
                cases.append(("powershell", 4104, prefix + value, expected))
        self.assert_evtx_matches(cases)
        self.assert_powershell_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_version_continuations_require_a_backtick(self):
        cases = []
        for newline in ("\n", "\r\n"):
            for join in ("`", "", "` ", "# comment"):
                gap = " " + join + newline + "  "
                for value in ("2.0", "5"):
                    expected = VERSION if join == "`" and value == "2.0" else None
                    for text in ("powershell.exe" + gap + "-Version " + value,
                                 "powershell.exe -NoProfile" + gap + "-Version " + value,
                                 "powershell.exe -Version" + gap + value):
                        cases.append(("powershell", 4104, text, expected))
        self.assert_evtx_matches(cases)
        self.assert_powershell_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_version_after_input_and_output_format_options(self):
        cases = []
        options = ["IF", "OF"]
        for name, minimum in (("InputFormat", 3), ("OutputFormat", 1)):
            options.extend(name[:length] for length in range(minimum, len(name) + 1))
        for option in options:
            prefix = "powershell.exe -" + option
            for arguments, expected in (
                (" Text -Version 2", VERSION), (' "XML" -Ver 2.0', VERSION),
                (" 'Text' -V 2", VERSION), (" Text -Version 5", None),
                (" XML -Version 2.1", None), (" -Version 2", None),
                (" Text -File app.ps1 -Version 2", None),
                (" XML -Command 'other.exe -Version 2'", None),
            ):
                cases.append(("powershell", 4104, prefix + arguments, expected))
        for invalid in ("In Text", "I Text", "InpuX XML", "IFT Text", "OFf Text",
                        "OutputFormats Text", "Out invalid", "IF false", "O Text -No"):
            cases.append(("powershell", 4104, f"powershell -{invalid} -Version 2", None))
        text = "powershell -iF Xml -Out 'Text' -Version 2"
        cases.extend([("powershell", 4103, text, VERSION),
                      ("powershell", 4103, text + " Microsoft Azure AD Sync", None)])
        self.assert_evtx_matches(cases)
        self.assert_powershell_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_version_after_abbreviated_host_options(self):
        cases = []
        # Only complete prefixes of these host options may precede the version.
        for option, minimum in (("NoLogo", 3), ("NonInteractive", 4), ("NoProfile", 3)):
            for length in range(minimum, len(option) + 1):
                prefix = "powershell -" + option[:length]
                # The existing keyword rule independently detects the short -NoP form.
                other = ("win_powershell_suspicious_keywords",) if prefix.endswith("-NoP") else ()
                cases.append(("powershell", 4104, prefix + " -version 2", (*other, VERSION)))
                cases.append(("powershell", 4104, prefix + " -version 2.1", other))
        cases.extend([
            ("powershell", 4103, 'powershell.exe -NoProf -NonI -NoL -Ver "2.0"', VERSION),
            ("powershell", 4104, "powershell -NoProf -File test.ps1 -Version 2", None),
            ("powershell", 4104, "powershell -NoL -Command 'other.exe -Version 2'", None),
            ("powershell", 4104, "powershell -NonI -Version 20", None),
            ("powershell", 4104, "powershell -NoLogin -Version 2", None),
            ("powershell", 4104, "powershell -NoProfiles -Version 2", None),
            ("powershell", 4104, "powershell -NonInteger -Version 2", None),
            ("powershell", 4104, "powershell -No -Version 2", None),
            ("powershell", 4104, "powershell -NoL -Version 2 Microsoft Azure AD Sync", None),
        ])
        self.assert_evtx_matches(cases)
        self.assert_powershell_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_version_with_noexit_windowstyle_and_executionpolicy_prefixes(self):
        cases = []
        for option, minimum, arg in (("NoExit", 3, ""), ("WindowStyle", 1, " Normal"),
                                     ("ExecutionPolicy", 2, " RemoteSigned")):
            for n in range(minimum, len(option) + 1):
                host = "powershell.exe -" + option[:n] + arg
                for requested, expected in (("2", VERSION), ("2.0", VERSION),
                                            ("2.1", None), ("20", None), ("5", None)):
                    cases.append(("powershell", 4104, host + " -Version " + requested, expected))
        for option in ("-No", "-NoExiting", "-Windowed Normal", "-Win", "-Exec", "-ExecPolicy AllSigned",
                       "-E RemoteSigned", "-Win Normal -File demo.ps1", "-Exec RemoteSigned -Command other",
                       "-NoE -File sample.ps1", "-Win -NoE"):
            cases.append(("powershell", 4104, "powershell " + option + " -Version 2", None))
        combo = 'powershell -NoEx -Win "Normal" -Exec RemoteSigned -Ver 2'
        cases.extend([("powershell", 4104, combo, VERSION),
                      ("powershell", 4104, combo + " Microsoft Azure AD Sync", None)])
        self.assert_evtx_matches(cases)
        self.assert_powershell_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_adjacent_commands_share_a_semicolon_without_losing_hits(self):
        pairs = [
            ("security", 4688, RECOVERY, "bcdedit /set {default} recoveryenabled no",
             "bcdedit /set {current} bootstatuspolicy IgnoreAllFailures"),
            ("powershell", 4104, DEFENDER, "Set-MpPreference -DisableRealtimeMonitoring $true",
             "Set-MpPreference -DisableScriptScanning 1"),
            ("powershell", 4104, VERSION, "powershell -Version 2", "powershell.exe -Ver 2.0"),
        ]
        cases = []
        wanted = []
        for source, code, rule, first, second in pairs:
            for sep in (";", "; ", ";;"):
                text = first + sep + second
                cases.append((source, code, text, rule))
                wanted.append([first + ";", sep[-1] + second])
            # The two identical interior matches share both boundaries.
            cases.append((source, code, ";".join((first, second, second, first)), rule))
            wanted.append([first + ";", ";" + second + ";", ";" + first])
        evtx = self.assert_evtx_matches(cases)
        for row in evtx:
            hits = row["Detection"]["HitString"]
            expected = wanted[int(row["OSPath"])]
            self.assertEqual(hits, ['"' + expected[0], *expected[1:-1], expected[-1] + '"'])
        ps = [(case, hits) for case, hits in zip(cases, wanted) if case[0] == "powershell"]
        history, autosave = self.assert_powershell_matches([case for case, _ in ps])
        for row in history:
            self.assertEqual(row["Detection"]["HitString"], ps[row["LineNum"]][1])
        for row in autosave:
            index = int(Path(row["FileInfo"]["OSPath"]).stem)
            self.assertEqual(row["Detection"]["HitString"], ps[index][1])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_adjacent_commands_keep_original_shared_boundaries(self):
        pairs = [
            ("security", 4688, RECOVERY, "bcdedit /set {default} recoveryenabled no",
             "bcdedit /set {current} bootstatuspolicy IgnoreAllFailures"),
            ("powershell", 4104, DEFENDER, "Set-MpPreference -DisableRealtimeMonitoring $true",
             "Set-MpPreference -DisableScriptScanning 1"),
            ("powershell", 4104, VERSION, "powershell -Version 2", "powershell.exe -Ver 2.0"),
        ]
        cases, serialized, raw = [], [], []
        for source, code, rule, first, second in pairs:
            for sep in ("|", "\n", "\r\n", "\r", "&"):
                if sep == "&" and rule != RECOVERY:
                    continue  # The PowerShell rules don't accept serialized ampersands.
                cases.append((source, code, first + sep + second, rule))
                # A serialized recovery separator consumes the preceding
                # character to distinguish a backslash inside a filename.
                encoded = json.dumps(sep)[1:-1].replace("&", r"\u0026")
                left = r"\r" if sep == "\r\n" else encoded
                right = r"\n" if sep == "\r\n" else encoded
                if rule == RECOVERY and encoded.startswith("\\"):
                    right = first[-1] + encoded
                serialized.append(['"' + first + left, right + second + '"'])
                if source == "powershell":
                    raw.append([first + sep[0], sep[-1] + second])

        for row in self.assert_evtx_matches(cases):
            self.assertEqual(row["Detection"]["HitString"], serialized[int(row["OSPath"])])
        history, autosave = self.assert_powershell_matches([c for c in cases if c[0] == "powershell"])
        for row in history + autosave:
            index = row["LineNum"] if "LineNum" in row else int(Path(row["FileInfo"]["OSPath"]).stem)
            self.assertEqual(row["Detection"]["HitString"], raw[index])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_mixed_boundaries_preserve_order_and_skip_lookalike_commands(self):
        first = "Set-MpPreference -DisableRealtimeMonitoring $true"
        second = "Set-MpPreference -DisableScriptScanning 1"
        text = first + "|" + second + "|" + second + "|other" + first + ";" + first + "\n" + second
        cases = [("powershell", 4104, text, DEFENDER)]
        evtx, = self.assert_evtx_matches(cases)
        self.assertEqual(evtx["Detection"]["HitString"], [
            '"' + first + "|", "|" + second + "|", ";" + first + r"\n", r"\n" + second + '"'])
        history, autosave = self.assert_powershell_matches(cases)
        for row in history + autosave:
            self.assertEqual(row["Detection"]["HitString"], [
                first + "|", "|" + second + "|", ";" + first + "\n", "\n" + second])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_shared_boundary_never_hides_a_previously_visible_binding(self):
        # The quoted value contains a complete binding. The original scan
        # sees that binding, while the overlapping scan sees the path.
        first = "Set-MpPreference -DisableScriptScanning 1"
        binding = 'ParameterBinding(Set-MpPreference): name="DisableRealtimeMonitoring"; value="True"'
        path = "Add-MpPreference -ExclusionPath 'C:\\Lab;" + binding + "'"
        cases = [("powershell", 4104, first + "|" + path, DEFENDER)]
        evtx, = self.assert_evtx_matches(cases)
        self.assertEqual(evtx["Detection"]["HitString"], [
            '"' + first + "|", "|" + json.dumps(path)[1:-1], json.dumps(binding)[1:-1]])
        history, autosave = self.assert_powershell_matches(cases)
        for row in history + autosave:
            self.assertEqual(row["Detection"]["HitString"], [first + "|", "|" + path, binding])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_parameter_binding_keeps_literal_semicolon_next_to_commands(self):
        binding = 'ParameterBinding(Set-MpPreference): name="DisableRealtimeMonitoring"; value="True"'
        first = "Set-MpPreference -DisableScriptScanning 1"
        second = "Set-MpPreference -DisableRealtimeMonitoring $true"
        cases = [
            ("powershell", 4103, binding, DEFENDER),
            ("powershell", 4103, binding + "\n" + first + ";" + second, DEFENDER),
            ("powershell", 4103, binding.replace("; ", ";"), DEFENDER),
            ("powershell", 4103, binding.replace("; ", ";; "), None),
        ]
        evtx = self.assert_evtx_matches(cases)
        for row in evtx:
            i = int(row["OSPath"])
            hits = row["Detection"]["HitString"]
            self.assertEqual(len(hits), 3 if i == 1 else 1)
            self.assertEqual(hits[0], json.dumps(cases[i][2].splitlines()[0])[1:-1])
        history, autosave = self.assert_powershell_matches(cases)
        for row in history + autosave:
            i = row["LineNum"] if "LineNum" in row else int(Path(row["FileInfo"]["OSPath"]).stem)
            expected = [cases[i][2].splitlines()[0]]
            if i == 1:
                expected.extend(["\n" + first + ";", ";" + second])
            self.assertEqual(row["Detection"]["HitString"], expected)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_semicolons_inside_quoted_path_are_preserved(self):
        text = r'Add-MpPreference -ExclusionPath "C:\one;two;;three"'
        cases = [("powershell", 4104, text, DEFENDER)]
        evtx, = self.assert_evtx_matches(cases)
        self.assertIn(json.dumps(text)[1:-1], evtx["Detection"]["HitString"][0])
        history, autosave = self.assert_powershell_matches(cases)
        for row in (history[0], autosave[0]):
            self.assertEqual(row["Detection"]["HitString"], [text])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_recovery_argument_quotes_and_script_blocks(self):
        # Raw command lines and the escaped quotes in formatted 4688 data.
        cases = []
        for command, expected in (
            ("vssadmin delete shadows /all", RECOVERY),
            ("vssadmin.exe resize shadowstorage /for=C:", RECOVERY),
            ("bcdedit /set {default} recoveryenabled no", RECOVERY),
            ("bcdedit.exe /set {current} bootstatuspolicy IgnoreAllFailures", RECOVERY),
            ("vssadmin list shadows", None),
            ("vssadmin delete shadowsuffix", None),
            ("vssadmin resize other", None),
            ("bcdedit /enum", None),
            ("bcdedit /set {default} recoveryenabled yes", None),
            ("bcdedit /set {current} bootstatuspolicy DisplayAllFailures", None),
            ("otherbcdedit /set {default} recoveryenabled no", None),
        ):
            exe, *args = command.split()
            quoted = " ".join([exe, *(f'"{arg}"' for arg in args)])
            for text in (quoted, "{" + command + "}"):
                self.assertEqual(bool(re.search(self.rules[RECOVERY]["rule"], text, re.I)),
                                 bool(expected), text)
                cases.append(("security", 4688, text, expected))
        self.assert_evtx_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_recovery_after_serialized_whitespace(self):
        # EventData escapes control characters. Keep actual path separators
        # before a lookalike basename distinct from those escapes.
        cases = []
        for space in ("\t", "\n", "\r\n", "\r", " "):
            for command, expected in (
                ("vssadmin delete shadows /all", RECOVERY),
                ("bcdedit /set {default} recoveryenabled no", RECOVERY),
                ("vssadmin list shadows", None),
                ("bcdedit /set {default} recoveryenabled yes", None),
                ("othervssadmin delete shadows /all", None),
            ):
                text = 'powershell -Command "if ($result) {' + space + command + space + '}"'
                cases.append(("security", 4688, text, expected))
        cases.extend([
            ("security", 4688, r"C:\Tools\tvssadmin.exe delete shadows /all", None),
            ("security", 4688, r"C:\Tools\nbcdedit.exe /set {default} recoveryenabled no", None),
        ])
        self.assert_evtx_matches(cases)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_shipped_grouped_commands_keep_argument_checks(self):
        # An opening parenthesis can immediately precede the executable or cmdlet.
        cases = [
            ("security", 4688, "(vssadmin.exe resize shadowstorage /for=C:)", RECOVERY),
            ("security", 4688, "cmd /c (bcdedit /set {default} recoveryenabled no)", RECOVERY),
            ("security", 4688, "(vssadmin.exe list shadows)", None),
            ("security", 4688, "(bcdedit /set {default} recoveryenabled yes)", None),
            ("powershell", 4104, "(Set-MpPreference -DisableRealtimeMonitoring $true)", DEFENDER),
            ("powershell", 4104, r"(Add-MpPreference -ExclusionPath C:\Lab)", DEFENDER),
            ("powershell", 4104, "(Set-MpPreference -DisableRealtimeMonitoring $false)", None),
            ("powershell", 4104, r"(Remove-MpPreference -ExclusionPath C:\Lab)", None),
            ("powershell", 4104, "$(powershell.exe -Version 2.0)", VERSION),
            ("powershell", 4103, "$result = (powershell -v 2)", VERSION),
            ("powershell", 4104, "$(powershell.exe -Version 5.1)", None),
            ("powershell", 4103, "$result = (other.exe -v 2)", None),
        ]
        with self.subTest(source="EVTX"):
            self.assert_evtx_matches(cases)
        self.assert_powershell_matches(cases)

    @staticmethod
    def expected_hits(indexed):
        return [(index, rule_id) for index, expected in indexed if expected
                for rule_id in (expected if isinstance(expected, tuple) else (expected,))]

    def assert_evtx_matches(self, cases):
        # Supply synthetic Windows rows. Match against EvtxHunter's formatted fields.
        events = [
            dict(Log=LOG_FILES[log], EventID=code, EventTime=1, Computer="fixture", Channel=log,
                 EventData={"CommandLine" if code in (1, 4688) else "ScriptBlockText": text}, UserData=None,
                 Message=None, Username="fixture", UserSID="fixture", OSPath=str(i))
            for i, (log, code, text, _) in enumerate(cases)
        ]
        rows = collect_evtx(self.shipped("Evtx"), evtx_hunter(events))
        self.assertCountEqual(
            [(int(r["OSPath"]), r["Detection"]["ID"]) for r in rows],
            self.expected_hits((i, expected) for i, (_, _, _, expected) in enumerate(cases)))
        for row in rows:
            detection = row["Detection"]
            rule = self.rules[detection["ID"]]
            self.assertEqual(detection["Name"], rule["name"])
            self.assertEqual(detection["Regex"], rule["rule"])
            self.assertEqual(detection["EventId"], rule["eventid"])
            self.assertEqual(detection["IgnoreRegex"], rule["ignore"])
            self.assertNotIn("Ignore", detection)
        return rows

    @staticmethod
    def set_rules(artifact, rules):
        data = io.StringIO()
        writer = csv.DictWriter(data, fieldnames=["eventlog", "id", "name", "eventid", "rule", "ignore"])
        writer.writeheader()
        writer.writerows(rules)
        next(p for p in artifact["parameters"] if p["name"] == "IOCs")["default"] = data.getvalue()

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_each_log_is_read_once_with_every_rule_that_applies(self):
        process = "{Security,Sysmon}"
        clear, proxy = "{Security.evtx,System.evtx}", "{Powershell,Security,Sysmon}"
        logs = {
            "Security.evtx": {process, clear, proxy},
            "Archive-Security-2026-01-01-00-00-00-000.evtx": {process, proxy},
            "Microsoft-Windows-Security-Mitigations%4KernelMode.evtx": {process, proxy},
            "SYSTEM.EVTX": {"system.evtx", clear},
            "Windows PowerShell.evtx": {"powershell", proxy},
            LOG_FILES["powershell"]: {"powershell", proxy},
            LOG_FILES["sysmon"]: {process, proxy},
            LOG_FILES["defender"]: {"defender"},
            LOG_FILES["bits"]: {"bits"},
            # Characters with a meaning in globs, regexes or variable names.
            "Vendor [x64] (1)+$1%4Custom%.evtx": {"custom"},
            "Application.evtx": set(),
        }
        # Give every rule the same inert positive. Every read of a file gets
        # its own path and every call its own computer name.
        source = evtx_hunter([])
        source["sources"][0]["query"] = """
            LET Call <= uuid()
            LET Files = SELECT Name FROM glob(globs=expand(path=EvtxGlob), accessor='auto')
                WHERE OSPath =~ PathRegex
            SELECT uuid() AS OSPath, Name AS Channel, 42 AS EventID, 1 AS EventTime,
                   Call AS Computer, 'test' AS UserSID, 'test' AS Username,
                   Null AS EventData, Null AS UserData, 'test marker' AS Message
            FROM Files
            WHERE '42' =~ IdRegex
        """
        artifact = self.shipped("Evtx")
        rules = [dict(row, eventid="^42$", rule="marker", ignore="") for row in self.rows]
        rules.append(dict(rules[0], eventlog="custom", id="example", name="Example, edited"))
        self.set_rules(artifact, rules)
        rows = collect_evtx(artifact, source, live=logs)
        self.assertCountEqual(
            [(r["Channel"], r["Detection"]["ID"], r["Detection"]["Name"]) for r in rows],
            [(name, rule["id"], rule["name"]) for name, patterns in logs.items()
             for rule in rules if rule["eventlog"] in patterns])
        reads = {(r["Channel"], r["OSPath"]) for r in rows}
        self.assertEqual(len(reads), sum(1 for patterns in logs.values() if patterns))
        # Logs with the same patterns share a call.
        self.assertEqual(len({r["Computer"] for r in rows}),
                         len({frozenset(patterns) for patterns in logs.values() if patterns}))

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_a_log_that_only_exists_in_a_shadow_copy_is_found(self):
        artifact = self.shipped("Evtx")
        query_text = artifact["sources"][0]["query"]
        # The first use of the accessor fixes the age limit for the whole query.
        self.assertLess(query_text.index("LET VSS_MAX_AGE_DAYS <= VSSAnalysisAge"),
                        query_text.index("FROM glob("))
        cases = [("security", 4688, "nltest"), ("powershell", 4104, "Invoke-WebRequest")]
        source = evtx_hunter([
            dict(Log=LOG_FILES[log], EventID=code, EventTime=1, Computer="fixture", Channel=log,
                 EventData=None, UserData=None, Message=text, Username="fixture",
                 UserSID="fixture", OSPath=log) for log, code, text in cases])
        for age, expected in (("0", ["security"]), ("7", ["security", "powershell"])):
            with self.subTest(age=age):
                rows = collect_evtx(artifact, source, args={"VSSAnalysisAge": age},
                                    live=[LOG_FILES["security"]],
                                    shadow=[LOG_FILES["security"], LOG_FILES["powershell"]])
                self.assertCountEqual([r["OSPath"] for r in rows], expected)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_custom_table_above_stored_row_limit_still_matches(self):
        artifact = self.shipped("Evtx")
        rules = [dict(eventlog="security", id=f"win_{i}", name=f"Rule {i}", eventid="^4688$",
                      rule=f"^unused{i}$", ignore="") for i in range(1100)]
        rules[-1]["rule"] = "nltest"
        self.set_rules(artifact, rules)
        source = evtx_hunter([dict(
            Log=LOG_FILES["security"], EventID=4688, EventTime=1, Computer="fixture",
            Channel="Security", EventData=None, UserData=None, Message="nltest",
            Username="fixture", UserSID="fixture", OSPath="hit")])
        rows = collect_evtx(artifact, source)
        self.assertEqual([(r["OSPath"], r["Detection"]["ID"]) for r in rows], [("hit", "win_1099")])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_detection_regex_filters_edited_rule_ids_before_scanning(self):
        artifact = self.shipped("Evtx")
        table = next(p for p in artifact["parameters"] if p["name"] == "IOCs")
        # The System rule's display name is a decoy for an ID-only selection.
        table["default"] = (
            "eventlog,id,name,eventid,rule,ignore\n"
            "security,win_test,First,^42$,alpha,\n"
            "security,win_test_two,Second,^(42|43)$,beta,\n"
            "system,win_other,win_test,^42$,gamma,\n")
        for pattern, allowed, ids in (
            ("", "security|system", ["win_test", "win_test_two", "win_other"]),
            ("^WIN_TEST$", "security", ["win_test"]),
            ("^win_test", "security", ["win_test", "win_test_two"]),
            ("^missing$", "^$", []),
        ):
            with self.subTest(pattern=pattern):
                # Fail on a disallowed scan even if downstream filtering would
                # discard every row. Echo the event ID filter for inspection.
                source = evtx_hunter([])
                source["sources"][0]["query"] = f"""
                    SELECT PathRegex AS Channel, IdRegex AS Computer, 'test' AS OSPath,
                           1 AS EventTime, 42 AS EventID, 'test' AS UserSID, 'test' AS Username,
                           Null AS EventData, Null AS UserData, 'alpha beta gamma' AS Message
                    FROM scope()
                    WHERE PathRegex =~ '{allowed}' OR log(level='ERROR', message='Unexpected EVTX scan')
                """
                rows = collect_evtx(artifact, source, args={"DetectionRegex": pattern})
                self.assertCountEqual([row["Detection"]["ID"] for row in rows], ids)
                if ids == ["win_test"]:
                    self.assertEqual(rows[0]["Computer"], "^42$")

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_shipped_powershell_history_and_autosave(self):
        self.assert_powershell_matches(CASES)

    def assert_powershell_matches(self, cases):
        lines = [(i, text, expected) for i, (log, _, text, expected) in enumerate(cases)
                 if log == "powershell"]
        expected_hits = self.expected_hits((i, expected) for i, _, expected in lines)
        stat = dict(OSPath="fixture", Size=123, Mtime=1, Ctime=2, Btime=3)
        source = stub("Windows.System.Powershell.PSReadline", ["SearchStrings"], [
            dict(LineNum=i, Line=text, Username="fixture", Stat=stat) for i, text, _ in lines
        ])
        source["sources"][0]["query"] += " WHERE Line =~ SearchStrings"
        history = collect(self.shipped("PSReadline"), source)
        with self.subTest(source="PSReadLine"):
            self.assertCountEqual([(r["LineNum"], r["Detection"]["ID"]) for r in history], expected_hits)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for i, text, _ in lines:
                (root / f"{i}.txt").write_text(text, encoding="utf-8")
            autosave = collect(self.shipped("ISEAutoSave"), args={"AutoSaveFiles": root / "*.txt"})
        with self.subTest(source="ISEAutoSave"):
            self.assertCountEqual(
                [(int(Path(r["FileInfo"]["OSPath"]).stem), r["Detection"]["ID"]) for r in autosave],
                expected_hits)
        return history, autosave

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_service_image_on_an_administrative_share(self):
        rule_id = "win_sus_service"
        self.assert_evtx_matches([
            ("system", 7045, r"\\192.0.2.10\ADMIN$\a1b2c3d.exe", rule_id),
            ("system", 7045, r"\\127.0.0.1\C$\Windows\Temp\tool.exe", rule_id),
            ("system", 7045, r"\\host.example\d$\tool.exe", rule_id),
            # Managed service accounts also end in a dollar sign.
            ("system", 7045, r"C:\Program Files\Vendor\agent.exe EXAMPLE\gmsaSvc$", None),
            ("system", 7045, r"C:\Windows\System32\drivers\admin.sys", None),
            ("system", 7036, r"\\192.0.2.10\ADMIN$\a1b2c3d.exe", None),
        ])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_scanner_executable_names(self):
        rule_id = "win_enumeration_execution"
        self.assert_evtx_matches([
            ("security", 4688, "fscan.exe -h 192.0.2.0/24", rule_id),
            ("security", 4688, r"C:\Temp\fscan32.exe -h 192.0.2.0/24", rule_id),
            ("security", 4688, "fscan64.exe -h 192.0.2.0/24", rule_id),
            ("security", 4688, "fscan_2.2.2_windows_x64.exe -h 192.0.2.0/24", rule_id),
            ("security", 4688, "fscanner.exe", None),
            ("security", 4688, r"C:\Temp\masscan.exe -p445 192.0.2.0/24", rule_id),
            ("security", 4688, "massscan.exe -p445 192.0.2.0/24", rule_id),
            ("security", 4688, "Massscan_GUI.exe", rule_id),
            ("security", 4688, "mass_scan.exe", None),
            ("security", 4688, "masscanXexe", None),
        ])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_process_rules_read_security_and_sysmon_events(self):
        commands = {
            "win_domain_trust_discovery_execution": "nltest /domain_trusts",
            "win_enumeration_execution": "nmap.exe -p445 192.0.2.0/24",
            "win_exfiltration_programs": "rclone copy C:\\Fixture remote:fixture",
            "win_ntdsutil_execution": "ntdsutil.exe ac i ntds",
            RECOVERY: "vssadmin delete shadows /all",
        }
        self.assert_evtx_matches(
            [(log, code, text, rule_id) for rule_id, text in commands.items()
             for log, code in (("security", 4688), ("sysmon", 1))]
            # Connections, process ends and new files name the program as well.
            + [("sysmon", code, text, None) for text in commands.values() for code in (3, 5, 11)])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_sysmon_names_a_renamed_program(self):
        event = dict(Log=LOG_FILES["sysmon"], EventID=1, EventTime=1, Computer="fixture",
                     Channel="Sysmon", UserData=None, Message=None, Username="fixture",
                     UserSID="fixture", OSPath="hit",
                     EventData={"Image": r"C:\Fixture\update.exe", "OriginalFileName": "rclone.exe",
                                "CommandLine": "update.exe copy data remote:data"})
        rows = collect_evtx(self.shipped("Evtx"), evtx_hunter([event]))
        self.assertEqual([(r["Detection"]["ID"], r["Detection"]["HitString"]) for r in rows],
                         [("win_exfiltration_programs", ["rclone"])])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_defender_detections_name_the_threat(self):
        threat = {"Product Name": "Microsoft Defender Antivirus", "Threat ID": "2147519003",
                  "Threat Name": "Virus:DOS/EICAR_Test_File", "Severity Name": "Severe"}
        settings = {"Product Name": "Microsoft Defender Antivirus"}
        cases = [(code, threat) for code in (1116, 1117, 1118, 1119)]
        cases += [(1116, dict(threat, **{"Threat Name": ""})), (5001, settings),
                  (1116, settings), (1150, threat), (2000, settings), (11160, threat)]
        events = [dict(Log=LOG_FILES["defender"], EventID=code, EventTime=1, Computer="fixture",
                       Channel="Defender", EventData=data, UserData=None, Message=None,
                       Username="fixture", UserSID="fixture", OSPath=str(i))
                  for i, (code, data) in enumerate(cases)]
        rows = collect_evtx(self.shipped("Evtx"), evtx_hunter(events))
        rule_id, name = "win_defender_detection", '"Threat Name":"Virus:DOS/EICAR_Test_File"'
        self.assertCountEqual(
            [(int(r["OSPath"]), r["Detection"]["ID"], r["Detection"]["HitString"]) for r in rows],
            [(i, rule_id, [name]) for i in range(4)]
            + [(4, rule_id, ['"Threat Name":""']), (5, "win_disable_defender", [])])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_proxy_chain_in_events_that_record_a_command(self):
        rule_id = "win_proxy_hunter"
        text = "ssh.exe -L 192.0.2.1:8080:192.0.2.2:443 user@host.example"
        commands = {"security": (4688, 4697, 4698, 4702), "sysmon": (1,),
                    "powershell": (200, 400, 403, 600, 800, 4100, 4103, 4104)}
        # Logons, connections, registry values and DNS queries hold no command.
        others = {"security": (4624, 5156, 46880), "sysmon": (3, 13, 22), "powershell": (4105,)}
        self.assert_evtx_matches(
            [(log, code, text, rule_id) for log, codes in commands.items() for code in codes]
            + [(log, code, text, None) for log, codes in others.items() for code in codes])

    def test_event_log_clear_covers_security_and_system_logs(self):
        rule = self.rules["win_eventlog_clear"]
        self.assertEqual(
            rule["eventlog"],
            "{Security.evtx,System.evtx}")
        self.assertEqual(rule["eventid"], "^(104|1102)$")

    def test_tcp_socket_rule_id_is_stable(self):
        self.assertIn("win_powershell_tcpsocket", self.rules)
        self.assertNotIn("win_powershell_tcpsocket^(4103|4104)$", self.rules)

    def test_broad_syswow64_rule_is_retired(self):
        self.assertNotIn("win_syswow64_binaries", self.rules)

    def test_broad_vhdmp_motw_rule_is_retired(self):
        self.assertNotIn("virtual_disk_mounted", self.rules)

    def test_proxy_hunter_uses_enterprise_proxy_technique(self):
        self.assertEqual(
            self.rules["win_proxy_hunter"]["name"],
            "T1090-Proxy")

    def test_evtx_notebook_filter_uses_enterprise_proxy_technique(self):
        template = (
            REPO_ROOT / "templates" / "Evtx.template"
        ).read_text(encoding="utf-8")

        self.assertIn("T1090-Proxy", template)
        self.assertNotIn("T0884-Connection Proxy", template)

    def test_suspicious_cmdlet_rule_excludes_broad_patterns(self):
        rule = self.rules["win_powershell_suspicious_cmdlet"]["rule"]
        alternatives = rule.split("|")

        self.assertNotIn(r"get-net\S+", rule)
        self.assertNotIn("(Computer|User)Property", rule)
        self.assertNotIn("Install-Service", alternatives)
        self.assertNotIn("remoteps", alternatives)
        self.assertNotIn("NEEEEWWW", alternatives)
        self.assertIn("Install-ServiceBinary", alternatives)

    def test_memoryloader_requires_primitive_and_execution_sink(self):
        rule_text = self.rules["win_powershell_memoryloader"]["rule"]
        rule = re.compile(rule_text, re.IGNORECASE)

        for script in (
                "New-Object IO.MemoryStream; "
                "[System.Reflection.Assembly]::Load($bytes)",
                "VirtualAlloc($ptr, 4096); "
                "[System.Reflection.Emit.AssemblyBuilderAccess]::Run",
                "Reflection.Emit.DynamicMethod; CreateType()"):
            with self.subTest(script=script):
                self.assertRegex(script, rule)

        for script in (
                "System.Runtime.InteropServices.MarshalAsAttribute",
                "New-Object IO.MemoryStream",
                "[System.Reflection.Assembly]::Load($bytes)",
                "System.Reflection.Emit.AssemblyBuilderAccess"):
            with self.subTest(script=script):
                self.assertNotRegex(script, rule)

        self.assertNotIn("MarshalAsAttribute", rule_text)

    def test_psreadline_selection_uses_eventlog_column(self):
        lookup = psreadline.build_powershell_lookup_table(
            REPO_ROOT / "csv" / "Eventlogs.csv")
        selected = list(csv.DictReader(io.StringIO(lookup)))
        selected_ids = {row["id"] for row in selected}

        self.assertEqual(len(selected), 16)
        self.assertNotIn("win_sus_service", selected_ids)
        self.assertNotIn("win_powershell_large_b64", selected_ids)
        self.assertIn("win_powershell_encoded_command", selected_ids)

    def test_encoded_command_requires_base64_payload(self):
        rule = re.compile(
            self.rules["win_powershell_encoded_command"]["rule"],
            re.IGNORECASE)
        payload = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA="

        for command in (
                f"powershell.exe -e {payload}",
                f"powershell.exe -enc {payload}",
                f"powershell.exe -EncodedCommand '{payload}'"):
            with self.subTest(command=command):
                self.assertRegex(command, rule)

        for command in (
                "Get-Content -Encoding UTF8 file.txt",
                "ForEach-Object -End { Write-Host done }",
                "powershell.exe -enc not-base64"):
            with self.subTest(command=command):
                self.assertNotRegex(command, rule)

    def test_base64_api_rule_does_not_match_encoding_parameter(self):
        rule = re.compile(
            self.rules["win_powershell_base64"]["rule"],
            re.IGNORECASE)
        self.assertRegex("[Convert]::FromBase64String($value)", rule)
        self.assertRegex("[convert]::frombase64string($value)", rule)
        self.assertNotRegex("Set-Content -Encoding UTF8 output.txt", rule)

    def test_csv_has_no_inline_case_insensitive_flags(self):
        self.assertEqual(len(self.rows), 26)
        for row in self.rows:
            for field in ("eventid", "rule", "ignore"):
                with self.subTest(rule=row["id"], field=field):
                    self.assertNotIn("(?i)", row[field])


if __name__ == "__main__":
    unittest.main()
