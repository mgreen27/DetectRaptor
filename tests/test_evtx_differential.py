"""Compare complete detection rows with the previous one-call-per-rule query."""

import csv
import re
import unittest

import yaml

from native_vql import BINARY, ROOT, collect, stub


# Reference query from d340bcb. Keep it independent of the production grouping.
REFERENCE = r"""
    LET IOCcsv <= SELECT * FROM parse_csv(accessor='data', filename=IOCs)
    SELECT * FROM foreach(row=IOCcsv, query={
        SELECT EventTime, Computer,
            dict(Name=name, EventId=eventid, Regex=rule, Ignore=ignore, ID=id) AS Detection,
            Channel, EventID, UserSID, Username, EventData, Message, OSPath
        FROM Artifact.Windows.EventLogs.EvtxHunter(
            EvtxGlob='C:\\Windows\\System32\\Winevt\\Logs\\*' + eventlog + '*',
            IdRegex=eventid, IocRegex=rule, WhitelistRegex=ignore,
            DateBefore=DateBefore, DateAfter=DateAfter, VSSAnalysisAge=VSSAnalysisAge)
    })
"""


def event(log, code, message=None, *, data=None, user=None):
    # Exact EvtxGlob values that can select this file, including brace globs.
    globs = [] if log == "sysmon" else [log]
    if log in ("security", "system.evtx"):
        globs.append("{Security.evtx,System.evtx}")
    if log in ("powershell", "security", "sysmon"):
        globs.append("{Powershell,Security,Sysmon}")
    return dict(EventID=code, Channel=log, Message=message, EventData=data, UserData=user,
                Computer="fixture", UserSID="fixture", Username="fixture",
                Globs=[r"C:\Windows\System32\Winevt\Logs\*" + glob + "*" for glob in globs])


def hunter():
    # Inert strings only. Split hits across all three fields searched by EvtxHunter.
    return event_source({
        "security-multiple": event("security", 4688, "nltest NMAP.EXE rclone ntdsutil"),
        "security-subset": event("security", 4648, "nltest rclone"),
        "recovery": event("security", 4688, data={"CommandLine": "vssadmin delete shadows"}),
        "security-clear": event("security", 1102, "cleared"),
        "system-clear": event("system.evtx", 104, user={"Action": "cleared"}),
        "service": event("system.evtx", 7045, "COMSPEC"),
        "defender": event("defender", 5010, "setting changed"),
        "bits": event("bits", 59, "fixture.zip"),
        "bits-ignored": event("bits", 59, "edgedl.me.gvt1.com/fixture.zip"),
        "web": event("powershell", 4104, user={"Text": "Invoke-WebRequest"}),
        "ps-old": event("powershell", 200, "Invoke-Expression FromBase64String( $Doit"),
        "ps-loader": event("powershell", 400, "MemoryStream Assembly.Load"),
        "ps-overlap": event("powershell", 4104, "Invoke-Mimikatz Add-Exfiltration"),
        "ps-ignore-one": event("powershell", 4104, "Add-Exfiltration", user={"Name": "Get-SystemDriveInfo"}),
        "ps-settings": event("powershell", 800, "Set-MpPreference -DisableRealtimeMonitoring $true"),
        "ps-network": event("powershell", 4103, "Net.Sockets.TCPClient New-NetRoute"),
        "ps-version": event("powershell", 4103, "powershell -version 2"),
        "ps-encoded": event("powershell", 4104, "test -enc AAAABBBBCCCCDDDD"),
        "ps-vm": event("powershell", 4100, "Start-VM"),
        "proxy": event("sysmon", 1, "192.0.2.1:80:192.0.2.2"),
        "wrong-channel": event("security", 4104, "Invoke-WebRequest"),
        "wrong-id": event("powershell", 4103, "Invoke-WebRequest"),
    })


def event_source(events):
    source = stub("Windows.EventLogs.EvtxHunter",
                  ["EvtxGlob", "IdRegex", "IocRegex", "WhitelistRegex",
                   "DateAfter", "DateBefore", "VSSAnalysisAge"],
                  [dict(row, EventTime=1, OSPath=label) for label, row in events.items()])
    source["sources"][0]["query"] += """
        WHERE EvtxGlob IN Globs AND int(int=VSSAnalysisAge) = 7
          AND timestamp(epoch=DateAfter) = timestamp(epoch='2025-01-01')
          AND timestamp(epoch=DateBefore) = timestamp(epoch='2025-01-02')
          AND str(str=EventID) =~ IdRegex
          AND format(format='%v %v %v', args=[EventData, UserData, Message]) =~ IocRegex
          AND NOT (WhitelistRegex AND
              format(format='%v %v %v', args=[EventData, UserData, Message]) =~ WhitelistRegex)
    """
    return source


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class EvtxDifferentialTests(unittest.TestCase):
    def setUp(self):
        self.artifact = yaml.safe_load((ROOT / "vql/Evtx.yaml").read_text())
        self.artifact["sources"][0].pop("precondition")
        self.args = dict(DateAfter="2025-01-01", DateBefore="2025-01-02", VSSAnalysisAge="7")

    def test_all_shipped_rules_keep_hits_exclusions_and_metadata(self):
        shipped = collect(self.artifact, hunter(), args=self.args)
        self.artifact["sources"][0]["query"] = REFERENCE
        previous = collect(self.artifact, hunter(), args=self.args)

        with (ROOT / "csv/Eventlogs.csv").open(newline="") as stream:
            ids = {row["id"] for row in csv.DictReader(stream)}
        self.assertEqual({r["Detection"]["ID"] for r in previous}, ids)
        hits = {}
        for row in previous:
            hits.setdefault(row["OSPath"], set()).add(row["Detection"]["ID"])
        self.assertEqual(hits["security-subset"], {"win_domain_trust_discovery_execution"})
        self.assertIn("win_powershell_malicious_cmdlets", hits["ps-overlap"])
        self.assertNotIn("win_powershell_malicious_cmdlets", hits["ps-ignore-one"])
        self.assertIn("win_powershell_suspicious_cmdlet", hits["ps-ignore-one"])
        self.assertGreater(len(hits["ps-overlap"]), 1)
        self.assertTrue({"security-clear", "system-clear", "proxy", "web"} <= hits.keys())
        self.assertFalse({"bits-ignored", "wrong-channel", "wrong-id"} & hits.keys())
        # The reference predates HitString and calls the exclusion Ignore.
        # Compare all other fields, the exact exclusion text and row multiplicity.
        for row in shipped:
            detection = row["Detection"]
            self.assertNotIn("Ignore", detection)
            detection["Ignore"] = detection.pop("IgnoreRegex")
            matches = detection.pop("HitString")
            self.assertIsInstance(matches, list)
            if detection["Regex"] == ".":
                self.assertEqual(matches, [])
            else:
                self.assertTrue(matches, detection["ID"])
                self.assertTrue(all(isinstance(text, str) and text for text in matches))
                self.assertEqual(len(matches), len(set(matches)))
        self.assertCountEqual(shipped, previous)

    def test_all_shipped_exclusions_suppress_matching_events(self):
        # Each pair has the same positive text. Only the second event includes
        # a matching exclusion for every rule triggered by the first.
        cases = [
            ("bits", 59, "fixture.zip", "edgedl.me.gvt1.com"),
            ("powershell", 4104, "Invoke-WebRequest Invoke-Expression FromBase64String(",
             "Windows Defender Advanced Threat Protection"),
            ("powershell", 4104, "MemoryStream Assembly.Load",
             "Windows Defender Advanced Threat Protection"),
            ("powershell", 4104, "Invoke-Mimikatz Add-Exfiltration",
             "namespace PS_LSA Microsoft System Center Microsoft Azure AD Sync"),
            ("powershell", 4103, "Net.Sockets.TCPClient New-NetRoute",
             r"\ProgramData\Microsoft\Windows Defender Advanced Threat Protection\Downloads"
             r"\PSScript_fixture.ps1 Microsoft.PowerShell.Cmdletization.MethodParameter"),
            ("powershell", 4103, "powershell -version 2", "Microsoft Azure AD Sync"),
        ]
        events = {}
        for i, (log, code, text, exclusion) in enumerate(cases):
            events[f"control-{i}"] = event(log, code, text)
            events[f"excluded-{i}"] = event(log, code, f"{text} {exclusion}")
        rows = collect(self.artifact, event_source(events), args=self.args)
        with (ROOT / "csv/Eventlogs.csv").open(newline="") as stream:
            ids = {r["id"] for r in csv.DictReader(stream) if r["ignore"]}
        self.assertEqual({r["OSPath"] for r in rows}, {f"control-{i}" for i in range(len(cases))})
        self.assertEqual({r["Detection"]["ID"] for r in rows}, ids)

    def test_4688_recovery_command_separators_in_data_and_message(self):
        # EvtxHunter formats EventData as JSON, escaping & and >. A rendered
        # message, when present, contains the original command text.
        events = {}
        expected = []
        rule_id = "win_vssadmin_execution"

        def add_case(text, alert):
            for mode in ("data", "message", "both"):
                label = f"{mode} {text}"
                events[label] = event(
                    "security", 4688, message=None if mode == "data" else text,
                    data=None if mode == "message" else {"CommandLine": text})
                if alert:
                    expected.append((label, rule_id))

        for action, alert in (
            ("vssadmin delete shadows /all", True),
            ("bcdedit /set {default} recoveryenabled no", True),
            ("vssadmin list shadows", False),
            ("bcdedit /set {default} recoveryenabled yes", False),
            ("otherbcdedit /set {default} recoveryenabled no", False),
            ("vssadmin delete shadowsuffix", False),
        ):
            for command in (
                "echo test&" + action, "echo test&&" + action,
                action + "&echo test", action + "&&echo test", action + ">NUL",
            ):
                add_case("cmd.exe /c " + command, alert)
        # Literal path and argument text can resemble a serialized separator.
        add_case(r"C:\Tools\u0026vssadmin.exe delete shadows /all", False)
        add_case(r"bcdedit /set {default} recoveryenabled no\u0026echo", False)
        add_case(r"bcdedit /set {default} recoveryenabled no\u003eNUL", False)
        add_case(r"C:\Tools\u0026fixture&vssadmin delete shadows /all", True)
        add_case(r"cmd.exe /c echo C:\&vssadmin delete shadows /all", True)
        events["wrong-id"] = event("security", 46880, data={
            "CommandLine": "echo test&vssadmin delete shadows /all"})
        for selector in (".*", f"^{rule_id}$"):
            with self.subTest(selector=selector):
                rows = collect(self.artifact, event_source(events),
                               args=dict(self.args, DetectionRegex=selector))
                self.assertCountEqual(
                    [(r["OSPath"], r["Detection"]["ID"]) for r in rows], expected)
                for row in rows:
                    self.assertTrue(row["Detection"]["HitString"])

    def test_ignore_regex_only_suppresses_its_own_rule(self):
        table = next(p for p in self.artifact["parameters"] if p["name"] == "IOCs")
        table["default"] = (
            "eventlog,id,name,eventid,rule,ignore\n"
            "security,win_filtered,Filtered,^4688$,alpha|beta,skip-one|skip-1\n"
            "security,win_always,Always,^4688$,alpha|beta,\n")
        source = event_source({
            "both": event("security", 4688, "alpha beta alpha"),
            "excluded": event("security", 4688, "alpha beta alpha", user={"Reason": "SKIP-1"}),
        })
        rows = collect(self.artifact, source, args=self.args)
        self.assertCountEqual(
            [(r["OSPath"], r["Detection"]["ID"], r["Detection"]["IgnoreRegex"]) for r in rows],
            [("both", "win_filtered", "skip-one|skip-1"), ("both", "win_always", ""),
             ("excluded", "win_always", "")])
        for row in rows:
            self.assertEqual(row["Detection"]["HitString"], ["alpha", "beta"])

    def test_bare_numeric_event_ids_are_exact_in_grouped_and_selected_rules(self):
        table = next(p for p in self.artifact["parameters"] if p["name"] == "IOCs")
        table["default"] = (
            "eventlog,id,name,eventid,rule,ignore\n"
            "security,win_number,Number,4688,beta,skip\n"
            'security,win_zero,Zero,"0",.,\n'
            "security,win_pattern,Pattern,^(4688|14688)$,alpha,\n")
        source = event_source({
            "exact": event("security", 4688, "BETA beta BETA alpha"),
            "zero": event("security", 0, "zero"),
            "prefix": event("security", 46880, "beta"),
            # The pattern admits this event to the shared scan. Recheck the number.
            "suffix": event("security", 14688, "alpha beta"),
            "excluded": event("security", 4688, "beta skip"),
            "wrong": event("security", 10, "zero"),
        })
        number = dict(ID="win_number", Name="Number", EventId="4688", Regex="beta",
                      IgnoreRegex="skip", HitString=["BETA", "beta"])
        zero = dict(ID="win_zero", Name="Zero", EventId="0", Regex=".",
                    IgnoreRegex="", HitString=[])
        pattern = dict(ID="win_pattern", Name="Pattern", EventId="^(4688|14688)$",
                       Regex="alpha", IgnoreRegex="", HitString=["alpha"])
        expected = [("exact", number), ("zero", zero), ("exact", pattern), ("suffix", pattern)]
        for selector in (".*", "^win_number$", "^win_zero$", "^win_pattern$"):
            with self.subTest(selector=selector):
                rows = collect(self.artifact, source, args=dict(self.args, DetectionRegex=selector))
                self.assertCountEqual(
                    [(r["OSPath"], r["Detection"]) for r in rows],
                    [(path, d) for path, d in expected if re.search(selector, d["ID"])])

    def test_bare_numeric_event_id_is_anchored_before_hunter_scans(self):
        table = next(p for p in self.artifact["parameters"] if p["name"] == "IOCs")
        table["default"] = "eventlog,id,name,eventid,rule,ignore\nsecurity,win_id,ID,4688,.,\n"
        source = event_source({"exact": event("security", 4688, "hit")})
        # Inspect the actual hunter input independently of the final attribution filter.
        source["sources"][0]["query"] += """
          AND NOT ('14688' =~ IdRegex OR '46880' =~ IdRegex)
        """
        rows = collect(self.artifact, source, args=self.args)
        self.assertEqual([r["Detection"]["ID"] for r in rows], ["win_id"])

    def test_custom_inline_flags_are_local_to_each_candidate_pattern(self):
        table = next(p for p in self.artifact["parameters"] if p["name"] == "IOCs")
        strict = "security,win_exact,Exact,(?-i)^4688$,(?-i)Alpha,skip\n"
        default = "security,win_default,Default,^(4688|0xab)$,beta,\n"
        source = event_source({
            "exact": event("security", 4688, "Alpha"),
            "wrong-case": event("security", 4688, "ALPHA"),
            "lower": event("security", 4688, "beta"),
            "upper": event("security", 4688, "BETA"),
            # A synthetic string ID makes case leakage in IdRegex observable.
            "upper-id": event("security", "0xAB", "beta"),
            "wrong-id": event("security", 4648, "Alpha beta"),
            "both": event("security", 4688, "Alpha BETA beta BETA"),
            "excluded": event("security", 4688, "Alpha BETA skip"),
        })
        exact = dict(ID="win_exact", Name="Exact", EventId="(?-i)^4688$",
                     Regex="(?-i)Alpha", IgnoreRegex="skip", HitString=["Alpha"])
        other = dict(ID="win_default", Name="Default", EventId="^(4688|0xab)$",
                     Regex="beta", IgnoreRegex="")
        expected = [
            ("exact", exact), ("both", exact),
            ("lower", dict(other, HitString=["beta"])),
            ("upper", dict(other, HitString=["BETA"])),
            ("upper-id", dict(other, HitString=["beta"])),
            ("both", dict(other, HitString=["BETA", "beta"])),
            ("excluded", dict(other, HitString=["BETA"])),
        ]
        for rules in (strict + default, default + strict):
            table["default"] = "eventlog,id,name,eventid,rule,ignore\n" + rules
            for selector in (".*", "^win_exact$", "^win_default$"):
                with self.subTest(strict_first=rules.startswith(strict), selector=selector):
                    rows = collect(self.artifact, source, args=dict(self.args, DetectionRegex=selector))
                    self.assertCountEqual(
                        [(r["OSPath"], r["Detection"]) for r in rows],
                        [(path, d) for path, d in expected if re.search(selector, d["ID"])])

    def test_unique_matches_stay_in_one_row_per_event_and_rule(self):
        source = event_source({
            "multi": event("security", 4688, "audit line\nNMAP.EXE RcLoNe rsync RcLoNe rclone nltest"),
            "new-event": event("security", 4688, "megacmd", data={"CommandLine": "rsync"}),
            "nested": event("bits", 59, "first.ZiP second.exe third.ZiP"),
            "user": event("powershell", 4104, user={"Text": "Invoke-WebRequest"}),
            "id-only": event("system.evtx", 104, "cleared"),
        })
        rows = collect(self.artifact, source, args=self.args)
        self.assertCountEqual(
            [(r["OSPath"], r["Detection"]["ID"], r["Detection"]["HitString"]) for r in rows],
            [("multi", "win_enumeration_execution", ["NMAP.EXE"]),
             ("multi", "win_exfiltration_programs", ["RcLoNe", "rsync", "rclone"]),
             ("multi", "win_domain_trust_discovery_execution", ["nltest"]),
             ("new-event", "win_exfiltration_programs", ["rsync", "megacmd"]),
             ("nested", "win_sus_bitsjobs", [".ZiP", ".exe"]),
             ("user", "win_powershell_web", ["Invoke-WebRequest"]),
             ("id-only", "win_eventlog_clear", [])])

    def test_filtered_matches_follow_field_order_and_ignore_the_whole_event(self):
        table = next(p for p in self.artifact["parameters"] if p["name"] == "IOCs")
        # In "ababa", the overlapping "bab" must not become another match.
        pattern = "a(ba)|ba(b)|later|first"
        table["default"] = (
            "eventlog,id,name,eventid,rule,ignore\n"
            f"security,win_selected,Selected,^4688$,{pattern},suppress\n"
            "security,win_other,Other,^4688$,first,\n")
        source = event_source({
            "ordered": event("security", 4688, "first later", data={"Text": "ababa"},
                             user={"Text": "later aba"}),
            "ignored": event("security", 4688, "suppress", data={"Text": "first later"}),
        })
        rows = collect(self.artifact, source, args=dict(self.args, DetectionRegex="^win_selected$"))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["OSPath"], "ordered")
        detection = rows[0]["Detection"]
        self.assertEqual(detection["ID"], "win_selected")
        self.assertEqual(detection["Regex"], pattern)
        self.assertEqual(detection["HitString"], ["aba", "later", "first"])

    def test_long_event_preserves_boundaries_and_distinct_literal_values(self):
        table = next(p for p in self.artifact["parameters"] if p["name"] == "IOCs")
        table["default"] = (
            "eventlog,id,name,eventid,rule,ignore\n"
            r'security,win_marker,Marker,^4688$,"(?-i)Tag=[a-z.]+,[0-9]+|END$",'
            "\n")
        # No match at the first END. The second tag crosses the 64 KiB boundary.
        text = "Tag=one.xyz,1 END".ljust(65520) + "Tag=two.xyz,2 tag=skip,3 Tag=one.xyz,1 END"
        source = event_source({"long": event("security", 4688, text)})
        rows = collect(self.artifact, source, args=self.args)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["Detection"]["HitString"], ["Tag=one.xyz,1", "Tag=two.xyz,2", "END"])

    def test_empty_matches_do_not_discard_the_detection_or_hide_later_text(self):
        table = next(p for p in self.artifact["parameters"] if p["name"] == "IOCs")
        table["default"] = (
            "eventlog,id,name,eventid,rule,ignore\n"
            "security,win_empty,Empty,^4688$,^,\n"
            "security,win_mixed,Mixed,^4688$,^|hello|world,\n")
        source = event_source({"empty": event("security", 4688, "hello hello world")})
        rows = collect(self.artifact, source, args=self.args)
        self.assertCountEqual(
            [(r["Detection"]["ID"], r["Detection"]["HitString"]) for r in rows],
            [("win_empty", []), ("win_mixed", ["hello", "world"])])

    def test_filtered_hits_are_the_exact_subset_of_default_hits(self):
        all_hits = collect(self.artifact, hunter(), args=self.args)
        for pattern in ("^win_powershell_", "^win_exfiltration_programs$", "^win_proxy_hunter$"):
            with self.subTest(pattern=pattern):
                wanted = [row for row in all_hits if re.search(pattern, row["Detection"]["ID"])]
                self.assertTrue(wanted)
                rows = collect(self.artifact, hunter(), args=dict(self.args, DetectionRegex=pattern))
                self.assertCountEqual(rows, wanted)

    def test_invalid_selector_reports_a_native_regex_error(self):
        # The CLI can return zero even when regex compilation fails.
        with self.assertRaisesRegex(AssertionError, "error parsing regexp"):
            collect(self.artifact, hunter(), args=dict(self.args, DetectionRegex="["))
