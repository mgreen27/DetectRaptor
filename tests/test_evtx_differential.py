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
        # Remove only the new field. Compare every old field and duplicate.
        for row in shipped:
            detection = row["Detection"]
            text = detection.pop("HitString")
            if detection["Regex"] == ".":
                self.assertEqual(text, "")
            else:
                self.assertIsInstance(text, str)
                self.assertTrue(text, detection["ID"])
        self.assertCountEqual(shipped, previous)

    def test_first_hit_is_specific_to_the_rule_and_event(self):
        source = event_source({
            "multi": event("security", 4688, "audit line\nNMAP.EXE  RcLoNe rsync  nltest"),
            "new-event": event("security", 4688, "megacmd", data={"CommandLine": "rsync"}),
            "nested": event("bits", 59, "first.ZiP second.exe"),
            "user": event("powershell", 4104, user={"Text": "Invoke-WebRequest"}),
            "id-only": event("system.evtx", 104, "cleared"),
        })
        rows = collect(self.artifact, source, args=self.args)
        self.assertCountEqual(
            [(r["OSPath"], r["Detection"]["ID"], r["Detection"]["HitString"]) for r in rows],
            [("multi", "win_enumeration_execution", "NMAP.EXE"),
             ("multi", "win_exfiltration_programs", "RcLoNe"),
             ("multi", "win_domain_trust_discovery_execution", "nltest"),
             ("new-event", "win_exfiltration_programs", "rsync"),
             ("nested", "win_sus_bitsjobs", ".ZiP"),
             ("user", "win_powershell_web", "Invoke-WebRequest"),
             ("id-only", "win_eventlog_clear", "")])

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
