"""Replay the shipped PowerShell rules against inert text. No scripts run."""

import csv
from pathlib import Path
import re
import tempfile
import unittest

import yaml

from native_vql import BINARY, ROOT, collect, stub


# Each input represents one history line or the contents of one autosave file.
# List expected matches explicitly, independently of the production regexes.
CASES = {
    "Invoke-WebRequest Net.WebClient Invoke-WebRequest": {
        "win_powershell_web": ["Invoke-WebRequest", "Net.WebClient"]},
    "Invoke-Expression FromBase64String( $Doit": {
        "win_powershell_suspicious_keywords": ["Invoke-Expression"],
        "win_powershell_base64": ["FromBase64String("],
        "win_powershell_cobaltstrike_loader": ["$Doit"]},
    "MemoryStream Assembly.Load": {
        "win_powershell_suspicious_keywords": ["MemoryStream"],
        "win_powershell_memoryloader": ["MemoryStream Assembly.Load"]},
    "Invoke-Mimikatz Add-Exfiltration": {
        "win_powershell_mimikatz": ["Mimikatz"],
        "win_powershell_malicious_cmdlets": ["Invoke-Mimikatz", "Add-Exfiltration"],
        "win_powershell_suspicious_cmdlet": ["Add-Exfiltration"],
        "win_powershell_suspicious_keywords2": ["Mimik", "Exfiltration"]},
    "Set-MpPreference -DisableRealtimeMonitoring $true": {
        "win_powershell_tamper_with_windows_defender": ["Set-MpPreference -DisableRealtimeMonitoring $true"]},
    "192.0.2.1:80:192.0.2.2": {"win_proxy_hunter": ["192.0.2.1:80:192.0.2.2"]},
    "Net.Sockets.TCPClient New-NetRoute": {
        "win_powershell_tcpsocket": ["Net.Sockets.TCPClient"],
        "win_powershell_dns": ["New-NetRoute"]},
    "powershell -version 2": {"win_powershell_downgrade": ["powershell -version 2"]},
    "test -enc AAAABBBBCCCCDDDD": {"win_powershell_encoded_command": [" -enc AAAABBBBCCCCDDDD"]},
    "Start-VM": {"win_powershell_hyperv": ["Start-VM"]},
    # Get-SystemDriveInfo suppresses the web match only.
    "Invoke-WebRequest Get-SystemDriveInfo New-NetRoute": {
        "win_powershell_dns": ["New-NetRoute"],
        "win_powershell_suspicious_cmdlet": ["Get-System"]},
    "Get-Date": {},
}


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class PowerShellCoverageTests(unittest.TestCase):
    def test_shipped_rule_coverage_and_selection(self):
        with (ROOT / "csv/Eventlogs.csv").open(newline="", encoding="utf-8") as stream:
            rules = {r["id"]: r for r in csv.DictReader(stream) if "powershell" in r["eventlog"].lower()}
        self.assertEqual(set(rules), {key for expected in CASES.values() for key in expected})

        stat = dict(OSPath="history.txt", Size=123, Mtime=1, Ctime=2, Btime=3)
        source = stub("Windows.System.Powershell.PSReadline", ["SearchStrings"], [
            dict(LineNum=i, Line=text, Username="fixture", Stat=stat) for i, text in enumerate(CASES)
        ])
        source["sources"][0]["query"] += " WHERE Line =~ SearchStrings"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            for i, text in enumerate(CASES):
                (root / f"{i}.txt").write_text(text, encoding="utf-8")
            for name in ("PSReadline", "ISEAutoSave"):
                artifact = yaml.safe_load((ROOT / "vql" / f"{name}.yaml").read_text())
                artifact["sources"][0].pop("precondition")
                for pattern in (None, "^win_powershell_", "^win_proxy_hunter$"):
                    with self.subTest(artifact=name, selector=pattern):
                        args = {"DetectionRegex": pattern} if pattern else {}
                        expected = [
                            (i, text, key, rules[key]["name"], rules[key]["rule"], matches)
                            for i, (text, hits) in enumerate(CASES.items())
                            for key, matches in hits.items() if not pattern or re.search(pattern, key)
                        ]
                        if name == "PSReadline":
                            rows = collect(artifact, source, args=args)
                            actual = [(r["LineNum"], r["Line"], r["RuleID"], r["RuleName"],
                                       r["RuleRegex"], r["HitString"]) for r in rows]
                        else:
                            rows = collect(artifact, args=dict(args, AutoSaveFiles=root / "*.txt"))
                            actual = []
                            for row in rows:
                                d = row["Detection"]
                                self.assertEqual(d["IgnoreRegex"], rules[d["ID"]]["ignore"])
                                actual.append((int(Path(row["FileInfo"]["OSPath"]).stem), row["Content"],
                                               d["ID"], d["Name"], d["Regex"], d["HitString"]))
                        self.assertCountEqual(actual, expected)
