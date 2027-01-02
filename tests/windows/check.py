#!/usr/bin/env python3
"""Run one artifact on a disposable Windows machine and check its rows.

Usage: check.py ARTIFACT [BRANCH, TAG OR FULL COMMIT HASH TO COMPARE WITH]

Run activity.ps1 first. The check fails if a row of the test activity is
missing or if Velociraptor logs an error. All other rows come from the machine
itself and are listed by rule.
"""

import ctypes
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter
from ctypes import wintypes
from datetime import datetime, timezone
from multiprocessing.connection import Listener
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SECURITY, SYSMON, POWERSHELL, SYSTEM = (
    f'"Channel": "{name}"' for name in (
        "Security", "Microsoft-Windows-Sysmon/Operational",
        "Microsoft-Windows-PowerShell/Operational", "System"))
COMMAND_RULES = (
    "win_domain_trust_discovery_execution", "win_enumeration_execution",
    "win_exfiltration_programs", "win_ntdsutil_execution",
    "win_vssadmin_execution", "win_proxy_hunter")
POWERSHELL_RULES = (
    "win_powershell_base64", "win_powershell_suspicious_keywords",
    "win_powershell_tcpsocket", "win_powershell_web", "win_proxy_hunter")
PIPES = (
    "SearchTextHarvester42", "scerpc_7a", "DserNamePipe1b", "msagent_f0",
    "postex_ssh_1a2b", "status_3c", "isapi_dg2", "paexec", "RPC_abcd_1f",
    "NetClient_2e", "Winsock2\\CatalogChangeListener-3f-1a")

# The texts that must occur together in one row, for each test activity.
EXPECTED = {
    "Evtx": [
        *((rule, log) for log in (SECURITY, SYSMON) for rule in COMMAND_RULES),
        *((rule, POWERSHELL) for rule in POWERSHELL_RULES),
        ("win_sus_service", "DetectRaptorNew"),
        ("win_sus_service", "DetectRaptorOld", "HarddiskVolumeShadowCopy"),
        ("win_eventlog_clear", SYSTEM),
        ("win_defender_detection", "EICAR")],
    "NamedPipes": [
        (pipe, kind) for kind in ("FileHandle", "SysmonCreated")
        for pipe in PIPES],
    "MFT": [
        ("DR-MFT-CRED-006", "gosecretsdump_win_v0.4.0.exe"),
        ("DR-MFT-DISC-002", "fscan64.exe"),
        ("DR-MFT-RMM-322", "RemotePulseAgent\\install.ps1"),
        ("DR-MFT-EVA-002", "systeminformer-4.0.0-release-setup.exe"),
        ("DR-MFT-TOOL-007", "DeadPotato-NET4.exe")],
    "HijackLibsMFT": [("DetectRaptorCheck\\version.dll",)],
    "BinaryRename": [
        ("RUNDLL32.EXE", "DetectRaptorCheck\\net.exe"),
        ("pythonw.exe", "DetectRaptorCheck\\renamed.exe")],
    # Windows fills the Amcache on its own schedule.
    "Amcache": [],
    "Execution": [
        ("DR-MFT-XFER-002", '"Prefetch"', "C:\\PROGRAMDATA\\DETECTRAPTORCHECK\\RCLONE.EXE"),
        ("DR-MFT-XFER-002", '"BAM"', "C:\\ProgramData\\DetectRaptorCheck\\rclone.exe"),
        ("DR-MFT-RMM-260", '"Prefetch"', "GOTORESOLVEEXTERNALMODULEHANDLER.EXE"),
        ("DR-MFT-DISC-002", '"Prefetch"', '"OnDisk": "No"', "FSCAN64.EXE"),
        ("DR-MFT-DISC-002", '"BAM"', '"OnDisk": "No"', "fscan64.exe"),
        ("DR-MFT-RMM-349", '"Prefetch"', "Y:\\NGROK.EXE"),
        ("DR-MFT-RMM-349", '"BAM"', "Y:\\ngrok.exe"),
        ("DR-MFT-TOOL-030", '"Prefetch"', "\\LOCALHOST\\C$\\PROGRAMDATA\\DETECTRAPTORCHECK\\SEATBELT.EXE"),
        ("DR-MFT-TOOL-039", '"Prefetch, opened file"', "MIMILIB.DLL")],
}

# The rule of a row, and where it matched.
LABEL = {
    "Evtx": lambda row: (row["Detection"]["ID"], f"{row['Channel']} {row['EventID']}"),
    "NamedPipes": lambda row: (row["Detection"], f"{row['PipeName']} in {row['Exe']}"),
    "MFT": lambda row: (row["RuleID"], row["OSPath"]),
    "HijackLibsMFT": lambda row: (row["HijackLibInfo"]["DllName"], row["OSPath"]),
    "BinaryRename": lambda row: (
        row["VersionInformation"]["OriginalFilename"], row["OSPath"]),
    "Amcache": lambda row: (row["RuleID"], row["OSPath"]),
    # The source Coverage has one row without a rule.
    "Execution": lambda row: (
        (row["RuleID"], f"{row['OSPath']} in {row['Evidence']}") if "RuleID" in row else
        ("Coverage", f"{row['PrefetchFiles']} Prefetch files, {row['BamEntries']} in BAM")),
}


def collect(name, definition, parameters):
    """Return the rows, the errors, and the elapsed and CPU seconds."""
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, f"{name}.yaml").write_text(definition, encoding="utf-8")
        start = time.time()
        process = subprocess.Popen(
            [str(ROOT / "velociraptor.exe"), "-v", "--definitions", folder,
             "artifacts", "collect", f"DetectRaptor.Windows.Detection.{name}",
             "--format=jsonl", *(f"--args={item}" for item in parameters)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding="utf-8", errors="replace")
        output, log = process.communicate()
        elapsed = time.time() - start
    times = [wintypes.FILETIME() for _ in range(4)]
    ctypes.windll.kernel32.GetProcessTimes(
        wintypes.HANDLE(int(process._handle)), *map(ctypes.byref, times))
    cpu = sum((t.dwHighDateTime << 32 | t.dwLowDateTime) / 1e7 for t in times[2:])
    rows = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
    errors = [line for line in log.splitlines() if re.search(
        r"\[ERROR\]|ERROR:|PermissionDenied|Symbol .* not found|PANIC", line)]
    if process.returncode:
        errors.append(f"Exit code {process.returncode}: {log[-500:]}")
    return rows, errors, elapsed, cpu


def read_revision(name, revision):
    """Return the artifact of another branch, tag or commit, or "" if it is new."""
    subprocess.run(["git", "fetch", "--quiet", "--depth=1", "--", "origin", revision],
                   cwd=ROOT, check=True)
    return subprocess.run(
        ["git", "show", f"FETCH_HEAD:vql/{name}.yaml"], cwd=ROOT,
        stdout=subprocess.PIPE, encoding="utf-8").stdout


def table(title, counts, limit=60):
    """List counted rows, the most frequent first."""
    if not counts:
        return [f"{title}: 0", ""]
    lines = [f"<details><summary>{title}: {sum(counts.values())}</summary>", "",
             "| Rows | Rule | Found in |", "| --- | --- | --- |"]
    for (rule, place), count in sorted(
            counts.items(), key=lambda item: (-item[1], item[0]))[:limit]:
        lines.append(f"| {count} | {rule} | `{place}` |")
    if len(counts) > limit:
        lines.append(f"| | {len(counts) - limit} more lines | |")
    return [*lines, "", "</details>", ""]


def main():
    name, revision = sys.argv[1], "".join(sys.argv[2:])
    parameters = []
    if name == "NamedPipes":
        # Keep the pipes open until the end of the scan.
        pipes = [Listener("\\\\.\\pipe\\" + pipe) for pipe in PIPES]
    if name in ("Evtx", "NamedPipes"):
        # Windows writes events to the disk with a delay.
        time.sleep(60)
    if name == "Evtx":
        # Include the shadow copy. Skip what the scan itself adds to the logs.
        parameters = ["VSSAnalysisAge=1",
                      f"DateBefore={datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}"]
    elif name == "BinaryRename":
        # The default searches the whole disk.
        parameters = ["TargetGlob=C:/{Program Files,Program Files (x86),"
                      "ProgramData,Windows/System32}/**/*.exe"]
    elif name == "Execution":
        parameters = ["OpenedFiles=Y"]

    definition = (ROOT / f"vql/{name}.yaml").read_text(encoding="utf-8")
    other = read_revision(name, revision) if revision else None
    rows, errors, elapsed, cpu = collect(name, definition, parameters)
    report = [f"## {name}", "", "| Version | Rows | Errors | Seconds | CPU seconds |",
              "| --- | --- | --- | --- | --- |",
              f"| This branch | {len(rows)} | {len(errors)} | {elapsed:.0f} | {cpu:.0f} |"]
    now = Counter(map(LABEL[name], rows))

    difference = []
    if other == definition:
        report.append(f"| {revision} | Same artifact | | | |")
    elif other:
        old_rows, old_errors, elapsed, cpu = collect(name, other, parameters)
        report.append(f"| {revision} | {len(old_rows)} | {len(old_errors)} | {elapsed:.0f} | {cpu:.0f} |")
        before = Counter(map(LABEL[name], old_rows))
        difference = table("Rows only in this branch", now - before)
        difference += table(f"Rows only in {revision}", before - now)
    elif revision:
        report.append(f"| {revision} | No such artifact | | | |")

    texts = [json.dumps(row).replace("\\\\", "\\") for row in rows]
    missing = [parts for parts in EXPECTED[name]
               if not any(all(part in text for part in parts) for text in texts)]
    rest = Counter(LABEL[name](row) for row, text in zip(rows, texts) if not any(
        all(part in text for part in parts) for parts in EXPECTED[name]))
    found = len(EXPECTED[name]) - len(missing)
    report += ["", f"Expected rows found: {found} of {len(EXPECTED[name])}"
               if EXPECTED[name] else "No test activity for this artifact", ""]
    report += [f"- **Missing:** `{', '.join(parts)}`" for parts in missing]
    report += [f"- **Error:** `{line[:600]}`" for line in errors[:20]]
    report += ["", *difference, *table("Other rows", rest)]

    print("\n".join(report))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write("\n".join(report) + "\n")
    return bool(missing or errors)


if __name__ == "__main__":
    sys.exit(main())
