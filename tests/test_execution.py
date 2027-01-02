"""Replay Prefetch and BAM records, recorded on Windows or synthetic."""

import csv
from datetime import datetime, timezone
import io
import json
import re
import struct
import sys
import unittest

import yaml

from native_vql import BINARY, ROOT, collect, query

sys.path.insert(0, str(ROOT / "scripts"))

import replay_mft


RULES = replay_mft.read_csv(ROOT / "csv/MFT.csv")
# The Amcache rule for Quick Assist applies here too.
EXECUTION_RULES = [dict(rule, Scope="MFT") if rule["RuleID"] == "DR-MFT-RMM-098" else rule
                   for rule in RULES]

# The disks of a synthetic machine. Prefetch has the serial number in lower case
# and keeps its leading zeros.
SYSTEM = r"\VOLUME{01dd6469a9b394fb-66ac4caf}"
DATA = r"\VOLUME{01dd9abd443db9ac-006d242c}"
IMAGE = r"\VOLUME{0000000000000000-9cf12c58}"
REMOVED = r"\VOLUME{01dd9abd42fb2f74-cc432d8b}"
DISKS = [
    dict(DeviceID="C:", DriveType=3, VolumeSerialNumber="66AC4CAF"),
    dict(DeviceID="D:", DriveType=3, VolumeSerialNumber="006D242C"),
    # An empty CD drive and a mounted ISO file
    dict(DeviceID="E:", DriveType=5, VolumeSerialNumber=None),
    dict(DeviceID="F:", DriveType=5, VolumeSerialNumber="9CF12C58"),
    # A mapped drive and a drive made with subst repeat the number of their disk.
    dict(DeviceID="A:", DriveType=4, VolumeSerialNumber="006D242C"),
    dict(DeviceID="S:", DriveType=3, VolumeSerialNumber="66AC4CAF"),
]
LINKS = {
    "A:": r"\Device\LanmanRedirector\;A:00000000000123ab\server\data",
    "C:": r"\Device\HarddiskVolume4", "D:": r"\Device\HarddiskVolume5", "F:": r"\Device\CdRom1",
    "S:": r"\??\C:\Users\Public",
}
RUN = "2026-12-01T10:00:00Z"
ANALYST = "S-1-5-21-1-2-3-1001"
MACHINE = dict(Disks=DISKS, Links=LINKS, Existing=[], Users={ANALYST: "analyst", "S-1-5-18": "SYSTEM"})

# These functions take the place of the ones that read Windows.
READERS = r"""
LET Recorded <= parse_json(data='''%s''')
LET fixture_glob(globs) = SELECT Name AS OSPath, timestamp(string=Btime) AS Btime,
        timestamp(string=Mtime) AS Mtime
    FROM foreach(row=Recorded.Prefetch) WHERE globs =~ '/Prefetch/'
LET fixture_prefetch(filename) = SELECT *, array(_={
        SELECT timestamp(string=_value) AS Time FROM foreach(row=LastRunTimes) }).Time AS LastRunTimes
    FROM foreach(row=Recorded.Prefetch) WHERE Name = filename
LET fixture_registry(globs) = SELECT * FROM if(condition=globs =~ 'EnablePrefetcher',
    then={ SELECT dict(type='DWORD', value=3) AS Data FROM scope() },
    else={
        SELECT Name,
            dict(type=Type, value=if(condition=Type = 'BINARY', then=unhex(string=Value), else=Value)) AS Data,
            dict(Components=('HKEY_LOCAL_MACHINE', 'SYSTEM', 'CurrentControlSet', 'Services',
                Service, 'State', 'UserSettings', SID, Name)) AS OSPath
        FROM foreach(row=Recorded.Bam) WHERE globs =~ '/UserSettings/'
    })
LET fixture_wmi(query) = SELECT * FROM foreach(row=Recorded.Disks) WHERE query =~ 'Win32_LogicalDisk'
LET fixture_winobj() = SELECT '''\GLOBAL??\''' + _key AS Name, _value AS SymlinkTarget
    FROM items(item=Recorded.Links)
LET fixture_stat(filename) = if(condition=filename IN Recorded.Existing, then=dict(Name=filename))
LET fixture_lookupSID(sid) = get(item=Recorded.Users, field=sid)
"""


def program(name, path=None, files=(), runs=(RUN,), created=RUN):
    """A Prefetch file. Clients before Velociraptor 0.77.3 return no path."""
    record = dict(Name=f"{name}-1A2B3C4D.pf", Executable=name[:29], RunCount=len(runs),
                  LastRunTimes=list(runs), FilesAccessed=list(files), Btime=created, Mtime=runs[0])
    return record if path is None else dict(record, Path=path)


def bam(name, time=RUN, service="bam", sid=ANALYST):
    """A registry value of BAM or DAM. It starts with the time in steps of 100 ns."""
    age = datetime.fromisoformat(time.replace("Z", "+00:00")) - datetime(1601, 1, 1, tzinfo=timezone.utc)
    value = struct.pack("<Q16x", (age.days * 86400 + age.seconds) * 10**7)
    return dict(Name=name, Service=service, SID=sid, Type="BINARY", Value=value.hex())


def rule(number, pattern, **fields):
    return {**RULES[0], "RuleID": f"RULE-{number}", "KeywordRegex": pattern, "Scope": "Both",
            "EntryType": "File", "PathRegex": ".", "IgnoreRegex": "", **fields}


def replay(prefetch=(), values=(), args=None, rules=None, **machine):
    """Collect the shipped artifact. Return the detections and the coverage row."""
    definition = yaml.safe_load((ROOT / "vql/Execution.yaml").read_text(encoding="utf-8"))
    recorded = {**MACHINE, **machine, "Prefetch": list(prefetch), "Bam": list(values)}
    if rules is not None:
        table = io.StringIO()
        writer = csv.DictWriter(table, fieldnames=RULES[0].keys())
        writer.writeheader()
        writer.writerows(rules)
        next(p for p in definition["parameters"] if p["name"] == "IOCs")["default"] = table.getvalue()

    def rename(text):
        text = text.replace("glob(accessor='registry',", "fixture_registry(")
        return re.sub(r"\b(glob|prefetch|wmi|winobj|stat|lookupSID)\(", r"fixture_\1(", text)
    definition["export"] = (READERS % json.dumps(recorded).replace("'", r"\u0027")
                            + rename(definition["export"]))
    for source in definition["sources"]:
        source.pop("precondition")
        source["query"] = rename(source["query"])
    rows = collect(definition, args=args)
    coverage, = [row for row in rows if "RuleID" not in row]
    return [row for row in rows if "RuleID" in row], coverage


def places(rows):
    return [(row["Evidence"], row["OSPath"]) for row in rows]


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class ExecutionReplayTests(unittest.TestCase):
    def test_recorded_systems_give_the_rows_of_the_real_machines(self):
        # Copies of a harmless program ran on three GitHub runners with the names of
        # known tools. "Rows" is what the artifact returned on the machine itself.
        # Rules from the weekly feeds are left out, so that an update changes nothing.
        rules = [r for r in EXECUTION_RULES if r["Source"] != "LOLRMM"]
        for path in sorted((ROOT / "tests/fixtures/execution").glob("*.json")):
            machine = json.loads(path.read_text(encoding="utf-8"))
            expected = machine.pop("Rows")
            fields = [key for key in expected[0] if key != "RuleIDs"]
            files, values = machine.pop("Prefetch"), machine.pop("Bam")
            with self.subTest(system=machine.pop("System")):
                rows, coverage = replay(files, values, rules=rules, **machine,
                                        args=dict(OpenedFiles="Y", SuppressWhitelisted="N"))
                self.assertCountEqual(
                    [[row[key] for key in fields] + [row["RuleID"]] for row in rows],
                    [[row[key] for key in fields] + [rule_id] for row in expected for rule_id in row["RuleIDs"]])
                self.assertEqual(
                    (coverage["EnablePrefetcher"], coverage["PrefetchFiles"], coverage["BamEntries"]),
                    (3, len(files), sum(value["Type"] == "BINARY" for value in values)))
                self.assertEqual(coverage["OldestPrefetch"], min(file["Mtime"] for file in files))

    def test_every_file_rule_matches_its_case_in_prefetch_and_bam(self):
        cases = [dict(case, Artifact="MFT")
                 for case in replay_mft.read_csv(ROOT / "csv/MFT_Replay_Coverage.csv")
                 if case["EntryType"] == "File" and not case["RuleID"].startswith("DR-MFT-ARCH-")]
        covered = {case["RuleID"] for case in cases}
        self.assertEqual(covered, {r["RuleID"] for r in EXECUTION_RULES if r["EntryType"] == "File"
                                   and r["Scope"] != "Amcache" and r["RuleID"] in covered})
        files = [program(case["FileName"], case["OSPath"].replace("C:", r"\DEVICE\HARDDISKVOLUME4").upper(),
                         [case["OSPath"].replace("C:", SYSTEM).upper()]) for case in cases]
        for number, file in enumerate(files):
            file["Name"] = f"{number}.pf"
        values = [bam(case["OSPath"].replace("C:", r"\Device\HarddiskVolume4")) for case in cases]
        rows, _ = replay(files, values)
        expected = {(match["RuleID"], match["OSPath"]) for match in replay_mft.replay(EXECUTION_RULES, cases)}
        self.assertEqual({(row["RuleID"], row["OSPath"]) for row in rows if row["Evidence"] == "BAM"}, expected)
        self.assertEqual({(row["RuleID"], row["OSPath"]) for row in rows if row["Evidence"] == "Prefetch"},
                         {(rule_id, path.upper()) for rule_id, path in expected})

    def test_paths_get_their_drive_letter(self):
        disk = r"\DEVICE\HARDDISKVOLUME"
        # Kernel path, path in the list of opened files, expected path, location
        cases = [
            (disk + r"4\TOOLS\1\RCLONE.EXE", SYSTEM + r"\TOOLS\1\RCLONE.EXE", r"C:\TOOLS\1\RCLONE.EXE", "Other"),
            # The serial number counts, because Windows can number the devices differently later.
            (disk + r"4\TOOLS\2\RCLONE.EXE", DATA + r"\TOOLS\2\RCLONE.EXE", r"D:\TOOLS\2\RCLONE.EXE", "Other"),
            (disk + r"5\PROGRAM FILES (X86)\A+B [1]\RCLONE.EXE", DATA + r"\PROGRAM FILES (X86)\A+B [1]\RCLONE.EXE",
             r"D:\PROGRAM FILES (X86)\A+B [1]\RCLONE.EXE", "Installed"),
            # Without an entry in the list only the device is known.
            (disk + r"5\PROGRAMDATA\RCLONE.EXE", DATA + r"\PROGRAMDATA\OTHER.EXE",
             r"D:\PROGRAMDATA\RCLONE.EXE", "ProgramData"),
            (r"\DEVICE\CDROM1\1\RCLONE.EXE", IMAGE + r"\1\RCLONE.EXE", r"F:\1\RCLONE.EXE", "Other"),
            (r"\DEVICE\CDROM1\2\RCLONE.EXE", None, r"F:\2\RCLONE.EXE", "Other"),
            # A removed disk, and a device with a similar number
            (disk + r"6\TOOLS\RCLONE.EXE", REMOVED + r"\TOOLS\RCLONE.EXE", REMOVED + r"\TOOLS\RCLONE.EXE", "Unresolved"),
            (disk + r"44\TOOLS\RCLONE.EXE", None, disk + r"44\TOOLS\RCLONE.EXE", "Unresolved"),
            # A share, by its name and through a mapped drive
            (r"\DEVICE\MUP\SERVER\C$\USERS\PUBLIC\RCLONE.EXE", None, r"\\SERVER\C$\USERS\PUBLIC\RCLONE.EXE",
             "User or temporary"),
            (r"\DEVICE\MUP\;LANMANREDIRECTOR\;A:00000000000123AB\SERVER\DATA\RCLONE.EXE", None,
             r"\\SERVER\DATA\RCLONE.EXE", "Other"),
            # Clients before 0.77.3 give no kernel path, and an app from the Store has the name of its package.
            (None, SYSTEM + r"\WINDOWS\RCLONE.EXE", r"C:\WINDOWS\RCLONE.EXE", "System"),
            (None, None, "RCLONE.EXE", "Unresolved"),
            ("Example.App_1.0.0.0_x64__abc", SYSTEM + r"\PROGRAM FILES\WINDOWSAPPS\EXAMPLE\RCLONE.EXE",
             r"C:\PROGRAM FILES\WINDOWSAPPS\EXAMPLE\RCLONE.EXE", "Installed"),
        ]
        files = [dict(program("RCLONE.EXE", kernel, [SYSTEM + r"\WINDOWS\SYSTEM32\NTDLL.DLL", *([opened] * bool(opened))]),
                      Name=f"{number}.pf") for number, (kernel, opened, *_) in enumerate(cases)]
        values = [
            (r"\Device\HarddiskVolume4\Tools\rclone.exe", r"C:\Tools\rclone.exe", "Other"),
            (r"\Device\HarddiskVolume5\Users\Public\rclone.exe", r"D:\Users\Public\rclone.exe", "User or temporary"),
            (r"\Device\HarddiskVolume44\Tools\rclone.exe", r"\Device\HarddiskVolume44\Tools\rclone.exe", "Unresolved"),
        ]
        existing = [r"C:\TOOLS\1\RCLONE.EXE", r"D:\Users\Public\rclone.exe", "RCLONE.EXE"]
        rows, _ = replay(files, [bam(name) for name, *_ in values], rules=[rule(1, r"^rclone\.exe$")],
                         Existing=existing)
        expected = [(f"{number}.pf", *case[2:]) for number, case in enumerate(cases)]
        expected += [(None, *value[1:]) for value in values]
        self.assertCountEqual(
            [(row["PrefetchFile"], row["OSPath"], row["LocationContext"], row["OnDisk"]) for row in rows],
            [(file, path, location, "Unknown" if path[1] != ":" else "Yes" if path in existing else "No")
             for file, path, location in expected])
        # The path as Windows recorded it stays visible.
        recorded = {row["OSPath"]: row["RecordedPath"] for row in rows}
        self.assertEqual(recorded[r"D:\TOOLS\2\RCLONE.EXE"], DATA + r"\TOOLS\2\RCLONE.EXE")
        self.assertEqual(recorded[r"C:\Tools\rclone.exe"], r"\Device\HarddiskVolume4\Tools\rclone.exe")

    def test_program_is_found_by_its_full_path_or_by_a_cut_name(self):
        name = "GOTORESOLVEEXTERNALMODULEHANDLER.EXE"
        files = [
            # The program reads a copy of itself before its own file is in the list.
            program("RCLONE.EXE", r"\DEVICE\HARDDISKVOLUME4\TOOLS\RCLONE.EXE",
                    [SYSTEM + r"\COPY\TOOLS\RCLONE.EXE", SYSTEM + r"\TOOLS\RCLONE.EXE"]),
            # Without a kernel path only the first 29 characters of the name are known.
            program(name, None, [SYSTEM + r"\TOOLS\XGOTORESOLVEEXTERNALMODULEHANDLER.EXE", SYSTEM + "\\" + name]),
        ]
        rows, _ = replay(files, rules=[rule(1, r"^(rclone|GoToResolveExternalModuleHandler)\.exe$")])
        self.assertCountEqual(places(rows), [("Prefetch", r"C:\TOOLS\RCLONE.EXE"), ("Prefetch", "C:\\" + name)])

    def test_bam_and_dam_have_a_user_and_a_time(self):
        path = r"\Device\HarddiskVolume4\Tools\rclone.exe"
        unknown = "S-1-5-21-9-9-9-1002"
        rows, coverage = replay(values=[
            bam(path, "2026-12-01T10:00:00Z"), bam(path, "2026-12-02T11:00:00Z", sid="S-1-5-18"),
            bam(path, "2026-12-03T12:00:00Z", service="dam", sid=unknown),
            # Numbers of Windows and an app from the Store
            dict(Name="SequenceNumber", Service="bam", SID=ANALYST, Type="DWORD", Value=7),
            bam("Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy"),
        ], rules=[rule(1, r"^rclone\.exe$")])
        self.assertCountEqual(
            [(row["Evidence"], row["SID"], row["User"], row["LastRun"]) for row in rows],
            [("BAM", ANALYST, "analyst", "2026-12-01T10:00:00Z"), ("BAM", "S-1-5-18", "SYSTEM", "2026-12-02T11:00:00Z"),
             ("DAM", unknown, unknown, "2026-12-03T12:00:00Z")])
        for row in rows:
            self.assertEqual([row[key] for key in ("RunCount", "FirstRun", "LastRunTimes", "PrefetchFile", "OpenedBy")],
                             [None] * 5)
        self.assertEqual((coverage["PrefetchFiles"], coverage["OldestPrefetch"], coverage["BamEntries"]), (0, None, 4))

    def test_dates_select_programs_by_every_recorded_run(self):
        runs = ("2026-12-05T10:00:00Z", "2026-12-01T10:00:00Z")
        files = [program("RCLONE.EXE", r"\DEVICE\HARDDISKVOLUME4\TOOLS\RCLONE.EXE", runs=runs,
                         created="2026-11-20T10:00:05Z")]
        values = [bam(r"\Device\HarddiskVolume4\Tools\rclone.exe", runs[0])]
        for after, before, expected in (
                ("2026-12-04", "2026-12-06", ["BAM", "Prefetch"]),
                ("2026-11-30", "2026-12-02", ["Prefetch"]),
                # The first run is older than the eight times that Windows keeps.
                (None, "2026-11-21", ["Prefetch"]),
                ("2026-12-02", "2026-12-04", []), ("2026-12-06", None, [])):
            with self.subTest(after=after, before=before):
                args = {key: f"{day}T00:00:00Z" for key, day in
                        (("DateAfter", after), ("DateBefore", before)) if day}
                rows, _ = replay(files, values, args, [rule(1, r"^rclone\.exe$")])
                self.assertEqual(sorted(row["Evidence"] for row in rows), expected)
                for row in rows:
                    self.assertEqual(row["LastRun"], runs[0])
        self.assertEqual((rows, _["PrefetchFiles"]), ([], 1))
        with self.assertRaisesRegex(AssertionError, "Invalid Execution DateAfter or DateBefore"):
            replay(files, values, dict(DateAfter="yesterday"))

    def test_opened_files_are_optional_and_name_their_program(self):
        library, tool = SYSTEM + r"\PROGRAMDATA\MIMILIB.DLL", SYSTEM + r"\TOOLS\RCLONE.EXE"
        files = [
            program("RUNDLL32.EXE", r"\DEVICE\HARDDISKVOLUME4\WINDOWS\SYSTEM32\RUNDLL32.EXE",
                    [SYSTEM + r"\WINDOWS\SYSTEM32\RUNDLL32.EXE", library, DATA + r"\MIMILIB.DLL"]),
            program("RCLONE.EXE", r"\DEVICE\HARDDISKVOLUME4\TOOLS\RCLONE.EXE", [tool, library],
                    runs=("2026-12-02T10:00:00Z", RUN)),
            # The parent process reads the file of the program that it starts.
            program("CMD.EXE", r"\DEVICE\HARDDISKVOLUME4\WINDOWS\SYSTEM32\CMD.EXE", [tool]),
        ]
        rules = [rule(1, r"^rclone\.exe$"), rule(2, r"^mimilib\.dll$")]
        started = [("RULE-1", "Prefetch", r"C:\TOOLS\RCLONE.EXE", None, 2)]
        opened = [("RULE-2", "Prefetch, opened file", r"C:\PROGRAMDATA\MIMILIB.DLL", r"C:\WINDOWS\SYSTEM32\RUNDLL32.EXE", 1),
                  ("RULE-2", "Prefetch, opened file", r"D:\MIMILIB.DLL", r"C:\WINDOWS\SYSTEM32\RUNDLL32.EXE", 1),
                  ("RULE-2", "Prefetch, opened file", r"C:\PROGRAMDATA\MIMILIB.DLL", r"C:\TOOLS\RCLONE.EXE", 2),
                  ("RULE-1", "Prefetch, opened file", r"C:\TOOLS\RCLONE.EXE", r"C:\WINDOWS\SYSTEM32\CMD.EXE", 1)]
        for args, expected in (({}, started), (dict(OpenedFiles="Y"), started + opened)):
            with self.subTest(args=args):
                rows, _ = replay(files, args=args, rules=rules)
                self.assertCountEqual([(row["RuleID"], row["Evidence"], row["OSPath"], row["OpenedBy"], row["RunCount"])
                                       for row in rows], expected)

    def test_quick_assist_and_policy_files_of_powershell(self):
        # A run of Quick Assist always counts. Its second rule needs an unusual folder.
        temp = SYSTEM + r"\USERS\ANALYST\APPDATA\LOCAL\TEMP"
        files = [program("POWERSHELL.EXE", r"\DEVICE\HARDDISKVOLUME4\WINDOWS\SYSTEM32\WINDOWSPOWERSHELL\V1.0\POWERSHELL.EXE", [
            temp + r"\__PSSCRIPTPOLICYTEST_3WAO4TWA.43X.PSM1", temp + r"\__PSSCRIPTPOLICYTEST_E2GWAHN0.J2O.PS1",
            temp + r"\__PSSCRIPTPOLICYTEST_PAYLOAD.PS1"])]
        store = (r"\Program Files\WindowsApps\MicrosoftCorporationII.QuickAssist_2.0.35.0_x64__8wekyb3d8bbwe"
                 r"\Microsoft.RemoteAssistance.QuickAssist\QuickAssist.exe")
        values = [bam(r"\Device\HarddiskVolume4" + path) for path in (store, r"\Tools\QuickAssist.exe")]
        retained = [("DR-MFT-RMM-098", "C:" + store), ("DR-MFT-RMM-098", r"C:\Tools\QuickAssist.exe"),
                    ("DR-MFT-RMM-099", r"C:\Tools\QuickAssist.exe"),
                    ("DR-MFT-SLOC-007", r"C:\USERS\ANALYST\APPDATA\LOCAL\TEMP\__PSSCRIPTPOLICYTEST_PAYLOAD.PS1")]
        suppressed = [("DR-MFT-RMM-099", "C:" + store)] + [
            ("DR-MFT-SLOC-007", r"C:\USERS\ANALYST\APPDATA\LOCAL\TEMP\__PSSCRIPTPOLICYTEST_" + name)
            for name in ("3WAO4TWA.43X.PSM1", "E2GWAHN0.J2O.PS1")]
        rows, _ = replay(files, values, dict(OpenedFiles="Y"), EXECUTION_RULES)
        self.assertCountEqual([(row["RuleID"], row["OSPath"]) for row in rows], retained)
        rows, _ = replay(files, values, dict(OpenedFiles="Y", SuppressWhitelisted="N"))
        self.assertCountEqual([(row["RuleID"], row["OSPath"]) for row in rows if row["Disposition"] == "Suppressed"],
                              suppressed)
        self.assertCountEqual([(row["RuleID"], row["OSPath"]) for row in rows if row["Disposition"] == "Retained"],
                              retained)

    def test_custom_expressions_keep_their_meaning(self):
        # The artifact joins expressions that start with ^ in one filter and the others in a second one.
        rules = [
            rule(1, r"^alpha\.exe$"), rule(2, r"^one\.exe$|^two\.exe$"), rule(3, r"^three\.exe$|four\.exe$"),
            rule(4, r"beta"), rule(5, r"(?-i)^Gamma\.exe$"), rule(6, r"^\QDelta.exe"),
            rule(7, r"^alpha\.exe$", PathRegex=r"\\Lab\\", IgnoreRegex=r"\\Approved\\"),
            rule(8, r"^omega\.exe$", PathRegex=r"\\Lab\\"),
            # These belong to other artifacts.
            rule(9, r"^alpha\.exe$", EntryType="Directory"), rule(10, r"."),
        ]
        rules.append(dict(rules[0], RuleID="RULE-11", Scope="Amcache"))
        names = {
            r"Tools\Alpha.exe": [1], r"Lab\alpha.exe": [1, 7], r"Lab\Approved\alpha.exe": [1], r"Tools\xalpha.exe": [],
            r"Tools\one.exe": [2], r"Tools\two.exe": [2], r"Tools\xtwo.exe": [], r"Tools\three.exe": [3],
            r"Tools\xthree.exe": [], r"Tools\xfour.exe": [3], r"Tools\alphabetagamma.exe": [4],
            r"Tools\Gamma.exe": [5], r"Tools\GAMMA.exe": [], r"Tools\Delta.exe": [6], r"Tools\DeltaXexe": [],
            r"Lab\omega.exe": [8], r"Tools\omega.exe": [], r"Lab\other.exe": [],
        }
        rows, _ = replay(values=[bam("\\Device\\HarddiskVolume4\\" + name) for name in names], rules=rules)
        self.assertCountEqual([(row["OSPath"], row["RuleID"]) for row in rows],
                              [("C:\\" + name, f"RULE-{number}") for name, numbers in names.items() for number in numbers])
        # The filter adds no closing \E to a single expression.
        rows, _ = replay(values=[bam("\\Device\\HarddiskVolume4\\" + name) for name in ("Delta.exe", "DeltaXexe")],
                         rules=[rule(1, r"^\QDelta.exe")])
        self.assertEqual([row["OSPath"] for row in rows], [r"C:\Delta.exe"])

    def test_custom_table_above_the_stored_row_limit(self):
        # Velociraptor moves larger results to the disk, where they can't be split into groups.
        rules = [rule(number, f"^unused{number}$") for number in range(1001)]
        for number in (0, 1000):
            rules[number]["KeywordRegex"] = r"^rclone\.exe$"
        rows, _ = replay(values=[bam(r"\Device\HarddiskVolume4\rclone.exe")], rules=rules)
        self.assertCountEqual([row["RuleID"] for row in rows], ["RULE-0", "RULE-1000"])

    def test_level_without_rules_logs_an_error(self):
        # No shipped rule is Critical. An empty result must not pass for a clean host.
        with self.assertRaisesRegex(AssertionError, r"No Execution rule matches CriticalityLevel \^Critical\$"):
            replay(values=[bam(r"\Device\HarddiskVolume4\rclone.exe")], args=dict(CriticalityLevel="^Critical$"))

    def test_notebooks_and_approved_remote_access(self):
        rmm = dict(Category="Remote Access Software", Detection="RMM - Example")
        rules = [rule(1, r"^agent\.exe$", **rmm), rule(2, r"^rclone\.exe$"), rule(3, r"^agent\.exe$", **rmm)]
        policy = dict(WhitelistID="WL-1", RuleID="RULE-3", Artifact="Execution", FilenameRegex=r"^agent\.exe$",
                      PathRegex=r"\\Program Files\\", MaxFileSize="", Disposition="Suppress", Reason="Test")
        table = io.StringIO()
        writer = csv.DictWriter(table, fieldnames=policy.keys())
        writer.writeheader()
        writer.writerow(policy)
        detections, coverage = replay(
            [program("AGENT.EXE", r"\DEVICE\HARDDISKVOLUME4\PROGRAM FILES\AGENT.EXE", runs=(RUN, RUN))],
            [bam(r"\Device\HarddiskVolume4\Program Files\agent.exe"), bam(r"\Device\HarddiskVolume5\agent.exe"),
             bam(r"\Device\HarddiskVolume4\rclone.exe", "2026-12-02T10:00:00Z")],
            dict(ApprovedRMMNameRegex="Example", ApprovedRMMPathRegex=r"\\Program Files\\", SuppressWhitelisted="N",
                 Whitelists=table.getvalue()),
            rules, Existing=[r"C:\rclone.exe"])
        disposition = {(row["OSPath"], row["RuleID"]): (row["RMMDisposition"], row["Disposition"]) for row in detections}
        self.assertEqual(disposition, {
            (r"C:\PROGRAM FILES\AGENT.EXE", "RULE-1"): ("Approved", "Retained"),
            (r"C:\PROGRAM FILES\AGENT.EXE", "RULE-3"): ("Approved", "Suppressed"),
            (r"C:\Program Files\agent.exe", "RULE-1"): ("Approved", "Retained"),
            (r"C:\Program Files\agent.exe", "RULE-3"): ("Approved", "Suppressed"),
            (r"D:\agent.exe", "RULE-1"): ("Review", "Retained"), (r"D:\agent.exe", "RULE-3"): ("Review", "Retained"),
            (r"C:\rclone.exe", "RULE-2"): ("Not applicable", "Retained")})

        definition = yaml.safe_load((ROOT / "vql/Execution.yaml").read_text(encoding="utf-8"))
        rows = {"Detections": detections, "Coverage": [coverage, dict(coverage, BamEntries=0)]}
        results = {
            cell["name"]: query(cell["template"].replace("source()", "parse_json_array(data=Rows)"), Rows=json.dumps(
                [dict(row, Fqdn="test.invalid") for row in rows[source["name"]]]))
            for source in definition["sources"] for cell in source["notebook"]}
        self.assertEqual({name: len(found) for name, found in results.items()}, {
            "Detection summary": 3, "File match summary": 4, "Deleted programs": 6, "RMM location summary": 4,
            "Whitelist suppression audit": 1, "Endpoints without records": 1})
        latest = results["File match summary"][0]
        self.assertEqual((latest["OSPath"], latest["RuleIDs"]), (r"C:\rclone.exe", ["RULE-2"]))
        self.assertEqual(results["Whitelist suppression audit"][0]["Total"], 2)


if __name__ == "__main__":
    unittest.main()
