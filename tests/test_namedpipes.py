"""Replay named pipe handles and Sysmon pipe events against the shipped rules."""

import unittest

import yaml

from native_vql import BINARY, ROOT, collect, stub


SYSTEM32 = "C:\\Windows\\System32\\"
SEARCH = SYSTEM32 + "SearchIndexer.exe"
SVCHOST = SYSTEM32 + "svchost.exe"
WEBSENSE = "C:\\Program Files\\Websense\\Websense Endpoint\\wepsvc.exe"


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class NamedPipesTests(unittest.TestCase):
    def scan(self, pipes):
        """Return the detections of each (pipe, program) for an open handle, for
        Sysmon event 17 (pipe created) and for event 18 (pipe connected)."""
        artifact = yaml.safe_load((ROOT / "vql/NamedPipes.yaml").read_text())
        artifact["sources"][0].pop("precondition")
        handles = [dict(ProcPid=i, ProcName=(image or "").split("\\")[-1], Exe=image, Type="File",
                        Name="\\Device\\NamedPipe\\" + pipe) for i, (pipe, image) in enumerate(pipes)]
        events = [dict(EventID=code, EventTime=1, EventData=dict(ProcessId=i, Image=image, PipeName="\\" + pipe))
                  for i, (pipe, image) in enumerate(pipes) for code in (17, 18)]
        rows = collect(artifact, stub("Windows.System.Handles", ["Files"], handles),
                       stub("Windows.EventLogs.EvtxHunter", ["EvtxGlob", "IdRegex"], events))
        found = {(pipe, image): {} for pipe, image in pipes}
        for row in rows:
            case = found[pipes[row["ProcPid"]]]
            self.assertNotIn(row["Type"], case)
            case[row["Type"]] = row["Detection"]
        return found

    def assert_not_reported(self, pipes):
        for case, rows in self.scan(pipes).items():
            with self.subTest(case=case):
                self.assertEqual(rows, {})

    def assert_reported(self, pipes):
        for case, rows in self.scan(pipes).items():
            with self.subTest(case=case):
                self.assertEqual(set(rows), {"FileHandle", "SysmonCreated", "SysmonConnected"})

    def test_windows_and_forcepoint_programs_keep_their_own_pipes(self):
        self.assert_not_reported([
            ("SearchTextHarvester", SEARCH),
            ("SearchTextHarvester", SEARCH.lower()),
            ("scerpc", SVCHOST),
            ("scerpc", SYSTEM32 + "services.exe"),
            ("scerpc", SYSTEM32 + "CxUIUSvc64.exe"),
            ("DserNamePipeR1", WEBSENSE),
            ("DserNamePipeW1", WEBSENSE.replace("Program Files", "Program Files (x86)")),
        ])

    def test_other_programs_are_reported_for_the_same_pipes(self):
        self.assert_reported([
            ("SearchTextHarvester", "C:\\Temp\\SearchIndexer.exe"),
            ("SearchTextHarvester", "C:\\Temp\\Windows\\System32\\SearchIndexer.exe"),
            ("SearchTextHarvester", SEARCH + ".exe"),
            ("SearchTextHarvester", SVCHOST),
            # The program of a handle is unknown, or a remote host connects.
            ("SearchTextHarvester", None),
            ("SearchTextHarvester", "System"),
            ("scerpc", "C:\\ProgramData\\Windows\\System32\\svchost.exe"),
            ("scerpc", SYSTEM32 + "rundll32.exe"),
            ("DserNamePipeR1", "C:\\Users\\Public\\Websense\\wepsvc.exe"),
            ("DserNamePipeR1", SVCHOST),
        ])

    def test_numbered_cobalt_strike_names_are_reported_for_every_program(self):
        # The profiles add two random hex digits. An injected beacon has the
        # path of a trusted program.
        self.assert_reported([
            ("SearchTextHarvester7a", SEARCH),
            ("SearchTextHarvester42", SVCHOST),
            ("scerpc_7a", SVCHOST),
            ("scerpc42", SYSTEM32 + "services.exe"),
            ("DserNamePipe7a", SVCHOST),
            # An exception of one rule has no effect on the other rules.
            ("msagent_7a", SEARCH),
            ("status_42", SVCHOST),
        ])

    def test_ssh_beacon_has_its_own_detection(self):
        found = self.scan([("postex_ssh_1a2b", SVCHOST), ("postex_1a2b", SVCHOST)])
        self.assertEqual([rows["FileHandle"] for rows in found.values()], [
            "Cobalt Strike: Default SSH beacon", "Cobalt Strike: Default Post Exploitation job (v4.2+)"])


if __name__ == "__main__":
    unittest.main()
