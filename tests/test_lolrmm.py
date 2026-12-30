"""Validate generated LOLRMM prefilters and replay the standalone artifact."""

import csv
from pathlib import Path
import sys
import tempfile
import unittest

import yaml

from native_vql import BINARY, collect, query, stub


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import lolrmm

FEED = ROOT / "csv" / "lolrmm.csv"


def product(path):
    return {
        "Name": "Controlio",
        "Details": {"InstallationPaths": [path]},
        "Artifacts": {"Network": [{"Domains": ["example.test"]}]},
    }


class LolRMMTests(unittest.TestCase):
    def test_controlio_launcher_ranges(self):
        for suffix in ("exe", "pkg"):
            row = lolrmm.build_row(product(f"wec_launcher_[a-Z0-9]*_.{suffix}"))
            for first in ("a", "B", "7"):
                self.assertRegex(f"wec_launcher_{first}7_.{suffix}", row["PathRegex"])
            self.assertNotRegex(f"wec_launcher_!_.{suffix}", row["PathRegex"])

    def test_bad_refresh_preserves_prior_feed(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "lolrmm.csv"
            lolrmm.build_csv([product("launcher.exe")], output)
            prior = output.read_bytes()
            for data in ([], {"error": "unavailable"},
                         [product("good.exe"), product("[z-a].exe")],
                         [product("*")], [product("")]):
                with self.subTest(data=data):
                    with self.assertRaises(ValueError):
                        lolrmm.build_csv(data, output)
                    self.assertEqual(output.read_bytes(), prior)

    def test_checked_in_feed(self):
        with FEED.open(encoding="utf-8", newline="") as handle:
            lolrmm.validate_rows(list(csv.DictReader(handle)))

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_native_patterns_and_unions(self):
        # Native VQL can return false and exit zero for an invalid regex.
        # Add a known matching alternative so every pattern must produce true.
        expressions = """
            LET feed <= SELECT Name, PathRegex, DomainRegex FROM parse_csv(filename=FeedPath)
            LET checks = SELECT * FROM chain(
                fields={ SELECT * FROM feed },
                combined={
                  SELECT join(array=filter(list=feed.Name, regex='^[^$]'),sep='|') AS Name,
                    join(array=filter(list=feed.PathRegex, regex='^[^$]'),sep='|') AS PathRegex,
                    join(array=filter(list=feed.DomainRegex, regex='^[^$]'),sep='|') AS DomainRegex
                  FROM scope()
                })
            SELECT Name, 'DR_PROBE' =~ ('DR_PROBE|' + Name) AS NameOK,
                'DR_PROBE' =~ ('DR_PROBE|' + PathRegex) AS PathOK,
                'DR_PROBE' =~ ('DR_PROBE|' + DomainRegex) AS DomainOK
            FROM checks
        """
        results = query(expressions, FeedPath=FEED)
        with FEED.open(encoding="utf-8", newline="") as handle:
            self.assertEqual(len(results), len(list(csv.DictReader(handle))) + 1)
        for row in results:
            self.assertTrue(row["NameOK"] and row["PathOK"] and row["DomainOK"], row)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_shipped_query_with_windows_sources(self):
        self.replay(FEED)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_cached_feed_with_reversed_range(self):
        with tempfile.TemporaryDirectory() as directory:
            old_feed = Path(directory) / "old.csv"
            current = FEED.read_bytes()
            self.assertIn(b"wec_launcher_[a-zA-Z0-9]", current)
            old_feed.write_bytes(current.replace(b"wec_launcher_[a-zA-Z0-9]", b"wec_launcher_[a-Z0-9]"))
            self.replay(old_feed)

    def collect_rows(self, feed, installs, paths, domains=()):
        artifact = yaml.safe_load((ROOT / "vql" / "LolRMM.yaml").read_text(encoding="utf-8"))
        artifact.pop("tools")  # Avoid eager downloads. Only replace the external data sources.
        programs = [
            dict(DisplayName="Helpdesk Fixture", InstallLocation=location,
                 Publisher="Fixture", DisplayVersion="1", InstallSource="Fixture",
                 UninstallString="Remove", InstallDate="20250101")
            for location in installs
        ]
        processes = [dict(Pid=i, Name=path.split("\\")[-1], Exe=path,
                          CommandLine=path, Authenticode={}) for i, path in enumerate(paths, 1)]
        dns = [dict(Name=name, Record="192.0.2.10", RecordType="A", TTL=60) for name in domains]
        return collect(
            artifact,
            stub("Generic.Utils.FetchBinary", ["ToolName", "IsExecutable"], [{"OSPath": str(feed)}]),
            stub("Windows.Sys.Programs", [], programs),
            stub("Windows.System.Pslist", [], processes),
            stub("Windows.System.DNSCache", [], dns),
        )

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_install_and_process_paths_match_complete_components(self):
        unconnected = [r"C:\Program Files" + "\\" + folder
                       for folder in ("TestMate", "RustDesktopStudio", "RustDeskBackup",
                                      "RustDesk.old", "NetBirdwatcher")]
        installs = [(f"C:\\Program Files\\{name}{suffix}", name)
                    for name in ("AnyDesk", "TeamViewer", "RustDesk") for suffix in ("", "\\")]
        processes = [
            (r"C:\Program Files\RustDesk\bin\Service.exe", "RustDesk"),
            (r"C:\Program Files\TeamViewer\Child.exe", "TeamViewer"),
            (r"C:\Fixture\TeamViewerHost.exe", "TeamViewer"),
            (r"C:\Fixture\tmate.exe", "tmate"),
            (r"C:\Fixture\NetBird.exe", "NetBird"),
        ]
        rows = self.collect_rows(
            FEED,
            unconnected + [path for path, _ in installs],
            [path + r"\Reporter.exe" for path in unconnected] +
            [r"C:\Fixture\TestMate.exe", r"C:\Fixture\NetBirdwatcher.exe"] +
            [path for path, _ in processes],
        )
        self.assertCountEqual(
            [(r["Event"].get("InstallLocation") or r["Event"]["Exe"], r["Name"]) for r in rows],
            installs + processes,
        )

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_connect_exe_requires_its_own_product_directory(self):
        expected = [
            (r"C:\Program Files\Adobe\Adobe Connect\Connect.exe", "Adobe Connect"),
            (r"C:\Program Files\MSP360\bin\CONNECT.EXE", "MSP360"),
            (r"C:\Program Files\Zoho Assist\Connect.exe", "Zoho Assist"),
            (r"C:\Fixture\ConnectDetector.exe", "Adobe Connect"),
            (r"C:\Fixture\CloudRaCmd.exe", "MSP360"),
            (r"C:\Fixture\ZMAgent.exe", "Zoho Assist"),
        ]
        controls = [
            r"C:\Program Files\SampleSuite\Connect.exe",
            r"C:\Program Files\OtherAdobe Connect\Connect.exe",
            r"C:\Program Files\MSP360Backup\Connect.exe",
            r"C:\Program Files\Zoho Assistant\Connect.exe",
        ]
        rows = self.collect_rows(FEED, [], controls + [path for path, _ in expected])
        self.assertCountEqual([(r["Event"]["Exe"], r["Name"]) for r in rows], expected)

    def replay(self, feed):
        paths = [
            r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe",
            r"C:\Fixture\TakeControl.exe",
            r"C:\Fixture\BASupAppElev.exe",
            r"C:\Fixture\wisshell.exe",
            r"C:\Fixture\wec_launcher_B7_.exe",
            r"C:\Fixture\unrelated-fixture.exe",
        ]
        results = self.collect_rows(
            feed, ["C:\\Program Files (x86)\\AnyDesk\\"], paths,
            ("boot.net.anydesk.com", "unrelated.example"),
        )
        self.assertCountEqual(
            [(r["Name"], r["Event"].get("ProcessName"), r["Event"].get("DisplayName"),
              r["Event"].get("DNSName")) for r in results],
            [
                ("AnyDesk", None, "Helpdesk Fixture", None),
                ("AnyDesk", "AnyDesk.exe", None, None),
                ("BeAnyWhere", "TakeControl.exe", None, None),
                ("BeAnyWhere", "BASupAppElev.exe", None, None),
                ("RES Automation Manager", "wisshell.exe", None, None),
                ("Controlio", "wec_launcher_B7_.exe", None, None),
                ("AnyDesk", None, None, "boot.net.anydesk.com"),
            ],
        )
