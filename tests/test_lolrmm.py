"""Validate generated LOLRMM prefilters and replay the standalone artifact."""

import csv
import json
from pathlib import Path
import re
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

    def collect_rows(self, feed, installs, paths, domains=(), displays=(), programs=()):
        artifact = yaml.safe_load((ROOT / "vql" / "LolRMM.yaml").read_text(encoding="utf-8"))
        artifact.pop("tools")  # Avoid eager downloads. Only replace the external data sources.
        programs = list(programs) + [("Helpdesk Fixture", location) for location in installs]
        programs.extend((name, r"C:\Fixture") for name in displays)
        programs = [
            dict(DisplayName=display, InstallLocation=location,
                 Publisher="Fixture", DisplayVersion="1", InstallSource="Fixture",
                 UninstallString="Remove", InstallDate="20250101")
            for display, location in programs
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
    def test_shared_installer_directories_do_not_assign_unrelated_products(self):
        # The same vendor may ship unrelated applications. TightVNC's own
        # directory is also listed under two other products in the feed.
        cases = [
            ("Yandex Browser", r"C:\Users\Alice\AppData\Local\Yandex\YandexBrowser\Application", []),
            ("Yandex Browser", r"C:\Program Files (x86)\Yandex\YandexBrowser", []),
            ("Yandex Browser", r"C:\Program Files\Yandex\YandexBrowser", []),
            ("ServiceDesk Plus", r"C:\ManageEngine\ServiceDesk", []),
            ("ManageEngine ServiceDesk Plus", r"C:\Program Files\ManageEngine\ServiceDesk",
             ["ManageEngine", "ManageEngine ServiceDesk Plus"]),
            ("TightVNC", r"C:\Program Files\TightVNC", ["TightVNC"]),
            ("TightVNC", r"C:\Program Files\TightVNC\bin", ["TightVNC"]),
        ]
        rows = self.collect_rows(FEED, [], [], programs=[(n, p) for n, p, _ in cases])
        self.assertCountEqual(
            [(r["Event"]["InstallLocation"], r["Name"]) for r in rows],
            [(path, label) for _, path, labels in cases for label in labels],
        )

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_shared_install_paths_accept_product_name_or_specific_subdirectory(self):
        matches = [
            ("Yandex.Disk", r"C:\Program Files (x86)\Yandex"),
            ("Free Tools Launcher", r"C:\ManageEngine\bin"),
            ("TigerVNC", r"C:\Program Files\TightVNC"),
            ("SmartCode Web VNC", r"C:\Legacy\TightVNC\bin"),
        ]
        paths = [
            (r"C:\Users\Alice\AppData\Local\Yandex\YandexDisk2", "Yandex.Disk"),
            (r"C:\Program Files (x86)\Yandex\Yandex.Disk\bin", "Yandex.Disk"),
            (r"C:\Program Files\ManageEngine\ManageEngine Free Tools\Launcher", "Free Tools Launcher"),
            (r"C:\Legacy\TightVNC\TigerVNC", "TigerVNC"),
            (r"C:\Legacy\TightVNC\SmartCode Web VNC\bin", "SmartCode Web VNC"),
        ]
        controls = [
            r"C:\Legacy\Yandex\YandexDiskBackup", r"C:\Legacy\ManageEngine\Free ToolsBackup",
            r"C:\Legacy\TightVNC\TigerVNCBackup", r"C:\Legacy\TightVNC\SmartCode Web VNCBackup",
        ]
        rows = self.collect_rows(FEED, controls + [path for path, _ in paths], [], programs=matches)
        self.assertCountEqual(
            [(r["Event"]["InstallLocation"], r["Name"]) for r in rows],
            # "VNC" also matches the full token in "SmartCode Web VNC".
            [(path, label) for label, path in matches] + paths +
            [(r"C:\Legacy\TightVNC\bin", "VNC")],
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

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_every_feed_label_recognizes_its_own_program(self):
        with FEED.open(encoding="utf-8", newline="") as handle:
            names = {row["Name"] for row in csv.DictReader(handle)}
        rows = self.collect_rows(FEED, [], [], displays=sorted(names))
        # Some labels also contain shorter product names or parent brands.
        self.assertEqual({r["Name"] for r in rows if r["Name"] == r["Event"]["DisplayName"]}, names)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_program_labels_are_literal_with_version_boundaries(self):
        label = "RG System (RG Supervision)"
        expected = [
            (label, label),
            ("RG System RG Supervision", label),  # Previously recognized spelling.
            (label + " 2.1 (x64)", label),
            ("Acme Yandex.Disk 3.2", "Yandex.Disk"),
            ("rustdesk", "RustDesk"),
            ("TeamViewer15", "TeamViewer"),
            ("TeamViewer v15.0.1", "TeamViewer"),
            ("AnyDesk (x64)", "AnyDesk"),
            ("MSP360", "MSP360"),
            ("HopToDesk", "HopToDesk"),
            ("ToDesk", "ToDesk"),
        ]
        controls = [
            "YandexXDisk", "NotRustDesk", "RustDeskBackup", "TestMate",
            "TeamViewer3D", "MSP3600", "Autodesk", "FastPuTTYClone",
        ]
        names = controls + [display for display, _ in expected]
        rows = self.collect_rows(FEED, [], [], displays=names)
        self.assertCountEqual([(r["Event"]["DisplayName"], r["Name"]) for r in rows], expected)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_reviewed_program_aliases_are_complete_labels(self):
        aliases = [
            ("TeamViewerHost", "TeamViewer"),
            ("NinjaRMMAgent", "NinjaRMM"),
            ("AteraAgent", "Atera"),
            ("LavawallWin", "Lavawall"),
            ("RdViewerPro", "RdViewer"),
            ("TaniumClient", "Tanium"),
            ("TrustConnectAgent", "TrustConnect"),
            ("VNCViewer", "VNC"),
            ("RemotePCService", "RemotePC"),
            ("SimpleHelpCustomer", "SimpleHelp"),
        ]
        expected = aliases + [("TeamViewerHost 15.0", "TeamViewer"), ("ateraagent v2.1", "Atera")]
        controls = ["PuTTYTray", "TestMate", "RustDeskBackup", "TeamViewerHost 15.0beta"]
        for alias, _ in aliases:
            controls.extend(["Not" + alias, alias + "Backup", alias + " Uninstaller"])
        rows = self.collect_rows(FEED, [], [], displays=controls + [alias for alias, _ in expected])
        # The feed can have separate indicator sets for the same product.
        self.assertEqual({(r["Event"]["DisplayName"], r["Name"]) for r in rows}, set(expected))
        programs = [(alias, "C:\\Program Files\\" + alias) for alias, _ in aliases]
        rows = self.collect_rows(FEED, [], [], programs=programs)
        self.assertEqual({(r["Event"]["DisplayName"], r["Name"]) for r in rows}, set(aliases))

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_shared_dns_retains_matches_with_low_specificity(self):
        github = ("GLPI Agent", "Komari", "Nezha")
        shared = {
            "github.com": github, "api.github.com": github, "codeload.github.com": github,
            "raw.githubusercontent.com": ("Komari", "Nezha"),
            "objects.githubusercontent.com": ("GLPI Agent",),
            "ghcr.io": ("Komari",),
            "mail.zoho.com": ("Zoho Assist",), "accounts.zoho.com": ("Zoho Assist",),
            "help.zoho.com": ("Zoho Assist",), "MAIL.ZOHO.COM.AU": ("Zoho Assist",),
        }
        standard = {
            "assist.zoho.com": ("Zoho Assist",), "gateway.zohoassist.com": ("Zoho Assist",),
            "api.rustdesk.com": ("RustDesk",), "app.atera.com": ("Atera",),
            "nezhahq.github.io": ("Nezha",),
        }
        expected = [(host + dot, product, level)
                    for level, hosts in [("Low", shared), ("Standard", standard)]
                    for host, products in hosts.items() for product in products for dot in ("", ".")]
        domains = {host for host, _, _ in expected} | {"notgithub.com", "github.com..", "notzoho.com"}
        rows = self.collect_rows(FEED, [], [], domains=sorted(domains))
        self.assertCountEqual(
            [(r["Event"]["DNSName"], r["Name"], r.get("DNSSpecificity")) for r in rows],
            expected,
        )

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_shared_dns_stays_separate_in_summary_and_cannot_set_product_tags(self):
        artifact = yaml.safe_load((ROOT / "vql" / "LolRMM.yaml").read_text(encoding="utf-8"))
        notebooks = {n["name"]: n["template"] for n in artifact["sources"][-1]["notebook"]}

        def replay(template):
            # Replace collection sources and the server label operation with inert data.
            for suffix, key in [("", "Programs"), ("/Processes", "Processes"),
                                ("/ResolvedDomains", "Domains")]:
                template = template.replace(
                    f'source(artifact="{artifact["name"]}{suffix}")', f"parse_json_array(data={key})")
            template = template.replace("LET DoIt = False", "LET DoIt = True").replace(
                "label(client_id=ClientId,op='set',labels='RMM:' + Name)", "'TAG:' + Name")
            self.assertNotIn("label(", template)
            return query(
                template,
                Programs=json.dumps([dict(Name="Atera", Event=dict(DisplayName="AteraAgent"))]),
                Processes=json.dumps([dict(Name="VNC", Event=dict(Exe="vncviewer.exe"))]),
                Domains=json.dumps([
                    dict(Name="Zoho Assist", Description="Test", DNSSpecificity=level,
                         Event=dict(DNSName=host, Record=ip))
                    for host, level, ip in [
                        ("assist.zoho.com", "Standard", "192.0.2.1"),
                        ("mail.zoho.com.", "Low", "192.0.2.2"),
                    ]
                ]),
            )

        summary = replay(notebooks["DNS resolver RMM summary"])
        self.assertCountEqual(
            [(r["DNSSpecificity"], r["DNSNames"], r["Records"]) for r in summary],
            [("Low", ["mail.zoho.com."], ["192.0.2.2"]),
             ("Standard", ["assist.zoho.com"], ["192.0.2.1"])],
        )
        rows = replay(notebooks["Add Tags and stack all results"])
        self.assertEqual(len(rows), 4)
        self.assertCountEqual([r["Tag"] for r in rows if r["Tag"].startswith("TAG:")],
                              ["TAG:Atera", "TAG:VNC", "TAG:Zoho Assist"])
        for row in rows:
            if row.get("DNSSpecificity") == "Low":
                self.assertNotIn("TAG:", row["Tag"])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_dns_respects_labels_root_dot_wildcards_and_exact_ips(self):
        expected = [
            ("rustdesk.com", "RustDesk"),
            ("RustDesk.COM.", "RustDesk"),
            ("api.rustdesk.com.", "RustDesk"),
            ("custom.rustdesk.com", "RustDesk"),
            ("relay.net.anydesk.com.", "AnyDesk"),
            ("edge.client.teamviewer.com.", "TeamViewer"),
            ("RADMIN.COM.", "RAdmin"),
            ("192.3.95.152", "NetBird"),
            ("api.hoptodesk.com", "HopToDesk"),
            ("hoptodesk.com.", "HopToDesk"),
            ("todesk.com.", "ToDesk"),
        ]
        controls = [
            "notrustdesk.com", "notradmin.com.", "not-rustdesk.com.",
            "rustdesk.com.example", "rustdesk.com..", "bad..rustdesk.com",
            "host.192.3.95.152", "1192.3.95.152", "net.anydesk.com",
        ]
        domains = controls + [name for name, _ in expected]
        rows = self.collect_rows(FEED, [], [], domains)
        self.assertCountEqual([(r["Event"]["DNSName"], r["Name"]) for r in rows], expected)
        for row in rows:
            self.assertRegex(row["Event"]["DNSName"], re.compile(row["HitRegex"]["DomainRegex"], re.I))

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
