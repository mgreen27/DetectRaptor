"""Offline feed, generated table and fallback checks for each weekly IOC pair."""

import csv
from contextlib import redirect_stdout
import io
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import requests
import yaml

from native_vql import BINARY, collect, stub

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import bootloaders
import hijacklibs
from build_mft_replay_coverage import regex_witness
from validate_mft import _split_top_level_alternatives


def check_pair(case, generator, template, artifact, parameter):
    table = (ROOT / "csv" / f"{generator.__name__}.csv").read_text(encoding="utf-8")
    source = (ROOT / "templates" / f"{template}.template").read_text(encoding="utf-8")
    shipped = (ROOT / "vql" / f"{artifact}.yaml").read_text(encoding="utf-8")
    lookup = "".join("        " + line for line in table.splitlines(True))
    case.assertEqual(shipped, source.replace("%splitme%", lookup))
    definition = yaml.safe_load(shipped)
    case.assertEqual(definition["name"], "DetectRaptor.Windows.Detection." + artifact)
    embedded, = [p["default"] for p in definition["parameters"] if p["name"] == parameter]
    case.assertEqual(embedded, table)
    reader = csv.DictReader(io.StringIO(table), strict=True)
    case.assertEqual(tuple(reader.fieldnames), generator.FIELDS)
    rows = list(reader)
    case.assertTrue(rows)
    for row in rows:
        case.assertNotIn(None, row)
        case.assertNotIn(None, row.values())
    return rows


def check_request_errors(case, generator):
    with tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()), \
            patch.object(requests, "get") as get:
        root = Path(directory)
        get.side_effect = requests.Timeout()
        with case.assertRaises(requests.Timeout):
            generator.main(root)
        get.assert_called_once_with(generator.URL, timeout=60)
        get.side_effect = None
        get.return_value = Mock(status_code=503)
        get.return_value.raise_for_status.side_effect = requests.HTTPError()
        with case.assertRaises(requests.HTTPError):
            generator.main(root)
        get.return_value = Mock(status_code=206)
        with case.assertRaisesRegex(ValueError, "HTTP 206"):
            generator.main(root)
        case.assertEqual(list(root.iterdir()), [])


class BootloaderTests(unittest.TestCase):
    def test_request_errors(self):
        check_request_errors(self, bootloaders)

    def test_bad_sample_between_valid_samples_rejects_entire_feed(self):
        sample = {"Filename": "", "MachineType": "AMD64", "SHA256": "A" * 64,
                  "Authentihash": {"SHA256": "B" * 64}}
        record = {"Id": "sample", "Category": "Revoked", "CVE": ["CVE-A", "CVE-B"],
                  "KnownVulnerableSamples": [sample]}
        row, = bootloaders.flatten([record])
        self.assertEqual(row[:6], ("CVE-A|CVE-B", "Revoked", "", "AMD64", "a" * 64, "b" * 64))
        for bad in (None, {}, dict(sample, SHA256="abc"), dict(sample, Authentihash={}),
                    dict(sample, SHA256="", Authentihash={"SHA256": ""})):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bootloaders.flatten([dict(record, KnownVulnerableSamples=[sample, bad, sample])])
        for invalid in ([], {}, [dict(record, KnownVulnerableSamples=[])], [dict(record, CVE="bad")]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                bootloaders.flatten(invalid)

    def test_shipped_bootloaders_pair(self):
        for row in check_pair(self, bootloaders, "Bootloaders", "Bootloaders", "IOCs"):
            self.assertTrue(row["Name"] and row["Category"] and row["BootloadersUrl"])
            self.assertTrue(row["SHA256"] or row["AuthentiSHA256"])
            for digest in (row["SHA256"], row["AuthentiSHA256"]):
                if digest:
                    self.assertRegex(digest, "^[a-f0-9]{64}$")


def hijack_feed(*rows):
    text = io.StringIO()
    writer = csv.DictWriter(text, fieldnames=hijacklibs.HEADER)
    writer.writeheader()
    writer.writerows(rows)
    return text.getvalue()


class HijackLibsTests(unittest.TestCase):
    row = {"Name": "demo.dll", "Vendor": "Example", "ExpectedLocations": "%SYSTEM32%, %SYSWOW64%",
           "VulnerableExecutablePath": "one.exe, two.exe", "VulnerableExecutableType": "Sideloading",
           "URL": "https://hijacklibs.net/entries/demo.html"}

    def test_request_errors(self):
        check_request_errors(self, hijacklibs)

    def test_malformed_partial_and_empty_feeds_fail(self):
        valid = hijack_feed(self.row)
        for text in ("", hijack_feed(), valid.replace("Vendor", "Changed"), valid + "bad,row\n",
                     valid + '"truncated', hijack_feed(self.row, dict(self.row, Name="")),
                     hijack_feed(dict(self.row, Name=r"invalid\E.dll")),
                     hijack_feed(dict(self.row, Name="folder/demo.dll")),
                     hijack_feed(dict(self.row, VulnerableExecutablePath="one.exe, ")),
                     hijack_feed(self.row, dict(self.row, VulnerableExecutableSHA256="abc")),
                     hijack_feed(dict(self.row, VulnerableExecutableType="Environment Variable"))):
            with self.subTest(text=text[-60:]), self.assertRaises((csv.Error, ValueError)):
                hijacklibs.parse_feed(text)

    def test_grouping_and_environment_exclusion(self):
        other = dict(self.row, VulnerableExecutablePath="three.exe",
                     VulnerableExecutableSHA256="a" * 64 + ", " + "b" * 64)
        env = dict(self.row, Name="other.dll", VulnerableExecutableType="Environment Variable")
        row, = hijacklibs.parse_feed(hijack_feed(self.row, other, env))
        self.assertEqual(row[:4], ["demo.dll", "Example", r"\\Windows\\System32|\\Windows\\SysWOW64",
                                   r"one\.exe|two\.exe|three\.exe"])
        self.assertEqual(row[5], "|" + other["VulnerableExecutableSHA256"])

    def test_blank_locations_do_not_create_empty_exclusion_alternatives(self):
        blank = dict(self.row, ExpectedLocations="")
        for rows in ((blank, self.row), (self.row, blank),
                     (dict(self.row, ExpectedLocations=" %SYSTEM32%, , %SYSWOW64%, "),)):
            with self.subTest(rows=rows):
                grouped, = hijacklibs.parse_feed(hijack_feed(*rows))
                self.assertEqual(grouped[2], r"\\Windows\\System32|\\Windows\\SysWOW64")
        grouped, = hijacklibs.parse_feed(hijack_feed(blank, dict(blank, ExpectedLocations=" ")))
        self.assertEqual(grouped[2], "")

    def mft_hits(self, paths, feed=None, lookalikes=(), inspect_metadata=False):
        # Exercise the shipped query through candidate selection and attribution.
        # Stop before PE inspection or supply inert metadata. No DLLs are needed.
        artifact = yaml.safe_load((ROOT / "vql/HijackLibsMFT.yaml").read_text())
        source, = artifact["sources"]
        source.pop("precondition")
        prefix, inspect = source["query"].split("SELECT HijackLibInfo,", 1)
        source["query"] = prefix + "SELECT OSPath, HijackLibInfo.DllName AS Name"
        if inspect_metadata:
            # Use the fixture path before the final separator as OriginalFilename.
            source["query"] += r"""
                , TRUE AS Folder, dict(Trusted='untrusted', SubjectName='Other') AS DllAuthenticode,
                dict(VersionInformation=dict(CompanyName='Other', LegalCopyright='Other',
                     ProductName='Other', OriginalFilename=regex_replace(
                         source=OSPath, re='''\\[^\\]+$''', replace=''))) AS DllInfo
            """
        source["query"] += " FROM hits"
        if inspect_metadata:
            source["query"] += inspect.split("FROM hits", 1)[1]
        if feed:
            data = io.StringIO()
            writer = csv.writer(data)
            writer.writerow(hijacklibs.FIELDS)
            writer.writerows(hijacklibs.parse_feed(feed))
            next(p for p in artifact["parameters"] if p["name"] == "AllCsv")["default"] = data.getvalue()
        times = {name + suffix: None for suffix in ("0x10", "0x30")
                 for name in ("LastModified", "LastAccess", "LastRecordChange", "Created")}
        mft = stub("Windows.NTFS.MFT", ["FileRegex"], [
            dict(EntryNumber=i, InUse=True, ParentEntryNumber=1, ReferenceCount=1,
                 FileName=re.split(r"[\\/]", path)[-1], FileSize=1, OSPath=path, SI_Lt_FN=False,
                 Lookalike=path in lookalikes, **times) for i, path in enumerate(paths)])
        mft["sources"][0]["query"] += """
            WHERE FileName =~ FileRegex
              AND (NOT Lookalike OR log(level='ERROR', message='Unexpected DLL candidate'))
        """
        return [(r["OSPath"], r["Name"]) for r in collect(artifact, mft)]

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_shipped_dlls_match_only_their_own_indicator(self):
        with (ROOT / "csv/hijacklibs.csv").open(newline="", encoding="utf-8") as stream:
            names = [r["DllName"] for r in csv.DictReader(stream)]
        expected = [("C:\\Fixture\\" + name.upper(), name) for name in names]
        self.assertCountEqual(self.mft_hits([p for p, _ in expected]), expected)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_expected_locations_match_the_complete_parent_directory(self):
        vendor = dict(self.row, Name="vendor.dll",
                      ExpectedLocations=r"C:\Vendor\App\,%PROGRAMFILES%\Vendor\%VERSION%")
        feed = hijack_feed(self.row, vendor)
        excluded = [
            r"C:\Windows\System32\demo.dll", r"D:\wInDoWs\SySwOw64\DEMO.DLL",
            r"\\.\C:\Windows\System32\demo.dll", r"\\?\C:\Windows\System32\demo.dll",
            r"\??\C:\Windows\System32\demo.dll", r"\\?\Volume{ab12-cdef}\Windows\System32\demo.dll",
            r"C:\\Windows\\System32\\demo.dll", r"C:/Windows/./System32/demo.dll",
            r"\Windows\SysWOW64\demo.dll", r"C:\Vendor\App\vendor.dll",
            r"D:\Program Files (x86)\Vendor\v1.2\vendor.dll",
        ]
        retained = [
            r"C:\Windows\System32Backup\demo.dll", r"C:\Fixture\Windows\System32\demo.dll",
            r"C:\Windows\SysWOW64\Child\demo.dll", r"C:\Fixture\Windows\SysWOW64\demo.dll",
            r"D:\Vendor\App\vendor.dll", r"C:\Vendor\AppBackup\vendor.dll",
            r"C:\Program Files\Vendor\v1.2\Child\vendor.dll",
        ]
        self.assertCountEqual(self.mft_hits(excluded + retained, feed),
                              [(path, path.rsplit("\\", 1)[-1]) for path in retained])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_shipped_expected_directories_and_system32_lookalikes(self):
        paths, expected = [], []
        with (ROOT / "csv/hijacklibs.csv").open(newline="", encoding="utf-8") as stream:
            for row in csv.DictReader(stream):
                name, locations = row["DllName"], row["ExpectedLocation"]
                if not locations:
                    continue
                for pattern in _split_top_level_alternatives(locations):
                    parent = regex_witness(pattern)
                    if parent.startswith("\\"):
                        parent = "C:" + parent
                    paths.append(parent + "\\" + name)
                if locations in (r"\\Windows\\System32", r"\\Windows\\System32|\\Windows\\SysWOW64"):
                    for parent in (r"C:\Windows\System32Backup", r"C:\Fixture\Windows\System32"):
                        paths.append(parent + "\\" + name)
                        expected.append((paths[-1], name))
        self.assertCountEqual(self.mft_hits(paths), expected)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_literal_names_and_expected_path_exclusions(self):
        feed = hijack_feed(self.row, dict(self.row, ExpectedLocations=""),
                           dict(self.row, Name="prefixdemo.dll", ExpectedLocations=""),
                           dict(self.row, Name="fixture+64[1].dll", ExpectedLocations=""))
        expected = [(r"C:\Fixture\DEMO.dll", "demo.dll"),
                    (r"C:\Fixture\prefixdemo.dll", "prefixdemo.dll"),
                    (r"C:\Fixture\fixture+64[1].DLL", "fixture+64[1].dll")]
        excluded = [r"C:\Windows\System32\demo.dll", r"C:\Windows\SysWOW64\demo.dll",
                    r"C:\Windows\WinSxS\prefixdemo.dll"]
        lookalikes = [r"C:\Fixture\demoXdll", r"C:\Fixture\fixture641.dll"]
        paths = [p for p, _ in expected] + excluded + lookalikes
        self.assertCountEqual(self.mft_hits(paths, feed, lookalikes), expected)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_pe_original_name_exclusion_requires_a_complete_literal_basename(self):
        name = "fixture+64[1].dll"
        feed = hijack_feed(dict(self.row, Name=name, ExpectedLocations=""))
        ignored = [name.upper(), "C:\\Vendor\\" + name, "Vendor/" + name]
        retained = ["prefix" + name, name + ".other", "fixture641.dll"]
        paths = [original + "\\" + name for original in ignored + retained]
        self.assertCountEqual(self.mft_hits(paths, feed, inspect_metadata=True),
                              [(original + "\\" + name, name) for original in retained])

    def test_shipped_hijacklibs_pair(self):
        rows = check_pair(self, hijacklibs, "Hijacklibs", "HijackLibsMFT", "AllCsv")
        names = [row["DllName"] for row in rows]
        self.assertEqual(names, sorted(set(names)))
        for row in rows:
            self.assertNotRegex(row["DllName"], r"[\\/]")
            for key in ("DllName", "Vendor", "ExecutablePath", "Type", "Url"):
                self.assertTrue(row[key].strip())
            self.assertNotIn("Environment Variable", row["Type"].split("|"))
            re.compile(row["ExpectedLocation"])
            for digest in re.split("[,|]", row["ExecutableSHA256"]):
                if digest:
                    self.assertRegex(digest.strip(), "^[a-fA-F0-9]{64}$")
