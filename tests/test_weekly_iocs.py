"""Offline feed, generated table and fallback checks for each weekly IOC pair."""

import csv
from contextlib import redirect_stdout
import io
import json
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

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_blank_bootloader_digests_cannot_select_files_or_add_attribution(self):
        raw, auth, other = ("A" * 64, "B" * 64, "F" * 64)
        records = [
            dict(Id=name, Category="Revoked", CVE=[name], KnownVulnerableSamples=[
                dict(Filename="", MachineType="AMD64", SHA256=a, Authentihash={"SHA256": b})])
            for name, a, b in (("raw", raw, ""), ("auth", "", auth),
                               ("other-raw", "C" * 64, ""), ("other-auth", "", "D" * 64))
        ]
        data = io.StringIO()
        writer = csv.writer(data)
        writer.writerow(bootloaders.FIELDS)
        writer.writerows(bootloaders.flatten(records))
        cases = [
            ("raw-only", raw, ""), ("auth-only", "", auth), ("both", raw, auth),
            ("no-pe", raw, None), ("no-hash", None, auth), ("blank", "", ""),
            ("unknown-raw", other, ""), ("unknown-auth", "", other),
            ("wrong-algorithm", auth, raw), ("missing", None, None),
        ]
        files = stub("Fixture.Efi", [], [
            dict(OSPath=path, Hash=dict(SHA256=a) if a is not None else None,
                 PEInfo=dict(AuthenticodeHash=dict(SHA256=b)) if b is not None else None,
                 PartitionInfo={}, Size=1, Mtime=None, Atime=None, Ctime=None, Btime=None,
                 FirstCluster=1, Attr=0, IsDeleted=False, ShortName="", Authenticode=None)
            for path, a, b in cases])
        # Swap out physical device reads and retain both shipped matching stages.
        artifact = yaml.safe_load((ROOT / "vql/Bootloaders.yaml").read_text())
        source, = artifact["sources"]
        table, device = source["query"].split("LET efi =", 1)
        scan, final = device.split("})", 1)
        hits = table + "LET hits = SELECT * FROM Artifact.Fixture.Efi() WHERE " + scan.rsplit("WHERE ", 1)[1]
        source["query"] = hits + "\nSELECT OSPath FROM hits"
        args = {"IOCs": data.getvalue()}
        self.assertCountEqual([r["OSPath"] for r in collect(artifact, files, args=args)],
                              ["raw-only", "auth-only", "both", "no-pe", "no-hash"])
        source["query"] = hits + final
        self.assertCountEqual(
            [(r["OSPath"], r["Detection"]["Name"]) for r in collect(artifact, files, args=args)],
            [("raw-only", "raw"), ("auth-only", "auth"), ("both", "raw"), ("both", "auth"),
             ("no-pe", "raw"), ("no-hash", "auth")])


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
                     hijack_feed(dict(self.row, Vendor="Example| ")),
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

    def mft_hits(self, paths, feed=None, lookalikes=(), metadata=None):
        # Exercise the shipped query through candidate selection and attribution.
        # Stop before PE inspection or supply inert metadata. No DLLs are needed.
        artifact = yaml.safe_load((ROOT / "vql/HijackLibsMFT.yaml").read_text())
        source, = artifact["sources"]
        source.pop("precondition")
        prefix, inspect = source["query"].split("SELECT HijackLibInfo,", 1)
        source["query"] = prefix + "SELECT OSPath, HijackLibInfo.DllName AS Name"
        if metadata:
            self.assertEqual(len(paths), len(metadata))
            artifact["parameters"].append(dict(name="Metadata", default=json.dumps(metadata)))
            source["query"] = "LET Fixtures <= parse_json_array(data=Metadata)\n" + source["query"]
            source["query"] += """
                , TRUE AS Folder, Fixtures[EntryNumber] AS DllAuthenticode,
                dict(VersionInformation=Fixtures[EntryNumber]) AS DllInfo
            """
        source["query"] += " FROM hits"
        if metadata:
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
    def test_results_carry_every_timestamp_the_notebook_reads(self):
        artifact = yaml.safe_load((ROOT / "vql/HijackLibsMFT.yaml").read_text())
        source, = artifact["sources"]
        source.pop("precondition")
        # Replace the two Windows checks. Both files are empty, so no DLL is needed.
        for call, value in (("parse_pe(file=OSPath)", "dict(Empty=TRUE)"),
                            ("authenticode(filename=OSPath)", "dict(Trusted='untrusted')")):
            self.assertEqual(source["query"].count(call), 1)
            source["query"] = source["query"].replace(call, value)
        times = {name + suffix: f"{name}{suffix}" for suffix in ("0x10", "0x30")
                 for name in ("LastModified", "LastAccess", "LastRecordChange", "Created")}
        with tempfile.TemporaryDirectory() as directory:
            for name in ("version.dll", "host.exe"):
                (Path(directory) / name).touch()
            mft = stub("Windows.NTFS.MFT", ["FileRegex"], [
                dict(EntryNumber=1, InUse=True, ParentEntryNumber=1, ReferenceCount=1, FileSize=1,
                     FileName="version.dll", OSPath=f"{directory}/version.dll", SI_Lt_FN=False, **times)])
            row, = collect(artifact, mft)
        fields = set(re.findall(r"\b(SITimestamps|FNTimestamps)\.(\w+)",
                                "".join(cell["template"] for cell in source["notebook"])))
        self.assertEqual(len(fields), 4)
        for column, name in fields:
            self.assertEqual(row[column][name], name)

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
                    # The CSV keeps the per-user placeholder. Supply one
                    # concrete profile when constructing a witness for it.
                    parent = regex_witness(pattern).replace("%USERPROFILE%", r"\Users\Fixture")
                    if parent.startswith("\\"):
                        parent = "C:" + parent
                    paths.append(parent + "\\" + name)
                if locations in (r"\\Windows\\System32", r"\\Windows\\System32|\\Windows\\SysWOW64"):
                    for parent in (r"C:\Windows\System32Backup", r"C:\Fixture\Windows\System32"):
                        paths.append(parent + "\\" + name)
                        expected.append((paths[-1], name))
        self.assertCountEqual(self.mft_hits(paths), expected)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_per_user_locations_require_one_profile_and_the_exact_parent(self):
        feed = hijack_feed(dict(self.row, ExpectedLocations=r"%userprofile%\anaconda3, %SYSTEM32%"))
        excluded = [r"C:\Users\Example\anaconda3\demo.dll", r"D:\Users\Example User\AnaConda3\demo.dll",
                    r"\\?\C:\Users\user.name\anaconda3\demo.dll", r"C:\Windows\System32\demo.dll"]
        retained = [r"C:\Users\Example\anaconda3\Child\demo.dll",
                    r"C:\Users\Example\anaconda3.old\demo.dll",
                    r"C:\Users\Example\Downloads\anaconda3\demo.dll",
                    r"C:\Users\..\anaconda3\demo.dll",
                    r"C:\Fixture\Users\Example\anaconda3\demo.dll",
                    r"C:\Users\anaconda3\demo.dll", r"C:\Other\Example\anaconda3\demo.dll"]
        self.assertCountEqual(self.mft_hits(excluded + retained, feed),
                              [(path, "demo.dll") for path in retained])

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
    def test_version_information_never_suppresses_an_unexpected_dll(self):
        name = "fixture+64[1].dll"
        feed = hijack_feed(dict(self.row, Name=name, ExpectedLocations="", Vendor="Notepad++"))
        # A file can claim its own name or the expected vendor in any version field.
        metadata = []
        for trust, subject in (("untrusted", "Notepad++"), ("trusted", "Unrelated")):
            for key, value in (("CompanyName", "Notepad++"), ("ProductName", "Notepad++"),
                               ("LegalCopyright", "Copyright Notepad++"),
                               ("OriginalFilename", name.upper()),
                               ("OriginalFilename", "C:\\Vendor\\" + name),
                               ("OriginalFilename", "Vendor/" + name),
                               ("OriginalFilename", "prefix" + name),
                               ("OriginalFilename", name + ".other"),
                               ("OriginalFilename", "fixture641.dll")):
                metadata.append(dict(Trusted=trust, SubjectName=subject, **{key: value}))
        paths = [rf"C:\Fixture\{i}\{name}" for i in range(len(metadata))]
        self.assertCountEqual(self.mft_hits(paths, feed, metadata=metadata), [(path, name) for path in paths])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_nt_volume_paths_require_the_exact_expected_parent(self):
        feed = hijack_feed(self.row, dict(self.row, Name="vendor.dll",
                                         ExpectedLocations=r"C:\Vendor\App"))
        excluded = [r"\Device\HarddiskVolume3\Windows\System32\demo.dll",
                    r"\device\harddiskvolume30\Windows\SysWOW64\demo.dll"]
        retained = [r"\Device\HarddiskVolume3\Windows\System32Backup\demo.dll",
                    r"\Device\HarddiskVolume3\Archive\Windows\System32\demo.dll",
                    r"\Device\HarddiskVolume3\Windows\System32\Child\demo.dll",
                    r"\Device\HarddiskVolume\Windows\System32\demo.dll",
                    r"\Device\HarddiskVolume3a\Windows\System32\demo.dll",
                    r"\Device\HarddiskVolumeShadowCopy3\Windows\System32\demo.dll",
                    r"C:\Fixture\Device\HarddiskVolume3\Windows\System32\demo.dll",
                    r"\Device\HarddiskVolume3\Vendor\App\vendor.dll"]
        self.assertCountEqual(self.mft_hits(excluded + retained, feed),
                              [(path, path.rsplit("\\", 1)[-1]) for path in retained])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_container_image_layers_compare_like_the_system_drive(self):
        feed = hijack_feed(self.row, dict(self.row, Name="vendor.dll", ExpectedLocations=r"C:\Vendor\App"))
        layer = "C:\\ProgramData\\docker\\windowsfilter\\" + "0a" * 32
        snapshots = r"\io.containerd.snapshotter.v1.windows\snapshots"
        excluded = [
            layer + r"\Files\Windows\System32\demo.dll", layer + r"\Files\Vendor\App\vendor.dll",
            layer + r"\UtilityVM\Files\Windows\SysWOW64\demo.dll",
            layer + r"\Files\Windows\System32\forwarders\demo.dll",
            r"\\.\D:\docker\windowsfilter\%s\Files\Windows\System32\demo.dll" % ("b1" * 32),
            # The default path exclusions apply to the image as well.
            layer + r"\Files\Windows\WinSxS\amd64_demo_1.0\demo.dll",
            rf"C:\ProgramData\containerd\root{snapshots}\78\Files\Windows\System32\demo.dll",
            rf"C:\var\lib\rancher\rke2\agent\containerd{snapshots}\9\UtilityVM\Files\Windows\System32\demo.dll",
        ]
        retained = [
            layer + r"\Files\app\demo.dll", layer + r"\Files\demo.dll",
            layer + r"\Files\Users\ContainerUser\AppData\Local\Temp\demo.dll",
            layer + r"\Files\Windows\System32\Child\demo.dll",
            layer + r"\Files\forwarders\demo.dll",
            r"C:\Windows\System32\forwarders\demo.dll",
            layer + r"\Files\Fixture\Windows\System32\demo.dll",
            rf"C:\ProgramData\containerd\root{snapshots}\78\Files\app\demo.dll",
            # Not a layer: the folder names alone don't hide a file.
            r"C:\Fixture\Files\Windows\System32\demo.dll",
            r"C:\ProgramData\docker\windowsfilter\fixture\Files\Windows\System32\demo.dll",
            layer + r"\Windows\System32\demo.dll",
        ]
        self.assertCountEqual(self.mft_hits(excluded + retained, feed),
                              [(path, path.rsplit("\\", 1)[-1]) for path in retained])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_legal_suffixes_are_bounded_and_equivalent_across_subject_formats(self):
        feed = hijack_feed(dict(self.row, Vendor="A.B|Qt"))
        excluded = ["A.B, Inc.", r"A.B\, Ltd.", 'O="A.B, Inc.", CN=Release',
                    r"CN=Release, O=A.B\, Ltd., C=US", r"CN=A.B\2C Inc., O=Other",
                    'O="A.B Co., Ltd.", C=GB', "CN=The Qt Company Oy, OU=Release"]
        retained = ["A.B, Incorporated Proxy", "A.B Incidents", 'CN="A.B, Inc. Labs"',
                    r"O=A.B\, Ltd. Other", "CN=Other, OU=The Qt Company Oy",
                    "CN=The Qt Company Oy Foundation", "CN=ASUSTeK COMPUTER INC."]
        metadata = [dict(Trusted="trusted", SubjectName=subject) for subject in retained + excluded]
        paths = [rf"C:\Fixture\{i}\demo.dll" for i in range(len(metadata))]
        self.assertCountEqual(self.mft_hits(paths, feed, metadata=metadata),
                              [(path, "demo.dll") for path in paths[:len(retained)]])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_trusted_vendor_aliases_match_entire_display_names_and_dn_attributes(self):
        aliases = [("Qt", "The Qt Company Oy"), ("Asus", "ASUSTeK COMPUTER INC."),
                   ("Microsoft", "Microsoft Corporation"), ("Google", "Google LLC"),
                   ("Microsoft", "Microsoft Windows Hardware Compatibility Publisher")]
        paths, metadata, expected, rows = [], [], [], []
        for index, (vendor, signer) in enumerate(aliases):
            name = f"library{index}.dll"
            rows.append(dict(self.row, Name=name, Vendor=vendor))
            for subject in (signer, f"CN={signer}, O={signer}, C=US", f'O="{signer}", CN="{signer}"',
                            f'CN=Release, OU="Engineering, Europe", O={signer}',
                            rf'OU=Research\, Sales, O={signer}, CN=Release'):
                for trust in ("trusted", "untrusted"):
                    paths.append(rf"C:\Fixture\{len(paths)}\{name}")
                    metadata.append(dict(SubjectName=subject, Trusted=trust))
                    if trust != "trusted":
                        expected.append((paths[-1], name))
        self.assertCountEqual(self.mft_hits(paths, hijack_feed(*rows), metadata=metadata), expected)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_unrelated_signer_fields_and_alias_lookalikes_cannot_hide_a_hit(self):
        paths, metadata, expected = [], [], []
        feed = hijack_feed(dict(self.row, Vendor="Qt|Asus|Microsoft|Google"))
        for vendor in ("Qt", "Asus", "Microsoft", "Google", "The Qt Company Oy", "ASUSTeK COMPUTER INC."):
            for subject in (f'CN=Other, OU="Engineering, O={vendor}", O=Other',
                            rf"CN=Other, OU=Engineering\, O={vendor}, O=Other",
                            rf'OU="Sales \"West\", CN={vendor}", O=Other',
                            f'OU="Sales ""West"", CN={vendor}", O=Other',
                            f"CN=Other, OU={vendor}, O=Other",
                            f'OU="Bad, O={vendor}, CN=Other',
                            f"CN={vendor} Consulting Services, O=Other",
                            f"O=Consultants For {vendor}", f"Consultants For {vendor} Ltd"):
                paths.append(rf"C:\Fixture\{len(paths)}\demo.dll")
                metadata.append(dict(SubjectName=subject, Trusted="trusted"))
                expected.append((paths[-1], "demo.dll"))
        self.assertCountEqual(self.mft_hits(paths, feed, metadata=metadata), expected)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_vendor_names_are_literal_complete_terms_in_trusted_signer_identity(self):
        feed = hijack_feed(*(dict(self.row, Name="mimetools.dll", Vendor=vendor)
                             for vendor in ("Notepad++", "A.B", "Studio (Labs)")))
        excluded = ["Vendor NOTEPAD++ Ltd", "Vendor A.B Ltd", "Vendor Studio (Labs) Ltd",
                    "Notepad++", "CN=Notepad++, O=Example", 'C=GB, O="A.B Ltd", CN=Code Signing',
                    "C=AU, O=Studio (Labs), CN=Release"]
        retained = ["Notepad", "AxB", "Studio Labs", "OtherNotepad++Signer", "Notepad++Other",
                    "FakeNotepad++", "A.B-suffix", "CN=Studio (Labs)Backup", "CN=Notepad+++",
                    "CN=Other, OU=Notepad++, O=Other", "L=Notepad++, CN=Other",
                    "CN=Unrelated Notepad++ Support, O=Other", "O=Unrelated A.B Team", ""]
        metadata = [dict(Trusted="trusted", SubjectName=subject) for subject in retained + excluded]
        paths = [rf"C:\Fixture\{i}\mimetools.dll" for i in range(len(metadata))]
        self.assertCountEqual(self.mft_hits(paths, feed, metadata=metadata),
                              [(path, "mimetools.dll") for path in paths[:len(retained)]])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_every_shipped_vendor_alternative_requires_a_trusted_signer(self):
        with (ROOT / "csv/hijacklibs.csv").open(newline="", encoding="utf-8") as stream:
            pairs = [(row["DllName"], name) for row in csv.DictReader(stream)
                     for name in row["Vendor"].split("|")]
        paths = [rf"C:\Fixture\{i}\{dll}" for i, (dll, _) in enumerate(pairs)]
        for trust in ("trusted", "untrusted"):
            metadata = [dict(SubjectName="Signed by " + name, Trusted=trust, CompanyName="",
                             ProductName="", LegalCopyright="", OriginalFilename="")
                        for _, name in pairs]
            expected = [] if trust == "trusted" else [
                (path, dll) for path, (dll, _) in zip(paths, pairs)]
            with self.subTest(trust=trust):
                self.assertCountEqual(self.mft_hits(paths, metadata=metadata), expected)

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_untrusted_shipped_dll_metadata_cannot_impersonate_an_expected_signer(self):
        with (ROOT / "csv/hijacklibs.csv").open(newline="", encoding="utf-8") as stream:
            pairs = [(row["DllName"], name) for row in csv.DictReader(stream)
                     for name in row["Vendor"].split("|")]
        paths = [rf"C:\Fixture\{i}\{dll}" for i, (dll, _) in enumerate(pairs)]
        metadata = [dict(Trusted="untrusted", SubjectName="CN=" + name,
                         CompanyName=name, ProductName=name, LegalCopyright=name, OriginalFilename=dll)
                    for dll, name in pairs]
        self.assertCountEqual(self.mft_hits(paths, metadata=metadata),
                              [(path, dll) for path, (dll, _) in zip(paths, pairs)])

    def test_shipped_hijacklibs_pair(self):
        rows = check_pair(self, hijacklibs, "Hijacklibs", "HijackLibsMFT", "AllCsv")
        names = [row["DllName"] for row in rows]
        self.assertEqual(names, sorted(set(names)))
        for row in rows:
            self.assertNotRegex(row["DllName"], r"[\\/]")
            for key in ("DllName", "Vendor", "ExecutablePath", "Type", "Url"):
                self.assertTrue(row[key].strip())
            self.assertTrue(all(name.strip() for name in row["Vendor"].split("|")))
            self.assertNotIn("Environment Variable", row["Type"].split("|"))
            re.compile(row["ExpectedLocation"])
            for digest in re.split("[,|]", row["ExecutableSHA256"]):
                if digest:
                    self.assertRegex(digest.strip(), "^[a-fA-F0-9]{64}$")
