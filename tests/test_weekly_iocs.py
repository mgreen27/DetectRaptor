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


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import bootloaders
import hijacklibs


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

    def test_shipped_hijacklibs_pair(self):
        rows = check_pair(self, hijacklibs, "Hijacklibs", "HijackLibsMFT", "AllCsv")
        names = [row["DllName"] for row in rows]
        self.assertEqual(names, sorted(set(names)))
        re.compile("|".join(names))
        for row in rows:
            for key in ("DllName", "Vendor", "ExecutablePath", "Type", "Url"):
                self.assertTrue(row[key].strip())
            self.assertNotIn("Environment Variable", row["Type"].split("|"))
            re.compile(row["ExpectedLocation"])
            for digest in re.split("[,|]", row["ExecutableSHA256"]):
                if digest:
                    self.assertRegex(digest.strip(), "^[a-fA-F0-9]{64}$")
