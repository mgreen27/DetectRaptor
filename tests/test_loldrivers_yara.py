"""Prove the default driver scan works without a YARA hash module."""

import base64
import gzip
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

import yaml

from native_vql import BINARY, ROOT, collect, query

sys.path.insert(0, str(ROOT / "scripts"))
import loldrivers_yara as drivers


def rule(name, category, algorithm, content):
    digest = hashlib.new(algorithm, content).hexdigest()
    return f"""
rule LOLDrivers_{name} {{
    meta:
        source = "yaml/{name}.yaml"
        category = "{category}"
        digest_type = "raw-file-{algorithm.upper()}"
        hash = "{digest}"
    condition:
        hash.{algorithm}(0, filesize) == "{digest}"
}}
"""


def controls():
    return {
        "malicious": 'import "hash"\n'
        + rule("first", "malicious", "sha256", b"one")
        + rule("second", "malicious", "sha256", b"one"),
        "vulnerable driver": 'import "hash"\n'
        + rule("third", "vulnerable driver", "sha1", b"two")
        + rule("fourth", "vulnerable driver", "md5", b"three"),
    }


def unpack(artifact):
    encoded, = re.findall(r'base64decode\(string="([^"]+)"\)', artifact)
    return encoded, json.loads(gzip.decompress(base64.b64decode(encoded)))


class DriverScanTests(unittest.TestCase):
    def test_reject_unsupported_rules_instead_of_weakening_them(self):
        valid = controls()["malicious"]
        for invalid in ("", 'import "hash"', valid + "rule x { condition: true }",
                        valid.replace("hash.sha256", "hash.md5"),
                        valid.replace("hash.sha256", "true or hash.sha256"),
                        valid.replace("malicious", "vulnerable driver"),
                        valid.replace("filesize", "20"),
                        valid.replace(hashlib.sha256(b"one").hexdigest(), "abc")):
            with self.subTest(invalid=invalid[:60]), self.assertRaises(ValueError):
                drivers.render({**controls(), "malicious": invalid})

    def test_shipped_template_and_index(self):
        artifact = drivers.OUTPUT.read_text(encoding="utf-8")
        encoded, index = unpack(artifact)
        template = drivers.TEMPLATE.read_text(encoding="utf-8")
        self.assertEqual(artifact, template.replace("%digest_index%", encoded))
        categories = set()
        for digest, entries in index.items():
            self.assertTrue(entries)
            for row in entries:
                meta = row["Meta"]
                categories.add(meta["category"])
                self.assertEqual(meta["hash"], digest)
                self.assertRegex(digest, r"^[a-f0-9]+$")
                algorithm = meta["digest_type"].removeprefix("raw-file-")
                self.assertEqual(len(digest), drivers.LENGTHS[algorithm])
                self.assertTrue(row["Rule"].startswith("LOLDrivers_"))
        self.assertEqual(categories, set(drivers.FEEDS))

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_driver_directories_from_wmi_paths(self):
        exports = yaml.safe_load(drivers.OUTPUT.read_text(encoding="utf-8"))["export"]
        paths = [
            r'"C:\Program Files\Vendor\driver.sys"', r"\??\C:\Vendor\driver.sys",
            r"\\?\D:\Other\driver.sys", r"\SystemRoot\System32\Drivers\driver.sys",
            r"%SystemRoot%\System32\Drivers\second.sys", r"System32\drivers\third.sys",
            r"C:\Windows\System32\DRIVERS\fourth.sys", r"unknown.sys",
            r"\Device\HarddiskVolume3\driver.sys", r"C:\*.sys", "", None,
        ]
        results = query(exports + """
            SELECT FolderGlob FROM DriverDirs(
                Services={ SELECT * FROM parse_json_array(data=ServiceData) },
                WinDir=WindowsDirectory)
        """, ServiceData=json.dumps([{"PathName": value} for value in paths]),
                        WindowsDirectory=r"C:\Windows")
        self.assertCountEqual([r["FolderGlob"] for r in results], [
            r"c:\program files\vendor/*", r"c:\vendor/*", r"d:\other/*",
            r"c:\windows\system32\drivers/*",
        ])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_raw_file_matches_with_full_index_and_custom_override(self):
        # Use the complete shipped index plus harmless fixture digests. Keep
        # real glob, file hashing and YARA execution. Do not query live WMI.
        text = drivers.OUTPUT.read_text(encoding="utf-8")
        encoded, index = unpack(text)
        _, extra = unpack(drivers.render(controls()))
        self.assertFalse(index.keys() & extra.keys())
        index.update(extra)
        payload = base64.b64encode(gzip.compress(json.dumps(index).encode())).decode()
        artifact = yaml.safe_load(text.replace(encoded, payload))
        malware = [("one.sys", "LOLDrivers_first"), ("one.sys", "LOLDrivers_second")]
        vulnerable = [("two.sys", "LOLDrivers_third"), ("three.sys", "LOLDrivers_fourth")]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            for label in ("one", "two", "three", "unrelated"):
                (root / f"{label}.sys").write_bytes(label.encode())
            for flags, expected in (
                ({}, malware + vulnerable),
                ({"ScanVulnerability": "N"}, malware),
                ({"ScanMalware": "N"}, vulnerable),
                ({"ScanVulnerability": "N", "ScanMalware": "N"}, []),
                ({"CustomYara": 'rule Custom { strings: $a = "unrelated" condition: $a }'},
                 [("unrelated.sys", "Custom")]),
            ):
                with self.subTest(flags=flags):
                    rows = collect(artifact, args={"CustomTargetGlob": root / "*.sys", **flags})
                    self.assertCountEqual(
                        [(Path(r["OSPath"]).name, r["Rule"]) for r in rows], expected)
                    for row in rows:
                        if row["Rule"] != "Custom":
                            self.assertIn({"Rule": row["Rule"], "Meta": row["Meta"]},
                                          extra[row["Meta"]["hash"]])
