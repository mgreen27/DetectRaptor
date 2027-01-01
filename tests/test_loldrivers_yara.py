"""Prove the default driver scan works without a YARA hash module."""

import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import yaml

from native_vql import BINARY, ROOT, collect, query

sys.path.insert(0, str(ROOT / "scripts"))
import loldrivers_yara as drivers


# The weekly runner executes this suite inside the staged checkout. Standalone
# candidate checks can point at a separate file and compare it to this checkout.
ARTIFACT = Path(os.environ.get("DETECTRAPTOR_DRIVER_CANDIDATE", drivers.OUTPUT))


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


def coverage_feed(malicious, vulnerable, copies=1):
    # Share digests between categories and repeat their attributions on purpose.
    return {
        category: 'import "hash"\n' + "".join(
            rule(f"test_{label}_{n}_{copy}", category, "sha256", f"fixture{n}".encode())
            for n in range(count) for copy in range(copies))
        for label, (category, count) in enumerate(zip(drivers.FEEDS, (malicious, vulnerable)))
    }


def unpack(artifact):
    payloads = re.findall(r'base64decode\(string="([^"]+)"\)', artifact)
    if len(payloads) != 1:
        raise AssertionError("Expected a single embedded LOLDrivers digest index")
    encoded = payloads[0]
    return encoded, json.loads(gzip.decompress(base64.b64decode(encoded)))


class DriverScanTests(unittest.TestCase):
    def test_staged_output_and_replay_are_isolated_from_the_shipped_file(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
                drivers, "OUTPUT", Path(directory) / "previous.yaml"), patch.object(
                drivers, "download_rules", return_value=controls()):
            previous = drivers.render(coverage_feed(1, 1)).encode()
            drivers.OUTPUT.write_bytes(previous)
            candidate = Path(directory) / "candidate.yaml"
            drivers.main(candidate)
            self.assertEqual(drivers.OUTPUT.read_bytes(), previous)
            self.assertEqual(candidate.read_text(), drivers.render(controls()))

            # A real candidate check must reject a bad index even with a valid
            # checkout. Run only the index assertion to avoid recursive discovery.
            candidate.write_text(candidate.read_text().replace("base64decode", "broken"))
            result = subprocess.run(
                [sys.executable, "-m", "unittest",
                 "test_loldrivers_yara.DriverScanTests.test_shipped_template_and_index"],
                cwd=ROOT / "tests", capture_output=True, text=True, timeout=30,
                env=dict(os.environ, DETECTRAPTOR_DRIVER_CANDIDATE=str(candidate),
                         VELOCIRAPTOR_BIN=""))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Expected a single embedded LOLDrivers digest index", result.stderr)

    def test_digest_coverage_counts_categories_independently_of_attributions(self):
        previous = drivers.render(coverage_feed(4, 4, copies=2))
        self.assertEqual(drivers.digest_counts(previous), {"malicious": 4, "vulnerable driver": 4})
        drivers.check_coverage(previous, drivers.render(coverage_feed(3, 3, copies=2)))
        for category, counts in (("malicious", (2, 10)), ("vulnerable driver", (10, 2))):
            with self.subTest(category=category), self.assertRaisesRegex(
                    ValueError, f"{category} driver coverage fell from 4 to 2"):
                drivers.check_coverage(previous, drivers.render(coverage_feed(*counts, copies=4)))

    def test_shared_digest_must_retain_each_source_and_rule(self):
        before = drivers.render(coverage_feed(4, 4, copies=2))
        for category in drivers.FEEDS:
            for field in ("source", "rule", "removed"):
                feeds = coverage_feed(4, 4, copies=2)
                if field == "removed":
                    feeds[category] = coverage_feed(4, 4)[category]
                else:
                    prefix = "yaml/" if field == "source" else "LOLDrivers_"
                    feeds[category] = feeds[category].replace(prefix, prefix + "other_", 1)
                after = drivers.render(feeds)
                with self.subTest(category=category, field=field):
                    self.assertEqual(drivers.digest_sets(before), drivers.digest_sets(after))
                    with self.assertRaisesRegex(ValueError, "rule/source"):
                        drivers.check_coverage(before, after)
        drivers.check_coverage(before, drivers.render(coverage_feed(4, 4, copies=3)))

    def test_complete_two_digest_candidate_cannot_replace_a_larger_index(self):
        previous = drivers.render(coverage_feed(8, 8))
        tiny = coverage_feed(2, 2)
        self.assertEqual(len(unpack(drivers.render(tiny))[1]), 2)
        with tempfile.TemporaryDirectory() as directory, patch.object(
                drivers, "download_rules", return_value=tiny):
            output = Path(directory) / "driver.yaml"
            output.write_text(previous)
            with self.assertRaisesRegex(ValueError, "fell from 8 to 2"):
                drivers.main(output)
            self.assertEqual(output.read_text(), previous)

    def test_refresh_checks_both_git_blobs_before_replacing_artifact(self):
        feeds = controls()
        bodies = {drivers.SOURCE + name: feeds[key].encode()
                  for key, name in drivers.FEEDS.items()}
        listing = []
        for url, body in bodies.items():
            listing.append(dict(name=url.rsplit("/", 1)[1], type="file", size=len(body),
                                sha=hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest()))

        def download(url, timeout):
            if url == drivers.INVENTORY:
                response = Mock()
                response.json.return_value = listing
                return response
            return Mock(content=bodies[url])

        with tempfile.TemporaryDirectory() as directory, patch.object(
                drivers, "OUTPUT", Path(directory) / "test.yaml"), patch.object(
                drivers.requests, "get", side_effect=download):
            drivers.main()
            expected = drivers.render(feeds)
            self.assertEqual(drivers.OUTPUT.read_text(), expected)
            for url, full in list(bodies.items()):
                # Both invalid downloads would still parse as valid YARA.
                for altered in (full.split(b"}", 1)[0] + b"}\n",
                                full[:-1] + b" "):
                    bodies[url] = altered
                    with self.subTest(url=url, size=len(altered)), self.assertRaisesRegex(
                            ValueError, "differs from the listed"):
                        drivers.main()
                    self.assertEqual(drivers.OUTPUT.read_text(), expected)
                bodies[url] = full
            listing.pop()
            with self.assertRaisesRegex(ValueError, "Missing"):
                drivers.main()
            self.assertEqual(drivers.OUTPUT.read_text(), expected)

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
        artifact = ARTIFACT.read_text(encoding="utf-8")
        encoded, index = unpack(artifact)
        if ARTIFACT != drivers.OUTPUT:
            drivers.check_coverage(drivers.OUTPUT.read_text(encoding="utf-8"), artifact)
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
    def test_every_shipped_digest_and_attribution(self):
        # Replay all real digests without needing a corpus of driver binaries.
        # Only replace file acquisition. The fixture below exercises real hashing.
        text = ARTIFACT.read_text(encoding="utf-8")
        _, index = unpack(text)
        artifact = yaml.safe_load(text)
        source = artifact["sources"][0]
        query_text = source["query"]
        start = query_text.index("LET files =")
        end = query_text.index("LET digest_hits =")
        source["query"] = (query_text[:start] +
                           "LET files = SELECT * FROM parse_jsonl(filename=CustomTargetGlob)\n" +
                           query_text[end:])
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "fixture.jsonl"
            with fixture.open("w", encoding="utf-8") as stream:
                for digest in index:
                    digests = {name: digest if len(digest) == length else "0" * length
                               for name, length in drivers.LENGTHS.items()}
                    print(json.dumps(dict(OSPath=str(fixture), Size=0, Mtime=0, Atime=0,
                                          Ctime=0, Btime=0, digests=digests)), file=stream)
            hits = collect(artifact, args={"CustomTargetGlob": fixture})

        def identity(row):
            return row["Rule"], json.dumps(row["Meta"], sort_keys=True)

        self.assertCountEqual([identity(row) for row in hits],
                              [identity(row) for entries in index.values() for row in entries])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_driver_directories_from_wmi_paths(self):
        exports = yaml.safe_load(ARTIFACT.read_text(encoding="utf-8"))["export"]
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
        text = ARTIFACT.read_text(encoding="utf-8")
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
