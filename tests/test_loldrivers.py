"""Regression tests for the LOLDrivers Amcache feed and generated queries."""

import csv
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

import yaml

from native_vql import BINARY, collect, stub


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import loldrivers


def artifact(root, suffix=""):
    name = "LolDrivers" + suffix
    definition = yaml.safe_load((root / "vql" / f"{name}.yaml").read_text(encoding="utf-8"))
    if definition["name"] != "DetectRaptor.Windows.Detection." + name:
        raise AssertionError(f"Wrong artifact name for {name}")
    return definition


def embedded_rows(definition):
    table = next(p["default"] for p in definition["parameters"] if p["name"] == "IOCs")
    rows = list(csv.DictReader(io.StringIO(table)))
    for row in rows:
        row["SHA1"] = row["SHA1"].removeprefix(" ")
    return rows


def fixture():
    return [
        {"Id": "m", "Category": "malicious driver", "Tags": [],
         "KnownVulnerableSamples": [
             {"SHA1": "-"}, {}, {"SHA1": "x" * 40},
             {"SHA1": "A" * 40, "ResearchEvidence": {
                 "Product": "Fixture, Inc.", "OriginalFilename": "m.sys"}}]},
        {"Id": "v", "Category": "vulnerable", "Tags": ["v.sys"],
         "KnownVulnerableSamples": [{"SHA1": "b" * 40, "Product": "Legacy"}]},
        {"Id": "shared", "Category": "vulnerable driver",
         "KnownVulnerableSamples": [{"SHA1": "a" * 40}, {"SHA1": "1" * 40}]},
    ]


class LolDriversTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for directory in ("csv", "templates", "vql"):
            (self.root / directory).mkdir()
        shutil.copy(ROOT / "templates/LolDrivers.template", self.root / "templates")

    def test_authentihash_is_never_used_as_raw_file_sha1(self):
        data = fixture()
        data[1]["KnownVulnerableSamples"].append({"Authentihash": {"SHA1": "d" * 40}})
        with redirect_stdout(io.StringIO()):
            loldrivers.build(data, self.root)
        for suffix in ("", "Vulnerable"):
            hashes = {row["SHA1"] for row in embedded_rows(artifact(self.root, suffix))}
            self.assertNotIn("d" * 40, hashes)
            self.assertIn("b" * 40, hashes)

    def test_schema_changes_and_missing_samples_preserve_valid_hashes(self):
        with redirect_stdout(io.StringIO()) as report:
            loldrivers.build(fixture(), self.root)
        self.assertIn("Skipped 3", report.getvalue())
        malicious, = embedded_rows(artifact(self.root, "Malicious"))
        self.assertEqual(malicious["Product"], "Fixture, Inc.")
        self.assertEqual(malicious["Name"], "m.sys")
        self.assertEqual(malicious["SHA1"], "a" * 40)
        vulnerable = embedded_rows(artifact(self.root, "Vulnerable"))
        self.assertIn(("v.sys", "Legacy"), [(r["Name"], r["Product"]) for r in vulnerable])
        combined = embedded_rows(artifact(self.root))
        self.assertEqual(len(combined), 3)
        primary = next(row for row in combined if row["SHA1"] == "a" * 40)
        self.assertEqual(primary["Category"], "malicious driver")
        other, = json.loads(primary["AdditionalSources"])
        self.assertEqual(other["Name"], "shared")
        self.assertEqual(other["LolDriversUrl"], "https://www.loldrivers.io/drivers/shared/")

    def test_context_tags_supply_display_names_only_after_existing_names(self):
        data = fixture()
        data[0]["ResearchEvidence"] = {"Tags": ["ignored.sys"]}
        data[1]["ResearchEvidence"] = {"Tags": ["ignored2.sys"]}
        data[2]["ResearchEvidence"] = {"DetectionScope": "context-only",
                                       "Tags": ["driver", "kerneld.amd64"]}
        data[2]["KnownVulnerableSamples"].extend([
            {"SHA1": "2" * 40, "Filename": "legacy.sys"},
            {"SHA1": "3" * 40, "ResearchEvidence": {"Filename": "evidence.sys"}},
            {"SHA1": "4" * 40, "ResearchEvidence": {"OriginalFilename": "original.sys"}},
        ])
        with redirect_stdout(io.StringIO()):
            loldrivers.build(data, self.root)
        rows = {r["SHA1"]: r for r in embedded_rows(artifact(self.root))}
        self.assertEqual({digest: row["Name"] for digest, row in rows.items()}, {
            "a" * 40: "m.sys", "b" * 40: "v.sys", "1" * 40: "kerneld.amd64",
            "2" * 40: "legacy.sys", "3" * 40: "evidence.sys", "4" * 40: "original.sys",
        })
        shared, = json.loads(rows["a" * 40]["AdditionalSources"])
        self.assertEqual(shared["Name"], "kerneld.amd64")
        self.assertEqual(shared["LolDriversUrl"], "https://www.loldrivers.io/drivers/shared/")
        with (self.root / "csv" / "drivers_vulnerable.csv").open(newline="") as stream:
            category = list(csv.DictReader(stream))
        self.assertEqual(category, embedded_rows(artifact(self.root, "Vulnerable")))
        self.assertEqual(next(row for row in category if row["SHA1"] == "a" * 40)["Name"],
                         "kerneld.amd64")

    def test_context_metadata_never_changes_hash_or_source_matching(self):
        data = fixture()
        with redirect_stdout(io.StringIO()):
            baseline = loldrivers.flatten(data)["Vulnerable"]
        for evidence, name in [
            (None, "shared"), (["bogus"], "shared"), ({"Tags": "driver.sys"}, "shared"),
            ({"Tags": [None, {}, "f" * 40, "f" * 64]}, "shared"),
            ({"Tags": ["=formula.sys", "@user.sys", "x\nrow.sys", r"C:\driver.sys",
                       "../other.sys", "unrelated", "x" * 512 + ".sys"]}, "shared"),
            ({"Tags": ["test2.sys"]}, "test2.sys"),
        ]:
            with self.subTest(evidence=evidence), redirect_stdout(io.StringIO()):
                data[2]["ResearchEvidence"] = evidence
                updated = loldrivers.flatten(data)["Vulnerable"]
                self.assertEqual(updated, {key: dict(row, Name=name) if key[1] == "shared" else row
                                           for key, row in baseline.items()})

    def test_failed_refresh_leaves_all_previous_outputs_intact(self):
        def snapshot():
            return {p: p.read_bytes() for p in self.root.glob("*/*") if p.is_file()}

        with redirect_stdout(io.StringIO()):
            loldrivers.build(fixture(), self.root)
            previous = snapshot()
            unknown = fixture()
            unknown[1]["Category"] = "unexpected"
            for bad in ([], {}, [{}], fixture()[1:], fixture()[:2], unknown):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    loldrivers.build(bad, self.root)
                self.assertEqual(previous, snapshot())

    def test_generator_rejects_lost_or_malformed_amcache_sources_before_writing(self):
        original = fixture()
        original.append(dict(original[0], Id="second"))
        with redirect_stdout(io.StringIO()):
            loldrivers.build(original, self.root)
            previous = {p: p.read_bytes() for p in self.root.glob("*/*")}
            with self.assertRaisesRegex(ValueError, "source"):
                loldrivers.build(fixture(), self.root)
            self.assertEqual(previous, {p: p.read_bytes() for p in self.root.glob("*/*")})
        row, = embedded_rows(artifact(self.root, "Malicious"))
        source, = json.loads(row["AdditionalSources"])
        for invalid in (None, {}, [None], [dict(source, Category="vulnerable")], [dict(source, LolDriversUrl="")]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                loldrivers.associations([dict(row, AdditionalSources=json.dumps(invalid))], "Malicious")
        # Repeated metadata for the same URL is not a new attribution.
        duplicates = [source, dict(source, Name="renamed.sys", LolDriversUrl=source["LolDriversUrl"].upper())]
        repeated = dict(row, AdditionalSources=json.dumps(duplicates))
        self.assertEqual(loldrivers.associations([row], "Malicious"),
                         loldrivers.associations([repeated], "Malicious"))

    def test_checked_in_tables_match_both_csvs_and_union(self):
        expected = set()
        sources = set()
        for suffix in ("Malicious", "Vulnerable"):
            with (ROOT / "csv" / f"drivers_{suffix.lower()}.csv").open(
                    encoding="utf-8", newline="") as stream:
                rows = list(csv.DictReader(stream))
            self.assertTrue(rows)
            self.assertEqual(len(rows), len({row["SHA1"] for row in rows}))
            self.assertEqual(rows, embedded_rows(artifact(ROOT, suffix)))
            sources.update(loldrivers.associations(rows, suffix))
            for row in rows:
                self.assertRegex(row["SHA1"], "^[0-9a-f]{40}$")
                self.assertEqual(loldrivers.CATEGORIES[row["Category"]], suffix)
                expected.add(row["SHA1"])
        combined = embedded_rows(artifact(ROOT))
        self.assertCountEqual([row["SHA1"] for row in combined], expected)
        self.assertCountEqual(
            [(loldrivers.CATEGORIES[entry["Category"]], row["SHA1"], entry["LolDriversUrl"].lower().rstrip("/"))
             for row in combined for entry in (row, *json.loads(row["AdditionalSources"]))],
            sources,
        )

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN to replay the Amcache queries")
    def test_native_positive_negative_and_shared_hash(self):
        data = fixture()
        data[2]["ResearchEvidence"] = {"Tags": ["context.sys"]}
        with redirect_stdout(io.StringIO()):
            loldrivers.build(data, self.root)
        for root in (self.root, ROOT):
            groups = {}
            for suffix in ("Malicious", "Vulnerable"):
                with (root / "csv" / f"drivers_{suffix.lower()}.csv").open(
                        encoding="utf-8", newline="") as stream:
                    groups[suffix] = {r["SHA1"] for r in csv.DictReader(stream)}
            groups[""] = groups["Malicious"] | groups["Vulnerable"]
            # Replay every digest plus a non-match against all three artifacts.
            self.assertNotIn("c" * 40, groups[""])
            rows = [
                dict(SHA1=digest.upper() if index % 2 else digest,
                     HivePath="test.hve", EntryKey=digest, KeyMTime=1700000000,
                     EntryType="InventoryDriverBinary")
                for index, digest in enumerate(sorted(groups[""] | {"c" * 40}))
            ]
            source = stub("Windows.Detection.Amcache", ["AMCacheGlob", "KeyPathGlob"], rows)
            for suffix, group in groups.items():
                with self.subTest(root=root, suffix=suffix):
                    definition = artifact(root, suffix)
                    definition["sources"][0].pop("precondition")
                    hits = collect(definition, source)
                    self.assertCountEqual(
                        [(hit["EntryKey"], hit["SHA1"]) for hit in hits],
                        [(digest, digest.upper()) for digest in group],
                    )
                    expected = {row["SHA1"]: row for row in embedded_rows(definition)}
                    for hit in hits:
                        self.assertEqual(hit["HivePath"], "test.hve")
                        entry = expected[hit["EntryKey"]]
                        self.assertEqual(hit["Name"], entry["Name"])
                        self.assertEqual(hit["LolDriversUrl"], entry["LolDriversUrl"])
                        self.assertEqual(hit["AdditionalSources"], json.loads(entry["AdditionalSources"]))
                    if root == self.root and suffix == "":
                        shared = next(hit for hit in hits if hit["EntryKey"] == "a" * 40)
                        self.assertEqual(shared["AdditionalSources"][0]["Name"], "context.sys")

    def replay_override(self, suffix, rows, *, legacy):
        fields = [key for key in loldrivers.FIELDS if not legacy or key != "AdditionalSources"]
        stream = io.StringIO()
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
        source = stub("Windows.Detection.Amcache", ["AMCacheGlob", "KeyPathGlob"], [
            dict(SHA1=digest, HivePath="fixture.hve", EntryKey=key,
                 KeyMTime=1700000000, EntryType="InventoryDriverBinary")
            for key, digest in [("one", "a" * 40), ("two", "A" * 40), ("other", "f" * 40)]
        ])
        definition = artifact(ROOT, suffix)
        definition["sources"][0].pop("precondition")
        hits = collect(definition, source, args={"IOCs": stream.getvalue()})
        self.assertCountEqual([hit["EntryKey"] for hit in hits], ["one", "two"])
        return hits

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN to replay the Amcache queries")
    def test_legacy_override_keeps_distinct_sources_for_each_amcache_record(self):
        for suffix, category in [("Malicious", "malicious"), ("Vulnerable", "vulnerable driver"),
                                 ("", "malicious")]:
            with self.subTest(suffix=suffix):
                first = dict(Name="a.sys", Category=category, LolDriversUrl="https://example.org/a/")
                last = dict(Name="b.sys", Category=category, LolDriversUrl="https://example.org/b/")
                rows = [dict(first, SHA1="a" * 40), dict(first, SHA1="A" * 40),
                        dict(first, SHA1="b" * 40), dict(last, SHA1="A" * 40, Product="Primary")]
                for hit in self.replay_override(suffix, rows, legacy=True):
                    self.assertEqual(hit["SHA1"], "A" * 40)
                    self.assertEqual(hit["Product"], "Primary")
                    self.assertEqual({k: hit[k] for k in last}, last)
                    self.assertEqual(hit["AdditionalSources"], [first])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN to replay the Amcache queries")
    def test_repeated_override_keeps_nested_sources_without_duplicate_attribution(self):
        sources = [dict(Name="same.sys", Category="vulnerable", LolDriversUrl=f"https://example.org/{n}/")
                   for n in range(4)]
        primary = dict(sources[3], Category="malicious")
        rows = [dict(sources[0], SHA1="a" * 40, AdditionalSources=json.dumps([sources[1]])),
                dict(primary, SHA1="A" * 40, AdditionalSources=json.dumps([sources[0], sources[2]]))]
        for hit in self.replay_override("", rows, legacy=False):
            self.assertEqual({k: hit[k] for k in primary}, primary)
            self.assertCountEqual(hit["AdditionalSources"], sources[:3])
