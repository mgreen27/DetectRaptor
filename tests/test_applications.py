"""Replay the Applications notebook against inert program records."""

import csv
import json
import unittest

import yaml

from native_vql import BINARY, ROOT, query


ARTIFACT = ROOT / "vql/Applications.yaml"
SOFTWARE = ROOT / "csv/InstalledSoftware.csv"


class ApplicationsTests(unittest.TestCase):
    def test_generated_definition_matches_template_and_software_table(self):
        template = (ROOT / "templates/Applications.template").read_text(encoding="utf-8")
        with SOFTWARE.open(encoding="utf-8") as stream:
            table = "".join("        " + line for line in stream)
        self.assertEqual(ARTIFACT.read_text(encoding="utf-8"), template.replace("%splitme%", table))


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class ApplicationsNotebookTests(unittest.TestCase):
    def replay(self, categories):
        artifact = yaml.safe_load(ARTIFACT.read_text(encoding="utf-8"))
        cell, = [n for n in artifact["sources"][0]["notebook"] if n["name"] == "Detection Filter"]
        # Replace only the server result source, keeping the shipped filter and projection.
        vql = cell["template"].replace("source()", "parse_json_array(data=Programs)")
        rows = [dict(Category=category, KeyName=f"Key-{i}", KeyLastWriteTimestamp=i,
                     InstallDate="20250101", Fqdn="host.invalid")
                for i, category in enumerate(categories)]
        return query(vql, Programs=json.dumps(rows))

    def test_all_shipped_remote_access_and_rmm_categories(self):
        with SOFTWARE.open(encoding="utf-8", newline="") as stream:
            categories = [r["Category"] for r in csv.DictReader(stream)]
        expected = [c for c in categories if c.startswith(("RMM - ", "Remote Access - "))
                    or c in {"RMM _ Guacamole", "RMM. - MSP360"}]
        self.assertEqual([r["Category"] for r in self.replay(categories)], expected[::-1])

    def test_category_boundaries_exclude_unrelated_products(self):
        positives = ["RMM - AnyDesk", "Remote Access - VNC", "RMM _ Guacamole",
                     "RMM. - MSP360", "RMM - mRemoteNG", "RMM", "Remote Access"]
        negatives = ["VPN - Remote Office", "Utility - RMM", "Remote Accessibility - Example",
                     "RMMTools - Example", "RMM.Tools", "Archive Utilities - 7-Zip", ""]
        rows = self.replay(positives + negatives)
        self.assertCountEqual([r["Category"] for r in rows], positives)
