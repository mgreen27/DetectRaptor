"""Replay the generated Webhistory queries against inert browser data."""

from contextlib import closing
import csv
import io
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
from textwrap import dedent
import unittest

import yaml

from native_vql import BINARY, ROOT, collect

sys.path.insert(0, str(ROOT / "scripts"))
from browser_domains import build_lookup_table


ARTIFACTS = ("Webhistory", "WebhistoryLinux", "WebhistoryMacos")
INDICATORS = ROOT / "csv" / "WebBrowsers.csv"


class WebhistoryTests(unittest.TestCase):
    def test_generated_artifacts_match_templates_and_shared_domain_table(self):
        table = build_lookup_table(INDICATORS)
        for name in ARTIFACTS:
            with self.subTest(name=name):
                source = (ROOT / "templates" / f"{name}.template").read_text(encoding="utf-8")
                shipped = (ROOT / "vql" / f"{name}.yaml").read_text(encoding="utf-8")
                self.assertEqual(shipped, source.replace("%splitme%", table))

    def test_literal_domains_do_not_match_partial_labels(self):
        # Test every literal spelling, including alternatives, independently
        # of any other matching IOC or the first-match-only query.
        with INDICATORS.open(encoding="utf-8", newline="") as stream:
            indicators = list(csv.DictReader(stream))
        table = csv.DictReader(io.StringIO(dedent(build_lookup_table(INDICATORS))))
        for original, built in zip(indicators, table, strict=True):
            pattern = original["DomainRegex"]
            self.assertEqual(dict(built, DomainRegex=pattern), original)
            literal = pattern.replace(r"\.", ".")
            group = re.fullmatch(r"\(([\w|-]+)\)(\.[\w.-]+)", literal)
            names = ([name + group[2] for name in group[1].split("|")] if group
                     else literal.split("|"))
            if not all(re.fullmatch(r"[\w-]+(?:\.[\w-]+)+", name) for name in names):
                self.assertEqual(built["DomainRegex"], pattern)
                continue
            for host in names:
                with self.subTest(host=host):
                    self.assertRegex(host, built["DomainRegex"])
                    self.assertRegex("cdn." + host, built["DomainRegex"])
                    self.assertNotRegex("not" + host, built["DomainRegex"])
                    self.assertNotRegex(host + ".invalid", built["DomainRegex"])
                    self.assertNotRegex(host.replace(".", "X"), built["DomainRegex"])


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class WebhistoryReplayTests(unittest.TestCase):
    def replay(self, name, urls, **args):
        artifact = yaml.safe_load((ROOT / "vql" / f"{name}.yaml").read_text(encoding="utf-8"))
        artifact["parameters"].append({"name": "FixtureFile"})
        source = artifact["sources"][0]
        source.pop("precondition")
        with tempfile.TemporaryDirectory() as directory:
            history = Path(directory) / "History"
            with closing(sqlite3.connect(history)) as db, db:
                db.executescript("""
                    CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, last_visit_time INTEGER);
                    CREATE VIEW visits AS SELECT id AS url, last_visit_time AS visit_time FROM urls;
                    CREATE VIEW downloads AS SELECT id, last_visit_time AS end_time, '' AS current_path,
                        '' AS target_path, url AS tab_url, '' AS tab_referrer_url, '' AS mime_type FROM urls;
                """)
                db.executemany("INSERT INTO urls VALUES (?, ?, 'fixture', 13377486200000000)", enumerate(urls))
            # Replace only profile discovery. Run both Chromium SQL queries
            # and the entire matching and enrichment path in Velociraptor.
            query = source["query"]
            source["query"] = """
                LET ChromiumHistoryFile <= SELECT FixtureFile AS OSPath, 'fixture' AS User FROM scope()
                LET FirefoxHistoryFile = SELECT * FROM scope() WHERE FALSE
                LET SafariHistoryFile = SELECT * FROM scope() WHERE FALSE
                LET SafariDownloadFile = SELECT * FROM scope() WHERE FALSE
            """ + query[query.index("LET FirstPassRegex"):]
            return collect(artifact, args=dict(args, FixtureFile=history))

    def test_url_authority_boundaries_and_evidence(self):
        positives = {
            "https://anydesk.com/": "anydesk.com",
            "https://cdn.AnyDesk.com.:443/100%file": "cdn.AnyDesk.com",
            "https://fixture:pwd@anydesk.com?next=https://example.invalid/": "anydesk.com",
            "https://rclone.org#frag": "rclone.org",
            "blob:https://win-rar.com/id": "win-rar.com",
            "view-source:https://objects.githubusercontent.com/": "objects.githubusercontent.com",
            "filesystem:https://anydesk.com/file": "anydesk.com",
            "https://gofile.io/": "gofile.io",
            "https://other.am/": "other.am",
            "https://192.0.2.1/": "192.0.2.1",
        }
        negatives = [
            "https://notanydesk.com/", "https://anydeskXcom.invalid/", "https://anydesk.com.invalid/",
            "https://anydesk.com@example.invalid/", "https://example.invalid/?next=https://anydesk.com/",
            "https://example.invalid/anydesk.com", "https://telegr.am/", "https://192.168.1.2/",
            "https://github.com/", "file:///anydesk.com", "", None,
        ]
        for name in ARTIFACTS:
            with self.subTest(name=name):
                rows = self.replay(name, [*positives, *negatives])
                for kind, field in (("Chromium History", "URL"), ("Chromium Download", "Tab_URL")):
                    self.assertCountEqual(
                        [(r["ArtifactData"][field], r["Domain"]) for r in rows if r["BrowserArtifact"] == kind],
                        positives.items())
                for row in rows:
                    if row["Domain"] == "gofile.io":
                        self.assertIn("gofile", row["Detection"]["DomainRegex"])

    def test_custom_regexes_allow_list_and_first_match(self):
        iocs = ("Category,DomainRegex,AllowRegex,Comment\n"
                r"Specific,^device[0-9]+\.example$,^device2\.,fixture" "\n"
                r"Other,\.example$,^device2\.,fixture" "\n")
        urls = ["https://device1.example/", "https://device2.example/", "https://other.example/"]
        for name in ARTIFACTS:
            with self.subTest(name=name):
                rows = self.replay(name, urls, IOCs=iocs)
                self.assertCountEqual(
                    [(r["Domain"], r["Category"]) for r in rows],
                    [("device1.example", "Specific"), ("other.example", "Other")] * 2)
