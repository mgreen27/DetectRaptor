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

    def check_hosts(self, positives, negatives, **args):
        urls = [f"https://{host}/tool.exe" for host in [*positives, *negatives]]
        for name in ARTIFACTS:
            with self.subTest(name=name):
                rows = self.replay(name, urls, **args)
                for kind, field in (("Chromium History", "URL"), ("Chromium Download", "Tab_URL")):
                    self.assertCountEqual(
                        [(r["ArtifactData"][field], r["Domain"], r["Category"])
                         for r in rows if r["BrowserArtifact"] == kind],
                        [(f"https://{host}/tool.exe", domain, category)
                         for host, (domain, category) in positives.items()])

    def test_encoded_dns_separators_preserve_original_url(self):
        self.check_hosts({
            "rclone.org%2e": ("rclone.org", "Data Transfer"),
            "cdn%2erclone.org": ("cdn.rclone.org", "Data Transfer"),
            "rclone%2Eorg%2e:443": ("rclone.org", "Data Transfer"),
        }, ["rclone.org%2eexample.org", "rclone%2eorg@example.org",
            "notrclone%2Eorg", "rclone.org%2e%2e", "example.org/?next=rclone%2Eorg"])

    def test_direct_ip_requires_a_complete_ipv4_address(self):
        self.check_hosts({
            "192.0.2.1.:443": ("192.0.2.1", "Direct IP address"),
            "255.255.255.255": ("255.255.255.255", "Direct IP address"),
            "172.32.0.1": ("172.32.0.1", "Direct IP address"),
            "1.2.3.anydesk.com": ("1.2.3.anydesk.com", "RMM"),
        }, ["1.2.3.example", "cdn.1.2.3.4", "1.2.3.4.example", "1.2.3", "1.2.3.256",
            "999.999.999.999", "127.0.0.1", "10.0.0.1", "192.168.1.2", "172.31.255.255"])

    def test_explicit_shorteners_and_hosting_suffixes(self):
        self.check_hosts({
            "j.mp.": ("j.mp", "URL Shortener"), "u.to": ("u.to", "URL Shortener"),
            "u.no": ("u.no", "URL Shortener"), "cdn.goo.gl": ("cdn.goo.gl", "URL Shortener"),
            "abc.ewp.live.": ("abc.ewp.live", "Phishing Hosting"),
        }, ["j.mp.example", "u.to.example", "u.no.example", "u.today", "cdn.j.mp", "notu.to",
            "abc.ewp.live.example", "abc.ewpXlive", "abc.notewp.live"])

    def test_tld_exception_applies_only_to_named_host_and_subdomains(self):
        self.check_hosts({
            "nottelegr.am.": ("nottelegr.am", "TLD"),
            "telegr.am.host.am": ("telegr.am.host.am", "TLD"),
        }, ["telegr.am", "cdn.telegr.am.", "TELEGR%2Eam"])

    def test_custom_inline_flags_are_scoped_to_each_indicator(self):
        rules = [r"Strict,(?-i)^beta\.example$,,fixture", r"Other,^alpha\.example$,,fixture"]
        for order in (rules, rules[::-1]):
            iocs = "Category,DomainRegex,AllowRegex,Comment\n" + "\n".join(order) + "\n"
            self.check_hosts({
                "ALPHA.example": ("ALPHA.example", "Other"),
                "beta.example": ("beta.example", "Strict"),
            }, ["BETA.example"], IOCs=iocs)

    def test_padded_ipv4_uses_octal_octets_for_exclusions(self):
        # A leading zero marks an octal octet. 010 is public 8, 012 is private 10.
        public = ["192.0.2.01", "192.000.002.001", "192.0.2.0377", "010.0.0.1", "0254.040.0.1"]
        self.check_hosts({host: (host, "Direct IP address") for host in public}, [
            "192.0.2.08", "192.09.2.1", "192.0.2.0400", "192.000.002.001.example",
            "012.000.0.1", "0300.0250.1.2", "0254.020.0.1", "172.037.0.1",
            "0177.0.0.01", "127.000.0.001", "0177.0.0.013",
        ])

    def test_padded_ipv4_keeps_custom_host_patterns_literal(self):
        iocs = ("Category,DomainRegex,AllowRegex,Comment\n"
                r"Exact,^192\.0\.2\.01$,,fixture" "\n")
        self.check_hosts({"192.0.2.01": ("192.0.2.01", "Exact")}, ["192.0.2.1"], IOCs=iocs)
