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

import test_zoneidentifier
from native_vql import BINARY, ROOT, collect

sys.path.insert(0, str(ROOT / "scripts"))
from browser_domains import build_lookup_table, render_hosts


ARTIFACTS = ("Webhistory", "WebhistoryLinux", "WebhistoryMacos")
INDICATORS = ROOT / "csv" / "WebBrowsers.csv"


class WebhistoryTests(unittest.TestCase):
    def test_generated_artifacts_match_templates_and_shared_domain_table(self):
        table = build_lookup_table(INDICATORS)
        for name in ARTIFACTS:
            with self.subTest(name=name):
                source = (ROOT / "templates" / f"{name}.template").read_text(encoding="utf-8")
                shipped = (ROOT / "vql" / f"{name}.yaml").read_text(encoding="utf-8")
                self.assertEqual(shipped, render_hosts(source).replace("%splitme%", table))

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

    def check_zone_hosts(self, positives, negatives, **args):
        # Replay both URL fields, including the preserved URL text, against
        # the generated artifact. Only the upstream file streams are synthetic.
        urls = [f"https://{host}/tool.exe" for host in [*positives, *negatives]]
        rows = test_zoneidentifier.ZoneIdentifierReplayTests().replay(
            [test_zoneidentifier.download(i, url, url) for i, url in enumerate(urls)], **args)
        self.assertCountEqual(
            [(r["MatchedField"], r["AdsContent"][r["MatchedField"]],
              r["MatchedDomain"], r["Category"]) for r in rows],
            [(field, f"https://{host}/tool.exe", domain, category)
             for host, (domain, category) in positives.items()
             for field in ("HostUrl", "ReferrerUrl")])

    def test_encoded_host_labels_and_unicode_dots(self):
        hosts = {
            "%63dn.rclone.org": "cdn.rclone.org",
            "my%2Dcdn.rclone.org": "my-cdn.rclone.org",
            "d%6Fwnload.rclone.org": "download.rclone.org",
            "cdn.foo%2Dbar.rclone.org": "cdn.foo-bar.rclone.org",
            "%72clone.%6Frg": "rclone.org",
            "fixture%40test@%41nyDesk.com:443": "AnyDesk.com",
        }
        for dot in ("。", "．", "｡", "%E3%80%82", "%ef%bc%8e", "%EF%BD%A1"):
            hosts[f"cdn{dot}rclone.org"] = "cdn.rclone.org"
            hosts[f"rclone.org{dot}"] = "rclone.org"
        positives = {host: (domain, "RMM" if domain == "AnyDesk.com" else "Data Transfer")
                     for host, domain in hosts.items()}
        negatives = [
            "rclone.org%2Dexample.net", "rclone.org%EF%BC%8Eexample.net",
            "rclone.org。example.net", "rclone.org%2Eexample.net", "rclone.org@safe.example",
            "safe.example%40rclone.org", "rclone.org%2fsafe.example", "rclone.org%3farg",
            "rclone.org%23fragment", "rclone.org%3a443", "cdn%252erclone.org",
            "cdn%25E3%2580%2582rclone.org", "%74elegr%2eam", "rclone.org。。",
        ]
        self.check_hosts(positives, negatives)
        self.check_zone_hosts(positives, negatives)

    def test_hex_and_short_ipv4_obey_address_bounds_and_exclusions(self):
        # Each non-final field contributes one byte. The final field fills
        # the remaining bytes, so e.g. 192.0.513 denotes 192.0.2.1.
        public = {host: "192.0.2.1" for host in (
            "0xc0.0.2.1", "192.0x0.2.1", "192.0.0x2.1", "192.0.2.0x1",
            "0xc0.0.0x2.1", "192.0.513", "192.0x201", "0300.0.01001",
            "0XC0000201", "3221225985", "192.0.%35%31%33.",
        )}
        # An empty hexadecimal digit sequence after 0x is zero in a browser URL.
        public.update({"1.2.3.0x": "1.2.3.0", "1.2.3": "1.2.0.3", "192.0.2": "192.0.0.2",
                       "1.2.65535": "1.2.255.255", "1.16777215": "1.255.255.255",
                       "4294967295": "255.255.255.255"})
        private = {"0xa.1.2.3": "10.1.2.3", "192.0xa8.0.1": "192.168.0.1",
                   "0xac.0x10.0.1": "172.16.0.1", "10.0.513": "10.0.2.1",
                   "0xC0A80001": "192.168.0.1", "012.000.1": "10.0.0.1"}
        negatives = [
            "192.0.513.example", "0xc0.0.2.1.example", "0xgg.0.2.1", "0x100.0.2.1",
            "192.0.65536", "1.16777216", "4294967296", "256.1.2", "1.256.2",
            "1.0x100.1", "1.2.3.256", "1.2.3.4.5", "192..1", "192.0.08",
            "0x" + "f" * 512, "1." + "9" * 512, "0" + "7" * 512 + ".2.3.4",
            "1.2.3.0x" + "f" * 512, "18446744073709551616", "1.2.3.0x100",
            "0x7f.0.0.1", "127.1", "0177.0.013", "0x7f000001", "2130706433",
        ]
        positives = {host: (addr, "Direct IP address") for host, addr in public.items()}
        self.check_hosts(positives, [*private, *negatives])
        positives.update({host: (addr, "Direct Local IP address") for host, addr in private.items()})
        self.check_zone_hosts(positives, negatives)

    def test_custom_ip_patterns_still_see_literal_short_hosts(self):
        iocs = ("Category,DomainRegex,AllowRegex,Comment\n"
                r"Exact,^192\.0\.513$,,fixture" "\n")
        positives = {"192.0.513": ("192.0.513", "Exact")}
        self.check_hosts(positives, ["192.0.2.1", "0xC0000201"], IOCs=iocs)
        self.check_zone_hosts(positives, ["192.0.2.1", "0xC0000201"], IOCs=iocs)

    def test_raw_custom_indicator_alongside_default_ip_rules(self):
        builtins = dedent(build_lookup_table(INDICATORS))
        iocs = builtins + r"Exact,^192\.0\.513$,,fixture" "\n"
        positives = {"192.0.513": ("192.0.513", "Exact"),
                     "0xC0000201": ("192.0.2.1", "Direct IP address")}
        self.check_hosts(positives, [], IOCs=iocs)
        self.check_zone_hosts(positives, [], IOCs=iocs)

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
        }, ["1.2.3.example", "cdn.1.2.3.4", "1.2.3.4.example", "1.2.65536", "1.2.3.256",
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

    def test_numeric_host_conversion_is_limited_to_browser_schemes(self):
        opaque = ["tel", "sms", "callto", "facetime", "facetime-audio", "sip", "steam", "vscode"]
        urls = [f"{scheme}://5550100/tool.exe" for scheme in opaque]
        controls = {
            "https://5550100/tool.exe": "0.84.176.20",
            "ftp://192.0.513/tool.exe": "192.0.2.1",
            "wss://0xC0000201/tool.exe": "192.0.2.1",
            "ssh://192.0.2.1/tool.exe": "192.0.2.1",
            "tel://rclone.org/tool.exe": "rclone.org",
        }
        self.check_url_hosts(controls, urls + ["callto://5550100/", "sms://5550100?body=test"])

    def check_url_hosts(self, positives, negatives):
        urls = [*positives, *negatives]
        for name in ARTIFACTS:
            with self.subTest(name=name):
                rows = self.replay(name, urls)
                for kind, field in (("Chromium History", "URL"), ("Chromium Download", "Tab_URL")):
                    self.assertCountEqual(
                        [(r["ArtifactData"][field], r["Domain"]) for r in rows if r["BrowserArtifact"] == kind],
                        positives.items())
        reader = test_zoneidentifier.ZoneIdentifierReplayTests()
        rows = reader.replay([test_zoneidentifier.download(i, url, url) for i, url in enumerate(urls)])
        self.assertCountEqual(
            [(r["MatchedField"], r["AdsContent"][r["MatchedField"]], r["MatchedDomain"]) for r in rows],
            [(field, url, domain) for field in ("HostUrl", "ReferrerUrl") for url, domain in positives.items()])

    def test_authority_syntax_precedes_percent_decoding(self):
        positives = {
            "user:pass@rclone.org:65535": ("rclone.org", "Data Transfer"),
            "rclone.org:00080": ("rclone.org", "Data Transfer"),
            "rclone.org:": ("rclone.org", "Data Transfer"),
            "user%40example.org@%72clone.org:443": ("rclone.org", "Data Transfer"),
        }
        negatives = [f"{host}:{port}" for host in ("rclone.org", "%72clone.org", "192.0.513", "10.1")
                     for port in ("65536", "065536", "9" * 50, "-1", "0x50", "%38%30", "８０")]
        negatives.extend(["xn--.rclone.org", "[rclone.org]", "%23.rclone.org", "user%40rclone.org",
                          "safe.example%2F.rclone.org", "safe.example%5C.rclone.org", "bad%00.rclone.org"])
        self.check_hosts(positives, negatives)
        self.check_zone_hosts(positives, negatives)

    def test_wildcard_rule_cannot_match_empty_or_invalid_host(self):
        iocs = "Category,DomainRegex,AllowRegex,Comment\nAny,.*,,fixture\n"
        positives = {"[::1]:80": ("::1", "Any"), "host.example": ("host.example", "Any")}
        negatives = ["", ".", "%2e", ":80", "[::abcd::3]", "[192.0.2.1]", "x%20y"]
        self.check_hosts(positives, negatives, IOCs=iocs)
        self.check_zone_hosts(positives, negatives, IOCs=iocs)

    def test_browser_backslash_authority_boundary_preserves_evidence(self):
        positives = {r"https://rclone.org\@safe.example/tool.exe": "rclone.org",
                     r"https://%72clone.org\path/tool.exe": "rclone.org",
                     r"https://192.0.513\tool.exe": "192.0.2.1"}
        self.check_url_hosts(positives, [r"https://safe.example\@rclone.org/tool.exe",
                                       r"ssh://rclone.org\other/tool.exe"])
        row = test_zoneidentifier.download(1, r"https://rclone.org\tool.exe")
        reader = test_zoneidentifier.ZoneIdentifierReplayTests()
        self.assertEqual(reader.replay([row], HostUrlRegex=r"^https://rclone\.org/tool\.exe$"), [])
        self.assertEqual(len(reader.replay([row], HostUrlRegex=r"^https://rclone\.org\\tool\.exe$")), 1)

    def test_browser_width_and_ignored_characters_respect_exclusions(self):
        positives = {"ｒｃｌｏｎｅ．ｏｒｇ": ("rclone.org", "Data Transfer"),
                     "１９２．０．５１３": ("192.0.2.1", "Direct IP address"),
                     "r%E2%80%8Bclone.org": ("rclone.org", "Data Transfer")}
        negatives = ["ｔｅｌｅｇｒ．ａｍ", "xn--1.rclone.org"]
        for char in "\u200b\u00ad\u2060\ufe00\ufeff":
            positives[f"r{char}clone.org"] = ("rclone.org", "Data Transfer")
            negatives.append(f"t{char}elegr.am")
        negatives.extend(f"x{c}.rclone.org" for c in "\u200c\u200d\u2066\u2069\u00a0")
        self.check_hosts(positives, negatives)
        self.check_zone_hosts(positives, negatives)

    def test_decoded_short_address_keeps_custom_rule_before_numeric_fallback(self):
        iocs = dedent(build_lookup_table(INDICATORS)) + r"Exact,^192\.0\.513$,,fixture" "\n"
        positives = {"192.0.%35%31%33": ("192.0.513", "Exact")}
        self.check_hosts(positives, [], IOCs=iocs)
        self.check_zone_hosts(positives, [], IOCs=iocs)

    def test_ignored_raw_rule_does_not_block_canonical_ip_or_bypass_its_allowlist(self):
        iocs = (dedent(build_lookup_table(INDICATORS))
                + r"Ignored,^192\.0\.513$,^192\.0\.513$,fixture" "\n"
                + r"Disabled,.*,^.+$,fixture" "\n"
                + r"Raw,^%72clone\.org$,,fixture" "\n")
        positives = {"192.0.513": ("192.0.2.1", "Direct IP address"),
                     "0xC0000201": ("192.0.2.1", "Direct IP address"),
                     "%72clone.org": ("%72clone.org", "Raw")}
        self.check_hosts(positives, ["0x7f000001", "10.1"], IOCs=iocs)
        self.check_zone_hosts(positives, ["0x7f000001", "10.1"], IOCs=iocs)
        same_rule = ("Category,DomainRegex,AllowRegex,Comment\n"
                     r"Custom,^(192\.0\.513|192\.0\.2\.1)$,^192\.0\.513$,fixture" "\n"
                     r"Tld,\.am$,^telegr\.am$,fixture" "\n")
        self.check_hosts({}, ["192.0.513", "192.0.%35%31%33", "t%65legr.am"], IOCs=same_rule)
        self.check_zone_hosts({}, ["192.0.513", "192.0.%35%31%33", "t%65legr.am"], IOCs=same_rule)
