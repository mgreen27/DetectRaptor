"""Replay Zone.Identifier matching against synthetic NTFS stream contents."""

import csv
import io
from pathlib import Path
import re
import sys
import unittest

import yaml

from native_vql import BINARY, collect, stub

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / "vql" / "ZoneIdentifier.yaml"
sys.path.insert(0, str(ROOT / "scripts"))
import zoneidentifier


def download(inode, host_url, referrer=None):
    lines = ["[ZoneTransfer]", "ZoneId=3"]
    if referrer:
        lines.append("ReferrerUrl=" + referrer)
    if host_url:
        lines.append("HostUrl=" + host_url)
    data = "\r\n".join(lines) + "\r\n"
    return dict(Inode=inode, OSPath=f"fixture-{inode}", HostObject="download",
                AdsName="Zone.Identifier", HostTimestampsSI={}, Size=len(data), AdsContent=data)


class ZoneIdentifierTests(unittest.TestCase):
    def test_generated_artifact_matches_source(self):
        template = (ROOT / "templates" / "ZoneIdentifier.template").read_text()
        template = zoneidentifier.render_template(template)
        table = zoneidentifier.build_lookup_table(ROOT / "csv" / "WebBrowsers.csv")
        self.assertEqual(ARTIFACT.read_text(), template.replace("%splitme%", table))

    def test_padded_addresses_keep_the_same_ip_exclusions_as_decimal(self):
        params = yaml.safe_load(ARTIFACT.read_text())["parameters"]
        table = next(p["default"] for p in params if p["name"] == "IOCs")
        rules = {r["Category"]: r for r in csv.DictReader(io.StringIO(table))}
        direct = rules["Direct IP address"]
        public = re.compile(direct["DomainRegex"])
        excluded = re.compile(direct["AllowRegex"])
        local = re.compile(rules["Direct Local IP address"]["DomainRegex"])

        # Preserve even the existing 127.0.0.1 prefix exclusion. In octal the
        # decimal suffix ranges 1, 10-19 and 100-199 have different boundaries.
        for octet in range(256):
            for address in ((octet, 4, 5, 6), (172, octet, 1, 2), (192, octet, 2, 1),
                            (10, 1, octet, 1), (127, 0, 0, octet)):
                decimal = ".".join(str(v) for v in address)
                padded = ".".join(f"0{v:o}" for v in address)
                self.assertRegex(padded, public)
                for pattern in (excluded, local):
                    self.assertEqual(bool(pattern.search(padded)), bool(pattern.search(decimal)),
                                     (padded, decimal))

    def test_literal_names_alternatives_and_explicit_regexes(self):
        for pattern, host in (("anydesk.com", "anydesk.com"),
                              ("rarlab.com|win-rar.com", "win-rar.com"),
                              (r"ghcr\.io", "ghcr.io"),
                              ("(raw|objects).githubusercontent.com", "objects.githubusercontent.com")):
            with self.subTest(pattern=pattern):
                compiled = re.compile(zoneidentifier.domain_pattern(pattern))
                self.assertRegex(host, compiled)
                self.assertRegex("sub." + host, compiled)
                self.assertNotRegex("not" + host, compiled)
                self.assertNotRegex(host + ".example", compiled)
                self.assertNotRegex(host.replace(".", "X"), compiled)
        for pattern in (r"\.am$", r"^s\.id$", r"\d{1,3}\.\d{1,3}\.\d{1,3}"):
            self.assertEqual(zoneidentifier.domain_pattern(pattern), pattern)


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class ZoneIdentifierReplayTests(unittest.TestCase):
    def replay(self, downloads, **args):
        artifact = yaml.safe_load(ARTIFACT.read_text())
        artifact["sources"][0].pop("precondition")
        upstream = stub("Windows.NTFS.ADSHunter",
                        ["TargetGlob", "AdsContentRegex", "AdsNameGlob"], downloads)
        return collect(artifact, upstream, args=args)

    def test_domains_and_referrers(self):
        rows = self.replay([
            download(1, "https://anydesk.com/tool.exe"),
            download(2, "https://notanydesk.com/tool.exe"),
            download(3, "https://anydeskXcom.invalid/tool.exe"),
            download(4, "https://anydesk.com.example/tool.exe"),
            download(5, "https://download.example/tool.exe", "https://anydesk.com"),
            download(6, "https://cdn.AnyDesk.com.:443/tool.EXE?source=web", "https://rclone.org/"),
            download(7, "https://anydesk.com@download.example/tool.exe"),
            download(8, "https://anydesk.com/readme.txt", "https://rclone.org/download.exe"),
            download(9, None, "https://anydesk.com/tool.exe"),
            download(10, "https://anydesk.com/download?name=tool.zip&v=1"),
        ])
        self.assertCountEqual(
            [(r["Inode"], r["MatchedField"], r["MatchedDomain"]) for r in rows],
            [(1, "HostUrl", "anydesk.com"), (5, "ReferrerUrl", "anydesk.com"),
             (6, "HostUrl", "cdn.AnyDesk.com"), (6, "ReferrerUrl", "rclone.org"),
             (10, "HostUrl", "anydesk.com")])
        hit = next(r for r in rows if r["Inode"] == 5)
        self.assertEqual(hit["AdsContent"]["HostUrl"], "https://download.example/tool.exe")
        self.assertEqual(hit["AdsContent"]["ReferrerUrl"], "https://anydesk.com")

    def test_office_and_disk_image_extensions(self):
        extensions = ("docx", "xlsx", "xlsb", "pptx", "vhdx")
        rows = self.replay([download(i, f"https://rclone.org/download.{ext}")
                            for i, ext in enumerate((*extensions, "docother"))])
        self.assertCountEqual([r["Inode"] for r in rows], range(len(extensions)))

    def test_download_routes_and_quoted_filenames(self):
        paths = [
            "setup.msix", "setup.MSIXBundle", "script.ps1xml",
            "release.7z.001", "release.zip.002", "installer.exe/",
            "installer.exe/download", "file.zip/download?mirror=1",
            "installer.exe;session=1234", "100%done.exe", "installer.exe ",
            'download?name="installer.exe"&v=1',
            "download?response-content-disposition=attachment%3B%20filename%3D%22file.exe%22",
        ]
        negatives = ["setup.msix.txt", "installer.exe/download/readme.txt",
                     "file.zip.001.txt", "a.7z.header", "download?name=test.exe%22.txt"]
        rows = self.replay([download(i, "https://rclone.org/" + path)
                            for i, path in enumerate(paths + negatives)])
        self.assertCountEqual([r["Inode"] for r in rows], range(len(paths)))

    def test_quoted_content_disposition_parameter_whitespace(self):
        prefix = "https://rclone.org/download?response-content-disposition=attachment%3B%20filename%3D"
        filenames = [
            "%22setup.exe%22%3B", "%22setup.exe%22%20%3B", "%22setup.exe%22+%3B",
            "%22setup.exe%22%09%20%3b", '"setup.exe" ;',
        ]
        negatives = ["%22setup.exe.txt%22%20%3B", "%22setup.exe%22.txt%3B",
                     "%22setup.exe%22%20.txt%3B", "%22setup.exe%22+other%3B"]
        urls = [prefix + value + "%20size%3D1024" for value in filenames + negatives]
        rows = self.replay([download(i, url) for i, url in enumerate(urls)])
        self.assertCountEqual([(r["Inode"], r["AdsContent"]["HostUrl"]) for r in rows],
                              list(enumerate(urls[:len(filenames)])))

    def check_unquoted_filename(self, whitespace, delimiter="%3B"):
        prefix = "https://rclone.org/download?response-content-disposition=attachment%3B%20filename%3D"
        suffix = whitespace + delimiter + "%20size%3D1024"
        url = prefix + "tool.exe" + suffix
        rows = self.replay([
            download(1, url, "https://anydesk.com/"),
            download(2, prefix + "tool.exe.txt" + suffix),
            download(3, prefix + "tool.exe" + whitespace + ".txt" + delimiter),
            download(4, "https://rclone.org/download#filename=tool.exe" + suffix),
        ])
        self.assertCountEqual(
            [(r["Inode"], r["MatchedField"], r["AdsContent"]["HostUrl"]) for r in rows],
            [(1, "HostUrl", url), (1, "ReferrerUrl", url)])

    def test_unquoted_filename_encoded_space(self):
        self.check_unquoted_filename("%20")

    def test_unquoted_filename_form_space(self):
        self.check_unquoted_filename("+")

    def test_unquoted_filename_encoded_tab(self):
        self.check_unquoted_filename("%09")

    def test_unquoted_filename_literal_space(self):
        self.check_unquoted_filename(" ", ";")

    def test_unquoted_filename_preserves_encoded_name_and_mixed_padding(self):
        url = "https://rclone.org/download?id=1&filename=part%20%232.ZIP.001%09+%20%3bsize=1024"
        rows = self.replay([download(1, url)])
        self.assertEqual([r["AdsContent"]["HostUrl"] for r in rows], [url])

    def test_unquoted_whitespace_requires_a_filename_and_parameter_delimiter(self):
        paths = [
            "tool.exe+;session=1", "tool.exe%20%3B", "tool.exe/download+%3B",
            "?filename=tool.exe+", "?filename=tool.exe%20&v=1", "?filename=tool.exe%09#details",
            "?filename=tool.exe+other%3B", "?filename=tool.exe%20%2Etxt%3B",
            "?filename=tool.exe%09/readme.txt", "?otherfilename=tool.exe+%3B",
            "?filename=readme.txt%3B%20other%3Dtool.exe+%3B",
            "?filename=readme.txt&other=tool.exe+%3B",
        ]
        self.assertEqual(self.replay([download(i, "https://rclone.org/" + path)
                                      for i, path in enumerate(paths)]), [])

    def test_semicolon_inside_a_quoted_filename_is_not_a_parameter_boundary(self):
        prefix = "https://rclone.org/download?response-content-disposition=attachment%3B%20filename%3D"
        filenames = [
            '"tool.exe ;notes.txt"', "'tool.exe ;notes.txt'",
            "%22tool.exe%20%3Bnotes.txt%22", "%27tool.exe+%3Bnotes.txt%27",
        ]
        self.assertEqual(self.replay([download(i, prefix + value + "%3B%20size%3D1024")
                                      for i, value in enumerate(filenames)]), [])

    def check_disposition(self, positives, negatives):
        prefix = "https://rclone.org/download?response-content-disposition=attachment%3B%20"
        urls = [prefix + part + "%3B%20size%3D1024" for part in positives + negatives]
        rows = self.replay([download(i, url, "https://anydesk.com/")
                            for i, url in enumerate(urls)])
        self.assertCountEqual(
            [(r["Inode"], r["AdsContent"]["HostUrl"], r["MatchedField"]) for r in rows],
            [(i, url, field) for i, url in enumerate(urls[:len(positives)])
             for field in ("HostUrl", "ReferrerUrl")])

    def test_padded_filename_assignment(self):
        self.check_disposition(
            ["filename%20%3Dtool.exe%20", "filename%20%3D%20tool.exe%20", "filename = tool.exe "],
            ["filename%20%3D%20tool.exe.txt%20", "otherfilename = tool.exe "])

    def test_padded_filename_with_interior_apostrophe(self):
        self.check_disposition(
            ["filename%3DO%27Brien-tool.exe%20", "filename%3DO'Brien-tool.exe%20"],
            ["filename%3DO%27Brien-tool.exe.txt%20", "filename%3DO'Brien-tool.exe+notes.txt"])

    def test_padded_extended_filename(self):
        self.check_disposition(
            ["filename*%3DUTF-8''tool.exe%20", "filename%2A%3DUTF-8%27%27tool.exe%20"],
            ["filename%2A%3DUTF-8%27%27tool.exe.txt%20", "filenameX%3DUTF-8''tool.exe%20"])

    def test_quoted_filename_delimiters_are_data(self):
        self.check_disposition(
            ["filename%3D%22abc%3B%20filename%3Dtool.exe%22%20",
             "filename%3D%22notes.txt%22%3B%20filename*%3DUTF-8%27%27tool.exe%20"],
            ["filename%3D%22abc%3B%20filename%3Dtool.exe%20%3Bnotes.txt%22",
             "filename%3D%22abc%3B+filename%3Dtool.exe+%3Bnotes.txt%22",
             "filename%3D%22abc%5C%22tool.exe%3Bnotes.txt%22",
             "filename%3D%22tool.exe%3Bnotes.txt%22",
             'filename="abc; filename=tool.exe ;notes.txt"',
             "filename='abc; filename=tool.exe ;notes.txt'"])

    def test_custom_host_url_regex_sees_original_quoted_delimiters(self):
        url = "https://rclone.org/download?filename=%22tool.exe%3Bnotes.txt%22"
        rows = self.replay([download(1, url)], HostUrlRegex=r"exe%3Bnotes\.txt")
        self.assertEqual([r["AdsContent"]["HostUrl"] for r in rows], [url])

    def test_nested_hosts_and_email_domains_are_not_downloads(self):
        negatives = [
            "readme.txt?origin=https://example.com",
            "readme.txt?origin=https%3A%2F%2Fexample.com",
            "readme.txt?from=name@example.com",
            "readme.txt?from=name%40example.com&x=1",
            "readme.txt?to=https://example.com/&id=1",
            "readme.txt?from=https://example.com#x",
            "readme.txt?origin=https://example.zip",
            "readme.txt?origin=https://example.zip?abc=1",
            "readme.txt?origin=https://example.zip/#x",
            "readme.txt?origin=//example.zip/",
            "readme.txt?to=https://example.com/readme.txt",
            "readme.txt?origin=https://example.com&name=report.txt",
            "readme.txt?origin=https://example.net",
        ]
        positives = [
            "readme.txt?download=tool.com", "tool.com?origin=https://example.net",
            "readme.txt?from=https://example.net/tool.com",
            "readme.txt?from=https%3A%2F%2Fexample.com%2Ftool.zip",
            "readme.txt?from=https://example.com?file=setup.exe",
            "readme.txt?from=name@example.com&name=part.zip.001",
            "readme.txt?origin=https://example.com&signature=abc&filename=setup.exe",
            "data.zip?token=abc&to=name@example.com", "download?filename=user@example.zip",
            "download?name=tool@release.exe", "download?file=dir//tool.zip",
        ]
        fixtures = []
        expected = []
        for host, referrer, field in (("rclone.org", None, "HostUrl"),
                                      ("cdn.example.org", "https://rclone.org/", "ReferrerUrl")):
            for path in positives + negatives:
                url = f"https://{host}/{path}"
                if path in positives:
                    expected.append((len(fixtures), field, url))
                fixtures.append(download(len(fixtures), url, referrer))
        rows = self.replay(fixtures)
        self.assertCountEqual([(r["Inode"], r["MatchedField"], r["AdsContent"]["HostUrl"])
                               for r in rows], expected)

    def test_explicit_filenames_that_resemble_email_addresses(self):
        # Frozen filename regressions, including encoded disposition parameters.
        assignments = (
            "filename*=UTF-8''", "filename%2A%3DUTF-8''", "filename%20%3D%20",
            "response-content-disposition=attachment%3B%20filename%3D",
            "response-content-disposition=attachment%3B%20filename%2A%3DUTF-8''",
            "response-content-disposition=attachment;filename*=UTF-8''",
        )
        names = ("report%40site.zip", "brief%40site.com", "user@site.zip",
                 "user@site.com", "user%40site.ws")
        positives = [key + name for key in assignments for name in names]
        negatives = [
            "from=user@site.com", "otherfilename%3Dbrief%40site.com",
            "origin=https://site.zip&filename*=UTF-8''readme.txt",
            "filename*=UTF-8''user@site.zip.txt",
            "filename*=UTF-8''readme.txt&to=user@site.com",
            "response-content-disposition=attachment%3B%20filename%3Dreadme.txt"
            "%3B%20owner%3Duser%40site.com",
        ]
        fixtures, expected = [], []
        for host, referrer, field in (("rclone.org", None, "HostUrl"),
                                      ("cdn.example.org", "https://rclone.org/", "ReferrerUrl")):
            for query in positives + negatives:
                url = f"https://{host}/fetch?{query}"
                if query in positives:
                    expected.append((len(fixtures), field, url))
                fixtures.append(download(len(fixtures), url, referrer))
        rows = self.replay(fixtures)
        self.assertCountEqual([(r["Inode"], r["MatchedField"], r["AdsContent"]["HostUrl"])
                               for r in rows], expected)

    def check_query_downloads(self, positives, negatives):
        fixtures, expected = [], []
        for host, referrer, field in (("rclone.org", None, "HostUrl"),
                                      ("cdn.example.org", "https://rclone.org/", "ReferrerUrl")):
            for i, query in enumerate(positives + negatives):
                url = f"https://{host}/fetch?{query}"
                if i < len(positives):
                    expected.append((len(fixtures), field, url))
                fixtures.append(download(len(fixtures), url, referrer))
        rows = self.replay(fixtures)
        self.assertCountEqual([(r["Inode"], r["MatchedField"], r["AdsContent"]["HostUrl"])
                               for r in rows], expected)

    def test_nested_authority_and_address_list_are_not_filenames(self):
        prefixes = ("link=https://user+tag@", "origin=https://foo%20bar@",
                    "origin=https://cdn%2D01.", "from=//us%65r@", "location=https://%65",
                    "cc=user1@example.org,user@", "cc=user1%40example.org%2Cuser%40")
        negatives = [prefix + "site." + ext for prefix in prefixes for ext in ("com", "zip", "ws")]
        self.check_query_downloads([
            "url=https://user+tag@site.com/file.zip",
            "url=https://cdn%2D01.site.com?file=setup.exe",
            "cc=user1@example.org,user@site.com&name=report.zip",
            "filename=last,first@site.com",
        ], negatives)

    def test_encoded_url_delimiters_apply_only_inside_nested_links(self):
        prefix = "url=https%3A%2F%2Fassets.example.org%2F"
        positives = [prefix + "file." + ext + suffix
                     for ext in ("exe", "zip", "docx")
                     for suffix in ("%3Ftoken%3D1", "%23sec", "%26next%3D22")]
        self.check_query_downloads(positives + [
            prefix + "readme.txt%23notes&filename=setup.exe",
            "filename=part%23two.exe",
        ], [
            prefix + "readme.txt%23notes.exe", prefix + "readme.txt%23id%3Fname%3Dsetup.exe",
            "url=https%3A%2F%2Fcdn%2D01.site.com%3Fid%3D22",
            "url=https://assets.example.org/setup.exe%23notes.txt",
            "filename=setup.exe%23notes.txt", "filename=setup.exe%26notes.txt",
            "filename=setup.exe%3Fnotes.txt",
        ])

    def test_encoded_parameters_after_closed_disposition_filename(self):
        prefix = "response-content-disposition=attachment%3B%20filename%3D%22"
        positives = [prefix + name + "%22" + suffix
                     for name in ("setup.exe", "tool.zip", "report.docm")
                     for suffix in ("%3Ftoken%3D25", "%26token%3D99")]
        self.check_query_downloads(positives, [
            prefix + "setup.exe%26token%3D99.txt%22",
            prefix + "setup.exe%3Ftoken%3D25.txt%22",
            prefix + "setup.exe%22%26notes.txt",
            prefix + "setup.exe.txt%22%3Ftoken%3D1",
            prefix + "readme.txt%22%26note%3D%22setup.exe%3Bnotes.txt%22",
            "filename=setup.exe%22%26token%3D25",
        ])

    def test_custom_host_url_regex_keeps_nested_host_text(self):
        url = "https://rclone.org/readme.txt?origin=https://example.com"
        rows = self.replay([download(1, url)], HostUrlRegex=r"origin=https://example\.com$")
        self.assertEqual([r["AdsContent"]["HostUrl"] for r in rows], [url])

    def test_download_extension_must_precede_the_fragment(self):
        urls = [
            "https://rclone.org/setup.exe#details",
            "https://rclone.org?name=setup.zip#section",
            "https://rclone.org/download?name=%22part%232.exe%22#info",
            "https://rclone.org/part%232.dll#info",
        ]
        negatives = [
            "https://rclone.org/download#readme.exe",
            "https://rclone.org/?id=42#download?name=setup.zip",
            "https://rclone.org/setup.exe.txt#preview.dll",
        ]
        referrer = "https://anydesk.com/"
        rows = self.replay([download(i, url, referrer)
                            for i, url in enumerate(urls + negatives)])
        self.assertCountEqual(
            [(r["Inode"], r["AdsContent"]["HostUrl"], r["MatchedField"]) for r in rows],
            [(i, url, field) for i, url in enumerate(urls)
             for field in ("HostUrl", "ReferrerUrl")])

    def test_custom_host_url_regex_can_match_the_fragment(self):
        url = "https://rclone.org/download#readme.exe"
        rows = self.replay([download(1, url)], HostUrlRegex=r"#readme\.exe$")
        self.assertEqual([r["AdsContent"]["HostUrl"] for r in rows], [url])

    def test_indented_stream_fields(self):
        sample = download(1, "https://rclone.org/tool.exe", "https://anydesk.com/")
        sample["AdsContent"] = sample["AdsContent"].replace("\r\n", "\r\n \t")
        rows = self.replay([sample])
        self.assertCountEqual([r["MatchedField"] for r in rows], ["HostUrl", "ReferrerUrl"])

    def test_ip_rules_and_field_specific_exclusions(self):
        rows = self.replay([
            download(1, "https://telegr.am/tool.exe", "https://other.am/"),
            download(2, "https://other.am/tool.exe", "https://telegr.am/"),
            download(3, "https://telegr.am/tool.exe", "https://telegr.am/"),
            download(4, "https://192.168.1.2/tool.exe", "https://192.0.2.1/"),
        ])
        self.assertCountEqual(
            [(r["Inode"], r["MatchedField"], r["Category"]) for r in rows],
            [(1, "ReferrerUrl", "TLD"), (2, "HostUrl", "TLD"),
             (4, "HostUrl", "Direct Local IP address"), (4, "ReferrerUrl", "Direct IP address")])

    def test_custom_regexes(self):
        rows = self.replay([
            download(1, "https://file.example/a.txt", "https://allowed.example/"),
            download(2, "https://file.example/b.exe", "https://other.example/"),
        ], HostUrlRegex=r"\.txt$", IOCs="Category,DomainRegex,AllowRegex,Comment\n"
                r"Custom,\.example$,^allowed\.,fixture" + "\n")
        self.assertEqual([(r["Inode"], r["MatchedField"], r["Category"]) for r in rows],
                         [(1, "HostUrl", "Custom")])
        rows = self.replay([download(3, "https://rclone.org/tool.exe/download"),
                            download(4, "https://rclone.org/tool.exe")],
                           HostUrlRegex=r"^https://rclone\.org/tool\.exe/download$")
        self.assertEqual([r["Inode"] for r in rows], [3])

    def test_encoded_dns_separators_in_host_and_referrer_preserve_evidence(self):
        host = "https://cdn%2erclone.org%2E:443/tool.exe"
        referrer = "https://AnyDesk%2Ecom%2e/"
        rows = self.replay([
            download(1, host, referrer),
            download(2, "https://rclone.org%2eexample.org/tool.exe", "https://rclone%2Eorg@example.org"),
            download(3, "https://example.org/tool.exe?next=rclone%2Eorg", "https://notrclone%2Eorg"),
        ])
        self.assertCountEqual([(r["Inode"], r["MatchedField"], r["MatchedDomain"]) for r in rows],
                              [(1, "HostUrl", "cdn.rclone.org"), (1, "ReferrerUrl", "AnyDesk.com")])
        for row in rows:
            self.assertEqual(row["AdsContent"]["HostUrl"], host)
            self.assertEqual(row["AdsContent"]["ReferrerUrl"], referrer)

    def test_local_and_public_ip_categories_require_complete_ipv4_addresses(self):
        hosts = ["10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1.", "172.32.0.1",
                 "10.example.org", "192.168.1.1.example", "172.16.1.256", "10.999.1.1", "1.2.3.example",
                 "999.999.999.999", "1.2.3.4.example", "10.rclone.org"]
        rows = self.replay([download(i, f"https://{host}/tool.exe") for i, host in enumerate(hosts)])
        self.assertCountEqual([(r["Inode"], r["Category"]) for r in rows],
                              [(i, "Direct Local IP address") for i in range(4)] +
                              [(4, "Direct IP address"), (12, "Data Transfer")])

    def test_shortener_and_tld_boundaries_are_field_specific(self):
        rows = self.replay([
            download(1, "https://j.mp./tool.exe", "https://cdn.telegr.am"),
            download(2, "https://u.to.example/tool.exe", "https://nottelegr.am"),
            download(3, "https://u.no.example/tool.exe", "https://telegr.am.host.am"),
            download(4, "https://abc.ewpXlive/tool.exe", "https://abc.ewp.live.example"),
        ])
        self.assertCountEqual([(r["Inode"], r["MatchedField"], r["Category"]) for r in rows],
                              [(1, "HostUrl", "URL Shortener"), (2, "ReferrerUrl", "TLD"),
                               (3, "ReferrerUrl", "TLD")])

    def test_custom_inline_flags_are_scoped_to_each_indicator(self):
        rules = [r"Strict,(?-i)^beta\.example$,,fixture", r"Other,^alpha\.example$,,fixture"]
        for order in (rules, rules[::-1]):
            iocs = "Category,DomainRegex,AllowRegex,Comment\n" + "\n".join(order) + "\n"
            rows = self.replay([
                download(1, "https://ALPHA.example/tool.exe", "https://BETA.example"),
                download(2, "https://beta.example/tool.exe", "https://ALPHA.example"),
            ], IOCs=iocs)
            self.assertCountEqual([(r["Inode"], r["MatchedField"], r["Category"]) for r in rows],
                                  [(1, "HostUrl", "Other"), (2, "HostUrl", "Strict"),
                                   (2, "ReferrerUrl", "Other")])

    def test_padded_ipv4_classifies_public_and_private_without_rewriting_evidence(self):
        public = ["192.0.2.01", "192.000.002.001", "010.0.0.1", "0254.040.0.1"]
        private = ["012.0.0.1", "0300.0250.1.2", "0254.020.0.1", "172.037.0.1"]
        negatives = ["192.0.2.08", "10.1.2.09", "192.0.2.0400", "192.000.002.001.example",
                     "012.0.0.1.example", "127.000.0.001", "0177.0.0.01", "0177.0.0.013"]
        rows = self.replay([download(i, f"https://{host}/tool.exe", f"https://{local}/")
                            for i, (host, local) in enumerate(zip(public, private))] +
                           [download(i + len(public), f"https://{host}/tool.exe")
                            for i, host in enumerate(negatives)])
        self.assertCountEqual(
            [(r["MatchedField"], r["MatchedDomain"], r["Category"]) for r in rows],
            [("HostUrl", host, "Direct IP address") for host in public] +
            [("ReferrerUrl", host, "Direct Local IP address") for host in private])

    def test_padded_ipv4_keeps_custom_host_patterns_literal(self):
        iocs = ("Category,DomainRegex,AllowRegex,Comment\n"
                r"Exact,^192\.0\.2\.01$,,fixture" "\n")
        rows = self.replay([download(1, "https://192.0.2.01/tool.exe", "https://192.0.2.1/")], IOCs=iocs)
        self.assertEqual([(r["MatchedField"], r["MatchedDomain"]) for r in rows],
                         [("HostUrl", "192.0.2.01")])
