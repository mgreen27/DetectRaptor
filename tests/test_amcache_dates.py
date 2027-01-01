"""Replay Amcache time filters with synthetic registry key timestamps."""

import json
from pathlib import Path
import sys
import unittest

import yaml

from native_vql import BINARY, collect


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from regex_prefilter import render_prefilter

UNSET = "0001-01-01T00:00:00Z"
EPOCH = "1970-01-01T00:00:00Z"
START = "2025-01-02T00:00:00Z"
STOP = "2025-01-04T00:00:00Z"
MODERN = ["2025-01-01T00:00:00Z", START, "2025-01-03T00:00:00Z", STOP,
          "2025-01-05T00:00:00Z"]
TIMES = [None, UNSET, EPOCH, *MODERN]


class AmcacheDateTests(unittest.TestCase):
    def test_shipped_query_matches_template(self):
        template = (ROOT / "templates" / "Amcache.template").read_text()
        shipped = (ROOT / "vql" / "Amcache.yaml").read_text()
        source = yaml.safe_load(render_prefilter(template).replace("%whitelist%", "").replace("%splitme%", ""))
        self.assertEqual(source["sources"], yaml.safe_load(shipped)["sources"])

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
    def test_registry_key_time_bounds(self):
        artifact = yaml.safe_load((ROOT / "vql" / "Amcache.yaml").read_text())
        artifact["sources"][0].pop("precondition")
        # Keep the generated query intact. Replace only the Windows hive reader.
        events = json.dumps([{"Stamp": stamp} for stamp in TIMES])
        stub = {
            "name": "Windows.Detection.Amcache",
            "parameters": [{"name": "KeyPathGlob"}, {"name": "NameRegex"}],
            "sources": [{"query": rf"""
                SELECT if(condition=Stamp != NULL, then=timestamp(string=Stamp)) AS KeyMTime,
                       'AnyDesk.exe' AS EntryName, 'AnyDesk.exe' AS OriginalFileName,
                       '''C:\Program Files (x86)\AnyDesk\AnyDesk.exe''' AS EntryPath,
                       'fixture' AS Publisher, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' AS SHA1
                FROM parse_json_array(data='''{events}''')
                WHERE EntryName =~ NameRegex
            """}],
        }
        for args, expected in (
            ({}, TIMES),
            ({"DateAfter": "", "DateBefore": ""}, TIMES),
            ({"DateAfter": START}, MODERN[2:]),
            ({"DateBefore": STOP}, [EPOCH, *MODERN[:3]]),
            ({"DateAfter": START, "DateBefore": STOP}, [MODERN[2]]),
            ({"DateAfter": STOP, "DateBefore": START}, []),
            ({"DateAfter": EPOCH}, MODERN),
            ({"DateBefore": EPOCH}, []),
        ):
            with self.subTest(**args):
                rows = collect(artifact, stub, args=args)
                self.assertCountEqual([row["KeyMTime"] for row in rows], expected)
        for args in ({"DateAfter": "bad-date"}, {"DateAfter": START, "DateBefore": "bad-date"}):
            with self.subTest(**args):
                with self.assertRaisesRegex(AssertionError, "Invalid Amcache DateAfter or DateBefore"):
                    collect(artifact, stub, args=args)
