"""Native EVTX evidence checks with inert event fields and the shipped Defender rule."""

import json
import unittest

import yaml

from native_vql import BINARY, ROOT, collect_evtx as collect
from test_eventlogs import DEFENDER
from test_evtx_differential import event, event_source


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class CommandEvidenceTests(unittest.TestCase):
    command = "Set-MpPreference -DisableScriptScanning 1"
    binding = 'ParameterBinding(Set-MpPreference): name="DisableRealtimeMonitoring"; value="True"'

    def check_hits(self, events, expected):
        artifact = yaml.safe_load((ROOT / "vql/Evtx.yaml").read_text(encoding="utf-8"))
        artifact["sources"][0].pop("precondition")
        rows = collect(artifact, event_source(events), args={
            "DateAfter": "2025-01-01", "DateBefore": "2025-01-02", "VSSAnalysisAge": "7",
            "DetectionRegex": "^" + DEFENDER + "$",
        })
        self.assertCountEqual([r["OSPath"] for r in rows], list(expected))
        for row in rows:
            key = row["OSPath"]
            with self.subTest(case=key):
                self.assertEqual(row["Detection"]["ID"], DEFENDER)
                self.assertEqual(row["Detection"]["HitString"], expected[key])

    def test_invalid_prefix_cannot_hide_a_later_ordinary_match(self):
        events, expected = {}, {}
        # A speculative path match can swallow part of the next serialized
        # command. It starts inside a different token and must supply no hit.
        for prefix in ("#", "Write-Output 1; #", "test-"):
            for value in ("report", "$folder", "'report'"):
                for separator in ("\n", "\r\n", "\n\t", "\r\n\t", "\n\n"):
                    first = prefix + "Add-MpPreference -ExclusionPath " + value + separator
                    for tail in (self.binding, self.command, "Add-MpPreference -ExclusionPath $other"):
                        text = first + tail
                        events[text] = event("powershell", 4104, data={"ScriptBlockText": text})
                        if tail == self.binding:
                            expected[text] = [json.dumps(tail)[1:-1]]
                        else:
                            boundary = r"\t" if separator.endswith("\t") else r"\n"
                            expected[text] = [boundary + tail + ('"' if tail == self.command else '')]
        self.check_hits(events, expected)

    def test_structured_and_rendered_fields_keep_distinct_matches_in_source_order(self):
        events, expected = {}, {}
        for code, key, tail in ((4104, "ScriptBlockText", self.command), (4103, "Payload", self.binding)):
            text = "#Add-MpPreference -ExclusionPath $folder\r\n\t" + tail
            structured = json.dumps(tail)[1:-1] if code == 4103 else r"\t" + tail + '"'
            rendered = tail if code == 4103 else "\t" + tail
            for data, user, message in ((True, False, False), (False, True, False),
                                        (False, False, True), (True, True, True)):
                label = f"{code}-{data}-{user}-{message}"
                events[label] = event("powershell", code, message=text if message else None,
                                      data={key: text} if data else None,
                                      user={key: text} if user else None)
                expected[label] = ([structured] if data or user else []) + ([rendered] if message else [])
        self.check_hits(events, expected)

    def test_overlap_inserts_between_ordinary_matches_without_reordering_duplicates(self):
        first = self.command
        second = "Set-MpPreference -DisableRealtimeMonitoring $true"
        # The ordinary disjoint search skips the second command on the
        # shared pipe. Its first occurrence belongs before the binding.
        text = first + "|" + second + "|" + self.binding + "|" + second + "|"
        self.check_hits({"ordered": event("powershell", 4104, message=text)},
                        {"ordered": [" " + first + "|", "|" + second + "|", self.binding]})

    def test_terminal_hit_is_not_sorted_at_an_earlier_longer_prefix(self):
        # EventData keeps the serialized closing quote. Message ends at EOF.
        # Both contain a space before the same command text.
        text = "Add-MpPreference -ExclusionPath $folder\r\n    " + self.command
        self.check_hits({"prefix": event("powershell", 4104, data={"ScriptBlockText": text}, message=text)},
                        {"prefix": ['"Add-MpPreference -ExclusionPath $folder\\r\\n',
                                    " " + self.command + '"', " Add-MpPreference -ExclusionPath $folder",
                                    " " + self.command]})
