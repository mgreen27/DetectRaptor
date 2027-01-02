"""Replay renamed binaries with synthetic version information and empty files."""

import json
import tempfile
import unittest
from pathlib import Path

import yaml

from native_vql import BINARY, collect


ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / "vql" / "BinaryRename.yaml"


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class BinaryRenameTests(unittest.TestCase):
    def renamed(self, files, table=None):
        """Return the reported names. files maps a name to (original, internal)."""
        artifact = yaml.safe_load(ARTIFACT.read_text(encoding="utf-8"))
        source, = artifact["sources"]
        # Only replace the PE parser. Glob, lookup and filters stay as shipped.
        parser = "parse_pe(file=OSPath).VersionInformation"
        self.assertEqual(source["query"].count(parser), 1)
        source["query"] = ("LET Versions <= parse_json(data=VersionData)\n"
                           + source["query"].replace(parser, "get(item=Versions, field=Name)"))
        versions = {name: dict(OriginalFilename=original, InternalName=internal)
                    for name, (original, internal) in files.items()}
        artifact["parameters"].append(dict(name="VersionData", default=json.dumps(versions)))
        if table:
            next(p for p in artifact["parameters"] if p["name"] == "VersionInfoTable")["default"] = table
        with tempfile.TemporaryDirectory() as directory:
            for name in files:
                (Path(directory) / name).touch()
            rows = collect(artifact, args={"TargetGlob": directory + "/*.exe"})
        return sorted(row["Name"] for row in rows)

    def test_listed_tool_under_another_listed_name_is_reported(self):
        files = {
            # Unlisted and listed disguises of three tools.
            "helper.exe": ("7z.exe", "7z"),
            "net.exe": ("mimikatz.exe", "mimikatz"),
            "rundll32.exe": ("PowerShell.EXE", "POWERSHELL"),
            "powershell.exe": ("rclone.exe", ""),
            "cmd.exe": ("", "PsExec"),
            # DWAgent ships Python under its own name.
            "dwagent.exe": ("pythonw.exe", "Python Application"),
            # Usual names, including two builds that share an internal name.
            "7z.exe": ("7z.exe", "7z"),
            "PSEXEC.EXE": ("psexec.c", "PsExec"),
            "PsExec64.exe": ("psexec.exe", "PsExec"),
            "nltest.exe": ("nltestrk.exe", "nltestrk.exe"),
            "pythonw.exe": ("pythonw.exe", "Python Application"),
            "pythonw3.12.exe": ("pythonw.exe", "Python Application"),
            "idle3.12.exe": ("pythonw.exe", "Python Application"),
            # No listed tool.
            "agent.exe": ("agent.exe", "agent"),
            "blank.exe": ("", ""),
        }
        self.assertEqual(self.renamed(files),
                         ["cmd.exe", "dwagent.exe", "helper.exe", "net.exe", "powershell.exe",
                          "rundll32.exe"])

    def test_row_without_a_usual_name_always_reports(self):
        table = "Filename,Internal,Original,Description,Note\nANY,tool,tool.exe,Example,\n,other,,Example,\n"
        files = {"tool.exe": ("tool.exe", "tool"), "other.exe": ("x.exe", "other"), "any.exe": ("ANY", "ANY")}
        self.assertEqual(self.renamed(files, table), ["other.exe", "tool.exe"])


if __name__ == "__main__":
    unittest.main()
