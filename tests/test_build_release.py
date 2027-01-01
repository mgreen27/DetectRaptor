"""Exercise the release gate offline with inert inputs."""

import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import yaml

from native_vql import BINARY, ROOT

sys.path.insert(0, str(ROOT / "scripts"))
import build_release as release
import bootloaders
from artifact_catalog import read_catalog
from starthunts import render


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "vql").mkdir()
        (self.root / "catalog").mkdir()
        self.catalog = self.root / "catalog/artifacts.csv"
        self.catalog.write_text("file,name,cost\nLocal.yaml,DetectRaptor.Local,standard\n")
        self.source = self.root / "vql/Local.yaml"
        self.source.write_text("name: DetectRaptor.Local\ntype: CLIENT\nsources:\n  - query: SELECT * FROM scope()\n")
        self.importer = self.root / "import.yaml"
        self.importer.write_bytes(b"name: Server.Import.DetectRaptor\ntype: SERVER\n")
        self.archive = self.root / "release.zip"

    def test_checked_in_catalog_and_hunts_match_the_whole_release(self):
        rows = read_catalog(ROOT)
        self.assertEqual(len(rows), 30)
        self.assertEqual(sum(row["cost"] != "server" for row in rows), 28)
        self.assertEqual((ROOT / "vql/StartHunts.yaml").read_text(), render(ROOT))

    def test_reject_missing_renamed_duplicate_and_unreviewed_artifacts(self):
        self.assertEqual(read_catalog(self.root)[0]["name"], "DetectRaptor.Local")
        self.source.rename(self.root / "vql/Unexpected.yaml")
        with self.assertRaises(FileNotFoundError):
            read_catalog(self.root)
        self.source.write_text("name: DetectRaptor.Other\n")
        with self.assertRaisesRegex(ValueError, "expected artifact"):
            read_catalog(self.root)
        self.source.write_text("name: DetectRaptor.Local\n")
        with self.assertRaisesRegex(ValueError, "Unreviewed"):
            read_catalog(self.root)
        with self.catalog.open("a") as stream:
            stream.write("Other.yaml,DetectRaptor.Local,standard\n")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            read_catalog(self.root)

    def test_pin_all_four_runtime_files_and_preserve_queries(self):
        revision = "1" * 40
        self.assertEqual(sum(map(len, release.RUNTIME_FILES.values())), 4)
        for filename, dependencies in release.RUNTIME_FILES.items():
            path = self.root / "vql" / filename
            path.write_bytes((ROOT / "vql" / filename).read_bytes())
            original = yaml.safe_load(path.read_bytes())
            for relative in dependencies.values():
                (self.root / relative).parent.mkdir(exist_ok=True)
                (self.root / relative).write_bytes(relative.encode())
            row = {"file": filename, "name": original["name"], "cost": "extended"}
            with patch.object(release, "ROOT", self.root), patch.object(release, "git") as git:
                git.side_effect = lambda action, spec: spec.split(":", 1)[1].encode()
                entry, data = release.package_artifact(row, revision, "team/fork")
                packaged = yaml.safe_load(data)
                self.assertEqual(packaged["sources"], original["sources"])
                self.assertEqual(len(packaged["tools"]), len(dependencies))
                for tool in packaged["tools"]:
                    relative = dependencies[tool["name"]]
                    expected = release.digest(relative.encode())
                    self.assertEqual(tool["url"], f"https://raw.githubusercontent.com/team/fork/{revision}/{relative}")
                    self.assertEqual(tool["expected_hash"], expected)
                    self.assertEqual(tool["version"], "0.0.0-h" + expected)
                    git.assert_any_call("show", revision + ":" + relative)
                self.assertEqual(entry["sha256"], release.digest(data))
                (self.root / relative).write_bytes(b"uncommitted replacement")
                with self.assertRaisesRegex(ValueError, "Tool bytes differ"):
                    release.package_artifact(row, revision, "team/fork")

    def pack(self, defect=None):
        data = self.source.read_bytes()
        member = "vql/Local.yaml"
        expected = {"artifacts": [{"path": member, "name": "DetectRaptor.Local",
                                   "sha256": release.digest(data), "cost": "standard"}]}
        with zipfile.ZipFile(self.archive, "w") as archive:
            release.write_member(archive, "manifest.json", json.dumps({} if defect == "manifest" else expected))
            if defect != "missing":
                release.write_member(archive, member, data if defect != "changed" else data + b"\n")
            if defect == "extra":
                release.write_member(archive, "vql/Unexpected.yaml", data)
        return expected

    def test_reject_archive_drift_and_wrong_exchange_importer_before_native_checks(self):
        for defect, error in (("missing", "membership"), ("extra", "membership"),
                              ("changed", "digest mismatch"), ("manifest", "manifest"),
                              (None, "Exchange importer")):
            with self.subTest(defect=defect), self.assertRaisesRegex(ValueError, error):
                release.validate_archive(self.archive, self.pack(defect), "unused", self.importer)

    def test_incomplete_verifier_output_is_fatal_even_on_exit_zero(self):
        size = self.source.stat().st_size
        row = dict(Name="Local.yaml", Size=size, Bytes=size, VerifiedBytes=size, Errors=None, Warnings=None)
        with patch.object(release, "IMPORTER_SHA256", release.digest(self.importer.read_bytes())), \
                patch.object(release.subprocess, "run") as run:
            for result in ([], [row, row], [dict(row, VerifiedBytes=1)], [dict(row, Bytes=1)],
                           [dict(row, Errors=["invalid query"])]):
                run.return_value.stdout = "\n".join(map(json.dumps, result))
                with self.subTest(result=result), self.assertRaises(ValueError):
                    release.validate_archive(self.archive, self.pack(), "unused", self.importer)

    def test_rejects_consistent_but_depleted_bootloader_pairs_before_archive_replacement(self):
        # Generate real, matching CSV and YAML files. Schema, syntax and drift
        # validation alone all accept both damaged pairs.
        feed = release.FEEDS["bootloaders"]
        for folder in ("csv", "templates"):
            (self.root / folder).mkdir()
        template = "templates/Bootloaders.template"
        shutil.copyfile(ROOT / template, self.root / template)
        with self.catalog.open("a") as stream:
            stream.write("Bootloaders.yaml,DetectRaptor.Windows.Detection.Bootloaders,standard\n")

        def generate(ids):
            samples = [dict(Filename="", MachineType="AMD64", SHA256=f"{i:064x}",
                            Authentihash={"SHA256": f"{i + 1000:064x}"}) for i in ids]
            with patch.object(bootloaders, "download_feed") as get:
                get.return_value.json.return_value = [
                    dict(Id="fixture", Category="Revoked", CVE=["fixture"], KnownVulnerableSamples=samples)]
                bootloaders.main(self.root)

        generate([i % 517 for i in range(520)])
        health = release.feed_health
        path = self.root / health.HEALTH / "bootloaders.json"
        path.parent.mkdir()
        baseline = json.dumps(health.baseline(self.root, "bootloaders", feed))
        path.write_text(baseline)
        command = ["build_release", "--require-clean", "--output", str(self.archive),
                   "--exchange-importer", str(self.importer), "--velociraptor", "unused"]
        with patch.object(sys, "argv", command), patch.object(release, "ROOT", self.root), \
                patch.object(release, "git", side_effect=lambda op, *args: b"" if op == "status" else b"a" * 40), \
                patch.object(release, "FEEDS", {"bootloaders": feed}), \
                patch.object(release.validate_weekly_yara, "validate"), \
                patch.object(release.subprocess, "check_output", return_value=b"version: test\ncommit: local"), \
                patch.object(release, "validate_archive"):
            release.main()
            previous = self.archive.read_bytes()
            with zipfile.ZipFile(self.archive) as package:
                row = json.loads(package.read("manifest.json"))["feed_health"]["bootloaders"]
                self.assertEqual((row["status"], row["current"], row["last_success_at"]), ("unknown", 520, None))
            health.update(self.root, "bootloaders", feed, None, "healthy", {})
            refreshed = path.read_text()
            for report in (None, "{", baseline, refreshed):
                if report is None:
                    path.unlink()
                else:
                    path.write_text(report)
                for ids in ([1], [1] * 520):
                    generate(ids)
                    with self.subTest(report=report, rows=len(ids)):
                        with patch("sys.stderr", new_callable=io.StringIO) as stderr, \
                                self.assertRaisesRegex(ValueError, "bootloaders"):
                            release.main()
                        if report == "{":
                            warning, = stderr.getvalue().splitlines()
                            self.assertTrue(warning.startswith(f"::warning::Cannot read {path}:"), warning)
                        else:
                            self.assertEqual(stderr.getvalue(), "")
                        self.assertEqual(self.archive.read_bytes(), previous)
            # A legitimate replacement at the 25% boundary is still releasable.
            generate(range(390))
            release.main()
            with zipfile.ZipFile(self.archive) as package:
                row = json.loads(package.read("manifest.json"))["feed_health"]["bootloaders"]
                self.assertEqual((row["status"], row["current"], row["last_success_at"]), ("changed", 390, None))

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native release replay")
    def test_unrelated_invalid_artifact_blocks_replacement_of_verified_zip(self):
        # The archive must catch an error beyond the default read limit.
        command = ["build_release", "--require-clean", "--output", str(self.archive),
                   "--exchange-importer", str(self.importer), "--velociraptor", str(BINARY)]
        with patch.object(sys, "argv", command), patch.object(release, "ROOT", self.root), \
                patch.object(release, "IMPORTER_SHA256", release.digest(self.importer.read_bytes())), \
                patch.object(release, "FEEDS", {}), \
                patch.object(release, "git", side_effect=lambda op, *args: b"" if op == "status" else b"a" * 40), \
                patch.object(release.validate_weekly_yara, "validate") as replay:
            release.main()
            self.assertEqual({call.args[1] for call in replay.call_args_list}, {"process", "file", "webshell"})
            previous = self.archive.read_bytes()
            with zipfile.ZipFile(self.archive) as package:
                health = json.loads(package.read("manifest.json"))["feed_health"]
                self.assertEqual(health, {})
            replay.side_effect = ValueError("broken bundle")
            with self.assertRaisesRegex(ValueError, "broken bundle"):
                release.main()
            self.assertEqual(self.archive.read_bytes(), previous)
            replay.side_effect = None
            self.source.write_text("name: DetectRaptor.Local\ndescription: " + ("x" * 110000)
                                   + "\nsources:\n  - query: SELECT * FROM\n")
            with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                release.main()
            self.assertEqual(self.archive.read_bytes(), previous)


class WorkflowTests(unittest.TestCase):
    @staticmethod
    def workflow(name):
        return yaml.safe_load((ROOT / ".github/workflows" / (name + ".yaml")).read_text())

    def test_refresh_and_publication_share_a_queue_without_blocking_reusable_calls(self):
        # The lock must cover health-only writes as well as successful releases.
        # A single pending slot would discard a waiting feed on the next arrival.
        for name in ("OtherProjects", "Webshell", "YaraProcess", "YaraFile"):
            with self.subTest(workflow=name):
                workflow = self.workflow(name)
                self.assertEqual(workflow["concurrency"], {
                    "group": "detectraptor-update-${{ github.ref }}", "queue": "max"})
                checkout = workflow["jobs"]["build"]["steps"][0]
                self.assertEqual(checkout["with"]["ref"], "${{ github.ref_name }}")
        shared = self.workflow("ZipVQL")
        self.assertEqual(shared["concurrency"], {
            "group": "detectraptor-update-${{ (inputs.revision || github.event_name == 'pull_request') && github.run_id || github.ref }}",
            "queue": "max"})
        select, checkout = shared["jobs"]["build"]["steps"][:2]
        self.assertEqual(select["id"], "queued")
        self.assertEqual(select["if"], "github.ref == 'refs/heads/master' && github.event_name != 'pull_request' && !inputs.revision")
        self.assertFalse(checkout["with"]["persist-credentials"])

    @unittest.skipUnless(shutil.which("jq"), "Install jq for workflow replay")
    def test_queued_master_build_only_follows_health_records(self):
        steps = self.workflow("ZipVQL")["jobs"]["build"]["steps"]
        select, = [step for step in steps if step.get("id") == "queued"]
        original, current = "1" * 40, "2" * 40
        record = {"filename": "catalog/feed-health/webshell.json", "status": "modified"}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gh, output = root / "gh", root / "output"
            gh.write_text(
                '#!/bin/sh\ncase "$2" in\n'
                '  repos/team/fork/commits/master) echo "$TIP";;\n'
                '  repos/team/fork/compare/"$GITHUB_SHA"..."$TIP") echo "$COMPARE";;\n'
                '  *) exit 2;;\nesac\n')
            gh.chmod(0o700)
            for tip, base, files, follow in (
                (original, original, [], False),
                (current, original, [record], True),
                (current, original, [record, dict(record, filename="catalog/feed-health/file.json", status="added")], True),
                (current, original, [record, dict(record, filename="vql/Evtx.yaml")], False),
                (current, original, [dict(record, filename="catalog/feed-health/unrelated.json")], False),
                (current, original, [dict(record, filename=".github/workflows/ZipVQL.yaml")], False),
                (current, original, [dict(record, status="renamed", previous_filename="csv/MFT.csv")], False),
                (current, "3" * 40, [record], False),
                (current, original, [], False),
                (current, original, [record] * 9, False),
            ):
                with self.subTest(tip=tip, base=base, files=files):
                    output.write_text("")
                    comparison = {"status": "ahead", "merge_base_commit": {"sha": base}, "files": files}
                    env = dict(os.environ, PATH=directory + os.pathsep + os.environ["PATH"],
                               GITHUB_OUTPUT=str(output), GITHUB_REPOSITORY="team/fork",
                               GITHUB_SHA=original, TIP=tip, COMPARE=json.dumps(comparison))
                    subprocess.run(["bash", "-c", select["run"]], cwd=root, env=env,
                                   capture_output=True, check=True, timeout=10)
                    self.assertEqual(output.read_text(), f"sha={current}\n" if follow else "")

    def test_only_the_shared_gate_publishes_the_verified_revision(self):
        for name in ("OtherProjects", "Webshell", "YaraProcess", "YaraFile"):
            with self.subTest(name=name):
                jobs = self.workflow(name)["jobs"]
                self.assertEqual(jobs["release"]["uses"], "./.github/workflows/ZipVQL.yaml")
                self.assertEqual(jobs["release"]["needs"], "build")
                self.assertIn("needs.build.outputs.revision != ''", jobs["release"]["if"])
                self.assertEqual(jobs["release"]["with"]["revision"], "${{ needs.build.outputs.revision }}")
                self.assertEqual(jobs["build"]["outputs"]["revision"], "${{ steps.revision.outputs.sha }}")
                steps = jobs["build"]["steps"]
                self.assertIn("git-auto-commit", steps[-2]["uses"])
                self.assertIn("git rev-parse HEAD", steps[-1]["run"])
                self.assertNotIn("release-action", str(steps))
                self.assertNotIn("zip -r", str(steps))
        jobs = self.workflow("ZipVQL")["jobs"]
        steps = jobs["build"]["steps"]
        self.assertEqual(steps[1]["with"]["ref"], "${{ inputs.revision || steps.queued.outputs.sha || github.sha }}")
        self.assertFalse(any(step.get("continue-on-error") for step in steps))
        runs = "\n".join(step.get("run", "") for step in steps)
        self.assertLess(runs.index("git diff --exit-code"), runs.index("bash scripts/test_detections.sh"))
        self.assertLess(runs.index("bash scripts/test_detections.sh"), runs.index("scripts/build_release.py --require-clean"))
        self.assertEqual(steps[-1]["uses"], "actions/upload-artifact@v7")
        publish = jobs["publish"]
        self.assertEqual(publish["needs"], "build")
        self.assertIn("refs/heads/master", publish["if"])
        self.assertIn("!= 'pull_request'", publish["if"])
        self.assertEqual(publish["steps"][0]["uses"], "actions/download-artifact@v8")
        self.assertEqual(publish["steps"][0]["with"]["name"], steps[-1]["with"]["name"])
        self.assertEqual(publish["steps"][-1]["if"], "steps.confirm.outputs.current == 'true'")

    @unittest.skipUnless(shutil.which("sha256sum"), "Install sha256sum for workflow replay")
    def test_promotion_blocks_stale_revision_and_archive_corruption(self):
        steps = self.workflow("ZipVQL")["jobs"]["publish"]["steps"]
        check, = [s for s in steps if s.get("id") == "confirm"]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            output = root / "output"
            gh = root / "gh"
            gh.write_text('#!/bin/sh\necho "$SIMULATED_MASTER"\n')
            gh.chmod(0o700)
            archive = root / "DetectRaptorVQL.zip"
            archive.write_bytes(b"inert archive")
            env = dict(os.environ, PATH=temp + os.pathsep + os.environ["PATH"],
                       GITHUB_OUTPUT=str(output), GITHUB_REPOSITORY="team/fork",
                       CHECKSUM=release.digest(archive.read_bytes()), REVISION="1" * 40)
            for master, corrupt in (("1" * 40, False), ("2" * 40, False), ("1" * 40, True)):
                output.write_text("")
                if corrupt:
                    archive.write_bytes(b"modified")
                result = subprocess.run(["bash", "-c", check["run"]], cwd=temp, capture_output=True,
                                        env=dict(env, SIMULATED_MASTER=master), timeout=10)
                self.assertEqual(result.returncode != 0, corrupt)
                self.assertEqual(output.read_text() == "current=true\n", master == env["REVISION"] and not corrupt)
