"""Isolation, rollback and publication checks for the weekly feed runner."""

import contextlib
import csv
import gzip
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

from native_vql import BINARY, ROOT

sys.path.insert(0, str(ROOT / "scripts"))
import weekly_feeds as weekly


OLD = b"Indicator\nold\n"
NEW = b"Indicator\nnew\n"


def project_csv(project, values, path):
    """Use the project's matching columns even when testing with inert writers."""
    fields = weekly.feed_health.CSV_FIELDS[project]
    stream = io.StringIO()
    writer = csv.writer(stream)
    writer.writerow(fields)
    for value in values:
        if project == "loldrivers":
            suffix = "malicious" if "malicious" in path else "vulnerable"
            writer.writerow([value.encode().hex().ljust(40, "0"), suffix,
                             "https://www.loldrivers.io/drivers/fixture/", "[]"])
        else:
            writer.writerow([value] * len(fields))
    return stream.getvalue().encode()


class WeeklyFeedTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        for folder in ("csv", "templates", "scripts", "tests", "vql", "yara"):
            (self.root / folder).mkdir()
        self.summary = self.root / "summary"
        self.output = self.root / "output"
        env = patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(self.summary),
                         GITHUB_OUTPUT=str(self.output), VELOCIRAPTOR_BIN=sys.executable)
        env.start()
        self.addCleanup(env.stop)
        for feed in [*weekly.PROJECTS.values(), *weekly.FORGE.values()]:
            for name in (*feed.inputs, *feed.outputs):
                (self.root / name).write_bytes(OLD)

    def run_group(self, group):
        with patch.object(weekly, "ROOT", self.root), patch.object(sys, "argv", ["weekly", group]), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as log:
            weekly.main()
        self.assertFalse(list(self.root.glob(".weekly-*")))
        return log.getvalue()

    def test_scheduled_refresh_cannot_recreate_missing_or_corrupt_history(self):
        name = "webshell"
        report = self.root / weekly.feed_health.HEALTH / (name + ".json")
        report.parent.mkdir(parents=True)
        for content in (None, "{"):
            if content:
                report.write_text(content)
            with self.subTest(content=content), patch.object(weekly, "build") as build:
                with self.assertRaises(SystemExit):
                    self.run_group(name)
                build.assert_not_called()
                self.assertEqual(report.read_text() if report.exists() else None, content)

    def test_missing_project_history_skips_only_that_feed_and_blocks_publication(self):
        missing = "bootloaders"
        for name, feed in weekly.PROJECTS.items():
            if name != missing:
                for path in feed.outputs:
                    (self.root / path).write_bytes(project_csv(name, "ABCD", path))
                weekly.feed_health.update(self.root, name, feed, None, "healthy", {})
        with patch.object(weekly, "refresh") as refresh, self.assertRaises(SystemExit):
            self.run_group("projects")
        self.assertEqual([call.args[1] for call in refresh.call_args_list],
                         [name for name in weekly.PROJECTS if name != missing])
        self.assertFalse((self.root / weekly.feed_health.HEALTH / f"{missing}.json").exists())
        for path in weekly.PROJECTS[missing].outputs:
            self.assertEqual((self.root / path).read_bytes(), OLD)

    def test_each_project_failure_keeps_entire_group_and_all_others_refresh(self):
        # Run the actual ordered generator subprocesses with inert local writers.
        # The last program fails after writing all outputs, including the MFT seeds.
        for name, feed in weekly.PROJECTS.items():
            for generator in feed.generators:
                (self.root / "scripts" / (generator + ".py")).write_text("")
            script = self.root / "scripts" / (feed.generators[-1] + ".py")
            outputs = {path: project_csv(name, ["new"], path) for path in feed.outputs}
            script.write_text(
                "from pathlib import Path\n"
                "assert Path.cwd().name == 'scripts'\n"
                "assert not Path('yara-forge-rules').exists()\n"
                f"outputs = {outputs!r}\n"
                "for path, data in outputs.items(): (Path('..') / path).write_bytes(data)\n"
                "Path('../vql/unowned.yaml').touch()\n"
                "if Path('fail.py').read_text() == Path(__file__).stem: raise SystemExit(1)\n")
        (self.root / "scripts/yara-forge-rules").mkdir()
        for failed, group in weekly.PROJECTS.items():
            for name, feed in weekly.PROJECTS.items():
                for output in feed.outputs:
                    (self.root / output).write_bytes(project_csv(name, ["old"], output))
                # Each subtest starts from its own verified checkout.
                weekly.feed_health.update(self.root, name, feed, None, "healthy", {})
            (self.root / "scripts/fail.py").write_text(group.generators[-1])
            with self.subTest(failed=failed), patch.object(weekly, "validate") as validate:
                log = self.run_group("projects")
                self.assertIn("::warning::Weekly " + failed, log)
                self.assertIn(failed, self.summary.read_text())
                validate.assert_any_call(self.root, failed, group, str(Path(sys.executable).resolve()))
                self.assertFalse((self.root / "vql/unowned.yaml").exists())
                for name, feed in weekly.PROJECTS.items():
                    for output in feed.outputs:
                        expected = project_csv(name, ["old" if name == failed else "new"], output)
                        self.assertEqual((self.root / output).read_bytes(), expected, output)

    def test_rejected_candidate_rechecks_previous_and_blocks_invalid_fallback(self):
        for name, feed in {**weekly.PROJECTS, **weekly.FORGE}.items():
            with self.subTest(feed=name), patch.object(weekly, "build"), \
                    patch.object(weekly, "check_counts"), patch.object(weekly, "validate") as validate, \
                    contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                validate.side_effect = [ValueError("candidate rejected"), None]
                self.assertFalse(weekly.refresh(self.root, name, feed, "binary"))
                self.assertNotEqual(validate.call_args_list[0].args[0], self.root)
                self.assertEqual(validate.call_args_list[1].args[0], self.root)
                validate.side_effect = [ValueError("candidate rejected"), ValueError("bad fallback")]
                with self.assertRaisesRegex(ValueError, "bad fallback"):
                    weekly.refresh(self.root, name, feed, "binary")
                for path in feed.outputs:
                    self.assertEqual((self.root / path).read_bytes(), OLD)

    def test_missing_member_rejects_each_group_before_any_native_checks(self):
        for name, feed in {**weekly.PROJECTS, **weekly.FORGE}.items():
            path = self.root / feed.outputs[-1]
            path.unlink()
            with self.subTest(feed=name), self.assertRaisesRegex(ValueError, "Missing or empty"):
                weekly.validate(self.root, name, feed, "unused")
            path.write_bytes(OLD)

    def test_roll_back_earlier_replacements_on_partial_promotion_failure(self):
        stage = self.root / "stage"
        outputs = weekly.PROJECTS["lolrmm"].outputs
        for name in outputs:
            (stage / name).parent.mkdir(parents=True, exist_ok=True)
            (stage / name).write_bytes(NEW)
        replace = Path.replace

        def fail_final_file(source, target):
            if source == stage / outputs[-1]:
                raise OSError("rename failed")
            return replace(source, target)

        with patch.object(Path, "replace", fail_final_file), self.assertRaisesRegex(OSError, "rename"):
            weekly.promote(self.root, stage, outputs)
        for name in outputs:
            self.assertEqual((self.root / name).read_bytes(), OLD)

    def test_count_guard_rejects_truncated_csv_but_allows_quarter_drop(self):
        for project, feed in weekly.PROJECTS.items():
            stage = self.root / "stage"
            (stage / "csv").mkdir(parents=True, exist_ok=True)
            for name in feed.outputs:
                if name.startswith("csv/"):
                    (self.root / name).write_bytes(project_csv(project, "ABCD", name))
                    (stage / name).write_bytes(project_csv(project, ["A\nA", "B", "C"], name))
            weekly.check_counts(self.root, stage, feed)
            (stage / feed.outputs[0]).write_bytes(project_csv(project, "AB", feed.outputs[0]))
            with self.subTest(group=feed.generators[0]), self.assertRaisesRegex(ValueError, "fell"):
                weekly.check_counts(self.root, stage, feed)

    def test_equal_row_count_cannot_hide_lost_indicators(self):
        stage = self.root / "stage"
        (stage / "csv").mkdir(parents=True)
        for project, column in (
            ("bootloaders", "SHA256"), ("bootloaders", "AuthentiSHA256"),
            ("loldrivers", "SHA1"), ("hijacklibs", "DllName"),
            ("lolrmm", "Name"), ("lolrmm", "DomainRegex"), ("lolrmm", "PathRegex"),
        ):
            feed = weekly.PROJECTS[project]
            fields = weekly.feed_health.CSV_FIELDS[project]
            for name in feed.outputs:
                if name.startswith("csv/") and not name.startswith("csv/MFT"):
                    (self.root / name).write_bytes(project_csv(project, "ABCD", name))
                    (stage / name).write_bytes(project_csv(project, "ABCD", name))
            with self.subTest(project=project, column=column):
                with (stage / feed.outputs[0]).open("w", newline="") as stream:
                    writer = csv.DictWriter(stream, fieldnames=fields)
                    writer.writeheader()
                    for value, duplicate in zip("ABCD", ("A", "a", " A ", "")):
                        writer.writerow({k: duplicate if k == column else value for k in fields})
                with self.assertRaisesRegex(ValueError, column):
                    weekly.check_counts(self.root, stage, feed)

    def test_product_pattern_pairs_and_quarter_boundary(self):
        # All products and both domain patterns remain. Only their pairings change.
        feed = weekly.PROJECTS["lolrmm"]
        path = feed.outputs[0]
        header = "Name,PathRegex,DomainRegex\n"
        (self.root / path).write_text(header + "A,p,x\nA,p,y\nB,q,x\nB,q,y\n")
        stage = self.root / "stage"
        (stage / "csv").mkdir(parents=True)
        (stage / path).write_text(header + "A,p,x\nA,p,y\nB,q,y\nB,q,y\n")
        weekly.check_counts(self.root, stage, feed)
        (stage / path).write_text(header + "A,p,x\nA,p,x\nB,q,y\nB,q,y\n")
        with self.assertRaisesRegex(ValueError, "4 to 2 .*DomainRegex"):
            weekly.check_counts(self.root, stage, feed)

    def test_patterns_cannot_lose_alternatives_with_all_products_still_populated(self):
        feed = weekly.PROJECTS["lolrmm"]
        path = feed.outputs[0]
        stage = self.root / "stage"
        (stage / "csv").mkdir(parents=True)
        header = "Name,PathRegex,DomainRegex\n"
        # Each regex has four alternatives, including a group, an escaped pipe
        # and a character class. Copying a shared indicator loses attribution.
        pattern = r"(a|b)|c\|d|[e|f]|g"
        (self.root / path).write_text(header + f"A,{pattern},{pattern}\nB,{pattern},{pattern}\n")
        for field in ("PathRegex", "DomainRegex"):
            with self.subTest(field=field):
                paths, domains = ("g", pattern) if field == "PathRegex" else (pattern, "g")
                (stage / path).write_text(header + f"A,{pattern},{pattern}\nB,{paths},{domains}\n")
                with self.assertRaisesRegex(ValueError, f"8 to 5 .*Name/{field}"):
                    weekly.check_counts(self.root, stage, feed)

    def test_optional_field_can_stay_empty_but_cannot_disappear(self):
        feed = weekly.PROJECTS["bootloaders"]
        path = feed.outputs[0]
        stage = self.root / "stage"
        (stage / "csv").mkdir(parents=True)
        table = "SHA256,AuthentiSHA256\nA,\n"
        (self.root / path).write_text(table)
        (stage / path).write_text(table)
        weekly.check_counts(self.root, stage, feed)
        for broken in ("SHA256\nA\n", "SHA256,AuthentiSHA256\nA\n"):
            (stage / path).write_text(broken)
            with self.subTest(table=broken), self.assertRaises(ValueError):
                weekly.check_counts(self.root, stage, feed)

    def test_same_size_collapse_retains_group_and_continues_projects(self):
        for project, feed in weekly.PROJECTS.items():
            for path in feed.outputs:
                (self.root / path).write_bytes(project_csv(project, "ABCD", path))
            weekly.feed_health.update(self.root, project, feed, None, "healthy", {})
        previous = {path: (self.root / path).read_bytes()
                    for project in ("bootloaders", "lolrmm") for path in weekly.PROJECTS[project].outputs}

        def build(root, stage, feed):
            project = feed.generators[0]
            for path in feed.outputs:
                (stage / path).parent.mkdir(exist_ok=True)
                (stage / path).write_bytes(project_csv(project, "EFGH", path))
            if project == "bootloaders":
                (stage / feed.outputs[0]).write_text("SHA256,AuthentiSHA256\nA,E\nA,F\nA,G\nA,H\n")
            if project == "lolrmm":
                (stage / feed.outputs[0]).write_text("Name,PathRegex,DomainRegex\nA,p,x\nB,q,\nC,r,\nD,s,\n")

        with patch.object(weekly, "build", build), patch.object(weekly, "validate") as validate:
            log = self.run_group("projects")
        for project, feed in weekly.PROJECTS.items():
            with self.subTest(project=project):
                retained = project in ("bootloaders", "lolrmm")
                report = json.loads((self.root / f"catalog/feed-health/{project}.json").read_text())
                self.assertEqual(report["status"], "retained" if retained else "healthy")
                if retained:
                    self.assertIn("::warning::Weekly " + project, log)
                    validate.assert_any_call(self.root, project, feed, str(Path(sys.executable).resolve()))
                for path in feed.outputs:
                    expected = previous[path] if retained else project_csv(project, "EFGH", path)
                    self.assertEqual((self.root / path).read_bytes(), expected, path)

    def test_count_guard_covers_each_platform_and_ignores_private_helpers(self):
        def bundle(path, size):
            rules = b"private rule Helper { condition: true }\n"
            rules += b"".join(f"rule Inert{i} {{ condition: true }}\n".encode() for i in range(size))
            path.write_bytes(gzip.compress(rules) if path.suffix == ".gz" else rules)

        stage = self.root / "stage"
        (stage / "yara").mkdir(parents=True)
        for feed in weekly.FORGE.values():
            outputs = [p for p in feed.outputs if p.startswith("yara/") and "yara-rules-full" not in p]
            for name in outputs:
                bundle(self.root / name, 4)
                bundle(stage / name, 3)
            weekly.check_counts(self.root, stage, feed)
            for name in outputs:
                bundle(stage / name, 2)
                with self.subTest(path=name), self.assertRaisesRegex(ValueError, "4 to 2 public rules"):
                    weekly.check_counts(self.root, stage, feed)
                bundle(stage / name, 3)

    def test_blocked_or_removed_webshell_update_retains_pair_and_skips_release(self):
        feed = weekly.FORGE["webshell"]
        rules, artifact = feed.outputs
        original = {rules: b"rule Old { condition: false }\n", artifact: OLD}
        (self.root / rules).write_bytes(original[rules])
        weekly.feed_health.update(self.root, "webshell", feed, None, "healthy", {})
        replace = Path.replace

        def build(root, stage, group):
            for name in group.outputs:
                (stage / name).parent.mkdir()
                (stage / name).write_bytes(b"rule New { condition: false }\n" if name == rules else NEW)

        def intercept(source, target):
            if source.parent.parent.name != "previous" and target == self.root / artifact:
                if mode == "denied":
                    raise PermissionError("access denied")
                (self.root / rules).unlink()
            return replace(source, target)

        for mode in ("denied", "removed"):
            with self.subTest(mode=mode), patch.object(weekly, "build", build), \
                    patch.object(weekly, "validate") as validate, \
                    patch.object(Path, "replace", intercept):
                self.output.write_text("")
                self.assertIn("::warning::Weekly webshell", self.run_group("webshell"))
                self.assertEqual(self.output.read_text(),
                                 "health_only=catalog/feed-health/webshell.json\nrefreshed=false\n")
                self.assertEqual(validate.call_args.args[0], self.root)
                for name in feed.outputs:
                    self.assertEqual((self.root / name).read_bytes(), original[name])

    def test_unchanged_output_does_not_create_a_second_backup_copy(self):
        stage = self.root / "stage"
        (stage / "yara").mkdir(parents=True)
        name = "yara/webshells.yar"
        (stage / name).write_bytes(OLD)
        with patch.object(weekly.shutil, "copy2") as copy, patch.object(Path, "replace") as replace:
            weekly.promote(self.root, stage, (name,))
            copy.assert_not_called()
            replace.assert_not_called()

    def test_incomplete_native_result_is_a_validation_failure(self):
        name = "vql/Bootloaders.yaml"
        row = dict(Path=str(self.root / name), Bytes=len(OLD), Verified=len(OLD))
        for response in ("", "{}\n", "null\n", json.dumps(row)):
            with self.subTest(response=response), patch.object(weekly.subprocess, "run") as run:
                run.return_value.stdout = response
                with self.assertRaises(ValueError):
                    weekly.verify_yaml(self.root, (name,), "unused")

    def test_forge_fallback_commits_only_health_and_skips_zip_and_release(self):
        for name, workflow in (("file", "YaraFile"), ("process", "YaraProcess"), ("webshell", "Webshell")):
            with self.subTest(group=name), patch.object(weekly, "build",
                    side_effect=subprocess.TimeoutExpired("generator", 1)), patch.object(weekly, "validate"):
                self.output.write_text("")
                feed = weekly.FORGE[name]
                for relative in feed.outputs:
                    if relative.startswith("yara/"):
                        data = b"rule Example { condition: false }\n"
                        (self.root / relative).write_bytes(gzip.compress(data) if relative.endswith(".gz") else data)
                weekly.feed_health.update(self.root, name, feed, None, "healthy", {})
                self.assertIn("::warning", self.run_group(name))
                health = f"catalog/feed-health/{name}.json"
                self.assertEqual(self.output.read_text(), f"health_only={health}\nrefreshed=false\n")
                path = ROOT / ".github/workflows" / (workflow + ".yaml")
                steps = yaml.safe_load(path.read_text())["jobs"]["build"]["steps"]
                gate = next(i for i, step in enumerate(steps) if step.get("id") == "refresh")
                self.assertEqual(steps[gate]["run"], "bash scripts/test_detections.sh --refresh-weekly " + name)
                self.assertFalse(steps[gate].get("continue-on-error"))
                self.assertEqual(steps[gate+1]["if"], "!cancelled() && steps.refresh.outputs.health_only != ''")
                self.assertEqual(steps[gate+1]["with"]["file_pattern"], "${{ steps.refresh.outputs.health_only }}")
                self.assertEqual(steps[gate+2]["if"], "steps.refresh.outputs.health_error == 'true'")
                self.assertEqual(steps[gate+2]["run"], "exit 1")
                self.assertEqual(set(steps[gate+3]["with"]["file_pattern"].split()),
                                 {*weekly.FORGE[name].outputs, health})
                for step in steps[gate+3:]:
                    self.assertEqual(step["if"], "steps.refresh.outputs.refreshed == 'true'")

    @unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native verification")
    def test_verify_large_yaml_including_a_broken_tail(self):
        name = "vql/LolDrivers.yaml"
        self.assertGreater((ROOT / name).stat().st_size, 100000)
        weekly.verify_yaml(ROOT, (name,), BINARY)
        (self.root / name).write_bytes((ROOT / name).read_bytes() + b"\nbad: [\n")
        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
            weekly.verify_yaml(self.root, (name,), BINARY)
