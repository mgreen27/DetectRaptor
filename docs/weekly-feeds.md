# Weekly feed updates

Each feed builds in a temporary directory. The updater validates the candidate
before replacing any tracked files. If a feed fails, the job checks the files
from the current checkout and flags stale indicators in a warning and the
GitHub Actions job summary. The next scheduled run retries the feed.

## Update groups

The Sunday schedules use UTC. The YARA Forge jobs run separately. The
[projects job](../.github/workflows/OtherProjects.yaml) runs five independent
refreshes and checks the combined result before building the ZIP.

| Time | Feed | Files kept together |
| --- | --- | --- |
| 03:00 | [Webshell](../.github/workflows/Webshell.yaml) | Webshell rules and their embedded YAML |
| 04:00 | [Process](../.github/workflows/YaraProcess.yaml) | Windows, Linux and macOS rules and their three YAMLs |
| 05:00 | [File](../.github/workflows/YaraFile.yaml) | Three compressed platform bundles and the full source for attribution |
| 15:00 | Bootloaders | CSV and Bootloaders YAML |
| 15:00 | HijackLibs | CSV and HijackLibsMFT YAML. HijackLibsEnv is independent. |
| 15:00 | LOLDrivers Amcache | Two category CSVs, both category YAMLs and the combined YAML |
| 15:00 | LolRMM | Product CSV, MFT rules, RMM IDs and coverage, metadata summary, replay coverage, MFT and Amcache YAMLs |
| 15:00 | [Driver YARA](loldrivers-yara.md) | LolDriversYara YAML with both digest lists |

The [weekly runner](../scripts/weekly_feeds.py) rejects incomplete downloads,
empty outputs and failed native checks. It also rejects a drop of more than
25% in a primary IOC table or in the count of distinct public rules in any
deployed Forge bundle. Review legitimate bulk removals before updating the
baseline. This guard cannot identify every missing indicator.

Forge validation checks the source package count during download, tests
the deployed rules with a positive control and compares embedded rules with
their source files. The file job also checks the size limits in YaraFile.
The projects job runs the full detection suite and MFT replay after refresh.
Driver YARA has its own download integrity and replay checks.

## When a refresh fails

- Check the first error above the warning. A valid fallback lets the other
  projects update. A Forge fallback skips that job's commit and any release.
- If a replacement fails or its contents change during installation, the
  weekly runner rolls back that group and validates the previous files.
  Missing or invalid fallback files, rollback failures and failed final checks
  stop the affected job before publication. It never downloads an older ZIP.
- Fix the feed or generator, then rerun its workflow. Regenerate the complete
  group together. Editing a generated YAML alone can leave its table stale.

## Local checks

Run `VELOCIRAPTOR_BIN=/path/to/velociraptor bash scripts/test_detections.sh`
from the repository root for offline regression tests. The Forge tests use
inert fixtures, including simulated access denial and file removal.

The scheduled commands add `--refresh-weekly` followed by `projects`,
`webshell`, `process` or `file`. They download feeds and replace validated
outputs. Use the workflow's dependencies and a clean checkout for a refresh.
A live refresh writes real signature data that endpoint protection may flag.
Leave protection enabled. If a file is blocked, check the alert path, time and
hash against the build log and confirm the retained group passed validation.
