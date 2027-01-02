# Contributing to DetectRaptor

Start a branch from the latest `master`. For a detection change,
describe what should match and give a similar benign example that should
stay quiet. Use synthetic or sanitized fixtures. Keep customer data, local
allowlists, credentials and live samples out of issues, tests and pull requests.

## Local setup

Run the examples in Bash from the repository root. The
[release workflow](.github/workflows/ZipVQL.yaml) uses Python 3.10.
Keep your virtual environment outside the checkout so the clean release
check can distinguish your changes from installed packages.

```bash
python3.10 -m venv "$HOME/.venvs/detectraptor"
source "$HOME/.venvs/detectraptor/bin/activate"
python -m pip install PyYAML==6.0 requests pandas
```

Use a host-compatible Velociraptor executable for native tests. Export its
absolute path in the same shell.

```bash
export VELOCIRAPTOR_BIN=/absolute/path/to/velociraptor
"$VELOCIRAPTOR_BIN" version
```

On Linux x86-64, you can install the checksum-pinned CI binary with
`bash scripts/install_velociraptor.sh ./velociraptor` and set
`export VELOCIRAPTOR_BIN="$PWD/velociraptor"`. The installer overwrites
its destination. Two workflow tests also need `jq` and `sha256sum`.

## Find the source

Most artifacts combine a template in [templates/](templates/) with detection
data. Edit the source and regenerate every consumer. Several inputs are shared.

| Change | Edit | Rebuild with scripts in `scripts/` |
| --- | --- | --- |
| EVTX, PSReadLine, ISEAutoSave | [Eventlogs.csv](csv/Eventlogs.csv), their templates or [shared match logic](templates/unique_hits.vql) | `evtx.py`, `psreadline.py`, `iseautosave.py` |
| Browser history and Zone.Identifier | [WebBrowsers.csv](csv/WebBrowsers.csv), [host parsing](templates/browser_host.vql) or the platform templates | `webhistory.py` for all three platforms and `zoneidentifier.py` |
| MFT, Amcache and Execution | [RMM overrides](csv/MFT_RMM_Overrides.csv) for Remote Access Software, [MFT.csv](csv/MFT.csv) for other categories, [MFT_Whitelist.csv](csv/MFT_Whitelist.csv) for suppression | Follow the [MFT update sequence](docs/mft-detection-uplift.md#validation) for metadata, coverage and all three YAMLs |
| Installed applications | [InstalledSoftware.csv](csv/InstalledSoftware.csv) | `applications.py` |
| Renamed executables | [ExeOriginalName.csv](csv/ExeOriginalName.csv) | `binaryrename.py` |
| Named pipes | [NamedPipes.csv](csv/NamedPipes.csv) | `namedpipes.py` |
| Hunt selection and resource classes | [artifacts.csv](catalog/artifacts.csv) and [StartHunts.template](templates/StartHunts.template) | `starthunts.py` last |

Seven YAMLs are maintained directly in [vql/](vql/). These are
[BrowserExtensions](vql/BrowserExtensions.yaml),
[ChromiumExtensionPersistence](vql/ChromiumExtensionPersistence.yaml),
[HijackLibsEnv](vql/HijackLibsEnv.yaml), [LolRMM](vql/LolRMM.yaml),
[ManageContent](vql/ManageContent.yaml), [NetworkProvider](vql/NetworkProvider.yaml)
and [YaraFile](vql/YaraFile.yaml). LolRMM and YaraFile use generated data.
The release builder pins their tool URLs and hashes when packaging the ZIP.

For a new or renamed artifact, update [the catalog](catalog/artifacts.csv).
Each `vql/*.yaml` needs one unique filename and artifact name. Choose
`standard`, `extended` or `expensive` for clients and `server` for server
artifacts. Register new generators in the applicable workflow and rebuild
[StartHunts](docs/start-hunts.md) after the other artifacts.

## Change a detection

For example, when tuning [an event log rule](docs/eventlogs-detection-review.md#editing-the-shared-rules),
preserve its `id`. The `eventlog` column also determines which rules apply
to PowerShell history and ISE autosaves. Rebuild all three and run the
focused checks.

```bash
(cd scripts && python evtx.py && python psreadline.py && python iseautosave.py)
python -m unittest discover -s tests -p 'test_ev*.py' -v
python -m unittest discover -s tests -p 'test_powershell_*.py' -v
```

Check the rule ID, match text and row count. Two matching rules in one event
must keep separate rows. Repeated text for the same rule belongs in a single
`Detection.HitString` array with exact duplicates removed. Exercise the
rule's exclusions and verify that they leave unrelated matches intact.

Add focused regression tests under [tests/](tests/). Keep the
[frozen v1 corpus](tests/fixtures/regression-v1/README.md) and its pinned
hashes unchanged. Record expected matches and quiet cases independently of
the implementation. Propose a new corpus version separately if needed.

When combining custom expressions, the prefilter closes an open RE2
literal quote (`\Q`) at the end of its expression. Each detection still uses
and reports its original rule wherever the regex is exposed.

## Rebuild offline

To reproduce the release workflow's offline build, run this from the root.
The subshell keeps later commands in the repository root.

```bash
(
  set -e
  cd scripts
  for build in amcache applications binaryrename evtx execution iseautosave mft namedpipes psreadline webhistory zoneidentifier starthunts
  do
    python "$build.py"
  done
)
git status --short
git diff --stat
```

Review the changed files and include regenerated outputs with the source.
A second build on the committed change should leave a clean tree. CI fails
on drift.

### Weekly feeds

The offline build uses the checked-in feed data. The [weekly runner](scripts/weekly_feeds.py)
defines each group of files that must pass validation together. These
include Bootloaders, HijackLibsMFT, LOLDrivers, LolRMM, Driver YARA and
the three YARA Forge feeds. Use the dependencies in the corresponding
[weekly workflow](docs/weekly-feeds.md#update-groups).
Exercise a valid candidate, a failed candidate with valid fallback, and a
failed fallback. Check that independent feeds can still update.

Live refreshes download signatures and can replace tracked files. Use a
clean checkout for them. Preserve [feed health records](catalog/feed-health/)
and review any baseline change against the previous validated inputs.

## Validate the change

With the binary configured, run the detection suite and the separate
YARA checks. Neither command requests a feed refresh.

```bash
bash scripts/test_detections.sh
bash scripts/validate_yara_with_velociraptor.sh
git diff --check
```

The first command runs unit discovery, native replays and the manual MFT
replay. The second checks the [YARA golden results](golden/validate_yara.json).
Without a binary, `python -m unittest discover -s tests -v` provides partial
coverage. Review skipped tests before reporting results.

The suite replays recorded rows on Linux. [Check an artifact on Windows](#check-on-windows)
after a change to its query, or when run time or false positives matter.

To test packaging from a clean commit, follow the
[local release checks](docs/weekly-feeds.md#local-checks). The builder needs
the pinned Exchange importer. It verifies the archive locally without
publishing it.

### Check on Windows

Open the workflow [Check on Windows](https://github.com/mgreen27/DetectRaptor/actions/workflows/CheckOnWindows.yaml)
and select **Run workflow**. Choose your branch, the artifact and the Windows
version. Each job creates [harmless test activity](tests/windows/activity.ps1),
runs the artifact and writes a summary. It fails if a row of the test activity
is missing or if Velociraptor logs an error.

- **Compare versions.** If your branch changes the artifact, the job then also
  runs the version from `master`. The summary shows both run times and the rows
  that only one version returns. File scans are faster the second time, because
  Windows has cached the files. Enter another branch, tag or full commit hash to
  compare with that instead.
- **Find false positives.** The other rows in the summary come from the machine
  itself. A rule with many of them probably needs an exclusion.

| Artifact | Test activity |
| --- | --- |
| Evtx | Commands in the Security, Sysmon and PowerShell logs, two services, a cleared log, a log that only exists in a shadow copy, a Defender detection |
| NamedPipes | Open pipes with names from the rules, found as open handles and in Sysmon |
| MFT | Empty files with names of known tools |
| HijackLibsMFT | An unsigned DLL with the name of a Windows DLL |
| BinaryRename | A renamed Windows program and a renamed Python |
| Amcache | None, because Windows fills the Amcache on its own schedule |
| Execution | Programs on two disks and a network share, one of them deleted, and a DLL that they load |

To cover another rule, create its activity in `activity.ps1` and add the
expected text to `EXPECTED` in [check.py](tests/windows/check.py). A pull request
that changes this check or the pinned Velociraptor version runs all artifacts in this table.

## Open a pull request

Use the [pull request template](.github/pull_request_template.md) and
remove sections that do not apply. Link the relevant
[operator guide](docs/README.md) if the change affects collection or triage.

- Describe the detection or workflow change, its source and any changes to
  result fields or defaults. Include a migration example for affected filters.
- Summarize the positive and negative cases, any intended changes in match
  counts and any known coverage gaps. List the commands run and skipped checks.
- Include the reviewed inputs, regenerated outputs and regression tests
  together. Update the relevant guide when behavior changes.

Target `master`. Pull requests build and verify an archive. Only the
[release workflow](docs/weekly-feeds.md#release-validation) can promote the
validated archive for the current `master` revision.
