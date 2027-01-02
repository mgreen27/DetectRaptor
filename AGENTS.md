# DetectRaptor agent instructions

DetectRaptor ships Velociraptor YAML definitions in `vql/` and supporting
IOC and YARA data. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup,
source ownership, build order and pull request guidance. Update the
[operator guides](docs/README.md) when changing collection defaults,
result fields or the interpretation of a finding.

## Before editing

- Check `git status --short --branch` and the target revision. Preserve
  unrelated changes, especially generated files in other worktrees.
- Follow the [source map](CONTRIBUTING.md#find-the-source). Edit templates,
  generators and curated inputs for generated definitions. Only the
  hand-authored definitions listed there are edited directly in `vql/`.
- Trace shared inputs to every consumer. In particular, check all three
  event log and PowerShell artifacts, MFT, Amcache and Execution, and all three
  Webhistory artifacts plus ZoneIdentifier when their shared inputs change.
- Check [weekly_feeds.py](scripts/weekly_feeds.py) before changing a feed
  output. The LolRMM sync replaces every `Remote Access Software` row in
  `csv/MFT.csv`. Edit curated RMM rules in `csv/MFT_RMM_Overrides.csv`.

## Build and test

1. Run generators from `scripts/`. Use the [offline build](CONTRIBUTING.md#rebuild-offline)
   for changes to shared helpers. Keep [the catalog](catalog/artifacts.csv)
   aligned with every YAML filename, artifact name and cost class.
   Run `starthunts.py` last.
2. Add focused positive and negative tests for detection changes. Preserve
   stable rule IDs, per-rule output and exclusions. Keep the
   [frozen v1 fixtures](tests/fixtures/regression-v1/README.md) and their
   pinned hashes unchanged.
3. Run checks from the repository root. For Python changes run
   `python -m py_compile scripts/*.py`. With `VELOCIRAPTOR_BIN` set to a
   host-compatible executable, run `bash scripts/test_detections.sh` for
   unit discovery, native tests and MFT replay. Run
   `bash scripts/validate_yara_with_velociraptor.sh` for YARA changes.
4. Review `git status --short`, `git diff --stat` and `git diff --check`.
   Confirm generated names and outputs. Report checks run, skips, failures
   and any unverified coverage. For documentation changes check links and
   examples against the current workflows.

## Feeds and releases

- Normal tests use local fixtures. Only use `--refresh-weekly` for an
  intended live refresh. It downloads external data and writes tracked
  files. Check the workflow's `file_pattern` when changing output groups.
- Keep each feed's data, generated artifacts and validation history
  consistent. Preserve fallback checks and the last validated files.
  Follow [feed recovery](docs/weekly-feeds.md#when-a-refresh-fails) for a
  failed update. Never reset a baseline to make a check pass.
- [ZipVQL](.github/workflows/ZipVQL.yaml) rejects offline drift. Include
  regenerated outputs with their sources. For packaging changes, use the
  [pinned importer and clean build](docs/weekly-feeds.md#local-checks).
  A successful PR build validates the ZIP. Publication requires the
  current `master` revision.
