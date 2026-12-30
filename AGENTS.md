# AGENTS.md

## Repo Purpose
- `DetectRaptor` publishes Velociraptor detection artifacts and supporting IOC/YARA data.
- The main deliverables are generated YAML artifacts in `vql/` and a release zip containing those artifacts.
- Most of the repo is generator input (`templates/`, `csv/`, external feeds) plus Python scripts that rebuild the generated outputs.

## Repository Layout
- `scripts/`: Python generators. Most scripts read a template plus CSV/YARA input and write one or more files into `vql/`, `csv/`, or `yara/`.
- `templates/`: VQL templates with insertion markers. Treat these as source files.
- `csv/`: Mixed source and generated IOC data. Static lists like `MFT.csv` are maintained here; other files such as `bootloaders.csv`, `drivers_*.csv`, `hijacklibs.csv`, and `lolrmm.csv` are regenerated from external feeds.
- `yara/`: Generated or imported YARA bundles used by YARA artifacts.
- `vql/`: Generated Velociraptor artifacts. Do not hand-edit unless you are deliberately breaking the generator flow.
- `.github/workflows/`: Scheduled and push-triggered regeneration jobs.

## Source Of Truth
- Prefer editing `templates/`, `scripts/`, and intentionally curated CSV inputs.
- Treat `vql/*.yaml` as generated output.
- Treat these as generated unless there is a clear reason not to:
  - `csv/bootloaders.csv`
  - `csv/drivers_malicious.csv`
  - `csv/drivers_vulnerable.csv`
  - `csv/hijacklibs.csv`
  - `csv/lolrmm.csv`
  - `yara/webshells.yar`
  - `yara/full_*`
  - `vql/*.yaml`

## Local Workflow
- Run generator scripts from `scripts/`, not from the repo root. Most scripts use relative paths like `../templates/...` and `../vql/...`.
- Typical pattern:
  - `cd scripts`
  - `python amcache.py`
  - `python applications.py`
- If you need to rebuild multiple artifacts, follow the same grouping used by the GitHub Actions workflows instead of inventing a new sequence.
- `scripts/starthunts.py` depends on the current contents of `vql/`; run it after the other artifact generators so it can verify the reviewed names in `catalog/artifacts.csv` against the generated definitions.

## Python Dependencies
- Core dependencies used across workflows: `PyYAML`, `requests`, `pandas`, `regex`, `plyara`, and for file-YARA generation `yara-python`.
- `YaraFile.yaml` workflow also installs Ubuntu build packages before `yara-python`.
- There is no pinned local project environment in the repo. If you need repeatable local execution, mirror the versions used in `.github/workflows/`.

## GitHub Actions
- `.github/workflows/ZipVQL.yaml` is the shared release gate for pull requests, pushes to master and weekly refreshes. Regenerate and commit changed artifacts locally. The release job rejects drift.
- The release builder reads `catalog/artifacts.csv`, includes a manifest in the ZIP and pins repository-hosted tool downloads. Use the pinned Exchange importer for native verification. Only the current master revision can publish.
- `OtherProjects.yaml`, `YaraProcess.yaml`, `Webshell.yaml` and `YaraFile.yaml` keep their existing schedules. See [weekly feed updates](docs/weekly-feeds.md) for independent fallback, validation and release checks.

## External Data Feeds
- `bootloaders.py`: `bootloaders.io` API
- `hijacklibs.py`: `hijacklibs.net` CSV API
- `loldrivers.py`: `loldrivers.io` API
- `loldrivers_yara.py`: LOLDrivers YARA files from GitHub
- `lolrmm.py`: `lolrmm.io` API
- `get_memory_yara.py`, `get_file_yara.py`, `get_webshell_yara.py`: YARA Forge release zip from GitHub

## Editing Rules
- Avoid hand-editing generated `vql/` files unless the task is explicitly about a generated artifact snapshot.
- If an artifact looks wrong, fix the template or generator script and regenerate.
- Keep output naming aligned with the current generator behavior. Several scripts derive output filenames from the YAML `name` field.
- Be careful with broad file patterns in the workflows. Scheduled jobs commit whatever matches their `file_pattern`.

## Validation
- Run `python -m unittest discover -s tests -v`. Set `VELOCIRAPTOR_BIN` to a host-compatible executable for native replay. Use `bash scripts/test_detections.sh` to include the manual MFT replay.
- Minimum safe checks after changes:
  - Run the affected generator script(s) from `scripts/`
  - Confirm expected output files changed
  - Sanity-check generated YAML headers in `vql/`
  - If you touched Python, run `python -m py_compile scripts/*.py`
- After each execution, update the results, review what changed, and iterate on improvements when the output is incomplete or low quality.
- If generation requires network access and you cannot run it, state that explicitly in your summary.

## Repo-Specific Warnings
- The workflows assume the default branch is `master`.
- Some scripts fetch large external archives and may leave extracted directories like `scripts/yara-forge-rules/` or zip files behind.
- `scripts/get_*_yara.py` rewrite downloaded `.yar` files in place before producing final outputs.
- The current YARA cleanup step also normalizes some rule syntax for compatibility, including rewriting hex-form XOR ranges like `xor(0x01-0xff)` to decimal form. Treat that as a temporary fix rather than a permanent normalization rule.
