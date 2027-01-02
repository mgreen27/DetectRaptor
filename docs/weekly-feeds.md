# Weekly feed updates

Each feed builds in a temporary directory. The updater validates the candidate
before replacing any tracked files. If a feed fails, the job checks the files
from the current checkout and flags stale indicators in a warning and the
GitHub Actions job summary. The next scheduled run retries the feed.

## Update groups

The Sunday schedules use UTC. The YARA Forge jobs run separately. The
[projects job](../.github/workflows/OtherProjects.yaml) runs five independent
refreshes and checks the combined result before committing the outputs.

| Time | Feed | Files kept together |
| --- | --- | --- |
| 03:00 | [Webshell](../.github/workflows/Webshell.yaml) | Webshell rules and their embedded YAML |
| 04:00 | [Process](../.github/workflows/YaraProcess.yaml) | Windows, Linux and macOS rules and their three YAMLs |
| 05:00 | [File](../.github/workflows/YaraFile.yaml) | Three compressed platform bundles and the full source for attribution |
| 15:00 | Bootloaders | CSV and Bootloaders YAML |
| 15:00 | HijackLibs | CSV and HijackLibsMFT YAML. HijackLibsEnv is independent. |
| 15:00 | LOLDrivers Amcache | Two category CSVs, both category YAMLs and the combined YAML |
| 15:00 | LolRMM | Product CSV, MFT rules, RMM IDs and coverage, metadata summary, replay coverage, MFT, Amcache and Execution YAMLs |
| 15:00 | [Driver YARA](loldrivers-yara.md) | LolDriversYara YAML with both digest lists |

The [weekly runner](../scripts/weekly_feeds.py) rejects incomplete downloads,
empty outputs and failed native checks. It compares each candidate with the
installed files when their hashes still match the validated set. If the files
have changed, the recorded counts and driver source fingerprints supply
the baseline. A drop of **more than 25%** in any one coverage count
triggers fallback. Exactly 25% is allowed.

Every primary CSV keeps its row-count check. The runner also counts distinct
nonempty values after trimming whitespace and ignoring case.

| Feed | Coverage checked independently |
| --- | --- |
| Bootloaders | Raw SHA-256 and Authenticode SHA-256 |
| HijackLibs | DLL names and DLL / expected-location pairs |
| LOLDrivers Amcache | Raw SHA-1 values per category and all source URLs for each retained SHA-1 |
| LolRMM | Product names, path patterns, domain patterns, product / path pairs and product / domain pairs |
| Driver YARA | Distinct digests per category and each retained digest’s rule and source pairs |
| YARA Forge | Public rule names in each deployed platform bundle |

For example, repeating one hash across 520 rows cannot replace 517 distinct
hashes. A product with an empty domain pattern contributes no domain pair.
For path, domain and expected-location patterns, the runner checks both
complete fields and their top-level alternatives. Pipes inside groups or
character classes and escaped pipes stay in their patterns. Replacements
with the same counts and changes inside a group still need review. Check
the warning for the affected file, count and field before accepting a bulk removal.

Forge validation checks the source package count during download, tests
all seven deployed bundles with an injected positive control and compares
embedded rules with their source files. Before promotion, each feed must
also pass its own [release self-matches](../golden/validate_yara.json).
Each of the three file bundles, three process bundles and the webshell
bundle must match its own rules. Each unmodified bundle must also return
exactly the reviewed public rule ID on its
[inert fixture](../scripts/validate_yara_golden.py) and no hits on benign
text. If an upstream rule retires, review a replacement fixture and rule ID
together. A retained feed runs the same checks as a candidate. The file job
also checks the size limits in YaraFile.
The projects job runs the full detection suite and MFT replay after refresh.
Driver YARA has its own download integrity and replay checks.

## Feed health

The checkout includes a reviewed starting snapshot for each of the eight
feeds in [catalog/feed-health](../catalog/feed-health). Each initial
`baseline` records output hashes, totals, per-field coverage and applicable
driver association counts. The ZIP reports its freshness as `unknown`.
A baseline has no download timestamp or upstream source hashes. Only a
successful weekly refresh can establish those.

Each weekly attempt records the time in UTC, validation result, last observed
success, consecutive failures, measured changes and SHA-256 hashes in
`catalog/feed-health/<feed>.json`. The job summary shows the result. The ZIP
includes all eight reports in `manifest.json` under `feed_health`.

- `healthy` means the candidate passed, including a successful refresh with
  identical files. It resets the failure counter.
- `retained` means the refresh failed and the installed files passed validation.
  When history exists, all output SHA-256 values and recorded coverage counts
  must agree with the last validated set. Only then can the runner carry over
  the source hashes and previous success date. If the first refresh fails
  and the initial baseline passes, `last_success_at` remains null.
- `failed` means the updater could not establish a valid installed set. The
  affected job fails. Only its failure record can be committed. The report
  keeps the previous verified snapshot under `last_validated` for recovery.
- `unknown` means no usable history was recorded. `changed` means installed
  files differ from the record. Neither state claims a last successful refresh.

Health reports count primary CSV records including repeats, distinct Driver YARA
digests per category and public Forge rule names per deployed bundle.
The `coverage` map records the individual counts in the table above by file or
driver category. It stores counts only. A failed attempt preserves these
under `last_validated` along with the verified output hashes.

Both driver feeds count source additions and removals in `associations`.
For every retained digest in each category, Amcache keeps all primary
and additional source URLs. Driver YARA keeps every source and rule pair.
A digest can gain sources. A digest that retires from a category can
take its sources with it, subject to the category threshold. New digests
or unrelated sources cannot compensate for a missing source on a retained
digest.

The weekly runner compares verified Amcache CSVs even when a generated
YAML has changed. Fallback still requires all five files to match the last
validated snapshot byte for byte. Direct releases and recovery after
changes to the installed data use the catalog's `source_index`. Each
entry contains two SHA-256 fingerprints, one for the category and digest
and one for the full association. The index includes its own checksum
and stays in the catalog. The release manifest contains the counts.
An older snapshot can establish the index at the next successful refresh
or retention if the original inputs are intact. The older Amcache
category fingerprints also allow metadata changes that preserve every
source pair. Otherwise, restore the last validated inputs for comparison.

For YARA Forge, the same rule on two platforms counts twice. Replacing
one identity with another shows one addition and one removal. A change
inside a rule with the same name changes the file hash without changing
those counts.

A direct release requires all eight reviewed records. Each scheduled job
checks each feed before downloading it. Missing or unreadable history skips
that feed and blocks publication. Other project feeds still run. A matching CSV and YAML cannot establish
their own minimum simply because a report was deleted. The first weekly
success replaces its baseline with a `healthy` record. A failed first
download can retain the reviewed files without claiming a last success.

Older reports without field counts remain usable when their hashes match.
The next validated refresh or retention adds the counts. If the files have
drifted and the older report contains only totals, restore the exact verified
files before applying a different update. An exact restoration still has
to pass validation. For corrupt history, restore the verified files and
report together. Do not delete a report to reset a failed comparison.
If a report cannot be written, the other project refreshes still run and CI
blocks publication of stale history.

## Maintaining a baseline

Normal refreshes update their own records automatically. Restore damaged
or deleted records from the same verified revision as their files. Use the
[proposal tool](../scripts/feed_baseline.py) for initial enrollment or an
intentional, separately reviewed change to coverage. For example, to review
Bootloaders, choose a new path outside the checkout and run

```bash
python scripts/feed_baseline.py bootloaders --velociraptor /path/to/velociraptor \
  --output /path/outside/checkout/bootloaders-proposal.json
```

The tool runs the feed's offline validation, checks that the outputs stayed
unchanged and writes a proposal. It cannot overwrite a record or establish a
successful refresh. Compare the proposal with the last verified revision,
including each field count, source association and output hash. Confirm any
losses against the reviewed input data. Only after that review, include the
accepted snapshot and corresponding files together in the proposed change.
Run the full release checks before publishing. A proposal never changes
the active guard automatically.

Generator changes can alter a YAML hash without changing its indicators.
The release checks coverage against the saved counts and reports `changed`.
An exact fallback still needs the reviewed bytes. When those generated files
should become the new fallback, review their snapshot together with the
generator change. Never replace a record solely to clear a failed comparison.

## When a refresh fails

- Check the first error above the warning. A valid fallback lets the other
  projects update. A Forge fallback commits only its health record and skips release.
- If a replacement fails or its contents change during installation, the
  weekly runner rolls back that group and validates the previous files.
  Missing or invalid fallback files, rollback failures and failed final checks
  stop the affected job before publication. It never downloads an older ZIP.
- Fix the feed or generator, then rerun its workflow. Regenerate the complete
  group together. Editing a generated YAML alone can leave its table stale.

## Release queue

The four weekly workflows and direct master builds share a queue per Git ref.
A weekly run holds its place from checkout through publication, including any
health-only commit. A later refresh therefore waits while a validated archive
is being published. GitHub's [maximum queue mode](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency)
allows up to 100 pending runs. Nested release calls use their own run ID
to avoid waiting for the caller. Pull requests run separately.

A direct master build may start after a health-only commit has advanced master.
The [release workflow](../.github/workflows/ZipVQL.yaml) checks the comparison
with the triggering SHA before checkout. If only known feed reports were added
or modified on a descendant, it validates and packages that exact newer SHA.
Any other change keeps the original SHA and leaves publication of newer code
to its own run. The checksum and current-master checks still apply. A retained
Forge refresh alone does not initiate a release.

## Release validation

After a successful refresh on master, each job passes the checked-out commit
after auto-commit to [ZipVQL](../.github/workflows/ZipVQL.yaml). File YARA
also triggers a build because its three tool versions are part of the package.
All jobs keep their existing schedules. Pull requests run validation only.

1. Regenerate the offline artifacts and reject uncommitted differences. When
   changing a generator or template, commit the regenerated files with the
   source change. The master build no longer commits drift.
2. Run the detection suite, manual MFT replay, golden YARA checks and native
   controls for every file, process and webshell bundle.
3. The [builder](../scripts/build_release.py) checks the [catalog](../catalog/artifacts.csv)
   against the VQL directory. Direct builds require a validated snapshot for
   every feed before creating a ZIP. An unchanged feed must match its recorded counts. A changed
   feed must pass the same per-field thresholds, including when the CSV and
   YAML agree with each other. An unreadable report or a report missing the
   counts needed to assess drift blocks release. A passing manual change remains
   `changed` and carries no previous freshness claim. The builder writes
   `manifest.json` into the ZIP. It pins the LolRMM CSV and three file YARA
   downloads to that revision, adds their SHA-256 values and versions, and
   leaves third-party tools unchanged. The packaged tool URLs require the
   revision to be available at the selected repository.
4. Read the archive back, check membership, digests and hunt targets, and verify
   every complete definition with Velociraptor. A checksum-pinned Exchange
   importer resolves the server reference. Verification does not launch hunts.
5. Only the shared publish job can update the `DetectRaptor` release. It checks
   the downloaded ZIP checksum and skips superseded master revisions.

## Verify a published ZIP

Open the master workflow run and check that the release action actually
ran. A superseded build can finish successfully with that step skipped.
Download [DetectRaptorVQL.zip](https://github.com/mgreen27/DetectRaptor/releases/download/DetectRaptor/DetectRaptorVQL.zip)
and run these commands in the download directory with `unzip` and `jq`.
On macOS, `shasum -a 256` can replace `sha256sum`.

```bash
sha256sum DetectRaptorVQL.zip
unzip -p DetectRaptorVQL.zip manifest.json | jq '{
  revision, dirty_worktree,
  definitions: (.artifacts | length),
  feeds: (.feed_health | map_values(.status))
}'
```

Compare the digest with `CHECKSUM` from **Confirm archive checksum and
current master**. The Actions artifact named `validated-release` wraps the
ZIP and has a separate digest. The manifest's `revision` should match
`REVISION` in that step, `dirty_worktree` should be `false` and the
definition count should match the [catalog](../catalog/artifacts.csv)
at that revision. Check each [feed status](#feed-health) separately.

## Local checks

Follow the [local setup](../CONTRIBUTING.md#local-setup), then run
`bash scripts/test_detections.sh` from the repository root for offline
regression tests. The Forge tests use
inert fixtures, including simulated access denial and file removal.

To validate an archive locally, use a clean checkout with the host-compatible
verifier and the [pinned Exchange importer](https://raw.githubusercontent.com/Velocidex/velociraptor-docs/141b18a924cf1f0de807ba6ca9b60a1ffb4f1e01/content/exchange/artifacts/DetectRaptor.yaml).
The builder verifies the importer's SHA-256 and only replaces the output after
validation. The command runs offline and does not publish.

```bash
python scripts/build_release.py --require-clean --output DetectRaptorVQL.zip \
  --velociraptor "$VELOCIRAPTOR_BIN" --exchange-importer /path/to/import.yaml
```

### Live refreshes

The scheduled workflows pass `--refresh-weekly` to
[`scripts/test_detections.sh`](../scripts/test_detections.sh). The
`projects` option includes Driver YARA and the full detection suite.
The `webshell`, `process` and `file` options run their own feed checks.
Use the selected workflow's dependencies and a clean checkout. These
commands download feeds and can replace tracked files.

A live refresh writes real signature data that endpoint protection may flag.
Leave protection enabled. If a file is blocked, check the alert path, time and
hash against the build log and confirm the retained group passed validation.
