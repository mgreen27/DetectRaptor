# LOLDrivers file scan and weekly refresh

`DetectRaptor.Windows.Detection.Yara.LolDrivers` scans files in driver
directories. Its name, five parameters and generated filename
[`LolDriversYara.yaml`](../vql/LolDriversYara.yaml) stay the same.
Existing hunts can keep selecting that artifact.

## Why the change matters

The two upstream feeds currently express whole-file digest comparisons.
For example, an upstream condition can compare `hash.sha256(0, filesize)`
to the expected SHA-256. The previous generator embedded the complete
YARA text. On the tested Darwin ARM64 builds of Velociraptor 0.76.1 and
0.77.3, both feeds produced `invalid field name "sha256"`. The query
returned exit code 0 and no rows, even with a known matching control
appended. Running that control alone succeeded.

The [generator](../scripts/loldrivers_yara.py) now translates these exact
comparisons into a compressed lookup table inside the artifact. On the
client, native VQL `hash()` computes the file digests in one pass. The
[template](../templates/YaraLolDrivers.template) sets the size limit to
the observed file size so files above the default hash limit are covered.
The endpoint needs no LOLDrivers download for a built-in scan.

## What runs automatically

1. [Weekly projects update](../.github/workflows/OtherProjects.yaml)
   runs on Sunday at 15:00 UTC or by manual dispatch. It refreshes
   Bootloaders, HijackLibs, the Amcache driver lists, LolRMM and their
   dependent artifacts first. Each [feed and its outputs](weekly-feeds.md)
   can fall back independently of the driver file scan.
2. The file scanner generator gets one GitHub directory listing and downloads
   the [malicious and strict vulnerable rules](https://github.com/magicsword-io/LOLDrivers/tree/main/detections/yara).
   Both files must match the sizes and Git blob IDs in that listing. This
   catches truncation even after a complete rule and detects inconsistent
   downloads during an upstream update. It cannot detect an omission in a
   correctly published upstream file.
3. The parser requires a single whole-file SHA-256, SHA-1 or MD5 equality
   per rule and checks the category, digest type, length, function and value.
   It preserves the rule name, source, category, digest type and digest.
   It groups all records for each digest, renders the template and checks
   the artifact name.
4. The [weekly runner](../scripts/weekly_feeds.py) compares the staged
   index with the checked-in index. A drop of more than 25% in distinct
   digests in either category rejects the refresh. Each digest counts once
   per category even when several records refer to it. A larger vulnerable
   list cannot compensate for a depleted malicious list or vice versa.
   For every digest retained in the same category, the runner also checks
   every previous rule name and source pair. A missing or reassigned pair
   rejects the candidate even when digest totals stay unchanged. Entire
   digests can still retire within the count threshold. Review those
   removals separately. The health record reports association changes
   independently of digest changes.
5. The runner verifies the full YAML and runs the driver tests against the
   staged artifact, including native replay and hashing of harmless files.
   It keeps a backup during replacement and checks that the installed
   `vql/LolDriversYara.yaml` matches the staged file by SHA-256.
6. The weekly job and [release build](../.github/workflows/ZipVQL.yaml)
   run [detection tests](../scripts/test_detections.sh) on the files selected
   for release. Only the weekly job refreshes these feeds.

## When the driver refresh fails

If download, parsing, coverage or replay fails, the weekly job discards the
candidate. If the installed file disappears or changes during promotion,
the runner restores the backup. It verifies and replays the retained YAML
from the checked-out revision before continuing. If a previous validated
snapshot exists, the installed file must match its recorded SHA-256 and
coverage. Repeated failures preserve that baseline. The warning
and GitHub job summary flag that its indicators may be stale. The other
weekly changes can still ship alongside the retained artifact.

The full detection suite tests the selected driver YAML. The shared release
workflow also verifies the final ZIP.
Missing or invalid fallback data, a failed rollback, a template mismatch
in a retained artifact or a failed release check blocks publication. The job
never fetches a previous ZIP to recover a missing artifact.

For an API error or changing upstream revision, check the workflow log and
retry after the source is stable. If a category shrinks, compare the removed
digests and their source records with the upstream changes. Use
`python loldrivers_yara.py --output /path/to/new-candidate.yaml` from
`scripts/` to inspect a fresh candidate separately from the baseline.
If upstream introduces byte patterns,
offsets, extra conditions or a different metadata layout, review the change
and add tests before extending the parser. Dropping parts of a condition
could create false positives. Avoid editing the generated YAML directly.

## Reading a hit

- Both built-in categories are enabled by default. `ScanMalware` and
  `ScanVulnerability` select the categories. Disabling both leaves no
  built-in scan. `CustomYara` replaces the built-in checks and delegates to
  Velociraptor's YARA glob artifact. The selected YARA engine must support
  any modules a custom rule uses.
- The default scope is the immediate contents of directories discovered
  from `Win32_SystemDriver.PathName`, including drive roots. A file can
  match because it shares a directory with a registered driver. An explicit
  `CustomTargetGlob` replaces discovery. Use a narrow glob to control I/O,
  especially in directories with large files.
- Discovery requires an absolute local drive path after expanding supported
  Windows prefixes. Windows path parsing collapses repeated separators and
  interior `.` components before grouping directories. For example,
  `C:\Vendor\\.\driver.sys` and `C:\Vendor\other.sys` yield one scan of
  `C:\Vendor`. Discovery rejects parent traversal, ambiguous dot or space
  components, wildcards and paths ending in a separator or `.` component.
- The built-in path handles literal brackets and braces in discovered
  directory names. Custom YARA skips discovered directories with literal
  braces because its glob engine expands them. Unresolved device paths and
  UNC paths fall outside automatic discovery.
- A hit establishes a file digest match. Validate driver load or use against
  separate service and driver telemetry. A modified binary with a different
  digest needs another indicator. The separate `LolDrivers` artifacts
  compare SHA-1 values recorded in Amcache.
- A digest shared by two upstream records emits both attributions. Group by
  file path and `Meta.hash` when counting files. Keep `Rule` and `Meta.source`
  for provenance. `Tags`, `YaraString`, `HitOffset` and `HitContext` are
  null for built-in matches. Timestamps, PE information and opt-in
  `UploadMatches` remain available.

## Local verification

From the repository root, use the weekly mode to refresh just the driver
file scan and run the detection suite. It can replace the local YAML on
success. It does not commit or publish.

```bash
VELOCIRAPTOR_BIN=/path/to/velociraptor bash scripts/test_detections.sh --refresh-driver-yara
```

For troubleshooting, direct generation still returns an error on a failed
refresh. The ordinary test command works offline with a local executable.

```bash
(cd scripts && python loldrivers_yara.py)
VELOCIRAPTOR_BIN=/path/to/velociraptor bash scripts/test_detections.sh
```

[Generator and lookup tests](../tests/test_loldrivers_yara.py) replay
the shipped digest table and hash harmless files with injected fixture
rules. [Targeting tests](../tests/test_driver_targets.py) use simulated
WMI paths and real local files, including a sparse file over 100 MiB.
[Weekly workflow tests](../tests/test_weekly_driver_refresh.py) exercise
successful promotion, depleted candidates, interrupted replacements,
rollback, invalid fallbacks and unrelated failures in disposable checkouts.
Windows WMI acquisition and any endpoint deployment require a separate
Windows validation.
