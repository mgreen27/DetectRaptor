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
4. The weekly job stages the candidate outside the release ZIP and commit
   file patterns. It runs the driver tests against that candidate, including
   native replay of the digest index and hashing of harmless files. A passing
   candidate atomically replaces `vql/LolDriversYara.yaml`.
5. Both the weekly job and [master push build](../.github/workflows/ZipVQL.yaml)
   run [detection tests](../scripts/test_detections.sh) before committing
   or publishing. The push build tests and packages the checked-in
   driver artifact. Only the weekly job refreshes these feeds. The separate
   YARA Forge checks cover other artifacts.

## When the driver refresh fails

If the API fails, a download is incomplete, the parser rejects a rule or
the candidate fails replay, the weekly job discards the candidate. It
keeps the exact driver YAML from the checked-out revision. The warning
and GitHub job summary flag that its indicators may be stale. The other
weekly changes can still ship alongside the retained artifact.

The full detection suite tests the actual files going into the ZIP.
Missing or invalid fallback data, a template mismatch in a retained
artifact or a failed release check still blocks publication. The job
never fetches a previous ZIP to recover a missing artifact.

For an API error or changing upstream revision, check the workflow log and
retry after the source is stable. If upstream introduces byte patterns,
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
file scan and run all release checks. It can replace the local YAML on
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
successful promotion, rejected candidates, missing or invalid fallback
files and failures outside the driver update in disposable checkouts.
Windows WMI acquisition and any endpoint deployment require a separate
Windows validation.
