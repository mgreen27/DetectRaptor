# DetectRaptor
A repository to share publicly available bulk Velociraptor detection content in an easy to consume way.

Simply take the release [VQL zip](https://github.com/mgreen27/DetectRaptor/releases/download/DetectRaptor/DetectRaptorVQL.zip)
and import it into Velociraptor.  

This is made easy via the Velociraptor artifact exchange: [Server.Import.DetectRaptor](https://docs.velociraptor.app/exchange/artifacts/pages/detectraptor/)
1. Import Velociraptor Artifact Exchange
   Server Artifacts > + Server.Import.ArtifactExchange
![image](https://github.com/user-attachments/assets/b826c858-5e55-4896-a382-d58f2c7d8b96)

This should import the "Import DetectRaptor" artifact.

2. Import DetectRaptor
   Server Artifacts > + Exchange.Server.Import.DetectRaptor
![image](https://github.com/user-attachments/assets/d75ade94-455d-40a1-94be-ea45b8e0fa30)


Current artifacts include:
- DetectRaptor.Windows.Detection.Amcache
- DetectRaptor.Windows.Detection.Applications
- DetectRaptor.Windows.Detection.BinaryRename
- DetectRaptor.Windows.Detection.Bootloaders
- DetectRaptor.Windows.Detection.Evtx
- DetectRaptor.Windows.Detection.HijackLibsEnv
- DetectRaptor.Windows.Detection.HijackLibsMFT
- DetectRaptor.Windows.Detection.Powershell.ISEAutoSave
- DetectRaptor.Windows.Detection.LolDrivers
- DetectRaptor.Windows.Detection.LolDriversMalicious
- DetectRaptor.Windows.Detection.LolDriversVulnerable
- DetectRaptor.Windows.Detection.Yara.LolDrivers
- DetectRaptor.Windows.Detection.LolRMM
- DetectRaptor.Windows.Detection.MFT
- DetectRaptor.Windows.Detection.NamedPipes
- DetectRaptor.Windows.Registry.NetworkProvider
- DetectRaptor.Windows.Detection.Powershell.PSReadline
- DetectRaptor.Windows.Detection.Webhistory
- DetectRaptor.Generic.Detection.YaraFile
- DetectRaptor.Linux.Detection.YaraProcessLinux
- DetectRaptor.Macos.Detection.YaraProcessMacos
- DetectRaptor.Windows.Detection.YaraProcessWin
- DetectRaptor.Generic.Detection.YaraWebshell
- DetectRaptor.Windows.Detection.ZoneIdentifier

Server artifacts:
- [DetectRaptor.Server.StartHunts](docs/start-hunts.md) previews standard hunts by default. Choose `TargetCost=all` to include every client artifact.
- DetectRaptor.Server.ManageContent

Some contributing repositories:
- https://github.com/svch0stz/velociraptor-detections
- https://www.bootloaders.io/
- https://hijacklibs.net/
- https://www.loldrivers.io/
- https://www.lolrmm.io/
- https://github.com/SigmaHQ/sigma
- https://yarahq.github.io/

## Detection data generation

[Weekly feed updates](docs/weekly-feeds.md) lists which files update together,
how to check [feed health](docs/weekly-feeds.md#feed-health) and when a failed refresh blocks publication.
See [File YARA](docs/yara-file.md) for bundle reuse and path-dependent rules.
The [release gate](docs/weekly-feeds.md#release-validation) verifies the
catalog, all seven Forge bundles and the complete ZIP before publication.

[Generate and remove lab fixtures for detection testing](detection-data-generation/README.md).

## Interpreting Windows detections

- **LolRMM** checks installed programs, active processes and cached DNS records
  separately. `Event.ProcessName` is the observed process and `Name` is the
  matched product. Product names use literal terms. DNS matches start at a
  label boundary and accept a final dot. The query handles the older cached
  Controlio range. A shared Yandex, ManageEngine or TightVNC folder alone
  cannot identify a specific installed product. These matches need a
  product-specific child path or a matching display name. Reviewed aliases
  such as `NinjaRMMAgent` match the complete name with an optional version.
  Shared GitHub and general Zoho DNS matches remain visible with
  `DNSSpecificity=Low`. The tagging notebook skips those rows. Check for
  program or process evidence before attributing an installation.
- **HijackLibsMFT** checks the expected DLL directories, including per-user
  paths. Elsewhere, suppression requires a trusted signature for the expected
  vendor. For certificate subjects, the common name or organization must
  match a vendor or a supported alias. A vendor name inside another
  attribute cannot suppress a result. The query recognizes numeric NT
  volume roots for paths that do not specify a drive letter.
- **LolDrivers** compares Amcache SHA1 values with the combined malicious and
  vulnerable lists. Use either the combined query or the category-specific
  queries to avoid duplicate results. Shared hashes retain additional source
  records. Refreshes reject empty categories or a drop of more than 25%
  in distinct SHA1s per category. Each retained hash must keep its source
  URLs in that category. When other name fields are empty, a filename-like
  research tag can supply the display label. Matching still uses the SHA1.
- **Yara.LolDrivers** translates upstream raw-file digest comparisons to native
  VQL hashing. A drop of more than 25% in distinct digests in either category
  rejects the update. One file may match multiple upstream records. If the weekly
  driver refresh or candidate replay fails, the job warns and tests the
  previous artifact with the other updates. `CustomYara` replaces both
  built-in checks.
  [Driver scan and weekly refresh](docs/loldrivers-yara.md) explains the
  compatibility change and how to investigate a failed update.
- **Amcache** applies strict date bounds to registry key modification time.
  A record without that timestamp is eligible only when both bounds are blank.
  Invalid dates log an error and return no rows.
- **ZoneIdentifier** reports the matching URL field and domain. The same
  download may return a row for each of HostUrl and ReferrerUrl. HostUrl
  must pass the configured download filter. The default filter distinguishes
  filenames from domain endings in nested links and email addresses.
  Explicit `filename` and `filename*` fields can contain `@` or `%40`.
  The default filter checks nested download paths separately from their
  hosts and ignores fragment text. Custom filters receive the original URL.
- **Webhistory** uses the visited hostname on Windows, Linux and macOS.
  Built-in literal domains match the domain and its subdomains. Custom
  DomainRegex and AllowRegex values remain regular expressions. Webhistory
  and ZoneIdentifier normalize encoded ASCII host characters and DNS dot
  variants. Built-in address checks also recognize short and hexadecimal
  IPv4 forms on browser URLs. Numeric deep links such as `tel://5550100`
  do not trigger that conversion. Each rule checks its own exclusions
  against both the original and normalized hostname. The original URL
  remains available for review.
- **EVTX, PSReadLine and ISEAutoSave** distinguish recovery changes,
  Defender settings and PowerShell version requests by their arguments.
  Confirm the result of a requested change independently. Use
  [DetectionRegex](docs/eventlogs-detection-review.md#selecting-evtx-rules)
  to select rule IDs before scanning. Each matching rule produces one row per
  event, history line or autosave file. All three expose `Detection.ID`,
  `Detection.Name`, `Detection.Regex`, `Detection.IgnoreRegex` and
  `Detection.HitString`. See the
  [EVTX and PSReadLine field mappings](docs/eventlogs-detection-review.md#filter-migration)
  for older notebooks and exports.

When combining custom expressions, the prefilter closes an open RE2
literal quote (`\Q`) at the end of its expression. Each detection still
uses and reports its original rule wherever the regex is exposed.

## Validation

The [frozen regression corpus](tests/fixtures/regression-v1/README.md)
runs with the native tests. It pins the inputs and expected outcomes
independently of generated artifacts.

From the repository root, install PyYAML and requests and run the native
regressions with a local Velociraptor executable. They use temporary files
and synthetic Windows sources. On Linux x86-64 the script downloads a
checksum-verified 0.77.3 binary if no executable is provided.

```bash
VELOCIRAPTOR_BIN=/path/to/velociraptor bash scripts/test_detections.sh
```

For Python-only validation, the test runner skips native cases when both
`VELOCIRAPTOR_BIN` and the repository's `./velociraptor` are absent.

```bash
python -m unittest discover -s tests -v
```

Validate the MFT detection CSV directly:

```bash
python scripts/sync_mft_lolrmm.py
python scripts/normalize_mft_metadata.py
python scripts/assign_mft_metadata.py --check
python scripts/validate_mft.py
python scripts/validate_mft_whitelist.py
python scripts/build_mft_replay_coverage.py
python scripts/replay_mft.py --check
python scripts/benchmark_mft_replay.py --iterations 3
```

When adding an MFT rule, leave the generated metadata fields empty and run:

```bash
python scripts/assign_mft_metadata.py
```

This assigns an immutable `DR-MFT-<CATEGORY>-NNN` RuleID and baseline
category, confidence, source, and ATT&CK metadata. Existing RuleIDs are
preserved.

`sync_mft_lolrmm.py` regenerates LOLRMM-backed MFT rules from
`csv/lolrmm.csv`, preserving IDs through `csv/MFT_RMM_IDs.csv` and applying
`csv/MFT_RMM_Overrides.csv`. Sources that are inherently unsuitable for
filename-only MFT detection are documented in `csv/MFT_RMM_Exclusions.csv`.
`normalize_mft_metadata.py` then applies the reviewed confidence, severity,
scope, and ATT&CK policy. Generated DLL indicators are retained only when
their basename contains a product-specific LOLRMM name token; filtered DLLs
and explicit exclusions are recorded in `csv/MFT_RMM_Coverage.csv`. Known
ambiguous executable basenames are also filtered from filename-only
generation. Curated split overrides retain generic filenames only beneath
stable upstream product paths.

`build_mft_replay_coverage.py` creates a deterministic synthetic positive for
each applicable rule and artifact pair. It derives the filename from the
Windows path, exercises both MFT and Amcache for shared rules and records overlaps in
`csv/MFT_Replay_Coverage.csv`. `replay_mft.py --check` evaluates the sanitized
positive and negative fixtures under `tests/fixtures/`. It can also compare a
candidate rules file with a baseline using `--baseline-rules`, and write
detailed match, comparison, and summary output to explicitly selected paths.

`csv/MFT_Whitelist.csv` contains built-in path-aware suppression policies.
Policies require an exact RuleID and artifact plus matching filename and path
regexes. `SuppressWhitelisted` is enabled by default in MFT and Amcache;
disable it to audit suppressed rows and their WhitelistID metadata. Local or
customer-specific RMM approvals remain runtime parameters and are not
committed to the repository.

`benchmark_mft_replay.py` combines the sanitized fixtures with one generated
positive per applicable rule and artifact pair. It reports raw, retained and suppressed
matches, unique files and paths, multi-match expansion, estimated rule evaluations and
runtime. Additional replay-format CSV inputs may be supplied with `--input`.
Benchmark JSON is written only when `--output` is explicitly provided.

Regenerate the affected artifacts from `scripts/`:

```bash
cd scripts
python evtx.py
python psreadline.py
python iseautosave.py
python mft.py
python amcache.py
```

Verify the generated artifacts with Velociraptor:

```bash
./velociraptor artifacts verify \
  vql/Evtx.yaml \
  vql/PSReadline.yaml \
  vql/ISEAutoSave.yaml \
  vql/MFT.yaml
```

## Detection uplift notes

- `docs/eventlogs-detection-review.md`
- `docs/mft-detection-uplift.md`
