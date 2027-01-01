# DetectRaptor

DetectRaptor packages Velociraptor detections for Windows, Linux and macOS.
Use individual artifacts for triage or preview a set of hunts before running
them across clients.

[Download the VQL ZIP](https://github.com/mgreen27/DetectRaptor/releases/download/DetectRaptor/DetectRaptorVQL.zip) · [Browse the artifact catalog](catalog/artifacts.csv) · [Contribute a detection](CONTRIBUTING.md)

## Install or update

1. In Velociraptor, open **Server Artifacts** and run
   `Server.Import.ArtifactExchange` to install the
   [DetectRaptor importer](https://docs.velociraptor.app/exchange/artifacts/pages/detectraptor/).
2. Run `Exchange.Server.Import.DetectRaptor` as a server administrator.
   It fetches the latest release. Run it again to pick up a newer release.
3. Search the artifact list for `DetectRaptor.` and confirm the expected
   artifacts are available.

<details>
<summary>Show the two server collections</summary>

![Import the Artifact Exchange](https://github.com/user-attachments/assets/b826c858-5e55-4896-a382-d58f2c7d8b96)

![Run the DetectRaptor importer](https://github.com/user-attachments/assets/d75ade94-455d-40a1-94be-ea45b8e0fa30)

</details>

For automatic updates, configure
[DetectRaptor.Server.ManageContent](vql/ManageContent.yaml) as a server
event artifact. It calls the Exchange importer every four hours by default.

For manual installation, download the [release ZIP](https://github.com/mgreen27/DetectRaptor/releases/download/DetectRaptor/DetectRaptorVQL.zip)
and import the YAML definitions under `vql/`. The release tag stays the
same as the package changes. [Check the ZIP and its manifest](docs/weekly-feeds.md#verify-a-published-zip)
to identify the Git revision, artifact hashes, tool URLs and feed health.

## Choose what to collect

The [catalog](catalog/artifacts.csv) lists every artifact by filename, full
name and cost class. For a first hunt, run
[DetectRaptor.Server.StartHunts](docs/start-hunts.md) with its defaults.
`TestTargeting=Y` previews the `standard` class without creating hunts.
Review the targets and resource limits before changing `TestTargeting` to
`N`. Leave `JustRun` disabled to create paused hunts. To preview every
client artifact, keep `TestTargeting=Y` and set `TargetCost=all`.

| Task | Where to start |
| --- | --- |
| Review commands in event logs, history or autosaves | [EVTX, PSReadLine and ISEAutoSave](docs/eventlogs-detection-review.md#evtx-walkthrough) |
| Investigate filenames, paths and historical records | [MFT and Amcache](docs/mft-detection-uplift.md) |
| Check browser activity | Webhistory on Windows, Linux and macOS, [BrowserExtensions](vql/BrowserExtensions.yaml) and [ChromiumExtensionPersistence](vql/ChromiumExtensionPersistence.yaml) |
| Check driver hashes and files | [LOLDrivers and Driver YARA](docs/loldrivers-yara.md) |
| Scan files with platform-specific rules | [File YARA](docs/yara-file.md) |

## Interpreting Windows detections

### EVTX, PSReadLine and ISEAutoSave

Use `DetectionRegex` to select stable rule IDs before scanning. For example,
`^win_powershell_web$` selects one rule across all three artifacts.
Each matching rule returns one row per event, history line or autosave file,
even when the underlying scan is shared.

- `Detection.ID` and `Detection.Name` identify the original rule.
- `Detection.Regex` and `Detection.IgnoreRegex` preserve its match and
  exclusion patterns.
- `Detection.HitString` lists distinct nonempty matches in first-seen order.
  Repeated matches collapse and case variants stay distinct.

A command requesting a recovery, Defender or PowerShell setting change
does not establish that it succeeded. Check the resulting state separately.
See the [worked example](docs/eventlogs-detection-review.md#reading-hitstring)
and [field mappings for older notebooks](docs/eventlogs-detection-review.md#filter-migration).

### Other Windows artifacts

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

When combining custom expressions, the prefilter closes an open RE2
literal quote (`\Q`) at the end of its expression. Each detection still
uses and reports its original rule wherever the regex is exposed.

## Detection data generation

The [weekly feed guide](docs/weekly-feeds.md) lists which files change
together. A failed refresh can keep the last validated group while other
feeds update. Check [feed health](docs/weekly-feeds.md#feed-health) in the
manifest. An initial baseline reports `unknown`. A failed first refresh
can report `retained` with no `last_success_at` timestamp.

## Validation

See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, source files,
regeneration and regression tests. The [release checks](docs/weekly-feeds.md#release-validation)
verify the catalog, seven YARA Forge bundles and every packaged definition.
For controlled lab testing, see [fixture setup and cleanup](detection-data-generation/README.md).

## Sources and acknowledgements

Thanks to the maintainers of [velociraptor-detections](https://github.com/svch0stz/velociraptor-detections),
[Bootloaders](https://www.bootloaders.io/), [HijackLibs](https://hijacklibs.net/),
[LOLDrivers](https://www.loldrivers.io/), [LOLRMM](https://www.lolrmm.io/),
[Sigma](https://github.com/SigmaHQ/sigma) and [YARA Forge](https://github.com/YARAHQ/yara-forge).
