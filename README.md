# DetectRaptor

DetectRaptor packages Velociraptor detections for Windows, Linux and macOS.
Use individual artifacts for triage or preview a set of hunts before running
them across clients.

[Download the VQL ZIP](https://github.com/mgreen27/DetectRaptor/releases/download/DetectRaptor/DetectRaptorVQL.zip) · [Operator guides](docs/README.md) · [Artifact catalog](catalog/artifacts.csv) · [Contribute a detection](CONTRIBUTING.md)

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

Start with the [operator guides and collection groups](docs/README.md).
For an **RMM review**, collect Applications, LolRMM and MFT together on
a Windows endpoint. Applications and LolRMM can match the same software
registration. MFT can reveal a separate file in a user directory.

| Investigation | Operator guide |
| --- | --- |
| Remote support tools | [RMM triage, shared DNS and approved installations](docs/rmm.md) |
| Event logs and PowerShell | [EVTX, PSReadLine and ISEAutoSave](docs/evtx.md) |
| File paths and historical entries | [MFT and Amcache](docs/mft.md) |
| Programs that ran, even if their file is gone | [Prefetch and BAM](docs/execution.md) |
| Downloads, history and extensions | [Browser activity](docs/browser-activity.md) |
| Software, renamed files, DLLs, named pipes and network providers | [Windows host checks](docs/windows-host.md) |
| Driver and EFI indicators | [Drivers and bootloaders](docs/drivers-and-bootloaders.md) |
| Files, web roots and process memory | [YARA scans](docs/yara-scans.md) |

The [catalog](catalog/artifacts.csv) lists every artifact by filename, full
name and cost class. [DetectRaptor.Server.StartHunts](docs/start-hunts.md)
defaults to `TestTargeting=Y` and previews the `standard` class.
Each selected artifact gets its own hunt when creation is enabled.
For a shared notebook, select the artifacts together in one collection
or hunt. See the collection examples for [RMM](docs/README.md#rmm-collection-example),
[PowerShell](docs/README.md#powershell-collection-example) and
[running malware](docs/README.md#running-malware-collection-example).

## Interpreting Windows detections

Count rule matches separately from events, files and installations.

- [One Security event can match three rules](docs/evtx.md#read-a-shared-scan).
  `DetectionRegex` selects stable rule IDs. `Detection.Regex` preserves
  each original pattern. `Detection.HitString` lists unique matches in
  first-seen order.
- [One path can match two MFT rules](docs/rmm.md#count-the-evidence).
  Keep the product and location findings together for review.
- [One downloaded file can match two domains](docs/browser-activity.md#one-file-two-matches).
  Check `MatchedField` to distinguish the file host from the referrer.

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
