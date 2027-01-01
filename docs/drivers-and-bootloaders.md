# Investigate drivers and EFI bootloaders

[Operator guides](README.md)

Choose the evidence source for the question you need to answer. In
[StartHunts](start-hunts.md), preview the relevant cost class and narrow
the targets with `ArtifactRegex`. All five names below use the prefix
`DetectRaptor.Windows.Detection.`.

| Question | Artifact | Cost |
| --- | --- | --- |
| Which known driver hashes appear in Amcache? | [LolDrivers](../vql/LolDrivers.yaml) | `extended` |
| Which Amcache entries match the malicious list? | [LolDriversMalicious](../vql/LolDriversMalicious.yaml) | `extended` |
| Which Amcache entries match the vulnerable list? | [LolDriversVulnerable](../vql/LolDriversVulnerable.yaml) | `extended` |
| Which files currently match the driver feed? | [Yara.LolDrivers](../vql/LolDriversYara.yaml) | `expensive` |
| Which EFI files match known bootloader digests? | [Bootloaders](../vql/Bootloaders.yaml) | `extended` |

## Check Amcache first

Run `LolDrivers` for both categories or choose a category-specific artifact.
Running the combined check alongside either narrower check can duplicate
hits. The default `AMCacheGlob` is `C:\Windows\AppCompat\Programs\Amcache.hve`.

1. Keep the endpoint, `HivePath`, `EntryKey`, `EntryType`, `KeyMTime` and
   `SHA1`. Two keys with the same digest are separate inventory records.
2. Review `Category`, `LolDriversUrl` and `AdditionalSources`. When both lists
   contain the same SHA-1, the combined list gives the malicious entry
   priority and preserves other attributions.
3. Use `Name` as a feed label. A filename-like research tag can supply it
   when upstream names are missing. Matching uses the recorded SHA-1.

`KeyMTime` describes registry key modification. Establish driver loading
separately. For large files, Amcache may hash only the first 21 MB, so
a full-file hash can differ.

## Check files on disk

Run `Yara.LolDrivers` on selected endpoints. By default it reads
`Win32_SystemDriver.PathName` and scans the immediate contents of each
resolved directory, including drive roots. A sibling file can match
even if it has no service registration. Unresolved device paths and UNC
paths fall outside automatic discovery.

- `ScanMalware` and `ScanVulnerability` default to enabled. Turning both
  off disables built-in matching.
- `CustomTargetGlob` replaces automatic discovery. Use a narrow scope to
  control disk I/O. Leave `UploadMatches` off unless you need the files.
- `CustomYara` replaces both built-in checks. Leave it blank to use the
  embedded whole-file digest index.

The built-in scan uses native VQL hashing. Expect null `YaraString`,
`HitOffset` and `HitContext` for digest matches. Retain `Rule`,
`Meta.source`, `Meta.category`, `Meta.digest_type` and `Meta.hash`.

### Example of two rows for one file

In the [file replay](../tests/test_loldrivers_yara.py), the harmless
fixture `one.sys` matches both `LOLDrivers_first` and `LOLDrivers_second`.
Both rows share the same path and digest. Count one matching file for
that endpoint, `OSPath` and `Meta.hash`, and preserve both rule references.

Compare the path with service configuration and driver-load telemetry.
A known vulnerable driver may ship with legitimate software. Check the
installed product, version and surrounding activity before attributing abuse.

## Check an EFI partition

Confirm the system disk and sector size before collecting. `ImagePath`
defaults to `\\.\PhysicalDrive0`, `SectorSize` to `512` and `TargetGlob`
to `**/*.efi`. The artifact reads partitions whose names match `EFI`
through the FAT accessor. If you get no results, check partition selection
and raw disk access in the collection log.

Compare each populated feed field with the corresponding observed value.

| Observed file field | Feed field | Match |
| --- | --- | --- |
| `Hash.SHA256` | `Detection.SHA256` | Whole file |
| `PEInfo.AuthenticodeHash.SHA256` | `Detection.AuthentiSHA256` | PE Authenticode digest |

Either pair can match. [The EFI replay](../tests/test_weekly_iocs.py)
shows one file matching two different feed rows through these two paths.
Blank digests cannot match. Keep `PartitionInfo`, `OSPath`, `IsDeleted`,
`Authenticode` and `Detection.BootloadersUrl`. Check the configured boot
entry separately to establish whether the system uses that file.

## Check feed freshness

Review `loldrivers`, `driver` and `bootloaders` separately in the release
manifest's [feed health](weekly-feeds.md#feed-health). A failed refresh can
retain a validated older set while other feeds advance. A loss greater
than 25% in distinct driver digests in either category triggers fallback.
The [refresh checks](weekly-feeds.md#update-groups) also protect source
associations for retained hashes. See [Driver YARA](loldrivers-yara.md)
for scan limits and troubleshooting.
