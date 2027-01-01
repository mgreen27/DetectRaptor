# Browser history, downloads and extensions

[Operator guides](README.md)

Start with the question you need to answer. Record the endpoint, user,
profile path, collection time and original row before grouping results.

| Question | Artifact | Hunt cost |
| --- | --- | --- |
| Which history or download entries matched on Windows? | [DetectRaptor.Windows.Detection.Webhistory](../vql/Webhistory.yaml) | Extended |
| Which entries matched on Linux? | [DetectRaptor.Linux.Detection.WebhistoryLinux](../vql/WebhistoryLinux.yaml) | Extended |
| Which entries matched on macOS, including Safari? | [DetectRaptor.Macos.Detection.WebhistoryMacos](../vql/WebhistoryMacos.yaml) | Extended |
| Which Windows files retain download or referrer evidence? | [DetectRaptor.Windows.Detection.ZoneIdentifier](../vql/ZoneIdentifier.yaml) | Expensive |
| Which extension IDs appear in the ExtSentry feed? | [DetectRaptor.Generic.Detection.BrowserExtensions](../vql/BrowserExtensions.yaml) | Extended |
| Which Windows profiles or native hosts warrant review? | [DetectRaptor.Windows.Detection.ChromiumExtensionPersistence](../vql/ChromiumExtensionPersistence.yaml) | Extended |

## Browser history

Choose the platform variant and narrow `UserRegex` to the account of
interest, for example `^alice$`. Check `BrowserArtifact` first. Each source
uses a different URL field inside `ArtifactData`.

| Source | Field used for matching | What to check |
| --- | --- | --- |
| History | `URL` | Review `Visit_Date`, `User` and `OSPath`. For Safari, check `Origin` for iCloud sync. |
| Chromium download | `Tab_URL` | Compare `Tab_Referrer_URL`, `Target_Path` and `Current_Path`. The tab may differ from the file host. |
| Firefox download | `Places_URL` | Review `Download_Date` and `Content`. |
| Safari download | `DownloadURL` | Compare `DownloadPath` and `Download_Date_Finished`. |

`Domain` records the matching hostname. `Detection.DomainRegex` and
`Detection.AllowRegex` identify the rule and its exclusion. A URL embedded
in a query string can name another site. Check the original URL before
attributing a visit. Establish execution separately with process evidence.

### Host matching

Webhistory and ZoneIdentifier share [host parsing](../templates/browser_host.vql).
Built-in literal domains match the domain and its subdomains. Custom
`DomainRegex` and `AllowRegex` values are regular expressions. The first
applicable rule wins for each URL field.

The parser normalizes encoded ASCII host characters and DNS dot variants.
Built-in address checks recognize short and hexadecimal IPv4 forms in
browser URLs. Numeric deep links such as `tel://5550100` skip that
conversion. Each rule checks its own exclusions against both original and
normalized hostnames.

## Zone.Identifier on Windows

`TargetGlob` defaults to `C:\**`. Narrow the path when you know the
download directory. `HostUrl` must exist and pass `HostUrlRegex` before
either field can return a match. A referrer alone cannot qualify a file.

The default filter checks extensions in paths and queries. It ignores
fragment text and distinguishes filenames from domains in nested URLs or
email addresses. A nested download path can qualify independently of the
nested host. Explicit `filename` and `filename*` values can contain `@` or
`%40`. A custom `HostUrlRegex` receives the original URL.

### One file, two matches

In the [synthetic replay](../tests/test_zoneidentifier.py), one stream has
`HostUrl=https://cdn.AnyDesk.com.:443/tool.EXE?source=web` and
`ReferrerUrl=https://rclone.org/`. Both hosts match.

| Inode | MatchedField | MatchedDomain |
| --- | --- | --- |
| 6 | `HostUrl` | `cdn.AnyDesk.com` |
| 6 | `ReferrerUrl` | `rclone.org` |

Count one file for this endpoint, path and inode. Keep both rows and the
original URLs in `AdsContent`. Compare the path with browser download
records and file metadata. A referrer hit alone does not identify the
server that supplied the file.

## Extension ID matches

Review `ExtensionTargets` for the browser and profile paths in scope.
BrowserExtensions derives Chromium IDs from manifest paths and Firefox IDs
from `extensions.json`. Check that the `extsentry` tool was available
before interpreting an empty result.

**macOS coverage gap** — BrowserExtensions labels its macOS paths
`macos` in `ExtensionTargets`. Clients reporting `darwin` from `info()`
skip those rows. For that collection, change only the `OS` cells on the
macOS rows to `darwin`. Keep the globs and all other platform rows intact.
With Velociraptor 0.77.3 reporting `darwin`, the target filter selected
zero default rows and all six macOS rows after this override. Check
profile paths and read access separately.

Compare `extension_id`, `version`, `OSPath` and `Metadata` with the installed
profile. `category`, `threat_type`, `reference_url` and `crx_sha256` come
from the feed. Verify the local package separately and check whether
the extension was enabled.

## Chromium persistence on Windows

Start with the default Chrome and Edge `PreferenceTargets`. The two
sources use independent thresholds. On a single test host, enable
`ShowAll` or `ShowAllNativeHosts` to inspect entries below each threshold.

- **Extensions** defaults to `MinScore=40`. Review `RiskScore` and `Signals`
  alongside `Username`, `Browser`, `Profile` and `ExtensionId`. Check
  `ExtensionPath`, `LocationName`, `DebuggerPermission`, `MasqueradeName`
  and `ManifestSHA256`. Legitimate developer profiles can contain
  unpacked extensions that meet the threshold.
- **NativeMessagingHosts** defaults to `NativeHostMinScore=20`. Compare
  `AllowedOrigins` with the extension ID for that user and browser.
  Inspect `RegistrySubPath`, `NativeHostManifestPath`, `NativeExecutable`
  and `NativeExecutableExists`. Registry entries can outlive an extension.

Correlate file writes and process events before attributing a registration
to a particular installer or user. To validate both sources, follow the
[disposable Windows lab and cleanup instructions](../detection-data-generation/ChromiumExtensionPersistence/README.md).
