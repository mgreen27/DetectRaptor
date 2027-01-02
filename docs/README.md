# DetectRaptor operator guides

Choose artifacts for the question you need to answer. A collection group
here is a suggested selection of existing artifacts. You can start with one
client, review the results and decide which checks to extend to other hosts.

## Group collections by investigation

| Question | Collect together | Add when useful |
| --- | --- | --- |
| [Which remote access tools are present?](rmm.md) | Applications, LolRMM, MFT | Execution for programs that ran, Amcache for historical entries, EVTX for recorded activity |
| [Which PowerShell activity appears across sources?](#powershell-collection-example) | Evtx, PSReadline, ISEAutoSave | MFT and Amcache for paths found in the results |
| [Where does a file appear?](mft.md) | MFT, Amcache | BinaryRename to inspect selected files, EVTX for related events |
| [Which known tools ran?](execution.md) | Execution | MFT for the files that still exist, EVTX for related events |
| [Where did a download come from?](browser-activity.md) | The platform's Webhistory artifact and, on Windows, ZoneIdentifier | BrowserExtensions or ChromiumExtensionPersistence for extension leads |
| [Which driver indicators are present?](drivers-and-bootloaders.md) | LolDrivers and Yara.LolDrivers | Bootloaders for a boot chain review |
| [Which DLLs need review?](windows-host.md#dll-loading) | HijackLibsEnv and HijackLibsMFT | NetworkProvider for registered provider DLLs |
| [Which process used a named pipe?](windows-host.md#named-pipes) | NamedPipes for open handles and Sysmon records | BinaryRename for an unexpected executable name |
| [Is there evidence of running malware?](#running-malware-collection-example) | YaraProcessWin, YaraProcessLinux or YaraProcessMacos for the endpoint | [YaraFile for the image on disk](yara-scans.md#running-malware-example) and YaraWebshell for web roots |

The [catalog](../catalog/artifacts.csv) gives the full names and costs.
Combining disk, log and memory scans can increase load. Check a
representative endpoint before widening the scope. Review [upload behavior](yara-scans.md#decide-what-to-collect)
before scanning processes or web roots.

## RMM collection example

For a focused Windows review, select these three artifacts in the **same
client collection or hunt**.

| Full artifact name | Cost | What it adds |
| --- | --- | --- |
| `DetectRaptor.Windows.Detection.Applications` | Standard | A curated software match with registry key and publisher details |
| `DetectRaptor.Windows.Detection.LolRMM` | Extended | Feed product, current process and cached DNS evidence |
| `DetectRaptor.Windows.Detection.MFT` | Expensive | NTFS paths, including possible portable copies outside install directories |

For a larger fleet, start with Applications and LolRMM. Prioritize MFT on
unexplained hits and on hosts where you suspect a portable copy. Restricting
MFT to hits from the first two can miss a portable tool that has stopped
running and left no matching software record. Include MFT in the initial
group when that is the main question.

Add `DetectRaptor.Windows.Detection.Amcache` to the same collection as MFT
to use the [exact path correlation notebook](mft.md#compare-mft-and-amcache).
Keep the client ID, collection or hunt ID, artifact source, time and observed
path with the results. [Review overlapping RMM evidence](rmm.md#count-the-evidence)
before reporting the number of products or installations.

## PowerShell collection example

Select all three artifacts in one Windows collection or hunt to compare
recorded events with a user's history and saved script content.

| Full artifact name | Cost | What to examine |
| --- | --- | --- |
| `DetectRaptor.Windows.Detection.Evtx` | Expensive | `EventTime`, `Channel`, `EventID`, `EventData` and `Message` |
| `DetectRaptor.Windows.Detection.Powershell.PSReadline` | Extended | `Username`, `FileInfo.OSPath`, `LineNum` and `Line` |
| `DetectRaptor.Windows.Detection.Powershell.ISEAutoSave` | Standard | `FileInfo.OSPath` and `Content` for each autosave file |

Set `DetectionRegex` on **each artifact** to select the same 16 current
PowerShell-compatible rules. Copy the expression without quotes.

```regex
^win_(powershell_.*|proxy_hunter)$
```

The prefix `^win_powershell_` alone misses `win_proxy_hunter`, which also
checks Security and Sysmon logs in Evtx. For a narrower web request review,
use `^win_powershell_web$` on all three artifacts. Only Evtx applies the
event time bounds and event ID checks.

Compare `Detection.ID` and `Detection.HitString` on the same endpoint.
Each rule returns one row per matching event, history line or autosave file.
The same text in all three sources can describe a single action. Autosaved
text alone cannot establish execution. See [EVTX and PowerShell triage](evtx.md)
for source limits and examples.

## Running malware collection example

Use a process scan to check for YARA matches in memory while a process is
still running. Select **one process artifact per endpoint**. All three are
in the `expensive` class.

| Platform | Process artifact | Image path field |
| --- | --- | --- |
| Windows | `DetectRaptor.Windows.Detection.YaraProcessWin` | `ExePath` |
| Linux | `DetectRaptor.Linux.Detection.YaraProcessLinux` | `ProcessPath` |
| macOS | `DetectRaptor.Macos.Detection.YaraProcessMacos` | `ProcessPath` |

1. Confirm the process name and PID on a single client. Set `ProcessRegex`
   and `PidRegex` in a direct collection. Both filters must match. Avoid
   reusing a single host's PID filter across the fleet.
2. Keep `UploadHits` disabled for initial triage. Process scans can still
   upload matched bytes. [Check the upload settings](yara-scans.md#decide-what-to-collect)
   before collecting sensitive content.
3. Pair the process scan with `DetectRaptor.Generic.Detection.YaraFile`.
   If the image path is known, set `PathGlob` to that file. Otherwise,
   use the process result to scope a follow-up file scan. The default
   file glob is broad.
4. Compare the endpoint, process instance, path, rule and offsets. Memory
   and file scans use different rules. A hit in memory can warrant further
   investigation even when the file scan is quiet. See the
   [worked process and file example](yara-scans.md#running-malware-example).

## Preview separate hunts

[StartHunts](start-hunts.md) selects individual hunts. Each selected row
creates **one hunt for one artifact** when creation is enabled. To use a
notebook that reads several artifacts from the same results, select those
artifacts together in a single collection or hunt instead.

To preview the three RMM targets, keep the full default `HuntList` and set
these [StartHunts parameters](../vql/StartHunts.yaml).

```text
TestTargeting=Y
TargetCost=all
ArtifactRegex=^DetectRaptor\.Windows\.Detection\.(Applications|LolRMM|MFT)$
```

Expect three rows with `RunHunt = Only testing`. The default `standard`
class selects only Applications from this group. `TargetCost=all` allows
the three different classes through. Keep the anchored name filter in
place so unrelated targets stay out of the selection.

**MFT and Amcache** should return two rows. Keep the same preview settings
and replace only `ArtifactRegex`.

```text
^DetectRaptor\.Windows\.Detection\.(MFT|Amcache)$
```

**PowerShell** should return three rows. With the default `standard`
class, only ISEAutoSave qualifies.

```text
TestTargeting=Y
TargetCost=all
ArtifactRegex=^DetectRaptor\.Windows\.Detection\.(Evtx|Powershell\.(PSReadline|ISEAutoSave))$
```

`ArtifactRegex` selects artifact names. StartHunts uses their default rules.
To apply the [shared PowerShell selector](#powershell-collection-example),
set `DetectionRegex` in a direct collection or hunt.

**Running malware** should return the three platform-specific process
scanners. Use this preview to check names and cost. `StartHunts` cannot
apply the individual process and file filters above. It would create
separate hunts using default scope. Use a direct collection for a
specific process and file.

```text
TestTargeting=Y
TargetCost=expensive
ArtifactRegex=^DetectRaptor\.(Windows\.Detection\.YaraProcessWin|Linux\.Detection\.YaraProcessLinux|Macos\.Detection\.YaraProcessMacos)$
```

## Server content

- [ManageContent](../vql/ManageContent.yaml) runs the Exchange importer on a schedule. See [installation and updates](../README.md#install-or-update).
- [Release verification](weekly-feeds.md#verify-a-published-zip) identifies the packaged revision. [Feed health](weekly-feeds.md#feed-health) shows which sources refreshed or used a validated fallback.
