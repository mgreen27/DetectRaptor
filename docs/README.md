# DetectRaptor operator guides

Choose artifacts for the question you need to answer. A collection group
here is a suggested selection of existing artifacts. You can start with one
client, review the results and decide which checks to extend to other hosts.

## Group collections by investigation

| Question | Collect together | Add when useful |
| --- | --- | --- |
| [Which remote access tools are present?](rmm.md) | Applications, LolRMM, MFT | Amcache for historical entries, EVTX for recorded activity |
| [What commands appear in the available records?](evtx.md) | Evtx, PSReadline, ISEAutoSave | MFT and Amcache for paths found in the results |
| [Where does a file appear?](mft.md) | MFT, Amcache | BinaryRename to inspect selected files, EVTX for related events |
| [Where did a download come from?](browser-activity.md) | The platform's Webhistory artifact and, on Windows, ZoneIdentifier | BrowserExtensions or ChromiumExtensionPersistence for extension leads |
| [Which driver indicators are present?](drivers-and-bootloaders.md) | LolDrivers and Yara.LolDrivers | Bootloaders for a boot chain review |
| [Which DLLs need review?](windows-host.md#dll-loading) | HijackLibsEnv and HijackLibsMFT | NetworkProvider for registered provider DLLs |
| [Which process used a named pipe?](windows-host.md#named-pipes) | NamedPipes for open handles and Sysmon records | BinaryRename for an unexpected executable name |
| [Which files or processes match YARA?](yara-scans.md) | A scoped YaraFile scan and the process artifact for the operating system | YaraWebshell for relevant web roots |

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

With the same preview settings, replace only `ArtifactRegex` to try another
group.

**MFT and Amcache** should return two rows.

```text
^DetectRaptor\.Windows\.Detection\.(MFT|Amcache)$
```

**Windows commands** should return three rows.

```text
^DetectRaptor\.Windows\.Detection\.(Evtx|Powershell\.(PSReadline|ISEAutoSave))$
```

## Server content

- [ManageContent](../vql/ManageContent.yaml) runs the Exchange importer on a schedule. See [installation and updates](../README.md#install-or-update).
- [Release verification](weekly-feeds.md#verify-a-published-zip) identifies the packaged revision. [Feed health](weekly-feeds.md#feed-health) shows which sources refreshed or used a validated fallback.
