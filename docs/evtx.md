# Review Windows event logs and PowerShell history

[PowerShell collection group](README.md#powershell-collection-example) · [Operator guides](README.md) · [Rule selection and implementation](eventlogs-detection-review.md)

Use **Evtx** for recorded events. Add **PSReadLine** for saved command
lines and **ISEAutoSave** for script content. A history line can outlive
the related log entry. Autosave files can contain unfinished work.
Preserve the source of each match when building a timeline.

| Artifact | Cost | One row per matching rule per |
| --- | --- | --- |
| [DetectRaptor.Windows.Detection.Evtx](../vql/Evtx.yaml) | Expensive | Event |
| [DetectRaptor.Windows.Detection.Powershell.PSReadline](../vql/PSReadline.yaml) | Extended | History line |
| [DetectRaptor.Windows.Detection.Powershell.ISEAutoSave](../vql/ISEAutoSave.yaml) | Standard | Autosave file |

## Scope a collection

1. Choose the sources for the investigation. In Evtx, set `DateAfter`
   and `DateBefore` to the event window in UTC. Leave `VSSAnalysisAge=0`
   for an initial pass. A positive value adds shadow copies within that
   age in days and can substantially increase run time.
2. Set `DetectionRegex` on **each** selected artifact. It filters stable
   rule IDs before collection. Use the `id` column of
   [Eventlogs.csv](../csv/Eventlogs.csv) to choose rules.
3. Check the collection logs, source availability and time range before
   interpreting an empty result. A selector matching no IDs skips the scan.

| DetectionRegex | Effect |
| --- | --- |
| `.*` or blank | All eligible rules for that source |
| `^win_powershell_web$` | The web request rule across all three sources |
| `^win_powershell_` | The 15 IDs with that prefix. Use the [PowerShell group selector](README.md#powershell-collection-example) to include the multi-log `win_proxy_hunter` rule. |
| `^win_exfiltration_programs$` | The Security log rule for selected transfer utilities. This rule does not select PowerShell history or autosave files. |

The PowerShell artifacts use the rules whose `eventlog` includes
`powershell`. They ignore the event ID condition. The Evtx date and VSS
settings do not filter history or autosave files.

## Read a shared scan

Evtx reads each log once with all selected rules that apply to it. It then
checks the event ID, match and exclusion for each rule separately. The
[replay](../tests/test_evtx_differential.py) includes a synthetic Security
event 4688 containing `NMAP.EXE RcLoNe rsync RcLoNe rclone nltest`.

| Detection.ID | Detection.HitString |
| --- | --- |
| `win_enumeration_execution` | `["NMAP.EXE"]` |
| `win_exfiltration_programs` | `["RcLoNe", "rsync", "rclone"]` |
| `win_domain_trust_discovery_execution` | `["nltest"]` |

Count **one event and three matching rules**. The repeated `RcLoNe` is
listed once. The lowercase variant remains distinct. With
`^win_exfiltration_programs$` selected, only the second row remains.
A System event 104 can trigger `win_eventlog_clear` with an empty
`HitString` because the event ID itself supplies the evidence.

## Compare Sysmon and Security process events

Five rules look for a program or command in process creation events:
`win_domain_trust_discovery_execution`, `win_enumeration_execution`,
`win_exfiltration_programs`, `win_vssadmin_execution` and
`win_ntdsutil_execution`. They read Security event 4688 and Sysmon event 1.

- A host that records both logs returns one row per log for the same
  process. Count processes, not rows.
- Security event 4688 only contains the command line when that audit
  setting is on. Sysmon event 1 always contains it.
- Sysmon event 1 also contains the original file name, which finds a
  renamed copy of a listed program.
- It contains the parent's command line as well. A child process can match
  through its parent, so compare `CommandLine` with `ParentCommandLine`.

## Check why a rule fired

- `Detection.ID` and `Detection.Name` identify the original rule.
  `Detection.Regex` is the positive pattern. `Detection.IgnoreRegex` is
  the rule's exclusion, or an empty string. A shared scan preserves these
  fields for each rule.
- `Detection.HitString` contains distinct, nonempty matches in first-seen
  order. Preserve case and any delimiters consumed by the expression.
- On Evtx rows, `EventID` is the observed number. `Detection.EventId` is
  the rule's ID filter and may contain a regex. Review `Computer`,
  `Channel`, `EventTime`, `OSPath`, `UserSID`, `EventData` and `Message`.
  Matching also searches `UserData`. Check the original event when the
  displayed fields cannot explain the hit.
- In PSReadLine, compare `Username`, `FileInfo.OSPath`, `LineNum` and
  `Line`. Identical lines at different line numbers are separate records.
  In ISEAutoSave, review `FileInfo.OSPath` and `Content`. Exclusions apply
  across the returned file content. Large files can be truncated by the
  [engine's read limit](eventlogs-detection-review.md#powershell-history-and-autosave).

Use **Detection summary** to prioritize Evtx results. The
**Detection filter** notebook contains example filters. Review them before using its
row count. For older exports, see [field migration](eventlogs-detection-review.md#filter-migration).

A match on a command that requests a recovery or Defender setting change
does not establish success. Confirm the resulting state separately.
For an executable path, check [MFT and Amcache](mft.md). A transfer tool
name alone cannot establish that data left the host.
