# Investigate files with MFT and Amcache

[Operator guides](README.md) · [RMM investigations](rmm.md)

Use [DetectRaptor.Windows.Detection.MFT](../vql/MFT.yaml) to find NTFS
entries whose filename, path and entry type match a rule. Pair it with
[DetectRaptor.Windows.Detection.Amcache](../vql/Amcache.yaml) for a second
view of recorded paths and file metadata. The two artifacts share
[MFT.csv](../csv/MFT.csv). Their inputs and rule scopes differ. To check
programs that ran, use the same rules on [Prefetch and BAM](execution.md).

## Set the scope

1. Select both artifacts in the same collection if you want to correlate
   results directly. MFT is `expensive` and Amcache is `extended`.
2. Keep `CriticalityLevel=.` for the initial pass. This parameter filters
   rule criticality by regex. A High-only filter drops Medium RMM rules
   even when the filename match has High confidence. The shipped rules are
   High, Medium or Low. A level that selects no rule logs an error and
   returns no rows.
3. Leave `AllDrives` unchecked for a single-volume MFT scan. The built-in
   `Windows.NTFS.MFT` reader defaults to `C:`. Enable it to include all
   attached NTFS volumes. To compare runtimes, check the saved collection
   parameters and the client log for each volume's `Processing` message.
4. Use `DateAfter` and `DateBefore` with care. MFT passes them to
   `Windows.NTFS.MFT`. Amcache applies strict bounds to the registry key's
   `KeyMTime`. Either bound excludes undated keys. Invalid Amcache dates
   log an error and return no rows.

For historical investigations, consider leaving the Amcache dates blank.
A useful registry entry could have been modified outside the event window.
A key modification alone cannot establish when a program ran.

## Review records and matches

Use **Operational metrics** to compare rule matches, distinct endpoint
paths and endpoints. Open **File match summary** to inspect all rules
for a given `Fqdn` and `OSPath`. Keep `EntryNumber`, `InUse`, `IsDir`
and the volume with the original record when paths recur. Confirm file
availability before requesting a copy.

- `RuleID` is the stable identifier. Compare `DetectionName`, `Category`,
  `Confidence` and `Criticality` to understand why the row was returned.
- `SITimestamps` and `FNTimestamps` preserve separate NTFS timestamp
  sets. Compare the relevant fields with other evidence before building a
  timeline.
- A file can have multiple rows. For example, the [portable AnyDesk case](rmm.md#count-the-evidence)
  matches both a product rule and a suspicious location rule.

## Worked example with Quick Assist

The [manual cases](../tests/fixtures/mft_replay.csv) and
[expected results](../tests/fixtures/mft_expected.csv) distinguish three
observations. These outcomes assume the default suppression settings.

| Case | Source and path | Expected result |
| --- | --- | --- |
| `MFT-008` | MFT `C:\Windows\System32\QuickAssist.exe` | Quiet. Policy `DR-MFT-WL-001` suppresses rule `DR-MFT-RMM-099` here. |
| `MFT-009` | MFT `C:\Tools\QuickAssist.exe` | `DR-MFT-RMM-099` remains visible. Inspect the unusual location. |
| `MFT-010` | Amcache `C:\Windows\System32\QuickAssist.exe` | `DR-MFT-RMM-098` remains visible. The MFT policy is specific to the MFT rule. |

Check the actual file, signer, version and hash at the unusual path.
Compare with the approved deployment. Check process and event evidence
before inferring execution or remote access.

## Audit suppression

`SuppressWhitelisted` defaults to true. A [built-in policy](../csv/MFT_Whitelist.csv)
requires the artifact and RuleID plus matching filename and path patterns, and
it can have a size limit. For `ntds.dit`, the database in the registry value
`DSA Database file` and files of up to 12 MB are suppressed in the same way.
To audit it, collect again with `SuppressWhitelisted` disabled. Open
**Whitelist suppression audit** and inspect `Disposition` and
`WhitelistCandidate.WhitelistID`. A notebook cannot recover rows excluded
during collection. [RMM approval](rmm.md#separate-local-approval-from-tagging)
labels rows independently.

## Compare MFT and Amcache

The **MFT and Amcache exact path correlation** notebook reads both results
from the same hunt or collection. It matches `Fqdn` and MFT `OSPath`
against Amcache `EntryPath`. Retain both RuleIDs, `KeyMTime` and `SHA1`.
The same path may have held different files over time.

If there is no joined row, inspect each source separately. Check path
formatting, volume selection, time bounds, rule scope and suppression.
Separate [StartHunts](start-hunts.md) hunts have separate result sets.

For the rule design and replay procedure, see the
[MFT detection review](mft-detection-uplift.md).
