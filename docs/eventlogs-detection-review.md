# DetectRaptor Eventlogs detection review

The EVTX, PSReadLine and ISEAutoSave artifacts share [Eventlogs.csv](../csv/Eventlogs.csv).

## Snapshot

- CSV rows: **26**
- PowerShell-source rows: **16**
- Updated generator output for PSReadLine: **16** rows; selection is parsed from the `eventlog` column.
- Updated generator output for ISEAutoSave: **16** rows; it uses the same parsed-field selector.
- CSV SHA-256 `d4eb59ee1d93e2c5ca1c12d049a6bd9bc7fe1d343b3541b4c2426eef89ed05aa`

Regenerate all three artifacts from the scripts directory after editing the CSV.

## How matching currently works

- EVTX reads each log once through `Windows.EventLogs.EvtxHunter`, with every rule whose `eventlog` pattern matches the log. Every result still points to one CSV row. See the [walkthrough](#evtx-walkthrough).
- [PSReadLine and ISEAutoSave](#powershell-history-and-autosave) use the 16 PowerShell-compatible rows. They ignore `eventid` and apply each rule's exclusions to the history line or the autosave content.
- The `ignore` field is a suppression regex, not a contextual exception object. A broad match can hide malicious content anywhere in the event or command line.
- Keep long lists of names in alphabetical order. The regex engine compares the common start of neighbouring names only once. Sorting the three longest lists made them 1.5 to 4 times faster on PowerShell text.
- Event logs, command history and autosave files share the PowerShell rules. Review each source separately for false positives.

## EVTX walkthrough

The editable source remains [Eventlogs.csv](../csv/Eventlogs.csv). Each row
owns its log glob, stable ID, name, event ID filter, match pattern and optional
ignore pattern. You can review a single rule without reading any other rule.

Use a bare decimal `eventid` for one exact event ID. For example, `4688`
matches only event 4688. The CSV reader converts decimal IDs to integers,
including quoted values and zero. Both the shared scan and the per-rule check
use `^4688$`. The result keeps `Detection.EventId` as the string `4688`
without leading zeros. An explicit regex such as `^(1|4688|4648)$` retains
its original text and matching behavior.

Two process rules overlap on Security event 4688 and Sysmon event 1.

| ID | Event IDs | Example matching text |
| --- | --- | --- |
| `win_domain_trust_discovery_execution` | 1, 4688 or 4648 | `nltest` |
| `win_exfiltration_programs` | 1 or 4688 | `rclone` |

The five process rules read both logs. See [Sysmon and Security process
events](evtx.md#compare-sysmon-and-security-process-events) before counting
their results.

The [EVTX template](../templates/Evtx.template) runs four steps.

1. **Select rows.** `Selected` applies `DetectionRegex` to the CSV `id`
   column. With the default selection all 26 rules participate.
2. **Assign rules to logs.** The artifact lists the log folder once for each
   `eventlog` pattern and collects the patterns that match each file name.
   `Security.evtx` matches `{Security,Sysmon}`, `{Security.evtx,System.evtx}`
   and `{Powershell,Security,Sysmon}`, so it gets the rules of all three.
   Logs with the same patterns share one EvtxHunter call, which selects them
   by name through `PathRegex`. Every log is read once. With
   `VSSAnalysisAge` set, the listing includes logs that only exist in a
   shadow copy.
3. **Find candidates.** EvtxHunter reads the events that match an event ID
   expression of the scan. It also handles date bounds and VSS. The artifact
   then keeps the events whose text matches a pattern for their event ID.
   `CandidateRegex` joins these patterns for each event ID expression. It
   wraps each one in its own noncapturing group, so `(?-i)Alpha` and `beta`
   become `(?:(?-i)Alpha)|(?:beta)` and only the first is case-sensitive.
   A single pattern is used directly. These filters exist only during
   collection. One expression for all rules is slower: it compares a large
   script block with the patterns of rules that don't read its event ID.
4. **Attribute hits.** Recheck the event ID and the formatted `EventData`,
   `UserData` and `Message` against each original row. Apply only that row's
   `ignore`. An event containing both example strings returns two rows for
   4688 and only the discovery row for 4648. Each result preserves the
   original `Detection.ID`, `Name`, `EventId`, `Regex` and `IgnoreRegex`, with
   the matching text in `Detection.HitString`.
   Result order may change. Compare matches by identity and multiplicity.

### Selecting EVTX rules

Set `DetectionRegex` on the EVTX collection. Matching is case-insensitive by
default and uses stable IDs. Display names and event contents do not affect
selection. A valid expression matching no IDs makes no EvtxHunter calls.

| DetectionRegex | Selected rules |
| --- | --- |
| Blank or `.*` | All rules |
| `^win_exfiltration_programs$` | Only the exfiltration programs rule |
| `^win_powershell_` | The 15 PowerShell-prefixed IDs |
| `^win_(powershell_.*\|proxy_hunter)$` | Also include the multi-log proxy rule |

### Reading HitString

`Detection.HitString` is an array of distinct, nonempty matches for one
rule in one event. The search follows EvtxHunter's formatted `EventData`,
`UserData` and `Message` in that order. Each full match keeps its original
case and any delimiters consumed by the expression.
Exact repeats keep their first position. Case variants remain distinct.

Matches normally do not overlap. The recovery, Defender preference and
PowerShell version rules can consume a separator needed by the next
command, including a pipe, semicolon or line break. The evidence helper
rechecks adjacent text with the original separator and keeps quoted
arguments intact. It collects the distinct matches in order.
Selection and exclusion checks always use the original text. A single
detection row can therefore show both commands in their original order.

For example, a Security event 4688 containing
`nltest RcLoNe rsync RcLoNe rclone` produces two rows.

| Detection.ID | Detection.HitString |
| --- | --- |
| `win_domain_trust_discovery_execution` | `["nltest"]` |
| `win_exfiltration_programs` | `["RcLoNe", "rsync", "rclone"]` |

The log-clear and Defender-disabled rules use `.` to accept any text.
They return `[]` because the event ID provides the evidence. A rule with
only zero-length matches also retains its detection row with `[]`.
Exclusions still apply to the whole formatted event for each rule.

**Compatibility.** Earlier EVTX results stored a single string. For a
notebook or export that needs the former first-match value from new rows,
use the following projection.

```vql
SELECT EventTime, Computer, Detection.ID, Detection.Regex,
       if(condition=Detection.HitString, then=Detection.HitString[0], else='') AS FirstHit
FROM source(artifact="DetectRaptor.Windows.Detection.Evtx")
```

## PowerShell history and autosave

Both artifacts accept `DetectionRegex` before scanning. It matches stable
rule IDs, case-insensitively by default. A blank value or `.*` selects all
16 compatible rules. `^win_powershell_` selects 15, excluding
`win_proxy_hunter`. Use `^win_powershell_web$` for just the web request rule.
If no ID qualifies, the artifact skips the source entirely.

All three artifacts return `Detection.ID`, `Detection.Name`, `Detection.Regex`,
`Detection.IgnoreRegex` and `Detection.HitString`. The `IgnoreRegex` field
contains the original `ignore` expression from the CSV, or an empty string
when the rule has no exclusion.

| Artifact | One row per matching rule per | Source context |
| --- | --- | --- |
| EVTX | Event | `Detection.EventId` is the rule's filter. `EventID` is the observed value. |
| PSReadLine | History line | `Username`, `LineNum`, `Line`, `FileInfo` |
| ISEAutoSave | Autosave file | `Content`, `FileInfo` |

For example, `Invoke-WebRequest Net.WebClient Invoke-WebRequest` produces
one web request row with `["Invoke-WebRequest", "Net.WebClient"]`.
Identical history lines at two line numbers produce two rows. In an autosave
file, repeated text across lines appears once per matching rule. Distinct case
and delimiters consumed by a rule are preserved.

Both PowerShell artifacts return an array even for a single match. Consumers
of earlier ISEAutoSave scalar values can select an element or join the values.
The entire history line or returned autosave `Content` is eligible for each
rule's exclusion. The existing ISE file read uses the engine default, which
read the first 4 MiB of a larger file on 0.76.1 and 0.77.3.

## Editing the shared rules

The generators embed [the same VQL match functions](../templates/unique_hits.vql)
in each standalone artifact. Change the helper once and regenerate all three.

To change a rule, edit its CSV row, keep its ID stable, then run the
following from the repository root with a local Velociraptor binary.

```sh
(cd scripts && python evtx.py && python psreadline.py && python iseautosave.py)
python -m unittest discover -s tests -p 'test_ev*.py' -v
python -m unittest discover -s tests -p 'test_powershell_*.py' -v
```

Add a positive case for each new ID in
[the differential replay](../tests/test_evtx_differential.py). Cover nearby
negative cases and exclusions too. For PowerShell rules also add a case to
[the PowerShell replay](../tests/test_powershell_coverage.py).
A malformed expression can affect the
whole group's temporary filter, so check the native replay before release.
The [scan test](../tests/test_eventlogs.py) checks that a rule added to an
existing glob reuses the scan and a new glob gets its own scan.

## Filter migration

Use `Detection.ID` in all three artifacts for stable filters.

New EVTX results use `Detection.IgnoreRegex`. Older collections retain
`Detection.Ignore`. To read either layout and preserve empty strings, use
this projection in notebooks and exports.

```vql
SELECT EventTime, Computer, Detection.ID,
       get(item=Detection, field='IgnoreRegex', default=Detection.Ignore) AS IgnoreRegex
FROM source(artifact="DetectRaptor.Windows.Detection.Evtx")
```

For new PSReadLine collections, update queries and exports using this mapping.

| Previous PSReadLine field | Current field |
| --- | --- |
| `RuleID` | `Detection.ID` |
| `RuleName` | `Detection.Name` |
| `RuleRegex` | `Detection.Regex` |
| `HitString` | `Detection.HitString` |

The **Legacy PSReadLine columns** notebook suggestion projects new rows into
the previous layout. Existing collections keep their original fields. The
MFT **Cross-artifact correlation pivots** notebook reads both layouts and
orders the combined rows by event time.

Replace exact name filters for the three updated labels.

| Rule ID | Previous label | Current label |
|---|---|---|
| `win_vssadmin_execution` | T1490-Delete Volume Shadow Copies | T1490-Shadow copy or boot recovery change requested |
| `win_powershell_tamper_with_windows_defender` | T1562.001-Win Defender Disable using Powershell | T1562.001-PowerShell Defender disable or path exclusion request |
| `win_powershell_downgrade` | Powershell potential downgrade attack | PowerShell version 2 requested |

All three rules accept an opening parenthesis immediately before the executable
or cmdlet. Grouped commands still require the same action and argument values.
For example, `$(powershell.exe -Version 2.0)` matches the version rule and
`$(powershell.exe -Version 5.1)` does not. The [regression fixtures](../tests/test_eventlogs.py)
check grouped commands, quoted recovery settings, parenthesized Defender values
and version requests after host options. They use inert text in synthetic event
fields, history lines and autosave files.

## Implementation status

1. **Completed:** Event ID 1102 searches `Security.evtx` and Event ID 104 searches `System.evtx` through one combined rule.
2. **Completed:** TcpClient rule ID corrected to `win_powershell_tcpsocket`.
3. **Completed:** PSReadLine and ISEAutoSave parse the CSV and select the `eventlog` field; `win_sus_service` is excluded.
4. **Completed:** Encoded-command matching requires a plausible Base64 payload.
5. **Completed:** Removed the redundant `win_powershell_large_b64` rule; `win_powershell_base64` covers `FromBase64String` usage.
6. **Completed:** Retired the broad SysWOW64 execution rule.
7. **Completed:** Retired the broad VHDMP rule that labelled user-profile virtual-disk activity as T1553.005.
8. **Completed:** Corrected `win_proxy_hunter` from ICS technique T0884 to Enterprise technique T1090.
9. **Completed:** Removed five broad alternatives from `win_powershell_suspicious_cmdlet` without merging the offensive-cmdlet rules.
10. **Completed:** Rebuilt `win_powershell_memoryloader` to require a primitive plus an execution/loading sink.
11. Recovery changes, Defender changes and PowerShell version requests now require specific arguments. Command text alone cannot establish that a change succeeded.

## Remaining structural findings

1. **High:** PSReadLine receives rules that depend on event-log context and ignores event IDs entirely.
2. **High:** Ordinary Hyper-V administration is still overstated as hidden virtual-instance activity.
3. **High:** PowerShell coverage is duplicated across base64, encoded command, generic keywords, memory loading and two offensive-cmdlet rules.
4. **Medium:** Whitelists are mostly product-name substrings. These can suppress malicious activity copied into, launched by or mentioning the trusted product.

## Rule summary

| # | ID | Source | Event IDs | Priority | Disposition | Whitelist |
|---:|---|---|---|---|---|---|
| 1 | `win_domain_trust_discovery_execution` | `{Security,Sysmon}` | `^(1\|4688\|4648)$` | Medium | Refine | None |
| 2 | `win_enumeration_execution` | `{Security,Sysmon}` | `^(1\|4688\|4648)$` | Medium | Refine | None |
| 3 | `win_exfiltration_programs` | `{Security,Sysmon}` | `^(1\|4688)$` | Medium | Refine | None |
| 4 | `win_syswow64_binaries` | `security` | `^(4688)$` | Completed | Retired | None |
| 5 | `win_eventlog_clear` | `{Security.evtx,System.evtx}` | `^(104\|1102)$` | Completed | Implemented | None |
| 6 | `win_sus_service` | `system.evtx` | `^(7045)$` | High | Refine | None |
| 7 | `win_disable_defender` | `defender` | `^(5001\|5010\|5012)$` | Low | Retain/rename | None |
| 8 | `win_sus_bitsjobs` | `bits` | `^(59\|60\|61)$` | Medium | Refine | Present |
| 9 | `win_vssadmin_execution` | `{Security,Sysmon}` | `^(1\|4688)$` | Completed | Implemented | None |
| 10 | `win_ntdsutil_execution` | `{Security,Sysmon}` | `^(1\|4688)$` | Medium | Refine | None |
| 11 | `virtual_disk_mounted` | `VHDMP` | `^(1\|2\|12\|22\|23)$` | Completed | Retired | None |
| 12 | `win_powershell_web` | `powershell` | `^(4104)$` | Medium | Split by confidence | Present |
| 13 | `win_powershell_suspicious_keywords` | `powershell` | `^(200\|400\|800\|4100\|4103\|4104)$` | High | Split/deduplicate | Present |
| 14 | `win_powershell_base64` | `powershell` | `^(200\|400\|800\|4100\|4103\|4104)$` | Completed | Implemented | Present |
| 15 | `win_powershell_mimikatz` | `powershell` | `^(200\|400\|800\|4100\|4103\|4104)$` | High | Split by confidence | Present |
| 16 | `win_powershell_memoryloader` | `powershell` | `^(200\|400\|800\|4100\|4103\|4104)$` | Completed | Implemented | Present |
| 17 | `win_powershell_cobaltstrike_loader` | `powershell` | `^(200\|400\|800\|4100\|4103\|4104)$` | Medium | Strengthen | None |
| 18 | `win_powershell_malicious_cmdlets` | `powershell` | `^(200\|400\|800\|4100\|4103\|4104)$` | Medium | Retain/refine | Present |
| 19 | `win_powershell_tamper_with_windows_defender` | `powershell` | `^(200\|400\|800\|4100\|4103\|4104)$` | Completed | Implemented | None |
| 20 | `win_proxy_hunter` | `{Powershell,Security,Sysmon}` | `^(1\|200\|400\|403\|600\|800\|4100\|4103\|4104\|4688\|4697\|4698\|4702)$` | Critical | Rebuild | None |
| 21 | `win_powershell_tcpsocket` | `powershell` | `^(4103\|4104)$` | Completed | Implemented | Present |
| 22 | `win_powershell_dns` | `powershell` | `^(4103\|4104)$` | High | Split behaviours | Present |
| 23 | `win_powershell_downgrade` | `powershell` | `^(4103\|4104)$` | Completed | Implemented | Present |
| 24 | `win_powershell_suspicious_cmdlet` | `powershell` | `^(4103\|4104)$` | High | Broad terms removed | Present |
| 25 | `win_powershell_suspicious_keywords2` | `powershell` | `^(4103\|4104)$` | Critical | Split/reduce | Present |
| 26 | `win_powershell_encoded_command` | `powershell` | `^(4103\|4104)$` | Completed | Implemented | None |
| 27 | `win_powershell_hyperv` | `powershell` | `^(200\|400\|800\|4100\|4103\|4104)$` | High | Rename/contextualize | None |
| 28 | `win_defender_detection` | `defender` | `^(1116\|1117\|1118\|1119)$` | Completed | Implemented | None |

## Complete rule-by-rule review

### 1. `win_domain_trust_discovery_execution`

- **Name:** T1482-Execution of Domain Trust Discovery Tools
- **Source selector:** `{Security,Sysmon}`
- **Event IDs:** `^(1|4688|4648)$`
- **Review priority:** Medium
- **Disposition:** Refine

**Current detection regex**

```regex
adfind|adget|dsquery|nltest
```

**Current whitelist / ignore regex**

```regex
<none>
```

**Assessment:** Useful hunt, but bare `nltest` and substring matching are noisy and do not prove trust discovery.

**Proposed detection candidate**

```regex
\b(?:adfind|admod|adget|dsquery)(?:\.exe)?\b|\bnltest(?:\.exe)?\s+/(?:domain_trusts|dclist|dsgetdc|trusted_domains)\b
```

**Whitelist and implementation recommendation:** Do not add a global whitelist. If required, allowlist an exact signed administration script or management-system path.

### 2. `win_enumeration_execution`

- **Name:** T1046-Network and discovery tools
- **Source selector:** `{Security,Sysmon}`
- **Event IDs:** `^(1|4688|4648)$`
- **Review priority:** Medium
- **Disposition:** Refine

**Current detection regex**

```regex
fscan(?:32|64|[_-][\w.-]*)?\.exe|netscan|nmap.exe|masss?can(?:_GUI)?\.exe|SharpShares|PingCastle
```

**Current whitelist / ignore regex**

```regex
<none>
```

**Assessment:** The `masscan.exe` spelling is fixed and `Massscan_GUI.exe` is covered. `fscan` also matches its release names, such as `fscan64.exe`. `netscan` may be authorized inventory software. Substrings lack process boundaries.

**Proposed detection candidate**

```regex
\b(?:fscan|nmap|masscan|SharpShares|PingCastle)(?:\.exe)?\b|\b(?:SoftPerfect\s+)?NetScan(?:\.exe)?\b
```

**Whitelist and implementation recommendation:** Allowlist approved scanner hashes, signer, deployment path, management host and change window; avoid excluding the product name globally.

### 3. `win_exfiltration_programs`

- **Name:** T1567.002-Execution of Exfiltration Programs
- **Source selector:** `{Security,Sysmon}`
- **Event IDs:** `^(1|4688)$`
- **Review priority:** Medium
- **Disposition:** Refine

**Current detection regex**

```regex
meg\.exe|rclone|rsync|megacmd|megasync|megaclient
```

**Current whitelist / ignore regex**

```regex
<none>
```

**Assessment:** Tool presence is useful but `rsync` and cloud clients are not inherently exfiltration. Current rule omits common filename variants and command context.

**Proposed detection candidate**

```regex
\b(?:meg|MEGAcmd|MEGAsync|megaclient|rclone|rsync)(?:\.exe)?\b
```

**Whitelist and implementation recommendation:** Classify as tool execution first. Raise severity when command arguments contain remote destinations, copy/sync operations, config files, user-profile staging or unusual parents.

### 4. `win_syswow64_binaries`

- **Name:** T1567.002-Use of 32-bit LOLBINs
- **Source selector:** `security`
- **Event IDs:** `^(4688)$`
- **Review priority:** Completed
- **Disposition:** Retired

**Previous detection regex**

```regex
syswow64
```

**Previous whitelist / ignore regex**

```regex
<none>
```

**Assessment:** Any 32-bit process normally executes from `SysWOW64`. The ATT&CK mapping to T1567.002 is incorrect and expected noise will be extreme.

**Proposed detection candidate:** No direct one-line replacement.

**Implemented:** The broad row was removed from `csv/Eventlogs.csv`. Replace it only with specific suspicious SysWOW64 LOLBIN, parent-child, path masquerading or command-line behaviours.

### 5. `win_eventlog_clear`

- **Name:** T1070.001-Windows Event Log Cleared
- **Source selector:** `{Security.evtx,System.evtx}`
- **Event IDs:** `^(104|1102)$`
- **Review priority:** Completed
- **Disposition:** Implemented

**Current detection regex**

```regex
.
```

**Current whitelist / ignore regex**

```regex
<none>
```

**Assessment:** Event ID 1102 detects Security audit-log clearing. Event ID 104 detects event-log clearing recorded by `Microsoft-Windows-Eventlog` in the System channel. The collected `Channel` and `EventID` fields distinguish the two cases.

**Proposed detection candidate**

```regex
.
```

**Whitelist and implementation recommendation:** No global whitelist. Triage Event ID 104 using its cleared-log name and subject/process context because legitimate administrators and maintenance software may clear non-Security logs.

### 6. `win_sus_service`

- **Name:** T1543.003-Suspicious Windows Service Creation
- **Source selector:** `system.evtx`
- **Event IDs:** `^(7045)$`
- **Review priority:** High
- **Disposition:** Refine

**Current detection regex**

```regex
echo|COMSPEC|powershell|\\(?:ADMIN|[A-Z])\$|cmd\.exe|MiniDump|lsass\.exe|BTOBTO|Sliver
```

**Current whitelist / ignore regex**

```regex
<none>
```

**Assessment:** Service images on administrative shares (`ADMIN$`, `C$` and other drive letters) match. Event ID 7045 is useful, but `echo` is extremely broad and the rule does not constrain matches to the service image path.

**Proposed detection candidate**

```regex
(?:ImagePath|ServiceFileName).*(?:cmd(?:\.exe)?\s+/c|powershell(?:\.exe)?|pwsh(?:\.exe)?|%COMSPEC%|\\\\ADMIN\$|\\\\C\$|MiniDump|lsass\.exe|BTOBTO|Sliver)
```

**Whitelist and implementation recommendation:** Use exact service name/image-path/signer allowlists for approved software. Do not globally suppress `cmd.exe`, PowerShell or administrative shares.

### 7. `win_disable_defender`

- **Name:** T1562.001-Win Defender Disabled
- **Source selector:** `defender`
- **Event IDs:** `^(5001|5010|5012)$`
- **Review priority:** Low
- **Disposition:** Retain/rename

**Current detection regex**

```regex
.
```

**Current whitelist / ignore regex**

```regex
<none>
```

**Assessment:** Event IDs 5001, 5010 and 5012 are valuable state-change telemetry, but the title should describe the exact Defender events rather than all Defender disablement.

**Proposed detection candidate**

```regex
.
```

**Whitelist and implementation recommendation:** No global whitelist. Track expected policy-management sources separately and retain visibility when protection state changes.

### 8. `win_sus_bitsjobs`

- **Name:** T1197-Suspicious BitsTransfer Activity
- **Source selector:** `bits`
- **Event IDs:** `^(59|60|61)$`
- **Review priority:** Medium
- **Disposition:** Refine

**Current detection regex**

```regex
\.(ps1|exe|rar|dll|7z|zip|bat|xyz|tk)
```

**Current whitelist / ignore regex**

```regex
edgedl.me.gvt1.com|oneclient\.sfx\.ms|\.dell\.com|download\.autodesk\.com|\.windowsupdate\.com|\.microsoft\.com/|\.adobe.com/
```

**Assessment:** Extension matching is useful but weak. Current domain ignores are broad and may hide abused trusted hosting or redirected content.

**Proposed detection candidate**

```regex
\.(?:ps1|exe|rar|dll|7z|zip|bat|xyz|tk)(?:[?&#\s]|$)
```

**Whitelist and implementation recommendation:** Anchor approved domains and paths precisely. Add destination path, creator process and transfer-command context; avoid blanket `microsoft.com` suppression.

### 9. `win_vssadmin_execution`

**T1490-Shadow copy or boot recovery change requested**

Source `{Security,Sysmon}` · Event IDs `^(1|4688)$` · Implemented

```regex
(?:^|[(\s\\/"'=:;&|{]|(?:^|[^\\])(?:\\[tnr]|(?:\\\\)*\\u0026)+)(?:vssadmin(?:\.exe)?(?:\\?["'])?(?:\s|\\t)+(?:(?:delete|\\?"delete\\?")(?:\s|\\t)+(?:shadows|\\?"shadows\\?")|(?:resize|\\?"resize\\?")(?:\s|\\t)+(?:shadowstorage|\\?"shadowstorage\\?"))|bcdedit(?:\.exe)?(?:\\?["'])?(?:\s|\\t)+(?:[/\-]set|\\?"[/\-]set\\?")(?:\s|\\t)+(?:(?:\\?["'])?\{[\w-]+\}(?:\\?["'])?(?:\s|\\t)+)?(?:(?:recoveryenabled|\\?"recoveryenabled\\?")(?:\s|\\t)+(?:\\?["'])?(?:no|off|0)|(?:bootstatuspolicy|\\?"bootstatuspolicy\\?")(?:\s|\\t)+(?:\\?["'])?ignoreallfailures))(?:$|[\s;"'&|)}>]|\\(?:["tnr]|u0026|u003e))
```

Match shadow deletion or storage resize requests and boot recovery settings that inhibit recovery. Arguments may be individually double-quoted, including quotes escaped in the event data. A script block can start directly with the executable or contain indentation and line breaks serialized by EVTX. Listing shadows and enumerating boot settings are controls. Review the full command line and any approved backup workflow. Security event 4688 needs command-line telemetry for this test. Sysmon event 1 always records the command line.

EvtxHunter can return structured command data without a rendered message.
The rule recognizes both literal and serialized command separators, including
ampersands and output redirection. A doubled path backslash stays literal.
For a rendered message containing escape-like filenames, the final check
quotes that field to distinguish a path component from a separator.

### 10. `win_ntdsutil_execution`

- **Name:** T1003.003-Dumping of NTDS Database
- **Source selector:** `{Security,Sysmon}`
- **Event IDs:** `^(1|4688)$`
- **Review priority:** Medium
- **Disposition:** Refine

**Current detection regex**

```regex
ntdsutil|NtdsAudit
```

**Current whitelist / ignore regex**

```regex
<none>
```

**Assessment:** `ntdsutil` is dual-use. Require IFM, snapshot or NTDS activation context; keep NtdsAudit visible as credential-access/review tooling.

**Proposed detection candidate**

```regex
\bntdsutil(?:\.exe)?\b.*(?:ifm|activate\s+instance\s+ntds|snapshot)|\bNtdsAudit(?:\.exe)?\b
```

**Whitelist and implementation recommendation:** Allowlist approved domain-controller maintenance commands and operators, not all `ntdsutil` execution.

### 11. `virtual_disk_mounted`

- **Name:** T1553.005-Subvert Trust Controls: Mark-of-the-Web Bypass
- **Source selector:** `VHDMP`
- **Event IDs:** `^(1|2|12|22|23)$`
- **Review priority:** Completed
- **Disposition:** Retired

**Previous detection regex**

```regex
C:\\Users\\.+
```

**Previous whitelist / ignore regex**

```regex
<none>
```

**Assessment:** Every VHD/VHDX mounted from a user path is labelled as MOTW bypass, but the event alone does not establish T1553.005.

**Proposed detection candidate**

```regex
C:\\Users\\[^\\]+\\.*\.(?:iso|vhd|vhdx)\b
```

**Implemented:** Removed the broad VHDMP row from `csv/Eventlogs.csv`. Normal user-profile virtual-disk activity does not establish Mark-of-the-Web bypass, so a Claude-specific whitelist is no longer required.

**Replacement recommendation:** Implement T1553.005 only as a correlated workflow using Internet-origin evidence, `Zone.Identifier` state, virtual-disk mounting and subsequent payload execution.

### 12. `win_powershell_web`

- **Name:** T1059.001-PowerShell Web Request
- **Source selector:** `powershell`
- **Event IDs:** `^(4104)$`
- **Review priority:** Medium
- **Disposition:** Split by confidence

**Current detection regex**

```regex
Invoke-WebRequest|iwr |wget |curl |Net.WebClient|Start-BitsTransfer
```

**Current whitelist / ignore regex**

```regex
Get-SystemDriveInfo|Function Get-Software|Windows Defender Advanced Threat Protection
```

**Assessment:** Aliases and web clients are common administration activity. Literal spaces miss punctuation and alternate syntax.

**Proposed detection candidate**

```regex
\b(?:Invoke-WebRequest|iwr|wget|curl|Start-BitsTransfer)\b|(?:New-Object\s+)?(?:System\.)?Net\.WebClient\b
```

**Whitelist and implementation recommendation:** Keep the existing product exclusions only if evidence-backed. High-confidence tier should require download-to-disk, execution, hidden window, user-writable destination or remote IP/domain context.

### 13. `win_powershell_suspicious_keywords`

- **Name:** T1059.001-Suspicious Powershell Commandlets
- **Source selector:** `powershell`
- **Event IDs:** `^(200|400|800|4100|4103|4104)$`
- **Review priority:** High
- **Disposition:** Split/deduplicate

**Current detection regex**

```regex
Invoke-Expression|-noP -sta -w 1 -enc |IEX |-W Hidden|-WindowStyle Hidden|-nop |127\.0\.0\.1|System\.Reflection\.AssemblyName|System\.Reflection\.Emit\.AssemblyBuilderAccess|System\.Runtime\.InteropServices\.MarshalAsAttribute|memorystream|SuspendThread|GzipStream
```

**Current whitelist / ignore regex**

```regex
\\\\windows\\\\sentinel\\\\|DisableUnusedSmb1.ps1|chocolatey|Windows Defender Advanced Threat Protection|Microsoft Intune Management Extension|AppData\\Local\\Temp\\SDIAG_|Posh-SSH\.(ps1|psm1)
```

**Assessment:** Mixes execution flags, loopback, reflection, compression and memory-loading primitives. Several terms duplicate dedicated rules and standalone `IEX` matching is weak.

**Proposed detection candidate**

```regex
(?:^|[\s;|])(?:IEX|Invoke-Expression)(?:\s|\()|-(?:nop|noP)\b|-W(?:indowStyle)?\s+Hidden\b|127\.0\.0\.1
```

**Whitelist and implementation recommendation:** Move reflection/memory terms to the memory-loader rule. Replace broad vendor exclusions with exact trusted paths or signed script identities.

### 14. `win_powershell_base64`

- **Name:** T1059.001-Use of Base64 Decode APIs
- **Source selector:** `powershell`
- **Event IDs:** `^(200|400|800|4100|4103|4104)$`
- **Review priority:** Completed
- **Disposition:** Implemented

**Current detection regex**

```regex
\bFromBase64String\s*\(
```

**Current whitelist / ignore regex**

```regex
struct LSA_ENUMERATION_INFORMATION|Windows Defender Advanced Threat Protection|AppData\\Local\\Temp\\SDIAG_
```

**Assessment:** The rule now detects the Base64 decode API only. Encoded-command switches are handled by the dedicated validated rule.

**Proposed detection candidate**

```regex
\bFromBase64String\s*\(
```

**Whitelist and implementation recommendation:** Existing path/product exclusions remain pending replay review; the obsolete `-Encoding UTF8` ignore was removed.

### 15. `win_powershell_mimikatz`

- **Name:** T1059.001-Mimikatz Execution via PowerShell
- **Source selector:** `powershell`
- **Event IDs:** `^(200|400|800|4100|4103|4104)$`
- **Review priority:** High
- **Disposition:** Split by confidence

**Current detection regex**

```regex
TOKEN_PRIVILE|SE_PRIVILEGE_ENABLED|mimikatz|lsass\.dmp|-dumpcr|SEKURLSA::Pth|kerberos::ptt|kerberos::golden
```

**Current whitelist / ignore regex**

```regex
\\\\windows\\\\sentinel\\\\|CIS_1.10.1_L1_Monitor.ps1|namespace PS_LSA|Windows Defender Advanced Threat Protection|AppData\\Local\\Temp\\SDIAG_
```

**Assessment:** `mimikatz`, `sekurlsa` and Kerberos module strings are strong. Generic token privilege structures are frequently present in legitimate source and security tooling.

**Proposed detection candidate**

```regex
\b(?:mimikatz|lsass\.dmp|sekurlsa::(?:logonpasswords|pth)|kerberos::(?:ptt|golden))\b
```

**Whitelist and implementation recommendation:** Move `TOKEN_PRIVILE` and `SE_PRIVILEGE_ENABLED` to a lower-confidence source-code rule. Scope Sentinel/CIS/Defender exclusions to exact trusted paths and versions.

### 16. `win_powershell_memoryloader`

- **Name:** T1059.001-Loading Powershell in Memory
- **Source selector:** `powershell`
- **Event IDs:** `^(200|400|800|4100|4103|4104)$`
- **Review priority:** Completed
- **Disposition:** Implemented

**Previous detection regex**

```regex
System\.Reflection\.AssemblyName|System\.Reflection\.Emit\.AssemblyBuilderAccess|System\.Runtime\.InteropServices\.MarshalAsAttribute|memorystream
```

**Current whitelist / ignore regex**

```regex
AppData\\Local\\Temp\\SDIAG_|Defender Advanced Threat Protection
```

**Assessment:** The previous single .NET type names matched generated modules and legitimate development activity. `MarshalAsAttribute` alone was especially noisy.

**Implemented detection regex**

```regex
(?:AssemblyBuilderAccess|Reflection\.Emit|MemoryStream)[\s\S]*(?:Assembly(?:\.Load|\]::Load)|CreateType|GetDelegateForFunctionPointer|VirtualAlloc)|(?:Assembly(?:\.Load|\]::Load)|CreateType|GetDelegateForFunctionPointer|VirtualAlloc)[\s\S]*(?:AssemblyBuilderAccess|Reflection\.Emit|MemoryStream)
```

**Implemented:** The rule now requires both a memory/reflection primitive and an execution or loading sink in either order. Standalone `MarshalAsAttribute` was removed.

**Remaining whitelist recommendation:** Keep only exact diagnostic/security product path exclusions after replay validation.

### 17. `win_powershell_cobaltstrike_loader`

- **Name:** T1059.001-Cobalt Strike Powershell Loader
- **Source selector:** `powershell`
- **Event IDs:** `^(200|400|800|4100|4103|4104)$`
- **Review priority:** Medium
- **Disposition:** Strengthen

**Current detection regex**

```regex
\$Doit|-bxor 35
```

**Current whitelist / ignore regex**

```regex
<none>
```

**Assessment:** `$Doit` and `-bxor 35` are fragile historical indicators and either string can occur independently.

**Proposed detection candidate**

```regex
(?s)(?:\$Doit.*-bxor\s+35|-bxor\s+35.*\$Doit)
```

**Whitelist and implementation recommendation:** No default whitelist. Supplement with current loader behaviours, decoded content, named pipes, network and process telemetry instead of relying on this signature alone.

### 18. `win_powershell_malicious_cmdlets`

- **Name:** T1059.001-Malicious Powershell Commandlets
- **Source selector:** `powershell`
- **Event IDs:** `^(200|400|800|4100|4103|4104)$`
- **Review priority:** Medium
- **Disposition:** Retain/refine

**Current detection regex**

```regex
Add-Exfiltration|Add-Persistence|Add-RegBackdoor|Add-ScrnSaveBackdoor|Bloodhound|Check-VM|Do-Exfiltration|Enabled-DuplicateToken|Exploit-Jboss|Find-Fruit|Find-TrustedDocuments|Get-ApplicationHost|Get-ChromeDump|Get-ClipboardContents|Get-FoxDump|Get-GPPPassword|Get-IndexedItem|Get-Keystrokes|Get-LSASecret|Get-PassHashes|Get-RegAlwaysInstallElevated|Get-RegAutoLogon|Get-RickAstley|Get-Screenshot|Get-SecurityPackages|Get-ServiceFilePermission|Get-ServicePermission|Get-ServiceUnquoted|Get-SiteListPassword|Get-System|Get-TimedScreenshot|Get-UnattendedInstallFile|Get-Unconstrained|Get-VaultCredential|Get-VulnAutoRun|Get-VulnSchTask|Gupt-Backdoor|HTTP-Login|Install-ServiceBinary|Install-SSP|Invoke-ACLScanner|Invoke-ADSBackdoor|Invoke-AllChecks|Invoke-ARPScan|Invoke-AzureHound|Invoke-BackdoorLNK|Invoke-BypassUAC|Invoke-CredentialInjection|Invoke-DCSync|Invoke-DllInjection|Invoke-DowngradeAccount|Invoke-EgressCheck|Invoke-Inveigh|Invoke-InveighRelay|Invoke-Kirby|Invoke-KrbRelayUp|Invoke-Mimikatz|Invoke-Mimikittenz|Invoke-Mongoose|Invoke-Monkey365|Invoke-NETMongoose|Invoke-NetRipper|Invoke-NinjaCopy|Invoke-NTDS|Invoke-Pandemonium|Invoke-Paranoia|Invoke-PortScan|Invoke-PoshRatHttp|Invoke-PostExfil|Invoke-PowerDump|Invoke-PowerShellTCP|Invoke-PowerShellWMI|Invoke-PrintNightmare|Invoke-PsExec|Invoke-PSInject|Invoke-PsUaCme|Invoke-ReflectivePEInjection|Invoke-ReverseDNSLookup|Invoke-Rubeus|Invoke-RunAs|Invoke-SecretsDump|Invoke-ServiceAbuse|Invoke-SessionGopher|Invoke-SessionHunter|Invoke-SharpRDP|Invoke-Shellcode|Invoke-SMBScanner|Invoke-SSHCommand|Invoke-Tater|Invoke-ThunderStruck|Invoke-TokenManipulation|Invoke-UserHunter|Invoke-VoiceTroll|Invoke-WinEnum|Invoke-WmiCommand|Invoke-WScriptBypassUAC|Kerberoast|MailRaider|New-HoneyHash|Out-Minidump|Port-Scan|PowerBreach|PowerUp|PowerView|Remove-Update|Set-MacAttribute|Set-Wallpaper|Sharphound|Show-TargetScreen|Start-CaptureServer|Start-Dnscat|VolumeShadowCopyTools
```

**Current whitelist / ignore regex**

```regex
\\\\windows\\\\sentinel\\\\|Get-SystemDriveInfo|Posh-SSH\.(ps1|psm1)|Microsoft System Center
```

**Assessment:** The explicit offensive-function list is valuable, but 4104 also records module/function definitions, not only execution. This list overlaps `win_powershell_suspicious_cmdlet`, but the rules remain separate.

**Proposed detection candidate:** No direct one-line replacement.

**Whitelist and implementation recommendation:** Keep as “offensive PowerShell content present,” add token boundaries and distinguish function definitions from invocation where possible. Narrow all product ignores to exact paths.

### 19. `win_powershell_tamper_with_windows_defender`

**T1562.001-PowerShell Defender disable or path exclusion request**

Source `powershell` · Event IDs `^(200|400|800|4100|4103|4104)$` · Implemented

```regex
(?:^|[(\s\\/"'=:;&|{]|\\[tnr])(?:(?:Set-MpPreference|(?:&|\\u0026)(?:[ \t]|\\t|`(?:\r?\n|(?:\\r)?\\n))*(?:\\?"Set-MpPreference\\?"|'Set-MpPreference'))(?:(?:[ \t]|\\t|`(?:\r?\n|(?:\\r)?\\n))+(?:[^\s#;|&\\"'\x60]+|(?:-\w+:)?(?:@\([ \t]*)?(?:\\?"[^"\r\n]*\\?"|'[^'\r\n]*')(?:[ \t]*,[ \t]*(?:\\?"[^"\r\n]*\\?"|'[^'\r\n]*'))*\)?|(?:[a-z]:|\.{1,2}|\$(?:\{env:\w+\}|env:\w+))?\\[^\s#;|&"'\x60]*))*(?:[ \t]|\\t|`(?:\r?\n|(?:\\r)?\\n))+-Disable(?:RealtimeMonitoring|BehaviorMonitoring|ScriptScanning|BlockAtFirstSeen)(?:(?:[ \t]|\\t|`(?:\r?\n|(?:\\r)?\\n))+|:(?:[ \t]|\\t|`(?:\r?\n|(?:\\r)?\\n))*)(?:(?:\$?true|\$\{true\}|1)|\((?:\s|\\[trn])*(?:\[(?:bool|System\.Boolean)\](?:\s|\\[trn])*)?(?:\$?true|\$\{true\}|1)(?:\s|\\[trn])*\))(?:$|[\s;"'&|)}]|\\["tnr])|(?:(?:Set|Add)-MpPreference|(?:&|\\u0026)(?:[ \t]|\\t|`(?:\r?\n|(?:\\r)?\\n))*(?:\\?"(?:Set|Add)-MpPreference\\?"|'(?:Set|Add)-MpPreference'))(?:(?:[ \t]|\\t|`(?:\r?\n|(?:\\r)?\\n))+(?:[^\s#;|&\\"'\x60]+|(?:-\w+:)?(?:@\([ \t]*)?(?:\\?"[^"\r\n]*\\?"|'[^'\r\n]*')(?:[ \t]*,[ \t]*(?:\\?"[^"\r\n]*\\?"|'[^'\r\n]*'))*\)?|(?:[a-z]:|\.{1,2}|\$(?:\{env:\w+\}|env:\w+))?\\[^\s#;|&"'\x60]*))*(?:[ \t]|\\t|`(?:\r?\n|(?:\\r)?\\n))+-ExclusionPath(?:(?:[ \t]|\\t|`(?:\r?\n|(?:\\r)?\\n))+|:(?:[ \t]|\\t|`(?:\r?\n|(?:\\r)?\\n))*)(?:@?\((?:\s|\\[trn])*(?:(?:\$(?:null|\{null\})|\\?"[ \t]*\\?"|'[ \t]*')(?:\s|\\[trn])*,(?:\s|\\[trn])*)*)?(?:\\?"[ \t]*(?:[^\s"$\\]|\\[^\s"tnr]|\\[tnr][^\s"\\]|\$(?:(?:(?:\w{1,3}|\w{5,}|[^\Wn]\w{3}|n[^\Wu]\w\w|nu[^\Wl]\w|nul[^\Wl])\b|\{(?:\w{1,3}|\w{5,}|[^\Wn]\w{3}|n[^\Wu]\w\w|nu[^\Wl]\w|nul[^\Wl])\b(?::[\w:]+)?\})|\((?:[^\s)$]|\$(?:(?:\w{1,3}|\w{5,}|[^\Wn]\w{3}|n[^\Wu]\w\w|nu[^\Wl]\w|nul[^\Wl])\b|\{(?:\w{1,3}|\w{5,}|[^\Wn]\w{3}|n[^\Wu]\w\w|nu[^\Wl]\w|nul[^\Wl])\b(?::[\w:]+)?\}))[^)\r\n]*\)))[^"\r\n]*"|'[ \t]*(?:[^\s'\\]|\\[^\s'tnr]|\\[tnr][^\s'\\])[^'\r\n]*'|\$(?:(?:(?:\w{1,3}|\w{5,}|[^\Wn]\w{3}|n[^\Wu]\w\w|nu[^\Wl]\w|nul[^\Wl])\b|\{(?:\w{1,3}|\w{5,}|[^\Wn]\w{3}|n[^\Wu]\w\w|nu[^\Wl]\w|nul[^\Wl])\b(?::[\w:]+)?\})|\((?:[^\s)$]|\$(?:(?:\w{1,3}|\w{5,}|[^\Wn]\w{3}|n[^\Wu]\w\w|nu[^\Wl]\w|nul[^\Wl])\b|\{(?:\w{1,3}|\w{5,}|[^\Wn]\w{3}|n[^\Wu]\w\w|nu[^\Wl]\w|nul[^\Wl])\b(?::[\w:]+)?\}))[^)\r\n]*\))|[^\s;|&#"'(){}$@\\\x60>0-6*-]|[0-6*](?:$|[^>\\]|\\(?:[^\s"';|&#tnru]|[tnr]\w|u[a-z_]))|\\(?:[^\s"';|&#tnru]|[tnr]\w|u[a-z_])|@[^\s(;|&#])[^\s;|&#"')}]*)|ParameterBinding\(Set-MpPreference\):\s*name=\\?"Disable(?:RealtimeMonitoring|BehaviorMonitoring|ScriptScanning|BlockAtFirstSeen)\\?";\s*value=\\?"(?:\$?true|1)\\?"
```

A disable request requires an affirmative parameter value. The rule accepts command text and explicit Set-MpPreference parameter bindings. Check the policy source and account before assigning intent.

| Part of the expression | What it checks |
| --- | --- |
| Invocation | A bare cmdlet or a quoted cmdlet after the call operator. EVTX can serialize the ampersand as `\u0026`. Earlier arguments can include drive, UNC, root-relative, relative and environment-variable paths. A quoted list or array before the monitored option stays in the same command. |
| Disable value | The accepted affirmative forms include `$true`, `${true}`, `true` and `1`. Parentheses allow whitespace and line breaks around a literal and after a `[bool]` or `[System.Boolean]` cast. Outside parentheses a new statement cannot supply the missing value. |
| Path exclusion | A set or add operation must supply a path. A quoted path can include spaces. Parentheses and arrays allow a line break before the path. A closing event field quote, empty string, null or empty array, redirection, next switch or later statement cannot supply that path. |
| Variable name | The alternatives for lengths 1–3, 5 or more, and four-character names exclude the automatic null variable without a lookahead. A variable name alone cannot establish its runtime value. |

For arrays the matcher can skip leading empty strings and nulls followed by
commas. This retains a later real path while excluding lists containing only
empty values. The redirection check distinguishes a stream number followed
by `>` from a filename beginning with a digit. EVTX can render `>` as
`\u003e`.

A backtick immediately before LF or CRLF continues the same statement.
The rule accepts the continuation before a parameter or value. The raw
history and autosave rules see only text in the current history record
or file. PSReadLine does not join separate history rows.

For possible path arguments the final EVTX check decodes statement breaks
and ampersands in structured fields while keeping literal backslash pairs.
The rendered message is already text. This distinguishes a root-relative
folder such as `\notes` from a newline followed by another statement.
The outer event filter still searches the original formatted fields.
An empty interpolated null value is excluded. Single-quoted text remains
literal. The original event fields are preserved for review.

### 20. `win_proxy_hunter`

- **Name:** T1090-Proxy
- **Source selector:** `{Powershell,Security,Sysmon}`
- **Event IDs:** `^(1|200|400|403|600|800|4100|4103|4104|4688|4697|4698|4702)$`
- **Review priority:** Critical
- **Disposition:** Rebuild

**Current detection regex**

```regex
\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d{1,5}:\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\:\d{1,5} :\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\:\d{1,5}:socks
```

**Current whitelist / ignore regex**

```regex
<none>
```

**Assessment:** The ATT&CK mapping is now T1090. The current regex still only detects unusual chained `IP:port:IP` strings, and the mixed eventlog selector complicates collection.

**Proposed detection candidate**

```regex
\b(?:socks[45]?|https?)://[^\s]+|\b(?:-Proxy|-ProxyServer)\s+\S+|\b(?:chisel|ligolo|gost|frpc|ssh)\b.*\b(?:socks|proxy|-[DR])\b
```

**Implemented mapping:** Changed the detection name and EVTX notebook filter to `T1090-Proxy`.

**Implemented event IDs:** The rule now reads only events that record a command: process creation (Sysmon 1, Security 4688), PowerShell (200, 400, 403, 600, 800, 4100, 4103, 4104), service installation (4697) and scheduled tasks (4698, 4702). Checking every event of the three logs, as before, took 38% of the run time on a set of sample logs.

**Remaining implementation recommendation:** Split PowerShell, Security and Sysmon source rows so event IDs and context can be tuned independently, then expand detection to explicit proxy syntax and known tunnelling tools.

### 21. `win_powershell_tcpsocket`

- **Name:** C2-Powershell Socket Connection
- **Source selector:** `powershell`
- **Event IDs:** `^(4103|4104)$`
- **Review priority:** Completed
- **Disposition:** Implemented

**Current detection regex**

```regex
Net\.Sockets\.TCPClient
```

**Current whitelist / ignore regex**

```regex
\\ProgramData\\Microsoft\\Windows Defender Advanced Threat Protection\\Downloads\\PSScript_.+\.ps1
```

**Assessment:** The malformed ID was corrected. The current TcpClient content expression remains intentionally unchanged in this batch.

**Proposed detection candidate**

```regex
(?:System\.)?Net\.Sockets\.TcpClient\s*\(|New-Object\s+(?:System\.)?Net\.Sockets\.TcpClient\b
```

**Whitelist and implementation recommendation:** Narrow the Defender exclusion to an exact trusted path plus expected signer/version; enrich with remote endpoint and subsequent stream activity in a later change.

### 22. `win_powershell_dns`

- **Name:** Powershell potential DNS disruption
- **Source selector:** `powershell`
- **Event IDs:** `^(4103|4104)$`
- **Review priority:** High
- **Disposition:** Split behaviours

**Current detection regex**

```regex
Add-DnsClientNrptRule|New-NetRoute|drivers\\etc\\hosts
```

**Current whitelist / ignore regex**

```regex
Microsoft\.PowerShell\.Cmdletization\.MethodParameter
```

**Assessment:** `Add-DnsClientNrptRule`, `New-NetRoute` and hosts-file modification are different behaviours. `New-NetRoute` is not DNS disruption.

**Proposed detection candidate:** No direct one-line replacement.

**Whitelist and implementation recommendation:** Create separate NRPT, route-change and hosts-file-write rules. For hosts, require a write primitive plus `drivers\etc\hosts`. Keep generated Cmdletization definitions in a narrowly scoped low-confidence exclusion.

### 23. `win_powershell_downgrade`

**PowerShell version 2 requested**

Source `powershell` · Event IDs `^(4103|4104)$` · Implemented

```regex
(?:^|[(\s\\/"'=:;&|{]|\\[tnr])powershell(?:\.exe)?(?:\\?["'])?(?:(?:[ \t]|\\t|`(?:\r?\n|(?:\\r)?\\n))+-(?:NoP(?:r|ro|rof|rofi|rofil|rofile)?|NoL(?:o|og|ogo)?|NonI(?:n|nt|nte|nter|ntera|nterac|nteract|nteracti|nteractiv|nteractive)?|NoE(?:x|xi|xit)?|Sta|Mta|(?:Ex(?:e|ec|ecu|ecut|ecuti|ecutio|ecution|ecutionP|ecutionPo|ecutionPol|ecutionPoli|ecutionPolic|ecutionPolicy)?|EP|W(?:i|in|ind|indo|indow|indowS|indowSt|indowSty|indowStyl|indowStyle)?|InputFormat|OutputFormat)(?:[ \t]|\\t|`(?:\r?\n|(?:\\r)?\\n))+(?:[a-z]+|\\?"[a-z]+\\?"|'[a-z]+')|(?:Inp(?:u|ut|utF|utFo|utFor|utForm|utForma)?|IF|O(?:u|ut|utp|utpu|utput|utputF|utputFo|utputFor|utputForm|utputForma)?|OF)(?:[ \t]|\\t|`(?:\r?\n|(?:\\r)?\\n))+(?:(?:Text|XML)|\\?"(?:Text|XML)\\?"|'(?:Text|XML)')))*(?:[ \t]|\\t|`(?:\r?\n|(?:\\r)?\\n))+-(?:v|ve|ver|vers|versi|versio|version)(?:[ \t]|\\t|`(?:\r?\n|(?:\\r)?\\n))+(?:\\?["'])?2(?:\.0)?(?:$|[\s;"'&|)}]|\\["tnr])
```

Require the PowerShell executable and a version switch requesting exactly 2 or 2.0.
A backtick immediately before LF or CRLF can continue the command before
the version switch or its value. An ordinary line break ends the command.

The rule allows common host options with quoted or unquoted values before the switch. It accepts prefixes of NoProfile, NoLogo and NonInteractive starting at NoP, NoL and NonI respectively. The NoExit, WindowStyle and ExecutionPolicy options also accept prefixes starting at NoE, W and Ex. The last two require a value. For input and output formats, the rule also accepts prefixes starting at `-Inp` and `-O` and the aliases `-IF` and `-OF`. Abbreviated options require a [Text or XML format value](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1).

The [PowerShell host parser](https://github.com/PowerShell/PowerShell/blob/master/src/Microsoft.PowerShell.ConsoleHost/host/msh/CommandLineParameterParser.cs) provides a reference for these spellings. The replay tests text recognition only. It stops at `-Command` and `-File` to avoid interpreting arguments to another program or script as engine options. Confirm the engine version independently. The existing Azure AD Sync exception still suppresses matches anywhere in the event. A scoped local exception would narrow that blind spot.

### 24. `win_powershell_suspicious_cmdlet`

- **Name:** Powershell Suspicious CommandLet - IN DEVELOPMENT
- **Source selector:** `powershell`
- **Event IDs:** `^(4103|4104)$`
- **Review priority:** High
- **Disposition:** Broad terms removed

**Current detection regex**

```regex
Add-Exfiltration|Add-Persistence|Add-RegBackdoor|Add-ScrnSaveBackdoor|AmsiBypass|CachedRDPConnection|Check-VM|copy-vss|CreateShortcut|Do-Exfiltration|Enabled-DuplicateToken|EXEonRemote|Exploit-Jboss|Find-Fruit|Find-GPOLocation|Find-TrustedDocuments|Get-ApplicationHost|Get-ChromeDump|Get-ClipboardContents|Get-FoxDump|Get-GPPPassword|Get-IndexedItem|Get-Keystrokes|Get-PassHash|Get-RegAlwaysInstallElevated|Get-RegAutoLogon|Get-RickAstley|Get-Screenshot|Get-SecurityPackages|Get-ServiceFilePermission|Get-ServicePermission|Get-ServiceUnquoted|Get-SiteListPassword|Get-System|Get-TimedScreenshot|Get-UnattendedInstallFile|Get-Unconstrained|Get-VaultCredential|Get-VulnAutoRun|Get-VulnSchTask|Gupt-Backdoor|HTTP-Login|Install-ServiceBinary|Install-SSP|Invoke-ACLScanner|Invoke-ADSBackdoor|Invoke-AllChecks|Invoke-ARPScan|Invoke-BackdoorLNK|Invoke-BypassUAC|Invoke-CredentialInjection|Invoke-DCSync|Invoke-DllInjection|Invoke-DowngradeAccount|Invoke-EgressCheck|Invoke-Inveigh|Invoke-InveighRelay|Invoke-Mimikittenz|Invoke-NetRipper|Invoke-NinjaCopy|Invoke-Paranoia|Invoke-PortScan|Invoke-PoshRat|Invoke-PostExfil|Invoke-PowerDump|Invoke-PowerShellTCP|Invoke-PsExec|Invoke-PSInject|Invoke-PsUaCme|Invoke-ReflectivePEInjection|Invoke-ReverseDNSLookup|Invoke-RunAs|Invoke-Service|Invoke-Shellcode|Invoke-SMBScanner|Invoke-SSHCommand|Invoke-Tater|Invoke-ThunderStruck|Invoke-Token|Invoke-UserHunter|Invoke-VoiceTroll|Invoke-WinEnum|Invoke-WScriptBypassUAC|LSASecret|MailRaider|netfirewall|NetworkRelay|New-HoneyHash|nishang|Out-Minidump|out-shortcut|Port-Scan|PowerBreach|PowerShellIcmp|PowerShelludp|PowerUp|PowerView|Remove-Update|Set-MacAttribute|Set-Wallpaper|Show-TargetScreen|Start-CaptureServer|Uninstall-Windows|VolumeShadowCopyTools|invoke-\S+hunter|get-\S+(credent|password)|Kerberos.*(policy|ticket)|Verb\s+Runas|Invoke-Interceptor|invoke-dll|invoke-mass
```

**Current whitelist / ignore regex**

```regex
\\\\windows\\\\sentinel\\\\|Microsoft Azure AD Sync|Lenovo.ThinkPad
```

**Assessment:** The explicit offensive functions remain. The broad alternatives `get-net\S+`, `(Computer|User)Property`, `Install-Service`, `remoteps` and `NEEEEWWW` have been removed.

**Implemented:** Removed only the five requested broad alternatives. The rule was not merged with `win_powershell_malicious_cmdlets`; specific entries such as `Install-ServiceBinary` remain.

**Remaining recommendation:** Add token boundaries and distinguish function definitions from invocation where practical. Retain the two offensive-cmdlet rules separately.

### 25. `win_powershell_suspicious_keywords2`

- **Name:** Suspicious Powershell Keywords2 - IN DEVELOPMENT
- **Source selector:** `powershell`
- **Event IDs:** `^(4103|4104)$`
- **Review priority:** Critical
- **Disposition:** Split/reduce

**Current detection regex**

```regex
AssemblyBuilderAccess|backdoor|BackupPrivilege|beacon|bitstransfer|brute.?force|cnvert|comsvcs|Exfiltration|exploit|hijack|injection|LastLoggedOn|localadmin|lsass\.exe|metasp|mimik|ngrok|Port.?Scan|Rc4ByteStream|Reflection\.Assembly|shell\.application|shellcode
```

**Current whitelist / ignore regex**

```regex
\\\\windows\\\\sentinel\\\\|Microsoft Azure AD Sync|# Remote Desktop Management Localization File|Microsoft System Center 2025|New-remoteConnectorCertificate.ps1
```

The targeted Defender rule handles real-time monitoring changes. The generic keyword list no longer alerts on a bare parameter name.

**Assessment:** Generic words such as `injection`, `localadmin`, `hijack`, `exploit`, `beacon` and `backdoor` frequently occur in documentation, modules and security products.

**Proposed detection candidate:** No direct one-line replacement.

**Whitelist and implementation recommendation:** Split strong operational indicators (`comsvcs`, `lsass.exe`, `ngrok`) from weak vocabulary. Narrow Defender generated-module suppression to the `MSFT_MpPreference` class definition; never globally suppress operational `Set-MpPreference` commands.

### 26. `win_powershell_encoded_command`

- **Name:** T1059.001-Powershell encoded command
- **Source selector:** `powershell`
- **Event IDs:** `^(4103|4104)$`
- **Review priority:** Completed
- **Disposition:** Implemented

**Current detection regex**

```regex
(?:^|\s)-(?:e|en|enc|enco|encod|encode|encodedcommand)\s+['"]?[A-Za-z0-9+\/]{16,}={0,2}['"]?(?:\s|$)
```

**Current whitelist / ignore regex**

```regex
<none>
```

**Assessment:** The rule now requires a supported encoded-command abbreviation followed by a plausible Base64 payload, preventing `-End` and `-Encoding` false matches.

**Proposed detection candidate**

```regex
(?:^|\s)-(?:e|en|enc|enco|encod|encode|encodedcommand)\s+['"]?[A-Za-z0-9+/]{16,}={0,2}['"]?(?:\s|$)
```

**Whitelist and implementation recommendation:** Keep exact approved payload hashes as local classifications, not global exclusions.

### 27. `win_powershell_hyperv`

- **Name:** T1564.006 Hide Artifacts: Run Virtual Instance
- **Source selector:** `powershell`
- **Event IDs:** `^(200|400|800|4100|4103|4104)$`
- **Review priority:** High
- **Disposition:** Rename/contextualize

**Current detection regex**

```regex
FeatureName:(microsoft-hyper-v|microsoft-hyper-v-Management-clients)|Start-VM|import-vm
```

**Current whitelist / ignore regex**

```regex
<none>
```

**Assessment:** `Start-VM` and `Import-VM` are normal Hyper-V administration and do not establish hidden execution. Current mapping overstates confidence.

**Proposed detection candidate:** No direct one-line replacement.

**Whitelist and implementation recommendation:** Rename to Hyper-V administration activity and assign low confidence, or require suspicious VM/image paths, unexpected user, remote origin, newly imported VM, and follow-on network/process activity.

### 28. `win_defender_detection`

- **Name:** Microsoft Defender malware detection
- **Source selector:** `defender`
- **Event IDs:** `^(1116|1117|1118|1119)$`
- **Review priority:** Completed
- **Disposition:** Implemented

**Current detection regex**

```regex
"Threat Name":"[^"]*"
```

**Current whitelist / ignore regex**

```regex
<none>
```

**Assessment:** Defender found malware or unwanted software (1116), took an action (1117), or could not take one (1118 and 1119). `Detection.HitString` holds the threat name, so results can be counted by threat across hosts. One detection normally returns two rows, 1116 and 1117. Check the action in the 1117 event, because it can also record that the threat was [allowed](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus).

**Whitelist and implementation recommendation:** No global whitelist. Expect unwanted software, test files and approved administration tools. Suppress by threat name, path and host after review.

## Current PSReadLine rule set

The generated artifact currently embeds the following 16 rows:

- `win_powershell_web`
- `win_powershell_suspicious_keywords`
- `win_powershell_base64`
- `win_powershell_mimikatz`
- `win_powershell_memoryloader`
- `win_powershell_cobaltstrike_loader`
- `win_powershell_malicious_cmdlets`
- `win_powershell_tamper_with_windows_defender`
- `win_proxy_hunter`
- `win_powershell_tcpsocket`
- `win_powershell_dns`
- `win_powershell_downgrade`
- `win_powershell_suspicious_cmdlet`
- `win_powershell_suspicious_keywords2`
- `win_powershell_encoded_command`
- `win_powershell_hyperv`

## Proposed whitelist model

1. Keep the repository CSV focused on globally safe exclusions only.
2. Put customer/site-specific exceptions in a separate overlay CSV keyed by rule ID.
3. Prefer exact path + signer/hash + parent process + account constraints over product-name substrings.
4. Record owner, justification, evidence, scope and expiry for every local whitelist.
5. Replay both malicious positive fixtures and known-benign negative fixtures before accepting an ignore.
6. Report suppressed-hit counts so a whitelist cannot silently eliminate a rule.

## Remaining recommended implementation order

1. Add token boundaries and invocation context to the two retained offensive-cmdlet rules.
2. Split generic PowerShell keyword rules into strong operational indicators and low-confidence vocabulary.
3. Reclassify the Hyper-V rule; the broad SysWOW64 and VHDMP/MOTW rules are retired.
4. Replace product-name whitelists with scoped local overlays and add suppression metrics.

## Regression checks

Run the following commands from the repository root. Set VELOCIRAPTOR_BIN to a local executable for native replay.

```sh
(cd scripts && python evtx.py && python iseautosave.py && python psreadline.py)
python -m unittest discover -s tests -p test_eventlogs.py -v
```

The tests compare each generated table with the CSV. Native replay uses synthetic raw text and EVTX-style formatted event fields. It checks the matched rule IDs across applicable rules. Windows log acquisition and field coverage require separate validation.

## Validation requirements

- Parse all CSV rows and compile `eventid`, `rule` and `ignore` expressions with RE2-compatible syntax.
- Generate EVTX and PSReadLine artifacts from source and verify them with the bundled Velociraptor binary.
- Assert PSReadLine contains only explicitly designated PSReadLine-compatible rows.
- Add positive and negative fixtures for every changed regex.
- Replay against IR1502 and compare hit count, host count, suppression count and retained confirmed-interesting samples.
- Manually inspect a bounded sample of every new whitelist before promotion.
