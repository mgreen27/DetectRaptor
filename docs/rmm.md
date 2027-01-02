# Investigate remote monitoring and management tools

[Operator guides](README.md) · [RMM collection setup](README.md#rmm-collection-example)

Start with **Applications, LolRMM and MFT** on the same Windows host.
The first two can identify an installed product. MFT can find an unpacked
or portable copy. To establish use, look for a running process or historical
activity. To establish authorization, compare the deployment with the
approved product, location, operator and support window.

## Read each source

| Result source | What to inspect | What it can establish |
| --- | --- | --- |
| [Applications](../vql/Applications.yaml) | `Category`, `KeyName`, `DisplayName`, `Publisher`, `KeyPath`, `InstallLocation` | A software record matched the curated [application list](../csv/InstalledSoftware.csv). |
| [LolRMM](../vql/LolRMM.yaml) | `Name`, `Event.DisplayName`, `Event.InstallLocation` | A display name or installation path matched the product feed. |
| LolRMM/Processes | `Event.Pid`, `Event.ProcessName`, `Event.Exe`, `Event.CommandLine`, `Event.Authenticode` | A matching process was present during collection. |
| LolRMM/ResolvedDomains | `Event.DNSName`, `Event.Record`, `DNSSpecificity` | A matching entry was in the DNS cache. |
| [MFT](mft.md) | `OSPath`, `InUse`, `RuleID`, `LocationContext`, `RMMDisposition` | An NTFS entry matched a rule. Review copies in user and temporary directories. |

Use `DetectRaptor.Windows.Detection.LolRMM` for all three LolRMM sources.
`Name` is the **feed product**. The `Event` fields contain the **observed
values**. Check the collection logs for a failed `DetectRaptorLolRMM` tool
fetch if all three sources are empty. The query also handles the older
Controlio range in cached feed data.

### Check the Applications notebook filter

The Applications **Detection Filter** notebook selects the RMM and
Remote Access categories. It includes `RMM - AnyDesk`, `Remote Access - VNC`
and the older labels `RMM _ Guacamole` and `RMM. - MSP360`. It ignores
unrelated categories that mention "Remote" only in a product name.

If a saved notebook still filters on `Category =~ "Remote"`, replace its
`WHERE` line or load the updated suggestion.

```vql
WHERE Category =~ "^(RMM[.]?|Remote Access)($| [-_] )"
```

This filters existing Applications results. It does not search the other
LolRMM sources.

## Count the evidence

Consider a synthetic endpoint with one AnyDesk software record under
`C:\Program Files\AnyDesk` and an additional `AnyDesk.exe` in a user's
temporary directory.

| Returned row | Interpretation |
| --- | --- |
| Applications reports `RMM - AnyDesk` | A curated pattern matched the software record. |
| LolRMM reports `Name=AnyDesk` for the same display name and location | Both artifacts read `Windows.Sys.Programs`. Count the underlying registration once. |
| MFT reports `DR-MFT-RMM-012` and `DR-MFT-SLOC-007` on `C:\Users\analyst\AppData\Local\Temp\AnyDesk.exe` | Two rules describe one additional path. Keep both reasons for review. |

The [MFT replay](../tests/fixtures/mft_replay.csv) calls this path `MFT-017`.
These four rows support one registered product and a second path worth
reviewing. The file could be an installer, a portable copy or a different
binary using that name. Check the active process path, file hash, signer
and timestamps. Confirm a remote session separately from product logs
or connection records.

A quiet Applications result can coexist with a LolRMM hit. Applications
checks `KeyName` and `DisplayName` and returns the first matching rule.
LolRMM also checks installation paths and uses a different data source for
its product list. A renamed or stopped portable tool may leave none of the
expected application or process indicators.

## Resolve ambiguous matches

- **Shared services.** In the [DNS replay](../tests/test_lolrmm.py),
  `mail.zoho.com.` and `assist.zoho.com` both return Zoho Assist. The first
  is `Low` specificity and the second `Standard`. Shared GitHub services can
  match several products. Use **DNS resolver RMM summary** and check the
  underlying names before attributing any installation. DNS matching
  respects label boundaries and accepts a trailing dot.
- **Generic executables.** `C:\Program Files\Zoho Assist\Connect.exe`
  qualifies for Zoho Assist. `C:\Program Files\SampleSuite\Connect.exe`
  does not. Check the whole path and signer.
- **Shared folders.** A Yandex, ManageEngine or TightVNC parent folder can
  serve several products. Look for a product-specific subdirectory or a
  matching display name. Product labels use literal terms. Reviewed aliases
  such as `NinjaRMMAgent` accept an optional version.

## Separate local approval from tagging

On MFT, Amcache and Execution, set both `ApprovedRMMNameRegex` and
`ApprovedRMMPathRegex` to match a locally approved detection name and path.
The name filter uses `DetectionName`, for example `^RMM - AnyDesk$`.
The path filter uses `OSPath` or Amcache `EntryPath`. Restrict it to
the actual approved location. Both patterns default to `^$`.

A matching RMM row stays visible with `RMMDisposition=Approved`.
Unmatched RMM rows show `Review`. Check **RMM location summary** and
**RMM portable or unusual paths** in MFT. [Whitelist suppression](mft.md#audit-suppression)
is a separate control.

In LolRMM, **Add Tags and stack all results** defaults to `DoIt=False`.
Keep it in preview during triage. Enabling it writes `RMM:<Name>` client
labels. Standard DNS alone can qualify for a label. Low and unclassified
DNS rows cannot. The notebook also filters specific Rapid7 evidence.
Use the original result sources when reviewing all hits.

## Follow up

Add [Amcache](mft.md#compare-mft-and-amcache) to compare paths and
[Prefetch and BAM](execution.md) to see when a tool ran. Use
[EVTX](evtx.md) to look for recorded process or service activity and
[browser history and download records](browser-activity.md) to investigate
how a file arrived. Check the release's [feed health](weekly-feeds.md#feed-health)
when comparing results collected at different times.
