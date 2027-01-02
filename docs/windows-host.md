# Windows software, DLLs and named pipes

[Operator guides](README.md)

Use these client artifacts to investigate a host or compare it with systems
that perform the same role. The [hunt cost](start-hunts.md) controls which
artifacts appear in the default preview.

| Question | Artifact | Cost |
| --- | --- | --- |
| Which registered applications match an indicator? | [Applications](../vql/Applications.yaml) | `standard` |
| Does an executable have an unexpected name? | [BinaryRename](../vql/BinaryRename.yaml) | `expensive` |
| Does a process have an unusual Windows directory? | [HijackLibsEnv](../vql/HijackLibsEnv.yaml) | `standard` |
| Is a known DLL name in an unexpected directory? | [HijackLibsMFT](../vql/HijackLibsMFT.yaml) | `expensive` |
| Which processes have used a matching pipe? | [NamedPipes](../vql/NamedPipes.yaml) | `extended` |
| Which DLLs are registered as network providers? | [NetworkProvider](../vql/NetworkProvider.yaml) | `standard` |

## Installed software

`Applications` checks `KeyName` and `DisplayName` from `Windows.Sys.Programs`
against the `IOCs` table. Each program record returns the first matching
rule. Review `Category`, `Regex` and `Comment` to explain the match.

1. Use **Detection summary** to compare display names across clients.
   Multiple registry entries can contribute to the same count.
2. Check `Publisher`, `DisplayVersion`, `InstallLocation`, `InstallSource`
   and `KeyPath` on the affected host. Compare with approved deployments.
3. Treat `KeyLastWriteTimestamp` as a registry modification time. Check
   `InstallDate` separately. Establish use from process or event evidence.

For remote support software, [collect Applications with LolRMM and MFT](README.md#rmm-collection-example).
Use the registry path to check whether two product hits describe the same
registration.

For example, a 7-Zip match identifies an archive utility. Its presence alone
cannot establish that anyone created or transferred an archive.

## Renamed executables

`BinaryRename` defaults to `TargetGlob=/**/*.exe`. Narrow the glob to the
directory under investigation before expanding to a fleet. The scan skips
directories and links.

Compare `Name` and `OSPath` with `VersionInformation.OriginalFilename` and
`VersionInformation.InternalName`. The query compares the embedded names
against `VersionInfoTable` and reports a file whose basename is not a usual
name of that tool. `7z.exe` renamed to `net.exe` is reported even though
`net.exe` is another listed name. A tool with several usual names has one row
for each of them. `ANY` reports the tool under every name. A separate check
covers selected System32 accessibility and display utilities.

For a file called `helper.exe` with original filename `7z.exe`, compare
`Hash`, `Size` and the parent directory with the expected software package.
Applications can legitimately bundle utilities under different names.
Look for process telemetry before claiming the file ran.

## DLL loading

### Check the process environment

`HijackLibsEnv` passes `TargetEnv` and `ExpectedEnv` to
`Windows.Detection.EnvironmentVariables`. By default it returns nonempty
values of `SystemRoot` or `windir` outside `C:\Windows`. Check where Windows
is actually installed on that host. Use `Windows.System.DLLs` to inspect
the affected process for modules loaded from the unexpected directory.

### Check files on disk

`HijackLibsMFT` matches whole DLL filenames in the NTFS master file table.
Review `GlobalPathExclusions` before collection. Defaults omit paths such
as `C:\Windows\WinSxS` and `C:\Windows\SoftwareDistribution`.

- Compare `OSPath` with `HijackLibInfo.ExpectedLocation`. The query
  excludes expected parent directories, including per-user paths. Numeric
  NT volume roots can match paths without a specified drive letter.
- Docker and containerd keep a copy of Windows in each image layer. The query
  compares files in a layer as if its `Files` folder was `C:\`, and counts
  `System32\forwarders` in an image as `System32`. An unexpected DLL inside an
  image is still reported, with its full path on the host. Files that a running
  container changes are in a virtual disk, which this artifact doesn't read.
- Outside expected directories, signer suppression requires a trusted
  signature naming the expected vendor or a supported alias. For certificate
  subjects the common name or organization must match. A vendor string in
  another attribute or in `DllInfo` version metadata is insufficient.
- Review `DllAuthenticode`, `DllHash` and neighboring files in `Folder`.
  Compare the executable named by `HijackLibInfo.ExecutablePath` with any
  loader observed on the endpoint. Confirm the actual module path using
  load telemetry before attributing a DLL hijack.
- Use `SITimestamps` and `FNTimestamps` to place the DLL in a timeline. A
  copied file can keep the old modification time of its source.

Results require folder, PE and signature enrichment. An unreadable or
removed DLL can leave no row. The **Data and field reduction** notebook
further narrows results to small folders. Check the full collection too.

## Named pipes

`NamedPipes` combines open handles with Sysmon pipe events. Read `Type`
before using `EventTime` in a timeline.

| Type | Meaning of the timestamp |
| --- | --- |
| `FileHandle` | Collection time for an observed open handle |
| `SysmonCreated` | Sysmon event 17 recording pipe creation |
| `SysmonConnected` | Sysmon event 18 recording a connection |

A creator, a connecting process and an open handle can all refer to one
`PipeName`. Compare `ProcPid`, `ProcName` and `Exe` on the same endpoint
and check process start times for PID reuse. The first eligible `IOCs`
rule supplies `Detection`, `Regex.PipeRegex`, `Regex.IgnoreExeRegex` and
`Reference`. Confirm the context before attributing a tool or actor.
Check Sysmon coverage and retention if only handle rows are available.

Cobalt Strike profiles reuse pipe names of Windows and common software. The
`IgnoreExeRegex` column of [NamedPipes.csv](../csv/NamedPipes.csv) holds the
full path of the programs that own such a name. It applies to that rule only,
for handles and for Sysmon events.

| Pipe | Program that is skipped |
| --- | --- |
| `SearchTextHarvester` | Windows Search, `C:\Windows\System32\SearchIndexer.exe` |
| `scerpc` | `services.exe`, `svchost.exe` and `CxUIUSvc64.exe` in `C:\Windows\System32` |
| `DserNamePipe*` | Forcepoint endpoint client in `C:\Program Files\Websense` |

The same name in another program or folder is reported, and so is a row
without `Exe`. The numbered names of the profiles, such as
`SearchTextHarvester7a` and `scerpc_7a`, are reported for every program.
To find other software that is common in your environment, group the rows of
a hunt by `Detection` and `Exe`. Add its anchored path to the rule, for example
`^C:\\Program Files\\Vendor\\agent\.exe$`.

## Network providers

Search for `DetectRaptor.Windows.Registry.NetworkProvider`. The default
`NetworkProviderGlob` reads service `NetworkProvider\ProviderPath` values.
It filters trusted signatures matching `ExcludeTrustedSubjectRegex`.
Enable `ShowAll` to include those providers when building a baseline.

1. Compare `Provider`, `DLLPath`, registry `OSPath` and `MTime` with peer hosts.
2. Check `Hashes`, `Authenticode` and `PEInfo`. The query expands environment
   variables and tries the basename under System32 for paths without a drive
   prefix. Verify the actual file location if enrichment is missing.
3. Inspect the `ProviderOrder` source for `KeyPath` and `ProviderOrder`.
   This source runs only when the first query retains a provider. Compare
   software and hardware order entries separately. A registration alone
   cannot establish that a DLL loaded or accessed credentials.
