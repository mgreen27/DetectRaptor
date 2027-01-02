# Find programs that ran with Prefetch and BAM

[Operator guides](README.md) · [MFT and Amcache](mft.md)

[DetectRaptor.Windows.Detection.Execution](../vql/Execution.yaml) applies the
file rules of the [MFT artifact](mft.md) to programs that ran. It also finds a
program after its file was deleted or its disk was removed. Windows keeps two
records of them.

| Record | What it adds | Where it is missing |
| --- | --- | --- |
| Prefetch files | Start of the last eight runs, number of runs, files opened in the first ten seconds | [Windows Server by default](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf). Windows keeps the latest 1,024 files. |
| Background Activity Moderator (BAM) | Last run of each user | Before Windows 10 version 1709 and Server 2019. [Entries go](https://digitalinvestigator.blogspot.com/2026/06/evidence-of-execution-bamdam-forensics.html) after about seven days, and at the next restart if the program was deleted. Network shares, removable disks and mounted ISO files have none. |

## Set the scope

1. Start with the defaults. The artifact is `extended` and reads the Prefetch
   folder and the registry. It has the file rules of the MFT artifact, and the
   Amcache rule for Quick Assist.
2. Open the source `Coverage` first. An endpoint without records has no
   detections either. `PrefetchFiles=0` is normal on a server.
   `OldestPrefetch` shows how far the files go back.
3. Set `DateAfter` and `DateBefore` to limit the time. A Prefetch file counts if
   its first run or one of its last eight runs is in this range. Invalid dates
   log an error and return no rows.
4. Enable `OpenedFiles` to check the scripts, DLLs and archives that programs
   opened as well. This adds rows and a few seconds.

## Read a row

- `Evidence` is `Prefetch`, `Prefetch, opened file`, `BAM` or `DAM`. Windows
  fills DAM, the Desktop Activity Moderator, on devices with Modern Standby.
- `LastRun` is the **start** of the last run in Prefetch. In BAM it is the
  **end**, or the start of a program that still runs. So the two times differ
  for the same run.
- `FirstRun` is the creation time of the Prefetch file, usually ten seconds
  after the first run. Earlier runs are possible, because Windows deletes old
  files.
- `User` and `SID` only exist in BAM.
- `OnDisk` shows if the file still exists at this path. It is `Unknown` for
  network shares and for disks that are gone.
- `OpenedBy` is the program that opened a file. The one that starts a tool often
  opens it too, for example `WMIPRVSE.EXE` for a start through WMI.
- A program can have several rows: one for each rule and record. Use
  **File match summary** to see all rules for one record in the order of time.

## Check the path

Windows records the disk and not the drive letter. The artifact looks up the
letter and keeps the original in `RecordedPath`.

| Program ran from | `RecordedPath` | `OSPath` |
| --- | --- | --- |
| C: in Prefetch | `\VOLUME{01dd6469a9b394fb-a0a9c312}\USERS\PUBLIC\RUBEUS.EXE` | `C:\USERS\PUBLIC\RUBEUS.EXE` |
| C: in BAM | `\Device\HarddiskVolume4\Users\Public\rubeus.exe` | `C:\Users\Public\rubeus.exe` |
| A disk that is gone | `\VOLUME{0000000000000000-2a43b5a0}\TOOLS\MASSCAN.EXE` | The same, with `LocationContext=Unresolved` |
| A network share | `\DEVICE\MUP\SERVER\SHARE\SEATBELT.EXE` | `\\SERVER\SHARE\SEATBELT.EXE` |

The second number in `VOLUME` is the serial number of the disk. Search for it on
other endpoints to follow a USB stick. The first one is the creation time. It is
zero on FAT disks, CDs and mounted ISO files. The number in `HarddiskVolume4` can
change when a disk is added, so a letter from BAM can be wrong for older runs.

## Worked example with Quick Assist

`QuickAssist.exe` comes with Windows, so the MFT artifact only reports it outside
its usual folders. Here every run counts, because
[attackers use it for fake support calls](https://www.microsoft.com/en-us/security/blog/2024/05/15/threat-actors-misusing-quick-assist-in-social-engineering-attacks-leading-to-ransomware/).

| Path | Rules |
| --- | --- |
| `C:\Windows\System32\QuickAssist.exe` | `DR-MFT-RMM-098` for the run |
| `C:\Tools\QuickAssist.exe` | `DR-MFT-RMM-098`, and `DR-MFT-RMM-099` for the unusual folder |

Compare the time with the tickets of your help desk. To mark approved use, set
[both approval patterns](rmm.md#separate-local-approval-from-tagging).

## Know the limits

- Windows does not record every run. In tests on Windows 11, Server 2022 and
  Server 2025, scheduled tasks with the default priority left no Prefetch file,
  and BAM had no entry for programs without a console or a window. Server 2022
  also left out some programs that ran for three seconds.
- BAM has only the package name of an app from the Store, so no rule matches it.
  Prefetch has its file.
- A tool under another name is only found in a suspicious folder, as in the MFT
  artifact. [BinaryRename](windows-host.md#renamed-executables) checks files that
  still exist.
- Before Velociraptor 0.77.3 a program on a network share has only its name.
- [Exceptions](../csv/MFT_Whitelist.csv) for this artifact have their own rows,
  for example for PowerShell's `__PSScriptPolicyTest_*` files. Disable
  `SuppressWhitelisted` to see what they hide.

No row does not prove that a program never ran. Check [event logs](evtx.md) and
[MFT and Amcache](mft.md) for the same path and time.
