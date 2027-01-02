# Scan files, web roots and process memory with YARA

[Operator guides](README.md)

Start with one endpoint and a specific path or process. All five scans are
in the [expensive cost class](start-hunts.md#choose-targets). Check runtime,
read errors and upload volume before widening the hunt.

| Question | Artifact | First scope to try |
| --- | --- | --- |
| Does a file match a platform rule? | [YaraFile](../vql/YaraFile.yaml) | One known path in `PathGlob` |
| Does a web root contain a possible webshell? | [YaraWebshell](../vql/YaraWebshell.yaml) | The application's deployed directory and extensions |
| Does a running process contain a matching pattern? | [YaraProcessWin](../vql/YaraProcessWin.yaml), [YaraProcessLinux](../vql/YaraProcessLinux.yaml) or [YaraProcessMacos](../vql/YaraProcessMacos.yaml) | The process ID on that endpoint |

For known driver hashes, use [Drivers and bootloaders](drivers-and-bootloaders.md).

## Decide what to collect

Leave `UploadHits` disabled for initial triage. Set `ContextBytes` to the
minimum needed. Its default of `0` requests no surrounding bytes. The
matching bytes can still appear in the results.

| Artifact | How it returns `HitContext` | Extra data with `UploadHits` enabled |
| --- | --- | --- |
| YaraFile | Base64 in the result row | Matching file in `Upload` |
| YaraWebshell | Upload of the matched data and requested context | Matching file in `Upload` |
| Process scans | Upload of the matched data and requested context | Process memory in `ProcessDump` |

**Process and webshell hits can upload snippets even with `UploadHits`
disabled.** Review access to results before collecting sensitive content.
Process memory may contain credentials and application data. A high hit
limit can cause multiple upload attempts for one target.

## Scan files and web roots

- **YaraFile** defaults to `PathGlob=**/*`. Replace it with a path such as
  `/usr/bin/ls` or a narrow glob such as `C:/Tools/*.exe`. The client fetches
  the platform bundle and decompresses it once per collection. Each file
  still incurs a scan. See [File YARA](yara-file.md) for bundle limits and
  the caveat about rules that use the target path.
- **YaraWebshell** uses embedded rules. Its default glob covers selected
  extensions. Set `PathGlob` to match the deployment, for example
  `/var/www/site/**/*.{php,js}`. This replaces the default extension list.
  Set `SizeMin` and `SizeMax` in bytes if needed. A file exactly on an
  active size boundary is excluded.
- Both artifacts skip directories and symlinks. If a web root points to a
  versioned deployment through a symlink, select the actual directory.

In YaraWebshell, `DateAfter` and `DateBefore` apply to each of `Mtime`,
`Atime`, `Ctime` and `Btime`. Any one timestamp strictly within the bounds
qualifies the file. A recent access time can include an older deployment.
Check the individual timestamps and compare the file with a trusted build
before attributing a change. Use web logs to check whether it was requested.

## Scan a running process

Choose the artifact for the endpoint OS. Each uses its platform's embedded
`YaraRule` by default. Both `ProcessRegex` and `PidRegex` default to `.`.
They must both match. The collecting Velociraptor process is excluded.

Check `ExePathWhitelist` for excluded image paths and review collection logs
for read errors. On macOS, memory permissions can limit the scan.

### Running malware example

Start with the [running malware collection group](README.md#running-malware-collection-example).
If a process is still running, collect memory evidence before checking disk.

1. Confirm the current process name and PID on one endpoint. For
   `example.exe` with PID `4120`, set `ProcessRegex` to `^example\.exe$` and
   `PidRegex` to `^4120$` in YaraProcessWin. PIDs can be reused and differ
   across hosts. Leave `UploadHits` off and `ContextBytes` at `0` for triage.
   A match can still [upload a snippet](#decide-what-to-collect).
2. For a hit, preserve the client ID, collection time, `ProcessName`, `Pid`,
   `CommandLine`, `Rule` and `HitOffset`. Check the image path in `ExePath`
   on Windows or `ProcessPath` on Linux and macOS.
3. Run YaraFile on the same host. If the image path was
   `C:\Tools\example.exe`, set `PathGlob` to `C:/Tools/example.exe`.
   Memory and file rules differ. A quiet file scan leaves the memory
   finding open.
4. On Windows, compare the observed path and command line with
   [EVTX records](evtx.md) around process creation. Review the
   [MFT and Amcache](mft.md) for related paths. Check process ancestry
   and the file hash before attributing the match to the executable.

## Count targets and interpret matches

`NumberOfHits` is the number of hits to report for each matching rule of a
file or process. The default of `1` returns one row for every matching rule.
Increase it on a narrow target when additional matching strings or offsets
matter. Above `1`, clients up to 0.77.6 miss the other matching rules when
the first one has fewer hits than the limit, so keep the default scan for the
full list of rules. Preserve `Rule`, `Meta`, `YaraString` and `HitOffset` for
each hit. Count distinct paths or process instances separately from hit rows.

In the [inert file replay](../tests/test_yarafile_cache.py), two files each
contain the same marker at byte offsets 3 and 10. The default scan returns
two rows, both at offset 3. With `NumberOfHits=2` the scan returns four
rows across the same two files. Both runs describe two affected files.

Before reporting a quiet result, check the collection logs for bundle
fetch, rule compilation and read errors. Record the release revision and
[feed health](weekly-feeds.md#feed-health) for the relevant family. A
retained bundle may predate the latest weekly refresh.
