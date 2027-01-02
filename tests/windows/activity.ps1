# Create harmless test activity for check.py. The commands only print a text,
# the services never start, and the tools are empty files or only wait.
param([Parameter(Mandatory)][string]$Artifact)
$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS) {
    throw 'This clears the System log, restarts services, adds a disk and changes audit, Sysmon, Defender and Prefetch settings. To run it on a disposable test machine, set GITHUB_ACTIONS first.'
}
$folder = 'C:\ProgramData\DetectRaptorCheck'
New-Item -ItemType Directory -Force $folder | Out-Null

function Install-Sysmon($Event) {
    # Sysmon is an optional feature of Windows. This filter records every event of one kind.
    Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart | Out-Null
    Set-Content "$folder\sysmon.xml" "<Sysmon schemaversion='4.50'><EventFiltering><$Event onmatch='exclude'/></EventFiltering></Sysmon>"
    sysmon.exe -accepteula -i "$folder\sysmon.xml"
}

if ($Artifact -eq 'Evtx') {
    # After an update of Defender its log can stay without new events until the event log
    # service has a new process. Restart-Service ends with a timeout on Server 2022.
    Stop-Process -Id (Get-CimInstance Win32_Service -Filter "Name='EventLog'").ProcessId -Force
    Start-Sleep 2
    Start-Service EventLog

    # Windows logs a new service with a delay. Create the one for the shadow copy first.
    sc.exe create DetectRaptorOld binPath= '%COMSPEC% /c echo old'

    # Record command lines in the Security log and PowerShell script blocks.
    auditpol.exe /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable
    reg.exe add HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
    reg.exe add HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
    Install-Sysmon ProcessCreate

    foreach ($text in 'nltest', 'fscan64.exe', 'rclone', 'ntdsutil', 'vssadmin delete shadows', '10.1.2.3:443:10.1.2.4:8080') {
        cmd.exe /c "echo $text"
    }
    foreach ($text in 'FromBase64String(', 'SE_PRIVILEGE_ENABLED', 'Net.Sockets.TCPClient', 'Invoke-WebRequest', '10.1.2.3:443:10.1.2.4:8080') {
        powershell.exe -NoProfile -Command "'$text'"
    }

    # Keep the first service in a log that only exists in a shadow copy.
    $old = 'C:\Windows\System32\winevt\Logs\DetectRaptorCheck-System.evtx'
    wevtutil.exe export-log System $old
    $copy = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = 'C:\'; Context = 'ClientAccessible' }
    if ($copy.ReturnValue) { throw "No shadow copy, error $($copy.ReturnValue)" }
    Remove-Item $old
    wevtutil.exe clear-log System
    sc.exe create DetectRaptorNew binPath= '\\127.0.0.1\ADMIN$\DetectRaptorNew.exe'

    # Let Defender find the EICAR test file. The hosted machines turn it off and exclude their disks.
    (Get-MpPreference).ExclusionPath | Where-Object { $_ } | ForEach-Object { Remove-MpPreference -ExclusionPath $_ }
    Set-MpPreference -DisableRealtimeMonitoring $false
    Start-Sleep 20
    $eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}' + '$EICAR-STANDARD-' + 'ANTIVIRUS-TEST-FILE!$H+H*'
    [IO.File]::WriteAllText("$folder\eicar.com", $eicar)
    & "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File $folder
}
elseif ($Artifact -eq 'NamedPipes') {
    # check.py opens the pipes, so that they still exist during the scan.
    Install-Sysmon PipeEvent
}
elseif ($Artifact -eq 'Execution') {
    # Windows Server writes no Prefetch files by default, and GitHub stops the service.
    if (-not (Get-MMAgent).ApplicationLaunchPrefetching) {
        Set-Service SysMain -StartupType Automatic
        Start-Service SysMain
        Enable-MMAgent -ApplicationLaunchPrefetching
    }
    # A second disk
    "create vdisk file=$folder\disk.vhdx maximum=300 type=expandable", "select vdisk file=$folder\disk.vhdx",
        'attach vdisk', 'create partition primary', 'format fs=ntfs quick', 'assign letter=Y' |
        Set-Content "$folder\disk.txt" -Encoding ascii
    diskpart.exe /s "$folder\disk.txt"

    # The program loads a DLL with the name of a known tool and ends after three seconds.
    # BAM has no entry for programs without a console or a window.
    Copy-Item C:\Windows\System32\shfolder.dll "$folder\mimilib.dll"
    Add-Type -OutputAssembly "$folder\tool.exe" -OutputType ConsoleApplication -TypeDefinition @'
using System; using System.Runtime.InteropServices; using System.Threading;
class Tool {
    [DllImport("kernel32", CharSet = CharSet.Unicode)] static extern IntPtr LoadLibrary(string name);
    static void Main(string[] names) { LoadLibrary(names[0]); Thread.Sleep(3000); }
}
'@
    foreach ($path in "$folder\rclone.exe", "$folder\fscan64.exe", "$folder\GoToResolveExternalModuleHandler.exe",
                      'Y:\ngrok.exe', '\\localhost\C$\ProgramData\DetectRaptorCheck\seatbelt.exe') {
        Copy-Item "$folder\tool.exe" $path
        $name = Split-Path $path -Leaf
        # Windows records no programs that the GitHub runner starts itself, so WMI starts them.
        # It can take a minute until the first one is in Prefetch. On Server 2022 a short
        # program is often missing in BAM if no other one starts while it runs.
        for ($try = 1; ; $try++) {
            foreach ($command in "`"$path`" $folder\mimilib.dll", 'whoami.exe') {
                $result = Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{ CommandLine = $command }
                if ($result.ReturnValue) { throw "$command did not start, error $($result.ReturnValue)" }
                Start-Sleep 1
            }
            Start-Sleep 4
            $prefetch = Test-Path "C:\Windows\Prefetch\$($name -replace '^(.{29}).*', '$1')-*.pf"
            $bam = (Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings).Property -like "*\$name"
            "$name, run $try, in Prefetch: $prefetch, in BAM: $bam"
            # BAM has no programs from a network share.
            if ($prefetch -and ($bam -or $path -like '\\*')) { break }
            if ($try -eq 30) { throw "Windows does not record $name" }
        }
    }
    Remove-Item "$folder\fscan64.exe"
}
else {
    # Two renamed programs, an unsigned DLL with the name of a Windows DLL, and tool names.
    Copy-Item C:\Windows\System32\rundll32.exe "$folder\net.exe"
    Copy-Item "$(Split-Path (Get-Command python).Source)\pythonw.exe" "$folder\renamed.exe"
    Add-Type -TypeDefinition 'public class DetectRaptorCheck {}' -OutputAssembly "$folder\version.dll"
    foreach ($name in 'gosecretsdump_win_v0.4.0.exe', 'fscan64.exe', 'DeadPotato-NET4.exe', 'systeminformer-4.0.0-release-setup.exe') {
        Set-Content "$folder\$name" 'Empty test file'
    }
    # A common script name, which only counts in the folder of the tool.
    New-Item -ItemType Directory -Force "${env:ProgramFiles(x86)}\RemotePulseAgent" | Out-Null
    Set-Content "${env:ProgramFiles(x86)}\RemotePulseAgent\install.ps1" 'Empty test file'
    # The MFT is read from the disk.
    Write-VolumeCache C
}
exit 0
