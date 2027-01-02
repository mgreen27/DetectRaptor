# Create harmless test activity for check.py. The commands only print a text,
# the services never start, and the tools are empty files.
param([Parameter(Mandatory)][string]$Artifact)
$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS) {
    throw 'This clears the System log, restarts the event log service and changes audit, Sysmon and Defender settings. To run it on a disposable test machine, set GITHUB_ACTIONS first.'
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
