# Which way switches Prefetch on for a server, and how long does it take?
param([string]$Way)
$ErrorActionPreference = 'Continue'
$key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'
$clock = [Diagnostics.Stopwatch]::StartNew()
function Say($text) { "T {0,5:N1} {1}" -f $clock.Elapsed.TotalSeconds, $text }
function Set-Value { Set-ItemProperty $key EnablePrefetcher 3; Say 'registry value set' }
function Start-It { Set-Service SysMain -StartupType Automatic; Start-Service SysMain; Say "service $((Get-Service SysMain).Status)" }
function Enable-It { Enable-MMAgent -ApplicationLaunchPrefetching; Say 'agent enabled' }
function Restart-It { Restart-Service SysMain -Force; Say 'service restarted' }
Say "way $Way, launch prefetching $((Get-MMAgent).ApplicationLaunchPrefetching), service $((Get-Service SysMain).Status)"
switch ($Way) {
    'A' { Start-It; Set-Value; Enable-It; Restart-It }
    'B' { Set-Value; Start-It; Enable-It }
    'C' { Set-Value; Start-It; Start-Sleep 8; Enable-It }
    'D' { Start-It; Start-Sleep 19; Set-Value; Enable-It; Restart-It }
    'E' { Set-Value; Start-It }
    'F' { Start-It; Set-Value; Enable-It; Restart-It; Start-Sleep 5; Enable-It }
}
New-Item -ItemType Directory -Force C:\probe | Out-Null
$last = ''
for ($i = 0; $i -lt 40 -and $clock.Elapsed.TotalSeconds -lt 130; $i++) {
    Copy-Item C:\Windows\System32\whoami.exe "C:\probe\probe$i.exe"
    $null = Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{ CommandLine = "C:\probe\probe$i.exe" }
    $state = "launch prefetching $((Get-MMAgent).ApplicationLaunchPrefetching), files $((Get-ChildItem C:\Windows\Prefetch -Filter *.pf).BaseName -replace '-.*' -join ' ')"
    if ($state -ne $last) { Say "program $i started, $state"; $last = $state }
    Start-Sleep 2
}
Say "end, $((Get-ChildItem C:\Windows\Prefetch -Filter PROBE*.pf).Count) of $i programs recorded"
exit 0
