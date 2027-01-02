# Which programs do Prefetch and BAM record? Different run times, with and without a console.
$ErrorActionPreference = 'Continue'
$clock = [Diagnostics.Stopwatch]::StartNew()
function Say($text) { "T {0,5:N1} {1}" -f $clock.Elapsed.TotalSeconds, $text }
$key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'
Say "value '$((Get-ItemProperty $key).EnablePrefetcher)', launch prefetching $((Get-MMAgent).ApplicationLaunchPrefetching), service $((Get-Service SysMain).Status)"
if (-not (Get-MMAgent).ApplicationLaunchPrefetching) {
    Set-Service SysMain -StartupType Automatic
    Start-Service SysMain
    Enable-MMAgent -ApplicationLaunchPrefetching
    Say "value '$((Get-ItemProperty $key).EnablePrefetcher)', launch prefetching $((Get-MMAgent).ApplicationLaunchPrefetching), service $((Get-Service SysMain).Status)"
}
for ($i = 0; -not (Test-Path C:\Windows\Prefetch\WHOAMI*.pf) -and $i -lt 60; $i++) {
    $null = Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{ CommandLine = 'whoami.exe' }
    Start-Sleep 2
}
Say "ready after $i programs, value '$((Get-ItemProperty $key).EnablePrefetcher)'"
$code = 'using System.Threading; class Tool { static void Main(string[] a) { Thread.Sleep(int.Parse(a[0]) * 1000); } }'
Add-Type -OutputAssembly C:\console.exe -OutputType ConsoleApplication -TypeDefinition $code
Add-Type -OutputAssembly C:\window.exe -OutputType WindowsApplication -TypeDefinition $code.Replace('Tool', 'Tool2')
New-Item -ItemType Directory -Force C:\Users\Public\len | Out-Null
foreach ($seconds in 0, 1, 2, 3, 5, 8, 12) {
    foreach ($kind in 'console', 'window') {
        $path = "C:\Users\Public\len\$kind$seconds.exe"
        Copy-Item "C:\$kind.exe" $path
        $null = Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{ CommandLine = "$path $seconds" }
        if ($kind -eq 'window') { Start-Sleep ($seconds + 1) } else { Start-Sleep -Milliseconds 300 }
    }
}
Start-Sleep 2
Say "Prefetch: $((Get-ChildItem C:\Windows\Prefetch | Where-Object Name -match '^(CONSOLE|WINDOW)\d').BaseName -replace '-.*' -join ' ')"
foreach ($round in 1, 2) {
    $bam = foreach ($user in Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings) { $user.Property | Where-Object { $_ -match 'len\\' } | Split-Path -Leaf }
    Say "BAM: $($bam -join ' ')"
    Start-Sleep 20
}
exit 0
