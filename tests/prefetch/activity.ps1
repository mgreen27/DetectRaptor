# Which paths does Windows record in Prefetch files? Harmless programs run from several places.
$ErrorActionPreference = 'Continue'
$key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'
function Show-State($label) {
    $agent = Get-MMAgent
    $service = Get-Service SysMain -ErrorAction SilentlyContinue
    "STATE $label`: $(@(Get-ChildItem C:\Windows\Prefetch -Filter *.pf -ErrorAction SilentlyContinue).Count) files, EnablePrefetcher '$((Get-ItemProperty $key).EnablePrefetcher)', launch prefetching $($agent.ApplicationLaunchPrefetching), max files $($agent.MaxOperationAPIFiles), SysMain $($service.Status) $($service.StartType)"
}
# A program that reads or loads the file it is given and runs for 12 seconds
Add-Type -OutputAssembly C:\tool.exe -OutputType ConsoleApplication -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices; using System.Threading;
class Tool {
  [DllImport("kernel32", CharSet = CharSet.Unicode)] static extern IntPtr LoadLibrary(string name);
  static void Main(string[] a) {
    if (a.Length > 0) { if (a[0].EndsWith(".dll")) LoadLibrary(a[0]); else File.ReadAllBytes(a[0]); }
    Thread.Sleep(a.Length > 1 ? int.Parse(a[1]) : 12000);
  }
}
'@
function Start-Copy($path, $argument = '', [switch]$Tree) {
    New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
    if (-not (Test-Path $path)) { Copy-Item C:\tool.exe $path }
    if ($Tree) {
        $info = New-Object System.Diagnostics.ProcessStartInfo $path, $argument
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $id = [System.Diagnostics.Process]::Start($info).Id
    } else {
        # Windows records nothing for the processes of the GitHub runner, so WMI starts the programs.
        $result = Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{ CommandLine = "`"$path`" $argument" }
        $id = "$($result.ProcessId) result $($result.ReturnValue)"
    }
    "RUN $([DateTime]::UtcNow.ToString('HH:mm:ss')) $path $argument pid $id$(if ($Tree) { ' child of the runner' })"
}
"SYSTEM $((Get-CimInstance Win32_OperatingSystem).Caption) $((Get-CimInstance Win32_OperatingSystem).Version)"
Show-State 'as delivered'
if ((Get-Service SysMain).Status -ne 'Running') {
    # GitHub stops this service on its images. Everything else stays as Windows Server has it.
    Set-Service SysMain -StartupType Automatic
    Start-Service SysMain
    Start-Sleep 3
    Start-Copy 'C:\Users\Public\onlysysmain.exe'
    Start-Sleep 16
    Show-State 'only SysMain started'
}
if ((Get-ItemProperty $key).EnablePrefetcher -ne 3) {
    Set-ItemProperty $key EnablePrefetcher 3
    Enable-MMAgent -ApplicationLaunchPrefetching
    Restart-Service SysMain -Force
    Start-Sleep 3
    Show-State 'switched on'
}

"RUNNER $((Get-Process -Id $PID).PriorityClass) priority, parents: $($p = $PID; $n = while ($p) { $c = Get-CimInstance Win32_Process -Filter "ProcessId=$p"; if (-not $c) { break }; "$($c.Name)($($c.Priority))"; $p = $c.ParentProcessId }; $n -join ' < ')"
# This one still runs when the records are read
Start-Copy 'C:\Users\Public\stillruns\rclone.exe' 'C:\Windows\win.ini 900000'
# The same program as SYSTEM
New-Item -ItemType Directory -Force C:\Users\Public\assystem | Out-Null
Copy-Item C:\tool.exe C:\Users\Public\assystem\masscan.exe
schtasks.exe /create /f /tn DetectRaptorTest /ru SYSTEM /sc once /st 23:59 /tr 'C:\Users\Public\assystem\masscan.exe'
schtasks.exe /run /tn DetectRaptorTest
# Short programs, in both ways
foreach ($path in 'C:\PerfLogs\fscan64.exe', 'C:\Users\Public\short\psexec64.exe') {
    New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
    Copy-Item C:\Windows\System32\whoami.exe $path -Force
}
"SHORT child of the runner C:\PerfLogs\fscan64.exe $(C:\PerfLogs\fscan64.exe)"
Start-Copy 'C:\Users\Public\short\psexec64.exe'
Start-Copy 'C:\Users\Public\childofrunner.exe' -Tree
# The system disk
Start-Copy 'C:\Users\Public\gosecretsdump_win_v9.exe'
Start-Copy 'C:\ProgramData\GoToResolveExternalModuleHandler.exe'
Start-Copy "$env:LOCALAPPDATA\Temp\anydesk.exe"
Start-Copy 'C:\$Recycle.Bin\nbtscan.exe'
Start-Sleep 13
Start-Copy 'C:\Users\Public\update.tmp'
Start-Copy 'C:\Users\Public\holiday.scr'
# Other disks: NTFS and FAT32 disks that are gone when the files are read, and an NTFS disk that stays
foreach ($disk in @(@('V', 'ntfs', 'STICK'), @('W', 'fat32', 'FATSTICK'), @('Y', 'ntfs', 'DATA'))) {
    $file = "C:\$($disk[2]).vhdx"
    "create vdisk file=$file maximum=300 type=expandable", "select vdisk file=$file", 'attach vdisk', 'create partition primary',
        "format fs=$($disk[1]) quick label=$($disk[2])", "assign letter=$($disk[0])" | Set-Content "$env:TEMP\disk.txt" -Encoding ascii
    diskpart.exe /s "$env:TEMP\disk.txt" | Select-Object -Last 1
}
Start-Sleep 10
Remove-Item 'C:\Users\Public\gosecretsdump_win_v9.exe'
Start-Copy 'V:\tools\rclone.exe'
Start-Copy 'W:\tools\masscan.exe'
Start-Copy 'Y:\tools\ngrok.exe'
Start-Sleep 13
# The network: by name, by mapped drive, and a drive made with subst
Start-Copy '\\localhost\C$\Users\Public\share\winpeasx64.exe'
net.exe use Z: '\\localhost\C$' | Select-Object -First 1
Start-Copy 'Z:\Users\Public\share\seatbelt.exe'
subst.exe S: C:\Users\Public
Start-Copy 'S:\share\rubeus.exe'
Start-Sleep 14
# Files that a program opens: a script, a DLL and an archive
Set-Content C:\Users\Public\Invoke-Mimikatz.ps1 "'hello from a script'; Start-Sleep 11"
Compress-Archive C:\Users\Public\Invoke-Mimikatz.ps1 C:\Users\Public\mimikatz_trunk.zip -Force
Copy-Item C:\Windows\System32\shfolder.dll C:\ProgramData\beacon_x64.dll
Start-Copy 'C:\Users\Public\loader.exe' 'C:\ProgramData\beacon_x64.dll'
Start-Copy 'C:\Users\Public\reader.exe' 'C:\Users\Public\mimikatz_trunk.zip'
(Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{ CommandLine = 'rundll32.exe C:\ProgramData\beacon_x64.dll,NoSuchEntry' }).ReturnValue
(Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{ CommandLine = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Users\Public\Invoke-Mimikatz.ps1' }).ReturnValue
Start-Sleep 15
"DISKS $((Get-CimInstance Win32_LogicalDisk | ForEach-Object { "$($_.DeviceID) $($_.FileSystem) type $($_.DriveType) serial $($_.VolumeSerialNumber) $($_.VolumeName)" }) -join '; ')"
foreach ($name in 'STICK', 'FATSTICK') {
    "select vdisk file=C:\$name.vhdx", 'detach vdisk' | Set-Content "$env:TEMP\disk.txt" -Encoding ascii
    diskpart.exe /s "$env:TEMP\disk.txt" | Select-Object -Last 1
}
Show-State 'after the programs'
exit 0
