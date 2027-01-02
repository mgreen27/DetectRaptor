# Which programs does BAM skip on Server 2022? The same tool in several situations.
$ErrorActionPreference = 'Continue'
Set-Service SysMain -StartupType Automatic
Start-Service SysMain
Enable-MMAgent -ApplicationLaunchPrefetching
$code = 'using System.Threading; class Tool { static void Main(string[] a) { Thread.Sleep(int.Parse(a[0]) * 1000); } }'
Add-Type -OutputAssembly C:\console.exe -OutputType ConsoleApplication -TypeDefinition $code
New-Item -ItemType Directory -Force C:\Users\Public\gap | Out-Null
function Start-One($command) { $null = Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{ CommandLine = $command } }
$users = 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'
function Show($label) {
    $bam = (Get-ChildItem $users).Property -like "*\gap\$label*" | Split-Path -Leaf
    $pf = (Get-ChildItem C:\Windows\Prefetch -Filter "$label*").Name -replace '\.EXE-.*'
    "GAP $label BAM $(@($bam).Count): $($bam -replace '\.exe' -join ' ') | Prefetch $(@($pf).Count): $($pf -join ' ')"
}
foreach ($set in @(@('alone', 3, 5, 12), @('pair', 3, 5, 12), @('long', 12, 14, 6), @('pause', 3, 12, 8), @('quick', 1, 1, 12))) {
    $label, $seconds, $wait, $count = $set
    foreach ($number in 1..$count) {
        $path = "C:\Users\Public\gap\$label$number.exe"
        Copy-Item C:\console.exe $path
        Start-One "$path $seconds"
        if ($label -eq 'pair') { Start-Sleep -Milliseconds 500; Start-One 'whoami.exe' }
        Start-Sleep $wait
    }
    Show $label
}
foreach ($label in 'alone', 'pair', 'long', 'pause', 'quick') { Show $label }
foreach ($key in Get-ChildItem $users) {
    foreach ($name in $key.Property) {
        $value = $key.GetValue($name)
        if ($value -is [byte[]]) { "BAMVALUE $([DateTime]::FromFileTimeUtc([BitConverter]::ToInt64($value, 0)).ToString('HH:mm:ss.fff')) $($key.PSChildName -replace '.*-(\d+-\d+)$', '$1') $name" } else { "BAMVALUE $name $value" }
    }
}
exit 0
