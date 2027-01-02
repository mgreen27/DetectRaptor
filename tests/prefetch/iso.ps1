# How do Prefetch and BAM name a program that runs from a mounted ISO file?
$ErrorActionPreference = 'Stop'
./tests/windows/activity.ps1 Execution | Select-String 'run \d+'
New-Item -ItemType Directory -Force C:\iso\tools | Out-Null
Copy-Item C:\ProgramData\DetectRaptorCheck\tool.exe C:\iso\tools\masscan.exe
Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices; using System.Runtime.InteropServices.ComTypes;
public class Iso {
    public static void Write(object source, string path, int size, int count) {
        IStream stream = (IStream)source; byte[] data = new byte[size]; IntPtr read = Marshal.AllocHGlobal(4);
        using (FileStream file = File.Create(path)) while (count-- > 0) { stream.Read(data, size, read); file.Write(data, 0, Marshal.ReadInt32(read)); }
    }
}
'@
foreach ($kind in @('iso', 1), @('udf', 4)) {
    $image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    $image.FileSystemsToCreate = $kind[1]
    $image.VolumeName = 'TOOLS'
    $image.Root.AddTree('C:\iso', $false)
    $result = $image.CreateResultImage()
    [Iso]::Write($result.ImageStream, "C:\$($kind[0]).iso", $result.BlockSize, $result.TotalBlocks)
    $null = Mount-DiskImage "C:\$($kind[0]).iso"
    $drive = (Get-DiskImage "C:\$($kind[0]).iso" | Get-Volume).DriveLetter
    "ISO $($kind[0]) $drive $((Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$drive`:'" | Select-Object DriveType, FileSystem, VolumeSerialNumber | ConvertTo-Json -Compress))"
    foreach ($try in 1..3) {
        foreach ($command in "$drive`:\iso\tools\masscan.exe C:\Windows\System32\shfolder.dll", "$drive`:\tools\masscan.exe C:\Windows\System32\shfolder.dll", 'whoami.exe') {
            try { $r = Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{ CommandLine = $command }; "ISO $command result $($r.ReturnValue)" } catch { "ISO $command $_" }
            Start-Sleep 1
        }
        Start-Sleep 5
    }
}
exit 0
