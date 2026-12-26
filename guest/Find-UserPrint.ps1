# Run in the Windows 7 x86 guest. Only inspect this process's loaded ntdll.
param([ValidateRange(1,65535)][int]$Port = 1234)
$ErrorActionPreference = 'Stop'
if ([IntPtr]::Size -ne 4 -or [Environment]::OSVersion.Version.Build -ne 7601) {
    throw 'Requires Windows 7 SP1 x86 PowerShell.'
}
$module = Get-Process -Id $PID | ForEach-Object { $_.Modules } | Where-Object { $_.ModuleName -eq 'ntdll.dll' }
$base = $module.BaseAddress.ToInt32()
$bytes = [IO.File]::ReadAllBytes($module.FileName)
$pe = [BitConverter]::ToInt32($bytes,60)
$count = [BitConverter]::ToUInt16($bytes,$pe+6)
$table = $pe + 24 + [BitConverter]::ToUInt16($bytes,$pe+20)
$sites = @()
for ($i=0; $i -lt $count; $i++) {
    $s = $table + 40*$i
    if (([BitConverter]::ToUInt32($bytes,$s+36) -band 0x20000000) -eq 0) { continue }
    $rva = [BitConverter]::ToInt32($bytes,$s+12)
    $size = [BitConverter]::ToInt32($bytes,$s+16)
    $raw = [BitConverter]::ToInt32($bytes,$s+20)
    $hex = [BitConverter]::ToString($bytes,$raw,$size)
    $pattern = 'C7-85-74-FD-FF-FF-06-00-01-40-(?:[0-9A-F]{2}-){57}8D-85-74-FD-FF-FF-50-E8-(?:[0-9A-F]{2}-){4}89-75-FC'
    foreach ($hit in [regex]::Matches($hex,$pattern)) {
        $sites += $base + $rva + [int]($hit.Index/3) + 73
    }
}
if ($sites.Count -ne 1) { throw 'No unique supported ntdll print site. Leave capture disabled.' }
'configure.cmd --user-print {0} {1:X8}' -f $Port,$sites[0]
