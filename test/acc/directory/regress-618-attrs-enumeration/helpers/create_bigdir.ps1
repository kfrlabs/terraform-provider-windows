# create_bigdir.ps1 -- scenario 03 fixture for issue #618 C3.
# Runs ON LAB 202 via ssh. Creates EXACTLY $Count (default 100000) empty
# files f0.txt .. f<Count-1>.txt in the single directory $Path using a tight
# .NET loop ([IO.File]::Create(...).Dispose()), then verifies the count with a
# streaming EnumerateFileSystemInfos pass. Progress lines every 5000 files so a
# timeout kill by the runner still leaves timing evidence in the captured log.
# Refuses a non-empty pre-existing directory (runner precondition: absent).
# Prints progress lines plus one final compressed JSON line (BIGDIR_CREATED).
# Exit 1 if the verified count differs from $Count.
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [int]$Count = 100000
)
$ErrorActionPreference = 'Stop'

if ([System.IO.File]::Exists($Path)) { throw "path exists as a file, refusing: $Path" }
if ([System.IO.Directory]::Exists($Path)) {
    $di0 = New-Object System.IO.DirectoryInfo $Path
    $existing = [long]0
    foreach ($c0 in $di0.EnumerateFileSystemInfos()) { $existing++ }
    if ($existing -gt 0) { throw "directory already exists and is non-empty ($existing entries), refusing: $Path" }
}
[void][System.IO.Directory]::CreateDirectory($Path)
$sw = [System.Diagnostics.Stopwatch]::StartNew()
for ($i = 0; $i -lt $Count; $i++) {
    $p = $Path + '\f' + $i + '.txt'
    ([System.IO.File]::Create($p)).Dispose()
    if ((($i + 1) % 5000) -eq 0) {
        Write-Output ("progress {0}/{1} elapsed_ms={2}" -f ($i + 1), $Count, $sw.ElapsedMilliseconds)
    }
}
$sw.Stop()
$createMs = $sw.ElapsedMilliseconds
$sw2 = [System.Diagnostics.Stopwatch]::StartNew()
$di = New-Object System.IO.DirectoryInfo $Path
$actual = [long]0
foreach ($child in $di.EnumerateFileSystemInfos()) { $actual++ }
$sw2.Stop()
[ordered]@{
    marker         = 'BIGDIR_CREATED'
    path           = $Path
    count_expected = $Count
    count_actual   = $actual
    create_ms      = $createMs
    verify_ms      = $sw2.ElapsedMilliseconds
} | ConvertTo-Json -Compress
if ($actual -ne $Count) { exit 1 }
