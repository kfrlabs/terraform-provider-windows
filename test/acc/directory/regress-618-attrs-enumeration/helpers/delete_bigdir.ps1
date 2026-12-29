# delete_bigdir.ps1 -- scenario 03 destroy fallback + cleanup for issue #618 C3.
# Runs ON LAB 202 via ssh. Deletes f0.txt .. f<Count-1>.txt by known name with
# [IO.File]::Delete (fast, no enumeration of the full set), sweeps any
# unexpected remaining direct children by streaming enumeration (guarded to
# stay under $Path), then removes the now-empty directory with
# [IO.Directory]::Delete. Prints one compressed JSON line (BIGDIR_DELETED).
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [int]$Count = 100000
)
$ErrorActionPreference = 'Stop'

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$existedBefore = [System.IO.Directory]::Exists($Path)
$deletedByName = [long]0
if ($existedBefore) {
    for ($i = 0; $i -lt $Count; $i++) {
        $p = $Path + '\f' + $i + '.txt'
        if ([System.IO.File]::Exists($p)) {
            [System.IO.File]::Delete($p)
            $deletedByName++
        }
        if ((($i + 1) % 20000) -eq 0) {
            Write-Output ("delete-progress {0}/{1} elapsed_ms={2}" -f ($i + 1), $Count, $sw.ElapsedMilliseconds)
        }
    }
}
$deletedUnexpected = [long]0
$remaining = @()
$absentAfter = $false
if ([System.IO.Directory]::Exists($Path)) {
    $di = New-Object System.IO.DirectoryInfo $Path
    $left = New-Object System.Collections.ArrayList
    foreach ($child in $di.EnumerateFileSystemInfos()) { [void]$left.Add($child.FullName) }
    foreach ($full in $left) {
        if (-not $full.StartsWith($Path + '\')) { throw "refusing to delete outside target dir: $full" }
        $remaining += $full
        if ([System.IO.Directory]::Exists($full)) {
            [System.IO.Directory]::Delete($full, $true)
        } else {
            [System.IO.File]::Delete($full)
        }
        $deletedUnexpected++
    }
    [System.IO.Directory]::Delete($Path)
}
$absentAfter = -not ([System.IO.Directory]::Exists($Path) -or [System.IO.File]::Exists($Path))
$sw.Stop()
[ordered]@{
    marker              = 'BIGDIR_DELETED'
    path                = $Path
    existed_before      = $existedBefore
    deleted_by_name     = $deletedByName
    deleted_unexpected  = $deletedUnexpected
    unexpected_names    = $remaining
    absent_after        = $absentAfter
    elapsed_ms          = $sw.ElapsedMilliseconds
} | ConvertTo-Json -Compress
if (-not $absentAfter) { exit 1 }
