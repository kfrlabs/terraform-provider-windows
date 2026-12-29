# precreate_del_dir.ps1 -- scenario 04 fixture for issue #618 C3 (second half).
# Runs ON LAB 202 via ssh. Modes:
#   Create      create $Path with exactly a.txt, b.txt, c.txt (small contents)
#   Probe       streaming count + names of direct children (read-only)
#   RemoveFiles delete exactly a.txt, b.txt, c.txt (dir itself kept)
# Prints one compressed JSON line. Count uses EnumerateFileSystemInfos
# streaming (never GetFileSystemInfos materialisation), mirroring the fix.
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [Parameter(Mandatory = $true)][ValidateSet('Create', 'Probe', 'RemoveFiles')][string]$Mode
)
$ErrorActionPreference = 'Stop'
$names = @('a.txt', 'b.txt', 'c.txt')

function Get-ChildInfo([string]$P) {
    $di = New-Object System.IO.DirectoryInfo $P
    $list = @()
    $count = [long]0
    foreach ($child in $di.EnumerateFileSystemInfos()) {
        $count++
        $list += $child.Name
    }
    return [ordered]@{ count = $count; names = $list }
}

if ($Mode -eq 'Create') {
    if ([System.IO.File]::Exists($Path)) { throw "path exists as a file, refusing: $Path" }
    [void][System.IO.Directory]::CreateDirectory($Path)
    foreach ($n in $names) {
        [System.IO.File]::WriteAllBytes(($Path + '\' + $n), [System.Text.Encoding]::UTF8.GetBytes("tfacc-2612290005-del-$n`n"))
    }
    $info = Get-ChildInfo $Path
    [ordered]@{ marker = 'DEL_DIR_CREATED'; path = $Path; exists = $true; count = $info.count; names = $info.names } | ConvertTo-Json -Compress
    if ($info.count -ne 3) { exit 1 }
    exit 0
}

if (-not [System.IO.Directory]::Exists($Path)) {
    [ordered]@{ marker = 'DEL_DIR_STATE'; path = $Path; exists = $false; count = 0; names = @() } | ConvertTo-Json -Compress
    exit 0
}

if ($Mode -eq 'Probe') {
    $info = Get-ChildInfo $Path
    [ordered]@{ marker = 'DEL_DIR_STATE'; path = $Path; exists = $true; count = $info.count; names = $info.names } | ConvertTo-Json -Compress
    exit 0
}

# RemoveFiles
foreach ($n in $names) {
    $f = $Path + '\' + $n
    if ([System.IO.File]::Exists($f)) { [System.IO.File]::Delete($f) }
}
$info = Get-ChildInfo $Path
[ordered]@{ marker = 'DEL_FILES_REMOVED'; path = $Path; exists = $true; count = $info.count; names = $info.names } | ConvertTo-Json -Compress
