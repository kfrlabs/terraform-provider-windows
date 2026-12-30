# precreate_dir_attrs.ps1 -- scenario 01 baseline for issue #618 C2.
# Runs ON LAB 202 via ssh. Creates the directory if absent, then sets
# Archive|NotContentIndexed (preserving Directory) and clears the managed
# bits Hidden/ReadOnly/System so the baseline is deterministic:
# expected bits after: Directory, Archive, NotContentIndexed (Hidden absent).
# Prints one compressed JSON line (marker PRECREATE_OK) with the post-set bits.
param(
    [Parameter(Mandatory = $true)][string]$Path
)
$ErrorActionPreference = 'Stop'

function Get-BitNames([long]$Raw) {
    $bits = @()
    foreach ($v in [Enum]::GetValues([System.IO.FileAttributes])) {
        if (($Raw -band [long]$v) -ne 0) { $bits += $v.ToString() }
    }
    return ,$bits
}

if ([System.IO.File]::Exists($Path)) { throw "path exists as a file, refusing: $Path" }
[void][System.IO.Directory]::CreateDirectory($Path)
$cur = [System.IO.File]::GetAttributes($Path)
$managed = [System.IO.FileAttributes]::Hidden -bor [System.IO.FileAttributes]::ReadOnly -bor [System.IO.FileAttributes]::System
$val = ($cur -band (-bnot $managed)) -bor [System.IO.FileAttributes]::Directory -bor [System.IO.FileAttributes]::Archive -bor [System.IO.FileAttributes]::NotContentIndexed
if ($val -ne $cur) { [System.IO.File]::SetAttributes($Path, $val) }
$after = [long][System.IO.File]::GetAttributes($Path)
[ordered]@{
    marker = 'PRECREATE_OK'
    path   = $Path
    exists = $true
    raw    = $after
    bits   = (Get-BitNames $after)
} | ConvertTo-Json -Compress
