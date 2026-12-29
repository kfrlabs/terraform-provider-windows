# precreate_file_attrs.ps1 -- scenario 02 baseline for issue #618 C4 (sibling).
# Runs ON LAB 202 via ssh. Creates the parent directory and the payload file
# with EXACT bytes "v1\n" (76 31 0A, base64 djEK, no BOM), then sets
# NotContentIndexed, clearing Hidden/ReadOnly/System/Temporary for a
# deterministic baseline (Archive left as the OS set it; probe records it).
# Prints one compressed JSON line (marker PRECREATE_OK) with post-set bits.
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

$dir = [System.IO.Path]::GetDirectoryName($Path)
if ([string]::IsNullOrEmpty($dir)) { throw "path has no parent directory: $Path" }
[void][System.IO.Directory]::CreateDirectory($dir)
$bytes = [System.Text.Encoding]::UTF8.GetBytes("v1`n")
[System.IO.File]::WriteAllBytes($Path, $bytes)
$cur = [System.IO.File]::GetAttributes($Path)
$managedClear = [System.IO.FileAttributes]::Hidden -bor [System.IO.FileAttributes]::ReadOnly -bor [System.IO.FileAttributes]::System -bor [System.IO.FileAttributes]::Temporary
$val = ($cur -band (-bnot $managedClear)) -bor [System.IO.FileAttributes]::NotContentIndexed
if ($val -ne $cur) { [System.IO.File]::SetAttributes($Path, $val) }
$after = [long][System.IO.File]::GetAttributes($Path)
[ordered]@{
    marker           = 'PRECREATE_OK'
    path             = $Path
    exists           = $true
    raw              = $after
    bits             = (Get-BitNames $after)
    size_bytes       = [long]$bytes.Length
    content_base64   = [Convert]::ToBase64String($bytes)
} | ConvertTo-Json -Compress
