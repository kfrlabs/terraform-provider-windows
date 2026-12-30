# probe_file.ps1 -- read-only file content+attributes probe for scenario
# 2612290005 (issue #618 sibling windows_file). Runs ON LAB 202 via ssh.
# Attributes via [System.IO.File]::GetAttributes ONLY (never Get-Item).
# Prints one compressed JSON line with raw bits, bit names, size, sha256 and
# base64 content, e.g. content_base64 "djEK" == bytes "v1\n" (76 31 0A).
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

if (-not [System.IO.File]::Exists($Path)) {
    [ordered]@{ marker = 'PROBE_FILE_OK'; path = $Path; exists = $false; is_directory = [System.IO.Directory]::Exists($Path); raw = $null; bits = @(); size_bytes = $null; sha256 = $null; content_base64 = $null } | ConvertTo-Json -Compress
    exit 0
}
$bytes = [System.IO.File]::ReadAllBytes($Path)
$sha = [System.Security.Cryptography.SHA256]::Create()
try { $hashBytes = $sha.ComputeHash($bytes) } finally { $sha.Dispose() }
$sb = New-Object System.Text.StringBuilder 64
foreach ($b in $hashBytes) { [void]$sb.Append($b.ToString('x2')) }
$raw = [long][System.IO.File]::GetAttributes($Path)
[ordered]@{
    marker         = 'PROBE_FILE_OK'
    path           = $Path
    exists         = $true
    is_directory   = $false
    raw            = $raw
    bits           = (Get-BitNames $raw)
    size_bytes     = [long]$bytes.Length
    sha256         = $sb.ToString()
    content_base64 = [Convert]::ToBase64String($bytes)
} | ConvertTo-Json -Compress
