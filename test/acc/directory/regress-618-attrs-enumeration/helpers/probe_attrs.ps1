# probe_attrs.ps1 -- read-only attribute probe for scenario 2612290005 (issue #618).
# Runs ON LAB 202 (172.18.122.202) via ssh by the lab-runner.
# Uses [System.IO.File]::GetAttributes ONLY (never Get-Item / FileInfo.Attributes,
# which hide the Hidden bit). Prints one compressed JSON line:
#   {"path":..., "exists":bool, "is_directory":bool, "raw":<int|null>, "bits":[...]}
# plus "marker":"PROBE_OK". Exit 0 even when the path is absent (exists=false).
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

$exists = [System.IO.File]::Exists($Path) -or [System.IO.Directory]::Exists($Path)
if (-not $exists) {
    [ordered]@{ marker = 'PROBE_OK'; path = $Path; exists = $false; is_directory = $false; raw = $null; bits = @() } | ConvertTo-Json -Compress
    exit 0
}
$raw = [long][System.IO.File]::GetAttributes($Path)
[ordered]@{
    marker       = 'PROBE_OK'
    path         = $Path
    exists       = $true
    is_directory = [System.IO.Directory]::Exists($Path)
    raw          = $raw
    bits         = (Get-BitNames $raw)
} | ConvertTo-Json -Compress
