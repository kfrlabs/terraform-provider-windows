# cleanup_run.ps1 -- final scoped cleanup on LAB 202 for RUN_ID 2612290005
# (issue #618). Runs ON LAB 202 via ssh, AFTER all scenario terraform destroys.
# Removes ONLY the four literal tfacc-2612290005-* paths below (guard regex on
# every path), by .NET name deletes for the big directory and Remove-Item
# -Recurse for the small ones. Verifies each path absent afterwards and that
# no tfacc-2612290005* entry remains at the C:\ root (.NET enumeration, so
# hidden leftovers are seen too). Nothing else on 202 is touched: no hosts,
# firewall, registry, service or process changes. The helper .ps1 files the
# runner uploaded to %TEMP% are removed by the runner after this script.
$ErrorActionPreference = 'Stop'
$runId = '2612290005'
$paths = @(
    'C:\tfacc-2612290005-dir1',
    'C:\tfacc-2612290005-file1',
    'C:\tfacc-2612290005-big',
    'C:\tfacc-2612290005-del'
)
$results = @()
foreach ($p in $paths) {
    if ($p -notmatch ('^C:\\tfacc-' + $runId + '-[a-z0-9-]+$')) { throw "refusing out-of-scope path: $p" }
    $before = [System.IO.Directory]::Exists($p) -or [System.IO.File]::Exists($p)
    if ($before) {
        if ($p -eq 'C:\tfacc-2612290005-big') {
            for ($i = 0; $i -lt 100000; $i++) {
                $f = $p + '\f' + $i + '.txt'
                if ([System.IO.File]::Exists($f)) { [System.IO.File]::Delete($f) }
            }
            if ([System.IO.Directory]::Exists($p)) { [System.IO.Directory]::Delete($p) }
        } elseif ([System.IO.Directory]::Exists($p)) {
            Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop
        } else {
            Remove-Item -LiteralPath $p -Force -ErrorAction Stop
        }
    }
    $after = [System.IO.Directory]::Exists($p) -or [System.IO.File]::Exists($p)
    $results += [ordered]@{ path = $p; existed_before = $before; absent_after = (-not $after) }
}
$rootLeftovers = @()
foreach ($entry in [System.IO.Directory]::EnumerateDirectories('C:\')) {
    if ([System.IO.Path]::GetFileName($entry) -like "tfacc-$runId*") { $rootLeftovers += $entry }
}
$notAbsent = 0
foreach ($r in $results) { if (-not $r['absent_after']) { $notAbsent++ } }
[ordered]@{
    marker         = 'CLEANUP_OK'
    run_id         = $runId
    results        = $results
    root_leftovers = $rootLeftovers
    cleanup_pass   = ($notAbsent -eq 0) -and ($rootLeftovers.Count -eq 0)
} | ConvertTo-Json -Compress -Depth 4
