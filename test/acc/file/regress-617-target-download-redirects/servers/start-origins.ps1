#Requires -Version 5.1
<#
.SYNOPSIS
  Issue #617 targeted acceptance: two HTTP origins on LAB 201 (172.18.122.201).

.DESCRIPTION
  Binds http://+:18171/ (origin A, reached by IP) and http://+:18172/
  (origin B, reached by the TEMPORARY hosts name "lab201" configured on
  LAB 202). One script manages both listeners and handles requests
  sequentially (the provider's manual redirect loop is sequential, so a
  single-threaded loop is sufficient and keeps the JSONL log ordered).

  Routes (by absolute path, identical on both listeners):
    /start            -> 302 http://172.18.122.201:18171/final   (same-host)
    /start-cross      -> 302 http://lab201:18172/final           (cross-host)
    /setup-start.exe  -> 302 http://lab201:18172/setup.exe       (cross-host)
    /setup-start      -> 302 http://lab201:18172/setup.exe       (alias)
    /setup-same.exe   -> 302 Location: /setup.exe                (same-host, relative)
    /final            -> 200, exact ASCII bytes "payload-617\n" (12 bytes)
    /setup.exe        -> 200, bytes of setup.exe next to this script
                         (500 if not generated yet)
    /badloc           -> 302 Location:
                         https://user:LEAKME617@evil.example/%zz?sig=LEAKQ617
    anything else     -> 404

  Every request is appended to requests.jsonl (same folder) as one JSON
  object per line: {time, listener_port, path, headers{<name>: <value>}}.
  The header values are logged verbatim: the S1/S2 assertions read them
  back to prove whether X-Api-Key survived a redirect. The dummy token
  logged here is the scenario's own dummy617token, never a real secret.

  Self-termination (double bound, so an orphaned server cannot outlive
  the run even if the runner forgets to stop it):
    * deadline: exits after -DeadlineMinutes (default 30);
    * stop file: exits within ~1s of <script dir>\stop appearing
      (the loop polls both listeners with a 1s wait).

  On startup it writes server.pid (its own PID) and, once both listeners
  are up, server.ready. Failures go to server-error.log.

  Binding http://+: requires an elevated admin token or a URL ACL
  (netsh http add urlacl). If the bind fails, see the conditional
  remediation documented in scenarios.yaml (runner_setup step 5).
#>
param(
  [string]$LabDir = 'C:\lab\terraform-windows-test\acc\file\2612282230\servers',
  [int]$DeadlineMinutes = 30
)

$ErrorActionPreference = 'Stop'
$stopFile  = Join-Path $LabDir 'stop'
$pidFile   = Join-Path $LabDir 'server.pid'
$readyFile = Join-Path $LabDir 'server.ready'
$logFile   = Join-Path $LabDir 'requests.jsonl'
$errLog    = Join-Path $LabDir 'server-error.log'
$exePath   = Join-Path $LabDir 'setup.exe'

# Exact payload bytes for /final: ASCII "payload-617" + LF (12 bytes).
# SHA-256: 485ecdcc63c6c1ad6e0379a9f8e187d76d2c10250a4429edb975cc329e5debb7
$script:Payload = [System.Text.Encoding]::ASCII.GetBytes("payload-617`n")

function Write-RequestLog {
  param([System.Net.HttpListenerContext]$Ctx, [int]$Port)
  $headers = [ordered]@{}
  foreach ($k in $Ctx.Request.Headers.AllKeys) {
    $headers[[string]$k] = ($Ctx.Request.Headers.GetValues($k) -join ', ')
  }
  $rec = [ordered]@{
    time          = (Get-Date).ToUniversalTime().ToString('o')
    listener_port = $Port
    path          = [string]$Ctx.Request.Url.AbsolutePath
    headers       = $headers
  }
  $line = $rec | ConvertTo-Json -Compress -Depth 5
  [System.IO.File]::AppendAllText($logFile, $line + "`n", [System.Text.Encoding]::UTF8)
}

function Send-Bytes {
  param(
    [System.Net.HttpListenerResponse]$Resp,
    [int]$Code,
    [byte[]]$Bytes,
    [string]$ContentType
  )
  $Resp.StatusCode = $Code
  if ($ContentType) { $Resp.ContentType = $ContentType }
  $Resp.ContentLength64 = $Bytes.Length
  if ($Bytes.Length -gt 0) { $Resp.OutputStream.Write($Bytes, 0, $Bytes.Length) }
}

function Send-Redirect {
  param(
    [System.Net.HttpListenerResponse]$Resp,
    [string]$Location
  )
  $Resp.StatusCode = 302
  # Literal header (no Uri parsing/normalisation by the server): the badloc
  # value must reach the client exactly as written for S5.
  $Resp.Headers.Set('Location', $Location)
  $Resp.ContentLength64 = 0
}

function Invoke-Route {
  param([System.Net.HttpListenerContext]$Ctx, [int]$Port)
  $path = [string]$Ctx.Request.Url.AbsolutePath
  $resp = $Ctx.Response
  switch ($path) {
    '/start'           { Send-Redirect $resp 'http://172.18.122.201:18171/final' }
    '/start-cross'     { Send-Redirect $resp 'http://lab201:18172/final' }
    '/setup-start.exe' { Send-Redirect $resp 'http://lab201:18172/setup.exe' }
    '/setup-start'     { Send-Redirect $resp 'http://lab201:18172/setup.exe' }
    '/setup-same.exe' {
      # S6: relative same-host redirect (resolves against the current URL,
      # so hop 2 stays on 172.18.122.201:18171). Literal header, no parsing.
      Send-Redirect $resp '/setup.exe'
    }
    '/setup.exe' {
      if (Test-Path -LiteralPath $exePath) {
        Send-Bytes $resp 200 ([System.IO.File]::ReadAllBytes($exePath)) 'application/octet-stream'
      } else {
        Send-Bytes $resp 500 ([System.Text.Encoding]::ASCII.GetBytes('setup.exe not generated')) 'text/plain'
      }
    }
    '/badloc' {
      Send-Redirect $resp 'https://user:LEAKME617@evil.example/%zz?sig=LEAKQ617'
    }
    '/final' {
      Send-Bytes $resp 200 $script:Payload 'text/plain'
    }
    default {
      Send-Bytes $resp 404 ([System.Text.Encoding]::ASCII.GetBytes('not found')) 'text/plain'
    }
  }
}

Set-Content -LiteralPath $pidFile -Value ([string]$PID) -Encoding Ascii
foreach ($f in @($readyFile, $stopFile)) {
  Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
}

$listenerA = New-Object System.Net.HttpListener
$listenerA.Prefixes.Add('http://+:18171/')
$listenerB = New-Object System.Net.HttpListener
$listenerB.Prefixes.Add('http://+:18172/')

try {
  $listenerA.Start()
  $listenerB.Start()
  Set-Content -LiteralPath $readyFile -Value ([string]$PID) -Encoding Ascii

  # Persistent pending BeginGetContext per listener: on timeout we simply
  # re-wait on the SAME async operations (issuing fresh ones would orphan
  # the pending request). Sequential handling: one request at a time.
  #
  # WaitAny semantics on Windows PowerShell 5.1 (proven on LAB 201,
  # logs/diag2-out.txt): timeout returns 258 (WAIT_TIMEOUT), tasks stay
  # incomplete. [System.Threading.WaitHandle]::Timeout does NOT exist as
  # a usable constant there (evaluates to $null), so the previous check
  # `if ($wait -eq [WaitHandle]::Timeout) { continue }` never fired and
  # EndGetContext blocked forever on an incomplete task. Fix: only 0/1
  # are signaled indexes; anything else (258 included) is a timeout ->
  # loop back and recheck deadline/stop-file. EndGetContext is called
  # ONLY for a task whose IsCompleted is $true (signaled => completed),
  # re-verified immediately before the call as a hard guard.
  $taskA = $listenerA.BeginGetContext($null, $null)
  $taskB = $listenerB.BeginGetContext($null, $null)
  $deadline = (Get-Date).AddMinutes($DeadlineMinutes)

  while ((Get-Date) -lt $deadline) {
    if (Test-Path -LiteralPath $stopFile) { break }
    $wait = [System.Threading.WaitHandle]::WaitAny(
      @($taskA.AsyncWaitHandle, $taskB.AsyncWaitHandle), 1000)
    if ($wait -notin @(0, 1)) { continue }

    if ($wait -eq 0) {
      if (-not $taskA.IsCompleted) { continue }
      $ctx  = $listenerA.EndGetContext($taskA)
      $port = 18171
      $taskA = $listenerA.BeginGetContext($null, $null)
    } else {
      if (-not $taskB.IsCompleted) { continue }
      $ctx  = $listenerB.EndGetContext($taskB)
      $port = 18172
      $taskB = $listenerB.BeginGetContext($null, $null)
    }

    try {
      Invoke-Route $ctx $port
    } catch {
      try {
        Add-Content -LiteralPath $errLog -Value ("{0} port={1} error: {2}" -f (Get-Date -Format o), $port, $_.Exception.Message)
      } catch {}
    }
    # Log AFTER routing but in its own guard: a logging failure must never
    # prevent serving the request, and the context is still open here.
    try {
      Write-RequestLog $ctx $port
    } catch {
      try {
        Add-Content -LiteralPath $errLog -Value ("{0} port={1} log-error: {2}" -f (Get-Date -Format o), $port, $_.Exception.Message)
      } catch {}
    }
    try { $ctx.Response.OutputStream.Close() } catch {}
    try { $ctx.Response.Close() } catch {}
  }
} catch {
  try {
    Add-Content -LiteralPath $errLog -Value ("{0} fatal: {1}" -f (Get-Date -Format o), $_.Exception.Message)
  } catch {}
  throw
} finally {
  try { $listenerA.Stop() } catch {}
  try { $listenerB.Stop() } catch {}
  try { $listenerA.Close() } catch {}
  try { $listenerB.Close() } catch {}
  Remove-Item -LiteralPath $readyFile -Force -ErrorAction SilentlyContinue
}
