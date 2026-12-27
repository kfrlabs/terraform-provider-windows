// Shared target-side download fragment (issues #174, #572).
//
// Both windows_legacy_package (installer fetch) and windows_file
// (download_on = "target") download over HTTPS from PowerShell running on
// the managed host. The fragment below is the single implementation every
// such download must use, because getting TLS right differs between the
// two PowerShell editions and the persistent REPL shares one process
// across all calls of a run:
//
//   - PowerShell 7 (pwsh.exe, the persistent transport) downloads through
//     HttpClient and IGNORES System.Net.ServicePointManager entirely. The
//     only way to skip certificate validation there is the handler's
//     ServerCertificateCustomValidationCallback; the PS 5.1 validation
//     callback is a silent no-op.
//   - Windows PowerShell 5.1 downloads through System.Net: the callback
//     honours insecure_skip_verify, and TLS 1.2 must be ensured without
//     dropping the protocols the host already allows — and definitely
//     without enabling the broken TLS 1.0/1.1. HttpClientHandler on
//     .NET Framework honours the same ServicePointManager settings.
//   - Both the protocol set and the validation callback are process-global.
//     The fragment saves and restores both in finally, so a download never
//     leaks a bypass or a narrowed protocol set into later operations.
//
// #572: the body is streamed to disk chunk-by-chunk with a byte counter
// and aborted (partial file removed) once maxBytes is exceeded, so a
// hostile or endless source_url cannot fill the target volume before
// any checksum check runs. The HttpClient timeout is infinite: the
// provider operation context (resource timeouts) bounds the download's
// duration, exactly as it bounds every other remote call.
package winclient

import (
	"fmt"
	"strconv"
	"strings"
)

// targetDownloadMaxBytes caps every target-side download at 1 GiB
// (#572): generous enough for legitimate payloads (installers,
// large target-mode files — whose content never enters state, so the
// provider-side FileMaxContentBytes does NOT apply there), finite
// enough that a streaming URL cannot fill the target volume. The
// cap is documented in both resources' source_url descriptions.
const targetDownloadMaxBytes int64 = 1 << 30

// targetFreeSpaceMinBytes is the minimum free-space headroom on the target's
// system drive that the tool-managed install resources (winget package,
// PowerShell module, capability, language pack, feature) require before
// starting their install tool (#662). It is a preflight floor, NOT a hard
// cap: payloads are tool-managed, so a payload larger than the free
// headroom can still fill the volume mid-operation; the operation timeout
// bounds the duration of such a fill, nothing bounds the payload size.
// Contrast windows_file / windows_legacy_package above, whose downloads are
// hard-capped at targetDownloadMaxBytes. The PowerShell literal in
// psWinclientFreeDiskGuard must match this value (pinned by test).
const targetFreeSpaceMinBytes int64 = 1 << 30

// psWinclientFreeDiskGuard defines Assert-WCFreeDiskSpace, shared by the
// five tool-managed install resources (#662). It returns $true when the
// system drive has at least targetFreeSpaceMinBytes free; otherwise it
// emits an 'insufficient_disk_space' Emit-Err envelope (numbers only, no
// secrets in detail or context) and returns $false so the caller aborts
// before invoking the install tool. An undeterminable free space also fails
// closed with the same kind. The literal below must equal
// targetFreeSpaceMinBytes.
const psWinclientFreeDiskGuard = `
function Assert-WCFreeDiskSpace {
  $requiredBytes = [int64]1073741824
  $freeBytes = [int64]0
  try {
    $freeBytes = [System.IO.DriveInfo]::new($env:SystemDrive).AvailableFreeSpace
  } catch {
    Emit-Err 'insufficient_disk_space' ('Could not determine free disk space on system drive ' + $env:SystemDrive + ': ' + $_.Exception.Message) @{ drive = [string]$env:SystemDrive }
    return $false
  }
  if ($freeBytes -lt $requiredBytes) {
    Emit-Err 'insufficient_disk_space' ('Insufficient free disk space on system drive ' + $env:SystemDrive + ': ' + $freeBytes + ' bytes free, ' + $requiredBytes + ' bytes required (minimum 1 GiB headroom on the system drive).') @{ drive = [string]$env:SystemDrive; free_bytes = [string]$freeBytes; required_bytes = [string]$requiredBytes }
    return $false
  }
  return $true
}
`

// psInvokeDownload returns a PowerShell try/finally fragment that streams
// urlExpr to outFileExpr, aborting and removing the partial file once
// maxBytes is exceeded. All four expression arguments are PowerShell
// expressions evaluated on the target:
//
//   - urlExpr: the URL to fetch.
//   - headersExpr: extra request headers as a hashtable expression, or ""
//     to omit.
//   - skipVerifyExpr: boolean expression honouring insecure_skip_verify.
//   - outFileExpr: destination file expression.
//
// Callers embed the fragment inside their own try/catch: download failures
// surface as terminating errors for the caller's catch to translate into
// an Emit-Err envelope.
func psInvokeDownload(urlExpr, headersExpr, skipVerifyExpr, outFileExpr string, maxBytes int64) string {
	maxLit := strconv.FormatInt(maxBytes, 10)
	var sb strings.Builder
	sb.WriteString("$__wcPrevProto = [System.Net.ServicePointManager]::SecurityProtocol\n")
	sb.WriteString("$__wcPrevCB = [System.Net.ServicePointManager]::ServerCertificateValidationCallback\n")
	sb.WriteString("$__wcSkipTlsVerify = (" + skipVerifyExpr + ")\n")
	sb.WriteString("$__wcIsCore = $PSVersionTable.PSEdition -eq 'Core'\n")
	sb.WriteString("$__wcHandler = $null; $__wcClient = $null; $__wcResp = $null; $__wcStream = $null; $__wcFs = $null\n")
	sb.WriteString("try {\n")
	sb.WriteString("  if (-not $__wcIsCore) {\n")
	sb.WriteString("    [System.Net.ServicePointManager]::SecurityProtocol = $__wcPrevProto -bor [System.Net.SecurityProtocolType]::Tls12\n")
	sb.WriteString("    if ($__wcSkipTlsVerify) { [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }\n")
	// Windows PowerShell 5.1 does not preload System.Net.Http
	// (verified on LAB 203: HttpClientHandler type not found without
	// it); pwsh 7 loads it by default. Loading is idempotent.
	sb.WriteString("    Add-Type -AssemblyName System.Net.Http\n")
	sb.WriteString("  }\n")
	sb.WriteString("  $__wcHandler = New-Object System.Net.Http.HttpClientHandler\n")
	sb.WriteString("  $__wcHandler.MaxAutomaticRedirections = 5\n")
	sb.WriteString("  $__wcHandler.AutomaticDecompression = [System.Net.DecompressionMethods]::GZip -bor [System.Net.DecompressionMethods]::Deflate\n")
	// Core: the native DangerousAcceptAnyServerCertificateValidator
	// delegate — a scriptblock assigned to the callback property does
	// not take effect inside the persistent REPL session (CI
	// SelfSignedTLS failure, #572 review). Desktop keeps the
	// scriptblock (and the ServicePointManager callback above covers
	// the Framework handler regardless).
	sb.WriteString("  if ($__wcSkipTlsVerify) {\n")
	// DangerousAcceptAnyServerCertificateValidator is a static
	// PROPERTY returning the always-true delegate (not a method):
	// verified by reflection on pwsh 7.4 (.NET 8) — method-style
	// invocation fails host-side ("does not contain a method named").
	sb.WriteString("    if ($__wcIsCore) { $__wcHandler.ServerCertificateCustomValidationCallback = [System.Net.Http.HttpClientHandler]::DangerousAcceptAnyServerCertificateValidator }\n")
	sb.WriteString("    else { $__wcHandler.ServerCertificateCustomValidationCallback = { $true } }\n")
	sb.WriteString("  }\n")
	sb.WriteString("  $__wcClient = New-Object System.Net.Http.HttpClient($__wcHandler)\n")
	sb.WriteString("  $__wcClient.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan\n")
	sb.WriteString("  $__wcHasUA = $false\n")
	if headersExpr != "" {
		sb.WriteString("  $__wcHeaders = " + headersExpr + "\n")
		sb.WriteString("  foreach ($__wcKey in @($__wcHeaders.Keys)) {\n")
		sb.WriteString("    if ($__wcKey -ieq 'User-Agent') { $__wcHasUA = $true }\n")
		sb.WriteString("    if (-not $__wcClient.DefaultRequestHeaders.TryAddWithoutValidation([string]$__wcKey, [string]$__wcHeaders[$__wcKey])) { throw ('invalid HTTP header: ' + $__wcKey) }\n")
		sb.WriteString("  }\n")
	}
	// Invoke-WebRequest sent a PowerShell User-Agent; endpoints that
	// filter on UA must keep working (#572 review).
	sb.WriteString("  if (-not $__wcHasUA) { $__wcClient.DefaultRequestHeaders.TryAddWithoutValidation('User-Agent', 'PowerShell') | Out-Null }\n")
	fmt.Fprintf(&sb, "  $__wcResp = $__wcClient.GetAsync(%s, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()\n", urlExpr)
	sb.WriteString("  try {\n")
	sb.WriteString("    if (-not $__wcResp.IsSuccessStatusCode) { throw ('download failed with HTTP ' + [int]$__wcResp.StatusCode + ' (' + $__wcResp.ReasonPhrase + ')') }\n")
	sb.WriteString("    $__wcStream = $__wcResp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()\n")
	sb.WriteString("    $__wcFs = [System.IO.File]::Create(" + outFileExpr + ")\n")
	sb.WriteString("    try {\n")
	sb.WriteString("      $__wcBuf = New-Object byte[] 65536\n")
	sb.WriteString("      $__wcTotal = [int64]0\n")
	sb.WriteString("      while (($__wcRead = $__wcStream.Read($__wcBuf, 0, $__wcBuf.Length)) -gt 0) {\n")
	sb.WriteString("        $__wcTotal += $__wcRead\n")
	fmt.Fprintf(&sb, "        if ($__wcTotal -gt %s) { throw ('download exceeded maximum size of %s bytes (aborted after ' + $__wcTotal + ' bytes)') }\n", maxLit, maxLit)
	sb.WriteString("        $__wcFs.Write($__wcBuf, 0, $__wcRead)\n")
	sb.WriteString("      }\n")
	sb.WriteString("      $__wcFs.Close()\n")
	sb.WriteString("    } catch {\n")
	sb.WriteString("      if ($__wcFs) { try { $__wcFs.Close() } catch {} }\n")
	sb.WriteString("      Remove-Item -LiteralPath " + outFileExpr + " -Force -ErrorAction SilentlyContinue\n")
	sb.WriteString("      throw\n")
	sb.WriteString("    }\n")
	sb.WriteString("  } finally {\n")
	sb.WriteString("    if ($__wcStream) { try { $__wcStream.Dispose() } catch {} }\n")
	sb.WriteString("    if ($__wcResp) { try { $__wcResp.Dispose() } catch {} }\n")
	sb.WriteString("  }\n")
	sb.WriteString("} finally {\n")
	// Restore process-globals FIRST (#572 review): a throwing Dispose
	// must never skip the restore and leak the TLS bypass / widened
	// protocol set into the shared persistent process.
	sb.WriteString("  [System.Net.ServicePointManager]::SecurityProtocol = $__wcPrevProto\n")
	sb.WriteString("  [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $__wcPrevCB\n")
	sb.WriteString("  if ($__wcClient) { try { $__wcClient.Dispose() } catch {} }\n")
	sb.WriteString("  if ($__wcHandler) { try { $__wcHandler.Dispose() } catch {} }\n")
	sb.WriteString("}")
	return sb.String()
}
