// Package winclient: windows_file CRUD implementation over SSH.
//
// Transport invariants (spec T-1..T-4):
//   - File content NEVER appears in the script body. It is streamed as ASCII
//     base64 on stdin via RunPowerShellWithInput and read back with
//     [Console]::In.ReadToEnd(). This keeps psQuote off megabyte payloads,
//     avoids the x4 blow-up of the UTF-16LE base64 script encoding, preserves
//     exact binary fidelity, and keeps the bytes out of -EncodedCommand.
//   - Writes are atomic: content lands in "<dir>\.tf-<guid>.tmp" and is then
//     swapped in. A crash mid-write never leaves a truncated target (EC-13).
//   - Replace() is used when the target already exists because it PRESERVES the
//     destination security descriptor. This is what stops windows_file from
//     clobbering an ACL owned by windows_file_acl (EC-15).
//   - Sharing violations are retried with backoff before surfacing file_locked
//     (EC-7); on Windows this is the dominant source of flaky file writes.
//
// Security invariants:
//   - Every user-supplied string reaching a script goes through psQuote.
//     The content base64 is validated Go-side before transport.
//   - source_url_headers is Sensitive and NEVER appears in the script body.
//     It travels as JSON on stdin via RunPowerShellWithInput and is decoded
//     remote-side with [Console]::In.ReadToEnd() | ConvertFrom-Json
//     (multi-line safe); a parse failure is invalid_input without echo.
package winclient

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
)

// Compile-time assertion: FileClientImpl satisfies FileClient.
var _ FileClient = (*FileClientImpl)(nil)

// FileClientImpl is the PowerShell/SSH-backed FileClient.
type FileClientImpl struct {
	c *Client
}

// NewFileClient constructs a FileClientImpl wrapping the given SSH Client.
func NewFileClient(c *Client) *FileClientImpl {
	return &FileClientImpl{c: c}
}

// psFileHeader holds every PowerShell helper shared by the file scripts.
const psFileHeader = psEnvelopePrelude + psFileHeaderRemainder

// psFileHeaderRemainder Classify-FileError, retry and hash helpers stay here; envelope emitters come from the prelude. Emit-OK depth 16->8: payloads are flat dicts and string lists (depth <= 3).
const psFileHeaderRemainder = `
# Classify-FileError maps a .NET exception to a FileErrorKind. Win32 codes are
# read from HResult rather than from message text so the mapping is immune to
# the locale of the target host.
function Classify-FileError($Rec) {
  $ex = $Rec.Exception
  while ($null -ne $ex -and $ex -is [System.Management.Automation.MethodInvocationException] -and $null -ne $ex.InnerException) {
    $ex = $ex.InnerException
  }
  if ($ex -is [System.UnauthorizedAccessException])   { return 'permission_denied' }
  if ($ex -is [System.IO.DirectoryNotFoundException]) { return 'path_not_found' }
  if ($ex -is [System.IO.FileNotFoundException])      { return 'not_found' }
  if ($ex -is [System.IO.PathTooLongException])       { return 'invalid_input' }
  if ($ex -is [System.Net.WebException])              { return 'download_failed' }
  if ($ex.GetType().FullName -eq 'Microsoft.PowerShell.Commands.HttpResponseException') { return 'download_failed' }
  if ($ex -is [System.IO.IOException]) {
    $code = 0
    try { $code = [int]($ex.HResult -band 0xFFFF) } catch { $code = 0 }
    switch ($code) {
      2   { return 'not_found' }          # ERROR_FILE_NOT_FOUND
      3   { return 'path_not_found' }     # ERROR_PATH_NOT_FOUND
      5   { return 'permission_denied' }  # ERROR_ACCESS_DENIED
      32  { return 'file_locked' }        # ERROR_SHARING_VIOLATION
      33  { return 'file_locked' }        # ERROR_LOCK_VIOLATION
      39  { return 'disk_full' }          # ERROR_HANDLE_DISK_FULL
      112 { return 'disk_full' }          # ERROR_DISK_FULL
    }
    return 'unknown'
  }
  return 'unknown'
}

# Invoke-FileRetry retries only on sharing/lock violations (EC-7): 500ms, 1s, 2s.
function Invoke-FileRetry([scriptblock]$Action) {
  $delays = @(500, 1000, 2000)
  for ($i = 0; $i -le $delays.Length; $i++) {
    try { return (& $Action) }
    catch {
      if ((Classify-FileError $_) -eq 'file_locked' -and $i -lt $delays.Length) {
        Start-Sleep -Milliseconds $delays[$i]
        continue
      }
      throw
    }
  }
}

# Get-FileSha256 opens with FileShare::ReadWrite so hashing a file held open by
# another process (IIS, an antivirus) still succeeds.
function Get-FileSha256([string]$P) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  $fs  = [System.IO.File]::Open($P, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
  try { $h = $sha.ComputeHash($fs) } finally { $fs.Dispose(); $sha.Dispose() }
  $sb = New-Object System.Text.StringBuilder 64
  foreach ($b in $h) { [void]$sb.Append($b.ToString('x2')) }
  return $sb.ToString()
}

function Get-FileAttrList($A) {
  $out = New-Object System.Collections.ArrayList
  if ($A -band [System.IO.FileAttributes]::Archive)   { [void]$out.Add('archive') }
  if ($A -band [System.IO.FileAttributes]::Hidden)    { [void]$out.Add('hidden') }
  if ($A -band [System.IO.FileAttributes]::ReadOnly)  { [void]$out.Add('readonly') }
  if ($A -band [System.IO.FileAttributes]::System)    { [void]$out.Add('system') }
  if ($A -band [System.IO.FileAttributes]::Temporary) { [void]$out.Add('temporary') }
  return ,([string[]]$out.ToArray())
}

function Build-FileData([string]$P) {
  $fi = New-Object System.IO.FileInfo $P
  $fi.Refresh()
  return [ordered]@{
    found           = $true
    sha256          = (Get-FileSha256 $P)
    size_bytes      = [int64]$fi.Length
    last_write_time = $fi.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
    attributes      = (Get-FileAttrList $fi.Attributes)
  }
}

# Clear-FileReadOnly drops the ReadOnly flag so Replace/Delete can proceed (EC-6).
function Clear-FileReadOnly([string]$P) {
  if ([System.IO.File]::Exists($P)) {
    $a = [System.IO.File]::GetAttributes($P)
    if ($a -band [System.IO.FileAttributes]::ReadOnly) {
      [System.IO.File]::SetAttributes($P, ($a -bxor [System.IO.FileAttributes]::ReadOnly))
    }
  }
}

function Set-FileAttrs([string]$P, [string[]]$Wanted) {
  # Read-modify-write masked to the managed bits (archive/hidden/readonly/
  # system/temporary), mirroring Set-DirAttrs: bits we do not manage
  # (NotContentIndexed, Compressed, Encrypted, ReparsePoint, ...) round-trip
  # exactly as currently set, and SetAttributes is skipped entirely when
  # the result already matches, so they are not touched at all then.
  $cur = [System.IO.File]::GetAttributes($P)
  $managed = [System.IO.FileAttributes]::Archive -bor [System.IO.FileAttributes]::Hidden -bor [System.IO.FileAttributes]::ReadOnly -bor [System.IO.FileAttributes]::System -bor [System.IO.FileAttributes]::Temporary
  $val = $cur -band (-bnot $managed)
  foreach ($w in $Wanted) {
    switch ($w) {
      'archive'   { $val = $val -bor [System.IO.FileAttributes]::Archive }
      'hidden'    { $val = $val -bor [System.IO.FileAttributes]::Hidden }
      'readonly'  { $val = $val -bor [System.IO.FileAttributes]::ReadOnly }
      'system'    { $val = $val -bor [System.IO.FileAttributes]::System }
      'temporary' { $val = $val -bor [System.IO.FileAttributes]::Temporary }
    }
  }
  # Normal is only valid on its own: strip it when combined with any
  # other bit (a wanted or preserved unmanaged bit).
  if (($val -band [System.IO.FileAttributes]::Normal) -and ($val -ne [System.IO.FileAttributes]::Normal)) {
    $val = $val -band (-bnot [System.IO.FileAttributes]::Normal)
  }
  if ($val -ne $cur) {
    [System.IO.File]::SetAttributes($P, $val)
  }
}

# Reset-InheritedAcl is applied ONLY to a freshly created file: it drops any
# explicit ACE carried over from the temp file and restores pure inheritance
# from the parent directory. An existing target never goes through here, so an
# ACL managed by windows_file_acl survives a content update untouched (EC-15).
function Reset-InheritedAcl([string]$P) {
  try {
    $acl = Get-Acl -LiteralPath $P
    $acl.SetAccessRuleProtection($false, $false)
    foreach ($rule in @($acl.Access)) {
      if (-not $rule.IsInherited) { [void]$acl.RemoveAccessRule($rule) }
    }
    Set-Acl -LiteralPath $P -AclObject $acl
  } catch {
    # Non-fatal: the file is written, only inheritance normalisation failed.
  }
}
`

// psFileSetBody is the Set script template.
// Placeholders: @@PATH@@ @@ATTRS@@ @@OVERWRITE@@ @@CREATE_PARENTS@@
// @@EXPECT_SHA@@ @@ACQUIRE@@.
const psFileSetBody = `
& {
  $target = @@PATH@@
  $wanted = @@ATTRS@@
  try {
    if ([System.IO.Directory]::Exists($target)) {
      Emit-Err 'type_conflict' ('path exists and is a directory: ' + $target) @{ path = $target }
      return
    }
    $exists = [System.IO.File]::Exists($target)
    if ($exists -and -not @@OVERWRITE@@) {
      Emit-Err 'already_exists' ('file already exists and overwrite is false: ' + $target) @{ path = $target }
      return
    }
    $dir = [System.IO.Path]::GetDirectoryName($target)
    if ([string]::IsNullOrEmpty($dir)) {
      Emit-Err 'invalid_input' ('path has no parent directory: ' + $target) @{ path = $target }
      return
    }
    if (-not [System.IO.Directory]::Exists($dir)) {
      if (@@CREATE_PARENTS@@) {
        [void][System.IO.Directory]::CreateDirectory($dir)
      } else {
        Emit-Err 'path_not_found' ('parent directory does not exist: ' + $dir) @{ directory = $dir }
        return
      }
    }
    $tmp = [System.IO.Path]::Combine($dir, ('.tf-' + [guid]::NewGuid().ToString('N') + '.tmp'))
    try {
@@ACQUIRE@@
      $expect = @@EXPECT_SHA@@
      if ($expect -ne '') {
        $actual = Get-FileSha256 $tmp
        if ($actual -ne $expect) {
          Emit-Err 'checksum_mismatch' ('checksum mismatch: expected ' + $expect + ', got ' + $actual) @{ expected = $expect; actual = $actual }
          return
        }
      }
      if ($exists) {
        Clear-FileReadOnly $target
        # [NullString]::Value is required here: PowerShell marshals a bare
        # $null to an empty string for a [string] parameter, and Replace()
        # then rejects it with "The path is not of a legal form".
        Invoke-FileRetry { [System.IO.File]::Replace($tmp, $target, [NullString]::Value) }
      } else {
        Invoke-FileRetry { [System.IO.File]::Move($tmp, $target) }
        Reset-InheritedAcl $target
      }
      Set-FileAttrs $target $wanted
      Emit-OK (Build-FileData $target)
    } finally {
      if ([System.IO.File]::Exists($tmp)) {
        Clear-FileReadOnly $tmp
        [System.IO.File]::Delete($tmp)
      }
    }
  } catch {
    Emit-Err (Classify-FileError $_) $_.Exception.Message @{ path = $target }
  }
}
`

// psFileAcquireStdin reads the base64 payload streamed after the script on stdin.
const psFileAcquireStdin = `      $b64 = [Console]::In.ReadToEnd()
      if ($null -eq $b64) { $b64 = '' }
      $bytes = [Convert]::FromBase64String($b64.Trim())
      [System.IO.File]::WriteAllBytes($tmp, $bytes)`

// psFileAcquireStdinHeaders reads the download header map streamed as JSON
// on stdin (Sensitive: never embedded in the script body) and materialises
// it as $__wcHeaders for the download fragment below. A JSON parse failure
// is invalid_input and never echoes the payload. An empty stdin document
// means no headers.
const psFileAcquireStdinHeaders = `      try {
        $__wcHeadersRaw = [Console]::In.ReadToEnd()
        $__wcHeaders = @{}
        if (-not [string]::IsNullOrWhiteSpace($__wcHeadersRaw)) {
          $__wcParsed = ($__wcHeadersRaw | ConvertFrom-Json)
          if ($null -ne $__wcParsed) {
            if (($__wcParsed -is [System.Collections.IDictionary]) -or ($__wcParsed -is [System.Management.Automation.PSCustomObject])) {
              foreach ($__wcProp in $__wcParsed.PSObject.Properties) { $__wcHeaders[$__wcProp.Name] = [string]$__wcProp.Value }
            } else {
              Emit-Err 'invalid_input' 'invalid download headers payload on stdin' @{}
              return
            }
          }
        }
      } catch {
        Emit-Err 'invalid_input' 'invalid download headers payload on stdin' @{}
        return
      }`

// psFileAcquireDownload downloads on the target host (download_on = "target").
// Placeholders: @@URL@@, @@DOWNLOAD@@.
//
// Headers are NOT a placeholder here: they arrive as JSON on stdin (see
// psFileAcquireStdinHeaders) and are passed to the shared fragment as the
// $__wcHeaders variable. The URL is interpolated for the download itself;
// the error context uses a separate redacted rendering (scheme, host and
// path only — see RedactSourceURL) so userinfo/query/fragment can never
// reach the Emit-Err envelope (#617).
//
// The download itself is psInvokeDownload (see download.go): a single
// TLS-safe implementation shared with windows_legacy_package, honouring
// insecure_skip_verify on both PowerShell editions and restoring the
// process-global protocol/callback state afterwards. Download failures are
// terminating errors for the caller's catch to translate.
const psFileAcquireDownload = `      try {
@@DOWNLOAD@@
      } catch {
        Emit-Err 'download_failed' $_.Exception.Message @{ url = @@URL@@ }
        return
      }`

// psFileAcquireDownloadBody renders psFileAcquireDownload for one download:
// TLS handling comes from the shared helper, headers/skip expressions from
// the caller. urlExpr is the (original) URL expression the download
// fetches; redactedURLExpr is interpolated ONLY into the Emit-Err context
// and must be a redacted rendering (see RedactSourceURL) so credentials in
// userinfo or signed query strings never reach an error (#617).
func psFileAcquireDownloadBody(urlExpr, redactedURLExpr, headersExpr, skipTLSExpr string) string {
	return strings.NewReplacer(
		"@@URL@@", redactedURLExpr,
		"@@DOWNLOAD@@", psInvokeDownload(urlExpr, headersExpr, skipTLSExpr, "$tmp", targetDownloadMaxBytes),
	).Replace(psFileAcquireDownload)
}

// psFileReadBody is the Read script template. Placeholder: @@PATH@@.
// It returns metadata only and never transfers file bytes (decision D-1).
const psFileReadBody = `
& {
  $target = @@PATH@@
  try {
    if ([System.IO.Directory]::Exists($target)) {
      Emit-Err 'type_conflict' ('path exists and is a directory: ' + $target) @{ path = $target }
      return
    }
    if (-not [System.IO.File]::Exists($target)) {
      Emit-OK @{ found = $false }
      return
    }
    Emit-OK (Build-FileData $target)
  } catch {
    Emit-Err (Classify-FileError $_) $_.Exception.Message @{ path = $target }
  }
}
`

// psFileReadContentBody backs ImportState only. Placeholders: @@PATH@@ @@MAXBYTES@@.
const psFileReadContentBody = `
& {
  $target = @@PATH@@
  try {
    if ([System.IO.Directory]::Exists($target)) {
      Emit-Err 'type_conflict' ('path exists and is a directory: ' + $target) @{ path = $target }
      return
    }
    if (-not [System.IO.File]::Exists($target)) {
      Emit-OK @{ found = $false }
      return
    }
    $fi = New-Object System.IO.FileInfo $target
    $fi.Refresh()
    if ([int64]$fi.Length -gt @@MAXBYTES@@) {
      Emit-OK @{ found = $true; truncated = $true; size_bytes = [int64]$fi.Length; sha256 = (Get-FileSha256 $target); content_base64 = '' }
      return
    }
    $bytes = [System.IO.File]::ReadAllBytes($target)
    Emit-OK @{ found = $true; truncated = $false; size_bytes = [int64]$bytes.Length; sha256 = (Get-FileSha256 $target); content_base64 = [Convert]::ToBase64String($bytes) }
  } catch {
    Emit-Err (Classify-FileError $_) $_.Exception.Message @{ path = $target }
  }
}
`

// psFileDeleteBody is the Delete script template. Placeholder: @@PATH@@.
const psFileDeleteBody = `
& {
  $target = @@PATH@@
  try {
    if ([System.IO.Directory]::Exists($target)) {
      Emit-Err 'type_conflict' ('path exists and is a directory: ' + $target) @{ path = $target }
      return
    }
    if (-not [System.IO.File]::Exists($target)) {
      Emit-OK @{ deleted = $false; reason = 'not_found' }
      return
    }
    Clear-FileReadOnly $target
    Invoke-FileRetry { [System.IO.File]::Delete($target) }
    Emit-OK @{ deleted = $true }
  } catch {
    Emit-Err (Classify-FileError $_) $_.Exception.Message @{ path = $target }
  }
}
`

// runFilePowerShell is the package-level hook for test substitution.
// When stdin is empty the plain RunPowerShell path is used.
var runFilePowerShell = func(ctx context.Context, c *Client, script, stdin string) (string, string, error) {
	if stdin == "" {
		return c.RunPowerShell(ctx, script)
	}
	return c.RunPowerShellWithInput(ctx, script, stdin)
}

// filePSResponse is the parsed JSON envelope for file operations. It aliases
// the shared Envelope type so every resource parses the same shape through
// runEnvelope (#198).
type filePSResponse = Envelope

// fileDataPayload mirrors the JSON object returned by the Set/Read scripts.
// Attributes is json.RawMessage because ConvertTo-Json serialises a
// single-element [string[]] as a bare string.
type fileDataPayload struct {
	Found         bool            `json:"found"`
	SHA256        string          `json:"sha256"`
	SizeBytes     int64           `json:"size_bytes"`
	LastWriteTime string          `json:"last_write_time"`
	Attributes    json.RawMessage `json:"attributes"`
	Truncated     bool            `json:"truncated"`
	ContentBase64 string          `json:"content_base64"`
}

// runScript executes a PS script and parses the JSON envelope through the
// shared runEnvelope helper (#198). stdin carries the file bytes for the
// content-bearing paths, or the download header JSON for target-side
// downloads, and is never copied into error context or logs.
func (f *FileClientImpl) runScript(ctx context.Context, op, script, stdin string) (*filePSResponse, error) {
	baseContext := map[string]string{"host": f.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runFilePowerShell(ctx, f.c, full, stdin)
		},
		op, script, stdin, baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, &FileError{Resource: "windows_file",
			Kind:    FileErrorUnknown,
			Message: eerr.Message,
			Cause:   eerr.Cause,
			Context: eerr.Context,
		}
	}
	return resp, &FileError{Resource: "windows_file", Kind: string(mapFileErrorKind(eerr.RemoteKind)), Message: eerr.Message, Context: eerr.Context}
}

// mapFileErrorKind translates the PS-side "kind" string to a typed FileErrorKind.
func mapFileErrorKind(k string) FileErrorKind {
	switch k {
	case string(FileErrorNotFound), string(FileErrorAlreadyExists), string(FileErrorTypeConflict),
		string(FileErrorPathNotFound), string(FileErrorPermission), string(FileErrorLocked),
		string(FileErrorDiskFull), string(FileErrorDownloadFailed), string(FileErrorChecksumMismatch),
		string(FileErrorInvalidInput):
		return FileErrorKind(k)
	default:
		return FileErrorUnknown
	}
}

// parseFileDataPayload converts the JSON data blob into a *FileState.
// Returns (nil, nil) when found=false.
func parseFileDataPayload(raw json.RawMessage, path string) (*FileState, error) {
	if raw == nil || string(raw) == "null" {
		return nil, nil
	}
	var payload fileDataPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, &FileError{Resource: "windows_file", Kind: FileErrorUnknown, Message: "failed to parse file payload", Cause: err}
	}
	if !payload.Found {
		return nil, nil
	}
	attrs, err := parseMultiStringPayload(payload.Attributes)
	if err != nil {
		return nil, &FileError{Resource: "windows_file", Kind: FileErrorUnknown, Message: err.Error()}
	}
	return &FileState{
		Path:          path,
		SHA256:        payload.SHA256,
		SizeBytes:     payload.SizeBytes,
		LastWriteTime: payload.LastWriteTime,
		Attributes:    attrs,
	}, nil
}

// buildFileSetScript renders the Set script and returns it together with the
// stdin payload: the base64 content for provider-side uploads, or the header
// JSON for target-side downloads.
func buildFileSetScript(input FileInput) (script, stdin string, err error) {
	if strings.TrimSpace(input.Path) == "" {
		return "", "", &FileError{Resource: "windows_file", Kind: FileErrorInvalidInput, Message: "path must not be empty"}
	}
	attrs, err := NormaliseFileAttributes(input.Attributes)
	if err != nil {
		return "", "", err
	}

	var acquire string
	expectSHA := input.SourceURLSHA256

	if input.DownloadOnTarget {
		if input.SourceURL == "" {
			return "", "", &FileError{Resource: "windows_file", Kind: FileErrorInvalidInput,
				Message: `download_on = "target" requires source_url`}
		}
		if expectSHA == "" {
			return "", "", &FileError{Resource: "windows_file", Kind: FileErrorInvalidInput,
				Message: `download_on = "target" requires source_url_sha256: without a pinned checksum the provider cannot verify what the host downloaded`}
		}
		// source_url_headers is Sensitive: it travels as JSON on stdin,
		// never as an embedded hashtable literal. The URL stays in the
		// script body for the download itself, but the error context
		// interpolates only its redacted form (#617).
		headersJSON, merr := json.Marshal(input.SourceURLHeaders)
		if merr != nil {
			return "", "", &FileError{Resource: "windows_file", Kind: FileErrorInvalidInput,
				Message: "cannot encode source_url_headers", Cause: merr}
		}
		acquire = psFileAcquireStdinHeaders + "\n" + psFileAcquireDownloadBody(
			psQuote(input.SourceURL),
			psQuote(RedactSourceURL(input.SourceURL)),
			"$__wcHeaders",
			"$"+psBool(input.SourceURLInsecureSkipVerify),
		)
		stdin = string(headersJSON)
	} else {
		if _, verr := ValidateFileContentBase64(input.ContentBase64); verr != nil {
			return "", "", verr
		}
		acquire = psFileAcquireStdin
		stdin = input.ContentBase64
	}

	body := strings.NewReplacer(
		"@@PATH@@", psQuote(input.Path),
		"@@ATTRS@@", "[string[]]"+psQuoteList(attrs),
		"@@OVERWRITE@@", "$"+psBool(input.Overwrite),
		"@@CREATE_PARENTS@@", "$"+psBool(input.CreateParents),
		"@@EXPECT_SHA@@", psQuote(strings.ToLower(expectSHA)),
		"@@ACQUIRE@@", acquire,
	).Replace(psFileSetBody)

	return psFileHeader + "\n" + body, stdin, nil
}

// Set implements FileClient.Set.
func (f *FileClientImpl) Set(ctx context.Context, input FileInput) (*FileState, error) {
	script, stdin, err := buildFileSetScript(input)
	if err != nil {
		return nil, err
	}
	resp, err := f.runScript(ctx, "set", script, stdin)
	if err != nil {
		return nil, err
	}
	state, err := parseFileDataPayload(resp.Data, input.Path)
	if err != nil {
		return nil, err
	}
	if state == nil {
		return nil, &FileError{Resource: "windows_file", Kind: FileErrorUnknown,
			Message: "set reported success but returned no file state",
			Context: map[string]string{"path": input.Path}}
	}
	return state, nil
}

// Read implements FileClient.Read. Metadata only, never file bytes (D-1).
// Returns (nil, nil) when the file does not exist (EC-4).
func (f *FileClientImpl) Read(ctx context.Context, path string) (*FileState, error) {
	script := psFileHeader + "\n" + strings.NewReplacer("@@PATH@@", psQuote(path)).Replace(psFileReadBody)
	resp, err := f.runScript(ctx, "read", script, "")
	if err != nil {
		if IsFileError(err, FileErrorNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return parseFileDataPayload(resp.Data, path)
}

// ReadContent implements FileClient.ReadContent.
//
// Reserved for ImportState (decision (b)): it is the only code path allowed to
// pull file bytes back over SSH, and it refuses to do so above maxBytes,
// reporting Truncated instead.
func (f *FileClientImpl) ReadContent(ctx context.Context, path string, maxBytes int64) (*FileContent, error) {
	if maxBytes <= 0 {
		maxBytes = FileImportMaxBytes
	}
	script := psFileHeader + "\n" + strings.NewReplacer(
		"@@PATH@@", psQuote(path),
		"@@MAXBYTES@@", strconv.FormatInt(maxBytes, 10),
	).Replace(psFileReadContentBody)

	resp, err := f.runScript(ctx, "read_content", script, "")
	if err != nil {
		if IsFileError(err, FileErrorNotFound) {
			return nil, nil
		}
		return nil, err
	}
	if resp.Data == nil || string(resp.Data) == "null" {
		return nil, nil
	}
	var payload fileDataPayload
	if jerr := json.Unmarshal(resp.Data, &payload); jerr != nil {
		return nil, &FileError{Resource: "windows_file", Kind: FileErrorUnknown, Message: "failed to parse file content payload", Cause: jerr}
	}
	if !payload.Found {
		return nil, nil
	}
	return &FileContent{
		ContentBase64: payload.ContentBase64,
		SizeBytes:     payload.SizeBytes,
		SHA256:        payload.SHA256,
		Truncated:     payload.Truncated,
	}, nil
}

// Delete implements FileClient.Delete. Idempotent (EC-12).
func (f *FileClientImpl) Delete(ctx context.Context, path string) error {
	script := psFileHeader + "\n" + strings.NewReplacer("@@PATH@@", psQuote(path)).Replace(psFileDeleteBody)
	if _, err := f.runScript(ctx, "delete", script, ""); err != nil {
		if IsFileError(err, FileErrorNotFound) {
			return nil
		}
		return err
	}
	return nil
}
