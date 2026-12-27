// Package winclient: Windows environment variable CRUD implementation over SSH.
//
// Uses the .NET Microsoft.Win32.Registry API via PowerShell (ADR-EV-1).
// Scripts emit a JSON envelope (Emit-OK/Emit-Err) for locale-independent,
// machine-parseable output.
//
// Security invariants:
//   - Name, subkey and scope are interpolated via psQuote (single-quoted PS
//     literal) — no raw concatenation of user input. The value is a secret
//     payload and never enters the script body: per the psquote.go
//     invariant it travels as JSON on stdin via RunPowerShellWithInput
//     (#664), in both plain and write-only modes.
//   - Scripts are sent via -EncodedCommand (UTF-16LE base64) by Client.RunPowerShell.
//   - WM_SETTINGCHANGE broadcast failure is non-fatal (ADR-EV-2).
package winclient

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// Compile-time assertion: EnvVarClientImpl satisfies EnvVarClient.
var _ EnvVarClient = (*EnvVarClientImpl)(nil)

// EnvVarClientImpl is the PowerShell/SSH-backed EnvVarClient.
type EnvVarClientImpl struct {
	c *Client
}

// NewEnvVarClient constructs an EnvVarClientImpl wrapping the given SSH Client.
func NewEnvVarClient(c *Client) *EnvVarClientImpl {
	return &EnvVarClientImpl{c: c}
}

// registryPathForScope returns the .NET hive identifier and the subkey path
// for the given scope. Returns an error for unknown scope values.
//
//	machine -> ("LocalMachine", "SYSTEM\CurrentControlSet\Control\Session Manager\Environment")
//	user    -> ("CurrentUser",  "Environment")
func registryPathForScope(scope EnvVarScope) (hiveIdent string, subkeyPath string, err error) {
	switch scope {
	case EnvVarScopeMachine:
		return "LocalMachine",
			`SYSTEM\CurrentControlSet\Control\Session Manager\Environment`,
			nil
	case EnvVarScopeUser:
		return "CurrentUser", "Environment", nil
	default:
		return "", "", fmt.Errorf("winclient: unknown EnvVarScope %q", scope)
	}
}

// psEnvVarHeader is prepended to every env-var script.
// Defines Emit-OK, Emit-Err, and Send-EnvBroadcast helpers.
//
// Send-EnvBroadcast compiles an inline C# P/Invoke for SendMessageTimeout
// (user32.dll) and broadcasts WM_SETTINGCHANGE. Compilation failure and
// broadcast failure are both caught and returned as a warning string so that
// the overall operation is never failed solely due to broadcast issues (ADR-EV-2).
const psEnvVarHeader = psEnvelopePrelude + psEnvVarHeaderRemainder

// psEnvVarHeaderRemainder Broadcast helpers stay here; envelope emitters come from the prelude.
const psEnvVarHeaderRemainder = `function Send-EnvBroadcast {
  try {
    if (-not ([System.Management.Automation.PSTypeName]'Win32EnvBroadcast').Type) {
      $cs = 'using System; using System.Runtime.InteropServices; public class Win32EnvBroadcast { [DllImport("user32.dll", SetLastError=true, CharSet=CharSet.Auto)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult); }'
      Add-Type -TypeDefinition $cs -Language CSharp
    }
    [UIntPtr]$lResult = [UIntPtr]::Zero
    [IntPtr]$hBroadcast = [IntPtr]0xFFFF
    [uint32]$wmMsg = 0x001A
    [uint32]$smtoFlags = 0x0002
    $ret = [Win32EnvBroadcast]::SendMessageTimeout($hBroadcast, $wmMsg, [UIntPtr]::Zero, 'Environment', $smtoFlags, 5000, [ref]$lResult)
    if ($ret -eq 0) {
      return 'SendMessageTimeout returned 0 (timeout or broadcast error)'
    }
    return ''
  } catch {
    return $_.Exception.Message
  }
}
`

// psEnvVarSetBody is the Set (Create/Update) PS script body.
// Placeholders: @@HIVE_IDENT@@, @@SUBKEY@@, @@SCOPE@@, @@NAME@@, @@EXPAND@@
// The value payload arrives as JSON on stdin ($evInput, decoded with
// ReadToEnd+ConvertFrom-Json) and is materialised into $evValue here; only
// hive/subkey/name/scope travel in the script body (via psQuote). A stdin
// JSON parse failure or a null parsed value is invalid_input and never
// echoes the payload. Unlike windows_registry_value there is no whitespace
// guard on the raw stdin: an empty string is a valid environment value
// (the JSON document {"value":""} is still non-empty input).
const psEnvVarSetBody = `
& {
  $_evKey = $null
  try {
    try { $evRaw = [Console]::In.ReadToEnd() } catch {
      Emit-Err 'invalid_input' 'invalid environment variable payload on stdin' @{}
      return
    }
    try { $evInput = ($evRaw | ConvertFrom-Json) } catch {
      Emit-Err 'invalid_input' 'invalid environment variable payload on stdin' @{}
      return
    }
    if ($null -eq $evInput -or $null -eq $evInput.value) {
      Emit-Err 'invalid_input' 'invalid environment variable payload on stdin' @{}
      return
    }
    $evValue = [string]$evInput.value
    $root = [Microsoft.Win32.Registry]::@@HIVE_IDENT@@
    $_evKey = $root.OpenSubKey(@@SUBKEY@@, $true)
    if ($null -eq $_evKey) {
      Emit-Err 'invalid_input' 'Environment registry key not found for scope @@SCOPE_RAW@@ — possible OS corruption' @{ scope=@@SCOPE@@ }
      return
    }
    $targetKind = if (@@EXPAND@@) { [Microsoft.Win32.RegistryValueKind]::ExpandString } else { [Microsoft.Win32.RegistryValueKind]::String }
    $existKind = $null
    $existVal  = $null
    try {
      $existKind = $_evKey.GetValueKind(@@NAME@@)
      $existVal  = $_evKey.GetValue(@@NAME@@, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    } catch [System.IO.IOException] {}
    $skipWrite = ($null -ne $existKind -and $existKind -eq $targetKind -and $existVal -ceq $evValue)
    if (-not $skipWrite) {
      $_evKey.SetValue(@@NAME@@, $evValue, $targetKind)
    }
    $postKind = $_evKey.GetValueKind(@@NAME@@)
    $postVal  = $_evKey.GetValue(@@NAME@@, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($null -eq $postVal) { $postVal = '' }
    $postExpand = ($postKind -eq [Microsoft.Win32.RegistryValueKind]::ExpandString)
    $bcastWarn = ''
    if (-not $skipWrite) { $bcastWarn = Send-EnvBroadcast }
    Emit-OK @{ value=$postVal; expand=$postExpand; broadcast_warning=$bcastWarn }
  } catch [System.UnauthorizedAccessException] {
    Emit-Err 'permission_denied' $_.Exception.Message @{}
  } catch {
    Emit-Err 'unknown' $_.Exception.Message @{}
  } finally {
    if ($null -ne $_evKey) { $_evKey.Close() }
  }
}
`

// psEnvVarReadBody is the Read PS script body.
// Placeholders: @@HIVE_IDENT@@, @@SUBKEY@@, @@NAME@@
const psEnvVarReadBody = `
& {
  $_evKey = $null
  try {
    $root = [Microsoft.Win32.Registry]::@@HIVE_IDENT@@
    $_evKey = $root.OpenSubKey(@@SUBKEY@@, $false)
    if ($null -eq $_evKey) {
      Emit-OK @{ found=$false }
      return
    }
    $kind = $null
    try {
      $kind = $_evKey.GetValueKind(@@NAME@@)
    } catch [System.IO.IOException] {
      Emit-OK @{ found=$false }
      return
    }
    if ($kind -ne [Microsoft.Win32.RegistryValueKind]::String -and $kind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString) {
      Emit-Err 'unknown' ('Unexpected registry value kind: ' + $kind.ToString()) @{ actual_kind=$kind.ToString() }
      return
    }
    $raw = $_evKey.GetValue(@@NAME@@, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($null -eq $raw) { $raw = '' }
    $expand = ($kind -eq [Microsoft.Win32.RegistryValueKind]::ExpandString)
    Emit-OK @{ found=$true; value=$raw; expand=$expand }
  } catch [System.UnauthorizedAccessException] {
    Emit-Err 'permission_denied' $_.Exception.Message @{}
  } catch {
    Emit-Err 'unknown' $_.Exception.Message @{}
  } finally {
    if ($null -ne $_evKey) { $_evKey.Close() }
  }
}
`

// psEnvVarDeleteBody is the Delete PS script body.
// Placeholders: @@HIVE_IDENT@@, @@SUBKEY@@, @@NAME@@
const psEnvVarDeleteBody = `
& {
  $_evKey = $null
  try {
    $root = [Microsoft.Win32.Registry]::@@HIVE_IDENT@@
    $_evKey = $root.OpenSubKey(@@SUBKEY@@, $true)
    if ($null -eq $_evKey) {
      Emit-OK @{ deleted=$false; reason='key_not_found'; broadcast_warning='' }
      return
    }
    $wasPresent = $false
    try {
      $_evKey.GetValueKind(@@NAME@@) | Out-Null
      $wasPresent = $true
    } catch [System.IO.IOException] {}
    $_evKey.DeleteValue(@@NAME@@, $false)
    $bcastWarn = ''
    if ($wasPresent) { $bcastWarn = Send-EnvBroadcast }
    Emit-OK @{ deleted=$wasPresent; broadcast_warning=$bcastWarn }
  } catch [System.UnauthorizedAccessException] {
    Emit-Err 'permission_denied' $_.Exception.Message @{}
  } catch {
    Emit-Err 'unknown' $_.Exception.Message @{}
  } finally {
    if ($null -ne $_evKey) { $_evKey.Close() }
  }
}
`

// runEnvVarPowerShell is the package-level hook for test substitution.
// Production code must not reassign this outside tests. When stdin is empty
// the plain RunPowerShell path is used.
var runEnvVarPowerShell = func(ctx context.Context, c *Client, script, stdin string) (string, string, error) {
	if stdin == "" {
		return c.RunPowerShell(ctx, script)
	}
	return c.RunPowerShellWithInput(ctx, script, stdin)
}

// evPSResponse is the parsed JSON envelope for env var operations. It
// aliases the shared Envelope type so every resource parses the same shape
// through runEnvelope (#198).
type evPSResponse = Envelope

// evSetData mirrors the JSON object returned by the Set PS script.
type evSetData struct {
	Value            string `json:"value"`
	Expand           bool   `json:"expand"`
	BroadcastWarning string `json:"broadcast_warning"`
}

// evReadData mirrors the JSON object returned by the Read PS script.
type evReadData struct {
	Found  bool   `json:"found"`
	Value  string `json:"value"`
	Expand bool   `json:"expand"`
}

// runScript executes a PS script and parses the JSON envelope through the
// shared runEnvelope helper (#198). stdin carries the secret value payload
// for Set and is never copied into error context or logs.
func (e *EnvVarClientImpl) runScript(ctx context.Context, op, script, stdin string) (*evPSResponse, error) {
	baseContext := map[string]string{"host": e.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runEnvVarPowerShell(ctx, e.c, full, stdin)
		},
		op, script, stdin, baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, &EnvVarError{Resource: "windows_environment_variable",
			Kind:    EnvVarErrorUnknown,
			Message: eerr.Message,
			Cause:   eerr.Cause,
			Context: eerr.Context,
		}
	}
	return resp, &EnvVarError{Resource: "windows_environment_variable", Kind: string(mapEnvVarErrorKind(eerr.RemoteKind)), Message: eerr.Message, Context: eerr.Context}
}

// mapEnvVarErrorKind translates the PS-side "kind" string to a typed EnvVarErrorKind.
func mapEnvVarErrorKind(k string) EnvVarErrorKind {
	switch k {
	case string(EnvVarErrorNotFound),
		string(EnvVarErrorPermission),
		string(EnvVarErrorInvalidInput):
		return EnvVarErrorKind(k)
	default:
		return EnvVarErrorUnknown
	}
}

// evSetStdin is the JSON document streamed on stdin for Set. It carries the
// value payload so the secret never appears in the script body; the script
// decodes it with ReadToEnd+ConvertFrom-Json. The field deliberately has no
// omitempty: an empty environment value is valid and must be preserved as
// {"value":""} rather than dropped (which would make stdin look empty and
// select the plain RunPowerShell path).
type evSetStdin struct {
	Value string `json:"value"`
}

// buildEVSetStdin encodes the Set value payload as JSON for stdin transport,
// mirroring buildRVSetStdin for windows_registry_value.
func buildEVSetStdin(value string) (string, error) {
	raw, err := json.Marshal(evSetStdin{Value: value})
	if err != nil {
		return "", &EnvVarError{Resource: "windows_environment_variable", Kind: EnvVarErrorInvalidInput,
			Message: "cannot encode environment variable payload", Cause: err}
	}
	return string(raw), nil
}

// Set implements EnvVarClient.Set.
//
// Creates or overwrites a Windows environment variable using
// RegistryKey.SetValue with the correct kind (REG_SZ or REG_EXPAND_SZ).
// The value payload travels as JSON on stdin, never in the script body
// (#664). Performs an idempotent pre-check (EC-3) and sends
// WM_SETTINGCHANGE broadcast on actual writes (ADR-EV-2).
func (e *EnvVarClientImpl) Set(ctx context.Context, input EnvVarInput) (*EnvVarState, error) {
	stdin, err := buildEVSetStdin(input.Value)
	if err != nil {
		return nil, err
	}

	hiveIdent, subkey, err := registryPathForScope(input.Scope)
	if err != nil {
		return nil, &EnvVarError{Resource: "windows_environment_variable", Kind: EnvVarErrorInvalidInput, Message: err.Error()}
	}

	repl := strings.NewReplacer(
		"@@HIVE_IDENT@@", hiveIdent,
		"@@SUBKEY@@", psQuote(subkey),
		"@@SCOPE@@", psQuote(string(input.Scope)),
		"@@SCOPE_RAW@@", string(input.Scope),
		"@@NAME@@", psQuote(input.Name),
		"@@EXPAND@@", "$"+psBool(input.Expand),
	)

	script := psEnvVarHeader + repl.Replace(psEnvVarSetBody)

	resp, runErr := e.runScript(ctx, "set", script, stdin)
	if runErr != nil {
		return nil, runErr
	}

	var data evSetData
	if jerr := json.Unmarshal(resp.Data, &data); jerr != nil {
		return nil, &EnvVarError{Resource: "windows_environment_variable",
			Kind:    EnvVarErrorUnknown,
			Message: "failed to parse set response data",
			Cause:   jerr,
		}
	}

	return &EnvVarState{
		Scope:            input.Scope,
		Name:             input.Name,
		Value:            data.Value,
		Expand:           data.Expand,
		BroadcastWarning: data.BroadcastWarning,
	}, nil
}

// Read implements EnvVarClient.Read.
//
// Returns (nil, nil) when the scope-resolved registry key or the value name is
// absent (EC-4 drift signal). The resource Read handler MUST call
// resp.State.RemoveResource() in that case.
func (e *EnvVarClientImpl) Read(ctx context.Context, scope EnvVarScope, name string) (*EnvVarState, error) {
	hiveIdent, subkey, err := registryPathForScope(scope)
	if err != nil {
		return nil, &EnvVarError{Resource: "windows_environment_variable", Kind: EnvVarErrorInvalidInput, Message: err.Error()}
	}

	repl := strings.NewReplacer(
		"@@HIVE_IDENT@@", hiveIdent,
		"@@SUBKEY@@", psQuote(subkey),
		"@@NAME@@", psQuote(name),
	)

	script := psEnvVarHeader + repl.Replace(psEnvVarReadBody)

	resp, runErr := e.runScript(ctx, "read", script, "")
	if runErr != nil {
		return nil, runErr
	}

	var data evReadData
	if jerr := json.Unmarshal(resp.Data, &data); jerr != nil {
		return nil, &EnvVarError{Resource: "windows_environment_variable",
			Kind:    EnvVarErrorUnknown,
			Message: "failed to parse read response data",
			Cause:   jerr,
		}
	}

	if !data.Found {
		return nil, nil
	}

	return &EnvVarState{
		Scope:  scope,
		Name:   name,
		Value:  data.Value,
		Expand: data.Expand,
	}, nil
}

// Delete implements EnvVarClient.Delete.
//
// Idempotent: a missing variable or missing scope key is a silent no-op (EC-8).
// Sends WM_SETTINGCHANGE broadcast only when the variable was actually present.
// The parent registry key is NEVER deleted.
func (e *EnvVarClientImpl) Delete(ctx context.Context, scope EnvVarScope, name string) error {
	hiveIdent, subkey, err := registryPathForScope(scope)
	if err != nil {
		return &EnvVarError{Resource: "windows_environment_variable", Kind: EnvVarErrorInvalidInput, Message: err.Error()}
	}

	repl := strings.NewReplacer(
		"@@HIVE_IDENT@@", hiveIdent,
		"@@SUBKEY@@", psQuote(subkey),
		"@@NAME@@", psQuote(name),
	)

	script := psEnvVarHeader + repl.Replace(psEnvVarDeleteBody)

	_, runErr := e.runScript(ctx, "delete", script, "")
	if runErr != nil {
		return runErr
	}
	return nil
}
