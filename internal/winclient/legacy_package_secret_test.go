// Unit tests for issue #346: MSI verbose log keeps secrets in clear text.
//
// Covers the secret-hygiene contract of the legacy_package install and
// uninstall pipelines:
//
//   - install_args_wo travels to the host inside the stdin JSON payload and
//     is merged into the installer argument list without ever appearing in
//     the script body.
//   - keep_log=false (default) deletes the installer log after a successful
//     run and keeps it on every failure path.
//   - The uninstall pipeline honors keep_log the same way.
package winclient

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestLPCreate_MergesInstallArgsWOFromStdin(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		var payload map[string]any
		if err := json.Unmarshal([]byte(stdin), &payload); err != nil {
			t.Fatalf("stdin is not JSON: %v", err)
		}
		wo, ok := payload["install_args_wo"].([]any)
		if !ok || len(wo) != 1 || wo[0] != "SERVICEPASSWORD=s3cret" {
			t.Errorf("stdin install_args_wo = %v, want [SERVICEPASSWORD=s3cret]", payload["install_args_wo"])
		}
		if payload["keep_log"] != nil {
			t.Errorf("stdin keep_log should be omitted when false, got %v", payload["keep_log"])
		}
		// The secret value must never be interpolated into the script body.
		if strings.Contains(script, "s3cret") {
			t.Error("script body must not contain the WriteOnly secret value")
		}
		return lpOK(t, lpStateMap("{01234567-89AB-CDEF-0123-456789ABCDEF}", "1.0")), "", nil
	})()

	_, err := lp.Create(context.Background(), LegacyPackageInput{
		Name:          "pkg",
		InstallerType: "msi",
		SourcePath:    `C:\pkg.msi`,
		InstallArgs:   []string{"/quiet"},
		InstallArgsWO: []string{"SERVICEPASSWORD=s3cret"},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
}

// #634: environment_wo travels in the stdin payload and is merged OVER the
// plain environment at exec time; the secret never appears in the script body.
func TestLPCreate_ForwardsEnvironmentWO(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		var payload map[string]any
		if err := json.Unmarshal([]byte(stdin), &payload); err != nil {
			t.Fatalf("stdin is not JSON: %v", err)
		}
		wo, ok := payload["environment_wo"].(map[string]any)
		if !ok || wo["SECRET"] != "s3cret-env" || wo["SHARED"] != "wo-wins" {
			t.Errorf("stdin environment_wo = %v, want SECRET=s3cret-env SHARED=wo-wins", payload["environment_wo"])
		}
		env, ok := payload["environment"].(map[string]any)
		if !ok || env["SHARED"] != "plain-loses" {
			t.Errorf("stdin environment = %v, want the plain map forwarded separately", payload["environment"])
		}
		if strings.Contains(script, "s3cret-env") {
			t.Error("script body must not contain the WriteOnly environment secret")
		}
		return lpOK(t, lpStateMap("{01234567-89AB-CDEF-0123-456789ABCDEF}", "1.0")), "", nil
	})()

	_, err := lp.Create(context.Background(), LegacyPackageInput{
		Name:          "pkg",
		InstallerType: "msi",
		SourcePath:    `C:\pkg.msi`,
		Environment:   map[string]string{"SHARED": "plain-loses"},
		EnvironmentWO: map[string]string{"SECRET": "s3cret-env", "SHARED": "wo-wins"},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
}

func TestLPCreateScript_EnvironmentWOMergedOverPlain(t *testing.T) {
	body := lpCreateScript()
	plainIdx := strings.Index(body, "if ($cfg.environment) {")
	woIdx := strings.Index(body, "if ($cfg.environment_wo) {")
	if plainIdx < 0 || woIdx < 0 {
		t.Fatalf("create script must read both environment and environment_wo (plain idx %d, wo idx %d)", plainIdx, woIdx)
	}
	if woIdx < plainIdx {
		t.Error("environment_wo must be merged AFTER environment so write-only values win per key (#634)")
	}
	for _, want := range []string{
		"$lpEnvVars[$prop.Name] = [string]$prop.Value",
		"[Environment]::SetEnvironmentVariable($lpEnvName, $lpEnvVars[$lpEnvName], 'Process')",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("create script is missing %q", want)
		}
	}
}

// #634 review (Medium): the environment set loop must sit inside a
// try/catch that restores the snapshot before Emit-Err, so a key that makes
// [Environment]::SetEnvironmentVariable throw (empty or containing '=')
// cannot leak already-set variables into the persistent PS session (#81).
func TestLPCreateScript_EnvironmentSetLoopRestoresOnFailure(t *testing.T) {
	body := lpCreateScript()
	envIdx := strings.Index(body, "# Environment overrides")
	tryIdx := strings.Index(body, "try {\n  foreach ($lpEnvName in $lpEnvVars.Keys) {")
	setIdx := strings.Index(body, "[Environment]::SetEnvironmentVariable($lpEnvName, $lpEnvVars[$lpEnvName], 'Process')")
	catchIdx := strings.Index(body, "failed to set installer environment variable")
	execIdx := strings.Index(body, "# 6) Execute")
	if envIdx < 0 || tryIdx < 0 || setIdx < 0 || catchIdx < 0 || execIdx < 0 {
		t.Fatalf("create script missing env try/catch shape (env=%d try=%d set=%d err=%d exec=%d)", envIdx, tryIdx, setIdx, catchIdx, execIdx)
	}
	if envIdx >= tryIdx || tryIdx >= setIdx || setIdx >= catchIdx || catchIdx >= execIdx {
		t.Errorf("env set loop must be wrapped in try/catch before Emit-Err and before installer exec (env=%d try=%d set=%d err=%d exec=%d)", envIdx, tryIdx, setIdx, catchIdx, execIdx)
	}
	// Between the set loop and the exec marker, the catch must restore the
	// snapshot before emitting the error envelope, then return.
	region := body[tryIdx:execIdx]
	restoreIdx := strings.Index(region, "foreach ($k in $envSnapshot.Keys) { [Environment]::SetEnvironmentVariable($k, $envSnapshot[$k], 'Process') }")
	emitIdx := strings.Index(region, "Emit-Err 'invalid_parameter' (\"failed to set installer environment variable: \"")
	returnIdx := strings.Index(region[emitIdx:], "return")
	if restoreIdx < 0 || emitIdx < 0 || restoreIdx > emitIdx || returnIdx < 0 {
		t.Errorf("catch must restore snapshot before Emit-Err 'invalid_parameter' and return, got:\n%s", region)
	}
	if !strings.Contains(region, "$envSnapshot[$lpEnvName] = [Environment]::GetEnvironmentVariable($lpEnvName, 'Process')") {
		t.Errorf("set loop must snapshot each variable before setting it, got:\n%s", region)
	}
}

func TestLPCreate_ForwardsKeepLog(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, _, stdin string) (string, string, error) {
		var payload map[string]any
		if err := json.Unmarshal([]byte(stdin), &payload); err != nil {
			t.Fatalf("stdin is not JSON: %v", err)
		}
		if payload["keep_log"] != true {
			t.Errorf("stdin keep_log = %v, want true", payload["keep_log"])
		}
		return lpOK(t, lpStateMap("{01234567-89AB-CDEF-0123-456789ABCDEF}", "1.0")), "", nil
	})()

	_, err := lp.Create(context.Background(), LegacyPackageInput{
		Name:          "pkg",
		InstallerType: "msi",
		SourcePath:    `C:\pkg.msi`,
		KeepLog:       true,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
}

func TestLPCreateScript_SecretMergeAndLogLifecycle(t *testing.T) {
	body := lpCreateScript()
	for _, want := range []string{
		// WriteOnly args merged from the stdin payload, never logged.
		// Elements are quoted via ConvertTo-LpArg so values with spaces
		// survive Start-Process -ArgumentList intact (2026-11-17: an
		// unquoted SALVOPROP=hello world corrupted the msiexec command
		// line and hung the installer until timeout).
		`if ($cfg.install_args) { $extraInstall = @([string[]]$cfg.install_args | ForEach-Object { ConvertTo-LpArg $_ }) }`,
		`if ($cfg.install_args_wo) { $extraInstall += @([string[]]$cfg.install_args_wo | ForEach-Object { ConvertTo-LpArg $_ }) }`,
		// Default-secure: the installer log is deleted after success ...
		`if (-not $cfg.keep_log) {`,
		`Remove-Item -LiteralPath $logPath -Force -ErrorAction SilentlyContinue`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("create script is missing %q", want)
		}
	}
	// ... but every failure path returns before its success-path deletion
	// marker so the log is kept for troubleshooting. The final deletion
	// (step 8) must come after the exit-code validation block and the
	// registry read-back checks.
	delIdx := strings.LastIndex(body, "Remove-Item -LiteralPath $logPath")
	for _, marker := range []string{
		`Emit-Err 'timeout'`,
		`Emit-Err $kind ("installer exited with code "`,
		`Emit-Err 'exec_failed'`,
		`Emit-Err 'multiple_matches'`,
	} {
		if idx := strings.Index(body, marker); idx < 0 || idx > delIdx {
			t.Errorf("failure marker %q must precede the log deletion", marker)
		}
	}
}

// #556 post-conditions: an undetectable install (zero matched entries)
// and an EXE adoption (matched set unchanged from the pre-install
// snapshot) must fail loudly as install_not_detected and keep the log —
// the failure branch emits before any log deletion and contains no
// log-path deletion at all. The EXE snapshot is captured before the
// installer executes; MSI (ProductCode-keyed) is exempt.
func TestLPCreateScript_PostConditionInstallNotDetected556(t *testing.T) {
	body := lpCreateScript()

	zeroIdx := strings.Index(body, "if ($entries.Count -eq 0) {")
	if zeroIdx < 0 {
		t.Fatal("create script is missing the zero-entry branch")
	}
	adoptIdx := strings.Index(body, "$preInstallTuples.Count -gt 0")
	if adoptIdx < 0 {
		t.Fatal("create script is missing the EXE adoption guard")
	}
	zeroBranch := body[zeroIdx:adoptIdx]
	if !strings.Contains(zeroBranch, `Emit-Err 'install_not_detected'`) {
		t.Errorf("zero-entry branch must Emit-Err install_not_detected, got:\n%s", zeroBranch)
	}
	if !strings.Contains(zeroBranch, "log_path = $logPath") {
		t.Errorf("zero-entry error must point at log_path, got:\n%s", zeroBranch)
	}
	if strings.Contains(zeroBranch, "Remove-Item -LiteralPath $logPath") {
		t.Errorf("zero-entry branch must NOT delete the log (#556), got:\n%s", zeroBranch)
	}

	// Adoption guard: EXE-only, deterministic joined-tuple compare (not
	// Compare-Object set semantics, which collapse duplicate tuples),
	// keeps the log.
	guard := body[adoptIdx : strings.Index(body[adoptIdx:], "if ($installerType -eq 'exe' -and $entries.Count -gt 1)")+adoptIdx]
	for _, want := range []string{"$postTuples", "($preInstallTuples -join [Environment]::NewLine)", "-ceq ($postTuples -join [Environment]::NewLine)", `Emit-Err 'install_not_detected'`, "matches = $adoptNames", "log_path = $logPath"} {
		if !strings.Contains(guard, want) {
			t.Errorf("adoption guard is missing %q", want)
		}
	}
	if strings.Contains(guard, "Compare-Object -ReferenceObject $preInstallTuples") {
		t.Errorf("adoption compare must be the deterministic joined-tuple -ceq, not Compare-Object (#556 LOW5), got:\n%s", guard)
	}
	// Duplicate-tuple determinism: both tuple projections carry the
	// registry key identity (PSChildName), so two entries with identical
	// DisplayName/Version/Publisher but different keys form distinct
	// tuples in both the snapshot and the post-install projection.
	if n := strings.Count(body, "([string]$_.PSChildName) + '|' + ([string]$_.DisplayName)"); n != 2 {
		t.Errorf("snapshot+post tuples must both include PSChildName key identity (found %d projections, want 2)", n)
	}
	if strings.Contains(guard, "Remove-Item -LiteralPath $logPath") {
		t.Errorf("adoption guard must NOT delete the log (#556), got:\n%s", guard)
	}
	if !strings.Contains(body, "$installerType -eq 'exe' -and $preInstallTuples.Count -gt 0") {
		t.Error("adoption guard must be EXE-only (MSI ProductCode path exempt)")
	}

	// Snapshot capture precedes the installer invocation and uses the
	// same effective search as the post-install read-back.
	snapIdx := strings.Index(body, "$preEntries = @(Get-LpUninstallEntry -Id $lpSearchId -Type 'exe' -Pattern $lpSearchPattern -MatchMode $lpSearchMode)")
	execIdx := strings.Index(body, "$r = Invoke-LpProcess -FilePath $exe")
	if snapIdx < 0 {
		t.Fatal("create script is missing the pre-install EXE snapshot capture")
	}
	if execIdx < 0 || snapIdx > execIdx {
		t.Errorf("EXE snapshot (idx %d) must be captured before installer exec (idx %d)", snapIdx, execIdx)
	}
	if !strings.Contains(body, "DisplayVersion") || !strings.Contains(body, "Publisher") {
		t.Error("snapshot/post tuples must carry DisplayName+DisplayVersion+Publisher")
	}

	// Effective-search compat (#556 MEDIUM 1): with a pattern, the search
	// is the pattern+mode search (unchanged); without one
	// (uninstall_command-only installs), it falls back to the exact
	// cfg.name search in BOTH the snapshot and the step-7 read-back.
	for _, want := range []string{
		"$lpSearchPattern = [string]$cfg.display_name_pattern",
		"$lpSearchId = [string]$cfg.name",
		"$searchId = $lpSearchId; $searchPattern = $lpSearchPattern",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("effective EXE search is missing %q (#556 compat fallback)", want)
		}
	}

	// Snapshot failure cleanup (#556 LOW4): a downloaded installer is
	// removed when the snapshot enumeration fails, mirroring the other
	// pre-execution failure paths.
	catchIdx := strings.Index(body, "invalid EXE install search")
	envIdx := strings.Index(body, "# Environment overrides")
	if catchIdx < 0 || envIdx < 0 || catchIdx > envIdx {
		t.Fatal("snapshot catch region not found between snapshot and env overrides")
	}
	catchRegion := body[catchIdx:envIdx]
	if !strings.Contains(catchRegion, "if ($downloaded) { Remove-LpDownload $installerPath }") {
		t.Errorf("snapshot catch must Remove-LpDownload a downloaded installer before returning, got:\n%s", catchRegion)
	}

	// Both new failures precede the success-path log deletion (step 8).
	delIdx := strings.LastIndex(body, "Remove-Item -LiteralPath $logPath")
	if idx := strings.Index(body, `Emit-Err 'install_not_detected'`); idx < 0 || idx > delIdx {
		t.Error("install_not_detected failures must precede the success log deletion")
	}
}

func TestLPDeleteScript_HonorsKeepLog(t *testing.T) {
	for _, want := range []string{
		`if (-not $cfg.keep_log) {`,
		`Remove-Item -LiteralPath $logPath -Force -ErrorAction SilentlyContinue`,
	} {
		if !strings.Contains(lpDeleteBody, want) {
			t.Errorf("delete script is missing %q", want)
		}
	}
	delIdx := strings.Index(lpDeleteBody, "Remove-Item -LiteralPath $logPath")
	for _, marker := range []string{
		`Emit-Err 'timeout' ("uninstall timed out after "`,
		`Emit-Err $kind ("msiexec exited with code "`,
		// #652: the MSI confirm failures return before the log deletion
		// too, so a still-installed product retains its uninstall log
		// (with exit_code+log_path context) for troubleshooting.
		`Emit-Err 'msi_inspect_failed' ("failed to query MSI ProductState after uninstall: "`,
		`Emit-Err 'still_installed' ("msiexec exited with code "`,
	} {
		if idx := strings.Index(lpDeleteBody, marker); idx < 0 || idx > delIdx {
			t.Errorf("failure marker %q must precede the uninstall log deletion", marker)
		}
	}
}

func TestLPDelete_ForwardsUninstallSettings(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, _, stdin string) (string, string, error) {
		var payload map[string]any
		if err := json.Unmarshal([]byte(stdin), &payload); err != nil {
			t.Fatalf("stdin is not JSON: %v", err)
		}
		args, ok := payload["uninstall_args"].([]any)
		if !ok || len(args) != 1 || args[0] != "/quiet" {
			t.Errorf("stdin uninstall_args = %v, want [/quiet]", payload["uninstall_args"])
		}
		if payload["keep_log"] != true {
			t.Errorf("stdin keep_log = %v, want true", payload["keep_log"])
		}
		return lpOKNull(), "", nil
	})()

	err := lp.Delete(context.Background(), "{01234567-89AB-CDEF-0123-456789ABCDEF}", LegacyPackageInput{
		UninstallArgs: []string{"/quiet"},
		KeepLog:       true,
	})
	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

func TestLPArgQuoting_SpacesSurviveStartProcess(t *testing.T) {
	// Aggressive CLI campaign (2026-11-17): install_args ["SALVOPROP=hello
	// world"] reached msiexec unquoted (PS 5.1 Start-Process -ArgumentList
	// joins array elements with spaces and performs no quoting), corrupting
	// the command line and hanging the installer until timeout.
	// ConvertTo-LpArg must exist and wrap every user-supplied installer arg.
	if !strings.Contains(lpRemainder, "function ConvertTo-LpArg") {
		t.Fatal("lpRemainder is missing ConvertTo-LpArg")
	}
	for _, want := range []string{
		`[string[]]$cfg.install_args | ForEach-Object { ConvertTo-LpArg $_ }`,
		`[string[]]$cfg.install_args_wo | ForEach-Object { ConvertTo-LpArg $_ }`,
		`[string[]]$cfg.uninstall_args | ForEach-Object { ConvertTo-LpArg $_ }`,
	} {
		if !strings.Contains(lpCreateScript(), want) && !strings.Contains(lpDeleteBody, want) {
			t.Errorf("no script quotes user args via %q", want)
		}
	}
}

func TestLPDownload_UniquePerRunAndCleanedOnEarlyFailure(t *testing.T) {
	// Aggressive CLI campaign (2026-11-17): parallel creates fetching the
	// same source_url collided on one deterministic TEMP filename ("file is
	// being used by another process"). Downloads must carry a per-run nonce,
	// and pre-execution failures must not litter TEMP with orphaned copies.
	body := lpCreateScript()
	for _, want := range []string{
		`[guid]::NewGuid().ToString('N') + '_' + $fname`,
		`if ($downloaded) { Remove-LpDownload $installerPath }`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("create script is missing %q", want)
		}
	}
	if !strings.Contains(lpRemainder, "function Remove-LpDownload") {
		t.Error("lpRemainder is missing function Remove-LpDownload")
	}
}
