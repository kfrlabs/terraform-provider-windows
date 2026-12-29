// Unit/script tests for issue #623: a user-supplied log_path must not be
// overwritten or deleted when it already exists on the host.
//
// Scope honesty: these tests pin the generated PowerShell script text and
// the Go-side mapping of a host-shaped Emit-Err envelope (via the fake
// runPSInput runner). A substring pin proves the script text, never the
// Windows behaviour. Live proof that a pre-existing file stays
// byte-identical and the installer never runs (C2), and that a
// non-existing user log_path works as before (C3), is the lab phase —
// these tests do not claim it.
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// lp623Index returns the index of fragment in body or fails the test.
func lp623Index(t *testing.T, body, fragment string) int {
	t.Helper()
	idx := strings.Index(body, fragment)
	if idx < 0 {
		t.Fatalf("create script is missing %q", fragment)
	}
	return idx
}

// lp623AssertOrder asserts every fragment occurs in body in the given order.
func lp623AssertOrder(t *testing.T, body string, fragments []string) {
	t.Helper()
	prev := -1
	for _, fragment := range fragments {
		idx := lp623Index(t, body, fragment)
		if idx <= prev {
			t.Errorf("fragment %q (idx %d) must come after previous fragment (idx %d)", fragment, idx, prev)
		}
		prev = idx
	}
}

// lp623Slice returns body[startMarker:endMarker] (end exclusive) or fails.
func lp623Slice(t *testing.T, body, startMarker, endMarker string) string {
	t.Helper()
	start := lp623Index(t, body, startMarker)
	endRel := strings.Index(body[start:], endMarker)
	if endRel < 0 {
		t.Fatalf("create script is missing end marker %q after %q", endMarker, startMarker)
	}
	return body[start : start+endRel]
}

// TestLPCreateScript_LogPathOwnershipGuard623 pins the step-4b guard (C1):
// the user-supplied log_path is recorded from cfg, the candidate set is
// log_path plus (EXE only) its .out/.err siblings, every candidate is
// probed with Test-Path -LiteralPath (directories included, via a
// -PathType Container probe that only selects the wording), and a hit
// fails closed with invalid_parameter naming the candidate, cleaning up
// a downloaded installer, before $lpLogOwned is granted.
func TestLPCreateScript_LogPathOwnershipGuard623(t *testing.T) {
	body := lpCreateScript()

	// User-supplied origin is recorded before any generated-path fallback.
	lp623AssertOrder(t, body, []string{
		`$logPath = [string]$cfg.log_path`,
		`$lpUserLogPath = -not [string]::IsNullOrWhiteSpace($logPath)`,
		`$logPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($logPath)`,
		`$lpLogOwned = -not $lpUserLogPath`,
		`if ($lpUserLogPath) {`,
	})

	guard := lp623Slice(t, body, "if ($lpUserLogPath) {", "# 5) Build argument list")

	// Candidates: log_path always; .out/.err siblings under an
	// installer_type -eq 'exe' guard only (exact three-line block, so the
	// siblings cannot leak onto the MSI path).
	lp623AssertOrder(t, guard, []string{
		`$lpLogCandidates = @($logPath)`,
		"if ($installerType -eq 'exe') {\n    $lpLogCandidates += @(($logPath + '.out'), ($logPath + '.err'))\n  }",
		`foreach ($lpLogCandidate in $lpLogCandidates) {`,
	})
	if n := strings.Count(guard, `$logPath + '.out'`); n != 1 {
		t.Errorf("guard must build the .out sibling exactly once, found %d", n)
	}
	if n := strings.Count(guard, `$logPath + '.err'`); n != 1 {
		t.Errorf("guard must build the .err sibling exactly once, found %d", n)
	}

	// Existence probe, directory wording probe, fail-closed emit, and
	// downloaded-installer cleanup on the guard failure path.
	lp623AssertOrder(t, guard, []string{
		`if (Test-Path -LiteralPath $lpLogCandidate) {`,
		`$lpLogKind = if (Test-Path -LiteralPath $lpLogCandidate -PathType Container) { 'directory' } else { 'file' }`,
		`Emit-Err 'invalid_parameter' ("log_path already exists on the host as a " + $lpLogKind + " and will not be overwritten or deleted: " + $lpLogCandidate + "; remove or rename the existing path (for example a log retained by a previous failed run) or choose a different log_path, then re-apply") @{ log_path = $lpLogCandidate }`,
		`if ($downloaded) { Remove-LpDownload $installerPath }`,
		"return",
		// Ownership is only granted after the whole candidate loop
		// completes without a hit.
		`$lpLogOwned = $true`,
	})
}

// TestLPCreateScript_LogPathGuardPrecedesInstaller623 pins C1 ordering in
// the full expanded create script: resolution, the user-path flag, the
// Test-Path guard and its Emit-Err all precede argument building and the
// actual Invoke-LpProcess invocation, so a pre-existing path is rejected
// before the installer can run.
func TestLPCreateScript_LogPathGuardPrecedesInstaller623(t *testing.T) {
	body := lpCreateScript()
	lp623AssertOrder(t, body, []string{
		`$logPath = [string]$cfg.log_path`,
		`$lpUserLogPath = -not [string]::IsNullOrWhiteSpace($logPath)`,
		`$logPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($logPath)`,
		`# 4b) Log ownership guard (#623)`,
		`$lpLogOwned = -not $lpUserLogPath`,
		`$lpLogCandidates = @($logPath)`,
		`if (Test-Path -LiteralPath $lpLogCandidate) {`,
		`Emit-Err 'invalid_parameter' ("log_path already exists`,
		`$argList += '/i'`,
		`$redirOut = $logPath + '.out'`,
		`$r = Invoke-LpProcess -FilePath $exe`,
	})
}

// TestLPCreateScript_LogOwnershipGatesDeletions623 pins ownership gating:
// the step-8 success deletion of the log is nested inside both the
// historical keep_log literal and $lpLogOwned, and the EXE merge
// Set-Content write plus the .out/.err sibling removals are inside
// $lpLogOwned.
func TestLPCreateScript_LogOwnershipGatesDeletions623(t *testing.T) {
	body := lpCreateScript()

	// Step 8: keep_log literal preserved verbatim, ownership gate nested
	// inside it around the log removal.
	step8 := lp623Slice(t, body, "# 8) Cleanup on success", "$e = $entries[0]")
	wantStep8 := "if (-not $cfg.keep_log) {\n  if ($lpLogOwned) {\n    Remove-Item -LiteralPath $logPath -Force -ErrorAction SilentlyContinue\n  }\n}"
	if !strings.Contains(step8, wantStep8) {
		t.Errorf("step-8 cleanup must be keep_log + $lpLogOwned gated, got:\n%s", step8)
	}
	if n := strings.Count(step8, "Remove-Item -LiteralPath $logPath "); n != 1 {
		t.Errorf("step 8 must contain exactly one log removal, found %d", n)
	}

	// EXE stream merge: the Set-Content merge write and both sibling
	// removals are gated by $lpLogOwned.
	merge := lp623Slice(t, body, "# Merge EXE redirected streams into the single log file", "if ($r.TimedOut) {")
	wantMerge := "    if ($lpLogOwned) {\n      Set-Content -LiteralPath $logPath -Value $sb.ToString() -Encoding UTF8 -ErrorAction SilentlyContinue\n      Remove-Item -LiteralPath ($logPath + '.out') -Force -ErrorAction SilentlyContinue\n      Remove-Item -LiteralPath ($logPath + '.err') -Force -ErrorAction SilentlyContinue\n    }"
	if !strings.Contains(merge, wantMerge) {
		t.Errorf("EXE merge write and .out/.err removal must be gated by $lpLogOwned, got:\n%s", merge)
	}
	lp623AssertOrder(t, merge, []string{
		`if ($lpLogOwned) {`,
		`Set-Content -LiteralPath $logPath`,
		`Remove-Item -LiteralPath ($logPath + '.out')`,
		`Remove-Item -LiteralPath ($logPath + '.err')`,
	})
	// LOW-B (#623 review round 2): the merge Set-Content write itself —
	// not only the .out/.err removals — is inside the $lpLogOwned gate.
	// Exactly one merge write exists in the merge block, and it sits
	// between the gate opening and the sibling removals (wantMerge above
	// pins the exact consecutive block). Script-text pin only.
	if n := strings.Count(merge, "Set-Content -LiteralPath $logPath -Value $sb.ToString()"); n != 1 {
		t.Errorf("EXE merge must contain exactly one Set-Content write, found %d", n)
	}
}

// TestLPCreateScript_GeneratedLogPathStillOwned623 pins the generated-path
// flow by script shape (there is no Go-side behavioural seam for the
// PowerShell execution itself): when cfg.log_path is empty,
// $lpUserLogPath is false, so the step-4b guard block is skipped and the
// initial `$lpLogOwned = -not $lpUserLogPath` is true — which is what lets
// the step-8 keep_log deletion (pinned above) still fire for
// provider-generated TEMP paths (C4 script-level regression).
func TestLPCreateScript_GeneratedLogPathStillOwned623(t *testing.T) {
	body := lpCreateScript()

	// The $lpLogOwned initialisation sits at the head of step 4b, just
	// before the user-only guard block, so the slice runs to that block.
	resolution := lp623Slice(t, body, "# 4) Log path resolution", "if ($lpUserLogPath) {")
	lp623AssertOrder(t, resolution, []string{
		`$logDir = Join-Path $env:TEMP 'windows_legacy_package'`,
		`$logPath = [string]$cfg.log_path`,
		`$lpUserLogPath = -not [string]::IsNullOrWhiteSpace($logPath)`,
		`if (-not $lpUserLogPath) {`,
		`$logPath = Join-Path $logDir ($safeName + '_install_' + $stamp + '.log')`,
		`$logPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($logPath)`,
		`$lpLogOwned = -not $lpUserLogPath`,
	})
	// No existence guard may live in log-path resolution: the guard
	// exists only inside the `if ($lpUserLogPath)` block of step 4b. The
	// absolutize try/catch legitimately emits invalid_parameter here (an
	// unresolvable log_path spelling, e.g. a nonexistent PSDrive), so pin
	// the guard's specific message rather than the generic kind.
	if strings.Contains(resolution, "Test-Path -LiteralPath $lpLogCandidate") {
		t.Errorf("generated-path resolution must not contain the candidate Test-Path guard, got:\n%s", resolution)
	}
	if strings.Contains(resolution, "log_path already exists on the host") {
		t.Errorf("generated-path resolution must not contain the guard Emit-Err, got:\n%s", resolution)
	}
	// Guard block is entered only for a user-supplied path.
	lp623AssertOrder(t, body, []string{
		`$lpLogOwned = -not $lpUserLogPath`,
		`if ($lpUserLogPath) {`,
		`$lpLogCandidates = @($logPath)`,
	})
	// ...and the generated path remains deletable on success: step 8's
	// deletion is gated on $lpLogOwned, which the assignment above sets
	// to true exactly when $lpUserLogPath is false.
	step8 := lp623Slice(t, body, "# 8) Cleanup on success", "$e = $entries[0]")
	lp623AssertOrder(t, step8, []string{
		`if (-not $cfg.keep_log) {`,
		`if ($lpLogOwned) {`,
		`Remove-Item -LiteralPath $logPath -Force -ErrorAction SilentlyContinue`,
	})
}

// lp623ErrEnvelope marshals a host-shaped Emit-Err envelope with an
// explicit context map (the shared lpErr helper hardcodes its context).
func lp623ErrEnvelope(t *testing.T, kind, msg string, ctx map[string]string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok":      false,
		"kind":    kind,
		"message": msg,
		"context": ctx,
	})
	if err != nil {
		t.Fatalf("lp623ErrEnvelope marshal: %v", err)
	}
	return string(b) + "\n"
}

// TestLPCreate_PreExistingLogPathEnvelope623 is the behavioural half of
// C1 at the Go layer: a host-shaped Emit-Err envelope for a pre-existing
// user log_path (MSI file, EXE .out sibling, or a directory) surfaces
// from Create as a typed invalid_parameter *LegacyPackageError — not
// install_failed or any exec/install kind — with the candidate named in
// both the message and the log_path context, and the remedy spelled out.
// The fake runner also asserts the script it received carries the guard
// and the stdin payload carries the user log_path, tying the envelope to
// the real create pipeline. It does not prove a live host emitted it.
func TestLPCreate_PreExistingLogPathEnvelope623(t *testing.T) {
	cases := []struct {
		name          string
		installerType string
		userLogPath   string
		candidate     string
		kindWord      string
	}{
		{
			name:          "msi_pre_existing_file",
			installerType: "msi",
			userLogPath:   `C:\operator\keep-me.log`,
			candidate:     `C:\operator\keep-me.log`,
			kindWord:      "file",
		},
		{
			name:          "exe_pre_existing_out_sibling",
			installerType: "exe",
			userLogPath:   `C:\operator\tool.log`,
			candidate:     `C:\operator\tool.log.out`,
			kindWord:      "file",
		},
		{
			name:          "msi_pre_existing_directory",
			installerType: "msi",
			userLogPath:   `C:\operator\logs`,
			candidate:     `C:\operator\logs`,
			kindWord:      "directory",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lp := lpNewClient(t)
			msg := "log_path already exists on the host as a " + tc.kindWord +
				" and will not be overwritten or deleted: " + tc.candidate +
				"; remove or rename the existing path (for example a log retained by a previous failed run) or choose a different log_path, then re-apply"
			wantLogPathJSON, err := json.Marshal(tc.userLogPath)
			if err != nil {
				t.Fatalf("marshal user log_path: %v", err)
			}
			defer stubLPInput(func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
				if !strings.Contains(script, "if (Test-Path -LiteralPath $lpLogCandidate) {") {
					t.Errorf("dispatched script is missing the #623 Test-Path guard")
				}
				if !strings.Contains(script, "-PathType Container") {
					t.Errorf("dispatched script is missing the directory probe")
				}
				if !strings.Contains(stdin, `"log_path":`+string(wantLogPathJSON)) {
					t.Errorf("stdin must carry the user-supplied log_path %s, got %q", wantLogPathJSON, stdin)
				}
				if !strings.Contains(stdin, `"installer_type":"`+tc.installerType+`"`) {
					t.Errorf("stdin must carry installer_type %q, got %q", tc.installerType, stdin)
				}
				return lp623ErrEnvelope(t, "invalid_parameter", msg, map[string]string{
					"log_path": tc.candidate,
				}), "", nil
			})()

			in := LegacyPackageInput{
				Name:          "pkg623",
				InstallerType: tc.installerType,
				SourcePath:    `C:\pkg623-installer.bin`,
				LogPath:       tc.userLogPath,
			}
			if tc.installerType == "exe" {
				in.DisplayNamePattern = "Pkg623*"
			}
			st, err := lp.Create(context.Background(), in)
			if st != nil {
				t.Errorf("state must be nil on guard failure, got %+v", st)
			}
			if err == nil {
				t.Fatal("expected invalid_parameter error for pre-existing log_path")
			}
			if !IsLegacyPackageError(err, "invalid_parameter") {
				t.Errorf("kind must be invalid_parameter, got %v", err)
			}
			if IsLegacyPackageError(err, "install_failed") {
				t.Errorf("guard failure must not surface as install_failed, got %v", err)
			}
			var le *LegacyPackageError
			if !errors.As(err, &le) {
				t.Fatalf("expected *LegacyPackageError, got %T %v", err, err)
			}
			if le.Kind != "invalid_parameter" {
				t.Errorf("typed kind = %q, want invalid_parameter", le.Kind)
			}
			for _, want := range []string{
				tc.candidate,
				"will not be overwritten or deleted",
				"remove or rename the existing path",
				"choose a different log_path",
			} {
				if !strings.Contains(le.Message, want) {
					t.Errorf("message must contain %q, got %q", want, le.Message)
				}
			}
			if le.Context["log_path"] != tc.candidate {
				t.Errorf("context log_path = %q, want candidate %q", le.Context["log_path"], tc.candidate)
			}
			if le.Context["operation"] != "Create" {
				t.Errorf("context operation = %q, want Create", le.Context["operation"])
			}
		})
	}
}

// TestLPCreateScript_LogPathAbsolutizedBeforeGuard623Round2 pins M1 of the
// #623 review round: $logPath is absolutized exactly once, after the
// user/generated branches converge, BEFORE the step-4b $lpLogCandidates /
// Test-Path guard and before Invoke-LpProcess. The .out/.err guard
// candidates and the EXE redirects are the exact concatenations
// $logPath + '.out' / $logPath + '.err' on that already-absolutized
// variable, and the success Emit-OK reports the same $logPath. Script-text
// pins only: they prove ordering/text, never live Windows behaviour.
func TestLPCreateScript_LogPathAbsolutizedBeforeGuard623Round2(t *testing.T) {
	body := lpCreateScript()
	const absolutize = `$logPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($logPath)`
	if n := strings.Count(body, absolutize); n != 1 {
		t.Errorf("absolutize statement must appear exactly once, found %d", n)
	}
	lp623AssertOrder(t, body, []string{
		`$logPath = [string]$cfg.log_path`,
		`$lpUserLogPath = -not [string]::IsNullOrWhiteSpace($logPath)`,
		`if (-not $lpUserLogPath) {`,
		`$logPath = Join-Path $logDir ($safeName + '_install_' + $stamp + '.log')`,
		absolutize,
		`# 4b) Log ownership guard (#623)`,
		`$lpLogOwned = -not $lpUserLogPath`,
		`$lpLogCandidates = @($logPath)`,
		`if (Test-Path -LiteralPath $lpLogCandidate) {`,
		`$argList += '/i'`,
		`$redirOut = $logPath + '.out'`,
		`$redirErr = $logPath + '.err'`,
		`$r = Invoke-LpProcess -FilePath $exe`,
	})

	// Guard candidates derive from the absolutized $logPath: exact
	// three-line EXE block inside the guard (no relative re-derivation).
	// Each concatenation is parenthesized: in PowerShell the comma
	// operator binds tighter than '+', so the unparenthesized form
	// collapsed both siblings into one space-joined candidate (#623 F01).
	// This substring pin cannot prove PS evaluation semantics; the live
	// LAB rerun is the proof.
	guard := lp623Slice(t, body, "if ($lpUserLogPath) {", "# 5) Build argument list")
	wantCand := "if ($installerType -eq 'exe') {\n    $lpLogCandidates += @(($logPath + '.out'), ($logPath + '.err'))\n  }"
	if !strings.Contains(guard, wantCand) {
		t.Errorf("guard .out/.err candidates must be exact $logPath concatenations after absolutize, got:\n%s", guard)
	}
	if strings.Count(body, `$lpLogCandidates += @(($logPath + '.out'), ($logPath + '.err'))`) != 1 {
		t.Errorf("absolutized .out/.err candidate concatenation must appear exactly once")
	}

	// Emit-OK reports the absolutized $logPath (same variable, after the
	// absolutize statement by construction of the ordering above).
	emitOK := lp623Slice(t, body, "Emit-OK ([ordered]@{", "})\n")
	if !strings.Contains(emitOK, "log_path") || !strings.Contains(emitOK, "= $logPath") {
		t.Errorf("Emit-OK must report log_path = $logPath (absolutized), got:\n%s", emitOK)
	}
	if idxAbs, idxEmit := strings.Index(body, absolutize), strings.Index(body, "Emit-OK ([ordered]@{"); idxEmit <= idxAbs {
		t.Errorf("Emit-OK log_path must come after absolutize (abs=%d emit=%d)", idxAbs, idxEmit)
	}
}

// TestLPCreateScript_WhitespaceLogPathGeneratedBranch623Round2 pins LOW-A
// of the #623 review round: user-supplied classification uses
// [string]::IsNullOrWhiteSpace, so a whitespace-only " " log_path classifies
// as NOT user-supplied ($lpUserLogPath = $false) and takes the generated
// TEMP branch, with ownership granted and the guard skipped. Script-text
// pin only — the " " -> generated-branch consequence is read from the
// pinned classification + branch, not executed on a host.
func TestLPCreateScript_WhitespaceLogPathGeneratedBranch623Round2(t *testing.T) {
	body := lpCreateScript()
	if strings.Contains(body, `$lpUserLogPath = -not [string]::IsNullOrEmpty($logPath)`) {
		t.Errorf("whitespace-only log_path must not be classified via IsNullOrEmpty")
	}
	lp623AssertOrder(t, body, []string{
		`$logPath = [string]$cfg.log_path`,
		`$lpUserLogPath = -not [string]::IsNullOrWhiteSpace($logPath)`,
		`if (-not $lpUserLogPath) {`,
		`$logPath = Join-Path $logDir ($safeName + '_install_' + $stamp + '.log')`,
		`$logPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($logPath)`,
		`$lpLogOwned = -not $lpUserLogPath`,
		`if ($lpUserLogPath) {`,
	})
}

// TestLPCreate_RelativeLogPathGuardEnvelope623Round2 is the behavioural
// (fake-runner) half for M1 with a RELATIVE user log_path: the stdin
// payload carries the relative path verbatim and the dispatched script
// absolutizes before the guard, so the host-shaped guard envelope names
// the absolutized candidate, which surfaces verbatim in the typed
// invalid_parameter error's message and log_path context.
//
// Honesty: the fake runner returns the envelope a host would emit AFTER
// GetUnresolvedProviderPathFromPSPath resolved the relative path against
// the session location; no PowerShell ran. The absolutization itself is
// proven only by the script-shape pins above — live relative-path
// resolution is a lab scenario (C2/C3 proof gaps), not claimed here.
func TestLPCreate_RelativeLogPathGuardEnvelope623Round2(t *testing.T) {
	cases := []struct {
		name          string
		installerType string
		userLogPath   string // relative, as a user might configure
		candidate     string // absolutized candidate a host would report
	}{
		{
			name:          "msi_relative_log_path",
			installerType: "msi",
			userLogPath:   `install.log`,
			candidate:     `C:\session\install.log`,
		},
		{
			name:          "exe_relative_out_sibling",
			installerType: "exe",
			userLogPath:   `logs\tool.log`,
			candidate:     `C:\session\logs\tool.log.out`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lp := lpNewClient(t)
			msg := "log_path already exists on the host as a file" +
				" and will not be overwritten or deleted: " + tc.candidate +
				"; remove or rename the existing path (for example a log retained by a previous failed run) or choose a different log_path, then re-apply"
			wantLogPathJSON, err := json.Marshal(tc.userLogPath)
			if err != nil {
				t.Fatalf("marshal user log_path: %v", err)
			}
			defer stubLPInput(func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
				if !strings.Contains(stdin, `"log_path":`+string(wantLogPathJSON)) {
					t.Errorf("stdin must carry the relative user log_path %s verbatim, got %q", wantLogPathJSON, stdin)
				}
				absIdx := strings.Index(script, `$logPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($logPath)`)
				candIdx := strings.Index(script, `$lpLogCandidates = @($logPath)`)
				guardIdx := strings.Index(script, `if (Test-Path -LiteralPath $lpLogCandidate) {`)
				if absIdx < 0 || candIdx < 0 || guardIdx < 0 || absIdx >= candIdx || candIdx >= guardIdx {
					t.Errorf("dispatched script must absolutize before candidates/guard (abs=%d cand=%d guard=%d)", absIdx, candIdx, guardIdx)
				}
				return lp623ErrEnvelope(t, "invalid_parameter", msg, map[string]string{
					"log_path": tc.candidate,
				}), "", nil
			})()

			in := LegacyPackageInput{
				Name:          "pkg623r2",
				InstallerType: tc.installerType,
				SourcePath:    `C:\pkg623r2-installer.bin`,
				LogPath:       tc.userLogPath,
			}
			if tc.installerType == "exe" {
				in.DisplayNamePattern = "Pkg623*"
			}
			st, err := lp.Create(context.Background(), in)
			if st != nil {
				t.Errorf("state must be nil on guard failure, got %+v", st)
			}
			if err == nil {
				t.Fatal("expected invalid_parameter error for relative pre-existing log_path")
			}
			if !IsLegacyPackageError(err, "invalid_parameter") {
				t.Errorf("kind must be invalid_parameter, got %v", err)
			}
			var le *LegacyPackageError
			if !errors.As(err, &le) {
				t.Fatalf("expected *LegacyPackageError, got %T %v", err, err)
			}
			if le.Context["log_path"] != tc.candidate {
				t.Errorf("context log_path = %q, want absolutized candidate %q", le.Context["log_path"], tc.candidate)
			}
			if !strings.Contains(le.Message, tc.candidate) {
				t.Errorf("message must contain absolutized candidate %q, got %q", tc.candidate, le.Message)
			}
		})
	}
}

// TestLPCreateScript_LogPathAbsolutizeTryCatch623Round3 pins the round-3
// try/catch wrap around absolutization (commit 584a40f): the
// pre-absolutize value is captured in $lpPreAbsLogPath before the try,
// GetUnresolvedProviderPathFromPSPath runs inside the try, and the catch
// emits invalid_parameter naming the pre-absolutize value (message and
// log_path context), removes a downloaded installer only when
// $downloaded, and returns — all before the $lpLogCandidates guard.
// Script-text pin only: it proves the generated script shape, never that
// a live PowerShell session threw, caught, cleaned up, or returned.
func TestLPCreateScript_LogPathAbsolutizeTryCatch623Round3(t *testing.T) {
	body := lpCreateScript()
	const absolutize = `$logPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($logPath)`
	if n := strings.Count(body, absolutize); n != 1 {
		t.Errorf("absolutize statement must appear exactly once after the try/catch wrap, found %d", n)
	}
	if n := strings.Count(body, `$lpPreAbsLogPath = $logPath`); n != 1 {
		t.Errorf("pre-absolutize capture must appear exactly once, found %d", n)
	}
	if n := strings.Count(body, "log_path cannot be resolved to an absolute provider path"); n != 1 {
		t.Errorf("unresolvable log_path Emit-Err must appear exactly once, found %d", n)
	}

	// Narrow window from the capture to the step-4b guard head so generic
	// fragments ("try {", "return") are judged inside this block only.
	window := lp623Slice(t, body, "$lpPreAbsLogPath = $logPath", "# 4b) Log ownership guard (#623)")
	wantHead := "$lpPreAbsLogPath = $logPath\ntry {\n  " + absolutize + "\n} catch {"
	if !strings.Contains(window, wantHead) {
		t.Errorf("capture must precede try and absolutize must sit inside it, got:\n%s", window)
	}
	wantCatch := "} catch {\n  Emit-Err 'invalid_parameter' (\"log_path cannot be resolved to an absolute provider path: \" + $lpPreAbsLogPath + \": \" + $_.Exception.Message) @{ log_path = $lpPreAbsLogPath }\n  if ($downloaded) { Remove-LpDownload $installerPath }\n  return\n}"
	if !strings.Contains(window, wantCatch) {
		t.Errorf("catch must emit invalid_parameter naming $lpPreAbsLogPath with @{ log_path = $lpPreAbsLogPath }, remove the download only under if ($downloaded), and return, got:\n%s", window)
	}
	lp623AssertOrder(t, window, []string{
		`$lpPreAbsLogPath = $logPath`,
		"try {",
		absolutize,
		"} catch {",
		`Emit-Err 'invalid_parameter' ("log_path cannot be resolved`,
		`@{ log_path = $lpPreAbsLogPath }`,
		`if ($downloaded) { Remove-LpDownload $installerPath }`,
		"return",
	})

	// The catch block sits before the $lpLogCandidates guard in the full
	// script, so an unresolvable path fails before any Test-Path probe.
	catchIdx := strings.Index(body, `("log_path cannot be resolved to an absolute provider path: "`)
	candIdx := strings.Index(body, `$lpLogCandidates = @($logPath)`)
	if catchIdx < 0 || candIdx < 0 || catchIdx >= candIdx {
		t.Errorf("absolutize catch (idx %d) must precede $lpLogCandidates guard (idx %d)", catchIdx, candIdx)
	}
}

// TestLPCreate_UnresolvableLogPathEnvelope623Round3 is the behavioural
// (fake-runner) half for round 3: a host-shaped envelope of the kind the
// absolutize catch emits for a log_path naming a nonexistent PSDrive
// (Foo:\install.log) surfaces from Create as a typed invalid_parameter
// *LegacyPackageError — not unknown, which is how this client maps a
// missing envelope (EnvelopeStageNoEnvelope) — with the pre-absolutize
// value in both the message and the log_path context.
//
// Honesty: the fake runner returns the envelope; no PowerShell provider
// resolution ran, no PSDrive was probed, and the catch's
// Remove-LpDownload cleanup was not executed. The script-shape half is
// pinned above. Live throw/catch/cleanup on a host is a lab scenario
// (see proof_gaps), not claimed here.
func TestLPCreate_UnresolvableLogPathEnvelope623Round3(t *testing.T) {
	lp := lpNewClient(t)
	const userLogPath = `Foo:\install.log`
	const excText = "Cannot find drive. A drive with the name 'Foo' does not exist."
	msg := "log_path cannot be resolved to an absolute provider path: " + userLogPath + ": " + excText
	wantLogPathJSON, err := json.Marshal(userLogPath)
	if err != nil {
		t.Fatalf("marshal user log_path: %v", err)
	}
	defer stubLPInput(func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		if !strings.Contains(stdin, `"log_path":`+string(wantLogPathJSON)) {
			t.Errorf("stdin must carry the unresolvable user log_path %s verbatim, got %q", wantLogPathJSON, stdin)
		}
		preIdx := strings.Index(script, `$lpPreAbsLogPath = $logPath`)
		catchIdx := strings.Index(script, `("log_path cannot be resolved to an absolute provider path: "`)
		candIdx := strings.Index(script, `$lpLogCandidates = @($logPath)`)
		if preIdx < 0 || catchIdx < 0 || candIdx < 0 || preIdx >= catchIdx || catchIdx >= candIdx {
			t.Errorf("dispatched script must capture, catch, and only then guard (pre=%d catch=%d cand=%d)", preIdx, catchIdx, candIdx)
		}
		if !strings.Contains(script, "if ($downloaded) { Remove-LpDownload $installerPath }") {
			t.Errorf("dispatched script is missing the gated downloaded-installer cleanup")
		}
		return lp623ErrEnvelope(t, "invalid_parameter", msg, map[string]string{
			"log_path": userLogPath,
		}), "", nil
	})()

	in := LegacyPackageInput{
		Name:          "pkg623r3",
		InstallerType: "msi",
		SourcePath:    `C:\pkg623r3-installer.bin`,
		LogPath:       userLogPath,
	}
	st, err := lp.Create(context.Background(), in)
	if st != nil {
		t.Errorf("state must be nil on unresolvable log_path, got %+v", st)
	}
	if err == nil {
		t.Fatal("expected invalid_parameter error for unresolvable log_path")
	}
	if !IsLegacyPackageError(err, "invalid_parameter") {
		t.Errorf("kind must be invalid_parameter, got %v", err)
	}
	if IsLegacyPackageError(err, "unknown") {
		t.Errorf("unresolvable log_path must not degrade to unknown/no_envelope, got %v", err)
	}
	var le *LegacyPackageError
	if !errors.As(err, &le) {
		t.Fatalf("expected *LegacyPackageError, got %T %v", err, err)
	}
	if le.Kind != "invalid_parameter" {
		t.Errorf("typed kind = %q, want invalid_parameter", le.Kind)
	}
	for _, want := range []string{"log_path cannot be resolved", userLogPath, excText} {
		if !strings.Contains(le.Message, want) {
			t.Errorf("message must contain %q, got %q", want, le.Message)
		}
	}
	if le.Context["log_path"] != userLogPath {
		t.Errorf("context log_path = %q, want pre-absolutize value %q", le.Context["log_path"], userLogPath)
	}
	if le.Context["operation"] != "Create" {
		t.Errorf("context operation = %q, want Create", le.Context["operation"])
	}
}

// TestLPCreateScript_LogCandidatesParenthesized623Round4 is the F01
// regression pin for the lab-found EXE .out/.err guard collapse (fix
// be1c837, pin update 6cc1b99): in PowerShell the comma operator binds
// tighter than '+', so the unparenthesized
// @($logPath + '.out', $logPath + '.err') collapsed both siblings into a
// single space-joined candidate and the Test-Path guard never probed a
// pre-existing .out/.err file. The earlier substring pins counted
// `$logPath + '.out'` / `$logPath + '.err'` individually, which occur in
// BOTH the buggy collapsed text and the fixed text, so they passed on
// the bug. This round-4 pin instead (1) requires the EXACT
// parenthesized construction `@(($logPath + '.out'), ($logPath + '.err'))`
// exactly once, (2) requires the collapsed form to occur ZERO times in
// lpCreateBody — the production script string, not this test file (the
// forbidden literal below appears here only as the search needle) — and
// (3) pins the full candidates block verbatim, so .out and .err are
// separate array elements inside the EXE-conditional +=.
//
// Honesty: substring/exact-count pins prove script text shape only —
// they never execute PowerShell array/comma semantics. Live PS
// evaluation (each sibling probed as its own candidate) is proven by
// the lab rerun (scenarios 02/02b), not by this test; Tier-A C1/C2 are
// not claimed proven by unit tests alone.
func TestLPCreateScript_LogCandidatesParenthesized623Round4(t *testing.T) {
	const parenthesized = `@(($logPath + '.out'), ($logPath + '.err'))`
	const collapsed = `@($logPath + '.out', $logPath + '.err')`
	if n := strings.Count(lpCreateBody, parenthesized); n != 1 {
		t.Errorf("lpCreateBody must contain the exact parenthesized .out/.err construction %q exactly once, found %d", parenthesized, n)
	}
	if n := strings.Count(lpCreateBody, collapsed); n != 0 {
		t.Errorf("lpCreateBody must not contain the collapsed (unparenthesized) .out/.err construction %q, found %d (comma binds tighter than '+' in PowerShell, so this form probes one collapsed candidate instead of two siblings)", collapsed, n)
	}
	// Full candidates block verbatim: .out and .err as separate
	// parenthesized array elements under the EXE-conditional +=.
	wantBlock := "  $lpLogCandidates = @($logPath)\n" +
		"  if ($installerType -eq 'exe') {\n" +
		"    $lpLogCandidates += @(($logPath + '.out'), ($logPath + '.err'))\n" +
		"  }\n" +
		"  foreach ($lpLogCandidate in $lpLogCandidates) {"
	if n := strings.Count(lpCreateBody, wantBlock); n != 1 {
		t.Errorf("lpCreateBody must contain the full $lpLogCandidates block verbatim exactly once (\n%s\n), found %d", wantBlock, n)
	}
}
