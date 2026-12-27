// Package winclient — unit tests for FeatureClient.
//
// These tests stub the package-level seam runFeaturePowerShell to inject
// scripted stdout/stderr/err triples. They cover the 9 edge cases from the
// windows_feature spec:
//
//	EC-1  Unknown feature name           -> NewFeatureError(not_found) at Install
//	EC-2  Drift (uninstalled out-of-band)-> Read returns FeatureInfo with installed=false
//	EC-3  install_state=Removed w/o source -> source_missing at Install
//	EC-4  Reboot required, restart=false -> resp.RestartNeeded surfaced
//	EC-5  Insufficient permissions      -> permission_denied with admin hint
//	EC-6  ForceNew on include_*         -> resource layer concern, asserted there
//	EC-7  Parent feature absent         -> dependency_missing
//	EC-8  SSH timeout                 -> ctx.Err() -> FeatureErrorTimeout
//	EC-9  Cmdlet unavailable (client SKU)-> unsupported_sku
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

func newFeatTestClient(t *testing.T) *Client {
	t.Helper()
	c, err := New(Config{
		Host:                  "win01",
		Username:              "u",
		Password:              "p",
		Timeout:               30 * time.Second,
		InsecureIgnoreHostKey: BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

// stubFeatRun replaces runFeaturePowerShell for the duration of a test.
func stubFeatRun(fn func(ctx context.Context, c *Client, script string) (string, string, error)) func() {
	prev := runFeaturePowerShell
	runFeaturePowerShell = fn
	return func() { runFeaturePowerShell = prev }
}

func featOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("marshal ok: %v", err)
	}
	return string(b) + "\n"
}

func featErr(t *testing.T, kind, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok":      false,
		"kind":    kind,
		"message": msg,
		"context": map[string]string{},
	})
	if err != nil {
		t.Fatalf("marshal err: %v", err)
	}
	return string(b) + "\n"
}

func fakeFeatureData(name, state string) map[string]any {
	return map[string]any{
		"name":            name,
		"display_name":    name + " Display",
		"description":     "feature description",
		"installed":       state == "Installed",
		"install_state":   state,
		"restart_pending": false,
	}
}

func fakeInstallData(name, state string, restart bool, exitCode string) map[string]any {
	return map[string]any{
		"feature":          fakeFeatureData(name, state),
		"restart_needed":   restart,
		"success":          true,
		"exit_code":        exitCode,
		"reboot_scheduled": false,
	}
}

// -----------------------------------------------------------------------------
// FeatureError type
// -----------------------------------------------------------------------------

func TestFeatureError_ErrorAndUnwrap(t *testing.T) {
	cause := errors.New("underlying")
	e := NewFeatureError(FeatureErrorTimeout, "install timed out", cause,
		map[string]string{"name": "Web-Server"})
	if !errors.Is(e, cause) {
		t.Error("Unwrap mismatch")
	}
	msg := e.Error()
	if !strings.Contains(msg, "timeout") || !strings.Contains(msg, "install timed out") ||
		!strings.Contains(msg, "underlying") {
		t.Errorf("Error() unexpected: %q", msg)
	}
	e2 := NewFeatureError(FeatureErrorNotFound, "gone", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("no-cause Error leaks <nil>: %q", e2.Error())
	}
}

func TestFeatureError_Is_And_IsFeatureError(t *testing.T) {
	e := NewFeatureError(FeatureErrorNotFound, "x", nil, nil)
	if !errors.Is(e, ErrFeatureNotFound) {
		t.Error("errors.Is(ErrFeatureNotFound) should match by kind")
	}
	if errors.Is(e, ErrFeaturePermission) {
		t.Error("errors.Is across kinds should not match")
	}
	if !IsFeatureError(e, FeatureErrorNotFound) {
		t.Error("IsFeatureError should match")
	}
	if IsFeatureError(errors.New("plain"), FeatureErrorNotFound) {
		t.Error("IsFeatureError on plain error must be false")
	}
	if e.Is(errors.New("plain")) {
		t.Error("Is against non-FeatureError should be false")
	}
}

func TestMapFeatureKind(t *testing.T) {
	cases := map[string]FeatureErrorKind{
		"not_found":               FeatureErrorNotFound,
		"permission_denied":       FeatureErrorPermission,
		"source_missing":          FeatureErrorSourceMissing,
		"dependency_missing":      FeatureErrorDependencyMissing,
		"unsupported_sku":         FeatureErrorUnsupportedSKU,
		"timeout":                 FeatureErrorTimeout,
		"invalid_parameter":       FeatureErrorInvalidParameter,
		"install_failed":          FeatureErrorInstallFailed,
		"uninstall_failed":        FeatureErrorUninstallFailed,
		"insufficient_disk_space": FeatureErrorInsufficientDiskSpace,
		"":                        FeatureErrorUnknown,
		"weird_kind":              FeatureErrorUnknown,
	}
	for in, want := range cases {
		if got := mapFeatureKind(in); got != want {
			t.Errorf("mapFeatureKind(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPsBool(t *testing.T) {
	if psBool(true) != "true" {
		t.Errorf("psBool(true) = %q", psBool(true))
	}
	if psBool(false) != "false" {
		t.Errorf("psBool(false) = %q", psBool(false))
	}
}

// -----------------------------------------------------------------------------
// Input validation short-circuits
// -----------------------------------------------------------------------------

func TestFeatureRead_EmptyName(t *testing.T) {
	f := NewFeatureClient(newFeatTestClient(t))
	if _, err := f.Read(context.Background(), ""); !IsFeatureError(err, FeatureErrorInvalidParameter) {
		t.Errorf("empty name should yield invalid_parameter, got %v", err)
	}
	if _, err := f.Read(context.Background(), "   "); !IsFeatureError(err, FeatureErrorInvalidParameter) {
		t.Errorf("whitespace name should yield invalid_parameter, got %v", err)
	}
}

func TestFeatureInstall_EmptyName(t *testing.T) {
	f := NewFeatureClient(newFeatTestClient(t))
	if _, _, err := f.Install(context.Background(), FeatureInput{}); !IsFeatureError(err, FeatureErrorInvalidParameter) {
		t.Errorf("expected invalid_parameter, got %v", err)
	}
}

func TestFeatureUninstall_EmptyName(t *testing.T) {
	f := NewFeatureClient(newFeatTestClient(t))
	if _, _, err := f.Uninstall(context.Background(), FeatureInput{}); !IsFeatureError(err, FeatureErrorInvalidParameter) {
		t.Errorf("expected invalid_parameter, got %v", err)
	}
}

// -----------------------------------------------------------------------------
// runFeatureEnvelope: ctx cancel (EC-8) / transport / no envelope / bad JSON
// -----------------------------------------------------------------------------

func TestRunFeatureEnvelope_Timeout_EC8(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return "", "", context.Canceled
	})
	defer restore()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := NewFeatureClient(newFeatTestClient(t))
	_, err := f.Read(ctx, "Web-Server")
	if !IsFeatureError(err, FeatureErrorTimeout) {
		t.Errorf("EC-8 expected timeout, got %v", err)
	}
	if err != nil && !strings.Contains(err.Error(), "Web-Server") {
		t.Errorf("timeout error should reference feature name: %s", err.Error())
	}
}

func TestRunFeatureEnvelope_TransportError(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return "stdout-junk", "stderr-junk", errors.New("ssh: tcp reset")
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	_, err := f.Read(context.Background(), "Web-Server")
	if !IsFeatureError(err, FeatureErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestRunFeatureEnvelope_NoJSON(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return "WARNING: no JSON\n", "", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	_, err := f.Read(context.Background(), "Web-Server")
	if !IsFeatureError(err, FeatureErrorUnknown) {
		t.Errorf("missing envelope should yield unknown, got %v", err)
	}
}

func TestRunFeatureEnvelope_MalformedJSON(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return "{not:valid,json}\n", "", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	_, err := f.Read(context.Background(), "Web-Server")
	if !IsFeatureError(err, FeatureErrorUnknown) {
		t.Errorf("malformed JSON should yield unknown, got %v", err)
	}
}

// -----------------------------------------------------------------------------
// Read
// -----------------------------------------------------------------------------

func TestFeatureRead_HappyPath_Installed(t *testing.T) {
	var captured string
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return featOK(t, fakeFeatureData("Web-Server", "Installed")), "", nil
	})
	defer restore()

	f := NewFeatureClient(newFeatTestClient(t))
	info, err := f.Read(context.Background(), "Web-Server")
	if err != nil {
		t.Fatalf("Read err: %v", err)
	}
	if info == nil {
		t.Fatal("expected info, got nil")
	}
	if info.Name != "Web-Server" || !info.Installed || info.InstallState != "Installed" {
		t.Errorf("unexpected info: %+v", info)
	}
	if !strings.Contains(captured, "'Web-Server'") {
		t.Errorf("script missing quoted feature name: %s", captured)
	}
}

func TestFeatureRead_DriftAvailable_EC2(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return featOK(t, fakeFeatureData("Web-Server", "Available")), "", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	info, err := f.Read(context.Background(), "Web-Server")
	if err != nil {
		t.Fatalf("Read err: %v", err)
	}
	if info == nil || info.Installed || info.InstallState != "Available" {
		t.Errorf("EC-2 drift: expected Available/installed=false, got %+v", info)
	}
}

func TestFeatureRead_NullData_NotFound(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return `{"ok":true,"data":null}` + "\n", "", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	info, err := f.Read(context.Background(), "Web-Server")
	if err != nil {
		t.Fatalf("Read err: %v", err)
	}
	if info != nil {
		t.Errorf("expected nil info, got %+v", info)
	}
}

func TestFeatureRead_NotFoundViaKind(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return featErr(t, "not_found", "No match was found"), "", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	info, err := f.Read(context.Background(), "Web-Server")
	if err != nil {
		t.Errorf("not_found should be swallowed by Read, got %v", err)
	}
	if info != nil {
		t.Errorf("expected nil info, got %+v", info)
	}
}

func TestFeatureRead_PermissionDenied_EC5(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return featErr(t, "permission_denied", "Access is denied"), "", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	_, err := f.Read(context.Background(), "Web-Server")
	if !IsFeatureError(err, FeatureErrorPermission) {
		t.Fatalf("EC-5 expected permission_denied, got %v", err)
	}
	if !strings.Contains(err.Error(), "Local Administrator") {
		t.Errorf("EC-5 missing admin hint: %s", err.Error())
	}
}

func TestFeatureRead_UnsupportedSKU_EC9(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return featErr(t, "unsupported_sku",
			"Install-WindowsFeature is not available; use Enable-WindowsOptionalFeature instead."), "", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	_, err := f.Read(context.Background(), "Web-Server")
	if !IsFeatureError(err, FeatureErrorUnsupportedSKU) {
		t.Errorf("EC-9 expected unsupported_sku, got %v", err)
	}
}

func TestFeatureRead_UnparseablePayload(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return `{"ok":true,"data":"not-an-object"}` + "\n", "", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	_, err := f.Read(context.Background(), "Web-Server")
	if !IsFeatureError(err, FeatureErrorUnknown) {
		t.Errorf("expected unknown for unparseable payload, got %v", err)
	}
}

// -----------------------------------------------------------------------------
// Install
// -----------------------------------------------------------------------------

func TestFeatureInstall_HappyPath(t *testing.T) {
	var captured string
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return featOK(t, fakeInstallData("Web-Server", "Installed", false, "Success")), "", nil
	})
	defer restore()

	f := NewFeatureClient(newFeatTestClient(t))
	info, result, err := f.Install(context.Background(), FeatureInput{
		Name:                   "Web-Server",
		IncludeSubFeatures:     true,
		IncludeManagementTools: true,
		Source:                 `\\srv\share\sxs`,
		Restart:                false,
	})
	if err != nil {
		t.Fatalf("Install err: %v", err)
	}
	if info == nil || info.Name != "Web-Server" || !info.Installed {
		t.Errorf("unexpected info: %+v", info)
	}
	if result == nil || result.RestartNeeded || !result.Success || result.ExitCode != "Success" {
		t.Errorf("unexpected result: %+v", result)
	}
	if !strings.Contains(captured, "'Web-Server'") {
		t.Errorf("script missing quoted name")
	}
	if !strings.Contains(captured, `'\\srv\share\sxs'`) {
		t.Errorf("script missing quoted source: %s", captured)
	}
	if !strings.Contains(captured, "-IncludeSub:$true") || !strings.Contains(captured, "-IncludeMgmt:$true") {
		t.Errorf("script missing IncludeSub/IncludeMgmt switches: %s", captured)
	}
}

func TestFeatureInstall_RestartNeeded_EC4(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		d := fakeInstallData("Web-Server", "Installed", true, "SuccessRestartRequired")
		feat, ok := d["feature"].(map[string]any)
		if !ok {
			t.Fatalf("expected feature map, got %T", d["feature"])
		}
		feat["restart_pending"] = true
		return featOK(t, d), "", nil
	})
	defer restore()

	f := NewFeatureClient(newFeatTestClient(t))
	info, result, err := f.Install(context.Background(), FeatureInput{Name: "Web-Server"})
	if err != nil {
		t.Fatalf("Install err: %v", err)
	}
	if !result.RestartNeeded {
		t.Error("EC-4: result.RestartNeeded should be true")
	}
	if !info.RestartPending {
		t.Error("EC-4: info.RestartPending should be true")
	}
	if result.ExitCode != "SuccessRestartRequired" {
		t.Errorf("ExitCode = %q", result.ExitCode)
	}
}

func TestFeatureInstall_NotFound_EC1(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return featErr(t, "not_found", "Feature 'Bogus-Role' was not found on this host."), "", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	_, _, err := f.Install(context.Background(), FeatureInput{Name: "Bogus-Role"})
	if !IsFeatureError(err, FeatureErrorNotFound) {
		t.Errorf("EC-1 expected not_found, got %v", err)
	}
}

func TestFeatureInstall_SourceMissing_EC3(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return featErr(t, "source_missing",
				"Feature 'Web-Server' has install_state=Removed; an SxS/WIM 'source' path is required to install it."),
			"", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	_, _, err := f.Install(context.Background(), FeatureInput{Name: "Web-Server"})
	if !IsFeatureError(err, FeatureErrorSourceMissing) {
		t.Errorf("EC-3 expected source_missing, got %v", err)
	}
	if !strings.Contains(err.Error(), "source") {
		t.Errorf("EC-3 message should mention 'source': %s", err.Error())
	}
}

func TestFeatureInstall_DependencyMissing_EC7(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return featErr(t, "dependency_missing",
				"The feature 'Web-Mgmt-Service' depends on parent feature 'Web-Server' which is not installed."),
			"", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	_, _, err := f.Install(context.Background(), FeatureInput{Name: "Web-Mgmt-Service"})
	if !IsFeatureError(err, FeatureErrorDependencyMissing) {
		t.Errorf("EC-7 expected dependency_missing, got %v", err)
	}
}

// #556 post-condition: Success=false from the cmdlet must fail loudly as
// install_failed (with exit_code + observed install_state in context),
// even though the script Emit-OKs. A success=true payload whose re-read
// still shows the feature not Installed (Available), or no feature at
// all, must fail the same way.
func TestFeatureInstall_NotConverged556(t *testing.T) {
	cases := []struct {
		name string
		data map[string]any
	}{
		{"success false", func() map[string]any {
			d := fakeInstallData("Web-Server", "Available", false, "Failed")
			d["success"] = false
			return d
		}()},
		{"success true but still available", fakeInstallData("Web-Server", "Available", false, "Success")},
		{"success true but feature missing", map[string]any{
			"feature": nil, "restart_needed": false, "success": true, "exit_code": "Success", "reboot_scheduled": false,
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
				return featOK(t, tc.data), "", nil
			})
			defer restore()
			f := NewFeatureClient(newFeatTestClient(t))
			info, result, err := f.Install(context.Background(), FeatureInput{Name: "Web-Server"})
			if !IsFeatureError(err, FeatureErrorInstallFailed) {
				t.Fatalf("expected install_failed, got info=%+v result=%+v err=%v", info, result, err)
			}
			if info != nil || result != nil {
				t.Errorf("failed install must not claim success state, got info=%+v result=%+v", info, result)
			}
			var fe *FeatureError
			if !errors.As(err, &fe) {
				t.Fatalf("expected *FeatureError, got %T", err)
			}
			if fe.Context["exit_code"] == "" {
				t.Errorf("context must carry exit_code, got %v", fe.Context)
			}
			if _, ok := fe.Context["install_state"]; !ok {
				t.Errorf("context must carry observed install_state, got %v", fe.Context)
			}
			if !strings.Contains(fe.Message, "did not converge") {
				t.Errorf("message must not claim success, got %q", fe.Message)
			}
		})
	}
}

// #652 Go-side post-condition (defence in depth behind the script
// post-check): a parent-Installed, Success=true payload carrying a
// non-empty missing_subfeatures list must fail as install_failed/
// phase=postcheck naming the missing features when sub-features or
// management tools were requested, and must succeed when neither flag
// was requested (payload ignored) or the list is empty. Scope is
// decided script-side only (include_sub_features: full recursive
// tree; include_management_tools alone: depth-1 *Mgmt*/*Management*
// children, so depth-2 Web-Mgmt-Compat/Web-Mgmt-Service descendants
// never reach this list in mgmt-only mode); Go consumes the script's
// missing_subfeatures list as-is and recomputes no depth logic.
func TestFeatureInstall_MissingSubfeatures652(t *testing.T) {
	withMissing := func(missing any) map[string]any {
		d := fakeInstallData("Web-Server", "Installed", false, "Success")
		d["missing_subfeatures"] = missing
		return d
	}
	cases := []struct {
		name    string
		data    map[string]any
		input   FeatureInput
		wantErr bool
		wantCtx string // expected missing_subfeatures context when wantErr
	}{
		{
			name:    "missing with IncludeSubFeatures fails naming both",
			data:    withMissing([]string{"Web-Ftp-Server", "Web-Mgmt-Compat"}),
			input:   FeatureInput{Name: "Web-Server", IncludeSubFeatures: true},
			wantErr: true,
			wantCtx: "Web-Ftp-Server,Web-Mgmt-Compat",
		},
		{
			name:    "missing with IncludeManagementTools only fails",
			data:    withMissing([]string{"Web-Mgmt-Console"}),
			input:   FeatureInput{Name: "Web-Server", IncludeManagementTools: true},
			wantErr: true,
			wantCtx: "Web-Mgmt-Console",
		},
		{
			name:    "missing as bare string (PS single-element collapse) fails",
			data:    withMissing("Web-Ftp-Server"),
			input:   FeatureInput{Name: "Web-Server", IncludeSubFeatures: true},
			wantErr: true,
			wantCtx: "Web-Ftp-Server",
		},
		{
			name:    "missing ignored when neither flag requested",
			data:    withMissing([]string{"Web-Ftp-Server"}),
			input:   FeatureInput{Name: "Web-Server"},
			wantErr: false,
		},
		{
			name:    "empty missing succeeds with IncludeSubFeatures",
			data:    withMissing([]string{}),
			input:   FeatureInput{Name: "Web-Server", IncludeSubFeatures: true},
			wantErr: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
				return featOK(t, tc.data), "", nil
			})
			defer restore()
			f := NewFeatureClient(newFeatTestClient(t))
			info, result, err := f.Install(context.Background(), tc.input)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("expected success, got %v", err)
				}
				if info == nil || !info.Installed || result == nil || !result.Success {
					t.Errorf("expected installed success, got info=%+v result=%+v", info, result)
				}
				return
			}
			if !IsFeatureError(err, FeatureErrorInstallFailed) {
				t.Fatalf("expected install_failed, got info=%+v result=%+v err=%v", info, result, err)
			}
			if info != nil || result != nil {
				t.Errorf("failed install must not claim success state, got info=%+v result=%+v", info, result)
			}
			var fe *FeatureError
			if !errors.As(err, &fe) {
				t.Fatalf("expected *FeatureError, got %T", err)
			}
			if fe.Context["phase"] != "postcheck" {
				t.Errorf("context phase = %q, want postcheck (context %v)", fe.Context["phase"], fe.Context)
			}
			if fe.Context["missing_subfeatures"] != tc.wantCtx {
				t.Errorf("context missing_subfeatures = %q, want %q (context %v)", fe.Context["missing_subfeatures"], tc.wantCtx, fe.Context)
			}
			for _, missing := range strings.Split(tc.wantCtx, ",") {
				if !strings.Contains(fe.Message, missing) {
					t.Errorf("message must name missing feature %q, got %q", missing, fe.Message)
				}
			}
			if !strings.Contains(fe.Message, "did not converge") {
				t.Errorf("message must not claim success, got %q", fe.Message)
			}
		})
	}
}

func TestFeatureInstall_BadPayload(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return `{"ok":true,"data":42}` + "\n", "", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	_, _, err := f.Install(context.Background(), FeatureInput{Name: "Web-Server"})
	if !IsFeatureError(err, FeatureErrorUnknown) {
		t.Errorf("expected unknown for bad payload, got %v", err)
	}
}

// -----------------------------------------------------------------------------
// Uninstall
// -----------------------------------------------------------------------------

func TestFeatureUninstall_HappyPath(t *testing.T) {
	var captured string
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return featOK(t, fakeInstallData("Web-Server", "Available", false, "Success")), "", nil
	})
	defer restore()

	f := NewFeatureClient(newFeatTestClient(t))
	info, result, err := f.Uninstall(context.Background(), FeatureInput{
		Name:                   "Web-Server",
		IncludeManagementTools: true,
		Restart:                true,
	})
	if err != nil {
		t.Fatalf("Uninstall err: %v", err)
	}
	if info == nil || info.Installed {
		t.Errorf("after uninstall, installed must be false: %+v", info)
	}
	if result == nil || !result.Success {
		t.Errorf("unexpected result: %+v", result)
	}
	if !strings.Contains(captured, "Run-Uninstall") {
		t.Errorf("script must call Run-Uninstall: %s", captured)
	}
}

func TestFeatureUninstall_AlreadyAbsent(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return featOK(t, map[string]any{
			"feature":        nil,
			"restart_needed": false,
			"success":        true,
			"exit_code":      "NoChangeNeeded",
		}), "", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	info, result, err := f.Uninstall(context.Background(), FeatureInput{Name: "Web-Server"})
	if err != nil {
		t.Fatalf("Uninstall err: %v", err)
	}
	if info != nil {
		t.Errorf("expected nil info when feature absent, got %+v", info)
	}
	if result == nil || result.ExitCode != "NoChangeNeeded" {
		t.Errorf("unexpected result: %+v", result)
	}
}

func TestFeatureUninstall_RestartNeeded(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return featOK(t, fakeInstallData("Web-Server", "Available", true, "SuccessRestartRequired")), "", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	_, result, err := f.Uninstall(context.Background(), FeatureInput{Name: "Web-Server"})
	if err != nil {
		t.Fatalf("Uninstall err: %v", err)
	}
	if !result.RestartNeeded {
		t.Error("expected RestartNeeded=true")
	}
}

func TestFeatureUninstall_PermissionDenied(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return featErr(t, "permission_denied", "Access is denied"), "", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	_, _, err := f.Uninstall(context.Background(), FeatureInput{Name: "Web-Server"})
	if !IsFeatureError(err, FeatureErrorPermission) {
		t.Errorf("expected permission_denied, got %v", err)
	}
}

// #556 post-condition: Success=true but the re-read still shows the
// feature Installed must fail as uninstall_failed; Success=false must
// fail the same way even when the feature happens to be gone.
func TestFeatureUninstall_NotConverged556(t *testing.T) {
	cases := []struct {
		name string
		data map[string]any
	}{
		{"success true but still installed", fakeInstallData("Web-Server", "Installed", false, "Success")},
		{"success false", func() map[string]any {
			d := fakeInstallData("Web-Server", "Available", false, "Failed")
			d["success"] = false
			return d
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
				return featOK(t, tc.data), "", nil
			})
			defer restore()
			f := NewFeatureClient(newFeatTestClient(t))
			info, result, err := f.Uninstall(context.Background(), FeatureInput{Name: "Web-Server"})
			if !IsFeatureError(err, FeatureErrorUninstallFailed) {
				t.Fatalf("expected uninstall_failed, got info=%+v result=%+v err=%v", info, result, err)
			}
			if info != nil || result != nil {
				t.Errorf("failed uninstall must not claim success state, got info=%+v result=%+v", info, result)
			}
			var fe *FeatureError
			if !errors.As(err, &fe) {
				t.Fatalf("expected *FeatureError, got %T", err)
			}
			if fe.Context["exit_code"] == "" || fe.Context["install_state"] == "" {
				t.Errorf("context must carry exit_code + observed install_state, got %v", fe.Context)
			}
		})
	}
}

func TestFeatureUninstall_BadPayload(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return `{"ok":true,"data":"oops"}` + "\n", "", nil
	})
	defer restore()
	f := NewFeatureClient(newFeatTestClient(t))
	_, _, err := f.Uninstall(context.Background(), FeatureInput{Name: "Web-Server"})
	if !IsFeatureError(err, FeatureErrorUnknown) {
		t.Errorf("expected unknown for bad payload, got %v", err)
	}
}

// -----------------------------------------------------------------------------
// Deferred reboot (#200)
// -----------------------------------------------------------------------------
//
// Install/Uninstall-WindowsFeature must never receive -Restart: a synchronous
// reboot lands mid-call, kills the SSH session before the envelope is emitted
// and surfaces as a transport error with nothing recorded in state. The
// scripts schedule a detached reboot (shutdown.exe /r /t 60) only when the
// caller opted in ($Restart) AND the cmdlet result reports RestartNeeded,
// with the Emit-OK envelope as the last stdout line.

func TestFeatureInstall_NoSynchronousRestart_DeferredReboot(t *testing.T) {
	var captured string
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return featOK(t, fakeInstallData("AD-Domain-Services", "Installed", true, "SuccessRestartRequired")), "", nil
	})
	defer restore()

	f := NewFeatureClient(newFeatTestClient(t))
	info, result, err := f.Install(context.Background(), FeatureInput{
		Name:    "AD-Domain-Services",
		Restart: true,
	})
	if err != nil {
		t.Fatalf("Install err: %v", err)
	}
	if info == nil || result == nil || !result.RestartNeeded {
		t.Fatalf("expected parsed install result, got info=%+v result=%+v", info, result)
	}
	if strings.Contains(captured, "$params['Restart']") {
		t.Error("script must not pass -Restart to Install-WindowsFeature (synchronous mid-call reboot, #200)")
	}
	if !strings.Contains(captured, "if ($Restart -and $restartNeeded -and $success)") {
		t.Error("script must gate the deferred reboot on $Restart -and $restartNeeded -and $success")
	}
	if !strings.Contains(captured, "shutdown.exe /r /t 60") {
		t.Error("script must schedule a detached reboot via shutdown.exe /r /t 60")
	}
	shutdownIdx := strings.Index(captured, "shutdown.exe")
	emitIdx := strings.LastIndex(captured, "Emit-OK")
	if shutdownIdx < 0 || emitIdx < 0 || emitIdx < shutdownIdx {
		t.Errorf("Emit-OK envelope must be the last stdout line, after the shutdown schedule (shutdown=%d emit=%d)", shutdownIdx, emitIdx)
	}
	if !strings.Contains(captured, "$LASTEXITCODE -eq 0") {
		t.Error("script must check $LASTEXITCODE after shutdown.exe (native-exe failure does not throw, #200)")
	}
	if !strings.Contains(captured, "reboot_scheduled") {
		t.Error("script must report reboot_scheduled in the Emit-OK payload")
	}
	if !strings.Contains(captured, "$r.RestartNeeded -eq $true -or $r.RestartNeeded -eq 1") {
		t.Error("script must use explicit RestartNeeded coercion (-eq 'Yes'/$true/1, not [bool] cast)")
	}
	if !strings.Contains(captured, "-Restart:$true") {
		t.Error("Go call must still forward the Restart opt-in to the Run-Install gate")
	}
}

// The #662 free-disk preflight in Run-Install must fire only when pending
// install work exists: adopting an already-installed feature (or an
// idempotent Update refresh) must not fail insufficient_disk_space on a
// low-disk host when Install-WindowsFeature would no-op. Ordering pinned:
// Removed/source_missing guard -> $needsWork predicate -> conditional disk
// guard -> Install-WindowsFeature. Requested management tools are treated
// conservatively as pending work (not distinguishable from $cur alone).
// SubFeatures are a string[] of names (LAB 203, Server 2025), so each name
// is resolved via Get-WindowsFeature and nested names enqueued (seen-set
// dedupe); the old direct-object foreach form must not return.
func TestFeatureInstallFreeDiskGuardPendingWorkGate(t *testing.T) {
	var captured string
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return featOK(t, fakeInstallData("Web-Server", "Installed", true, "Success")), "", nil
	})
	defer restore()

	f := NewFeatureClient(newFeatTestClient(t))
	if _, _, err := f.Install(context.Background(), FeatureInput{Name: "Web-Server"}); err != nil {
		t.Fatalf("Install err: %v", err)
	}
	for _, want := range []string{
		"$needsWork = ($cur.InstallState -ne 'Installed')",
		"if ($IncludeSub -and $cur.SubFeatures)",
		"$pendingNames = @($cur.SubFeatures)",
		"$seenNames = @{}",
		"$pendingNames = @($pendingNames | Select-Object -Skip 1)",
		"if ($seenNames.Contains($sfName)) { continue }",
		"$seenNames[$sfName] = $true",
		"$sf = Get-WindowsFeature -Name $sfName -ErrorAction Stop",
		"if ([string]$sf.InstallState -ne 'Installed') { $needsWork = $true }",
		"if ($sf.SubFeatures) { $pendingNames += @($sf.SubFeatures) }",
		"if ($IncludeMgmt -and ($cur.InstallState -eq 'Installed')) { $needsWork = $true }",
		"if ($needsWork -and -not (Assert-WCFreeDiskSpace)) { return }",
	} {
		if !strings.Contains(captured, want) {
			t.Errorf("install script missing pending-work predicate fragment %q", want)
		}
	}
	if strings.Contains(captured, "if (-not (Assert-WCFreeDiskSpace)) { return }") {
		t.Error("install script must not call the free-disk guard unconditionally")
	}
	if strings.Contains(captured, "foreach ($sf in $cur.SubFeatures)") {
		t.Error("install script must resolve SubFeatures names via Get-WindowsFeature, not iterate them as objects")
	}
	resolveIdx := strings.Index(captured, "$sf = Get-WindowsFeature -Name $sfName -ErrorAction Stop")
	sfStateIdx := strings.Index(captured, "[string]$sf.InstallState")
	if resolveIdx < 0 || sfStateIdx < 0 || resolveIdx >= sfStateIdx {
		t.Errorf("$sf must be resolved via Get-WindowsFeature (%d) before $sf.InstallState is read (%d)", resolveIdx, sfStateIdx)
	}
	removedIdx := strings.Index(captured, "has install_state=Removed")
	needsIdx := strings.Index(captured, "$needsWork = ($cur.InstallState -ne 'Installed')")
	guardGateIdx := strings.Index(captured, "if ($needsWork -and -not (Assert-WCFreeDiskSpace))")
	toolIdx := strings.Index(captured, "Install-WindowsFeature @params")
	if removedIdx < 0 || removedIdx >= needsIdx || needsIdx >= guardGateIdx || guardGateIdx >= toolIdx {
		t.Errorf("ordering must be Removed guard (%d) < $needsWork predicate (%d) < disk guard (%d) < Install-WindowsFeature (%d)",
			removedIdx, needsIdx, guardGateIdx, toolIdx)
	}
}

// The #652 script post-check in Run-Install must re-resolve the
// recursive SubFeatures tree after Install-WindowsFeature (worklist
// over names with a seen-set, each name resolved via an
// assignment-captured Get-WindowsFeature -Name -ErrorAction Stop and
// its nested SubFeatures enqueued, mirroring the #662 predicate),
// accept InstallPending only when the install result reports a
// pending restart, and Emit-Err install_failed/phase=postcheck naming
// the missing features before any Emit-OK. With include_sub_features
// every tree node is in scope; with include_management_tools alone
// only DIRECT (depth-1) *Mgmt*/*Management* children are — recursive
// *Mgmt* descendants such as Web-Mgmt-Compat/Web-Mgmt-Service are
// excluded (LAB 203: -IncludeManagementTools -WhatIf on an installed
// Web-Server reports NoChangeNeeded while Compat/Service stay
// Available, so a recursive mgmt check would fail forever); with
// neither flag the whole check stays inside the ($IncludeSub -or
// $IncludeMgmt) guard.
func TestFeatureInstallSubfeaturePostcheck652_ScriptPins(t *testing.T) {
	var captured string
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return featOK(t, fakeInstallData("Web-Server", "Installed", false, "Success")), "", nil
	})
	defer restore()

	f := NewFeatureClient(newFeatTestClient(t))
	if _, _, err := f.Install(context.Background(), FeatureInput{
		Name: "Web-Server", IncludeSubFeatures: true, IncludeManagementTools: true,
	}); err != nil {
		t.Fatalf("Install err: %v", err)
	}
	for _, want := range []string{
		"$missing = @()",
		"if ($IncludeSub -or $IncludeMgmt) {",
		"$restartPending = ($restartNeeded -or ($exitCode -like '*RestartRequired*'))",
		"$postNames = @($f.SubFeatures)",
		"$postDepths = @()",
		"foreach ($seedName in $postNames) { $postDepths += 1 }",
		"$postSeen = @{}",
		"$postName = [string]$postNames[0]",
		"$postDepth = [int]$postDepths[0]",
		"$postNames = @($postNames | Select-Object -Skip 1)",
		"$postDepths = @($postDepths | Select-Object -Skip 1)",
		"if ($postSeen.Contains($postName)) { continue }",
		"$postSeen[$postName] = $true",
		"$sf = Get-WindowsFeature -Name $postName -ErrorAction Stop",
		"if ($sf.SubFeatures) {",
		"$postNames += @($sf.SubFeatures)",
		"foreach ($childName in @($sf.SubFeatures)) { $postDepths += ($postDepth + 1) }",
		"$inScope = $IncludeSub -or ($postDepth -eq 1 -and (($postName -like '*Mgmt*') -or ($postName -like '*Management*')))",
		"$sfState = [string]$sf.InstallState",
		"$converged = ($sfState -eq 'Installed') -or ($sfState -eq 'InstallPending' -and $restartPending)",
		"if (-not $converged) { $missing += $postName }",
		"Emit-Err 'install_failed'",
		"phase = 'postcheck'",
		"missing_subfeatures = $missingJoined",
		"missing_subfeatures = @($missing)",
	} {
		if !strings.Contains(captured, want) {
			t.Errorf("install script missing #652 post-check fragment %q", want)
		}
	}
	// Regression pin: the mgmt-only scope must stay depth-1 bound. The
	// old recursive predicate (any-depth *Mgmt*/*Management*) would
	// name Web-Mgmt-Compat/Web-Mgmt-Service forever (LAB 203 WhatIf
	// evidence above) and must not return.
	if strings.Contains(captured, "$inScope = $IncludeSub -or ($postName -like '*Mgmt*')") {
		t.Error("mgmt-only scope must require depth 1 ($postDepth -eq 1), not any-depth *Mgmt*/*Management*")
	}
	installIdx := strings.Index(captured, "Install-WindowsFeature @params")
	resolveIdx := strings.Index(captured, "$sf = Get-WindowsFeature -Name $postName -ErrorAction Stop")
	missingIdx := strings.Index(captured, "Emit-Err 'install_failed'")
	emitIdx := strings.LastIndex(captured, "Emit-OK")
	if installIdx < 0 || resolveIdx < 0 || missingIdx < 0 || emitIdx < 0 ||
		installIdx >= resolveIdx || resolveIdx >= missingIdx || missingIdx >= emitIdx {
		t.Errorf("ordering must be Install-WindowsFeature (%d) < worklist resolution (%d) < missing Emit-Err (%d) < Emit-OK (%d)",
			installIdx, resolveIdx, missingIdx, emitIdx)
	}
	// The missing branch returns before the deferred-reboot schedule:
	// a post-check failure did not converge, so no reboot is scheduled.
	shutdownIdx := strings.Index(captured, "shutdown.exe")
	if shutdownIdx < 0 || missingIdx < 0 || missingIdx >= shutdownIdx {
		t.Errorf("missing Emit-Err (%d) must precede the deferred reboot schedule (%d)", missingIdx, shutdownIdx)
	}
	// Neither-flag invocation: the flags reach the script as $false and
	// the missing Emit-Err stays inside the ($IncludeSub -or
	// $IncludeMgmt) guard, so no missing-check error can fire.
	var capturedNeither string
	restoreNeither := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		capturedNeither = script
		return featOK(t, fakeInstallData("Web-Server", "Installed", false, "Success")), "", nil
	})
	if _, _, err := f.Install(context.Background(), FeatureInput{Name: "Web-Server"}); err != nil {
		t.Fatalf("Install (neither flag) err: %v", err)
	}
	restoreNeither()
	if !strings.Contains(capturedNeither, "-IncludeSub:$false") || !strings.Contains(capturedNeither, "-IncludeMgmt:$false") {
		t.Errorf("neither-flag script must forward $false for both flags: %s", capturedNeither)
	}
	guardIdx := strings.Index(capturedNeither, "if ($IncludeSub -or $IncludeMgmt) {")
	neitherMissingIdx := strings.Index(capturedNeither, "Emit-Err 'install_failed'")
	guardCloseRel := strings.Index(capturedNeither[neitherMissingIdx:], "\n  }\n")
	if guardIdx < 0 || neitherMissingIdx < 0 || guardCloseRel < 0 ||
		neitherMissingIdx < guardIdx || neitherMissingIdx > guardIdx+strings.Index(capturedNeither[guardIdx:], "\n  }\n") {
		t.Errorf("missing Emit-Err (%d) must stay inside the flags guard (guard=%d)", neitherMissingIdx, guardIdx)
	}
}

func TestFeatureUninstall_NoSynchronousRestart_DeferredReboot(t *testing.T) {
	var captured string
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return featOK(t, fakeInstallData("AD-Domain-Services", "Available", true, "SuccessRestartRequired")), "", nil
	})
	defer restore()

	f := NewFeatureClient(newFeatTestClient(t))
	_, result, err := f.Uninstall(context.Background(), FeatureInput{
		Name:    "AD-Domain-Services",
		Restart: true,
	})
	if err != nil {
		t.Fatalf("Uninstall err: %v", err)
	}
	if result == nil || !result.RestartNeeded {
		t.Fatalf("expected parsed uninstall result, got %+v", result)
	}
	if strings.Contains(captured, "$params['Restart']") {
		t.Error("script must not pass -Restart to Uninstall-WindowsFeature (synchronous mid-call reboot, #200)")
	}
	if !strings.Contains(captured, "if ($Restart -and $restartNeeded -and $success)") {
		t.Error("script must gate the deferred reboot on $Restart -and $restartNeeded -and $success")
	}
	if !strings.Contains(captured, "shutdown.exe /r /t 60") {
		t.Error("script must schedule a detached reboot via shutdown.exe /r /t 60")
	}
	shutdownIdx := strings.Index(captured, "shutdown.exe")
	emitIdx := strings.LastIndex(captured, "Emit-OK")
	if shutdownIdx < 0 || emitIdx < 0 || emitIdx < shutdownIdx {
		t.Errorf("Emit-OK envelope must be the last stdout line, after the shutdown schedule (shutdown=%d emit=%d)", shutdownIdx, emitIdx)
	}
	if !strings.Contains(captured, "$LASTEXITCODE -eq 0") {
		t.Error("script must check $LASTEXITCODE after shutdown.exe (native-exe failure does not throw, #200)")
	}
	if !strings.Contains(captured, "reboot_scheduled") {
		t.Error("script must report reboot_scheduled in the Emit-OK payload")
	}
	if !strings.Contains(captured, "$r.RestartNeeded -eq $true -or $r.RestartNeeded -eq 1") {
		t.Error("script must use explicit RestartNeeded coercion (-eq 'Yes'/$true/1, not [bool] cast)")
	}
	if !strings.Contains(captured, "-Restart:$true") {
		t.Error("Go call must still forward the Restart opt-in to the Run-Uninstall gate")
	}
}

// The Restart opt-in flag must reach the uninstall script gate in both states
// so the host-side gate covers all four combos (L4: uninstall $false case).
func TestFeatureUninstall_RestartFlagForwarded(t *testing.T) {
	for _, restart := range []bool{true, false} {
		var captured string
		restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
			captured = script
			return featOK(t, fakeInstallData("Web-Server", "Available", false, "Success")), "", nil
		})
		func() {
			defer restore()
			f := NewFeatureClient(newFeatTestClient(t))
			if _, _, err := f.Uninstall(context.Background(), FeatureInput{Name: "Web-Server", Restart: restart}); err != nil {
				t.Fatalf("Restart=%v: Uninstall err: %v", restart, err)
			}
		}()
		want := "-Restart:$false"
		if restart {
			want = "-Restart:$true"
		}
		if !strings.Contains(captured, want) {
			t.Errorf("Restart=%v: uninstall script should contain %q", restart, want)
		}
	}
}

// reboot_scheduled must round-trip through the envelope into InstallResult
// for both Install and Uninstall (M2: schedule-failure warning source).
func TestFeatureInstallUninstall_RebootScheduledParsed(t *testing.T) {
	for _, op := range []string{"install", "uninstall"} {
		// Uninstall must use the converged (Available) payload now that
		// #556 rejects a still-Installed re-read as uninstall_failed.
		state := "Installed"
		if op == "uninstall" {
			state = "Available"
		}
		data := fakeInstallData("Web-Server", state, true, "SuccessRestartRequired")
		data["reboot_scheduled"] = true
		restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
			return featOK(t, data), "", nil
		})
		func() {
			defer restore()
			f := NewFeatureClient(newFeatTestClient(t))
			var result *InstallResult
			var err error
			if op == "install" {
				_, result, err = f.Install(context.Background(), FeatureInput{Name: "Web-Server", Restart: true})
			} else {
				_, result, err = f.Uninstall(context.Background(), FeatureInput{Name: "Web-Server", Restart: true})
			}
			if err != nil {
				t.Fatalf("%s: err: %v", op, err)
			}
			if result == nil || !result.RebootScheduled {
				t.Errorf("%s: expected RebootScheduled=true, got %+v", op, result)
			}
		}()
	}
}

// The Restart opt-in flag must reach the script gate in both states so the
// host-side ($Restart -and $restartNeeded) condition covers all four combos.
func TestFeatureInstall_RestartFlagForwarded(t *testing.T) {
	for _, restart := range []bool{true, false} {
		var captured string
		restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
			captured = script
			return featOK(t, fakeInstallData("Web-Server", "Installed", false, "Success")), "", nil
		})
		func() {
			defer restore()
			f := NewFeatureClient(newFeatTestClient(t))
			if _, _, err := f.Install(context.Background(), FeatureInput{Name: "Web-Server", Restart: restart}); err != nil {
				t.Fatalf("Restart=%v: Install err: %v", restart, err)
			}
		}()
		want := "-Restart:$false"
		if restart {
			want = "-Restart:$true"
		}
		if !strings.Contains(captured, want) {
			t.Errorf("Restart=%v: script should contain %q", restart, want)
		}
	}
}

// Invariant guard: a transport failure after the remote write (the exact
// symptom of the pre-#200 mid-call reboot) maps to FeatureErrorUnknown and is
// reported once — no retry at this layer that could mask or duplicate it.
func TestFeatureInstallUninstall_TransportError_UnknownNoRetry(t *testing.T) {
	for _, op := range []string{"install", "uninstall"} {
		calls := 0
		restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
			calls++
			return "stdout-junk", "stderr-junk", errors.New("winclient: powershell run: wait: remote command exited without exit status or exit signal")
		})
		func() {
			defer restore()
			f := NewFeatureClient(newFeatTestClient(t))
			var err error
			if op == "install" {
				_, _, err = f.Install(context.Background(), FeatureInput{Name: "AD-Domain-Services", Restart: true})
			} else {
				_, _, err = f.Uninstall(context.Background(), FeatureInput{Name: "AD-Domain-Services", Restart: true})
			}
			if !IsFeatureError(err, FeatureErrorUnknown) {
				t.Errorf("%s: transport error must map to unknown, got %v", op, err)
			}
		}()
		if calls != 1 {
			t.Errorf("%s: expected exactly 1 attempt (no retry), got %d", op, calls)
		}
	}
}

// -----------------------------------------------------------------------------
// toFeatureInfo
// -----------------------------------------------------------------------------

func TestToFeatureInfo_Nil(t *testing.T) {
	if toFeatureInfo(nil) != nil {
		t.Error("toFeatureInfo(nil) must return nil")
	}
}

func TestToFeatureInfo_AllFields(t *testing.T) {
	got := toFeatureInfo(&featureDataPayload{
		Name: "n", DisplayName: "d", Description: "desc",
		Installed: true, InstallState: "Installed", RestartPending: true,
	})
	if got.Name != "n" || got.DisplayName != "d" || got.Description != "desc" ||
		!got.Installed || got.InstallState != "Installed" || !got.RestartPending {
		t.Errorf("unexpected: %+v", got)
	}
}

// Compile-time assertion mirror.
func TestFeatureClient_ImplementsInterface(t *testing.T) {
	var _ WindowsFeatureClient = (*FeatureClient)(nil)
}
