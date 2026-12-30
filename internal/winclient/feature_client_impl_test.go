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
// every tree node is in scope. #687: with include_management_tools
// alone the scope is the Windows-resolved identity set captured
// pre-install (Install-WindowsFeature -WhatIf Feature names minus the
// parent), intersected with tree-reachable nodes; only when that probe
// is empty/unreliable does the explicit fallback apply today's
// DIRECT (depth-1) *Mgmt*/*Management* scope — recursive *Mgmt*
// descendants such as Web-Mgmt-Compat/Web-Mgmt-Service are excluded
// either way (LAB 203: a recursive mgmt check would fail forever).
// The tree walk itself is now unconditional so observed states are
// persisted even for parent-only installs; with neither flag the
// missing list is simply never populated.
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
		"$observedSubfeatures = @()",
		"$mgmtProbeNames = @()",
		"Install-WindowsFeature @probeParams",
		"WhatIf = $true",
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
		"$mgmtFallback += $observedName",
		"$mgmtVerified = @($mgmtFallback)",
		"$sfState = [string]$sf.InstallState",
		"$converged = ($obsState -eq 'Installed') -or ($obsState -eq 'InstallPending' -and $restartPending)",
		"if (-not $converged) { $missing += [string]$obs['name'] }",
		"if (-not $converged) { $missing += $verifiedName }",
		"Emit-Err 'install_failed'",
		"phase = 'postcheck'",
		"missing_subfeatures = $missingJoined",
		"missing_subfeatures = @($missing)",
		"sub_features = @($observedSubfeatures)",
		"management_tools = $mgmtToolsPayload",
	} {
		if !strings.Contains(captured, want) {
			t.Errorf("install script missing #652 post-check fragment %q", want)
		}
	}
	// Regression pin (#652/#687): the pattern fallback must stay
	// depth-1 bound and no recursive any-depth *Mgmt* predicate may
	// return — it would name Web-Mgmt-Compat/Web-Mgmt-Service forever
	// (LAB 203 WhatIf evidence above).
	if !strings.Contains(captured, "$postDepth -eq 1 -and (($observedName -like '*Mgmt*')") {
		t.Error("pattern fallback must require depth 1 ($postDepth -eq 1) on the observed name")
	}
	if strings.Contains(captured, "$inScope = $IncludeSub -or ($postName -like '*Mgmt*')") {
		t.Error("mgmt-only scope must not use any-depth *Mgmt*/*Management*")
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
	// the missing list is only populated under the $IncludeSub /
	// $IncludeMgmt branches (#687: the tree walk itself is now
	// unconditional for observed-state persistence), so no
	// missing-check error can fire parent-only.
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
	if !strings.Contains(capturedNeither, "if ($IncludeSub) {") || !strings.Contains(capturedNeither, "} elseif ($IncludeMgmt) {") {
		t.Errorf("missing population must stay inside the IncludeSub/IncludeMgmt branches: %s", capturedNeither)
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

// -----------------------------------------------------------------------------
// #687 observed sub-features / management-tools payload parsing
// -----------------------------------------------------------------------------
//
// Behavioural tests: the fake runner returns host-shaped envelope payloads
// (PowerShell ConvertTo-Json collapses one-element arrays to bare values on
// some hosts) and the tests assert the projected FeatureInfo, not just the
// script text. Script substring pins below are regression guards only; the
// host behaviour of the -WhatIf probe and of the recursive walk remains
// lab_pending (tier B, see test_report.yaml proof_gaps).

// Read with a single-object (non-array) sub_features payload: PS can collapse
// a one-sub-feature tree to a bare object, which must parse to exactly one
// observed entry instead of failing the whole Read.
func TestFeatureRead687_SingleObjectSubfeaturesCollapse(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		data := fakeFeatureData("Web-Server", "Installed")
		data["sub_features"] = map[string]any{
			"name":          "Web-Ftp-Server",
			"install_state": "Available",
		}
		return featOK(t, data), "", nil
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
	if len(info.SubFeatures) != 1 {
		t.Fatalf("single-object sub_features must collapse to one entry, got %+v", info.SubFeatures)
	}
	if info.SubFeatures[0].Name != "Web-Ftp-Server" || info.SubFeatures[0].InstallState != "Available" {
		t.Errorf("unexpected collapsed entry: %+v", info.SubFeatures[0])
	}
	// A Read payload carries no management_tools key: the set must stay nil
	// ("not computed here") so the provider preserves the persisted set.
	if info.ManagementTools != nil {
		t.Errorf("Read without management_tools must leave ManagementTools nil, got %#v", info.ManagementTools)
	}
}

// Read with null / empty-array / absent sub_features: all three host/legacy
// shapes yield no observed entries and must never fail parsing.
func TestFeatureRead687_NullEmptyAbsentObserved(t *testing.T) {
	cases := []struct {
		name string
		set  bool
		val  any
	}{
		{"null sub_features", true, nil},
		{"empty sub_features array", true, []any{}},
		{"absent sub_features (legacy payload)", false, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
				data := fakeFeatureData("Web-Server", "Installed")
				if tc.set {
					data["sub_features"] = tc.val
				}
				return featOK(t, data), "", nil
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
			if len(info.SubFeatures) != 0 {
				t.Errorf("expected no observed sub-features, got %+v", info.SubFeatures)
			}
			if info.ManagementTools != nil {
				t.Errorf("expected nil ManagementTools on Read payload, got %#v", info.ManagementTools)
			}
		})
	}
}

// Read null-node shape (#687 F3, attempt 3): the Read script emits a
// requested-scope node that resolves to null with an empty
// install_state instead of dropping it. Behavioural fake-runner
// proof that such a host-shaped payload parses and KEEPS the entry
// (name with empty state) — dropping it here would silently erase
// the drift signal the provider's != Installed check relies on.
// Host-side emission itself is pinned by TestFeatureRead687_ScriptWalkPins
// and remains lab_pending on a real host.
func TestFeatureRead687_NullNodeEmptyInstallStatePreserved(t *testing.T) {
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		data := fakeFeatureData("Web-Server", "Installed")
		data["sub_features"] = []any{
			map[string]any{"name": "Ghost-Tool", "install_state": ""},
			map[string]any{"name": "Web-Ftp-Server", "install_state": "Installed"},
		}
		return featOK(t, data), "", nil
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
	got := make([]string, 0, len(info.SubFeatures))
	for _, sf := range info.SubFeatures {
		got = append(got, sf.Name+"="+sf.InstallState)
	}
	if strings.Join(got, "|") != "Ghost-Tool=|Web-Ftp-Server=Installed" {
		t.Errorf("null-node entry must be preserved with empty install_state, got %q (%+v)", got, info.SubFeatures)
	}
	if info.ManagementTools != nil {
		t.Errorf("Read payload must leave ManagementTools nil, got %#v", info.ManagementTools)
	}
}

// Install payload management_tools shapes: bare string (PS one-element
// collapse), unsorted/duplicated/whitespace-padded array, explicit empty
// array (authoritative "no verified tools", non-nil), absent and null
// (nil = not computed, distinguishable from authoritative empty).
// The null case is the F1 fallback shape: the install script emits
// management_tools=null on the fallback path, and Go must surface it
// as nil (non-authoritative) so the provider preserves prior state.
func TestFeatureInstall687_ManagementToolsPayloadParsing(t *testing.T) {
	cases := []struct {
		name    string
		set     bool
		val     any
		want    []string
		wantNil bool
	}{
		{
			name: "bare string collapses to one tool",
			set:  true,
			val:  "Web-Mgmt-Console",
			want: []string{"Web-Mgmt-Console"},
		},
		{
			name: "array is trimmed, case-insensitively deduped and sorted",
			set:  true,
			val:  []string{" Web-Mgmt-Z ", "dns-Mgmt", "DNS-MGMT", ""},
			want: []string{"dns-Mgmt", "Web-Mgmt-Z"},
		},
		{
			name: "explicit empty array stays non-nil empty (authoritative)",
			set:  true,
			val:  []string{},
			want: []string{},
		},
		{
			name:    "absent management_tools stays nil (legacy payload)",
			set:     false,
			wantNil: true,
		},
		{
			name:    "null management_tools stays nil",
			set:     true,
			val:     nil,
			wantNil: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
				d := fakeInstallData("Web-Server", "Installed", false, "Success")
				feat, ok := d["feature"].(map[string]any)
				if !ok {
					t.Fatalf("expected feature map, got %T", d["feature"])
				}
				if tc.set {
					feat["management_tools"] = tc.val
				}
				feat["sub_features"] = []any{
					map[string]any{"name": "Web-Ftp-Server", "install_state": "Installed"},
				}
				return featOK(t, d), "", nil
			})
			defer restore()
			f := NewFeatureClient(newFeatTestClient(t))
			info, _, err := f.Install(context.Background(), FeatureInput{
				Name: "Web-Server", IncludeManagementTools: true,
			})
			if err != nil {
				t.Fatalf("Install err: %v", err)
			}
			if info == nil {
				t.Fatal("expected info, got nil")
			}
			if tc.wantNil {
				if info.ManagementTools != nil {
					t.Errorf("expected nil ManagementTools, got %#v", info.ManagementTools)
				}
			} else {
				if info.ManagementTools == nil {
					t.Fatalf("expected non-nil ManagementTools %q, got nil", tc.want)
				}
				if strings.Join(info.ManagementTools, "|") != strings.Join(tc.want, "|") {
					t.Errorf("ManagementTools = %q, want %q", info.ManagementTools, tc.want)
				}
			}
			if len(info.SubFeatures) != 1 || info.SubFeatures[0].Name != "Web-Ftp-Server" {
				t.Errorf("unexpected SubFeatures: %+v", info.SubFeatures)
			}
		})
	}
}

// toFeatureInfo normalization (#687): sub-features and management tools are
// trimmed, case-insensitively deduped (first spelling wins), empty names
// dropped, and sorted by name (case-insensitive, then exact) so persisted
// state is deterministic regardless of host traversal order. nil slices
// stay nil; a non-nil empty management-tools slice stays non-nil empty.
func TestToFeatureInfo687_SortingNormalization(t *testing.T) {
	var payload featureDataPayload
	raw := `{
		"name":"Web-Server","display_name":"Web Server","description":"IIS",
		"installed":true,"install_state":"Installed","restart_pending":false,
		"sub_features":[
			{"name":" Web-Zed ","install_state":"Available"},
			{"name":"web-alpha","install_state":"Installed"},
			{"name":"WEB-ALPHA","install_state":"Removed"},
			{"name":"","install_state":"Installed"},
			{"name":"Web-Mid","install_state":"InstallPending"}
		],
		"management_tools":[" Web-Mgmt-Console ","web-mgmt-console","DNS-Mgmt",""]
	}`
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	got := toFeatureInfo(&payload)
	wantSubs := []string{"web-alpha=Installed", "Web-Mid=InstallPending", "Web-Zed=Available"}
	gotSubs := make([]string, 0, len(got.SubFeatures))
	for _, sf := range got.SubFeatures {
		gotSubs = append(gotSubs, sf.Name+"="+sf.InstallState)
	}
	if strings.Join(gotSubs, "|") != strings.Join(wantSubs, "|") {
		t.Errorf("SubFeatures = %q, want %q", gotSubs, wantSubs)
	}
	wantMgmt := []string{"DNS-Mgmt", "Web-Mgmt-Console"}
	if strings.Join(got.ManagementTools, "|") != strings.Join(wantMgmt, "|") {
		t.Errorf("ManagementTools = %q, want %q", got.ManagementTools, wantMgmt)
	}

	// nil stays nil on both axes (Read/legacy shapes).
	bare := toFeatureInfo(&featureDataPayload{Name: "X", InstallState: "Available"})
	if bare.SubFeatures != nil {
		t.Errorf("nil SubFeatures must stay nil, got %#v", bare.SubFeatures)
	}
	if bare.ManagementTools != nil {
		t.Errorf("nil ManagementTools must stay nil, got %#v", bare.ManagementTools)
	}
	// Non-nil empty management tools stay non-nil empty (Install authoritative).
	empty := toFeatureInfo(&featureDataPayload{
		Name: "X", InstallState: "Available",
		ManagementTools: flexibleStringList{},
	})
	if empty.ManagementTools == nil || len(empty.ManagementTools) != 0 {
		t.Errorf("empty ManagementTools must stay non-nil empty, got %#v", empty.ManagementTools)
	}
}

// flexibleSubfeatureList JSON shapes on the wire (#687): array, single bare
// object, empty object, empty array and null must all parse without error.
func TestFlexibleSubfeatureList687_UnmarshalShapes(t *testing.T) {
	cases := []struct {
		name string
		json string
		want int
	}{
		{"array of two", `[{"name":"A","install_state":"Installed"},{"name":"B","install_state":"Available"}]`, 2},
		{"single bare object", `{"name":"A","install_state":"Installed"}`, 1},
		{"empty object", `{}`, 0},
		{"empty array", `[]`, 0},
		{"null", `null`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var list flexibleSubfeatureList
			if err := json.Unmarshal([]byte(tc.json), &list); err != nil {
				t.Fatalf("unmarshal %s: %v", tc.json, err)
			}
			if len(list) != tc.want {
				t.Errorf("len = %d, want %d (%+v)", len(list), tc.want, list)
			}
			if tc.name == "single bare object" && (len(list) != 1 || list[0].Name != "A") {
				t.Errorf("single object must keep its name, got %+v", list)
			}
		})
	}
}

// #687 Read walk script pins (regression guards, not host proof): Read must
// walk the recursive SubFeatures tree with a worklist + seen-set, resolve
// each name via Get-WindowsFeature, enqueue nested names, and emit
// sub_features. Read must NOT run the management-tools identity probe:
// management_tools stays absent so the provider preserves the persisted set.
func TestFeatureRead687_ScriptWalkPins(t *testing.T) {
	var captured string
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		data := fakeFeatureData("Web-Server", "Installed")
		data["sub_features"] = []any{
			map[string]any{"name": "Web-Ftp-Server", "install_state": "Installed"},
		}
		return featOK(t, data), "", nil
	})
	defer restore()

	f := NewFeatureClient(newFeatTestClient(t))
	info, err := f.Read(context.Background(), "Web-Server")
	if err != nil {
		t.Fatalf("Read err: %v", err)
	}
	if info == nil || len(info.SubFeatures) != 1 {
		t.Fatalf("expected one observed sub-feature, got %+v", info)
	}
	for _, want := range []string{
		"$observedSubfeatures = @()",
		"$readNames = @()",
		"if ($f.SubFeatures) { $readNames = @($f.SubFeatures) }",
		"$readSeen = @{}",
		"while ($readNames.Count -gt 0)",
		"$readName = [string]$readNames[0]",
		"$readNames = @($readNames | Select-Object -Skip 1)",
		"if ($readSeen.Contains($readName)) { continue }",
		"$readSeen[$readName] = $true",
		"$sf = Get-WindowsFeature -Name $readName -ErrorAction Stop",
		"if (-not $sf) {",
		"$observedSubfeatures += ([ordered]@{ name = $readName; install_state = '' })",
		"$observedSubfeatures += ([ordered]@{ name = $observedName; install_state = [string]$sf.InstallState })",
		"if ($sf.SubFeatures) { $readNames += @($sf.SubFeatures) }",
		"sub_features   = @($observedSubfeatures)",
	} {
		if !strings.Contains(captured, want) {
			t.Errorf("read script missing recursive-walk fragment %q", want)
		}
	}
	for _, absent := range []string{"management_tools", "mgmtProbeNames", "WhatIf = $true"} {
		if strings.Contains(captured, absent) {
			t.Errorf("read script must not contain install-time probe fragment %q (preserve-on-Read semantics)", absent)
		}
	}
	seenIdx := strings.Index(captured, "$readSeen[$readName] = $true")
	resolveIdx := strings.Index(captured, "$sf = Get-WindowsFeature -Name $readName -ErrorAction Stop")
	emitIdx := strings.Index(captured, "sub_features   = @($observedSubfeatures)")
	if seenIdx < 0 || resolveIdx < 0 || emitIdx < 0 || seenIdx >= resolveIdx || resolveIdx >= emitIdx {
		t.Errorf("read walk ordering must be seen-mark (%d) < resolve (%d) < emit sub_features (%d)", seenIdx, resolveIdx, emitIdx)
	}
	// F3 (attempt 3): a null-resolving node must stay visible with an
	// empty install_state, emitted from the `if (-not $sf)` branch
	// after resolution and before the resolved-node handling — not
	// silently dropped from observed_subfeatures.
	nullCheckIdx := strings.Index(captured, "if (-not $sf) {")
	nullEmitIdx := strings.Index(captured, "$observedSubfeatures += ([ordered]@{ name = $readName; install_state = '' })")
	resolvedIdx := strings.Index(captured, "$observedName = $readName")
	if nullCheckIdx < 0 || nullEmitIdx < 0 || resolvedIdx < 0 ||
		resolveIdx >= nullCheckIdx || nullCheckIdx >= nullEmitIdx || nullEmitIdx >= resolvedIdx {
		t.Errorf("read null-node ordering must be resolve (%d) < if (-not $sf) (%d) < empty-state emit (%d) < resolved-node handling (%d)",
			resolveIdx, nullCheckIdx, nullEmitIdx, resolvedIdx)
	}
	if n := strings.Count(captured, "install_state = '' })"); n != 1 {
		t.Errorf("read null-node empty-state emit must appear exactly once, got %d", n)
	}
}

// #687 install probe / fallback script pins (regression guards, not host
// proof): the pre-install -WhatIf identity probe is best-effort (any failure
// leaves the probe set empty), the verified set is the probe intersected
// with tree-reachable nodes, and only an empty intersection falls back to
// the depth-1 *Mgmt*/*Management* scope. Every -like pattern check in the
// script must be depth-1 bound: the rejected recursive all-depths pattern
// shape must NOT be used.
func TestFeatureInstall687_ProbeFallbackScriptPins(t *testing.T) {
	var captured string
	restore := stubFeatRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		d := fakeInstallData("Web-Server", "Installed", false, "Success")
		feat, ok := d["feature"].(map[string]any)
		if !ok {
			t.Fatalf("expected feature map, got %T", d["feature"])
		}
		feat["management_tools"] = []string{"Web-Mgmt-Console"}
		feat["sub_features"] = []any{}
		return featOK(t, d), "", nil
	})
	defer restore()

	f := NewFeatureClient(newFeatTestClient(t))
	info, _, err := f.Install(context.Background(), FeatureInput{
		Name: "Web-Server", IncludeManagementTools: true,
	})
	if err != nil {
		t.Fatalf("Install err: %v", err)
	}
	if info == nil || len(info.ManagementTools) != 1 || info.ManagementTools[0] != "Web-Mgmt-Console" {
		t.Fatalf("behavioural: install payload management_tools must round-trip, got %+v", info)
	}
	for _, want := range []string{
		"$mgmtProbeNames = @()",
		"$probeParams = @{ Name = $Name; ErrorAction = 'Stop'; IncludeManagementTools = $true; WhatIf = $true }",
		"$probe = Install-WindowsFeature @probeParams",
		// Lab-verified on LAB 203 (#687 follow-up): the -WhatIf result
		// carries FeatureResult[] (Name per item); .Feature is empty
		// under -WhatIf, so FeatureResult is read first.
		"$probe.PSObject.Properties['FeatureResult']",
		"$probeItems = @($probe.FeatureResult)",
		"$probe.PSObject.Properties['Feature']",
		"if ($pf -is [string]) { $pn = [string]$pf }",
		"elseif ($pf.PSObject.Properties['Name']) { $pn = [string]$pf.Name }",
		"$pn -ne $Name",
		"} catch { $mgmtProbeNames = @() }",
		"$observedCanon.Contains($pkey)",
		"$mgmtVerified += $observedCanon[$pkey]",
		// pwsh 7 stringifies FeatureResult items to DisplayName
		// strings (lab-verified on LAB 203): resolve them through
		// the tree walk's DisplayName map as a second intersect leg.
		"$observedDisplayCanon = @{}",
		"$observedDisplayCanon[([string]$sf.DisplayName).ToLowerInvariant()] = $observedName",
		"elseif ($observedDisplayCanon.Contains($pkey)) { $mgmtVerified += $observedDisplayCanon[$pkey] }",
		"$mgmtResolvedKeys.Contains(([string]$failure['name']).ToLowerInvariant())",
		"$postDepth -eq 1 -and (($observedName -like '*Mgmt*') -or ($observedName -like '*Management*'))",
		"$mgmtScopeIsIdentity = $true",
		"$mgmtIdentityVerified = @($mgmtVerified)",
		"$mgmtVerified = @($mgmtFallback)",
		"$mgmtToolsPayload = $null",
		"if ($mgmtScopeIsIdentity) { $mgmtToolsPayload = @($mgmtIdentityVerified) }",
		"management_tools = $mgmtToolsPayload",
		"$mgmtScopeIsIdentity = $false",
		"$resolutionFailures = @()",
		"$mgmtProbeKeys.Contains($postName.ToLowerInvariant())",
		"$isProbeNode = $mgmtProbeKeys.Contains($postName.ToLowerInvariant())",
		"$resolveErr = ''",
		"$resolveErr = $_.Exception.Message",
		"if (-not $sf) {",
		"$fallbackMatch = ($postDepth -eq 1 -and (($postName -like '*Mgmt*') -or ($postName -like '*Management*')))",
		"$resolutionFailures += ([ordered]@{ name = $postName; depth = $postDepth; probe_match = [bool]$isProbeNode; fallback_match = [bool]$fallbackMatch; message = $resolveErr })",
		"foreach ($failure in $resolutionFailures) {",
		"$failureInScope = $false",
		"if ($IncludeSub) { $failureInScope = $true }",
		"elseif ($IncludeMgmt -and ($mgmtResolvedKeys.Contains(([string]$failure['name']).ToLowerInvariant()) -or $failure['probe_match'] -or ((-not $mgmtScopeIsIdentity) -and $failure['fallback_match']))) { $failureInScope = $true }",
		"if ($failureInScope) { $missing += [string]$failure['name'] }",
		"sub_features = @($observedSubfeatures)",
	} {
		if !strings.Contains(captured, want) {
			t.Errorf("install script missing #687 probe/fallback fragment %q", want)
		}
	}
	// Rejected shape pin: no any-depth pattern check. Every code line that
	// pattern-matches *Mgmt*/*Management* must carry the depth-1 guard,
	// and the worklist name itself must never be pattern-matched.
	likeLines := 0
	for _, line := range strings.Split(captured, "\n") {
		if strings.Contains(line, "-like '*Mgmt*'") || strings.Contains(line, "-like '*Management*'") {
			likeLines++
			if !strings.Contains(line, "$postDepth -eq 1") {
				t.Errorf("any-depth *Mgmt*/*Management* pattern check is the rejected shape and must not be used: %s", strings.TrimSpace(line))
			}
		}
	}
	if likeLines == 0 {
		t.Error("expected at least the depth-1 fallback -like line")
	}
	// The worklist name may be pattern-matched only under the depth-1
	// guard (recording fallback_match for resolution failures); an
	// unguarded any-depth $postName -like is the rejected shape. The
	// $likeLines loop above already enforces the guard on every
	// -like line; this pins the $postName variable specifically.
	for _, line := range strings.Split(captured, "\n") {
		if strings.Contains(line, "$postName -like") && !strings.Contains(line, "$postDepth -eq 1") {
			t.Errorf("worklist name must not be pattern-matched at any depth (rejected recursive shape): %s", strings.TrimSpace(line))
		}
	}
	if strings.Contains(captured, "$inScope") {
		t.Error("mgmt scope must be the resolved identity set, not an $inScope pattern predicate (rejected recursive shape)")
	}
	probeIdx := strings.Index(captured, "Install-WindowsFeature @probeParams")
	catchIdx := strings.Index(captured, "} catch { $mgmtProbeNames = @() }")
	installIdx := strings.Index(captured, "Install-WindowsFeature @params")
	resolveIdx := strings.Index(captured, "$sf = Get-WindowsFeature -Name $postName -ErrorAction Stop")
	if probeIdx < 0 || catchIdx < 0 || installIdx < 0 || resolveIdx < 0 ||
		probeIdx >= catchIdx || catchIdx >= installIdx || installIdx >= resolveIdx {
		t.Errorf("ordering must be probe (%d) < probe-failure catch (%d) < real install (%d) < post-check walk (%d)",
			probeIdx, catchIdx, installIdx, resolveIdx)
	}
	// F1 emit split (attempt 3): management_tools is emitted ONLY
	// from the identity set, exactly once, guarded by
	// $mgmtScopeIsIdentity; the fallback scope must never be
	// persisted. $mgmtScopeIsIdentity is set true exactly once (the
	// identity branch), never on the fallback assignment path.
	if n := strings.Count(captured, "$mgmtScopeIsIdentity = $true"); n != 1 {
		t.Errorf("$mgmtScopeIsIdentity = $true must appear exactly once (identity branch only), got %d", n)
	}
	if n := strings.Count(captured, "$mgmtToolsPayload = @($mgmtIdentityVerified)"); n != 1 {
		t.Errorf("identity payload assignment must appear exactly once, got %d", n)
	}
	for _, absent := range []string{
		"management_tools = @($mgmtVerified)",
		"management_tools = @($mgmtFallback)",
		"$mgmtToolsPayload = @($mgmtFallback)",
		"$mgmtToolsPayload = @($mgmtVerified)",
	} {
		if strings.Contains(captured, absent) {
			t.Errorf("fallback scope must never be emitted as management_tools (F1), found %q", absent)
		}
	}
	identityTrueIdx := strings.Index(captured, "$mgmtScopeIsIdentity = $true")
	fallbackAssignIdx := strings.Index(captured, "$mgmtVerified = @($mgmtFallback)")
	if identityTrueIdx < 0 || fallbackAssignIdx < 0 || identityTrueIdx >= fallbackAssignIdx {
		t.Errorf("identity flag (%d) must be set in the identity branch before the fallback assignment (%d), and never after it",
			identityTrueIdx, fallbackAssignIdx)
	}
	// F3 resolution-failure path (attempt 3): per-node try/catch
	// records the failure (probe_match / depth-1 fallback_match),
	// scoped after the walk; in-scope failures join $missing so the
	// existing install_failed/postcheck Emit-Err fires before any
	// payload emit, and the payload split comes after the post-check.
	walkCatchIdx := strings.Index(captured, "$resolveErr = $_.Exception.Message")
	failAppendIdx := strings.Index(captured, "$resolutionFailures += ([ordered]@{")
	scopeLoopIdx := strings.Index(captured, "foreach ($failure in $resolutionFailures) {")
	inScopeIdx := strings.Index(captured, "if ($failureInScope) { $missing += [string]$failure['name'] }")
	postcheckIdx := strings.Index(captured, "Emit-Err 'install_failed'")
	payloadNullIdx := strings.Index(captured, "$mgmtToolsPayload = $null")
	payloadIdentityIdx := strings.Index(captured, "if ($mgmtScopeIsIdentity) { $mgmtToolsPayload = @($mgmtIdentityVerified) }")
	payloadEmitIdx := strings.Index(captured, "management_tools = $mgmtToolsPayload")
	if walkCatchIdx < 0 || failAppendIdx < 0 || scopeLoopIdx < 0 || inScopeIdx < 0 || postcheckIdx < 0 ||
		payloadNullIdx < 0 || payloadIdentityIdx < 0 || payloadEmitIdx < 0 ||
		resolveIdx >= walkCatchIdx || walkCatchIdx >= failAppendIdx ||
		failAppendIdx >= scopeLoopIdx || scopeLoopIdx >= inScopeIdx || inScopeIdx >= postcheckIdx ||
		postcheckIdx >= payloadNullIdx || payloadNullIdx >= payloadIdentityIdx || payloadIdentityIdx >= payloadEmitIdx {
		t.Errorf("F3/F1 ordering must be resolve (%d) < catch (%d) < failure-append (%d) < scope loop (%d) < in-scope missing (%d) < postcheck Emit-Err (%d) < payload null (%d) < identity-only payload (%d) < management_tools emit (%d)",
			resolveIdx, walkCatchIdx, failAppendIdx, scopeLoopIdx, inScopeIdx, postcheckIdx, payloadNullIdx, payloadIdentityIdx, payloadEmitIdx)
	}
}
