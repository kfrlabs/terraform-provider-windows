// Package provider — behavioural unit tests for the windows_file
// write-only content flow (content_wo / content_base64_wo +
// content_wo_version), added for issue #634 verification.
//
// windows_file is the only secret-capable resource of the #634 set whose
// write-only flow had no behavioural unit coverage: the plain attributes
// became Sensitive here (#634 C3) while the _wo flow itself was only
// exercised by the TF_ACC-gated acceptance test. windows_powershell_profile
// (identical content shape) and windows_registry_value /
// windows_legacy_package (#634) already drive their equivalents through
// fake clients. These tests close that asymmetry:
//
//   - Create with content_wo / content_base64_wo: the config-sourced
//     secret bytes reach the client Set input (base64), and every plain
//     and write-only content attribute stays null in state with the
//     version token retained.
//   - ModifyPlan version token: an unchanged version carries the state
//     digest over (no-op), a bumped version marks the observed attributes
//     unknown (rotation trigger), create defers silently.
//   - Mutual exclusion: ExactlyOneOf over the content sources and the
//     one-directional AlsoRequires(content_wo_version), driven through
//     the real ConfigValidators / attribute validators.
//   - resolveApplyBytes write-only branches, including the encoding and
//     base64 failure diagnostics.
package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

const fileWOCanary = "canary-file-wo-634"

// captureFileWOClient records the Set input so tests can assert the exact
// bytes that would reach the host. fakeFileResourceClient (in
// resource_windows_file_test.go) deliberately ignores its input.
type captureFileWOClient struct {
	setInput winclient.FileInput
	setCalls int
	setOut   *winclient.FileState
	readOut  *winclient.FileState
}

func (f *captureFileWOClient) Set(_ context.Context, in winclient.FileInput) (*winclient.FileState, error) {
	f.setInput = in
	f.setCalls++
	return f.setOut, nil
}

func (f *captureFileWOClient) Read(_ context.Context, _ string) (*winclient.FileState, error) {
	return f.readOut, nil
}

func (f *captureFileWOClient) ReadContent(_ context.Context, _ string, _ int64) (*winclient.FileContent, error) {
	return nil, nil
}

func (f *captureFileWOClient) Delete(_ context.Context, _ string) error { return nil }

// fileWOObj builds a full windows_file object from the shared F03 base
// with caller overrides applied.
func fileWOObj(sha string, overrides map[string]tftypes.Value) tftypes.Value {
	base := fileUpdateObjBase(sha)
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(fileUpdateObjType(), base)
}

func fileWOStr(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
func fileWONull() tftypes.Value        { return tftypes.NewValue(tftypes.String, nil) }
func fileWOUnknown() tftypes.Value {
	return tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
}

func fileWOState(t *testing.T, st tfsdk.State) windowsFileModel {
	t.Helper()
	var m windowsFileModel
	if d := st.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	return m
}

func assertFileWOStateClean(t *testing.T, m windowsFileModel, wantVersion string) {
	t.Helper()
	if !m.Content.IsNull() {
		t.Errorf("content_wo mode must keep content null in state, got %q", m.Content.ValueString())
	}
	if !m.ContentBase64.IsNull() {
		t.Errorf("content_wo mode must keep content_base64 null in state, got %q", m.ContentBase64.ValueString())
	}
	if !m.ContentWO.IsNull() || !m.ContentBase64WO.IsNull() {
		t.Errorf("write-only attributes must be null in state, got content_wo=%v content_base64_wo=%v",
			m.ContentWO, m.ContentBase64WO)
	}
	if m.ContentWOVersion.ValueString() != wantVersion {
		t.Errorf("state content_wo_version = %q, want %q", m.ContentWOVersion.ValueString(), wantVersion)
	}
}

// #634 C3 (existing _wo flow intact): Create with content_wo forwards the
// config-sourced secret bytes to the client and persists nothing plain.
func TestWindowsFileCreate_WriteOnlyContentNotPersisted(t *testing.T) {
	sha := sha256Hex([]byte(fileWOCanary))
	fake := &captureFileWOClient{setOut: &winclient.FileState{
		Path:          `C:\acc\adopt.txt`,
		SHA256:        sha,
		SizeBytes:     int64(len(fileWOCanary)),
		LastWriteTime: "2026-08-10T00:00:00Z",
		Attributes:    []string{"archive"},
	}}
	r := &windowsFileResource{client: fake}
	s := fileSchema(t)

	planRaw := fileWOObj(sha, map[string]tftypes.Value{
		"content_wo_version": fileWOStr("1"),
	})
	configRaw := fileWOObj(sha, map[string]tftypes.Value{
		"content_wo":         fileWOStr(fileWOCanary),
		"content_wo_version": fileWOStr("1"),
	})
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
	r.Create(context.Background(), resource.CreateRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create content_wo: %v", resp.Diagnostics)
	}
	if fake.setCalls != 1 {
		t.Fatalf("client Set calls = %d, want 1", fake.setCalls)
	}
	gotBytes, err := decodeBase64(fake.setInput.ContentBase64)
	if err != nil {
		t.Fatalf("client input ContentBase64 does not decode: %v", err)
	}
	if string(gotBytes) != fileWOCanary {
		t.Fatalf("client input bytes = %q, want the config-sourced write-only secret %q", gotBytes, fileWOCanary)
	}
	assertFileWOStateClean(t, fileWOState(t, resp.State), "1")
}

// #634 C3: same contract for content_base64_wo (binary payload).
func TestWindowsFileCreate_WriteOnlyBase64NotPersisted(t *testing.T) {
	raw := []byte{0x00, 0x01, 0x02, 0xFF}
	sha := sha256Hex(raw)
	fake := &captureFileWOClient{setOut: &winclient.FileState{
		Path:          `C:\acc\adopt.txt`,
		SHA256:        sha,
		SizeBytes:     int64(len(raw)),
		LastWriteTime: "2026-08-10T00:00:00Z",
		Attributes:    []string{"archive"},
	}}
	r := &windowsFileResource{client: fake}
	s := fileSchema(t)

	planRaw := fileWOObj(sha, map[string]tftypes.Value{
		"content_wo_version": fileWOStr("1"),
		"encoding":           fileWONull(),
	})
	configRaw := fileWOObj(sha, map[string]tftypes.Value{
		"content_base64_wo":  fileWOStr(encodeBase64(raw)),
		"content_wo_version": fileWOStr("1"),
		"encoding":           fileWONull(),
	})
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
	r.Create(context.Background(), resource.CreateRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create content_base64_wo: %v", resp.Diagnostics)
	}
	gotBytes, err := decodeBase64(fake.setInput.ContentBase64)
	if err != nil {
		t.Fatalf("client input ContentBase64 does not decode: %v", err)
	}
	if len(gotBytes) != len(raw) || sha256Hex(gotBytes) != sha {
		t.Fatalf("client input bytes hash = %s, want %s (config content_base64_wo payload)", sha256Hex(gotBytes), sha)
	}
	assertFileWOStateClean(t, fileWOState(t, resp.State), "1")
}

// #634 C3/C4-analogue (file token): ModifyPlan carries the state digest
// over on an unchanged content_wo_version (the documented no-op for a
// _wo-only change) and marks the observed attributes unknown on a bump
// (the rotation trigger).
func TestWindowsFileModifyPlan_WriteOnlyVersionToken(t *testing.T) {
	ctx := context.Background()
	s := fileSchema(t)
	r := &windowsFileResource{}
	sha := sha256Hex([]byte(fileWOCanary))

	run := func(planRaw, stateRaw, configRaw tftypes.Value) windowsFileModel {
		t.Helper()
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: planRaw.Copy()}}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			Plan:   tfsdk.Plan{Schema: s, Raw: planRaw.Copy()},
			State:  tfsdk.State{Schema: s, Raw: stateRaw.Copy()},
			Config: tfsdk.Config{Schema: s, Raw: configRaw.Copy()},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan: %v", resp.Diagnostics)
		}
		var m windowsFileModel
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return m
	}

	woConfig := func(version string) tftypes.Value {
		return fileWOObj(sha, map[string]tftypes.Value{
			"content_wo":         fileWOStr(fileWOCanary),
			"content_wo_version": fileWOStr(version),
		})
	}
	stateRaw := fileWOObj(sha, map[string]tftypes.Value{
		"content_wo_version": fileWOStr("1"),
	})

	// Unchanged version: digest carries over, observed attrs stay known.
	planSame := fileWOObj("", map[string]tftypes.Value{
		"content_wo_version": fileWOStr("1"),
		"content_sha256":     fileWOUnknown(),
	})
	got := run(planSame, stateRaw, woConfig("1"))
	if got.ContentSHA256.ValueString() != sha {
		t.Errorf("unchanged version must carry the state digest over, got %q want %q", got.ContentSHA256.ValueString(), sha)
	}
	if got.SizeBytes.IsUnknown() || got.LastWriteTime.IsUnknown() {
		t.Errorf("unchanged version must leave size/last_write_time known, got size=%v lwt=%v", got.SizeBytes, got.LastWriteTime)
	}

	// Bumped version: everything the rewrite changes becomes unknown.
	planBumped := fileWOObj("", map[string]tftypes.Value{
		"content_wo_version": fileWOStr("2"),
		"content_sha256":     fileWOUnknown(),
	})
	got = run(planBumped, stateRaw, woConfig("2"))
	if !got.ContentSHA256.IsUnknown() || !got.SizeBytes.IsUnknown() || !got.LastWriteTime.IsUnknown() {
		t.Errorf("bumped version must mark observed attributes unknown, got sha=%v size=%v lwt=%v",
			got.ContentSHA256, got.SizeBytes, got.LastWriteTime)
	}

	// Create (null state): ModifyPlan defers silently, no diagnostics.
	nullState := tftypes.NewValue(fileUpdateObjType(), nil)
	got = run(planSame, nullState, woConfig("1"))
	if !got.ContentSHA256.IsUnknown() {
		t.Errorf("create with write-only content must leave the digest unknown (deferral), got %v", got.ContentSHA256)
	}
}

// #634 C3: mutual exclusion is behavioural — ExactlyOneOf rejects plain +
// _wo together and no-source configs, and each _wo attribute requires
// content_wo_version (one-directional AlsoRequires).
func TestWindowsFileWriteOnly_ConfigValidatorsMutualExclusion(t *testing.T) {
	ctx := context.Background()
	s := fileSchema(t)
	r := &windowsFileResource{}

	validateAll := func(cfg tfsdk.Config) diag.Diagnostics {
		t.Helper()
		var all diag.Diagnostics
		for _, v := range r.ConfigValidators(ctx) {
			resp := &resource.ValidateConfigResponse{}
			v.ValidateResource(ctx, resource.ValidateConfigRequest{Config: cfg}, resp)
			all.Append(resp.Diagnostics...)
		}
		return all
	}
	cfg := func(overrides map[string]tftypes.Value) tfsdk.Config {
		return tfsdk.Config{Schema: s, Raw: fileWOObj("", overrides)}
	}

	// content_wo alone (+version) is clean at resource level.
	if d := validateAll(cfg(map[string]tftypes.Value{
		"content_wo":         fileWOStr(fileWOCanary),
		"content_wo_version": fileWOStr("1"),
	})); d.HasError() {
		t.Errorf("content_wo alone must validate: %v", d)
	}
	// Plain + write-only together: ExactlyOneOf must reject.
	if d := validateAll(cfg(map[string]tftypes.Value{
		"content":            fileWOStr("plain"),
		"content_wo":         fileWOStr(fileWOCanary),
		"content_wo_version": fileWOStr("1"),
	})); !d.HasError() {
		t.Error("content + content_wo together must be rejected (ExactlyOneOf)")
	}
	if d := validateAll(cfg(map[string]tftypes.Value{
		"content_base64":     fileWOStr(encodeBase64([]byte("plain"))),
		"content_base64_wo":  fileWOStr(encodeBase64([]byte(fileWOCanary))),
		"content_wo_version": fileWOStr("1"),
		"encoding":           fileWONull(),
	})); !d.HasError() {
		t.Error("content_base64 + content_base64_wo together must be rejected (ExactlyOneOf)")
	}
	// No content source at all: ExactlyOneOf must reject.
	if d := validateAll(cfg(nil)); !d.HasError() {
		t.Error("config without any content source must be rejected (ExactlyOneOf)")
	}

	// Attribute level: _wo without the version token is rejected naming
	// content_wo_version; with the token it passes.
	for _, tc := range []struct{ attr, val string }{
		{"content_wo", fileWOCanary},
		{"content_base64_wo", encodeBase64([]byte(fileWOCanary))},
	} {
		a, ok := s.Attributes[tc.attr].(schema.StringAttribute)
		if !ok {
			t.Fatalf("%s is %T, want StringAttribute", tc.attr, s.Attributes[tc.attr])
		}
		run := func(c tfsdk.Config) diag.Diagnostics {
			var diags diag.Diagnostics
			for _, v := range a.Validators {
				resp := &validator.StringResponse{}
				v.ValidateString(ctx, validator.StringRequest{
					Path:           path.Root(tc.attr),
					PathExpression: path.MatchRoot(tc.attr),
					ConfigValue:    types.StringValue(tc.val),
					Config:         c,
				}, resp)
				diags.Append(resp.Diagnostics...)
			}
			return diags
		}
		noVer := cfg(map[string]tftypes.Value{tc.attr: fileWOStr(tc.val)})
		withVer := cfg(map[string]tftypes.Value{
			tc.attr:              fileWOStr(tc.val),
			"content_wo_version": fileWOStr("1"),
		})
		d := run(noVer)
		if !d.HasError() || !strings.Contains(diagTextOf(d), "content_wo_version") {
			t.Errorf("%s without content_wo_version must be rejected naming the token, got: %v", tc.attr, diagTextOf(d))
		}
		if d := run(withVer); d.HasError() {
			t.Errorf("%s with content_wo_version=1 must pass, got: %v", tc.attr, diagTextOf(d))
		}
	}
}

func diagTextOf(diags diag.Diagnostics) string {
	var b strings.Builder
	for _, d := range diags {
		b.WriteString(d.Summary())
		b.WriteString(": ")
		b.WriteString(d.Detail())
		b.WriteString("\n")
	}
	return b.String()
}

// #634 C3: resolveApplyBytes reads write-only values from config only and
// surfaces encoding/base64 failures as attribute errors (no silent
// fall-through to the plain inline resolution).
func TestResolveApplyBytes_FileWriteOnlyBranches(t *testing.T) {
	plan := &windowsFileModel{Encoding: types.StringValue(fileEncodingUTF8)}

	cfgWO := &windowsFileModel{ContentWO: types.StringValue(fileWOCanary)}
	var diags diag.Diagnostics
	b, ok := resolveApplyBytes(plan, cfgWO, &diags)
	if !ok || string(b) != fileWOCanary || diags.HasError() {
		t.Errorf("content_wo bytes = %q,%v diags=%v; want the config secret", b, ok, diags)
	}

	planASCII := &windowsFileModel{Encoding: types.StringValue(fileEncodingASCII)}
	cfgBadEnc := &windowsFileModel{ContentWO: types.StringValue("caf\u00e9")}
	diags = nil
	if _, ok := resolveApplyBytes(planASCII, cfgBadEnc, &diags); ok || !diags.HasError() {
		t.Errorf("content_wo with unencodable text must error, ok=%v diags=%v", ok, diags)
	}

	cfgB64 := &windowsFileModel{ContentBase64WO: types.StringValue(encodeBase64([]byte{0xDE, 0xAD}))}
	diags = nil
	b, ok = resolveApplyBytes(plan, cfgB64, &diags)
	if !ok || len(b) != 2 || b[0] != 0xDE || b[1] != 0xAD || diags.HasError() {
		t.Errorf("content_base64_wo bytes = %v,%v diags=%v; want decoded payload", b, ok, diags)
	}

	cfgBadB64 := &windowsFileModel{ContentBase64WO: types.StringValue("!!!not-base64!!!")}
	diags = nil
	if _, ok := resolveApplyBytes(plan, cfgBadB64, &diags); ok || !diags.HasError() {
		t.Errorf("invalid content_base64_wo must error, ok=%v diags=%v", ok, diags)
	}
}

// #761: content_wo_version is a free-form String token (unlike the
// validated Int64 *_wo_version counters elsewhere), so at minimum an
// empty token must be rejected — it would otherwise silently skip or
// mishandle the write-only content update. Any non-empty token
// ("1", "v1", ...) stays valid; null/unknown are skipped (the
// attribute is Optional and the AlsoRequires validators on content_wo
// / content_base64_wo already enforce presence where required). The
// description must keep documenting the exception and the planned
// Int64 alignment at the next major version.
func TestWindowsFileContentWOVersion_LengthAtLeastOneBehavioural(t *testing.T) {
	ctx := context.Background()
	s := fileSchema(t)
	a, ok := s.Attributes["content_wo_version"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("content_wo_version is %T, want StringAttribute", s.Attributes["content_wo_version"])
	}
	if len(a.Validators) == 0 {
		t.Fatal("content_wo_version must carry validators (#761: LengthAtLeast(1))")
	}
	cfg := tfsdk.Config{Schema: s, Raw: fileWOObj("", map[string]tftypes.Value{
		"content_wo":         fileWOStr(fileWOCanary),
		"content_wo_version": fileWOStr("1"),
	})}
	run := func(v types.String) diag.Diagnostics {
		var diags diag.Diagnostics
		for _, val := range a.Validators {
			resp := &validator.StringResponse{}
			val.ValidateString(ctx, validator.StringRequest{
				Path:           path.Root("content_wo_version"),
				PathExpression: path.MatchRoot("content_wo_version"),
				ConfigValue:    v,
				Config:         cfg,
			}, resp)
			diags.Append(resp.Diagnostics...)
		}
		return diags
	}
	for _, tc := range []struct {
		name    string
		v       types.String
		wantErr bool
	}{
		{"empty", types.StringValue(""), true},
		{"numeric token", types.StringValue("1"), false},
		{"v-prefixed token", types.StringValue("v1"), false},
		{"arbitrary token", types.StringValue("release-2027-01"), false},
		{"null", types.StringNull(), false},
		{"unknown", types.StringUnknown(), false},
	} {
		if d := run(tc.v); d.HasError() != tc.wantErr {
			t.Errorf("content_wo_version %s (%v) error=%v, want error=%v (diags: %v)", tc.name, tc.v, d.HasError(), tc.wantErr, d)
		}
	}
	desc := a.GetDescription()
	if !strings.Contains(desc, "free-form string token") || !strings.Contains(desc, "`Int64`") || !strings.Contains(desc, "next major version") {
		t.Errorf("content_wo_version description must document the free-form exception vs Int64 counters and the planned alignment (#761), got: %q", desc)
	}
}
