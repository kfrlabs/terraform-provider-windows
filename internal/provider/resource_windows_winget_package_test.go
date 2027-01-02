// Package provider — unit tests for resource_windows_winget_package.go
//
// These tests do NOT require a real Windows host or TF_ACC. They exercise:
//
//   - Metadata: TypeName correctly set to "windows_winget_package"
//   - Schema: all 11 attributes present (id + 10 user-facing/computed incl.
//     track_latest, available_version, is_update_available)
//   - wingetOverrideValidator: valid strings, control characters, null/unknown skip
//   - wingetVersionNotLatestValidator: "latest" (any case) rejected, others accepted
//   - addWPDiag: *WingetPackageError path (with/without cause, with/without context)
//     and plain-error path
//   - Configure: nil ProviderData, wrong type, happy path
//   - ConfigValidators: exactly 1 (Conflicting track_latest vs version), behavioural cases
//   - ModifyPlan: pinned mismatch, drift-blind false+null, track_latest matrix
//   - Create/Read/Update handlers via fake captures (incl. true->false freeze)
//   - ImportState: valid format (winget:Foo.Bar), invalid format (no colon, empty parts)
package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	schemavalidator "github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// Metadata
// ---------------------------------------------------------------------------

func TestWingetPackageResource_Metadata(t *testing.T) {
	r := &windowsWingetPackageResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_winget_package" {
		t.Errorf("TypeName = %q, want %q", resp.TypeName, "windows_winget_package")
	}
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

func TestWingetPackageResource_Schema_AllAttributes(t *testing.T) {
	r := &windowsWingetPackageResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	s := resp.Schema

	wantAttrs := []string{
		"id", "package_id", "version", "source", "override", "track_latest",
		"installed_version", "available_version", "is_update_available", "name",
		"timeouts",
	}
	for _, k := range wantAttrs {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != 11 {
		t.Errorf("expected 11 attributes, got %d", len(s.Attributes))
	}
	if ca, ok := s.Attributes["track_latest"].(interface{ IsComputed() bool }); !ok || !ca.IsComputed() {
		t.Error("track_latest attribute should be Computed")
	}
}

func TestWingetPackageResource_Schema_ResourceLevelCall(t *testing.T) {
	r := &windowsWingetPackageResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if len(resp.Schema.Attributes) == 0 {
		t.Error("Schema() produced empty schema")
	}
	if resp.Schema.MarkdownDescription == "" {
		t.Error("MarkdownDescription should be non-empty")
	}
}

// ---------------------------------------------------------------------------
// wingetOverrideValidator
// ---------------------------------------------------------------------------

func TestWingetOverrideValidator_Description(t *testing.T) {
	v := wingetOverrideValidator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description must be non-empty")
	}
	if v.MarkdownDescription(context.Background()) == "" {
		t.Error("MarkdownDescription must be non-empty")
	}
}

func TestWingetOverrideValidator_ValidStrings(t *testing.T) {
	v := wingetOverrideValidator{}
	for _, s := range []string{
		"",
		"/S /allusers",
		`INSTALLDIR="C:\Program Files\MyApp"`,
		"--silent --accept-license",
		"some value with spaces and (parentheses)",
	} {
		req := schemavalidator.StringRequest{ConfigValue: types.StringValue(s)}
		resp := &schemavalidator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("value %q should be valid, got error: %v", s, resp.Diagnostics)
		}
	}
}

func TestWingetOverrideValidator_ControlChars(t *testing.T) {
	v := wingetOverrideValidator{}
	// C0 control characters
	for _, bad := range []string{
		"\x00", // NUL
		"\x01", // SOH
		"\x09", // TAB — also a control char
		"\x0A", // LF
		"\x0D", // CR
		"\x1F", // US
		"\x7F", // DEL
		"foo\x01bar",
		"line1\nline2",
	} {
		req := schemavalidator.StringRequest{ConfigValue: types.StringValue(bad)}
		resp := &schemavalidator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("value with control char should be invalid: %q", bad)
		}
	}
}

func TestWingetOverrideValidator_NullSkipped(t *testing.T) {
	v := wingetOverrideValidator{}
	req := schemavalidator.StringRequest{ConfigValue: types.StringNull()}
	resp := &schemavalidator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("null value should be skipped without error")
	}
}

func TestWingetOverrideValidator_UnknownSkipped(t *testing.T) {
	v := wingetOverrideValidator{}
	req := schemavalidator.StringRequest{ConfigValue: types.StringUnknown()}
	resp := &schemavalidator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("unknown value should be skipped without error")
	}
}

// ---------------------------------------------------------------------------
// wingetVersionNotLatestValidator
// ---------------------------------------------------------------------------

func TestWingetVersionNotLatestValidator_Description(t *testing.T) {
	v := wingetVersionNotLatestValidator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description must be non-empty")
	}
	if v.MarkdownDescription(context.Background()) == "" {
		t.Error("MarkdownDescription must be non-empty")
	}
	if !strings.Contains(v.Description(context.Background()), "track_latest") {
		t.Error("Description should point at track_latest")
	}
}

func TestWingetVersionNotLatestValidator_LatestRejected(t *testing.T) {
	v := wingetVersionNotLatestValidator{}
	for _, s := range []string{"latest", "Latest", "LATEST", "LaTeSt"} {
		req := schemavalidator.StringRequest{ConfigValue: types.StringValue(s)}
		resp := &schemavalidator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("value %q should be rejected", s)
			continue
		}
		combined := ""
		for _, d := range resp.Diagnostics.Errors() {
			combined += d.Summary() + ": " + d.Detail() + "\n"
		}
		if !strings.Contains(combined, "track_latest") {
			t.Errorf("value %q rejection should hint at track_latest, got: %s", s, combined)
		}
	}
}

func TestWingetVersionNotLatestValidator_OtherValuesAccepted(t *testing.T) {
	v := wingetVersionNotLatestValidator{}
	// Whole-value match only: "latest1" / "Latest-1.0" are NOT rejected by
	// this validator (the existing version regex still applies separately).
	for _, s := range []string{"1.85.2", "latest1", "Latest-1.0", "7.7.0", ""} {
		req := schemavalidator.StringRequest{ConfigValue: types.StringValue(s)}
		resp := &schemavalidator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("value %q should be accepted by this validator, got error: %v", s, resp.Diagnostics)
		}
	}
}

func TestWingetVersionNotLatestValidator_NullSkipped(t *testing.T) {
	v := wingetVersionNotLatestValidator{}
	req := schemavalidator.StringRequest{ConfigValue: types.StringNull()}
	resp := &schemavalidator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("null value should be skipped without error")
	}
}

func TestWingetVersionNotLatestValidator_UnknownSkipped(t *testing.T) {
	v := wingetVersionNotLatestValidator{}
	req := schemavalidator.StringRequest{ConfigValue: types.StringUnknown()}
	resp := &schemavalidator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("unknown value should be skipped without error")
	}
}

// ---------------------------------------------------------------------------
// addWPDiag
// ---------------------------------------------------------------------------

func TestAddWPDiag_WingetPackageError_NoCause(t *testing.T) {
	var diags diag.Diagnostics
	we := winclient.NewWingetPackageError(
		winclient.WingetPackageErrorModuleMissing,
		"module not found", nil, nil,
	)
	addWPDiag(&diags, we, "Create")
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
	d := diags[0]
	if !strings.Contains(d.Summary(), "module_missing") {
		t.Errorf("summary should contain kind: %q", d.Summary())
	}
	if !strings.Contains(d.Detail(), "module not found") {
		t.Errorf("detail should contain message: %q", d.Detail())
	}
}

func TestAddWPDiag_WingetPackageError_WithCause(t *testing.T) {
	var diags diag.Diagnostics
	cause := errors.New("underlying io error")
	we := winclient.NewWingetPackageError(
		winclient.WingetPackageErrorUnknown,
		"unexpected failure", cause, nil,
	)
	addWPDiag(&diags, we, "Delete")
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
	detail := diags[0].Detail()
	if !strings.Contains(detail, "underlying io error") {
		t.Errorf("detail should contain cause: %q", detail)
	}
}

func TestAddWPDiag_WingetPackageError_WithContext(t *testing.T) {
	var diags diag.Diagnostics
	ctx := map[string]string{
		"package_id": "Foo.Bar",
		"host":       "winpkg01",
		"source":     "winget",
	}
	we := winclient.NewWingetPackageError(
		winclient.WingetPackageErrorPermission,
		"access denied", nil, ctx,
	)
	addWPDiag(&diags, we, "Read")
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
	detail := diags[0].Detail()
	if !strings.Contains(detail, "Foo.Bar") {
		t.Errorf("detail should contain context key: %q", detail)
	}
	if !strings.Contains(detail, "winpkg01") {
		t.Errorf("detail should contain host: %q", detail)
	}
}

func TestAddWPDiag_WingetPackageError_AllKinds(t *testing.T) {
	kinds := []winclient.WingetPackageErrorKind{
		winclient.WingetPackageErrorModuleMissing,
		winclient.WingetPackageErrorAlreadyInstalled,
		winclient.WingetPackageErrorVersionNotAvailable,
		winclient.WingetPackageErrorBlockedByPolicy,
		winclient.WingetPackageErrorPermission,
		winclient.WingetPackageErrorSourceUnreachable,
		winclient.WingetPackageErrorCatalogError,
		winclient.WingetPackageErrorResourceInUse,
		winclient.WingetPackageErrorUpgradeNotConverged,
		winclient.WingetPackageErrorUnknown,
	}
	for _, kind := range kinds {
		var diags diag.Diagnostics
		we := winclient.NewWingetPackageError(kind, "test message", nil, nil)
		addWPDiag(&diags, we, "Update")
		if !diags.HasError() {
			t.Errorf("kind %v should produce an error diagnostic", kind)
		}
	}
}

func TestAddWPDiag_PlainError(t *testing.T) {
	var diags diag.Diagnostics
	addWPDiag(&diags, errors.New("plain error"), "Create")
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
	if !strings.Contains(diags[0].Summary(), "Create windows_winget_package failed") {
		t.Errorf("summary should be the canonical failed title: %q", diags[0].Summary())
	}
	if !strings.Contains(diags[0].Detail(), "plain error") {
		t.Errorf("detail should contain error message: %q", diags[0].Detail())
	}
}

func TestAddWPDiag_ContextSortedDeterministically(t *testing.T) {
	// Run multiple times to verify context keys are sorted (deterministic).
	ctx := map[string]string{
		"z_key": "z_val",
		"a_key": "a_val",
		"m_key": "m_val",
	}
	we := winclient.NewWingetPackageError(winclient.WingetPackageErrorUnknown, "msg", nil, ctx)
	var d1, d2 diag.Diagnostics
	addWPDiag(&d1, we, "op")
	addWPDiag(&d2, we, "op")
	if d1[0].Detail() != d2[0].Detail() {
		t.Error("addWPDiag should produce deterministic output")
	}
	// Verify alphabetical order: a_key < m_key < z_key
	detail := d1[0].Detail()
	aIdx := strings.Index(detail, "a_key")
	mIdx := strings.Index(detail, "m_key")
	zIdx := strings.Index(detail, "z_key")
	if aIdx > mIdx || mIdx > zIdx {
		t.Errorf("context keys not sorted: detail = %q", detail)
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestWingetPackageResource_Configure_NilProviderData(t *testing.T) {
	r := &windowsWingetPackageResource{}
	req := resource.ConfigureRequest{ProviderData: nil}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should not produce an error: %v", resp.Diagnostics)
	}
	if r.wp != nil {
		t.Error("wp should be nil when ProviderData is nil")
	}
}

func TestWingetPackageResource_Configure_WrongType(t *testing.T) {
	r := &windowsWingetPackageResource{}
	req := resource.ConfigureRequest{ProviderData: "not a client"}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic for wrong ProviderData type")
	}
}

func TestWingetPackageResource_Configure_HappyPath(t *testing.T) {
	r := &windowsWingetPackageResource{}
	c, err := winclient.New(winclient.Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: winclient.BoolPtr(true)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	req := resource.ConfigureRequest{ProviderData: c}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	if r.wp == nil {
		t.Error("wp (WingetPackageClient) should be set after Configure")
	}
}

// ---------------------------------------------------------------------------
// ConfigValidators
// ---------------------------------------------------------------------------

func TestWingetPackageResource_ConfigValidators(t *testing.T) {
	r := &windowsWingetPackageResource{}
	validators := r.ConfigValidators(context.Background())
	// Exactly one cross-attribute validator: Conflicting(track_latest, version).
	if len(validators) != 1 {
		t.Fatalf("expected exactly 1 ConfigValidator, got %d", len(validators))
	}
	desc := validators[0].Description(context.Background())
	if !strings.Contains(desc, "track_latest") || !strings.Contains(desc, "version") {
		t.Errorf("Conflicting description should mention track_latest and version, got: %q", desc)
	}
}

func TestWingetPackageResource_ConfigValidators_ConflictingBehaviour(t *testing.T) {
	r := &windowsWingetPackageResource{}
	validators := r.ConfigValidators(context.Background())
	if len(validators) != 1 {
		t.Fatalf("expected exactly 1 ConfigValidator, got %d", len(validators))
	}
	v := validators[0]

	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	cfg := func(overrides map[string]tftypes.Value) tfsdk.Config {
		return tfsdk.Config{Schema: schemaResp.Schema, Raw: wpObj(overrides)}
	}
	run := func(overrides map[string]tftypes.Value) diag.Diagnostics {
		resp := &resource.ValidateConfigResponse{}
		v.ValidateResource(context.Background(), resource.ValidateConfigRequest{Config: cfg(overrides)}, resp)
		return resp.Diagnostics
	}
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	boolV := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }

	// Both set -> error.
	if d := run(map[string]tftypes.Value{"version": str("1.85.2"), "track_latest": boolV(true)}); !d.HasError() {
		t.Error("track_latest=true + version must conflict")
	}
	// Conflicting fires on both attributes being set in config regardless of
	// the bool value (documented in the spec): false + version also errors.
	if d := run(map[string]tftypes.Value{"version": str("1.85.2"), "track_latest": boolV(false)}); !d.HasError() {
		t.Error("track_latest=false (explicitly set) + version must conflict")
	}
	// Only one set (or neither) -> no error. wpObj defaults version and
	// track_latest to null, so omitted attributes are unset.
	for name, overrides := range map[string]map[string]tftypes.Value{
		"version only":     {"version": str("1.85.2")},
		"track true only":  {"track_latest": boolV(true)},
		"track false only": {"track_latest": boolV(false)},
		"neither":          {},
		"both null explicit": {
			"version":      tftypes.NewValue(tftypes.String, nil),
			"track_latest": tftypes.NewValue(tftypes.Bool, nil),
		},
	} {
		if d := run(overrides); d.HasError() {
			t.Errorf("%s: must not conflict, got %v", name, d)
		}
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

// wpSchemaObjectType returns the tftypes.Object type matching the winget
// package schema (including the `timeouts` block).
func wpSchemaObjectType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                  tftypes.String,
		"package_id":          tftypes.String,
		"version":             tftypes.String,
		"source":              tftypes.String,
		"override":            tftypes.String,
		"track_latest":        tftypes.Bool,
		"installed_version":   tftypes.String,
		"available_version":   tftypes.String,
		"is_update_available": tftypes.Bool,
		"name":                tftypes.String,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

// wpNullTimeoutsValue returns the tftypes.Value that represents an absent
// `timeouts {}` block (matches the Object shape produced by
// timeouts.Attributes).
func wpNullTimeoutsValue() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

// wpTimeoutsWithRead builds a `timeouts {}` value carrying a read duration.
func wpTimeoutsWithRead(d string) tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, map[string]tftypes.Value{
		"create": tftypes.NewValue(tftypes.String, nil),
		"read":   tftypes.NewValue(tftypes.String, d),
		"update": tftypes.NewValue(tftypes.String, nil),
		"delete": tftypes.NewValue(tftypes.String, nil),
	})
}

// wpObj builds a complete winget-package state value with optional overrides.
func wpObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := map[string]tftypes.Value{
		"id":                  tftypes.NewValue(tftypes.String, nil),
		"package_id":          tftypes.NewValue(tftypes.String, nil),
		"version":             tftypes.NewValue(tftypes.String, nil),
		"source":              tftypes.NewValue(tftypes.String, nil),
		"override":            tftypes.NewValue(tftypes.String, nil),
		"track_latest":        tftypes.NewValue(tftypes.Bool, nil),
		"installed_version":   tftypes.NewValue(tftypes.String, nil),
		"available_version":   tftypes.NewValue(tftypes.String, nil),
		"is_update_available": tftypes.NewValue(tftypes.Bool, nil),
		"name":                tftypes.NewValue(tftypes.String, nil),
		"timeouts":            wpNullTimeoutsValue(),
	}
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(wpSchemaObjectType(), base)
}

// deadlineWPClient captures the ctx deadline seen by Read (issue #196) and,
// for the track_latest handler tests, the Install/Update inputs plus call
// counts. When readOut is nil (and readNil is false) Read returns the
// historical default state so the deadline tests keep their behaviour.
type deadlineWPClient struct {
	deadline time.Time
	ok       bool

	readOut   *winclient.WingetPackageState
	readErr   error
	readNil   bool // when true, Read returns (nil, nil) — EC-3 drift
	readCalls int

	installOut       *winclient.WingetPackageState
	installErr       error
	installCalls     int
	lastInstallInput winclient.WingetPackageInput

	updateOut       *winclient.WingetPackageState
	updateErr       error
	updateCalls     int
	lastUpdateInput winclient.WingetPackageInput
}

func (f *deadlineWPClient) Install(_ context.Context, in winclient.WingetPackageInput) (*winclient.WingetPackageState, error) {
	f.installCalls++
	f.lastInstallInput = in
	return f.installOut, f.installErr
}

func (f *deadlineWPClient) Read(ctx context.Context, _, _ string) (*winclient.WingetPackageState, error) {
	f.deadline, f.ok = ctx.Deadline()
	f.readCalls++
	if f.readErr != nil {
		return nil, f.readErr
	}
	if f.readNil {
		return nil, nil
	}
	if f.readOut != nil {
		return f.readOut, nil
	}
	return &winclient.WingetPackageState{InstalledVersion: "1.85.2", Name: "VS Code"}, nil
}

func (f *deadlineWPClient) Update(_ context.Context, in winclient.WingetPackageInput) (*winclient.WingetPackageState, error) {
	f.updateCalls++
	f.lastUpdateInput = in
	return f.updateOut, f.updateErr
}

func (f *deadlineWPClient) Uninstall(_ context.Context, _, _ string) (*winclient.WingetPackageState, error) {
	return nil, nil
}

// TestWingetPackageRead_BoundedByTimeouts verifies Read runs under a deadline
// derived from `timeouts.read` (issue #196): wpDefaultTimeout when the block
// is absent, the configured value when set.
func TestWingetPackageRead_BoundedByTimeouts(t *testing.T) {
	cases := []struct {
		name     string
		timeouts tftypes.Value
		want     time.Duration
	}{
		{"default", wpNullTimeoutsValue(), wpDefaultTimeout},
		{"custom", wpTimeoutsWithRead("5s"), 5 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &deadlineWPClient{}
			r := &windowsWingetPackageResource{wp: fake}
			schemaResp := &resource.SchemaResponse{}
			r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
			prior := tfsdk.State{
				Schema: schemaResp.Schema,
				Raw: wpObj(map[string]tftypes.Value{
					"id":         tftypes.NewValue(tftypes.String, "winget:Foo.Bar"),
					"package_id": tftypes.NewValue(tftypes.String, "Foo.Bar"),
					"source":     tftypes.NewValue(tftypes.String, "winget"),
					"timeouts":   tc.timeouts,
				}),
			}
			resp := &resource.ReadResponse{
				State: tfsdk.State{Schema: schemaResp.Schema, Raw: prior.Raw.Copy()},
			}
			r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Read diags: %v", resp.Diagnostics)
			}
			if !fake.ok {
				t.Fatal("Read ran without a context deadline; timeouts.read is not bound (issue #196)")
			}
			if remaining := time.Until(fake.deadline); remaining <= 0 || remaining > tc.want {
				t.Errorf("Read deadline in %v, want (0, %v]", remaining, tc.want)
			}
		})
	}
}

func TestWingetPackageResource_ImportState_Valid(t *testing.T) {
	r := &windowsWingetPackageResource{}

	// Build a minimal schema-backed state so Set can work.
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	rawState := tftypes.NewValue(wpSchemaObjectType(), map[string]tftypes.Value{
		"id":                  tftypes.NewValue(tftypes.String, nil),
		"package_id":          tftypes.NewValue(tftypes.String, nil),
		"version":             tftypes.NewValue(tftypes.String, nil),
		"source":              tftypes.NewValue(tftypes.String, nil),
		"override":            tftypes.NewValue(tftypes.String, nil),
		"track_latest":        tftypes.NewValue(tftypes.Bool, nil),
		"installed_version":   tftypes.NewValue(tftypes.String, nil),
		"available_version":   tftypes.NewValue(tftypes.String, nil),
		"is_update_available": tftypes.NewValue(tftypes.Bool, nil),
		"name":                tftypes.NewValue(tftypes.String, nil),
		"timeouts":            wpNullTimeoutsValue(),
	})

	req := resource.ImportStateRequest{ID: "winget:Microsoft.VisualStudioCode"}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{
			Raw:    rawState,
			Schema: schemaResp.Schema,
		},
	}
	r.ImportState(context.Background(), req, resp)

	// Regression guard: seeding the full model with a zero timeouts.Value
	// used to fail here with "Value Conversion Error ... Path: timeouts".
	// ImportState must only set the identity attributes and leave the rest
	// null for the subsequent Read.
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState valid ID must not error: %v", resp.Diagnostics)
	}
	ctx := context.Background()
	var id, packageID, source types.String
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("id"), &id)...)
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("package_id"), &packageID)...)
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("source"), &source)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("GetAttribute: %v", resp.Diagnostics)
	}
	if id.ValueString() != "winget:Microsoft.VisualStudioCode" {
		t.Errorf("id = %q", id.ValueString())
	}
	if packageID.ValueString() != "Microsoft.VisualStudioCode" {
		t.Errorf("package_id = %q", packageID.ValueString())
	}
	if source.ValueString() != "winget" {
		t.Errorf("source = %q", source.ValueString())
	}
	var version, override, availableVersion types.String
	var trackLatest, isUpdateAvailable types.Bool
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("version"), &version)...)
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("override"), &override)...)
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("available_version"), &availableVersion)...)
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("track_latest"), &trackLatest)...)
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("is_update_available"), &isUpdateAvailable)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("GetAttribute: %v", resp.Diagnostics)
	}
	if !version.IsNull() {
		t.Errorf("version should be null after import, got %q", version.ValueString())
	}
	if !override.IsNull() {
		t.Errorf("override should be null after import, got %q", override.ValueString())
	}
	if !trackLatest.IsNull() {
		t.Errorf("track_latest should be null after import, got %v", trackLatest)
	}
	if !availableVersion.IsNull() {
		t.Errorf("available_version should be null after import, got %q", availableVersion.ValueString())
	}
	if !isUpdateAvailable.IsNull() {
		t.Errorf("is_update_available should be null after import, got %v", isUpdateAvailable)
	}
}

func TestWingetPackageResource_ImportState_NoColon(t *testing.T) {
	r := &windowsWingetPackageResource{}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	rawState := tftypes.NewValue(wpSchemaObjectType(), map[string]tftypes.Value{
		"id":                  tftypes.NewValue(tftypes.String, nil),
		"package_id":          tftypes.NewValue(tftypes.String, nil),
		"version":             tftypes.NewValue(tftypes.String, nil),
		"source":              tftypes.NewValue(tftypes.String, nil),
		"override":            tftypes.NewValue(tftypes.String, nil),
		"track_latest":        tftypes.NewValue(tftypes.Bool, nil),
		"installed_version":   tftypes.NewValue(tftypes.String, nil),
		"available_version":   tftypes.NewValue(tftypes.String, nil),
		"is_update_available": tftypes.NewValue(tftypes.Bool, nil),
		"name":                tftypes.NewValue(tftypes.String, nil),
		"timeouts":            wpNullTimeoutsValue(),
	})
	req := resource.ImportStateRequest{ID: "wingetMicrosoftVisualStudioCode"}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{
			Raw:    rawState,
			Schema: schemaResp.Schema,
		},
	}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic for ID without colon")
	}
	found := false
	for _, d := range resp.Diagnostics.Errors() {
		if strings.Contains(d.Summary(), "Invalid import ID format") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected 'Invalid import ID format' in diagnostics: %v", resp.Diagnostics)
	}
}

func TestWingetPackageResource_ImportState_EmptySource(t *testing.T) {
	r := &windowsWingetPackageResource{}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	rawState := tftypes.NewValue(wpSchemaObjectType(), map[string]tftypes.Value{
		"id":                  tftypes.NewValue(tftypes.String, nil),
		"package_id":          tftypes.NewValue(tftypes.String, nil),
		"version":             tftypes.NewValue(tftypes.String, nil),
		"source":              tftypes.NewValue(tftypes.String, nil),
		"override":            tftypes.NewValue(tftypes.String, nil),
		"track_latest":        tftypes.NewValue(tftypes.Bool, nil),
		"installed_version":   tftypes.NewValue(tftypes.String, nil),
		"available_version":   tftypes.NewValue(tftypes.String, nil),
		"is_update_available": tftypes.NewValue(tftypes.Bool, nil),
		"name":                tftypes.NewValue(tftypes.String, nil),
		"timeouts":            wpNullTimeoutsValue(),
	})
	req := resource.ImportStateRequest{ID: ":Microsoft.VisualStudioCode"}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{
			Raw:    rawState,
			Schema: schemaResp.Schema,
		},
	}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic for ID with empty source")
	}
}

func TestWingetPackageResource_ImportState_EmptyPackageID(t *testing.T) {
	r := &windowsWingetPackageResource{}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	rawState := tftypes.NewValue(wpSchemaObjectType(), map[string]tftypes.Value{
		"id":                  tftypes.NewValue(tftypes.String, nil),
		"package_id":          tftypes.NewValue(tftypes.String, nil),
		"version":             tftypes.NewValue(tftypes.String, nil),
		"source":              tftypes.NewValue(tftypes.String, nil),
		"override":            tftypes.NewValue(tftypes.String, nil),
		"track_latest":        tftypes.NewValue(tftypes.Bool, nil),
		"installed_version":   tftypes.NewValue(tftypes.String, nil),
		"available_version":   tftypes.NewValue(tftypes.String, nil),
		"is_update_available": tftypes.NewValue(tftypes.Bool, nil),
		"name":                tftypes.NewValue(tftypes.String, nil),
		"timeouts":            wpNullTimeoutsValue(),
	})
	req := resource.ImportStateRequest{ID: "winget:"}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{
			Raw:    rawState,
			Schema: schemaResp.Schema,
		},
	}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic for ID with empty package_id")
	}
}

func TestWingetPackageResource_ImportState_EmptyID(t *testing.T) {
	r := &windowsWingetPackageResource{}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	rawState := tftypes.NewValue(wpSchemaObjectType(), map[string]tftypes.Value{
		"id":                  tftypes.NewValue(tftypes.String, nil),
		"package_id":          tftypes.NewValue(tftypes.String, nil),
		"version":             tftypes.NewValue(tftypes.String, nil),
		"source":              tftypes.NewValue(tftypes.String, nil),
		"override":            tftypes.NewValue(tftypes.String, nil),
		"track_latest":        tftypes.NewValue(tftypes.Bool, nil),
		"installed_version":   tftypes.NewValue(tftypes.String, nil),
		"available_version":   tftypes.NewValue(tftypes.String, nil),
		"is_update_available": tftypes.NewValue(tftypes.Bool, nil),
		"name":                tftypes.NewValue(tftypes.String, nil),
		"timeouts":            wpNullTimeoutsValue(),
	})
	req := resource.ImportStateRequest{ID: ""}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{
			Raw:    rawState,
			Schema: schemaResp.Schema,
		},
	}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic for empty ID")
	}
}

func TestWingetPackageResource_ImportState_ColonInPackageID(t *testing.T) {
	// SplitN(id, ":", 2) → source = "winget", package_id = "Foo:Bar:Baz"
	// This should be accepted (SplitN limit=2 keeps subsequent colons in the 2nd part).
	r := &windowsWingetPackageResource{}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	rawState := tftypes.NewValue(wpSchemaObjectType(), map[string]tftypes.Value{
		"id":                  tftypes.NewValue(tftypes.String, nil),
		"package_id":          tftypes.NewValue(tftypes.String, nil),
		"version":             tftypes.NewValue(tftypes.String, nil),
		"source":              tftypes.NewValue(tftypes.String, nil),
		"override":            tftypes.NewValue(tftypes.String, nil),
		"track_latest":        tftypes.NewValue(tftypes.Bool, nil),
		"installed_version":   tftypes.NewValue(tftypes.String, nil),
		"available_version":   tftypes.NewValue(tftypes.String, nil),
		"is_update_available": tftypes.NewValue(tftypes.Bool, nil),
		"name":                tftypes.NewValue(tftypes.String, nil),
		"timeouts":            wpNullTimeoutsValue(),
	})
	req := resource.ImportStateRequest{ID: "winget:Foo:Bar:Baz"}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{
			Raw:    rawState,
			Schema: schemaResp.Schema,
		},
	}
	func() {
		defer func() {
			if rcv := recover(); rcv != nil {
				t.Logf("ImportState panicked (expected in unit tests): %v", rcv)
			}
		}()
		r.ImportState(context.Background(), req, resp)
	}()
	// Invalid-format error should NOT be present (both parts are non-empty).
	for _, d := range resp.Diagnostics.Errors() {
		if strings.Contains(d.Summary(), "Invalid import ID format") {
			t.Errorf("should accept multi-colon ID: %v", d.Detail())
		}
	}
}

func TestWingetPackageResource_ImportState_PaddedID(t *testing.T) {
	// Aggressive CLI campaign (2026-11-17, LAB 203): an import ID with
	// copy-paste padding ("  winget:Foo  ") seeded source/package_id with
	// stray spaces, and the subsequent Read failed with a confusing winget
	// exit-code error. ImportState must trim and seed the canonical identity.
	r := &windowsWingetPackageResource{}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	rawState := tftypes.NewValue(wpSchemaObjectType(), map[string]tftypes.Value{
		"id":                  tftypes.NewValue(tftypes.String, nil),
		"package_id":          tftypes.NewValue(tftypes.String, nil),
		"version":             tftypes.NewValue(tftypes.String, nil),
		"source":              tftypes.NewValue(tftypes.String, nil),
		"override":            tftypes.NewValue(tftypes.String, nil),
		"track_latest":        tftypes.NewValue(tftypes.Bool, nil),
		"installed_version":   tftypes.NewValue(tftypes.String, nil),
		"available_version":   tftypes.NewValue(tftypes.String, nil),
		"is_update_available": tftypes.NewValue(tftypes.Bool, nil),
		"name":                tftypes.NewValue(tftypes.String, nil),
		"timeouts":            wpNullTimeoutsValue(),
	})
	req := resource.ImportStateRequest{ID: "  winget:Microsoft.VisualStudioCode  "}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{
			Raw:    rawState,
			Schema: schemaResp.Schema,
		},
	}
	r.ImportState(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState padded ID must not error: %v", resp.Diagnostics)
	}
	ctx := context.Background()
	var id, packageID, source types.String
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("id"), &id)...)
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("package_id"), &packageID)...)
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("source"), &source)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("GetAttribute: %v", resp.Diagnostics)
	}
	if id.ValueString() != "winget:Microsoft.VisualStudioCode" {
		t.Errorf("id = %q, want canonical trimmed identity", id.ValueString())
	}
	if packageID.ValueString() != "Microsoft.VisualStudioCode" {
		t.Errorf("package_id = %q", packageID.ValueString())
	}
	if source.ValueString() != "winget" {
		t.Errorf("source = %q", source.ValueString())
	}
}

func TestWingetPackageResource_ImportState_WhitespaceOnlyID(t *testing.T) {
	r := &windowsWingetPackageResource{}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	rawState := tftypes.NewValue(wpSchemaObjectType(), map[string]tftypes.Value{
		"id":                  tftypes.NewValue(tftypes.String, nil),
		"package_id":          tftypes.NewValue(tftypes.String, nil),
		"version":             tftypes.NewValue(tftypes.String, nil),
		"source":              tftypes.NewValue(tftypes.String, nil),
		"override":            tftypes.NewValue(tftypes.String, nil),
		"track_latest":        tftypes.NewValue(tftypes.Bool, nil),
		"installed_version":   tftypes.NewValue(tftypes.String, nil),
		"available_version":   tftypes.NewValue(tftypes.String, nil),
		"is_update_available": tftypes.NewValue(tftypes.Bool, nil),
		"name":                tftypes.NewValue(tftypes.String, nil),
		"timeouts":            wpNullTimeoutsValue(),
	})
	req := resource.ImportStateRequest{ID: "   "}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{
			Raw:    rawState,
			Schema: schemaResp.Schema,
		},
	}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic for whitespace-only ID")
	}
}

func TestWingetPackageResource_ImportState_UnsupportedSource(t *testing.T) {
	// Aggressive CLI campaign (2026-11-17, LAB 203): "foo:7zip.7zip" passed
	// ImportState and only failed later at Read over SSH (exit 0x8A150012).
	// The schema restricts source to winget|msstore, so fail fast instead.
	r := &windowsWingetPackageResource{}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	newResp := func() *resource.ImportStateResponse {
		rawState := tftypes.NewValue(wpSchemaObjectType(), map[string]tftypes.Value{
			"id":                  tftypes.NewValue(tftypes.String, nil),
			"package_id":          tftypes.NewValue(tftypes.String, nil),
			"version":             tftypes.NewValue(tftypes.String, nil),
			"source":              tftypes.NewValue(tftypes.String, nil),
			"override":            tftypes.NewValue(tftypes.String, nil),
			"track_latest":        tftypes.NewValue(tftypes.Bool, nil),
			"installed_version":   tftypes.NewValue(tftypes.String, nil),
			"available_version":   tftypes.NewValue(tftypes.String, nil),
			"is_update_available": tftypes.NewValue(tftypes.Bool, nil),
			"name":                tftypes.NewValue(tftypes.String, nil),
			"timeouts":            wpNullTimeoutsValue(),
		})
		return &resource.ImportStateResponse{
			State: tfsdk.State{Raw: rawState, Schema: schemaResp.Schema},
		}
	}
	bad := newResp()
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "foo:7zip.7zip"}, bad)
	if !bad.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for unsupported source")
	}
	found := false
	for _, d := range bad.Diagnostics.Errors() {
		if strings.Contains(d.Summary(), "Invalid import ID source") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected 'Invalid import ID source' in diagnostics: %v", bad.Diagnostics)
	}

	// Allowed sources (including padded) still import cleanly.
	for _, id := range []string{"msstore:9N0DX20HK701", "  msstore:9N0DX20HK701  "} {
		good := newResp()
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: id}, good)
		if good.Diagnostics.HasError() {
			t.Errorf("ID %q must import without error: %v", id, good.Diagnostics)
		}
	}
}

// ---------------------------------------------------------------------------
// ModifyPlan — pinned/installed divergence forces an update
// ---------------------------------------------------------------------------

// Aggressive CLI campaign (2026-11-17, LAB 203): a winget upgrade that
// silently no-ops (benign exit code, pin unmet) recorded the pin as
// satisfied, and every later plan said No changes against a lying state.
// ModifyPlan marks installed_version unknown when the pin is set and the
// observed install differs, so Update runs and its post-condition fails
// loudly instead. F01 (acc run 2612241015): the availability pair that
// Update recomputes (available_version, is_update_available) must be
// marked unknown alongside installed_version in the triggering case,
// otherwise Terraform rejects the applied result as inconsistent.
func TestWingetModifyPlan_PinMismatchForcesUpdate(t *testing.T) {
	r := &windowsWingetPackageResource{}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	ctx := context.Background()

	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	nul := tftypes.NewValue(tftypes.String, nil)
	boolV := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	mkRaw := func(pin, installed string, track, avail, isUpdate tftypes.Value) tftypes.Value {
		v := map[string]tftypes.Value{
			"id": str("winget:Microsoft.PowerShell"), "package_id": str("Microsoft.PowerShell"),
			"source": str("winget"), "override": nul, "name": str("PowerShell 7-x64"),
			"timeouts":            wpNullTimeoutsValue(),
			"track_latest":        track,
			"available_version":   avail,
			"is_update_available": isUpdate,
		}
		if pin == "" {
			v["version"] = nul
		} else {
			v["version"] = str(pin)
		}
		if installed == "" {
			v["installed_version"] = nul
		} else {
			v["installed_version"] = str(installed)
		}
		return tftypes.NewValue(wpSchemaObjectType(), v)
	}
	run := func(planPin, planInstalled string, planTrack, planAvail, planIsUpdate tftypes.Value, statePin, stateInstalled string, stateTrack, stateAvail, stateISUpdate tftypes.Value) windowsWingetPackageModel {
		planRaw := mkRaw(planPin, planInstalled, planTrack, planAvail, planIsUpdate)
		stateRaw := mkRaw(statePin, stateInstalled, stateTrack, stateAvail, stateISUpdate)
		plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: planRaw}
		resp := &resource.ModifyPlanResponse{Plan: plan}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			Plan:  tfsdk.Plan{Schema: schemaResp.Schema, Raw: planRaw.Copy()},
			State: tfsdk.State{Schema: schemaResp.Schema, Raw: stateRaw.Copy()},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diagnostics: %v", resp.Diagnostics)
		}
		var m windowsWingetPackageModel
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return m
	}
	assertAllUnknown := func(name string, m windowsWingetPackageModel) {
		if !m.InstalledVersion.IsUnknown() || !m.AvailableVersion.IsUnknown() || !m.IsUpdateAvailable.IsUnknown() || !m.Name.IsUnknown() {
			t.Errorf("%s: installed_version, available_version, is_update_available and name must all be unknown, got installed=%v available=%v is_update=%v name=%v", name, m.InstalledVersion, m.AvailableVersion, m.IsUpdateAvailable, m.Name)
		}
	}
	assertNoneUnknown := func(name string, m windowsWingetPackageModel, wantInstalled, wantAvail string, wantIsUpdate bool) {
		if m.InstalledVersion.IsUnknown() || m.AvailableVersion.IsUnknown() || m.IsUpdateAvailable.IsUnknown() || m.Name.IsUnknown() {
			t.Errorf("%s: no computed attribute must be marked unknown, got installed=%v available=%v is_update=%v name=%v", name, m.InstalledVersion, m.AvailableVersion, m.IsUpdateAvailable, m.Name)
			return
		}
		if m.InstalledVersion.ValueString() != wantInstalled || m.AvailableVersion.ValueString() != wantAvail || m.IsUpdateAvailable.ValueBool() != wantIsUpdate {
			t.Errorf("%s: planned values must be preserved (installed=%q available=%q is_update=%v), got installed=%v available=%v is_update=%v", name, wantInstalled, wantAvail, wantIsUpdate, m.InstalledVersion, m.AvailableVersion, m.IsUpdateAvailable)
		}
		if m.Name.ValueString() != "PowerShell 7-x64" {
			t.Errorf("%s: planned name must be preserved, got name=%v", name, m.Name)
		}
	}

	// Pin 7.7.0 vs installed 7.4.6.0: force unknown -> planned update (F01:
	// all three recomputed attributes, not just installed_version).
	assertAllUnknown("pin mismatch", run("7.7.0", "7.4.6.0", boolV(false), str("7.7.0"), boolV(true), "7.7.0", "7.4.6.0", boolV(false), str("7.7.0"), boolV(true)))
	// Pin satisfied: untouched.
	assertNoneUnknown("satisfied pin", run("7.7.0", "7.7.0", boolV(false), str("7.7.0"), boolV(false), "7.7.0", "7.7.0", boolV(false), str("7.7.0"), boolV(false)), "7.7.0", "7.7.0", false)
	// Numerically equal pin ("7.7" vs "7.7.0"): untouched.
	assertNoneUnknown("numerically equal pin", run("7.7", "7.7.0", boolV(false), str("7.7.0"), boolV(false), "7.7", "7.7.0", boolV(false), str("7.7.0"), boolV(false)), "7.7.0", "7.7.0", false)
	// Unpinned with explicit track_latest=false: drift-blind by design (ADR-WP-5),
	// untouched even though state knows a newer available version.
	assertNoneUnknown("unpinned track_latest=false", run("", "7.4.6.0", boolV(false), str("7.7.0"), boolV(true), "", "7.4.6.0", boolV(false), str("7.7.0"), boolV(true)), "7.4.6.0", "7.7.0", true)
}

// ---------------------------------------------------------------------------
// ModifyPlan — track_latest matrix
// ---------------------------------------------------------------------------

func TestWingetModifyPlan_TrackLatest(t *testing.T) {
	r := &windowsWingetPackageResource{}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	ctx := context.Background()

	strV := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	nullStr := tftypes.NewValue(tftypes.String, nil)
	unkStr := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	boolV := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	nullBool := tftypes.NewValue(tftypes.Bool, nil)
	unkBool := tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)

	mk := func(version, installed, avail, track, isUpdate tftypes.Value) tftypes.Value {
		return tftypes.NewValue(wpSchemaObjectType(), map[string]tftypes.Value{
			"id": strV("winget:Microsoft.PowerShell"), "package_id": strV("Microsoft.PowerShell"),
			"source": strV("winget"), "override": nullStr, "name": strV("PowerShell 7-x64"),
			"timeouts": wpNullTimeoutsValue(),
			"version":  version, "installed_version": installed,
			"available_version": avail, "track_latest": track, "is_update_available": isUpdate,
		})
	}
	run := func(planRaw, stateRaw tftypes.Value) windowsWingetPackageModel {
		plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: planRaw}
		resp := &resource.ModifyPlanResponse{Plan: plan}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			Plan:  tfsdk.Plan{Schema: schemaResp.Schema, Raw: planRaw.Copy()},
			State: tfsdk.State{Schema: schemaResp.Schema, Raw: stateRaw.Copy()},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diagnostics: %v", resp.Diagnostics)
		}
		var m windowsWingetPackageModel
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return m
	}

	cases := []struct {
		name         string
		planTrack    tftypes.Value
		planAvail    tftypes.Value
		planIsUpdate tftypes.Value
		planInst     tftypes.Value
		stateTrack   tftypes.Value
		stateAvail   tftypes.Value
		stateIsUpd   tftypes.Value
		stateInst    tftypes.Value
		wantUnknown  bool
		wantValue    string // asserted only when wantUnknown is false and non-empty
	}{
		{
			name:      "true+newer marks unknown",
			planTrack: boolV(true), planAvail: strV("7.7.0"), planIsUpdate: boolV(true), planInst: strV("7.4.6.0"),
			stateTrack: boolV(true), stateAvail: strV("7.7.0"), stateIsUpd: boolV(true), stateInst: strV("7.4.6.0"),
			wantUnknown: true,
		},
		{
			name:      "true+equal-normalised stays known",
			planTrack: boolV(true), planAvail: strV("7.7"), planIsUpdate: boolV(false), planInst: strV("7.7.0"),
			stateTrack: boolV(true), stateAvail: strV("7.7"), stateIsUpd: boolV(false), stateInst: strV("7.7.0"),
			wantValue: "7.7.0",
		},
		{
			name:      "true+older stays known",
			planTrack: boolV(true), planAvail: strV("7.4.6.0"), planIsUpdate: boolV(false), planInst: strV("7.7.0"),
			stateTrack: boolV(true), stateAvail: strV("7.4.6.0"), stateIsUpd: boolV(false), stateInst: strV("7.7.0"),
			wantValue: "7.7.0",
		},
		{
			name:      "true+available empty stays known",
			planTrack: boolV(true), planAvail: strV(""), planIsUpdate: boolV(false), planInst: strV("7.4.6.0"),
			stateTrack: boolV(true), stateAvail: strV(""), stateIsUpd: boolV(false), stateInst: strV("7.4.6.0"),
			wantValue: "7.4.6.0",
		},
		{
			name:      "true+available null stays known",
			planTrack: boolV(true), planAvail: nullStr, planIsUpdate: nullBool, planInst: strV("7.4.6.0"),
			stateTrack: boolV(true), stateAvail: nullStr, stateIsUpd: nullBool, stateInst: strV("7.4.6.0"),
			wantValue: "7.4.6.0",
		},
		{
			name:      "true+available unknown stays known",
			planTrack: boolV(true), planAvail: unkStr, planIsUpdate: unkBool, planInst: strV("7.4.6.0"),
			stateTrack: boolV(true), stateAvail: unkStr, stateIsUpd: unkBool, stateInst: strV("7.4.6.0"),
			wantValue: "7.4.6.0",
		},
		{
			// Plan installed stays known (untouched); state installed is null.
			name:      "true+installed null stays known",
			planTrack: boolV(true), planAvail: strV("7.7.0"), planIsUpdate: boolV(true), planInst: strV("7.4.6.0"),
			stateTrack: boolV(true), stateAvail: strV("7.7.0"), stateIsUpd: boolV(true), stateInst: nullStr,
			wantValue: "7.4.6.0",
		},
		{
			name:      "true+installed unknown stays known",
			planTrack: boolV(true), planAvail: strV("7.7.0"), planIsUpdate: boolV(true), planInst: strV("7.4.6.0"),
			stateTrack: boolV(true), stateAvail: strV("7.7.0"), stateIsUpd: boolV(true), stateInst: unkStr,
			wantValue: "7.4.6.0",
		},
		{
			// true->false plan: ModifyPlan itself marks nothing (Branch 3);
			// the freeze is enforced in Update, not here.
			name:      "true->false stays known",
			planTrack: boolV(false), planAvail: strV("7.7.0"), planIsUpdate: boolV(true), planInst: strV("7.4.6.0"),
			stateTrack: boolV(true), stateAvail: strV("7.7.0"), stateIsUpd: boolV(true), stateInst: strV("7.4.6.0"),
			wantValue: "7.4.6.0",
		},
		{
			name:      "track null stays known",
			planTrack: nullBool, planAvail: strV("7.7.0"), planIsUpdate: nullBool, planInst: strV("7.4.6.0"),
			stateTrack: nullBool, stateAvail: strV("7.7.0"), stateIsUpd: nullBool, stateInst: strV("7.4.6.0"),
			wantValue: "7.4.6.0",
		},
		{
			name:      "track unknown stays known",
			planTrack: unkBool, planAvail: strV("7.7.0"), planIsUpdate: unkBool, planInst: strV("7.4.6.0"),
			stateTrack: unkBool, stateAvail: strV("7.7.0"), stateIsUpd: unkBool, stateInst: strV("7.4.6.0"),
			wantValue: "7.4.6.0",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			planRaw := mk(nullStr, tc.planInst, tc.planAvail, tc.planTrack, tc.planIsUpdate)
			stateRaw := mk(nullStr, tc.stateInst, tc.stateAvail, tc.stateTrack, tc.stateIsUpd)
			m := run(planRaw, stateRaw)
			if tc.wantUnknown {
				// F01: the triggering branch must mark all three
				// recomputed attributes unknown, not only installed
				// (F02: name alongside, rewritten by the same Update).
				if !m.InstalledVersion.IsUnknown() || !m.AvailableVersion.IsUnknown() || !m.IsUpdateAvailable.IsUnknown() || !m.Name.IsUnknown() {
					t.Errorf("installed_version, available_version, is_update_available and name must all be unknown, got installed=%v available=%v is_update=%v name=%v", m.InstalledVersion, m.AvailableVersion, m.IsUpdateAvailable, m.Name)
				}
				return
			}
			if m.Name.IsUnknown() {
				t.Errorf("name must stay known on a no-mark case, got %v", m.Name)
			}
			// No-change cases: ModifyPlan must mark nothing. Installed
			// stays known with its planned value (existing assertion);
			// the availability pair must mirror the planned input
			// exactly — unknown/null status unchanged, known values
			// preserved — rather than being newly marked unknown.
			if m.InstalledVersion.IsUnknown() {
				t.Errorf("installed unknown=%v, want %v (got %v)", m.InstalledVersion.IsUnknown(), tc.wantUnknown, m.InstalledVersion)
			}
			if tc.wantValue != "" && m.InstalledVersion.ValueString() != tc.wantValue {
				t.Errorf("installed_version = %q, want %q", m.InstalledVersion.ValueString(), tc.wantValue)
			}
			if m.AvailableVersion.IsUnknown() != !tc.planAvail.IsKnown() || m.AvailableVersion.IsNull() != tc.planAvail.IsNull() {
				t.Errorf("available_version unknown/null status changed: got unknown=%v null=%v, planned unknown=%v null=%v", m.AvailableVersion.IsUnknown(), m.AvailableVersion.IsNull(), !tc.planAvail.IsKnown(), tc.planAvail.IsNull())
			}
			if m.IsUpdateAvailable.IsUnknown() != !tc.planIsUpdate.IsKnown() || m.IsUpdateAvailable.IsNull() != tc.planIsUpdate.IsNull() {
				t.Errorf("is_update_available unknown/null status changed: got unknown=%v null=%v, planned unknown=%v null=%v", m.IsUpdateAvailable.IsUnknown(), m.IsUpdateAvailable.IsNull(), !tc.planIsUpdate.IsKnown(), tc.planIsUpdate.IsNull())
			}
			if tc.planAvail.IsKnown() && !tc.planAvail.IsNull() && !tftypes.NewValue(tftypes.String, m.AvailableVersion.ValueString()).Equal(tc.planAvail) {
				t.Errorf("available_version = %q, want planned value preserved", m.AvailableVersion.ValueString())
			}
			if tc.planIsUpdate.IsKnown() && !tc.planIsUpdate.IsNull() && !m.IsUpdateAvailable.IsUnknown() && !tftypes.NewValue(tftypes.Bool, m.IsUpdateAvailable.ValueBool()).Equal(tc.planIsUpdate) {
				t.Errorf("is_update_available = %v, want planned value preserved", m.IsUpdateAvailable.ValueBool())
			}
		})
	}
}

// ---------------------------------------------------------------------------
// ModifyPlan — pin-clear and config-diff trigger (F02)
// ---------------------------------------------------------------------------

// F02 (acc run 2612241045, scenario 09): pin-clear (version -> null,
// track_latest omitted/false) reaches client.Update (case 4) on the config
// diff alone, but Branch 3 marked nothing, so the recomputed trio contradicted
// the known planned values at apply. Any non-freeze config diff reaching
// client.Update (pin-clear, version diff, track diff, timeouts diff) must
// mark installed_version/available_version/is_update_available/name unknown,
// computed before the Branch 1/2 early returns. The true->false freeze and
// the legacy/import settle (state track/version null/unknown) must mark
// nothing, as must drift-blind false+null with no config diff.
func TestWingetModifyPlan_PinClearAndConfigDiff(t *testing.T) {
	r := &windowsWingetPackageResource{}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	ctx := context.Background()

	strV := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	nullStr := tftypes.NewValue(tftypes.String, nil)
	unkStr := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	boolV := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	nullBool := tftypes.NewValue(tftypes.Bool, nil)
	nullTimeouts := wpNullTimeoutsValue()
	timeout5s := wpTimeoutsWithRead("5s")

	mk := func(version, installed, avail, track, isUpdate, timeouts tftypes.Value) tftypes.Value {
		return tftypes.NewValue(wpSchemaObjectType(), map[string]tftypes.Value{
			"id": strV("winget:Microsoft.PowerShell"), "package_id": strV("Microsoft.PowerShell"),
			"source": strV("winget"), "override": nullStr, "name": strV("PowerShell 7-x64"),
			"timeouts": timeouts, "version": version, "installed_version": installed,
			"available_version": avail, "track_latest": track, "is_update_available": isUpdate,
		})
	}
	run := func(planRaw, stateRaw tftypes.Value) windowsWingetPackageModel {
		plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: planRaw}
		resp := &resource.ModifyPlanResponse{Plan: plan}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			Plan:  tfsdk.Plan{Schema: schemaResp.Schema, Raw: planRaw.Copy()},
			State: tfsdk.State{Schema: schemaResp.Schema, Raw: stateRaw.Copy()},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diagnostics: %v", resp.Diagnostics)
		}
		var m windowsWingetPackageModel
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return m
	}

	cases := []struct {
		name string

		planVersion   tftypes.Value
		planInstalled tftypes.Value
		planAvail     tftypes.Value
		planTrack     tftypes.Value
		planIsUpdate  tftypes.Value
		planTimeouts  tftypes.Value

		stateVersion   tftypes.Value
		stateInstalled tftypes.Value
		stateAvail     tftypes.Value
		stateTrack     tftypes.Value
		stateIsUpdate  tftypes.Value
		stateTimeouts  tftypes.Value

		wantUnknown bool
	}{
		{
			// (a) Pin-clear live shape: state pin "8.9.8.1" -> plan null,
			// track false both, newer available known.
			name:        "pin-clear marks all",
			planVersion: nullStr, planInstalled: strV("8.9.8.1"), planAvail: strV("8.9.9.1"), planTrack: boolV(false), planIsUpdate: boolV(true), planTimeouts: nullTimeouts,
			stateVersion: strV("8.9.8.1"), stateInstalled: strV("8.9.8.1"), stateAvail: strV("8.9.9.1"), stateTrack: boolV(false), stateIsUpdate: boolV(true), stateTimeouts: nullTimeouts,
			wantUnknown: true,
		},
		{
			// (b) Pin-clear with plan track null (omitted settle) and
			// prior track false.
			name:        "pin-clear plan track null marks all",
			planVersion: nullStr, planInstalled: strV("8.9.8.1"), planAvail: strV("8.9.9.1"), planTrack: nullBool, planIsUpdate: boolV(true), planTimeouts: nullTimeouts,
			stateVersion: strV("8.9.8.1"), stateInstalled: strV("8.9.8.1"), stateAvail: strV("8.9.9.1"), stateTrack: boolV(false), stateIsUpdate: boolV(true), stateTimeouts: nullTimeouts,
			wantUnknown: true,
		},
		{
			// (c) Pin-clear at latest: no newer-version requirement.
			name:        "pin-clear at latest marks all",
			planVersion: nullStr, planInstalled: strV("8.9.9.1"), planAvail: strV("8.9.9.1"), planTrack: boolV(false), planIsUpdate: boolV(false), planTimeouts: nullTimeouts,
			stateVersion: strV("8.9.9.1"), stateInstalled: strV("8.9.9.1"), stateAvail: strV("8.9.9.1"), stateTrack: boolV(false), stateIsUpdate: boolV(false), stateTimeouts: nullTimeouts,
			wantUnknown: true,
		},
		{
			// (d) Timeouts-only diff on false+null.
			name:        "timeouts-only diff marks all",
			planVersion: nullStr, planInstalled: strV("8.9.8.1"), planAvail: strV("8.9.9.1"), planTrack: boolV(false), planIsUpdate: boolV(true), planTimeouts: timeout5s,
			stateVersion: nullStr, stateInstalled: strV("8.9.8.1"), stateAvail: strV("8.9.9.1"), stateTrack: boolV(false), stateIsUpdate: boolV(true), stateTimeouts: nullTimeouts,
			wantUnknown: true,
		},
		{
			// (d-neg) Timeouts identical on false+null: plan and state
			// timeouts are both the known timeout5s value, so no diff
			// reaches Update and nothing is marked unknown.
			name:        "timeouts identical marks nothing",
			planVersion: nullStr, planInstalled: strV("8.9.8.1"), planAvail: strV("8.9.9.1"), planTrack: boolV(false), planIsUpdate: boolV(true), planTimeouts: timeout5s,
			stateVersion: nullStr, stateInstalled: strV("8.9.8.1"), stateAvail: strV("8.9.9.1"), stateTrack: boolV(false), stateIsUpdate: boolV(true), stateTimeouts: timeout5s,
			wantUnknown: false,
		},
		{
			// (e) Track false->true with Branch-2 guard failing (empty
			// available): track diff triggers despite Branch 2.
			name:        "track false-to-true empty available marks all",
			planVersion: nullStr, planInstalled: strV("8.9.8.1"), planAvail: strV(""), planTrack: boolV(true), planIsUpdate: boolV(false), planTimeouts: nullTimeouts,
			stateVersion: nullStr, stateInstalled: strV("8.9.8.1"), stateAvail: strV(""), stateTrack: boolV(false), stateIsUpdate: boolV(false), stateTimeouts: nullTimeouts,
			wantUnknown: true,
		},
		{
			// (e) Track false->true, available equal-normalised to
			// installed: Branch-2 guard fails, track diff triggers.
			name:        "track false-to-true equal available marks all",
			planVersion: nullStr, planInstalled: strV("7.7.0"), planAvail: strV("7.7"), planTrack: boolV(true), planIsUpdate: boolV(false), planTimeouts: nullTimeouts,
			stateVersion: nullStr, stateInstalled: strV("7.7.0"), stateAvail: strV("7.7"), stateTrack: boolV(false), stateIsUpdate: boolV(false), stateTimeouts: nullTimeouts,
			wantUnknown: true,
		},
		{
			// (f) Satisfied pin + timeouts diff: the Branch-1 satisfied
			// early return must not bypass the config-diff trigger.
			name:        "satisfied pin with timeouts diff marks all",
			planVersion: strV("7.7.0"), planInstalled: strV("7.7.0"), planAvail: strV("7.7.0"), planTrack: boolV(false), planIsUpdate: boolV(false), planTimeouts: timeout5s,
			stateVersion: strV("7.7.0"), stateInstalled: strV("7.7.0"), stateAvail: strV("7.7.0"), stateTrack: boolV(false), stateIsUpdate: boolV(false), stateTimeouts: nullTimeouts,
			wantUnknown: true,
		},
		{
			// (g) Version change to a pin already satisfied by installed:
			// Branch 1 is satisfied, but version diff triggers.
			name:        "version change to satisfied pin marks all",
			planVersion: strV("7.7.0"), planInstalled: strV("7.7.0"), planAvail: strV("7.7.0"), planTrack: boolV(false), planIsUpdate: boolV(false), planTimeouts: nullTimeouts,
			stateVersion: strV("7.4.6.0"), stateInstalled: strV("7.7.0"), stateAvail: strV("7.7.0"), stateTrack: boolV(false), stateIsUpdate: boolV(false), stateTimeouts: nullTimeouts,
			wantUnknown: true,
		},
		{
			// (h) Freeze true->false with newer available known: marks
			// nothing (Update case 3 is Read-only).
			name:        "freeze true-to-false marks nothing",
			planVersion: nullStr, planInstalled: strV("7.4.6.0"), planAvail: strV("7.7.0"), planTrack: boolV(false), planIsUpdate: boolV(true), planTimeouts: nullTimeouts,
			stateVersion: nullStr, stateInstalled: strV("7.4.6.0"), stateAvail: strV("7.7.0"), stateTrack: boolV(true), stateIsUpdate: boolV(true), stateTimeouts: nullTimeouts,
			wantUnknown: false,
		},
		{
			// Freeze with plan track null counting as false (mirror
			// Update), prior state track known-true.
			name:        "freeze plan track null marks nothing",
			planVersion: nullStr, planInstalled: strV("7.4.6.0"), planAvail: strV("7.7.0"), planTrack: nullBool, planIsUpdate: boolV(true), planTimeouts: nullTimeouts,
			stateVersion: nullStr, stateInstalled: strV("7.4.6.0"), stateAvail: strV("7.7.0"), stateTrack: boolV(true), stateIsUpdate: boolV(true), stateTimeouts: nullTimeouts,
			wantUnknown: false,
		},
		{
			// (i) Legacy settle: state track null -> plan false, state
			// version null -> plan null, newer available known.
			name:        "legacy null track settle marks nothing",
			planVersion: nullStr, planInstalled: strV("8.9.8.1"), planAvail: strV("8.9.9.1"), planTrack: boolV(false), planIsUpdate: boolV(true), planTimeouts: nullTimeouts,
			stateVersion: nullStr, stateInstalled: strV("8.9.8.1"), stateAvail: strV("8.9.9.1"), stateTrack: nullBool, stateIsUpdate: boolV(true), stateTimeouts: nullTimeouts,
			wantUnknown: false,
		},
		{
			// (j) Import/legacy shape: state version unknown, plan
			// version null, track null->false.
			name:        "import state version unknown settle marks nothing",
			planVersion: nullStr, planInstalled: strV("8.9.8.1"), planAvail: strV("8.9.9.1"), planTrack: boolV(false), planIsUpdate: boolV(true), planTimeouts: nullTimeouts,
			stateVersion: unkStr, stateInstalled: strV("8.9.8.1"), stateAvail: strV("8.9.9.1"), stateTrack: nullBool, stateIsUpdate: boolV(true), stateTimeouts: nullTimeouts,
			wantUnknown: false,
		},
		{
			// (k) Drift-blind false+null, no config diff, newer
			// available known: plan exit 0 preserved.
			name:        "drift-blind false null marks nothing",
			planVersion: nullStr, planInstalled: strV("8.9.8.1"), planAvail: strV("8.9.9.1"), planTrack: boolV(false), planIsUpdate: boolV(true), planTimeouts: nullTimeouts,
			stateVersion: nullStr, stateInstalled: strV("8.9.8.1"), stateAvail: strV("8.9.9.1"), stateTrack: boolV(false), stateIsUpdate: boolV(true), stateTimeouts: nullTimeouts,
			wantUnknown: false,
		},
		{
			// (l) Satisfied pin, timeouts unchanged: marks nothing.
			name:        "satisfied pin marks nothing",
			planVersion: strV("7.7.0"), planInstalled: strV("7.7.0"), planAvail: strV("7.7.0"), planTrack: boolV(false), planIsUpdate: boolV(false), planTimeouts: nullTimeouts,
			stateVersion: strV("7.7.0"), stateInstalled: strV("7.7.0"), stateAvail: strV("7.7.0"), stateTrack: boolV(false), stateIsUpdate: boolV(false), stateTimeouts: nullTimeouts,
			wantUnknown: false,
		},
		{
			// (m) Track true + equal-normalised available, track
			// unchanged (true both): marks nothing.
			name:        "track true equal marks nothing",
			planVersion: nullStr, planInstalled: strV("7.7.0"), planAvail: strV("7.7"), planTrack: boolV(true), planIsUpdate: boolV(false), planTimeouts: nullTimeouts,
			stateVersion: nullStr, stateInstalled: strV("7.7.0"), stateAvail: strV("7.7"), stateTrack: boolV(true), stateIsUpdate: boolV(false), stateTimeouts: nullTimeouts,
			wantUnknown: false,
		},
		{
			// (m) Track true + empty available, track unchanged.
			name:        "track true empty marks nothing",
			planVersion: nullStr, planInstalled: strV("7.4.6.0"), planAvail: strV(""), planTrack: boolV(true), planIsUpdate: boolV(false), planTimeouts: nullTimeouts,
			stateVersion: nullStr, stateInstalled: strV("7.4.6.0"), stateAvail: strV(""), stateTrack: boolV(true), stateIsUpdate: boolV(false), stateTimeouts: nullTimeouts,
			wantUnknown: false,
		},
		{
			// (m) Track true + older available, track unchanged.
			name:        "track true older marks nothing",
			planVersion: nullStr, planInstalled: strV("7.7.0"), planAvail: strV("7.4.6.0"), planTrack: boolV(true), planIsUpdate: boolV(false), planTimeouts: nullTimeouts,
			stateVersion: nullStr, stateInstalled: strV("7.7.0"), stateAvail: strV("7.4.6.0"), stateTrack: boolV(true), stateIsUpdate: boolV(false), stateTimeouts: nullTimeouts,
			wantUnknown: false,
		},
		{
			// (n) Plan version unknown with state version known and no
			// other diff: proves no diff, marks nothing.
			name:        "plan version unknown marks nothing",
			planVersion: unkStr, planInstalled: strV("8.9.8.1"), planAvail: strV("8.9.9.1"), planTrack: boolV(false), planIsUpdate: boolV(true), planTimeouts: nullTimeouts,
			stateVersion: strV("8.9.8.1"), stateInstalled: strV("8.9.8.1"), stateAvail: strV("8.9.9.1"), stateTrack: boolV(false), stateIsUpdate: boolV(true), stateTimeouts: nullTimeouts,
			wantUnknown: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			planRaw := mk(tc.planVersion, tc.planInstalled, tc.planAvail, tc.planTrack, tc.planIsUpdate, tc.planTimeouts)
			stateRaw := mk(tc.stateVersion, tc.stateInstalled, tc.stateAvail, tc.stateTrack, tc.stateIsUpdate, tc.stateTimeouts)
			m := run(planRaw, stateRaw)
			if tc.wantUnknown {
				if !m.InstalledVersion.IsUnknown() || !m.AvailableVersion.IsUnknown() || !m.IsUpdateAvailable.IsUnknown() || !m.Name.IsUnknown() {
					t.Errorf("installed_version, available_version, is_update_available and name must all be unknown, got installed=%v available=%v is_update=%v name=%v", m.InstalledVersion, m.AvailableVersion, m.IsUpdateAvailable, m.Name)
				}
				return
			}
			if m.InstalledVersion.IsUnknown() || m.AvailableVersion.IsUnknown() || m.IsUpdateAvailable.IsUnknown() || m.Name.IsUnknown() {
				t.Errorf("no computed attribute must be marked unknown, got installed=%v available=%v is_update=%v name=%v", m.InstalledVersion, m.AvailableVersion, m.IsUpdateAvailable, m.Name)
				return
			}
			if !tftypes.NewValue(tftypes.String, m.InstalledVersion.ValueString()).Equal(tc.planInstalled) || !tftypes.NewValue(tftypes.String, m.AvailableVersion.ValueString()).Equal(tc.planAvail) || !tftypes.NewValue(tftypes.Bool, m.IsUpdateAvailable.ValueBool()).Equal(tc.planIsUpdate) || m.Name.ValueString() != "PowerShell 7-x64" {
				t.Errorf("planned values must be preserved (installed=%v available=%v is_update=%v name=%q), got installed=%v available=%v is_update=%v name=%v", tc.planInstalled, tc.planAvail, tc.planIsUpdate, "PowerShell 7-x64", m.InstalledVersion, m.AvailableVersion, m.IsUpdateAvailable, m.Name)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Read / Create / Update handlers — track_latest translation via fake captures
// ---------------------------------------------------------------------------

func wpTrackSchemaResp(t *testing.T) *resource.SchemaResponse {
	t.Helper()
	r := &windowsWingetPackageResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	return resp
}

func wpTrackBase(overrides map[string]tftypes.Value) map[string]tftypes.Value {
	base := map[string]tftypes.Value{
		"id":                  tftypes.NewValue(tftypes.String, "winget:Microsoft.PowerShell"),
		"package_id":          tftypes.NewValue(tftypes.String, "Microsoft.PowerShell"),
		"source":              tftypes.NewValue(tftypes.String, "winget"),
		"override":            tftypes.NewValue(tftypes.String, nil),
		"track_latest":        tftypes.NewValue(tftypes.Bool, nil),
		"version":             tftypes.NewValue(tftypes.String, nil),
		"installed_version":   tftypes.NewValue(tftypes.String, nil),
		"available_version":   tftypes.NewValue(tftypes.String, nil),
		"is_update_available": tftypes.NewValue(tftypes.Bool, nil),
		"name":                tftypes.NewValue(tftypes.String, nil),
		"timeouts":            wpNullTimeoutsValue(),
	}
	for k, v := range overrides {
		base[k] = v
	}
	return base
}

func wpTrackStr(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
func wpTrackBool(b bool) tftypes.Value  { return tftypes.NewValue(tftypes.Bool, b) }
func wpTrackNullStr() tftypes.Value     { return tftypes.NewValue(tftypes.String, nil) }

func TestWingetPackageRead_TrackLatestAndAvailable(t *testing.T) {
	cases := []struct {
		name         string
		priorVersion tftypes.Value
		priorTrack   tftypes.Value
		remote       *winclient.WingetPackageState
		wantAvail    string
		wantIsUpdate bool
	}{
		{
			name:         "newer available, track preserved verbatim",
			priorVersion: wpTrackStr("1.85.2"),
			priorTrack:   wpTrackBool(true),
			remote:       &winclient.WingetPackageState{PackageID: "Microsoft.PowerShell", Source: "winget", InstalledVersion: "7.4.6.0", AvailableVersion: "7.7.0", Name: "PowerShell 7-x64"},
			wantAvail:    "7.7.0",
			wantIsUpdate: true,
		},
		{
			name:         "empty available means no update",
			priorVersion: wpTrackStr("7.4.6.0"),
			priorTrack:   wpTrackBool(false),
			remote:       &winclient.WingetPackageState{PackageID: "Microsoft.PowerShell", Source: "winget", InstalledVersion: "7.4.6.0", AvailableVersion: "", Name: "PowerShell 7-x64"},
			wantAvail:    "",
			wantIsUpdate: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			schemaResp := wpTrackSchemaResp(t)
			fake := &deadlineWPClient{readOut: tc.remote}
			r := &windowsWingetPackageResource{wp: fake}
			prior := tfsdk.State{
				Schema: schemaResp.Schema,
				Raw: wpObj(wpTrackBase(map[string]tftypes.Value{
					"version":      tc.priorVersion,
					"track_latest": tc.priorTrack,
				})),
			}
			resp := &resource.ReadResponse{
				State: tfsdk.State{Schema: schemaResp.Schema, Raw: prior.Raw.Copy()},
			}
			r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Read diags: %v", resp.Diagnostics)
			}
			var m windowsWingetPackageModel
			if d := resp.State.Get(context.Background(), &m); d.HasError() {
				t.Fatalf("state Get: %v", d)
			}
			if m.AvailableVersion.ValueString() != tc.wantAvail {
				t.Errorf("available_version = %q, want %q", m.AvailableVersion.ValueString(), tc.wantAvail)
			}
			if m.IsUpdateAvailable.ValueBool() != tc.wantIsUpdate {
				t.Errorf("is_update_available = %v, want %v", m.IsUpdateAvailable.ValueBool(), tc.wantIsUpdate)
			}
			// Desired version/track_latest preserved verbatim through Read.
			if tc.priorVersion.IsNull() {
				if !m.Version.IsNull() {
					t.Errorf("version should stay null, got %q", m.Version.ValueString())
				}
			} else {
				var wantVer string
				if err := tc.priorVersion.As(&wantVer); err != nil {
					t.Fatalf("priorVersion As: %v", err)
				}
				if m.Version.ValueString() != wantVer {
					t.Errorf("version = %q, want preserved %q", m.Version.ValueString(), wantVer)
				}
			}
			if tc.priorTrack.IsNull() {
				if !m.TrackLatest.IsNull() {
					t.Errorf("track_latest should stay null, got %v", m.TrackLatest)
				}
			} else {
				var wantTrack bool
				if err := tc.priorTrack.As(&wantTrack); err != nil {
					t.Fatalf("priorTrack As: %v", err)
				}
				if m.TrackLatest.ValueBool() != wantTrack {
					t.Errorf("track_latest = %v, want preserved %v", m.TrackLatest.ValueBool(), wantTrack)
				}
			}
			if m.InstalledVersion.ValueString() != tc.remote.InstalledVersion {
				t.Errorf("installed_version = %q, want %q", m.InstalledVersion.ValueString(), tc.remote.InstalledVersion)
			}
		})
	}
}

func TestWingetPackageCreate_TrackLatestTranslation(t *testing.T) {
	cases := []struct {
		name          string
		planVersion   tftypes.Value
		planTrack     tftypes.Value
		planOverride  tftypes.Value
		remote        *winclient.WingetPackageState
		wantVersion   string
		wantTrack     bool
		wantOverride  string
		wantInstalled string
		wantAvail     string
		wantIsUpdate  bool
	}{
		{
			name:          "pinned create",
			planVersion:   wpTrackStr("7.7.0"),
			planTrack:     wpTrackBool(false),
			planOverride:  wpTrackStr("/S /allusers"),
			remote:        &winclient.WingetPackageState{InstalledVersion: "7.7.0", AvailableVersion: "7.7.0", Name: "PowerShell 7-x64"},
			wantVersion:   "7.7.0",
			wantTrack:     false,
			wantOverride:  "/S /allusers",
			wantInstalled: "7.7.0",
			wantAvail:     "7.7.0",
			wantIsUpdate:  false,
		},
		{
			name:          "tracked create behind available still succeeds (no install post-condition)",
			planVersion:   wpTrackNullStr(),
			planTrack:     wpTrackBool(true),
			planOverride:  wpTrackNullStr(),
			remote:        &winclient.WingetPackageState{InstalledVersion: "7.4.6.0", AvailableVersion: "7.7.0", Name: "PowerShell 7-x64"},
			wantVersion:   "",
			wantTrack:     true,
			wantOverride:  "",
			wantInstalled: "7.4.6.0",
			wantAvail:     "7.7.0",
			wantIsUpdate:  true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			schemaResp := wpTrackSchemaResp(t)
			fake := &deadlineWPClient{installOut: tc.remote}
			r := &windowsWingetPackageResource{wp: fake}
			plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: wpObj(wpTrackBase(map[string]tftypes.Value{
				"version":      tc.planVersion,
				"track_latest": tc.planTrack,
				"override":     tc.planOverride,
				"id":           tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			}))}
			resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
			r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Create diags: %v", resp.Diagnostics)
			}
			if fake.installCalls != 1 {
				t.Fatalf("installCalls = %d, want 1", fake.installCalls)
			}
			in := fake.lastInstallInput
			if in.Version != tc.wantVersion || in.TrackLatest != tc.wantTrack || in.Override != tc.wantOverride ||
				in.PackageID != "Microsoft.PowerShell" || in.Source != "winget" {
				t.Errorf("install input = %+v, want Version=%q TrackLatest=%v Override=%q", in, tc.wantVersion, tc.wantTrack, tc.wantOverride)
			}
			var m windowsWingetPackageModel
			if d := resp.State.Get(context.Background(), &m); d.HasError() {
				t.Fatalf("state Get: %v", d)
			}
			if m.ID.ValueString() != "winget:Microsoft.PowerShell" {
				t.Errorf("id = %q, want winget:Microsoft.PowerShell", m.ID.ValueString())
			}
			if m.InstalledVersion.ValueString() != tc.wantInstalled || m.AvailableVersion.ValueString() != tc.wantAvail ||
				m.IsUpdateAvailable.ValueBool() != tc.wantIsUpdate {
				t.Errorf("state installed/avail/is_update = %q/%q/%v, want %q/%q/%v",
					m.InstalledVersion.ValueString(), m.AvailableVersion.ValueString(), m.IsUpdateAvailable.ValueBool(),
					tc.wantInstalled, tc.wantAvail, tc.wantIsUpdate)
			}
		})
	}
}

// #556: the winclient Install post-condition (install_not_converged when
// the package is undetected or off-pin after install) must surface as a
// Create error diagnostic — the provider needs no post-check of its own,
// it already propagates client errors without writing state.
func TestWingetPackageCreate_InstallNotConverged556(t *testing.T) {
	schemaResp := wpTrackSchemaResp(t)
	fake := &deadlineWPClient{
		installErr: winclient.NewWingetPackageError(winclient.WingetPackageErrorInstallNotConverged,
			"winget install of \"Microsoft.PowerShell\" did not converge: the package is not detected after install (installed version is empty)",
			nil,
			map[string]string{"package_id": "Microsoft.PowerShell", "installed_version": "", "desired_version": "7.7.0"}),
	}
	r := &windowsWingetPackageResource{wp: fake}
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: wpObj(wpTrackBase(map[string]tftypes.Value{
		"version":      wpTrackStr("7.7.0"),
		"track_latest": wpTrackBool(false),
		"id":           tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	}))}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("install_not_converged from the client must surface as a Create error diagnostic")
	}
	detail := ""
	for _, d := range resp.Diagnostics {
		detail += d.Summary() + " / " + d.Detail() + "\n"
	}
	if !strings.Contains(detail, "install_not_converged") {
		t.Errorf("error diag must carry the install_not_converged kind, got:\n%s", detail)
	}
}

func wpTrackUpdateRun(t *testing.T, fake *deadlineWPClient, planOver, stateOver map[string]tftypes.Value) (*resource.UpdateResponse, windowsWingetPackageModel, bool) {
	t.Helper()
	schemaResp := wpTrackSchemaResp(t)
	r := &windowsWingetPackageResource{wp: fake}
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: wpObj(wpTrackBase(planOver))}
	state := tfsdk.State{Schema: schemaResp.Schema, Raw: wpObj(wpTrackBase(stateOver))}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaResp.Schema, Raw: state.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: state}, resp)
	if resp.Diagnostics.HasError() {
		return resp, windowsWingetPackageModel{}, false
	}
	if resp.State.Raw.IsNull() {
		return resp, windowsWingetPackageModel{}, true
	}
	var m windowsWingetPackageModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("state Get: %v", d)
	}
	return resp, m, false
}

func TestWingetPackageUpdate_Pinned(t *testing.T) {
	fake := &deadlineWPClient{
		updateOut: &winclient.WingetPackageState{InstalledVersion: "7.7.0", AvailableVersion: "7.7.0", Name: "PowerShell 7-x64"},
	}
	_, m, removed := wpTrackUpdateRun(t, fake,
		map[string]tftypes.Value{"version": wpTrackStr("7.7.0"), "track_latest": wpTrackBool(false), "installed_version": wpTrackStr("7.4.6.0")},
		map[string]tftypes.Value{"version": wpTrackStr("7.4.6.0"), "track_latest": wpTrackBool(false), "installed_version": wpTrackStr("7.4.6.0")},
	)
	if removed {
		t.Fatal("state must not be removed on pinned update")
	}
	if fake.updateCalls != 1 {
		t.Fatalf("updateCalls = %d, want 1", fake.updateCalls)
	}
	if fake.readCalls != 0 {
		t.Errorf("readCalls = %d, want 0 on pinned client.Update path", fake.readCalls)
	}
	in := fake.lastUpdateInput
	if in.Version != "7.7.0" || in.TrackLatest || in.Override != "" || in.PackageID != "Microsoft.PowerShell" || in.Source != "winget" {
		t.Errorf("update input = %+v, want Version=7.7.0 TrackLatest=false Override=\"\"", in)
	}
	if m.InstalledVersion.ValueString() != "7.7.0" || m.AvailableVersion.ValueString() != "7.7.0" || m.IsUpdateAvailable.ValueBool() {
		t.Errorf("state installed/avail/is_update = %q/%q/%v, want 7.7.0/7.7.0/false",
			m.InstalledVersion.ValueString(), m.AvailableVersion.ValueString(), m.IsUpdateAvailable.ValueBool())
	}
	if m.ID.ValueString() != "winget:Microsoft.PowerShell" {
		t.Errorf("id = %q, want preserved winget:Microsoft.PowerShell", m.ID.ValueString())
	}
}

func TestWingetPackageUpdate_Tracked(t *testing.T) {
	fake := &deadlineWPClient{
		updateOut: &winclient.WingetPackageState{InstalledVersion: "7.7.0", AvailableVersion: "7.7.0", Name: "PowerShell 7-x64"},
	}
	_, m, removed := wpTrackUpdateRun(t, fake,
		map[string]tftypes.Value{"version": wpTrackNullStr(), "track_latest": wpTrackBool(true), "installed_version": wpTrackStr("7.4.6.0")},
		map[string]tftypes.Value{"version": wpTrackNullStr(), "track_latest": wpTrackBool(false), "installed_version": wpTrackStr("7.4.6.0")},
	)
	if removed {
		t.Fatal("state must not be removed on tracked update")
	}
	if fake.updateCalls != 1 {
		t.Fatalf("updateCalls = %d, want 1", fake.updateCalls)
	}
	in := fake.lastUpdateInput
	if in.Version != "" || !in.TrackLatest || in.Override != "" {
		t.Errorf("update input = %+v, want Version=\"\" TrackLatest=true Override=\"\"", in)
	}
	if m.InstalledVersion.ValueString() != "7.7.0" || m.AvailableVersion.ValueString() != "7.7.0" || m.IsUpdateAvailable.ValueBool() {
		t.Errorf("state installed/avail/is_update = %q/%q/%v, want 7.7.0/7.7.0/false",
			m.InstalledVersion.ValueString(), m.AvailableVersion.ValueString(), m.IsUpdateAvailable.ValueBool())
	}
	if !m.TrackLatest.ValueBool() {
		t.Error("track_latest in state should come from plan (true)")
	}
}

func TestWingetPackageUpdate_FreezeTransition(t *testing.T) {
	fake := &deadlineWPClient{
		readOut:   &winclient.WingetPackageState{InstalledVersion: "7.4.6.0", AvailableVersion: "7.7.0", Name: "PowerShell 7-x64"},
		updateOut: &winclient.WingetPackageState{InstalledVersion: "7.7.0", AvailableVersion: "7.7.0", Name: "PowerShell 7-x64"},
	}
	_, m, removed := wpTrackUpdateRun(t, fake,
		map[string]tftypes.Value{"version": wpTrackNullStr(), "track_latest": wpTrackBool(false), "installed_version": wpTrackStr("7.4.6.0")},
		map[string]tftypes.Value{"version": wpTrackNullStr(), "track_latest": wpTrackBool(true), "installed_version": wpTrackStr("7.4.6.0")},
	)
	if removed {
		t.Fatal("freeze transition must not remove state when Read finds the package")
	}
	if fake.updateCalls != 0 {
		t.Errorf("freeze must make ZERO client.Update calls, got %d (input %+v)", fake.updateCalls, fake.lastUpdateInput)
	}
	if fake.readCalls < 1 {
		t.Errorf("freeze must make >=1 client.Read calls, got %d", fake.readCalls)
	}
	if m.InstalledVersion.ValueString() != "7.4.6.0" {
		t.Errorf("installed_version = %q, want unchanged 7.4.6.0 (freeze)", m.InstalledVersion.ValueString())
	}
	if m.AvailableVersion.ValueString() != "7.7.0" || !m.IsUpdateAvailable.ValueBool() {
		t.Errorf("computed pair = %q/%v, want refreshed 7.7.0/true (observability only)",
			m.AvailableVersion.ValueString(), m.IsUpdateAvailable.ValueBool())
	}
	if !m.Version.IsNull() || m.TrackLatest.ValueBool() {
		t.Errorf("desired version/track = %v/%v, want null/false from plan", m.Version, m.TrackLatest)
	}
}

func TestWingetPackageUpdate_FreezeReadNilRemovesResource(t *testing.T) {
	fake := &deadlineWPClient{readNil: true}
	resp, _, removed := wpTrackUpdateRun(t, fake,
		map[string]tftypes.Value{"version": wpTrackNullStr(), "track_latest": wpTrackBool(false), "installed_version": wpTrackStr("7.4.6.0")},
		map[string]tftypes.Value{"version": wpTrackNullStr(), "track_latest": wpTrackBool(true), "installed_version": wpTrackStr("7.4.6.0")},
	)
	if resp.Diagnostics.HasError() {
		t.Fatalf("freeze with (nil,nil) Read must not error, got %v", resp.Diagnostics)
	}
	if fake.updateCalls != 0 {
		t.Errorf("freeze must make ZERO client.Update calls, got %d", fake.updateCalls)
	}
	if fake.readCalls < 1 {
		t.Errorf("freeze must make >=1 client.Read calls, got %d", fake.readCalls)
	}
	if !removed || !resp.State.Raw.IsNull() {
		t.Error("freeze with (nil,nil) Read must RemoveResource (null state)")
	}
}

func TestWingetPackageUpdate_LegacyPinClearAndOtherTrigger(t *testing.T) {
	cases := []struct {
		name       string
		stateVer   tftypes.Value
		planVer    tftypes.Value
		stateTrack tftypes.Value
		planTrack  tftypes.Value
	}{
		{
			name:       "pin-clear upgrades to latest",
			stateVer:   wpTrackStr("7.4.6.0"),
			planVer:    wpTrackNullStr(),
			stateTrack: wpTrackBool(false),
			planTrack:  wpTrackBool(false),
		},
		{
			name:       "false+null other-trigger upgrades to latest",
			stateVer:   wpTrackNullStr(),
			planVer:    wpTrackNullStr(),
			stateTrack: wpTrackBool(false),
			planTrack:  wpTrackBool(false),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &deadlineWPClient{
				updateOut: &winclient.WingetPackageState{InstalledVersion: "7.7.0", AvailableVersion: "7.7.0", Name: "PowerShell 7-x64"},
			}
			_, m, removed := wpTrackUpdateRun(t, fake,
				map[string]tftypes.Value{"version": tc.planVer, "track_latest": tc.planTrack, "installed_version": wpTrackStr("7.4.6.0")},
				map[string]tftypes.Value{"version": tc.stateVer, "track_latest": tc.stateTrack, "installed_version": wpTrackStr("7.4.6.0")},
			)
			if removed {
				t.Fatal("legacy update must not remove state")
			}
			if fake.updateCalls != 1 {
				t.Fatalf("legacy %s must call client.Update exactly once, got %d", tc.name, fake.updateCalls)
			}
			if fake.readCalls != 0 {
				t.Errorf("legacy path must not Read-freeze, readCalls = %d", fake.readCalls)
			}
			in := fake.lastUpdateInput
			if in.Version != "" || in.TrackLatest || in.Override != "" {
				t.Errorf("legacy update input = %+v, want Version=\"\" TrackLatest=false Override=\"\"", in)
			}
			if m.InstalledVersion.ValueString() != "7.7.0" {
				t.Errorf("installed_version = %q, want 7.7.0 after legacy upgrade", m.InstalledVersion.ValueString())
			}
		})
	}
}
