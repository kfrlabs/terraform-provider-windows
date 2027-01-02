// Package provider — unit tests for windows_powershell_module data source.
//
// These tests exercise the data source Metadata, Schema, validators,
// Configure and Read handlers without SSH. The fakePowershellModuleClient
// defined in the resource test file (resource_windows_powershell_module_test.go,
// same package) is reused — it is the twin resource's client interface, which
// the data source deliberately reuses unchanged (no new winclient file).
//
// Edge cases covered:
//
//	Metadata / Constructor / Schema — 7 attributes (id/name/version/
//	                                    repository/installed_version/
//	                                    description/timeouts), name Required,
//	                                    version+repository Optional+Computed,
//	                                    installed_version/description/id
//	                                    Computed-only, no allow_prerelease
//	Validators                       — name/version/repository regex+length
//	                                   (the version regex is digit-start,
//	                                   aligned with the twin resource and
//	                                   the winclient validation)
//	Configure                        — nil (no-op) / wrong type / valid
//	Read happy                       — canonical host name wins for both id
//	                                   and name (trimmed), version echoes the
//	                                   pin when set else installed_version,
//	                                   repository is config-echoed (PSGallery
//	                                   default, observed value ignored),
//	                                   description propagated (incl. empty)
//	Read not_found                   — (nil,nil), empty/blank host name, and
//	                                   typed/wrapped/sentinel not_found all
//	                                   surface "Data source not found: ...
//	                                   (not_found)" naming AllUsers scope and
//	                                   the pin when set; never silent state
//	Read other errors                — module_missing/timeout/unknown/
//	                                   invalid_parameter and plain errors
//	                                   propagate via addPowershellModuleDiag
//	Read guards                      — nil client, undecodable config, and
//	                                   timeouts.read deadline bounding
//	                                   (default + custom)
//
// No Create/Update/Delete tests: a data source has none. psmUnitJoinedDiags
// and fakePowershellModuleClient are shared with the resource tests.
package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	schemavalidator "github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// -----------------------------------------------------------------------------
// Schema-shaped helpers (built from the live data source schema type)
// -----------------------------------------------------------------------------

func psmDSUnitSchema(t *testing.T) datasourceschema.Schema {
	t.Helper()
	d := &windowsPowershellModuleDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema diags: %v", resp.Diagnostics)
	}
	return resp.Schema
}

func psmDSUnitObjType(t *testing.T) tftypes.Object {
	t.Helper()
	typ := psmDSUnitSchema(t).Type().TerraformType(context.Background())
	objTyp, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("schema terraform type = %T, want tftypes.Object", typ)
	}
	return objTyp
}

func psmDSUnitObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objTyp := psmDSUnitObjType(t)
	vals := make(map[string]tftypes.Value, len(objTyp.AttributeTypes))
	for name, typ := range objTyp.AttributeTypes {
		vals[name] = tftypes.NewValue(typ, nil)
	}
	for k, v := range overrides {
		if _, ok := objTyp.AttributeTypes[k]; !ok {
			t.Fatalf("unknown attribute %q in overrides", k)
		}
		vals[k] = v
	}
	return tftypes.NewValue(objTyp, vals)
}

func psmDSUnitConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{Schema: psmDSUnitSchema(t), Raw: psmDSUnitObj(t, overrides)}
}

func psmDSUnitStr(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }

func psmDSUnitTimeoutsNull(t *testing.T) tftypes.Value {
	t.Helper()
	objTyp := psmDSUnitObjType(t)
	return tftypes.NewValue(objTyp.AttributeTypes["timeouts"], nil)
}

// psmDSUnitTimeouts builds a timeouts {} value carrying one operation duration.
func psmDSUnitTimeouts(t *testing.T, op, d string) tftypes.Value {
	t.Helper()
	objTyp := psmDSUnitObjType(t)
	toTyp, ok := objTyp.AttributeTypes["timeouts"].(tftypes.Object)
	if !ok {
		t.Fatalf("timeouts type = %T, want tftypes.Object", objTyp.AttributeTypes["timeouts"])
	}
	vals := make(map[string]tftypes.Value, len(toTyp.AttributeTypes))
	for name, typ := range toTyp.AttributeTypes {
		vals[name] = tftypes.NewValue(typ, nil)
	}
	if _, ok := vals[op]; !ok {
		t.Fatalf("timeouts attributes %v missing %q", vals, op)
	}
	vals[op] = tftypes.NewValue(tftypes.String, d)
	return tftypes.NewValue(toTyp, vals)
}

// psmDSUnitRead runs Read against cfg and returns the response.
func psmDSUnitRead(d *windowsPowershellModuleDataSource, cfg tfsdk.Config) *datasource.ReadResponse {
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	return resp
}

func psmDSUnitModel(t *testing.T, resp *datasource.ReadResponse) windowsPowershellModuleDataSourceModel {
	t.Helper()
	var m windowsPowershellModuleDataSourceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	return m
}

// -----------------------------------------------------------------------------
// Metadata, constructor, schema, interfaces
// -----------------------------------------------------------------------------

func TestPowershellModuleDataSource_Metadata(t *testing.T) {
	d := &windowsPowershellModuleDataSource{}
	resp := &datasource.MetadataResponse{}
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_powershell_module" {
		t.Errorf("TypeName = %q, want windows_powershell_module", resp.TypeName)
	}
}

func TestPowershellModuleDataSource_Constructor(t *testing.T) {
	got := NewWindowsPowershellModuleDataSource()
	if got == nil {
		t.Fatal("constructor must not return nil")
	}
	d, ok := got.(*windowsPowershellModuleDataSource)
	if !ok {
		t.Fatalf("constructor type = %T", got)
	}
	resp := &datasource.MetadataResponse{}
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_powershell_module" {
		t.Errorf("TypeName = %q", resp.TypeName)
	}
}

func TestPowershellModuleDataSource_InterfaceAssertions(t *testing.T) {
	var _ datasource.DataSource = (*windowsPowershellModuleDataSource)(nil)
	var _ datasource.DataSourceWithConfigure = (*windowsPowershellModuleDataSource)(nil)
}

func TestPowershellModuleDataSource_Schema_AllAttributes(t *testing.T) {
	s := psmDSUnitSchema(t)
	for _, k := range []string{
		"id", "name", "version", "repository",
		"installed_version", "description", "timeouts",
	} {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != 7 {
		t.Errorf("expected 7 attributes, got %d", len(s.Attributes))
	}
	// allow_prerelease is install-time only on the twin resource and is
	// deliberately not observable, so it must not exist on the data source.
	if _, ok := s.Attributes["allow_prerelease"]; ok {
		t.Error("data source schema must not carry allow_prerelease (not observable)")
	}
	if s.MarkdownDescription == "" {
		t.Error("MarkdownDescription should be non-empty")
	}
}

func TestPowershellModuleDataSource_Schema_AttributeShapes(t *testing.T) {
	s := psmDSUnitSchema(t)

	strAttr := func(name string) datasourceschema.StringAttribute {
		t.Helper()
		a, ok := s.Attributes[name].(datasourceschema.StringAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T", name, s.Attributes[name])
		}
		return a
	}

	if a := strAttr("id"); !a.Computed || a.Required || a.Optional {
		t.Error("id must be computed only")
	}
	if a := strAttr("name"); !a.Required || a.Computed || a.Optional {
		t.Error("name must be required only")
	}
	if a := strAttr("version"); !a.Optional || !a.Computed || a.Required {
		t.Error("version must be Optional+Computed (filter input echoing the pin or the observed version)")
	}
	if a := strAttr("repository"); !a.Optional || !a.Computed || a.Required {
		t.Error("repository must be Optional+Computed (config echo, PSGallery default)")
	}
	if a := strAttr("installed_version"); !a.Computed || a.Optional || a.Required {
		t.Error("installed_version must be computed only")
	}
	if a := strAttr("description"); !a.Computed || a.Optional || a.Required {
		t.Error("description must be computed only")
	}
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Error("timeouts attribute must be present")
	}
}

// -----------------------------------------------------------------------------
// Validators
// -----------------------------------------------------------------------------

func psmDSUnitAttrValid(t *testing.T, attrName string, val types.String) bool {
	t.Helper()
	s := psmDSUnitSchema(t)
	a, ok := s.Attributes[attrName].(datasourceschema.StringAttribute)
	if !ok {
		t.Fatalf("%s attr type = %T", attrName, s.Attributes[attrName])
	}
	if len(a.Validators) == 0 {
		t.Fatalf("%s must carry validators", attrName)
	}
	resp := &schemavalidator.StringResponse{}
	for _, v := range a.Validators {
		v.ValidateString(context.Background(), schemavalidator.StringRequest{
			Path: path.Root(attrName), ConfigValue: val,
		}, resp)
	}
	return !resp.Diagnostics.HasError()
}

func TestPowershellModuleDataSourceValidators_Name(t *testing.T) {
	for _, okVal := range []string{"Pester", "A", "My.Module-1_2", strings.Repeat("a", 256)} {
		if !psmDSUnitAttrValid(t, "name", types.StringValue(okVal)) {
			t.Errorf("name %q must be valid", okVal)
		}
	}
	for _, bad := range []string{
		"", "-Pester", ".Pester", "Pes ter", "Pes*ter", "Pes$ter", "Pes'ter",
		"Pes;ter", "Pes/ter", `Pes\ter`, "Pes$(evil)", "Pes`ter",
		strings.Repeat("a", 257),
	} {
		if psmDSUnitAttrValid(t, "name", types.StringValue(bad)) {
			t.Errorf("name %q must be invalid", bad)
		}
	}
	for _, skip := range []types.String{types.StringNull(), types.StringUnknown()} {
		if !psmDSUnitAttrValid(t, "name", skip) {
			t.Errorf("name %v (null/unknown) must be skipped by validators", skip)
		}
	}
}

func TestPowershellModuleDataSourceValidators_Version(t *testing.T) {
	// The data source version regex is ^[0-9][A-Za-z0-9._+\-]*$, aligned
	// with the twin resource and the winclient validation: a version must
	// start with a digit, so "abc" (and other letter-start spellings) fail
	// schema validation instead of being rejected late at Read as
	// invalid_parameter. "5.5" is a valid exact filter pin.
	for _, okVal := range []string{"5.5.0", "5.5", "1.0.0-beta1", "1.0.0+build", strings.Repeat("1", 128)} {
		if !psmDSUnitAttrValid(t, "version", types.StringValue(okVal)) {
			t.Errorf("version %q must be valid", okVal)
		}
	}
	for _, bad := range []string{
		"", "[1.0,2.0)", "5.*", "*", "5.5 beta", "-1.0", ".5", "5.5.0,5.6.0",
		"5.5/0", "abc", "v1.2.3", "v2", strings.Repeat("1", 129),
	} {
		if psmDSUnitAttrValid(t, "version", types.StringValue(bad)) {
			t.Errorf("version %q must be invalid (ranges/wildcards rejected)", bad)
		}
	}
	// Version is optional: null and unknown are skipped.
	if !psmDSUnitAttrValid(t, "version", types.StringNull()) {
		t.Error("null version (unfiltered lookup) must be valid")
	}
	if !psmDSUnitAttrValid(t, "version", types.StringUnknown()) {
		t.Error("unknown version must be skipped")
	}
}

func TestPowershellModuleDataSourceValidators_Repository(t *testing.T) {
	for _, okVal := range []string{"PSGallery", "My_Repo-1.x", strings.Repeat("r", 128)} {
		if !psmDSUnitAttrValid(t, "repository", types.StringValue(okVal)) {
			t.Errorf("repository %q must be valid", okVal)
		}
	}
	for _, bad := range []string{"", "My Repo", "a/b", "-bad", `a\b`, strings.Repeat("r", 129)} {
		if psmDSUnitAttrValid(t, "repository", types.StringValue(bad)) {
			t.Errorf("repository %q must be invalid", bad)
		}
	}
	if !psmDSUnitAttrValid(t, "repository", types.StringNull()) {
		t.Error("null repository must be skipped (default applies)")
	}
	if !psmDSUnitAttrValid(t, "repository", types.StringUnknown()) {
		t.Error("unknown repository must be skipped")
	}
}

// -----------------------------------------------------------------------------
// Configure
// -----------------------------------------------------------------------------

func TestPowershellModuleDataSourceConfigure_NilProviderData(t *testing.T) {
	d := &windowsPowershellModuleDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData must be a no-op, got %v", resp.Diagnostics)
	}
	if d.client != nil {
		t.Error("nil ProviderData must leave client unset")
	}
}

func TestPowershellModuleDataSourceConfigure_WrongType(t *testing.T) {
	d := &windowsPowershellModuleDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("wrong-type ProviderData must error")
	}
	if d.client != nil {
		t.Error("wrong-type ProviderData must leave client unset")
	}
}

func TestPowershellModuleDataSourceConfigure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: winclient.BoolPtr(true)})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	d := &windowsPowershellModuleDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if d.client == nil {
		t.Error("Configure must populate client")
	}
}

// -----------------------------------------------------------------------------
// Read — happy paths
// -----------------------------------------------------------------------------

func TestPowershellModuleDataSourceRead_HappyPathUnpinned(t *testing.T) {
	st := psmUnitOKState()
	// The observed repository in the client state must be ignored: the
	// data source echoes config (default PSGallery), exactly like the
	// resource, because Get-InstalledPSResource does not report origin.
	st.Repository = "ObservedRepoIgnored"
	fake := &fakePowershellModuleClient{readOut: st}
	d := &windowsPowershellModuleDataSource{client: fake}

	// Lowercase config spelling: host-side matching is case-insensitive
	// and the data source echoes the canonical host casing in both
	// name and id (unlike the resource, which preserves config spelling
	// in name to avoid RequiresReplace).
	cfg := psmDSUnitConfig(t, map[string]tftypes.Value{"name": psmDSUnitStr("pester")})
	resp := psmDSUnitRead(d, cfg)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.lastReadName != "pester" || fake.lastReadVersion != "" {
		t.Errorf("Read called with (%q,%q), want config name as-is and empty version filter", fake.lastReadName, fake.lastReadVersion)
	}
	m := psmDSUnitModel(t, resp)
	if m.ID.ValueString() != "Pester" || m.Name.ValueString() != "Pester" {
		t.Errorf("id synthesis: canonical host name must win for id and name (trimmed), got id=%q name=%q", m.ID.ValueString(), m.Name.ValueString())
	}
	if m.Version.ValueString() != "5.5.0" {
		t.Errorf("unpinned version must echo observed installed_version 5.5.0, got %q", m.Version.ValueString())
	}
	if m.InstalledVersion.ValueString() != "5.5.0" {
		t.Errorf("installed_version = %q", m.InstalledVersion.ValueString())
	}
	if m.Repository.ValueString() != "PSGallery" {
		t.Errorf("repository must default to PSGallery (config echo, observed ignored), got %q", m.Repository.ValueString())
	}
	if m.Description.ValueString() != "Pester testing framework" {
		t.Errorf("description = %q", m.Description.ValueString())
	}
}

func TestPowershellModuleDataSourceRead_HappyPathPinnedAndRepositoryEcho(t *testing.T) {
	st := &winclient.PowershellModuleState{
		Name:             "Pester",
		Repository:       "PSGallery", // observed: must be ignored
		InstalledVersion: "5.5.0",
		Description:      "desc",
	}
	fake := &fakePowershellModuleClient{readOut: st}
	d := &windowsPowershellModuleDataSource{client: fake}

	cfg := psmDSUnitConfig(t, map[string]tftypes.Value{
		"name":       psmDSUnitStr("Pester"),
		"version":    psmDSUnitStr("5.5"), // numeric-equal pin spelling
		"repository": psmDSUnitStr("MyRepo"),
	})
	resp := psmDSUnitRead(d, cfg)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.lastReadName != "Pester" || fake.lastReadVersion != "5.5" {
		t.Errorf("Read called with (%q,%q), want name + exact version filter", fake.lastReadName, fake.lastReadVersion)
	}
	m := psmDSUnitModel(t, resp)
	if m.Version.ValueString() != "5.5" {
		t.Errorf("pinned version must echo the requested pin 5.5, got %q", m.Version.ValueString())
	}
	if m.InstalledVersion.ValueString() != "5.5.0" {
		t.Errorf("installed_version must be the observed full version, got %q", m.InstalledVersion.ValueString())
	}
	if m.Repository.ValueString() != "MyRepo" {
		t.Errorf("repository must echo config MyRepo, got %q", m.Repository.ValueString())
	}
	if m.ID.ValueString() != "Pester" || m.Name.ValueString() != "Pester" {
		t.Errorf("id/name = %q/%q", m.ID.ValueString(), m.Name.ValueString())
	}
}

func TestPowershellModuleDataSourceRead_CanonicalNameTrimmedAndEmptyDescription(t *testing.T) {
	fake := &fakePowershellModuleClient{readOut: &winclient.PowershellModuleState{
		Name:             "  Pester  ",
		InstalledVersion: "5.5.0",
		Description:      "",
	}}
	d := &windowsPowershellModuleDataSource{client: fake}
	cfg := psmDSUnitConfig(t, map[string]tftypes.Value{"name": psmDSUnitStr("Pester")})
	resp := psmDSUnitRead(d, cfg)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
	}
	m := psmDSUnitModel(t, resp)
	if m.ID.ValueString() != "Pester" || m.Name.ValueString() != "Pester" {
		t.Errorf("host name must be trimmed for id synthesis, got id=%q name=%q", m.ID.ValueString(), m.Name.ValueString())
	}
	if m.Description.IsNull() || m.Description.IsUnknown() || m.Description.ValueString() != "" {
		t.Errorf("empty description must be a known empty string, got %v", m.Description)
	}
}

// -----------------------------------------------------------------------------
// Read — not_found (never silent empty state)
// -----------------------------------------------------------------------------

func TestPowershellModuleDataSourceRead_NotFound(t *testing.T) {
	for _, tc := range []struct {
		name    string
		readOut *winclient.PowershellModuleState
		readErr error
	}{
		{"nil state nil error (absent/CurrentUser-only/inbox-only)", nil, nil},
		{"empty host name", &winclient.PowershellModuleState{InstalledVersion: "5.5.0"}, nil},
		{"blank host name", &winclient.PowershellModuleState{Name: "   "}, nil},
		{"typed not_found", nil, winclient.NewPowershellModuleError(winclient.PowershellModuleErrorNotFound, "No match was found", nil, nil)},
		{"sentinel not_found", nil, winclient.ErrPowershellModuleNotFound},
		{"wrapped typed not_found", nil, fmt.Errorf("powershell_module read: %w", winclient.NewPowershellModuleError(winclient.PowershellModuleErrorNotFound, "gone", nil, nil))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePowershellModuleClient{readOut: tc.readOut, readErr: tc.readErr}
			d := &windowsPowershellModuleDataSource{client: fake}
			cfg := psmDSUnitConfig(t, map[string]tftypes.Value{"name": psmDSUnitStr("Pester")})
			resp := psmDSUnitRead(d, cfg)
			if !resp.Diagnostics.HasError() {
				t.Fatal("absent module must surface an explicit not_found error, never silent empty state")
			}
			joined := psmUnitJoinedDiags(resp.Diagnostics)
			for _, want := range []string{
				`Data source not found: windows_powershell_module "Pester" (not_found)`,
				"AllUsers",
				"-Scope AllUsers",
			} {
				if !strings.Contains(joined, want) {
					t.Errorf("diag missing %q:\n%s", want, joined)
				}
			}
			if fake.lastReadName != "Pester" {
				t.Errorf("Read called with name %q, want Pester", fake.lastReadName)
			}
		})
	}
}

func TestPowershellModuleDataSourceRead_NotFoundPinnedMessage(t *testing.T) {
	fake := &fakePowershellModuleClient{readOut: nil}
	d := &windowsPowershellModuleDataSource{client: fake}
	cfg := psmDSUnitConfig(t, map[string]tftypes.Value{
		"name":    psmDSUnitStr("Pester"),
		"version": psmDSUnitStr("9.9.9"),
	})
	resp := psmDSUnitRead(d, cfg)
	if !resp.Diagnostics.HasError() {
		t.Fatal("absent pinned version must error not_found")
	}
	joined := psmUnitJoinedDiags(resp.Diagnostics)
	if !strings.Contains(joined, `not_found`) || !strings.Contains(joined, `at pinned version "9.9.9"`) {
		t.Errorf("pinned not_found diag must name the pin:\n%s", joined)
	}
	// Typed-error variant carries the original error text in the detail.
	fake2 := &fakePowershellModuleClient{readErr: winclient.NewPowershellModuleError(winclient.PowershellModuleErrorNotFound, "No match was found for pin", nil, nil)}
	d2 := &windowsPowershellModuleDataSource{client: fake2}
	resp2 := psmDSUnitRead(d2, cfg)
	if !resp2.Diagnostics.HasError() || !strings.Contains(psmUnitJoinedDiags(resp2.Diagnostics), "No match was found for pin") {
		t.Errorf("typed not_found detail must preserve the original error:\n%s", psmUnitJoinedDiags(resp2.Diagnostics))
	}
}

// -----------------------------------------------------------------------------
// Read — other errors propagate as diagnostics (not not_found)
// -----------------------------------------------------------------------------

func TestPowershellModuleDataSourceRead_OtherErrors(t *testing.T) {
	for _, tc := range []struct {
		name        string
		err         error
		wantSubstr  string
		notFoundSub bool // must NOT contain the not_found summary
	}{
		{"module_missing", winclient.NewPowershellModuleError(winclient.PowershellModuleErrorModuleMissing, "pwsh 7.4+ required", nil, map[string]string{"name": "Pester"}), "module_missing", true},
		{"timeout", winclient.NewPowershellModuleError(winclient.PowershellModuleErrorTimeout, "deadline exceeded", nil, nil), "timeout", true},
		{"unknown", winclient.NewPowershellModuleError(winclient.PowershellModuleErrorUnknown, "engine exploded", nil, nil), "unknown", true},
		{"invalid_parameter", winclient.NewPowershellModuleError(winclient.PowershellModuleErrorInvalidParameter, "bad version range", nil, nil), "invalid_parameter", true},
		{"plain transport error", errors.New("dial tcp: connection refused"), "Read windows_powershell_module failed", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePowershellModuleClient{readErr: tc.err}
			d := &windowsPowershellModuleDataSource{client: fake}
			cfg := psmDSUnitConfig(t, map[string]tftypes.Value{"name": psmDSUnitStr("Pester")})
			resp := psmDSUnitRead(d, cfg)
			if !resp.Diagnostics.HasError() {
				t.Fatal("expected error diagnostic")
			}
			joined := psmUnitJoinedDiags(resp.Diagnostics)
			if !strings.Contains(joined, tc.wantSubstr) {
				t.Errorf("diag missing %q:\n%s", tc.wantSubstr, joined)
			}
			if tc.notFoundSub && strings.Contains(joined, "Data source not found") {
				t.Errorf("non-not_found errors must not be re-labelled as not_found:\n%s", joined)
			}
			if tc.wantSubstr == "Read windows_powershell_module failed" && !strings.Contains(joined, "dial tcp: connection refused") {
				t.Errorf("plain error text must be preserved:\n%s", joined)
			}
			// Typed errors go through addPowershellModuleDiag with the
			// "Read" operation label.
			if tc.err != nil && strings.Contains(joined, "[") && tc.wantSubstr != "Read windows_powershell_module failed" &&
				!strings.Contains(joined, "Read windows_powershell_module failed") {
				t.Errorf("typed diag must carry the canonical Read title:\n%s", joined)
			}
		})
	}
}

func TestPowershellModuleDataSourceRead_NilClient(t *testing.T) {
	d := &windowsPowershellModuleDataSource{}
	cfg := psmDSUnitConfig(t, map[string]tftypes.Value{"name": psmDSUnitStr("Pester")})
	resp := psmDSUnitRead(d, cfg)
	if !resp.Diagnostics.HasError() || !strings.Contains(psmUnitJoinedDiags(resp.Diagnostics), "not configured") {
		t.Errorf("nil client must error as not configured: %v", resp.Diagnostics)
	}
}

func TestPowershellModuleDataSourceRead_BadConfig(t *testing.T) {
	// Config raw value typed by the twin *resource* schema cannot be
	// decoded into the data source model: Read must error before any
	// client call instead of proceeding with zero values.
	fake := &fakePowershellModuleClient{readOut: psmUnitOKState()}
	d := &windowsPowershellModuleDataSource{client: fake}
	badCfg := tfsdk.Config{
		Schema: psmDSUnitSchema(t),
		Raw:    psmUnitObj(t, nil),
	}
	resp := psmDSUnitRead(d, badCfg)
	if !resp.Diagnostics.HasError() {
		t.Fatal("undecodable config must error")
	}
	if fake.lastReadName != "" {
		t.Errorf("client must not be called on bad config, got name %q", fake.lastReadName)
	}
}

// -----------------------------------------------------------------------------
// Read — bounded by timeouts.read
// -----------------------------------------------------------------------------

func TestPowershellModuleDataSourceRead_BoundedByTimeouts(t *testing.T) {
	for _, tc := range []struct {
		name     string
		timeouts tftypes.Value
		want     time.Duration
	}{
		{"default", psmDSUnitTimeoutsNull(t), powershellModuleDSDefaultTimeout},
		{"custom", psmDSUnitTimeouts(t, "read", "5s"), 5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePowershellModuleClient{readOut: psmUnitOKState()}
			d := &windowsPowershellModuleDataSource{client: fake}
			cfg := psmDSUnitConfig(t, map[string]tftypes.Value{
				"name":     psmDSUnitStr("Pester"),
				"timeouts": tc.timeouts,
			})
			resp := psmDSUnitRead(d, cfg)
			if resp.Diagnostics.HasError() {
				t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
			}
			if !fake.deadlineOK {
				t.Fatal("Read ran without a context deadline; timeouts.read is not bound")
			}
			if remaining := time.Until(fake.deadline); remaining <= 0 || remaining > tc.want {
				t.Errorf("Read deadline in %v, want (0, %v]", remaining, tc.want)
			}
		})
	}
}
