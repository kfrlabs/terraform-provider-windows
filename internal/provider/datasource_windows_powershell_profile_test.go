// Package provider — unit tests for windows_powershell_profile data source.
//
// These tests exercise the data source Metadata, Schema, validators,
// Configure and Read handlers without SSH. The fakePowershellProfileClient
// defined in the resource test file (resource_windows_powershell_profile_test.go,
// same package) is reused — it is the twin resource's client interface, which
// the data source deliberately reuses unchanged (no new winclient file, per
// spec.operations.read.notes). The twin client's Read is already covered by
// internal/winclient/powershell_profile_client_impl_test.go, so only the
// data-source mapping is pinned here.
//
// Edge cases covered:
//
//	Metadata / Constructor / Schema — 8 attributes (id/edition/profile_type/
//	                                    path/content_sha256/size_bytes/
//	                                    last_write_time/timeouts), edition and
//	                                    profile_type Required (both lookup keys,
//	                                    no defaults), everything else Computed,
//	                                    and NO content-bearing or write-behaviour
//	                                    attributes (content, content_base64,
//	                                    content_wo*, source, encoding,
//	                                    overwrite, create_parents): the data
//	                                    source is metadata-only and never
//	                                    returns profile content
//	Validators                       — edition/profile_type exact lowercase
//	                                   enums, null/unknown skipped
//	Configure                        — nil (no-op) / wrong type / valid
//	Read happy                       — TF mapping of the observed metadata,
//	                                   edition/profile_type echoed from config
//	                                   (falling back to the observed values when
//	                                   a key is empty), composite id synthesis
//	                                   "<edition>:<profile_type>", and the
//	                                   metadata-only guarantee: Create/Update/
//	                                   Delete/ReadContent are never called
//	Read not_found                   — (nil,nil), typed, sentinel and wrapped
//	                                   not_found all surface a "Data source not
//	                                   found" error diagnostic whose detail
//	                                   carries "(not_found)", names the SSH
//	                                   session account semantics and stays on a
//	                                   single line; never silent empty state
//	Read other errors                — permission_denied /
//	                                   edition_not_available /
//	                                   path_resolution_failed / timeout /
//	                                   unknown and plain transport errors
//	                                   propagate via addPowershellProfileDiag
//	                                   and are NOT relabelled as not_found
//	Read guards                      — nil client, undecodable config,
//	                                   unparsable timeouts.read, and
//	                                   timeouts.read deadline bounding
//	                                   (default = twin resource default, custom)
//
// No Create/Update/Delete tests: a data source has none. pspUnitOKState,
// fakePowershellProfileClient, pspUnitStr and pspUnitJoinedDiags are shared
// with the resource tests.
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

func pspDSUnitSchema(t *testing.T) datasourceschema.Schema {
	t.Helper()
	d := &windowsPowershellProfileDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema diags: %v", resp.Diagnostics)
	}
	return resp.Schema
}

func pspDSUnitObjType(t *testing.T) tftypes.Object {
	t.Helper()
	typ := pspDSUnitSchema(t).Type().TerraformType(context.Background())
	objTyp, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("schema terraform type = %T, want tftypes.Object", typ)
	}
	return objTyp
}

func pspDSUnitObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objTyp := pspDSUnitObjType(t)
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

func pspDSUnitConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{Schema: pspDSUnitSchema(t), Raw: pspDSUnitObj(t, overrides)}
}

func pspDSUnitTimeoutsNull(t *testing.T) tftypes.Value {
	t.Helper()
	objTyp := pspDSUnitObjType(t)
	return tftypes.NewValue(objTyp.AttributeTypes["timeouts"], nil)
}

// pspDSUnitTimeouts builds a timeouts {} value carrying one operation duration.
func pspDSUnitTimeouts(t *testing.T, op, d string) tftypes.Value {
	t.Helper()
	objTyp := pspDSUnitObjType(t)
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

// pspDSUnitRead runs Read against cfg and returns the response.
func pspDSUnitRead(d *windowsPowershellProfileDataSource, cfg tfsdk.Config) *datasource.ReadResponse {
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	return resp
}

func pspDSUnitModel(t *testing.T, resp *datasource.ReadResponse) windowsPowershellProfileDataSourceModel {
	t.Helper()
	var m windowsPowershellProfileDataSourceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	return m
}

// -----------------------------------------------------------------------------
// Metadata, constructor, schema, interfaces
// -----------------------------------------------------------------------------

func TestPowershellProfileDataSource_Metadata(t *testing.T) {
	d := &windowsPowershellProfileDataSource{}
	resp := &datasource.MetadataResponse{}
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_powershell_profile" {
		t.Errorf("TypeName = %q, want windows_powershell_profile", resp.TypeName)
	}
}

func TestPowershellProfileDataSource_Constructor(t *testing.T) {
	got := NewWindowsPowershellProfileDataSource()
	if got == nil {
		t.Fatal("constructor must not return nil")
	}
	d, ok := got.(*windowsPowershellProfileDataSource)
	if !ok {
		t.Fatalf("constructor type = %T", got)
	}
	resp := &datasource.MetadataResponse{}
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_powershell_profile" {
		t.Errorf("TypeName = %q", resp.TypeName)
	}
}

func TestPowershellProfileDataSource_InterfaceAssertions(t *testing.T) {
	var _ datasource.DataSource = (*windowsPowershellProfileDataSource)(nil)
	var _ datasource.DataSourceWithConfigure = (*windowsPowershellProfileDataSource)(nil)
}

func TestPowershellProfileDataSource_Schema_AllAttributes(t *testing.T) {
	s := pspDSUnitSchema(t)
	for _, k := range []string{
		"id", "edition", "profile_type", "path", "content_sha256",
		"size_bytes", "last_write_time", "timeouts",
	} {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != 8 {
		t.Errorf("expected 8 attributes, got %d", len(s.Attributes))
	}
	if s.MarkdownDescription == "" {
		t.Error("MarkdownDescription should be non-empty")
	}
	// Metadata-only + CurrentUser contract must be documented loudly.
	for _, want := range []string{"never returned", "SSH session account", "not an interactive"} {
		if !strings.Contains(s.MarkdownDescription, want) {
			t.Errorf("data source description must contain %q:\n%s", want, s.MarkdownDescription)
		}
	}
}

func TestPowershellProfileDataSource_Schema_AttributeShapes(t *testing.T) {
	s := pspDSUnitSchema(t)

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
	// Both lookup keys are Required with no default and never Computed.
	if a := strAttr("edition"); !a.Required || a.Computed || a.Optional {
		t.Error("edition must be required only (lookup key, no default)")
	}
	if a := strAttr("profile_type"); !a.Required || a.Computed || a.Optional {
		t.Error("profile_type must be required only (lookup key, no default)")
	}
	for _, k := range []string{"path", "content_sha256", "last_write_time"} {
		if a := strAttr(k); !a.Computed || a.Optional || a.Required {
			t.Errorf("%s must be computed only", k)
		}
	}

	intAttr, ok := s.Attributes["size_bytes"].(datasourceschema.Int64Attribute)
	if !ok {
		t.Fatalf("size_bytes attr type = %T", s.Attributes["size_bytes"])
	}
	if !intAttr.Computed || intAttr.Optional || intAttr.Required {
		t.Error("size_bytes must be computed only")
	}
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Error("timeouts attribute must be present")
	}
}

// The data source is metadata-only: it must not expose any content source or
// write-behaviour attribute of the twin resource (never content, spec design).
func TestPowershellProfileDataSource_Schema_NoContentAttributes(t *testing.T) {
	s := pspDSUnitSchema(t)
	for _, k := range []string{
		"content", "content_base64", "content_wo", "content_wo_version",
		"source", "encoding", "overwrite", "create_parents",
	} {
		if _, ok := s.Attributes[k]; ok {
			t.Errorf("data source must NOT expose twin-resource attribute %q (metadata-only)", k)
		}
	}
}

// -----------------------------------------------------------------------------
// Validators
// -----------------------------------------------------------------------------

func pspDSUnitAttrValid(t *testing.T, attrName string, val types.String) bool {
	t.Helper()
	s := pspDSUnitSchema(t)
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

func TestPowershellProfileDataSourceValidators_Edition(t *testing.T) {
	for _, okVal := range []string{"pwsh", "powershell"} {
		if !pspDSUnitAttrValid(t, "edition", types.StringValue(okVal)) {
			t.Errorf("edition %q must be valid", okVal)
		}
	}
	for _, bad := range []string{"", "PWSH", "Pwsh", "powershell7", "powershell51", "51", "pwsh7", " pwsh"} {
		if pspDSUnitAttrValid(t, "edition", types.StringValue(bad)) {
			t.Errorf("edition %q must be invalid (exact lowercase enum)", bad)
		}
	}
	for _, skip := range []types.String{types.StringNull(), types.StringUnknown()} {
		if !pspDSUnitAttrValid(t, "edition", skip) {
			t.Errorf("edition %v (null/unknown) must be skipped by validators", skip)
		}
	}
}

func TestPowershellProfileDataSourceValidators_ProfileType(t *testing.T) {
	for _, okVal := range []string{
		"all_users_all_hosts", "all_users_current_host",
		"current_user_all_hosts", "current_user_current_host",
	} {
		if !pspDSUnitAttrValid(t, "profile_type", types.StringValue(okVal)) {
			t.Errorf("profile_type %q must be valid", okVal)
		}
	}
	for _, bad := range []string{
		"", "AllUsersAllHosts", "allusersallhosts", "all_users", "profile",
		"current_user_all_host", "ALL_USERS_ALL_HOSTS",
	} {
		if pspDSUnitAttrValid(t, "profile_type", types.StringValue(bad)) {
			t.Errorf("profile_type %q must be invalid", bad)
		}
	}
	for _, skip := range []types.String{types.StringNull(), types.StringUnknown()} {
		if !pspDSUnitAttrValid(t, "profile_type", skip) {
			t.Errorf("profile_type %v (null/unknown) must be skipped by validators", skip)
		}
	}
}

// -----------------------------------------------------------------------------
// Configure
// -----------------------------------------------------------------------------

func TestPowershellProfileDataSourceConfigure_NilProviderData(t *testing.T) {
	d := &windowsPowershellProfileDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData must be a no-op, got %v", resp.Diagnostics)
	}
	if d.client != nil {
		t.Error("nil ProviderData must leave client unset")
	}
}

func TestPowershellProfileDataSourceConfigure_WrongType(t *testing.T) {
	d := &windowsPowershellProfileDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("wrong-type ProviderData must error")
	}
	if d.client != nil {
		t.Error("wrong-type ProviderData must leave client unset")
	}
}

func TestPowershellProfileDataSourceConfigure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: winclient.BoolPtr(true)})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	d := &windowsPowershellProfileDataSource{}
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

func TestPowershellProfileDataSourceRead_HappyPath(t *testing.T) {
	st := pspUnitOKState()
	fake := &fakePowershellProfileClient{readOut: st}
	d := &windowsPowershellProfileDataSource{client: fake}

	cfg := pspDSUnitConfig(t, map[string]tftypes.Value{
		"edition":      pspUnitStr("pwsh"),
		"profile_type": pspUnitStr("all_users_all_hosts"),
	})
	resp := pspDSUnitRead(d, cfg)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.readCalls != 1 || fake.lastReadEdition != "pwsh" || fake.lastReadProfileType != "all_users_all_hosts" {
		t.Errorf("Read called %d times with (%q,%q), want once with the config lookup keys",
			fake.readCalls, fake.lastReadEdition, fake.lastReadProfileType)
	}
	// Metadata-only guarantee: no write and no content-transferring call.
	if fake.createCalls != 0 || fake.updateCalls != 0 || fake.deleteCalls != 0 || fake.readContentCalls != 0 {
		t.Errorf("data source Read must never call Create/Update/Delete/ReadContent, got create=%d update=%d delete=%d readContent=%d",
			fake.createCalls, fake.updateCalls, fake.deleteCalls, fake.readContentCalls)
	}

	m := pspDSUnitModel(t, resp)
	if m.ID.ValueString() != "pwsh:all_users_all_hosts" {
		t.Errorf("id = %q, want composite pwsh:all_users_all_hosts", m.ID.ValueString())
	}
	if m.Edition.ValueString() != "pwsh" || m.ProfileType.ValueString() != "all_users_all_hosts" {
		t.Errorf("edition/profile_type echo = %q/%q", m.Edition.ValueString(), m.ProfileType.ValueString())
	}
	if m.Path.ValueString() != st.Path {
		t.Errorf("path = %q, want observed %q", m.Path.ValueString(), st.Path)
	}
	if m.ContentSHA256.ValueString() != st.ContentSHA256 {
		t.Errorf("content_sha256 = %q, want observed %q", m.ContentSHA256.ValueString(), st.ContentSHA256)
	}
	if m.SizeBytes.ValueInt64() != st.SizeBytes {
		t.Errorf("size_bytes = %d, want observed %d", m.SizeBytes.ValueInt64(), st.SizeBytes)
	}
	if m.LastWriteTime.ValueString() != st.LastWriteTime {
		t.Errorf("last_write_time = %q, want observed %q", m.LastWriteTime.ValueString(), st.LastWriteTime)
	}
}

func TestPowershellProfileDataSourceRead_HappyPathDifferentCombo(t *testing.T) {
	st := &winclient.PowershellProfileState{
		Edition:       "powershell",
		ProfileType:   "current_user_current_host",
		Path:          `C:\Users\tfacc\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1`,
		ContentSHA256: strings.Repeat("c", 64),
		SizeBytes:     123,
		LastWriteTime: "2026-12-24T01:02:03Z",
	}
	fake := &fakePowershellProfileClient{readOut: st}
	d := &windowsPowershellProfileDataSource{client: fake}

	cfg := pspDSUnitConfig(t, map[string]tftypes.Value{
		"edition":      pspUnitStr("powershell"),
		"profile_type": pspUnitStr("current_user_current_host"),
	})
	resp := pspDSUnitRead(d, cfg)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
	}
	m := pspDSUnitModel(t, resp)
	if m.ID.ValueString() != "powershell:current_user_current_host" {
		t.Errorf("id = %q, want composite synthesised from the lookup keys", m.ID.ValueString())
	}
	if m.Path.ValueString() != st.Path || m.ContentSHA256.ValueString() != st.ContentSHA256 ||
		m.SizeBytes.ValueInt64() != 123 || m.LastWriteTime.ValueString() != st.LastWriteTime {
		t.Errorf("observed metadata not mapped: %+v", m)
	}
}

// Identity fallback: the lookup keys echoed into state come from config when
// set and from the observed state when a config value is empty; id is
// synthesised from the resulting pair in every case (mirrors
// applyPowershellProfileState on the twin resource).
func TestPowershellProfileDataSourceRead_IdentityFallback(t *testing.T) {
	observed := func() *winclient.PowershellProfileState {
		return &winclient.PowershellProfileState{
			Edition:       "powershell",
			ProfileType:   "current_user_all_hosts",
			Path:          `C:\Users\tfacc\Documents\WindowsPowerShell\profile.ps1`,
			ContentSHA256: strings.Repeat("d", 64),
			SizeBytes:     7,
			LastWriteTime: "2026-12-24T00:00:00Z",
		}
	}
	for _, tc := range []struct {
		name        string
		overrides   map[string]tftypes.Value
		wantEdition string
		wantType    string
	}{
		{"both keys from observed", nil, "powershell", "current_user_all_hosts"},
		{"edition from config, profile_type from observed", map[string]tftypes.Value{
			"edition": pspUnitStr("pwsh"),
		}, "pwsh", "current_user_all_hosts"},
		{"both keys from config win over differing observed", map[string]tftypes.Value{
			"edition":      pspUnitStr("pwsh"),
			"profile_type": pspUnitStr("all_users_current_host"),
		}, "pwsh", "all_users_current_host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePowershellProfileClient{readOut: observed()}
			d := &windowsPowershellProfileDataSource{client: fake}
			cfg := pspDSUnitConfig(t, tc.overrides)
			resp := pspDSUnitRead(d, cfg)
			if resp.Diagnostics.HasError() {
				t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
			}
			m := pspDSUnitModel(t, resp)
			wantID := tc.wantEdition + ":" + tc.wantType
			if m.ID.ValueString() != wantID {
				t.Errorf("id = %q, want %q", m.ID.ValueString(), wantID)
			}
			if m.Edition.ValueString() != tc.wantEdition || m.ProfileType.ValueString() != tc.wantType {
				t.Errorf("edition/profile_type = %q/%q, want %q/%q (config echo with observed fallback)",
					m.Edition.ValueString(), m.ProfileType.ValueString(), tc.wantEdition, tc.wantType)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// Read — not_found (never silent empty state)
// -----------------------------------------------------------------------------

func TestPowershellProfileDataSourceRead_NotFound(t *testing.T) {
	for _, tc := range []struct {
		name     string
		readOut  *winclient.PowershellProfileState
		readErr  error
		wantOrig string // substring of the original error preserved in the detail ("" = none)
	}{
		{"nil state nil error", nil, nil, ""},
		{"typed not_found", nil, winclient.NewPowershellProfileError(winclient.PowershellProfileErrorNotFound, "profile file not found", nil, nil), "profile file not found"},
		{"sentinel not_found", nil, winclient.ErrPowershellProfileNotFound, ""},
		{"wrapped typed not_found", nil, fmt.Errorf("powershell_profile read: %w", winclient.NewPowershellProfileError(winclient.PowershellProfileErrorNotFound, "gone", nil, nil)), "gone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePowershellProfileClient{readOut: tc.readOut, readErr: tc.readErr}
			d := &windowsPowershellProfileDataSource{client: fake}
			cfg := pspDSUnitConfig(t, map[string]tftypes.Value{
				"edition":      pspUnitStr("pwsh"),
				"profile_type": pspUnitStr("all_users_all_hosts"),
			})
			resp := pspDSUnitRead(d, cfg)
			if !resp.Diagnostics.HasError() {
				t.Fatal("absent profile must surface an explicit not_found error, never silent empty state")
			}
			if got, want := resp.Diagnostics[0].Summary(), `Data source not found: windows_powershell_profile "pwsh:all_users_all_hosts"`; got != want {
				t.Errorf("summary = %q, want %q", got, want)
			}
			detail := resp.Diagnostics[0].Detail()
			for _, want := range []string{"(not_found)", "SSH session account", "not an interactive operator's"} {
				if !strings.Contains(detail, want) {
					t.Errorf("detail missing %q:\n%s", want, detail)
				}
			}
			if tc.wantOrig != "" && !strings.Contains(detail, tc.wantOrig) {
				t.Errorf("typed not_found detail must preserve the original error %q:\n%s", tc.wantOrig, detail)
			}
			// Metadata-only guarantee holds on the error path too.
			if fake.readContentCalls != 0 {
				t.Errorf("ReadContent must never be called by the data source, got %d calls", fake.readContentCalls)
			}
		})
	}
}

// TestPowershellProfileDataSourceRead_NotFoundDetailSingleLine pins the
// not-found detail to one line (windows_file lesson, PR #214): Terraform
// wraps multi-line details, which breaks ExpectError regexes in the
// acceptance suite.
func TestPowershellProfileDataSourceRead_NotFoundDetailSingleLine(t *testing.T) {
	for _, tc := range []struct {
		name   string
		client *fakePowershellProfileClient
	}{
		{"typed", &fakePowershellProfileClient{
			readErr: winclient.NewPowershellProfileError(winclient.PowershellProfileErrorNotFound, "profile file not found", nil, nil),
		}},
		{"nil", &fakePowershellProfileClient{readOut: nil, readErr: nil}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &windowsPowershellProfileDataSource{client: tc.client}
			cfg := pspDSUnitConfig(t, map[string]tftypes.Value{
				"edition":      pspUnitStr("pwsh"),
				"profile_type": pspUnitStr("current_user_current_host"),
			})
			resp := pspDSUnitRead(d, cfg)
			if !resp.Diagnostics.HasError() {
				t.Fatal("expected not-found error")
			}
			detail := resp.Diagnostics[0].Detail()
			if strings.Contains(detail, "\n") {
				t.Errorf("not-found detail must be a single line, got: %q", detail)
			}
			if !strings.Contains(detail, "No PowerShell profile file was found on the target host") {
				t.Errorf("not-found detail %q missing the standard wording", detail)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// Read — other errors propagate as diagnostics (not not_found)
// -----------------------------------------------------------------------------

func TestPowershellProfileDataSourceRead_OtherErrors(t *testing.T) {
	for _, tc := range []struct {
		name       string
		err        error
		wantSubstr string
	}{
		{"permission_denied", winclient.NewPowershellProfileError(winclient.PowershellProfileErrorPermissionDenied, "access denied", nil, nil), "permission_denied"},
		{"edition_not_available", winclient.NewPowershellProfileError(winclient.PowershellProfileErrorEditionNotAvailable, "pwsh not found", nil, map[string]string{"edition": "pwsh"}), "edition_not_available"},
		{"path_resolution_failed", winclient.NewPowershellProfileError(winclient.PowershellProfileErrorPathResolutionFailed, "cannot resolve path", nil, nil), "path_resolution_failed"},
		{"timeout", winclient.NewPowershellProfileError(winclient.PowershellProfileErrorTimeout, "deadline exceeded", nil, nil), "timeout"},
		{"unknown", winclient.NewPowershellProfileError(winclient.PowershellProfileErrorUnknown, "engine exploded", nil, nil), "unknown"},
		{"plain transport error", errors.New("dial tcp: connection refused"), "dial tcp: connection refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePowershellProfileClient{readErr: tc.err}
			d := &windowsPowershellProfileDataSource{client: fake}
			cfg := pspDSUnitConfig(t, map[string]tftypes.Value{
				"edition":      pspUnitStr("pwsh"),
				"profile_type": pspUnitStr("all_users_all_hosts"),
			})
			resp := pspDSUnitRead(d, cfg)
			if !resp.Diagnostics.HasError() {
				t.Fatal("expected error diagnostic")
			}
			joined := pspUnitJoinedDiags(resp.Diagnostics)
			if !strings.Contains(joined, tc.wantSubstr) {
				t.Errorf("diag missing %q:\n%s", tc.wantSubstr, joined)
			}
			if strings.Contains(joined, "Data source not found") {
				t.Errorf("non-not_found errors must not be re-labelled as not_found:\n%s", joined)
			}
			// Typed errors go through addPowershellProfileDiag with the
			// "Read" operation label and the kind in the summary.
			if tc.name != "plain transport error" && !strings.Contains(joined, "Read windows_powershell_profile failed ["+tc.wantSubstr+"]") {
				t.Errorf("typed diag must carry the Read label and kind:\n%s", joined)
			}
		})
	}
}

func TestPowershellProfileDataSourceRead_NilClient(t *testing.T) {
	d := &windowsPowershellProfileDataSource{}
	cfg := pspDSUnitConfig(t, map[string]tftypes.Value{
		"edition":      pspUnitStr("pwsh"),
		"profile_type": pspUnitStr("all_users_all_hosts"),
	})
	resp := pspDSUnitRead(d, cfg)
	if !resp.Diagnostics.HasError() || !strings.Contains(pspUnitJoinedDiags(resp.Diagnostics), "not configured") {
		t.Errorf("nil client must error as not configured: %v", resp.Diagnostics)
	}
}

func TestPowershellProfileDataSourceRead_BadConfig(t *testing.T) {
	// Config raw value typed by the twin *resource* schema cannot be
	// decoded into the data source model: Read must error before any
	// client call instead of proceeding with zero values.
	fake := &fakePowershellProfileClient{readOut: pspUnitOKState()}
	d := &windowsPowershellProfileDataSource{client: fake}
	badCfg := tfsdk.Config{
		Schema: pspDSUnitSchema(t),
		Raw:    pspUnitObj(t, nil),
	}
	resp := pspDSUnitRead(d, badCfg)
	if !resp.Diagnostics.HasError() {
		t.Fatal("undecodable config must error")
	}
	if fake.readCalls != 0 {
		t.Errorf("client must not be called on bad config, got %d calls", fake.readCalls)
	}
}

func TestPowershellProfileDataSourceRead_BadTimeouts(t *testing.T) {
	// An unparsable timeouts.read duration must surface as a diagnostic
	// before any client call.
	fake := &fakePowershellProfileClient{readOut: pspUnitOKState()}
	d := &windowsPowershellProfileDataSource{client: fake}
	cfg := pspDSUnitConfig(t, map[string]tftypes.Value{
		"edition":      pspUnitStr("pwsh"),
		"profile_type": pspUnitStr("all_users_all_hosts"),
		"timeouts":     pspDSUnitTimeouts(t, "read", "not-a-duration"),
	})
	resp := pspDSUnitRead(d, cfg)
	if !resp.Diagnostics.HasError() {
		t.Fatal("unparsable timeouts.read must error")
	}
	if fake.readCalls != 0 {
		t.Errorf("client must not be called on bad timeouts, got %d calls", fake.readCalls)
	}
}

// -----------------------------------------------------------------------------
// Read — bounded by timeouts.read
// -----------------------------------------------------------------------------

func TestPowershellProfileDataSourceRead_BoundedByTimeouts(t *testing.T) {
	// The data source default reuses the twin resource default (10m).
	if powershellProfileDSDefaultTimeout != powershellProfileDefaultTimeout {
		t.Errorf("powershellProfileDSDefaultTimeout %v must reuse the twin resource default %v",
			powershellProfileDSDefaultTimeout, powershellProfileDefaultTimeout)
	}

	for _, tc := range []struct {
		name     string
		timeouts tftypes.Value
		want     time.Duration
	}{
		{"default (absent block)", pspDSUnitTimeoutsNull(t), powershellProfileDSDefaultTimeout},
		{"custom", pspDSUnitTimeouts(t, "read", "5s"), 5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePowershellProfileClient{readOut: pspUnitOKState()}
			d := &windowsPowershellProfileDataSource{client: fake}
			cfg := pspDSUnitConfig(t, map[string]tftypes.Value{
				"edition":      pspUnitStr("pwsh"),
				"profile_type": pspUnitStr("all_users_all_hosts"),
				"timeouts":     tc.timeouts,
			})
			resp := pspDSUnitRead(d, cfg)
			if resp.Diagnostics.HasError() {
				t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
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
