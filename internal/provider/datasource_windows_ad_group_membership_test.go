// Package provider — unit tests for windows_ad_group_membership data source.
//
// These tests exercise the data source Metadata, Schema, Configure and Read
// handlers without SSH. The fakeADGroupMembershipClient defined in
// resource_windows_ad_group_membership_test.go (same package) is reused: the
// data source deliberately reuses the twin resource's
// winclient.ADGroupMembershipClient, whose Import/Read behaviour is already
// covered in internal/winclient/ad_group_membership_client_impl_test.go —
// that file is not touched here.
//
// IMPORTANT (twin wiring): the data source Read goes through the twin
// client's Import — not Read. Import resolves every accepted identity form
// (DN, braced/unbraced objectGUID, SID, sAMAccountName) in a single
// Get-ADGroup lookup and surfaces a missing group as a typed not_found,
// whereas the resource Read returns (nil, nil) for a gone group (refresh
// semantics). Every fake below therefore stubs importOut/importErr and the
// happy/error tests assert importCalls == 1 with readCalls == 0.
//
// Edge cases covered:
//
//	Metadata / Constructor / Schema — group is the single Required lookup
//	                                    key (LengthAtLeast(1)), members/id
//	                                    Computed-only, timeouts present
//	Configure                         — nil ProviderData / wrong type / valid
//	Read (happy)                      — lookup by sAM, DN, GUID and SID;
//	                                    Import identity is the trimmed
//	                                    config value; TF mapping incl. id
//	                                    synthesis (braced/uppercase GUID
//	                                    normalised to unbraced lowercase),
//	                                    group echoed verbatim, members are
//	                                    the Import DNs verbatim
//	Read (empty group)                — nil/empty Import members become a
//	                                    known empty set, never null/error
//	Read (not_found)                  — typed not_found and (nil, nil) both
//	                                    become a "not found" error diagnostic
//	                                    naming group + its value (never a
//	                                    silent empty success)
//	Read (other errors)               — typed permission/server/module/
//	                                    auth/unknown and plain errors surface
//	                                    their diagnostic, never as not-found
//	Read (guards)                     — null/empty/whitespace group errors
//	                                    with no remote call; timeouts.read
//	                                    bounds the Read context and is
//	                                    preserved into state
package provider

import (
	"context"
	"errors"
	"reflect"
	"sort"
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

// ---------------------------------------------------------------------------
// Schema-shaped helpers (built from the live data source schema type)
// ---------------------------------------------------------------------------

func dsADGroupMembershipSchema(t *testing.T) datasourceschema.Schema {
	t.Helper()
	d := &windowsADGroupMembershipDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema diags: %v", resp.Diagnostics)
	}
	if len(resp.Schema.Attributes) == 0 {
		t.Fatal("Schema() produced empty schema")
	}
	return resp.Schema
}

func dsADGroupMembershipObjType(t *testing.T) tftypes.Object {
	t.Helper()
	typ := dsADGroupMembershipSchema(t).Type().TerraformType(context.Background())
	objTyp, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("schema terraform type = %T, want tftypes.Object", typ)
	}
	return objTyp
}

// dsADGroupMembershipObj builds a complete raw config object: every
// attribute null except any overrides.
func dsADGroupMembershipObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objTyp := dsADGroupMembershipObjType(t)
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

func dsADGroupMembershipConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{Schema: dsADGroupMembershipSchema(t), Raw: dsADGroupMembershipObj(t, overrides)}
}

func dsADGroupMembershipStr(s string) tftypes.Value {
	return tftypes.NewValue(tftypes.String, s)
}

// dsADGroupMembershipDoRead drives one Read against fake with the given
// config overrides. fake is the twin resource's client interface, so the
// tests stub its Import method (see file header).
func dsADGroupMembershipDoRead(t *testing.T, fake winclient.ADGroupMembershipClient, overrides map[string]tftypes.Value) *datasource.ReadResponse {
	t.Helper()
	ds := &windowsADGroupMembershipDataSource{client: fake}
	cfg := dsADGroupMembershipConfig(t, overrides)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsADGroupMembershipSchema(t)}}
	ds.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	return resp
}

func dsADGroupMembershipStateModel(t *testing.T, resp *datasource.ReadResponse) windowsADGroupMembershipDataSourceModel {
	t.Helper()
	var m windowsADGroupMembershipDataSourceModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state: %v", diags)
	}
	return m
}

func dsADGroupMembershipJoinedDiags(resp *datasource.ReadResponse) string {
	return strings.Join(agmDiagDetails(resp.Diagnostics), "\n")
}

func dsADGroupMembershipSortedMembers(t *testing.T, ctx context.Context, m windowsADGroupMembershipDataSourceModel) []string {
	t.Helper()
	if m.Members.IsNull() {
		return nil
	}
	var out []string
	if diags := m.Members.ElementsAs(ctx, &out, false); diags.HasError() {
		t.Fatalf("ElementsAs members: %v", diags)
	}
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}

// dsADGroupMembershipImportState is the Import-shaped observed state: ID is
// the group objectGUID and Members are the observed DNs verbatim (what the
// real Import returns, with no configured forms to preserve).
func dsADGroupMembershipImportState() *winclient.ADGroupMembershipState {
	return &winclient.ADGroupMembershipState{
		ID:      adGroupMembershipTestGUID,
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceDN, adGroupMembershipTestBobDN},
	}
}

// ---------------------------------------------------------------------------
// Metadata / constructor
// ---------------------------------------------------------------------------

func TestADGroupMembershipDataSource_Metadata(t *testing.T) {
	d := &windowsADGroupMembershipDataSource{}
	resp := &datasource.MetadataResponse{}
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_ad_group_membership" {
		t.Errorf("TypeName = %q, want windows_ad_group_membership", resp.TypeName)
	}
}

func TestADGroupMembershipDataSource_Constructor_NotNil(t *testing.T) {
	ds := NewWindowsADGroupMembershipDataSource()
	if ds == nil {
		t.Fatal("NewWindowsADGroupMembershipDataSource() returned nil")
	}
	if _, ok := ds.(*windowsADGroupMembershipDataSource); !ok {
		t.Fatalf("constructor returned %T, want *windowsADGroupMembershipDataSource", ds)
	}
	var _ datasource.DataSource = (*windowsADGroupMembershipDataSource)(nil)
	var _ datasource.DataSourceWithConfigure = (*windowsADGroupMembershipDataSource)(nil)
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

func TestADGroupMembershipDataSource_Schema_HasAllAttributes(t *testing.T) {
	s := dsADGroupMembershipSchema(t)
	want := []string{"id", "group", "members", "timeouts"}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != len(want) {
		t.Errorf("schema has %d attributes, want exactly %d (%v)", len(s.Attributes), len(want), want)
	}
}

func TestADGroupMembershipDataSource_Schema_AttributeShape(t *testing.T) {
	s := dsADGroupMembershipSchema(t)

	groupAttr, ok := s.Attributes["group"].(datasourceschema.StringAttribute)
	if !ok {
		t.Fatalf("group is %T, want StringAttribute", s.Attributes["group"])
	}
	if !groupAttr.Required || groupAttr.Computed || groupAttr.Optional {
		t.Errorf("group must be Required only, got Required=%t Computed=%t Optional=%t",
			groupAttr.Required, groupAttr.Computed, groupAttr.Optional)
	}
	if len(groupAttr.Validators) == 0 {
		t.Error("group must carry the LengthAtLeast(1) validator")
	}

	membersAttr, ok := s.Attributes["members"].(datasourceschema.SetAttribute)
	if !ok {
		t.Fatalf("members is %T, want SetAttribute", s.Attributes["members"])
	}
	if !membersAttr.Computed || membersAttr.Required || membersAttr.Optional {
		t.Errorf("members must be Computed only, got Computed=%t Required=%t Optional=%t",
			membersAttr.Computed, membersAttr.Required, membersAttr.Optional)
	}
	if membersAttr.ElementType != types.StringType {
		t.Errorf("members element type = %v, want StringType", membersAttr.ElementType)
	}

	idAttr, ok := s.Attributes["id"].(datasourceschema.StringAttribute)
	if !ok {
		t.Fatalf("id is %T, want StringAttribute", s.Attributes["id"])
	}
	if !idAttr.Computed || idAttr.Required || idAttr.Optional {
		t.Errorf("id must be Computed only, got Computed=%t Required=%t Optional=%t",
			idAttr.Computed, idAttr.Required, idAttr.Optional)
	}
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Error("schema missing timeouts attribute")
	}
	if adGroupMembershipDSDefaultTimeout != 10*time.Minute {
		t.Errorf("default timeout = %v, want 10m (twin resource / windows_ad_group precedent)", adGroupMembershipDSDefaultTimeout)
	}
}

func TestADGroupMembershipDataSource_Schema_GroupValidators(t *testing.T) {
	s := dsADGroupMembershipSchema(t)
	groupAttr, ok := s.Attributes["group"].(datasourceschema.StringAttribute)
	if !ok {
		t.Fatalf("group is %T, want StringAttribute", s.Attributes["group"])
	}
	run := func(val types.String) bool {
		t.Helper()
		resp := &schemavalidator.StringResponse{}
		for _, v := range groupAttr.Validators {
			v.ValidateString(context.Background(), schemavalidator.StringRequest{
				Path:           path.Root("group"),
				PathExpression: path.MatchRoot("group"),
				ConfigValue:    val,
			}, resp)
		}
		return resp.Diagnostics.HasError()
	}
	if run(types.StringValue(adGroupMembershipTestGroupSAM)) {
		t.Error("non-empty group must pass")
	}
	if run(types.StringValue(adGroupMembershipTestGroupDN)) {
		t.Error("DN group must pass (form validity is proven by the lookup)")
	}
	if run(types.StringValue(adGroupMembershipTestGroupSID)) {
		t.Error("SID group must pass (form validity is proven by the lookup)")
	}
	if !run(types.StringValue("")) {
		t.Error("empty group must fail LengthAtLeast(1)")
	}
	if run(types.StringNull()) || run(types.StringUnknown()) {
		t.Error("null/unknown group must skip validation")
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestADGroupMembershipDataSource_Configure_Nil(t *testing.T) {
	d := &windowsADGroupMembershipDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData must be a silent no-op, got: %v", resp.Diagnostics)
	}
	if d.client != nil {
		t.Error("nil ProviderData must leave client unset")
	}
}

func TestADGroupMembershipDataSource_Configure_WrongType(t *testing.T) {
	d := &windowsADGroupMembershipDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong ProviderData type must error")
	}
}

func TestADGroupMembershipDataSource_Configure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{
		Host: "winad01", Username: "u", Password: "p",
		Timeout: 30 * time.Second, InsecureIgnoreHostKey: winclient.BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	d := &windowsADGroupMembershipDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Configure with client: %v", resp.Diagnostics)
	}
	if _, ok := d.client.(*winclient.ADGroupMembershipClientImpl); !ok {
		t.Errorf("client is %T, want *winclient.ADGroupMembershipClientImpl (twin resource client)", d.client)
	}
}

// ---------------------------------------------------------------------------
// Read — happy paths (through Import, never Read)
// ---------------------------------------------------------------------------

func TestADGroupMembershipDataSource_Read_HappyPath(t *testing.T) {
	ctx := context.Background()

	t.Run("by sAMAccountName maps Import result incl. id synthesis", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{importOut: dsADGroupMembershipImportState()}
		resp := dsADGroupMembershipDoRead(t, fake, map[string]tftypes.Value{
			"group": dsADGroupMembershipStr(adGroupMembershipTestGroupSAM),
		})
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected error: %v", dsADGroupMembershipJoinedDiags(resp))
		}
		// The twin-client wiring under test: Import, not Read.
		if fake.importCalls != 1 || fake.importIdentity != adGroupMembershipTestGroupSAM {
			t.Errorf("Import calls=%d identity=%q, want 1/%q", fake.importCalls, fake.importIdentity, adGroupMembershipTestGroupSAM)
		}
		if fake.readCalls != 0 || fake.createCalls != 0 || fake.updateCalls != 0 || fake.deleteCalls != 0 {
			t.Errorf("data source must only call Import, got read=%d create=%d update=%d delete=%d",
				fake.readCalls, fake.createCalls, fake.updateCalls, fake.deleteCalls)
		}

		m := dsADGroupMembershipStateModel(t, resp)
		if m.ID.ValueString() != adGroupMembershipTestGUID {
			t.Errorf("id = %q, want synthesized group objectGUID %q", m.ID.ValueString(), adGroupMembershipTestGUID)
		}
		if m.Group.ValueString() != adGroupMembershipTestGroupSAM {
			t.Errorf("group = %q, want the configured lookup key echoed verbatim", m.Group.ValueString())
		}
		wantMembers := []string{adGroupMembershipTestAliceDN, adGroupMembershipTestBobDN}
		sort.Strings(wantMembers)
		if got := dsADGroupMembershipSortedMembers(t, ctx, m); !reflect.DeepEqual(got, wantMembers) {
			t.Errorf("members = %v, want Import DNs verbatim %v", got, wantMembers)
		}
		if m.Members.IsNull() || m.Members.IsUnknown() {
			t.Error("members must be a known set")
		}
	})

	// Every accepted identity form reaches Import unchanged (trimmed only);
	// form resolution itself is the winclient's Import contract, already
	// covered in the winclient suite.
	for name, identity := range map[string]string{
		"distinguished name": adGroupMembershipTestGroupDN,
		"objectGUID":         adGroupMembershipTestGUID,
		"braced objectGUID":  "{" + strings.ToUpper(adGroupMembershipTestGUID) + "}",
		"SID":                adGroupMembershipTestGroupSID,
	} {
		t.Run("by "+name, func(t *testing.T) {
			fake := &fakeADGroupMembershipClient{importOut: dsADGroupMembershipImportState()}
			resp := dsADGroupMembershipDoRead(t, fake, map[string]tftypes.Value{
				"group": dsADGroupMembershipStr(identity),
			})
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected error: %v", dsADGroupMembershipJoinedDiags(resp))
			}
			if fake.importCalls != 1 || fake.importIdentity != identity || fake.readCalls != 0 {
				t.Errorf("Import calls=%d identity=%q readCalls=%d, want 1/%q/0",
					fake.importCalls, fake.importIdentity, fake.readCalls, identity)
			}
			m := dsADGroupMembershipStateModel(t, resp)
			if m.ID.ValueString() != adGroupMembershipTestGUID || m.Group.ValueString() != identity {
				t.Errorf("state id=%q group=%q, want %q / configured %q",
					m.ID.ValueString(), m.Group.ValueString(), adGroupMembershipTestGUID, identity)
			}
		})
	}

	t.Run("configured group is trimmed for Import but echoed verbatim in state", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{importOut: dsADGroupMembershipImportState()}
		resp := dsADGroupMembershipDoRead(t, fake, map[string]tftypes.Value{
			"group": dsADGroupMembershipStr("  " + adGroupMembershipTestGroupSAM + "  "),
		})
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected error: %v", dsADGroupMembershipJoinedDiags(resp))
		}
		if fake.importIdentity != adGroupMembershipTestGroupSAM {
			t.Errorf("Import identity = %q, want trimmed %q", fake.importIdentity, adGroupMembershipTestGroupSAM)
		}
		m := dsADGroupMembershipStateModel(t, resp)
		if m.Group.ValueString() != "  "+adGroupMembershipTestGroupSAM+"  " {
			t.Errorf("group = %q, want configured value echoed verbatim", m.Group.ValueString())
		}
	})

	t.Run("braced uppercase Import GUID is normalised in the synthesized id", func(t *testing.T) {
		st := dsADGroupMembershipImportState()
		st.ID = "{" + strings.ToUpper(adGroupMembershipTestGUID) + "}"
		fake := &fakeADGroupMembershipClient{importOut: st}
		resp := dsADGroupMembershipDoRead(t, fake, map[string]tftypes.Value{
			"group": dsADGroupMembershipStr(adGroupMembershipTestGroupSAM),
		})
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected error: %v", dsADGroupMembershipJoinedDiags(resp))
		}
		m := dsADGroupMembershipStateModel(t, resp)
		if m.ID.ValueString() != adGroupMembershipTestGUID {
			t.Errorf("id = %q, want unbraced lowercase %q", m.ID.ValueString(), adGroupMembershipTestGUID)
		}
	})

	t.Run("configured timeouts are preserved into state", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{importOut: dsADGroupMembershipImportState()}
		ds := &windowsADGroupMembershipDataSource{client: fake}
		cfg := dsConfigWithReadTimeout(t, dsADGroupMembershipConfig(t, map[string]tftypes.Value{
			"group": dsADGroupMembershipStr(adGroupMembershipTestGroupSAM),
		}), "8s")
		resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsADGroupMembershipSchema(t)}}
		ds.Read(ctx, datasource.ReadRequest{Config: cfg}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected error: %v", dsADGroupMembershipJoinedDiags(resp))
		}
		m := dsADGroupMembershipStateModel(t, resp)
		if m.Timeouts.IsNull() {
			t.Fatal("configured timeouts must be preserved, got null")
		}
		d, tdiags := m.Timeouts.Read(ctx, adGroupMembershipDSDefaultTimeout)
		if tdiags.HasError() || d != 8*time.Second {
			t.Errorf("state read timeout = %v (%v), want 8s from config", d, tdiags)
		}
	})
}

func TestADGroupMembershipDataSource_Read_EmptyGroupIsValid(t *testing.T) {
	ctx := context.Background()
	for name, members := range map[string][]string{
		"nil members":   nil,
		"empty members": {},
	} {
		t.Run(name, func(t *testing.T) {
			st := dsADGroupMembershipImportState()
			st.Members = members
			fake := &fakeADGroupMembershipClient{importOut: st}
			resp := dsADGroupMembershipDoRead(t, fake, map[string]tftypes.Value{
				"group": dsADGroupMembershipStr(adGroupMembershipTestGroupSAM),
			})
			if resp.Diagnostics.HasError() {
				t.Fatalf("existing empty group must succeed, got: %v", dsADGroupMembershipJoinedDiags(resp))
			}
			m := dsADGroupMembershipStateModel(t, resp)
			if m.ID.ValueString() != adGroupMembershipTestGUID {
				t.Errorf("id = %q, want group objectGUID (emptiness is data, not an error)", m.ID.ValueString())
			}
			if m.Members.IsNull() || m.Members.IsUnknown() {
				t.Fatal("members must be a known empty set, never null")
			}
			if got := dsADGroupMembershipSortedMembers(t, ctx, m); len(got) != 0 {
				t.Errorf("members = %v, want empty", got)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Read — not found (typed not_found and (nil, nil) both error, never silent)
// ---------------------------------------------------------------------------

func TestADGroupMembershipDataSource_Read_NotFound(t *testing.T) {
	assertNotFound := func(t *testing.T, resp *datasource.ReadResponse, identity string) {
		t.Helper()
		if !resp.Diagnostics.HasError() {
			t.Fatal("missing group must error in a data source (never a silent empty success)")
		}
		joined := dsADGroupMembershipJoinedDiags(resp)
		if !strings.Contains(joined, "not found") && !strings.Contains(joined, "not_found") {
			t.Errorf("diagnostic must carry a not_found / not found error: %q", joined)
		}
		if !strings.Contains(joined, "windows_ad_group_membership") || !strings.Contains(joined, identity) {
			t.Errorf("diagnostic must name the lookup key (group %q): %q", identity, joined)
		}
	}

	t.Run("typed not_found from Import", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{importErr: winclient.NewADGroupMembershipError(
			winclient.ADGroupMembershipErrorNotFound, "Cannot find an object with identity: ghostgrp", nil, nil)}
		resp := dsADGroupMembershipDoRead(t, fake, map[string]tftypes.Value{
			"group": dsADGroupMembershipStr("ghostgrp"),
		})
		if fake.importCalls != 1 || fake.readCalls != 0 {
			t.Errorf("Import calls=%d readCalls=%d, want 1/0", fake.importCalls, fake.readCalls)
		}
		assertNotFound(t, resp, "ghostgrp")
	})

	t.Run("nil result from Import without error", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{importOut: nil, importErr: nil}
		resp := dsADGroupMembershipDoRead(t, fake, map[string]tftypes.Value{
			"group": dsADGroupMembershipStr(adGroupMembershipTestGroupDN),
		})
		if fake.importCalls != 1 || fake.readCalls != 0 {
			t.Errorf("Import calls=%d readCalls=%d, want 1/0", fake.importCalls, fake.readCalls)
		}
		assertNotFound(t, resp, adGroupMembershipTestGroupDN)
	})
}

// ---------------------------------------------------------------------------
// Read — other errors surface their typed diagnostic, never as not-found
// ---------------------------------------------------------------------------

func TestADGroupMembershipDataSource_Read_OtherErrors(t *testing.T) {
	kinds := []winclient.ADGroupMembershipErrorKind{
		winclient.ADGroupMembershipErrorPermission,
		winclient.ADGroupMembershipErrorServerUnreachable,
		winclient.ADGroupMembershipErrorAuthentication,
		winclient.ADGroupMembershipErrorModuleMissing,
		winclient.ADGroupMembershipErrorUnknown,
	}
	for _, kind := range kinds {
		fake := &fakeADGroupMembershipClient{importErr: winclient.NewADGroupMembershipError(kind, "boom", nil, nil)}
		resp := dsADGroupMembershipDoRead(t, fake, map[string]tftypes.Value{
			"group": dsADGroupMembershipStr(adGroupMembershipTestGroupSAM),
		})
		if !resp.Diagnostics.HasError() {
			t.Errorf("kind %s must surface as an error", kind)
			continue
		}
		joined := dsADGroupMembershipJoinedDiags(resp)
		if !strings.Contains(joined, string(kind)) {
			t.Errorf("kind %s diagnostic must carry the kind: %q", kind, joined)
		}
		if strings.Contains(joined, "Data source not found") {
			t.Errorf("kind %s must not be disguised as not-found: %q", kind, joined)
		}
		if fake.importCalls != 1 || fake.readCalls != 0 {
			t.Errorf("kind %s: Import calls=%d readCalls=%d, want 1/0", kind, fake.importCalls, fake.readCalls)
		}
	}

	fake := &fakeADGroupMembershipClient{importErr: errors.New("plain failure")}
	resp := dsADGroupMembershipDoRead(t, fake, map[string]tftypes.Value{
		"group": dsADGroupMembershipStr(adGroupMembershipTestGroupSAM),
	})
	if !resp.Diagnostics.HasError() {
		t.Fatal("plain Import errors must surface")
	}
	joined := dsADGroupMembershipJoinedDiags(resp)
	if !strings.Contains(joined, "plain failure") {
		t.Errorf("plain errors must surface verbatim: %q", joined)
	}
	if strings.Contains(joined, "Data source not found") {
		t.Errorf("plain errors must not be disguised as not-found: %q", joined)
	}
}

// ---------------------------------------------------------------------------
// Read — guards (no lookup key) and timeout bounding
// ---------------------------------------------------------------------------

func TestADGroupMembershipDataSource_Read_NoLookupKey(t *testing.T) {
	for name, overrides := range map[string]map[string]tftypes.Value{
		"null group":       nil,
		"empty group":      {"group": dsADGroupMembershipStr("")},
		"whitespace group": {"group": dsADGroupMembershipStr("   ")},
	} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeADGroupMembershipClient{importOut: dsADGroupMembershipImportState()}
			resp := dsADGroupMembershipDoRead(t, fake, overrides)
			if !resp.Diagnostics.HasError() {
				t.Fatal("Read without a lookup key must error")
			}
			if !strings.Contains(dsADGroupMembershipJoinedDiags(resp), "no lookup key") {
				t.Errorf("diagnostic must explain the missing lookup key, got: %q", dsADGroupMembershipJoinedDiags(resp))
			}
			if fake.importCalls != 0 {
				t.Errorf("guard must make no remote call, got %d Import calls", fake.importCalls)
			}
		})
	}
}

// deadlineADGroupMembershipClientDS wraps the shared fake to capture the
// context deadline the data source Read executes under. It overrides Import
// (the method the data source actually calls), not Read.
type deadlineADGroupMembershipClientDS struct {
	*fakeADGroupMembershipClient
	deadline time.Time
	ok       bool
}

func (f *deadlineADGroupMembershipClientDS) Import(ctx context.Context, identity string) (*winclient.ADGroupMembershipState, error) {
	f.deadline, f.ok = ctx.Deadline()
	return f.fakeADGroupMembershipClient.Import(ctx, identity)
}

// TestADGroupMembershipDataSource_Read_BoundedByTimeouts verifies the data
// source Read runs under a deadline derived from `timeouts.read`:
// adGroupMembershipDSDefaultTimeout when the block is absent, the configured
// value when set.
func TestADGroupMembershipDataSource_Read_BoundedByTimeouts(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name       string
		customRead string // empty = absent timeouts block (default)
		want       time.Duration
	}{
		{"default", "", adGroupMembershipDSDefaultTimeout},
		{"custom", "8s", 8 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &deadlineADGroupMembershipClientDS{fakeADGroupMembershipClient: &fakeADGroupMembershipClient{
				importOut: dsADGroupMembershipImportState(),
			}}
			ds := &windowsADGroupMembershipDataSource{client: fake}
			cfg := dsADGroupMembershipConfig(t, map[string]tftypes.Value{
				"group": dsADGroupMembershipStr(adGroupMembershipTestGroupSAM),
			})
			if tc.customRead != "" {
				cfg = dsConfigWithReadTimeout(t, cfg, tc.customRead)
			}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsADGroupMembershipSchema(t)}}
			ds.Read(ctx, datasource.ReadRequest{Config: cfg}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected error: %v", dsADGroupMembershipJoinedDiags(resp))
			}
			if !fake.ok {
				t.Fatal("Read ran without a context deadline; timeouts.read is not bound")
			}
			if remaining := time.Until(fake.deadline); remaining <= 0 || remaining > tc.want {
				t.Errorf("Read deadline in %v, want (0, %v]", remaining, tc.want)
			}
			if fake.importCalls != 1 || fake.readCalls != 0 {
				t.Errorf("Import calls=%d readCalls=%d, want 1/0", fake.importCalls, fake.readCalls)
			}
		})
	}
}
