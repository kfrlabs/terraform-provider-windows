// Package provider — unit tests for windows_ad_group data source.
//
// These tests exercise the data source Metadata, Schema, ConfigValidators,
// Configure and Read handlers without SSH. The fakeADGroupClient defined in
// resource_windows_ad_group_test.go (same package) is reused: the data source
// deliberately reuses the twin resource's winclient.ADGroupClient, whose Read
// is already covered in internal/winclient/ad_group_client_impl_test.go.
//
// Edge cases covered:
//
//	Metadata / Constructor / Schema — lookup keys Optional+Computed,
//	                                    everything else Computed-only, no
//	                                    membership attributes
//	Read (happy, sam)             — lookup by sAMAccountName, full TF
//	                                    mapping incl. id/object_guid synthesis
//	Read (happy, DN)              — lookup by distinguished_name
//	Read (happy, GUID)            — braced/uppercase object_guid is
//	                                    normalised (unbraced lowercase)
//	Read (not_found)              — typed not_found and (nil,nil) both
//	                                    become a not-found error diagnostic
//	                                    naming the lookup key (never silent)
//	Read (other errors)           — typed errors surface their diagnostic,
//	                                    never as not-found
//	Read (guards)                 — no lookup key -> error, no remote call;
//	                                    timeouts.read bounds the Read context
package provider

import (
	"context"
	"errors"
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

func dsADGroupSchema(t *testing.T) datasourceschema.Schema {
	t.Helper()
	d := &windowsADGroupDataSource{}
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

func dsADGroupObjType(t *testing.T) tftypes.Object {
	t.Helper()
	typ := dsADGroupSchema(t).Type().TerraformType(context.Background())
	objTyp, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("schema terraform type = %T, want tftypes.Object", typ)
	}
	return objTyp
}

// dsADGroupObj builds a complete raw config object: every attribute null
// except any overrides.
func dsADGroupObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objTyp := dsADGroupObjType(t)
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

func dsADGroupConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{Schema: dsADGroupSchema(t), Raw: dsADGroupObj(t, overrides)}
}

func dsADGroupStr(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }

// dsADGroupDoRead drives one Read against fake with the given config overrides.
func dsADGroupDoRead(t *testing.T, fake winclient.ADGroupClient, overrides map[string]tftypes.Value) *datasource.ReadResponse {
	t.Helper()
	ds := &windowsADGroupDataSource{client: fake}
	cfg := dsADGroupConfig(t, overrides)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsADGroupSchema(t)}}
	ds.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	return resp
}

func dsADGroupStateModel(t *testing.T, resp *datasource.ReadResponse) windowsADGroupDataSourceModel {
	t.Helper()
	var m windowsADGroupDataSourceModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state: %v", diags)
	}
	return m
}

func dsADGroupJoinedDiags(resp *datasource.ReadResponse) string {
	return strings.Join(luDiagDetails(resp.Diagnostics), "\n")
}

// ---------------------------------------------------------------------------
// Metadata / constructor
// ---------------------------------------------------------------------------

func TestADGroupDataSource_Metadata(t *testing.T) {
	d := &windowsADGroupDataSource{}
	resp := &datasource.MetadataResponse{}
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_ad_group" {
		t.Errorf("TypeName = %q, want windows_ad_group", resp.TypeName)
	}
}

func TestADGroupDataSource_Constructor_NotNil(t *testing.T) {
	ds := NewWindowsADGroupDataSource()
	if ds == nil {
		t.Fatal("NewWindowsADGroupDataSource() returned nil")
	}
	if _, ok := ds.(*windowsADGroupDataSource); !ok {
		t.Fatalf("constructor returned %T, want *windowsADGroupDataSource", ds)
	}
	var _ datasource.DataSource = (*windowsADGroupDataSource)(nil)
	var _ datasource.DataSourceWithConfigure = (*windowsADGroupDataSource)(nil)
	var _ datasource.DataSourceWithConfigValidators = (*windowsADGroupDataSource)(nil)
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

func TestADGroupDataSource_Schema_HasAllAttributes(t *testing.T) {
	s := dsADGroupSchema(t)
	want := []string{
		"id", "sam_account_name", "distinguished_name", "object_guid",
		"name", "scope", "category", "path",
		"description", "display_name", "home_page", "managed_by",
		"sid", "timeouts",
	}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != len(want) {
		t.Errorf("schema has %d attributes, want %d", len(s.Attributes), len(want))
	}
	// No `name` lookup key and no membership attributes (out of scope).
	for _, k := range []string{"members", "member_of", "password_wo"} {
		if _, ok := s.Attributes[k]; ok {
			t.Errorf("data source must NOT expose %q", k)
		}
	}
}

func TestADGroupDataSource_Schema_OptionalComputedShape(t *testing.T) {
	s := dsADGroupSchema(t)
	strAttr := func(name string) datasourceschema.StringAttribute {
		t.Helper()
		a, ok := s.Attributes[name].(datasourceschema.StringAttribute)
		if !ok {
			t.Fatalf("%s is %T, want StringAttribute", name, s.Attributes[name])
		}
		return a
	}

	// Lookup keys: Optional+Computed (set by the user OR populated by read).
	for _, n := range []string{"sam_account_name", "distinguished_name", "object_guid"} {
		a := strAttr(n)
		if !a.Optional || !a.Computed || a.Required {
			t.Errorf("%s must be Optional+Computed, got Optional=%t Computed=%t Required=%t", n, a.Optional, a.Computed, a.Required)
		}
		if len(a.Validators) == 0 {
			t.Errorf("%s must carry validators", n)
		}
	}

	// Everything else (except timeouts): Computed only.
	for _, n := range []string{
		"id", "name", "scope", "category", "path",
		"description", "display_name", "home_page", "managed_by", "sid",
	} {
		a := strAttr(n)
		if !a.Computed || a.Optional || a.Required {
			t.Errorf("%s must be Computed only, got Optional=%t Computed=%t Required=%t", n, a.Optional, a.Computed, a.Required)
		}
	}
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Error("schema missing timeouts attribute")
	}
}

func TestADGroupDataSource_Schema_LookupKeyValidators(t *testing.T) {
	s := dsADGroupSchema(t)
	run := func(attr string, val types.String) bool {
		t.Helper()
		a, ok := s.Attributes[attr].(datasourceschema.StringAttribute)
		if !ok {
			t.Fatalf("%s is %T, want StringAttribute", attr, s.Attributes[attr])
		}
		resp := &schemavalidator.StringResponse{}
		for _, v := range a.Validators {
			v.ValidateString(context.Background(), schemavalidator.StringRequest{
				Path:           path.Root(attr),
				PathExpression: path.MatchRoot(attr),
				ConfigValue:    val,
			}, resp)
		}
		return resp.Diagnostics.HasError()
	}

	for _, attr := range []string{"sam_account_name", "distinguished_name", "object_guid"} {
		if run(attr, types.StringNull()) || run(attr, types.StringUnknown()) {
			t.Errorf("%s null/unknown must skip validation", attr)
		}
	}

	if run("sam_account_name", types.StringValue("developers")) {
		t.Error("valid sam_account_name must pass")
	}
	if !run("sam_account_name", types.StringValue("")) {
		t.Error("empty sam_account_name must fail")
	}
	if !run("sam_account_name", types.StringValue(strings.Repeat("a", 21))) {
		t.Error("21-char sam_account_name must fail LengthBetween(1,20)")
	}
	if !run("sam_account_name", types.StringValue(" developers")) {
		t.Error("leading-space sam_account_name must fail")
	}

	if run("distinguished_name", types.StringValue("CN=Developers,OU=Groups,DC=lab,DC=priv")) {
		t.Error("valid DN must pass")
	}
	if run("distinguished_name", types.StringValue(`CN=Team\, One,OU=Groups,DC=lab,DC=priv`)) {
		t.Error("DN with escaped comma must pass")
	}
	if !run("distinguished_name", types.StringValue("not-a-dn")) {
		t.Error("non-DN distinguished_name must fail")
	}
	if !run("distinguished_name", types.StringValue("")) {
		t.Error("empty distinguished_name must fail")
	}

	for _, good := range []string{
		adGroupTestGUID,
		strings.ToUpper(adGroupTestGUID),
		"{" + adGroupTestGUID + "}",
		"{" + strings.ToUpper(adGroupTestGUID) + "}",
	} {
		if run("object_guid", types.StringValue(good)) {
			t.Errorf("object_guid %q must pass", good)
		}
	}
	for _, bad := range []string{"", "not-a-guid", "b2c3d4e5-1111-2222-3333-44445555667", "{b2c3d4e5-1111-2222-3333-444455556677"} {
		if !run("object_guid", types.StringValue(bad)) {
			t.Errorf("object_guid %q must fail", bad)
		}
	}
}

// ---------------------------------------------------------------------------
// ConfigValidators — ExactlyOneOf(sam_account_name, distinguished_name, object_guid)
// ---------------------------------------------------------------------------

func TestADGroupDataSource_ConfigValidators_ExactlyOneOf(t *testing.T) {
	d := &windowsADGroupDataSource{}
	validators := d.ConfigValidators(context.Background())
	if len(validators) != 1 {
		t.Fatalf("ConfigValidators len = %d, want 1 (ExactlyOneOf)", len(validators))
	}
	desc := validators[0].Description(context.Background()) + "\n" + validators[0].MarkdownDescription(context.Background())
	for _, want := range []string{"sam_account_name", "distinguished_name", "object_guid"} {
		if !strings.Contains(desc, want) {
			t.Errorf("ExactlyOneOf description should mention %q, got: %q", want, desc)
		}
	}

	run := func(overrides map[string]tftypes.Value) bool {
		t.Helper()
		resp := &datasource.ValidateConfigResponse{}
		validators[0].ValidateDataSource(context.Background(), datasource.ValidateConfigRequest{
			Config: dsADGroupConfig(t, overrides),
		}, resp)
		return resp.Diagnostics.HasError()
	}

	if !run(nil) {
		t.Error("zero lookup keys must fail ExactlyOneOf")
	}
	for name, overrides := range map[string]map[string]tftypes.Value{
		"sam":  {"sam_account_name": dsADGroupStr("developers")},
		"dn":   {"distinguished_name": dsADGroupStr("CN=Developers,OU=Groups,DC=lab,DC=priv")},
		"guid": {"object_guid": dsADGroupStr(adGroupTestGUID)},
	} {
		if run(overrides) {
			t.Errorf("exactly-one lookup key (%s) must pass ExactlyOneOf", name)
		}
	}
	if !run(map[string]tftypes.Value{
		"sam_account_name":   dsADGroupStr("developers"),
		"distinguished_name": dsADGroupStr("CN=Developers,OU=Groups,DC=lab,DC=priv"),
	}) {
		t.Error("two lookup keys (sam+DN) must fail ExactlyOneOf")
	}
	if !run(map[string]tftypes.Value{
		"sam_account_name": dsADGroupStr("developers"),
		"object_guid":      dsADGroupStr(adGroupTestGUID),
	}) {
		t.Error("two lookup keys (sam+guid) must fail ExactlyOneOf")
	}
	if !run(map[string]tftypes.Value{
		"distinguished_name": dsADGroupStr("CN=Developers,OU=Groups,DC=lab,DC=priv"),
		"object_guid":        dsADGroupStr(adGroupTestGUID),
	}) {
		t.Error("two lookup keys (DN+guid) must fail ExactlyOneOf")
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestADGroupDataSource_Configure_Nil(t *testing.T) {
	d := &windowsADGroupDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData must be a silent no-op, got: %v", resp.Diagnostics)
	}
	if d.client != nil {
		t.Error("nil ProviderData must leave client unset")
	}
}

func TestADGroupDataSource_Configure_WrongType(t *testing.T) {
	d := &windowsADGroupDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong ProviderData type must error")
	}
}

func TestADGroupDataSource_Configure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{
		Host: "winad01", Username: "u", Password: "p",
		Timeout: 30 * time.Second, InsecureIgnoreHostKey: winclient.BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	d := &windowsADGroupDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Configure with client: %v", resp.Diagnostics)
	}
	if _, ok := d.client.(*winclient.ADGroupClientImpl); !ok {
		t.Errorf("client is %T, want *winclient.ADGroupClientImpl", d.client)
	}
}

// ---------------------------------------------------------------------------
// Pure helpers — lookup identity selection + GUID normalisation
// ---------------------------------------------------------------------------

func TestADGroupDataSource_LookupIdentity(t *testing.T) {
	str := func(s string) types.String { return types.StringValue(s) }
	cases := []struct {
		name      string
		config    windowsADGroupDataSourceModel
		wantKey   string
		wantIdent string
	}{
		{
			name:      "sam wins",
			config:    windowsADGroupDataSourceModel{SamAccountName: str("developers"), DistinguishedName: str("CN=X,DC=lab,DC=priv"), ObjectGUID: str(adGroupTestGUID)},
			wantKey:   "sam_account_name",
			wantIdent: "developers",
		},
		{
			name:      "dn when sam null",
			config:    windowsADGroupDataSourceModel{SamAccountName: types.StringNull(), DistinguishedName: str("CN=Developers,OU=Groups,DC=lab,DC=priv")},
			wantKey:   "distinguished_name",
			wantIdent: "CN=Developers,OU=Groups,DC=lab,DC=priv",
		},
		{
			name:      "dn when sam empty string",
			config:    windowsADGroupDataSourceModel{SamAccountName: str(""), DistinguishedName: str("CN=Developers,OU=Groups,DC=lab,DC=priv")},
			wantKey:   "distinguished_name",
			wantIdent: "CN=Developers,OU=Groups,DC=lab,DC=priv",
		},
		{
			name:      "guid when sam/dn unknown",
			config:    windowsADGroupDataSourceModel{SamAccountName: types.StringUnknown(), DistinguishedName: types.StringUnknown(), ObjectGUID: str(adGroupTestGUID)},
			wantKey:   "object_guid",
			wantIdent: adGroupTestGUID,
		},
		{
			name:      "braced uppercase guid normalised",
			config:    windowsADGroupDataSourceModel{ObjectGUID: str("{" + strings.ToUpper(adGroupTestGUID) + "}")},
			wantKey:   "object_guid",
			wantIdent: adGroupTestGUID,
		},
		{
			name:      "no key configured",
			config:    windowsADGroupDataSourceModel{SamAccountName: types.StringNull(), DistinguishedName: types.StringNull(), ObjectGUID: types.StringNull()},
			wantKey:   "",
			wantIdent: "",
		},
		{
			name:      "all empty strings count as unset",
			config:    windowsADGroupDataSourceModel{SamAccountName: str(""), DistinguishedName: str(""), ObjectGUID: str("")},
			wantKey:   "",
			wantIdent: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, identity := adGroupDSLookupIdentity(tc.config)
			if key != tc.wantKey || identity != tc.wantIdent {
				t.Errorf("got (%q, %q), want (%q, %q)", key, identity, tc.wantKey, tc.wantIdent)
			}
		})
	}
}

func TestADGroupDataSource_NormalizeObjectGUID(t *testing.T) {
	cases := []struct{ in, want string }{
		{adGroupTestGUID, adGroupTestGUID},
		{strings.ToUpper(adGroupTestGUID), adGroupTestGUID},
		{"{" + adGroupTestGUID + "}", adGroupTestGUID},
		{"{" + strings.ToUpper(adGroupTestGUID) + "}", adGroupTestGUID},
		{"  " + adGroupTestGUID + "  ", adGroupTestGUID},
		{"", ""},
	}
	for _, tc := range cases {
		if got := normalizeADGroupDSObjectGUID(tc.in); got != tc.want {
			t.Errorf("normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// Read — happy paths
// ---------------------------------------------------------------------------

func TestADGroupDataSource_Read_BySamAccountName_HappyPath(t *testing.T) {
	fake := &fakeADGroupClient{readOut: adGroupSampleADState()}
	resp := dsADGroupDoRead(t, fake, map[string]tftypes.Value{
		"sam_account_name": dsADGroupStr("developers"),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", dsADGroupJoinedDiags(resp))
	}
	if fake.readCalls != 1 || fake.readID != "developers" {
		t.Errorf("Read calls=%d identity=%q, want 1/developers", fake.readCalls, fake.readID)
	}

	m := dsADGroupStateModel(t, resp)
	if m.ID.ValueString() != adGroupTestGUID {
		t.Errorf("id = %q, want %q", m.ID.ValueString(), adGroupTestGUID)
	}
	if m.ObjectGUID.ValueString() != adGroupTestGUID {
		t.Errorf("object_guid = %q, want %q (id synthesis)", m.ObjectGUID.ValueString(), adGroupTestGUID)
	}
	if m.Name.ValueString() != "Developers" || m.SamAccountName.ValueString() != "developers" ||
		m.Scope.ValueString() != "Global" || m.Category.ValueString() != "Security" ||
		m.Path.ValueString() != "OU=Groups,DC=lab,DC=priv" ||
		m.Description.ValueString() != "old desc" || m.DisplayName.ValueString() != "Developers" ||
		m.HomePage.ValueString() != "https://example.test/devs" ||
		m.ManagedBy.ValueString() != "CN=Boss,OU=People,DC=lab,DC=priv" ||
		m.DistinguishedName.ValueString() != "CN=Developers,OU=Groups,DC=lab,DC=priv" ||
		m.SID.ValueString() != "S-1-5-21-111-222-333-1109" {
		t.Errorf("read mapping wrong: %+v", m)
	}
}

func TestADGroupDataSource_Read_ByDistinguishedName_HappyPath(t *testing.T) {
	fake := &fakeADGroupClient{readOut: adGroupSampleADState()}
	const dn = "CN=Developers,OU=Groups,DC=lab,DC=priv"
	resp := dsADGroupDoRead(t, fake, map[string]tftypes.Value{
		"distinguished_name": dsADGroupStr(dn),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", dsADGroupJoinedDiags(resp))
	}
	if fake.readID != dn {
		t.Errorf("Read identity = %q, want DN %q", fake.readID, dn)
	}
	m := dsADGroupStateModel(t, resp)
	if m.DistinguishedName.ValueString() != dn || m.ID.ValueString() != adGroupTestGUID {
		t.Errorf("state wrong: %+v", m)
	}
}

func TestADGroupDataSource_Read_ByObjectGUID_HappyPath(t *testing.T) {
	fake := &fakeADGroupClient{readOut: adGroupSampleADState()}
	resp := dsADGroupDoRead(t, fake, map[string]tftypes.Value{
		"object_guid": dsADGroupStr("{" + strings.ToUpper(adGroupTestGUID) + "}"),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", dsADGroupJoinedDiags(resp))
	}
	if fake.readID != adGroupTestGUID {
		t.Errorf("Read identity = %q, want normalized GUID %q", fake.readID, adGroupTestGUID)
	}
	m := dsADGroupStateModel(t, resp)
	if m.ObjectGUID.ValueString() != adGroupTestGUID || m.ID.ValueString() != adGroupTestGUID {
		t.Errorf("object_guid/id = %q/%q, want normalized GUID", m.ObjectGUID.ValueString(), m.ID.ValueString())
	}
}

// ---------------------------------------------------------------------------
// Read — not found / other errors / guards
// ---------------------------------------------------------------------------

func TestADGroupDataSource_Read_NotFound_TypedError(t *testing.T) {
	fake := &fakeADGroupClient{readErr: winclient.NewADGroupError(winclient.ADGroupErrorNotFound, "Cannot find an object", nil, nil)}
	resp := dsADGroupDoRead(t, fake, map[string]tftypes.Value{
		"sam_account_name": dsADGroupStr("ghostgrp"),
	})
	if !resp.Diagnostics.HasError() {
		t.Fatal("not-found data source read must error (never silently remove state)")
	}
	joined := dsADGroupJoinedDiags(resp)
	if !strings.Contains(joined, "sam_account_name") || !strings.Contains(joined, "ghostgrp") {
		t.Errorf("not-found diagnostic must name the lookup key: %q", joined)
	}
}

func TestADGroupDataSource_Read_NotFound_NilResult(t *testing.T) {
	fake := &fakeADGroupClient{readOut: nil, readErr: nil}
	resp := dsADGroupDoRead(t, fake, map[string]tftypes.Value{
		"object_guid": dsADGroupStr(adGroupTestGUID),
	})
	if !resp.Diagnostics.HasError() {
		t.Fatal("(nil, nil) read must error as not found in a data source")
	}
	joined := dsADGroupJoinedDiags(resp)
	if !strings.Contains(joined, "object_guid") {
		t.Errorf("diagnostic must name the lookup key: %q", joined)
	}
}

func TestADGroupDataSource_Read_OtherErrors(t *testing.T) {
	kinds := []winclient.ADGroupErrorKind{
		winclient.ADGroupErrorPermission,
		winclient.ADGroupErrorServerUnreachable,
		winclient.ADGroupErrorAuthentication,
		winclient.ADGroupErrorModuleMissing,
		winclient.ADGroupErrorUnknown,
	}
	for _, kind := range kinds {
		fake := &fakeADGroupClient{readErr: winclient.NewADGroupError(kind, "boom", nil, nil)}
		resp := dsADGroupDoRead(t, fake, map[string]tftypes.Value{
			"sam_account_name": dsADGroupStr("developers"),
		})
		if !resp.Diagnostics.HasError() {
			t.Errorf("kind %s must surface as an error", kind)
			continue
		}
		if !strings.Contains(dsADGroupJoinedDiags(resp), string(kind)) {
			t.Errorf("kind %s diagnostic must carry the kind: %q", kind, dsADGroupJoinedDiags(resp))
		}
	}

	fake := &fakeADGroupClient{readErr: errors.New("plain failure")}
	resp := dsADGroupDoRead(t, fake, map[string]tftypes.Value{
		"sam_account_name": dsADGroupStr("developers"),
	})
	if !resp.Diagnostics.HasError() || !strings.Contains(dsADGroupJoinedDiags(resp), "plain failure") {
		t.Errorf("plain errors must surface verbatim: %v", resp.Diagnostics)
	}
}

func TestADGroupDataSource_Read_NoLookupKey(t *testing.T) {
	for name, overrides := range map[string]map[string]tftypes.Value{
		"all null":  nil,
		"all empty": {"sam_account_name": dsADGroupStr(""), "distinguished_name": dsADGroupStr(""), "object_guid": dsADGroupStr("")},
		"sam empty": {"sam_account_name": dsADGroupStr("")},
	} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeADGroupClient{readOut: adGroupSampleADState()}
			resp := dsADGroupDoRead(t, fake, overrides)
			if !resp.Diagnostics.HasError() {
				t.Fatal("Read without a lookup key must error")
			}
			if !strings.Contains(dsADGroupJoinedDiags(resp), "No lookup key") {
				t.Errorf("diagnostic must explain the missing lookup key, got: %q", dsADGroupJoinedDiags(resp))
			}
			if fake.readCalls != 0 {
				t.Errorf("guard must make no remote call, got %d calls", fake.readCalls)
			}
		})
	}
}

// deadlineADGroupClientDS wraps the shared fake to capture the context
// deadline the data source Read executes under.
type deadlineADGroupClientDS struct {
	*fakeADGroupClient
	deadline time.Time
	ok       bool
}

func (f *deadlineADGroupClientDS) Read(ctx context.Context, id string) (*winclient.ADGroupState, error) {
	f.deadline, f.ok = ctx.Deadline()
	return f.fakeADGroupClient.Read(ctx, id)
}

// TestADGroupDataSource_Read_BoundedByTimeouts verifies the data source Read
// runs under a deadline derived from `timeouts.read`:
// adGroupDSDefaultTimeout when the block is absent, the configured value
// when set.
func TestADGroupDataSource_Read_BoundedByTimeouts(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name       string
		customRead string // empty = absent timeouts block (default)
		want       time.Duration
	}{
		{"default", "", adGroupDSDefaultTimeout},
		{"custom", "8s", 8 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &deadlineADGroupClientDS{fakeADGroupClient: &fakeADGroupClient{
				readOut: adGroupSampleADState(),
			}}
			ds := &windowsADGroupDataSource{client: fake}
			cfg := dsADGroupConfig(t, map[string]tftypes.Value{
				"sam_account_name": dsADGroupStr("developers"),
			})
			if tc.customRead != "" {
				cfg = dsConfigWithReadTimeout(t, cfg, tc.customRead)
			}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsADGroupSchema(t)}}
			ds.Read(ctx, datasource.ReadRequest{Config: cfg}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected error: %v", dsADGroupJoinedDiags(resp))
			}
			if !fake.ok {
				t.Fatal("Read ran without a context deadline; timeouts.read is not bound")
			}
			if remaining := time.Until(fake.deadline); remaining <= 0 || remaining > tc.want {
				t.Errorf("Read deadline in %v, want (0, %v]", remaining, tc.want)
			}
		})
	}
}

// TestADGroupDataSource_ModelFromState_Direct pins adGroupDSModelFromState
// without the Read handler (id/object_guid synthesis).
func TestADGroupDataSource_ModelFromState_Direct(t *testing.T) {
	st := adGroupSampleADState()
	m := adGroupDSModelFromState(st)
	if m.ID.ValueString() != adGroupTestGUID || m.ObjectGUID.ValueString() != adGroupTestGUID {
		t.Errorf("id/object_guid = %q/%q, want %q", m.ID.ValueString(), m.ObjectGUID.ValueString(), adGroupTestGUID)
	}
	if m.Scope.ValueString() != "Global" || m.Category.ValueString() != "Security" ||
		m.ManagedBy.ValueString() != "CN=Boss,OU=People,DC=lab,DC=priv" {
		t.Errorf("model mapping wrong: %+v", m)
	}
}
