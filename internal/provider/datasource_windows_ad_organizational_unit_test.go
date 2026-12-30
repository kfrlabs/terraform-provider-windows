// Package provider — unit tests for windows_ad_organizational_unit data source.
//
// These tests exercise the data source Metadata, Schema,
// ConfigValidators, Configure and Read handlers without SSH. The
// fakeADOrganizationalUnitClient defined in
// resource_windows_ad_organizational_unit_test.go (same package) is
// reused: the data source deliberately reuses the twin resource's
// winclient.ADOrganizationalUnitClient, whose Read is already covered
// in internal/winclient/ad_organizational_unit_client_impl_test.go.
//
// Edge cases covered:
//
//	Metadata / Constructor / Schema — 15 attributes, lookup keys
//	                                    Optional+Computed, rest Computed-only
//	Read (happy, DN / GUID)         — full mapping incl. id/object_guid
//	                                    synthesis; braced GUID normalised
//	Read (not_found)                — typed not_found and (nil,nil) both
//	                                    become a not-found error naming
//	                                    the lookup key (never silent)
//	Read (other errors)             — permission etc. surface as-is,
//	                                    never as not-found
//	Read (guards)                   — no lookup key -> error, no call;
//	                                    timeouts.read bounds the deadline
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

func dsADOrgUnitSchema(t *testing.T) datasourceschema.Schema {
	t.Helper()
	d := &windowsADOrganizationalUnitDataSource{}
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

func dsADOrgUnitObjType(t *testing.T) tftypes.Object {
	t.Helper()
	typ := dsADOrgUnitSchema(t).Type().TerraformType(context.Background())
	objTyp, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("schema terraform type = %T, want tftypes.Object", typ)
	}
	return objTyp
}

func dsADOrgUnitObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objTyp := dsADOrgUnitObjType(t)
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

func dsADOrgUnitConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{Schema: dsADOrgUnitSchema(t), Raw: dsADOrgUnitObj(t, overrides)}
}

func dsADOrgUnitStr(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }

func dsADOrgUnitDoRead(t *testing.T, fake winclient.ADOrganizationalUnitClient, overrides map[string]tftypes.Value) *datasource.ReadResponse {
	t.Helper()
	ds := &windowsADOrganizationalUnitDataSource{client: fake}
	cfg := dsADOrgUnitConfig(t, overrides)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsADOrgUnitSchema(t)}}
	ds.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	return resp
}

func dsADOrgUnitStateModel(t *testing.T, resp *datasource.ReadResponse) windowsADOrganizationalUnitDataSourceModel {
	t.Helper()
	var m windowsADOrganizationalUnitDataSourceModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state: %v", diags)
	}
	return m
}

func dsADOrgUnitJoinedDiags(resp *datasource.ReadResponse) string {
	return strings.Join(luDiagDetails(resp.Diagnostics), "\n")
}

// ---------------------------------------------------------------------------
// Metadata / constructor
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitDataSource_Metadata(t *testing.T) {
	d := &windowsADOrganizationalUnitDataSource{}
	resp := &datasource.MetadataResponse{}
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_ad_organizational_unit" {
		t.Errorf("TypeName = %q, want windows_ad_organizational_unit", resp.TypeName)
	}
}

func TestADOrganizationalUnitDataSource_Constructor_NotNil(t *testing.T) {
	ds := NewWindowsADOrganizationalUnitDataSource()
	if ds == nil {
		t.Fatal("NewWindowsADOrganizationalUnitDataSource() returned nil")
	}
	if _, ok := ds.(*windowsADOrganizationalUnitDataSource); !ok {
		t.Fatalf("constructor returned %T, want *windowsADOrganizationalUnitDataSource", ds)
	}
	var _ datasource.DataSource = (*windowsADOrganizationalUnitDataSource)(nil)
	var _ datasource.DataSourceWithConfigure = (*windowsADOrganizationalUnitDataSource)(nil)
	var _ datasource.DataSourceWithConfigValidators = (*windowsADOrganizationalUnitDataSource)(nil)
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitDataSource_Schema_HasAllAttributes(t *testing.T) {
	s := dsADOrgUnitSchema(t)
	want := []string{
		"id", "distinguished_name", "object_guid", "name", "path",
		"description", "display_name", "managed_by", "street_address",
		"city", "state", "postal_code", "country",
		"protected_from_accidental_deletion", "timeouts",
	}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != len(want) {
		t.Errorf("schema has %d attributes, want %d", len(s.Attributes), len(want))
	}
}

func TestADOrganizationalUnitDataSource_Schema_OptionalComputedShape(t *testing.T) {
	s := dsADOrgUnitSchema(t)
	strAttr := func(name string) datasourceschema.StringAttribute {
		t.Helper()
		a, ok := s.Attributes[name].(datasourceschema.StringAttribute)
		if !ok {
			t.Fatalf("%s is %T, want StringAttribute", name, s.Attributes[name])
		}
		return a
	}
	for _, n := range []string{"distinguished_name", "object_guid"} {
		a := strAttr(n)
		if !a.Optional || !a.Computed || a.Required {
			t.Errorf("%s must be Optional+Computed, got Optional=%t Computed=%t Required=%t", n, a.Optional, a.Computed, a.Required)
		}
		if len(a.Validators) == 0 {
			t.Errorf("%s must carry validators", n)
		}
	}
	for _, n := range []string{
		"id", "name", "path", "description", "display_name", "managed_by",
		"street_address", "city", "state", "postal_code", "country",
	} {
		a := strAttr(n)
		if !a.Computed || a.Optional || a.Required {
			t.Errorf("%s must be Computed only, got Optional=%t Computed=%t Required=%t", n, a.Optional, a.Computed, a.Required)
		}
	}
	prot, ok := s.Attributes["protected_from_accidental_deletion"].(datasourceschema.BoolAttribute)
	if !ok {
		t.Fatalf("protected_from_accidental_deletion is %T, want BoolAttribute", s.Attributes["protected_from_accidental_deletion"])
	}
	if !prot.Computed || prot.Optional || prot.Required {
		t.Error("protected_from_accidental_deletion must be Computed only")
	}
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Error("schema missing timeouts attribute")
	}
}

func TestADOrganizationalUnitDataSource_Schema_LookupKeyValidators(t *testing.T) {
	s := dsADOrgUnitSchema(t)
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
	for _, attr := range []string{"distinguished_name", "object_guid"} {
		if run(attr, types.StringNull()) || run(attr, types.StringUnknown()) {
			t.Errorf("%s null/unknown must skip validation", attr)
		}
	}

	// distinguished_name: LengthAtLeast(1) + DN regex (escaped commas ok).
	if run("distinguished_name", types.StringValue("OU=Sales,DC=lab,DC=priv")) {
		t.Error("valid DN must pass")
	}
	if run("distinguished_name", types.StringValue(`OU=Sales\, EMEA,DC=lab,DC=priv`)) {
		t.Error("DN with escaped comma must pass")
	}
	for _, bad := range []string{"", "not-a-dn", adOrgUnitTestGUID} {
		if !run("distinguished_name", types.StringValue(bad)) {
			t.Errorf("distinguished_name %q must fail", bad)
		}
	}

	// object_guid: LengthAtLeast(1) + GUID regex (braced or unbraced).
	for _, good := range []string{
		adOrgUnitTestGUID,
		strings.ToUpper(adOrgUnitTestGUID),
		"{" + adOrgUnitTestGUID + "}",
		"{" + strings.ToUpper(adOrgUnitTestGUID) + "}",
	} {
		if run("object_guid", types.StringValue(good)) {
			t.Errorf("object_guid %q must pass", good)
		}
	}
	for _, bad := range []string{"", "not-a-guid", "OU=Sales,DC=lab,DC=priv", "{b2c3d4e5-2222-3333-4444-555566667777"} {
		if !run("object_guid", types.StringValue(bad)) {
			t.Errorf("object_guid %q must fail", bad)
		}
	}
}

// ---------------------------------------------------------------------------
// ConfigValidators — ExactlyOneOf(distinguished_name, object_guid)
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitDataSource_ConfigValidators_ExactlyOneOf(t *testing.T) {
	d := &windowsADOrganizationalUnitDataSource{}
	validators := d.ConfigValidators(context.Background())
	if len(validators) != 1 {
		t.Fatalf("ConfigValidators len = %d, want 1 (ExactlyOneOf)", len(validators))
	}
	desc := validators[0].Description(context.Background()) + "\n" + validators[0].MarkdownDescription(context.Background())
	for _, want := range []string{"distinguished_name", "object_guid"} {
		if !strings.Contains(desc, want) {
			t.Errorf("ExactlyOneOf description should mention %q, got: %q", want, desc)
		}
	}
	run := func(overrides map[string]tftypes.Value) bool {
		t.Helper()
		resp := &datasource.ValidateConfigResponse{}
		validators[0].ValidateDataSource(context.Background(), datasource.ValidateConfigRequest{
			Config: dsADOrgUnitConfig(t, overrides),
		}, resp)
		return resp.Diagnostics.HasError()
	}
	if !run(nil) {
		t.Error("zero lookup keys must fail ExactlyOneOf")
	}
	for name, overrides := range map[string]map[string]tftypes.Value{
		"dn":   {"distinguished_name": dsADOrgUnitStr("OU=Sales,DC=lab,DC=priv")},
		"guid": {"object_guid": dsADOrgUnitStr(adOrgUnitTestGUID)},
	} {
		if run(overrides) {
			t.Errorf("exactly-one lookup key (%s) must pass ExactlyOneOf", name)
		}
	}
	if !run(map[string]tftypes.Value{
		"distinguished_name": dsADOrgUnitStr("OU=Sales,DC=lab,DC=priv"),
		"object_guid":        dsADOrgUnitStr(adOrgUnitTestGUID),
	}) {
		t.Error("two lookup keys (DN+guid) must fail ExactlyOneOf")
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitDataSource_Configure(t *testing.T) {
	d := &windowsADOrganizationalUnitDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() || d.client != nil {
		t.Error("nil ProviderData must be a silent no-op")
	}

	d2 := &windowsADOrganizationalUnitDataSource{}
	resp2 := &datasource.ConfigureResponse{}
	d2.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: "not-a-client"}, resp2)
	if !resp2.Diagnostics.HasError() {
		t.Error("wrong ProviderData type must error")
	}

	c, err := winclient.New(winclient.Config{
		Host: "winad01", Username: "u", Password: "p",
		Timeout: 30 * time.Second, InsecureIgnoreHostKey: winclient.BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	d3 := &windowsADOrganizationalUnitDataSource{}
	resp3 := &datasource.ConfigureResponse{}
	d3.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: c}, resp3)
	if resp3.Diagnostics.HasError() {
		t.Fatalf("Configure with client: %v", resp3.Diagnostics)
	}
	if _, ok := d3.client.(*winclient.ADOrganizationalUnitClientImpl); !ok {
		t.Errorf("client is %T, want *winclient.ADOrganizationalUnitClientImpl", d3.client)
	}
}

// ---------------------------------------------------------------------------
// Pure helper — lookup identity selection
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitDataSource_LookupIdentity(t *testing.T) {
	str := func(s string) types.String { return types.StringValue(s) }
	cases := []struct {
		name      string
		config    windowsADOrganizationalUnitDataSourceModel
		wantKey   string
		wantIdent string
	}{
		{
			name:      "dn wins",
			config:    windowsADOrganizationalUnitDataSourceModel{DistinguishedName: str("OU=Sales,DC=lab,DC=priv"), ObjectGUID: str(adOrgUnitTestGUID)},
			wantKey:   "distinguished_name",
			wantIdent: "OU=Sales,DC=lab,DC=priv",
		},
		{
			name:      "dn when guid only empty",
			config:    windowsADOrganizationalUnitDataSourceModel{DistinguishedName: str("OU=Sales,DC=lab,DC=priv"), ObjectGUID: str("")},
			wantKey:   "distinguished_name",
			wantIdent: "OU=Sales,DC=lab,DC=priv",
		},
		{
			name:      "guid when dn null",
			config:    windowsADOrganizationalUnitDataSourceModel{DistinguishedName: types.StringNull(), ObjectGUID: str(adOrgUnitTestGUID)},
			wantKey:   "object_guid",
			wantIdent: adOrgUnitTestGUID,
		},
		{
			name:      "guid when dn empty string",
			config:    windowsADOrganizationalUnitDataSourceModel{DistinguishedName: str(""), ObjectGUID: str(adOrgUnitTestGUID)},
			wantKey:   "object_guid",
			wantIdent: adOrgUnitTestGUID,
		},
		{
			name:      "braced uppercase guid normalised",
			config:    windowsADOrganizationalUnitDataSourceModel{ObjectGUID: str("{" + strings.ToUpper(adOrgUnitTestGUID) + "}")},
			wantKey:   "object_guid",
			wantIdent: adOrgUnitTestGUID,
		},
		{
			name:      "no key configured",
			config:    windowsADOrganizationalUnitDataSourceModel{DistinguishedName: types.StringNull(), ObjectGUID: types.StringNull()},
			wantKey:   "",
			wantIdent: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, identity := adOrganizationalUnitDSLookupIdentity(tc.config)
			if key != tc.wantKey || identity != tc.wantIdent {
				t.Errorf("got (%q, %q), want (%q, %q)", key, identity, tc.wantKey, tc.wantIdent)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Read — happy paths
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitDataSource_Read_ByDistinguishedName_HappyPath(t *testing.T) {
	st := adOrgUnitSampleState()
	fake := &fakeADOrganizationalUnitClient{readOut: st}
	resp := dsADOrgUnitDoRead(t, fake, map[string]tftypes.Value{
		"distinguished_name": dsADOrgUnitStr(st.DistinguishedName),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", dsADOrgUnitJoinedDiags(resp))
	}
	if fake.readCalls != 1 || fake.readID != st.DistinguishedName {
		t.Errorf("Read calls=%d identity=%q, want 1/%q", fake.readCalls, fake.readID, st.DistinguishedName)
	}
	m := dsADOrgUnitStateModel(t, resp)
	// id synthesis: id == object_guid == unbraced lowercase GUID.
	if m.ID.ValueString() != adOrgUnitTestGUID || m.ObjectGUID.ValueString() != adOrgUnitTestGUID {
		t.Errorf("id/object_guid = %q/%q, want %q", m.ID.ValueString(), m.ObjectGUID.ValueString(), adOrgUnitTestGUID)
	}
	for _, tc := range []struct{ name, got, want string }{
		{"distinguished_name", m.DistinguishedName.ValueString(), st.DistinguishedName},
		{"name", m.Name.ValueString(), st.Name},
		{"path", m.Path.ValueString(), st.Path},
		{"description", m.Description.ValueString(), st.Description},
		{"display_name", m.DisplayName.ValueString(), st.DisplayName},
		{"managed_by", m.ManagedBy.ValueString(), st.ManagedBy},
		{"street_address", m.StreetAddress.ValueString(), st.StreetAddress},
		{"city", m.City.ValueString(), st.City},
		{"state", m.State.ValueString(), st.State},
		{"postal_code", m.PostalCode.ValueString(), st.PostalCode},
		{"country", m.Country.ValueString(), st.Country},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}
	if !m.ProtectedFromAccidentalDeletion.ValueBool() {
		t.Error("protected_from_accidental_deletion must propagate true")
	}

	// Unprotected propagation.
	st.Protected = false
	fake2 := &fakeADOrganizationalUnitClient{readOut: st}
	resp2 := dsADOrgUnitDoRead(t, fake2, map[string]tftypes.Value{
		"distinguished_name": dsADOrgUnitStr(st.DistinguishedName),
	})
	if resp2.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", dsADOrgUnitJoinedDiags(resp2))
	}
	if dsADOrgUnitStateModel(t, resp2).ProtectedFromAccidentalDeletion.ValueBool() {
		t.Error("protected_from_accidental_deletion must propagate false")
	}
}

func TestADOrganizationalUnitDataSource_Read_ByObjectGUID_HappyPath(t *testing.T) {
	for _, tc := range []struct{ name, config string }{
		{"unbraced lowercase", adOrgUnitTestGUID},
		{"unbraced uppercase", strings.ToUpper(adOrgUnitTestGUID)},
		{"braced uppercase", "{" + strings.ToUpper(adOrgUnitTestGUID) + "}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := adOrgUnitSampleState()
			fake := &fakeADOrganizationalUnitClient{readOut: st}
			resp := dsADOrgUnitDoRead(t, fake, map[string]tftypes.Value{
				"object_guid": dsADOrgUnitStr(tc.config),
			})
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected error: %v", dsADOrgUnitJoinedDiags(resp))
			}
			if fake.readID != adOrgUnitTestGUID {
				t.Errorf("Read identity = %q, want normalised %q", fake.readID, adOrgUnitTestGUID)
			}
			m := dsADOrgUnitStateModel(t, resp)
			if m.ID.ValueString() != adOrgUnitTestGUID || m.ObjectGUID.ValueString() != adOrgUnitTestGUID {
				t.Errorf("id/object_guid = %q/%q, want %q", m.ID.ValueString(), m.ObjectGUID.ValueString(), adOrgUnitTestGUID)
			}
			if m.DistinguishedName.ValueString() != st.DistinguishedName {
				t.Errorf("distinguished_name must be populated by read, got %q", m.DistinguishedName.ValueString())
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Read — not_found (typed error and (nil, nil))
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitDataSource_Read_NotFound(t *testing.T) {
	cases := []struct {
		name      string
		overrides map[string]tftypes.Value
		wantKey   string
		wantIdent string
	}{
		{
			name:      "by dn",
			overrides: map[string]tftypes.Value{"distinguished_name": dsADOrgUnitStr("OU=Ghost,DC=lab,DC=priv")},
			wantKey:   "distinguished_name",
			wantIdent: "OU=Ghost,DC=lab,DC=priv",
		},
		{
			name:      "by braced guid names normalised identity",
			overrides: map[string]tftypes.Value{"object_guid": dsADOrgUnitStr("{" + strings.ToUpper(adOrgUnitTestGUID) + "}")},
			wantKey:   "object_guid",
			wantIdent: adOrgUnitTestGUID,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name+" typed", func(t *testing.T) {
			fake := &fakeADOrganizationalUnitClient{
				readErr: winclient.NewADOrganizationalUnitError(winclient.ADOrganizationalUnitErrorNotFound, "OU not found", nil, nil),
			}
			resp := dsADOrgUnitDoRead(t, fake, tc.overrides)
			if !resp.Diagnostics.HasError() {
				t.Fatal("typed not_found must produce an error diagnostic (data sources never remove silently)")
			}
			joined := dsADOrgUnitJoinedDiags(resp)
			if !strings.Contains(joined, "not found") {
				t.Errorf("diagnostic must be a not_found error, got: %q", joined)
			}
			if !strings.Contains(joined, tc.wantKey) || !strings.Contains(joined, tc.wantIdent) {
				t.Errorf("diagnostic must name the lookup key %s %q, got: %q", tc.wantKey, tc.wantIdent, joined)
			}
		})
		t.Run(tc.name+" nil result", func(t *testing.T) {
			fake := &fakeADOrganizationalUnitClient{readOut: nil, readErr: nil}
			resp := dsADOrgUnitDoRead(t, fake, tc.overrides)
			if !resp.Diagnostics.HasError() {
				t.Fatal("(nil, nil) from the twin client must produce a not-found error diagnostic")
			}
			if !strings.Contains(dsADOrgUnitJoinedDiags(resp), "not found") {
				t.Errorf("unexpected diagnostic: %q", dsADOrgUnitJoinedDiags(resp))
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Read — other errors surface their diagnostic (never as not-found)
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitDataSource_Read_OtherErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		wantSub string
	}{
		{"permission denied", winclient.NewADOrganizationalUnitError(winclient.ADOrganizationalUnitErrorPermission, "access denied", errors.New("cause-detail"), nil), "permission_denied"},
		{"module missing", winclient.NewADOrganizationalUnitError(winclient.ADOrganizationalUnitErrorModuleMissing, "RSAT module missing", nil, nil), "module_missing"},
		{"plain transport error", errors.New("dial tcp: i/o timeout"), "i/o timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeADOrganizationalUnitClient{readErr: tc.err}
			resp := dsADOrgUnitDoRead(t, fake, map[string]tftypes.Value{
				"distinguished_name": dsADOrgUnitStr("OU=Sales,DC=lab,DC=priv"),
			})
			if !resp.Diagnostics.HasError() {
				t.Fatal("client errors must produce an error diagnostic")
			}
			joined := dsADOrgUnitJoinedDiags(resp)
			if !strings.Contains(joined, tc.wantSub) {
				t.Errorf("diagnostic missing %q, got: %q", tc.wantSub, joined)
			}
			if strings.Contains(joined, "Data source not found") {
				t.Errorf("non-not_found error must not surface as not-found, got: %q", joined)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Read — guards (no lookup key; timeouts bounding)
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitDataSource_Read_NoLookupKey(t *testing.T) {
	for name, overrides := range map[string]map[string]tftypes.Value{
		"all null":  nil,
		"all empty": {"distinguished_name": dsADOrgUnitStr(""), "object_guid": dsADOrgUnitStr("")},
	} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeADOrganizationalUnitClient{readOut: adOrgUnitSampleState()}
			resp := dsADOrgUnitDoRead(t, fake, overrides)
			if !resp.Diagnostics.HasError() {
				t.Fatal("Read without a lookup key must error")
			}
			if !strings.Contains(dsADOrgUnitJoinedDiags(resp), "no lookup key") {
				t.Errorf("diagnostic must explain the missing lookup key, got: %q", dsADOrgUnitJoinedDiags(resp))
			}
			if fake.readCalls != 0 {
				t.Errorf("guard must make no remote call, got %d calls", fake.readCalls)
			}
		})
	}
}

// deadlineADOrgUnitClientDS wraps the shared fake to capture the
// context deadline the data source Read executes under.
type deadlineADOrgUnitClientDS struct {
	*fakeADOrganizationalUnitClient
	deadline time.Time
	ok       bool
}

func (f *deadlineADOrgUnitClientDS) Read(ctx context.Context, id string) (*winclient.ADOrganizationalUnitState, error) {
	f.deadline, f.ok = ctx.Deadline()
	return f.fakeADOrganizationalUnitClient.Read(ctx, id)
}

func TestADOrganizationalUnitDataSource_Read_BoundedByTimeouts(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		customRead string
		want       time.Duration
	}{
		{"default", "", adOrganizationalUnitDSDefaultTimeout},
		{"custom", "8s", 8 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &deadlineADOrgUnitClientDS{fakeADOrganizationalUnitClient: &fakeADOrganizationalUnitClient{
				readOut: adOrgUnitSampleState(),
			}}
			ds := &windowsADOrganizationalUnitDataSource{client: fake}
			cfg := dsADOrgUnitConfig(t, map[string]tftypes.Value{
				"distinguished_name": dsADOrgUnitStr("OU=Sales,DC=lab,DC=priv"),
			})
			if tc.customRead != "" {
				cfg = dsConfigWithReadTimeout(t, cfg, tc.customRead)
			}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsADOrgUnitSchema(t)}}
			ds.Read(ctx, datasource.ReadRequest{Config: cfg}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected error: %v", dsADOrgUnitJoinedDiags(resp))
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

// TestADOrganizationalUnitDataSource_ModelFromState_Direct pins
// adOrganizationalUnitDSModelFromState without the Read handler
// (id/object_guid synthesis).
func TestADOrganizationalUnitDataSource_ModelFromState_Direct(t *testing.T) {
	st := adOrgUnitSampleState()
	m := adOrganizationalUnitDSModelFromState(st)
	if m.ID.ValueString() != adOrgUnitTestGUID || m.ObjectGUID.ValueString() != adOrgUnitTestGUID {
		t.Errorf("id/object_guid = %q/%q, want %q", m.ID.ValueString(), m.ObjectGUID.ValueString(), adOrgUnitTestGUID)
	}
	if !m.ProtectedFromAccidentalDeletion.ValueBool() {
		t.Error("protected must propagate")
	}
	if m.Path.ValueString() != st.Path || m.Country.ValueString() != "FR" {
		t.Errorf("field mapping wrong: %+v", m)
	}
}
