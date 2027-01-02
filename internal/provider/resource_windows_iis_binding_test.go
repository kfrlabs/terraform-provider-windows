// Package provider — unit tests for the windows_iis_binding resource.
//
// These tests exercise the schema, validators, ValidateConfig matrix,
// canonicalisation, input projection and CRUD handlers without SSH. A
// fakeIISBindingClient is injected into windowsIISBindingResource.binding.
//
// Edge cases covered (issue #285):
//
//	Metadata                 — returns "windows_iis_binding"
//	Schema                   — identity attrs Required/ForceNew, port range,
//	                           ip/host/thumbprint/store validators,
//	                           require_sni/store defaults,
//	                           binding_information Computed, timeouts block
//	Attribute validators     — "*" + IP canonical shapes pass, zones fail;
//	                           host pipes/colons/whitespace fail;
//	                           thumbprint 40-hex normalisation
//	Config matrix            — thumbprint/SNI need https; SNI needs a host
//	Canonicalisation         — protocol/IP/host/port shapes; non-canonical
//	                           config spellings are preserved in state
//	                           (no value-rewriting plan modifier: it breaks
//	                           create with "Provider produced invalid plan")
//	Create input             — only configured in-place attrs sent
//	In-place delta           — require_sni/thumbprint/store change
//	                           detection; untouched cert round-trips prior
//	Create (happy)           — timeouts kept, id + binding_information set
//	Create (would_lock_out / — diagnostics
//	site_not_found / conflict)
//	Read (happy/missing)     — missing removes from state, timeouts kept
//	Update (happy)           — input forwarded; no-op refreshes via Read
//	Delete (happy)           — host called with parsed identity
//	ImportState (happy)      — id parsed, thumbprint/store projected
//	ImportState (invalid)    — diagnostic error
package provider

import (
	"context"
	"fmt"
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

// ---------------------------------------------------------------------------
// fakeIISBindingClient
// ---------------------------------------------------------------------------

type fakeIISBindingClient struct {
	createIn  winclient.IISBindingInput
	createOut *winclient.IISBindingState
	createErr error

	readSite, readProto, readBI string
	readOut                     *winclient.IISBindingState
	readErr                     error

	updateIn     winclient.IISBindingInput
	updateCalled bool
	updateOut    *winclient.IISBindingState
	updateErr    error

	deleteSite, deleteProto, deleteBI string
	deleteErr                         error
}

func (f *fakeIISBindingClient) Create(_ context.Context, in winclient.IISBindingInput) (*winclient.IISBindingState, error) {
	f.createIn = in
	return f.createOut, f.createErr
}

func (f *fakeIISBindingClient) Read(_ context.Context, site, protocol, bindingInformation string) (*winclient.IISBindingState, error) {
	f.readSite, f.readProto, f.readBI = site, protocol, bindingInformation
	return f.readOut, f.readErr
}

func (f *fakeIISBindingClient) Update(_ context.Context, in winclient.IISBindingInput) (*winclient.IISBindingState, error) {
	f.updateIn = in
	f.updateCalled = true
	return f.updateOut, f.updateErr
}

func (f *fakeIISBindingClient) Delete(_ context.Context, site, protocol, bindingInformation string) error {
	f.deleteSite, f.deleteProto, f.deleteBI = site, protocol, bindingInformation
	return f.deleteErr
}

func okIISBindingState() *winclient.IISBindingState {
	return &winclient.IISBindingState{
		SiteName: "web", Protocol: "https", IPAddress: "*",
		Port: 443, HostHeader: "example.com", RequireSNI: true,
		CertificateThumbprint: strings.Repeat("A", 40),
		CertificateStoreName:  "My",
		BindingInformation:    "*:443:example.com", SslFlags: 1,
	}
}

func okIISBindingHTTPState() *winclient.IISBindingState {
	return &winclient.IISBindingState{
		SiteName: "web", Protocol: "http", IPAddress: "*",
		Port: 80, HostHeader: "", RequireSNI: false,
		CertificateThumbprint: "",
		CertificateStoreName:  "",
		BindingInformation:    "*:80:", SslFlags: 0,
	}
}

// ---------------------------------------------------------------------------
// tftypes helpers for the windows_iis_binding schema
// ---------------------------------------------------------------------------

func bindingObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                     tftypes.String,
		"site_name":              tftypes.String,
		"protocol":               tftypes.String,
		"ip_address":             tftypes.String,
		"port":                   tftypes.Number,
		"host_header":            tftypes.String,
		"require_sni":            tftypes.Bool,
		"certificate_thumbprint": tftypes.String,
		"certificate_hash":       tftypes.String,
		"certificate_store_name": tftypes.String,
		"binding_information":    tftypes.String,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

func bindingNullStr() tftypes.Value { return tftypes.NewValue(tftypes.String, nil) }

func bindingNullTimeouts() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

func bindingObjBase() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"id":                     tftypes.NewValue(tftypes.String, "web|https|*:443:example.com"),
		"site_name":              tftypes.NewValue(tftypes.String, "web"),
		"protocol":               tftypes.NewValue(tftypes.String, "https"),
		"ip_address":             tftypes.NewValue(tftypes.String, "*"),
		"port":                   tftypes.NewValue(tftypes.Number, 443),
		"host_header":            tftypes.NewValue(tftypes.String, "example.com"),
		"require_sni":            tftypes.NewValue(tftypes.Bool, true),
		"certificate_thumbprint": tftypes.NewValue(tftypes.String, strings.Repeat("A", 40)),
		"certificate_hash":       tftypes.NewValue(tftypes.String, strings.Repeat("A", 40)),
		"certificate_store_name": tftypes.NewValue(tftypes.String, "My"),
		"binding_information":    bindingNullStr(),
		"timeouts":               bindingNullTimeouts(),
	}
}

func bindingObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := bindingObjBase()
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(bindingObjType(), base)
}

func bindingState(t *testing.T, overrides map[string]tftypes.Value) tfsdk.State {
	t.Helper()
	s := windowsIISBindingSchemaDefinition(context.Background())
	return tfsdk.State{Raw: bindingObj(overrides), Schema: s}
}

func bindingPlan(t *testing.T) tfsdk.Plan {
	t.Helper()
	s := windowsIISBindingSchemaDefinition(context.Background())
	return tfsdk.Plan{Raw: bindingObj(nil), Schema: s}
}

func bindingConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	s := windowsIISBindingSchemaDefinition(context.Background())
	return tfsdk.Config{Raw: bindingObj(overrides), Schema: s}
}

func bindingDiagSummaries(d diag.Diagnostics) []string {
	out := make([]string, 0, len(d))
	for _, x := range d {
		out = append(out, x.Summary()+": "+x.Detail())
	}
	return out
}

// ---------------------------------------------------------------------------
// Metadata / Schema
// ---------------------------------------------------------------------------

func TestWindowsIISBindingResource_Metadata(t *testing.T) {
	r := &windowsIISBindingResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_iis_binding" {
		t.Errorf("TypeName = %q, want windows_iis_binding", resp.TypeName)
	}
}

func TestWindowsIISBindingResource_Schema(t *testing.T) {
	s := windowsIISBindingSchemaDefinition(context.Background())
	get := func(name string) schema.Attribute {
		a, ok := s.Attributes[name]
		if !ok {
			t.Fatalf("schema missing attribute %q", name)
		}
		return a
	}
	strAttr := func(name string) schema.StringAttribute {
		a, ok := get(name).(schema.StringAttribute)
		if !ok {
			t.Fatalf("attribute %q is %T, want StringAttribute", name, get(name))
		}
		return a
	}
	if a := strAttr("site_name"); !a.Required || a.Computed {
		t.Error("site_name must be Required (not Computed)")
	}
	if a := strAttr("protocol"); !a.Required || a.Computed {
		t.Error("protocol must be Required (not Computed)")
	}
	intAttr, ok := get("port").(schema.Int64Attribute)
	if !ok {
		t.Fatalf("port is %T, want Int64Attribute", get("port"))
	}
	if !intAttr.Required || intAttr.Computed {
		t.Error("port must be Required (not Computed)")
	}
	// Defaults: "*" / "" / false / "My".
	if a := strAttr("ip_address"); !a.Optional || !a.Computed {
		t.Error("ip_address must be Optional+Computed")
	}
	if a := strAttr("host_header"); !a.Optional || !a.Computed {
		t.Error("host_header must be Optional+Computed")
	}
	boolAttr, ok := get("require_sni").(schema.BoolAttribute)
	if !ok {
		t.Fatalf("require_sni is %T, want BoolAttribute", get("require_sni"))
	}
	if !boolAttr.Optional || !boolAttr.Computed {
		t.Error("require_sni must be Optional+Computed")
	}
	// #632 review (Low 4): the description must disclose the preservation
	// decision — only bit 0 managed, unmanaged upper bits preserved on
	// in-place updates and invisible here, full value via the data source.
	for _, want := range []string{
		"Only bit 0 is managed",
		"unmanaged `SslFlags` bits above bit 0",
		"drift in those upper bits is invisible to this resource",
		"`windows_iis_binding` data source",
	} {
		if !strings.Contains(boolAttr.Description, want) {
			t.Errorf("require_sni description must mention %q (#632 preservation/drift/DS pointer), got %q", want, boolAttr.Description)
		}
	}
	if a := strAttr("certificate_thumbprint"); a.Computed || !a.Optional {
		t.Error("certificate_thumbprint must be Optional without Computed (null = no certificate)")
	}
	// #760: certificate_hash is the Computed-only alias under the twin
	// data source's name.
	if a := strAttr("certificate_hash"); !a.Computed || a.Optional || a.Required {
		t.Error("certificate_hash must be a Computed-only alias (#760)")
	}
	if a := strAttr("certificate_store_name"); !a.Optional || !a.Computed {
		t.Error("certificate_store_name must be Optional+Computed")
	}
	if a := strAttr("binding_information"); !a.Computed || a.Optional || a.Required {
		t.Error("binding_information must be Computed-only")
	}
	if a := strAttr("id"); !a.Computed || a.Optional || a.Required {
		t.Error("id must be Computed-only")
	}
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Error("schema must expose timeouts")
	}
}

// ---------------------------------------------------------------------------
// Attribute validators
// ---------------------------------------------------------------------------

func TestIISBindingIPAddressValidator(t *testing.T) {
	v := iisBindingIPAddressValidator{}
	run := func(raw string) diag.Diagnostics {
		req := validator.StringRequest{
			Path:        path.Root("ip_address"),
			ConfigValue: types.StringValue(raw),
		}
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		return resp.Diagnostics
	}
	for _, good := range []string{"*", "192.0.2.10", "2001:db8::10", "::1", "0.0.0.0"} {
		if d := run(good); d.HasError() {
			t.Errorf("ip %q must pass, got %v", good, bindingDiagSummaries(d))
		}
	}
	for _, bad := range []string{"nope", "fe80::1%eth0", "1.2.3.4/24", "[::1]"} {
		if d := run(bad); !d.HasError() {
			t.Errorf("ip %q must fail", bad)
		}
	}
}

func TestIISBindingIPAddressValidator_BracketHint(t *testing.T) {
	v := iisBindingIPAddressValidator{}
	req := validator.StringRequest{
		Path:        path.Root("ip_address"),
		ConfigValue: types.StringValue("[::1]"),
	}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("bracketed ip must fail")
	}
	found := false
	for _, d := range resp.Diagnostics {
		if strings.Contains(strings.ToLower(d.Detail()), "bracket") {
			found = true
		}
	}
	if !found {
		t.Errorf("bracketed ip rejection must mention brackets, got %v", bindingDiagSummaries(resp.Diagnostics))
	}
}

func TestIISBindingHostHeaderValidator(t *testing.T) {
	v := iisBindingHostHeaderValidator{}
	run := func(raw string) diag.Diagnostics {
		req := validator.StringRequest{
			Path:        path.Root("host_header"),
			ConfigValue: types.StringValue(raw),
		}
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		return resp.Diagnostics
	}
	// F06 decision: a backtick (U+0060) stays accepted at plan time — the
	// delete script removes such bindings via the applicationHost.config
	// fallback, so rejecting it here would strand already-stored bindings.
	backtick := "back" + "`" + "tick.example.com"
	for _, good := range []string{"", "example.com", "EXAMPLE.com", "a-b.c_d", backtick} {
		if d := run(good); d.HasError() {
			t.Errorf("host %q must pass, got %v", good, bindingDiagSummaries(d))
		}
	}
	for _, bad := range []string{"a|b", "a:b", "has space"} {
		if d := run(bad); !d.HasError() {
			t.Errorf("host %q must fail", bad)
		}
	}
}

func TestIISBindingThumbprintValidator(t *testing.T) {
	v := iisBindingThumbprintValidator{}
	run := func(raw string) diag.Diagnostics {
		req := validator.StringRequest{
			Path:        path.Root("certificate_thumbprint"),
			ConfigValue: types.StringValue(raw),
		}
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		return resp.Diagnostics
	}
	if d := run(strings.ToLower(strings.Repeat("A", 40))); d.HasError() {
		t.Errorf("lower-case thumbprint must pass, got %v", bindingDiagSummaries(d))
	}
	if d := run("ab cd " + strings.Repeat("0", 36)); d.HasError() {
		t.Errorf("spaced thumbprint must pass, got %v", bindingDiagSummaries(d))
	}
	for _, bad := range []string{"abc", strings.Repeat("G", 40), strings.Repeat("A", 39)} {
		if d := run(bad); !d.HasError() {
			t.Errorf("thumbprint %q must fail", bad)
		}
	}
}

// ---------------------------------------------------------------------------
// Config matrix
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// State projection: spelling preservation + genuine drift
// ---------------------------------------------------------------------------

// TestIISBindingNoCanonicalPlanModifier locks the regression fix for the
// live "Provider produced invalid plan" failure (aggressive CLI campaign):
// a known configured value can never be rewritten at plan time when there
// is no prior state, so the schema must carry no value-rewriting modifier
// on ip_address, host_header or certificate_thumbprint. The configured
// spelling is preserved in state instead (see
// TestIISBindingStateToModel_PreservesSpelling); the canonical form lives
// in binding_information and id.
func TestIISBindingNoCanonicalPlanModifier(t *testing.T) {
	s := windowsIISBindingSchemaDefinition(context.Background())
	for _, name := range []string{"ip_address", "host_header", "certificate_thumbprint"} {
		a, ok := s.Attributes[name].(schema.StringAttribute)
		if !ok {
			t.Fatalf("attribute %q is %T, want StringAttribute", name, s.Attributes[name])
		}
		for _, m := range a.PlanModifiers {
			if strings.HasPrefix(fmt.Sprintf("%T", m), "stringplanmodifier.") {
				continue
			}
			t.Errorf("attribute %q must carry no value-rewriting plan modifier, got %T", name, m)
		}
	}
}

func TestIISBindingStateToModel_PreservesSpelling(t *testing.T) {
	thumb := strings.Repeat("A", 40)
	thumbSpacedLower := "ab cd " + strings.Repeat("0", 36)
	obsThumb := "ABCD" + strings.Repeat("0", 36)
	newPlan := func(ip, host string, thumbprint types.String) windowsIISBindingModel {
		return windowsIISBindingModel{
			SiteName:              types.StringValue("web"),
			Protocol:              types.StringValue("https"),
			IPAddress:             types.StringValue(ip),
			Port:                  types.Int64Value(443),
			HostHeader:            types.StringValue(host),
			RequireSNI:            types.BoolValue(true),
			CertificateThumbprint: thumbprint,
			CertificateStoreName:  types.StringValue("My"),
			Timeouts:              iisBindingNullTimeouts(),
			BindingInformation:    types.StringNull(),
			ID:                    types.StringNull(),
		}
	}
	newObserved := func(ip, host, thumbprint string) *winclient.IISBindingState {
		return &winclient.IISBindingState{
			SiteName: "web", Protocol: "https", IPAddress: ip,
			Port: 443, HostHeader: host, RequireSNI: true,
			CertificateThumbprint: thumbprint,
			CertificateStoreName:  "My",
			BindingInformation:    winclient.BuildIISBindingInformation(ip, 443, host),
		}
	}
	t.Run("mixed-case host and IPv6 spellings preserved", func(t *testing.T) {
		m := iisBindingStateToModel(
			newPlan("::FFFF:192.0.2.1", "Example.COM", types.StringValue(thumb)),
			newObserved("192.0.2.1", "example.com", thumb),
		)
		if m.IPAddress.ValueString() != "::FFFF:192.0.2.1" {
			t.Errorf("ip_address = %q, want configured spelling preserved", m.IPAddress.ValueString())
		}
		if m.HostHeader.ValueString() != "Example.COM" {
			t.Errorf("host_header = %q, want configured spelling preserved", m.HostHeader.ValueString())
		}
		if m.BindingInformation.ValueString() != "192.0.2.1:443:example.com" {
			t.Errorf("binding_information = %q, want canonical", m.BindingInformation.ValueString())
		}
		if m.ID.ValueString() != "web|https|192.0.2.1:443:example.com" {
			t.Errorf("id = %q, want canonical", m.ID.ValueString())
		}
	})
	t.Run("spaced lower-case thumbprint preserved while matching", func(t *testing.T) {
		m := iisBindingStateToModel(
			newPlan("*", "example.com", types.StringValue(thumbSpacedLower)),
			newObserved("*", "example.com", obsThumb),
		)
		if m.CertificateThumbprint.ValueString() != thumbSpacedLower {
			t.Errorf("thumbprint = %q, want configured spelling preserved", m.CertificateThumbprint.ValueString())
		}
	})
	t.Run("genuine certificate drift surfaces canonical observed", func(t *testing.T) {
		m := iisBindingStateToModel(
			newPlan("*", "example.com", types.StringValue(thumb)),
			newObserved("*", "example.com", obsThumb),
		)
		if m.CertificateThumbprint.ValueString() != obsThumb {
			t.Errorf("thumbprint = %q, want observed canonical %q", m.CertificateThumbprint.ValueString(), obsThumb)
		}
	})
	t.Run("out-of-band certificate with null plan surfaces observed", func(t *testing.T) {
		m := iisBindingStateToModel(
			newPlan("*", "example.com", types.StringNull()),
			newObserved("*", "example.com", obsThumb),
		)
		if m.CertificateThumbprint.ValueString() != obsThumb {
			t.Errorf("thumbprint = %q, want observed %q", m.CertificateThumbprint.ValueString(), obsThumb)
		}
	})
	t.Run("empty host side stays null", func(t *testing.T) {
		m := iisBindingStateToModel(
			newPlan("*", "example.com", types.StringNull()),
			newObserved("*", "example.com", ""),
		)
		if !m.CertificateThumbprint.IsNull() {
			t.Errorf("thumbprint must stay null, got %q", m.CertificateThumbprint.ValueString())
		}
	})
	t.Run("host-side removal with configured cert surfaces null", func(t *testing.T) {
		m := iisBindingStateToModel(
			newPlan("*", "example.com", types.StringValue(thumb)),
			newObserved("*", "example.com", ""),
		)
		if !m.CertificateThumbprint.IsNull() {
			t.Errorf("thumbprint must surface null, got %q", m.CertificateThumbprint.ValueString())
		}
	})
	t.Run("non-matching identity spelling surfaces observed", func(t *testing.T) {
		m := iisBindingStateToModel(
			newPlan("*", "other.example.com", types.StringValue(thumb)),
			newObserved("*", "example.com", thumb),
		)
		if m.HostHeader.ValueString() != "example.com" {
			t.Errorf("host_header = %q, want observed", m.HostHeader.ValueString())
		}
	})
}

// TestIISBindingStateToModel_PreservesPlannedStoreWithoutCertificate locks
// the F03 fix: a warning-only plan (certificate_store_name without a
// thumbprint) binds nothing certificate-related host-side, so the
// meaningless observed store must not overwrite the planned spelling —
// otherwise apply fails with "Provider produced inconsistent result after
// apply".
func TestIISBindingStateToModel_PreservesPlannedStoreWithoutCertificate(t *testing.T) {
	plan := windowsIISBindingModel{
		SiteName:              types.StringValue("web"),
		Protocol:              types.StringValue("https"),
		IPAddress:             types.StringValue("*"),
		Port:                  types.Int64Value(18134),
		HostHeader:            types.StringValue(""),
		RequireSNI:            types.BoolValue(false),
		CertificateThumbprint: types.StringNull(),
		CertificateStoreName:  types.StringValue("WebHosting"),
		Timeouts:              iisBindingNullTimeouts(),
		BindingInformation:    types.StringNull(),
		ID:                    types.StringNull(),
	}
	observed := &winclient.IISBindingState{
		SiteName: "web", Protocol: "https", IPAddress: "*",
		Port: 18134, HostHeader: "", RequireSNI: false,
		CertificateThumbprint: "",
		CertificateStoreName:  "",
		BindingInformation:    "*:18134:",
	}
	m := iisBindingStateToModel(plan, observed)
	if m.CertificateStoreName.ValueString() != "WebHosting" {
		t.Errorf("certificate_store_name = %q, want planned spelling preserved", m.CertificateStoreName.ValueString())
	}
	if !m.CertificateThumbprint.IsNull() {
		t.Errorf("thumbprint must stay null, got %q", m.CertificateThumbprint.ValueString())
	}
}

// TestIISBindingStateToModel_PreservesPlanSpellingProtocolStore locks the
// F19 fix: non-canonical but canonically-equal spellings ("HTTPS",
// "webhosting") must round-trip to state verbatim instead of being
// rewritten to the canonical form (which would perpetually diff against
// config despite RequiresReplace / trigger an Update loop), and
// iisBindingInPlaceChanged must treat them as unchanged. The second-plan
// case (empty thumbprint) keeps a null thumbprint while preserving the
// configured store spelling.
func TestIISBindingStateToModel_PreservesPlanSpellingProtocolStore(t *testing.T) {
	thumb := strings.Repeat("A", 40)
	newModel := func(proto, store string, thumbVal types.String) windowsIISBindingModel {
		return windowsIISBindingModel{
			SiteName:              types.StringValue("web"),
			Protocol:              types.StringValue(proto),
			IPAddress:             types.StringValue("*"),
			Port:                  types.Int64Value(443),
			HostHeader:            types.StringValue(""),
			RequireSNI:            types.BoolValue(false),
			CertificateThumbprint: thumbVal,
			CertificateStoreName:  types.StringValue(store),
			Timeouts:              iisBindingNullTimeouts(),
			BindingInformation:    types.StringNull(),
			ID:                    types.StringNull(),
		}
	}
	observed := func() *winclient.IISBindingState {
		return &winclient.IISBindingState{
			SiteName: "web", Protocol: "https", IPAddress: "*",
			Port: 443, HostHeader: "", RequireSNI: false,
			CertificateThumbprint: thumb,
			CertificateStoreName:  "WebHosting",
			BindingInformation:    "*:443:",
		}
	}
	m := iisBindingStateToModel(newModel("HTTPS", "webhosting", types.StringValue(thumb)), observed())
	if m.Protocol.ValueString() != "HTTPS" {
		t.Errorf("protocol = %q, want planned spelling preserved", m.Protocol.ValueString())
	}
	if m.CertificateStoreName.ValueString() != "webhosting" {
		t.Errorf("certificate_store_name = %q, want planned spelling preserved", m.CertificateStoreName.ValueString())
	}
	if iisBindingInPlaceChanged(newModel("HTTPS", "webhosting", types.StringValue(thumb)), m) {
		t.Error("iisBindingInPlaceChanged must be false for canonically-equal spellings")
	}
	// Second plan with no certificate: null thumbprint stays null (no
	// out-of-band certificate), store spelling still preserved.
	empty := observed()
	empty.CertificateThumbprint = ""
	empty.CertificateStoreName = ""
	m2 := iisBindingStateToModel(newModel("HTTPS", "webhosting", types.StringNull()), empty)
	if !m2.CertificateThumbprint.IsNull() {
		t.Errorf("thumbprint must stay null, got %q", m2.CertificateThumbprint.ValueString())
	}
	if m2.CertificateStoreName.ValueString() != "webhosting" {
		t.Errorf("certificate_store_name = %q, want planned spelling preserved", m2.CertificateStoreName.ValueString())
	}
	// Genuine store drift still surfaces the observed spelling.
	m3 := iisBindingStateToModel(newModel("HTTPS", "My", types.StringValue(thumb)), observed())
	if m3.CertificateStoreName.ValueString() != "WebHosting" {
		t.Errorf("certificate_store_name = %q, want observed on genuine drift", m3.CertificateStoreName.ValueString())
	}
	if !iisBindingInPlaceChanged(newModel("HTTPS", "My", types.StringValue(thumb)), m3) {
		t.Error("iisBindingInPlaceChanged must be true on genuine store drift")
	}
	// Surrounding whitespace is trimmed before canonical comparison
	// (documented validator behaviour): " http " is accepted as http.
	if _, err := winclient.CanonicalizeIISBindingProtocol(" http "); err != nil {
		t.Errorf("padded protocol must canonicalise, got %v", err)
	}
}

// TestIISBindingProjectThumbprint locks the F24 fix: an explicitly
// configured empty string (detach via "") must round-trip to state ""
// when nothing is bound, instead of projecting to null (which fails apply
// with "Provider produced inconsistent result after apply: was "", now
// null"). Null plan still projects to null, preserving the
// detach-via-null path.
func TestIISBindingProjectThumbprint(t *testing.T) {
	bound := strings.Repeat("A", 40)
	boundLowerSpaced := "ab cd " + strings.Repeat("0", 36)
	boundCanonical := "ABCD" + strings.Repeat("0", 36)
	other := strings.Repeat("B", 40)
	cases := []struct {
		name     string
		plan     types.String
		observed string
		sslFlags int64
		want     types.String
	}{
		{name: "null plan and empty observed stays null", plan: types.StringNull(), observed: "", want: types.StringNull()},
		{name: "explicit empty plan and empty observed preserves empty", plan: types.StringValue(""), observed: "", want: types.StringValue("")},
		{name: "whitespace-only plan and empty observed preserves planned spelling", plan: types.StringValue("  "), observed: "", want: types.StringValue("  ")},
		{name: "unknown plan and empty observed stays null", plan: types.StringUnknown(), observed: "", want: types.StringNull()},
		{name: "unknown plan and bound observed surfaces canonical", plan: types.StringUnknown(), observed: bound, want: types.StringValue(bound)},
		{name: "matching spaced lower-case spelling preserved", plan: types.StringValue(boundLowerSpaced), observed: boundCanonical, want: types.StringValue(boundLowerSpaced)},
		{name: "genuine drift surfaces observed canonical", plan: types.StringValue(bound), observed: other, want: types.StringValue(other)},
		{name: "null plan with bound certificate surfaces observed", plan: types.StringNull(), observed: bound, want: types.StringValue(bound)},
		{name: "empty plan with bound certificate surfaces observed", plan: types.StringValue(""), observed: bound, want: types.StringValue(bound)},
		// F632-4 CCS arm: bit 1 set + empty observed + known non-empty plan
		// echoes the plan (verbatim spelling). Every other arm above and
		// below is unchanged.
		{name: "CCS flags=2 and empty observed echoes known plan", plan: types.StringValue(bound), observed: "", sslFlags: 2, want: types.StringValue(bound)},
		{name: "CCS flags=3 and empty observed echoes known plan", plan: types.StringValue(bound), observed: "", sslFlags: 3, want: types.StringValue(bound)},
		{name: "CCS flags=3 echoes spaced plan spelling verbatim", plan: types.StringValue(boundLowerSpaced), observed: "", sslFlags: 3, want: types.StringValue(boundLowerSpaced)},
		{name: "CCS flags=3 and unknown plan stays null", plan: types.StringUnknown(), observed: "", sslFlags: 3, want: types.StringNull()},
		{name: "CCS flags=3 and null plan stays null", plan: types.StringNull(), observed: "", sslFlags: 3, want: types.StringNull()},
		{name: "CCS flags=3 and explicit empty plan stays empty", plan: types.StringValue(""), observed: "", sslFlags: 3, want: types.StringValue("")},
		{name: "non-CCS flags=1 and empty observed still surfaces null", plan: types.StringValue(bound), observed: "", sslFlags: 1, want: types.StringNull()},
		{name: "CCS flags=3 with observed certificate still surfaces drift", plan: types.StringValue(bound), observed: other, sslFlags: 3, want: types.StringValue(other)},
		// The CCS arm tests emptiness via TrimSpace(observed), so a
		// whitespace-only host hash is still unobservable-by-design and
		// echoes the plan; and the planErr==nil conjunct keeps an invalid
		// (non-hex) known plan from echoing under CCS — it stays null.
		{name: "CCS flags=3 and whitespace observed echoes known plan", plan: types.StringValue(bound), observed: "  ", sslFlags: 3, want: types.StringValue(bound)},
		{name: "CCS flags=3 and invalid plan with empty observed stays null", plan: types.StringValue("not-a-thumbprint"), observed: "", sslFlags: 3, want: types.StringNull()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := iisBindingProjectThumbprint(tc.plan, tc.observed, tc.sslFlags); !got.Equal(tc.want) {
				t.Errorf("iisBindingProjectThumbprint(%v, %q, %d) = %v, want %v", tc.plan, tc.observed, tc.sslFlags, got, tc.want)
			}
		})
	}
}

func TestIISBindingConfigValidator(t *testing.T) {
	v := iisBindingConfigValidator{}
	run := func(proto string, sni bool, host, thumb string) diag.Diagnostics {
		over := map[string]tftypes.Value{
			"protocol":               tftypes.NewValue(tftypes.String, proto),
			"require_sni":            tftypes.NewValue(tftypes.Bool, sni),
			"host_header":            tftypes.NewValue(tftypes.String, host),
			"certificate_thumbprint": tftypes.NewValue(tftypes.String, thumb),
		}
		if thumb == "" {
			over["certificate_thumbprint"] = bindingNullStr()
		}
		req := resource.ValidateConfigRequest{Config: bindingConfig(t, over)}
		resp := &resource.ValidateConfigResponse{}
		v.ValidateResource(context.Background(), req, resp)
		return resp.Diagnostics
	}
	thumb := strings.Repeat("A", 40)
	if d := run("https", true, "example.com", thumb); d.HasError() {
		t.Errorf("full https config must pass, got %v", bindingDiagSummaries(d))
	}
	if d := run("http", false, "", ""); d.HasError() {
		t.Errorf("plain http config must pass, got %v", bindingDiagSummaries(d))
	}
	if d := run("http", false, "", thumb); !d.HasError() {
		t.Error("thumbprint on http must fail")
	}
	if d := run("http", true, "example.com", ""); !d.HasError() {
		t.Error("require_sni on http must fail")
	}
	if d := run("https", true, "", ""); !d.HasError() {
		t.Error("require_sni without a host must fail")
	}
	// #571: https without a certificate thumbprint is rejected at plan
	// time on certificate_thumbprint (http without one stays legal).
	d := run("https", false, "example.com", "")
	if !d.HasError() {
		t.Error("https without a certificate_thumbprint must fail")
	} else {
		found := false
		for _, e := range d.Errors() {
			if dp, ok := e.(diag.DiagnosticWithPath); ok && dp.Path().Equal(path.Root("certificate_thumbprint")) && dp.Summary() == "HTTPS needs a certificate" {
				found = true
			}
		}
		if !found {
			t.Errorf("https-without-certificate error must land on certificate_thumbprint, got %v", bindingDiagSummaries(d))
		}
	}
	// Value-based shapes the string helper cannot express.
	runVal := func(proto string, sni bool, host string, thumbVal tftypes.Value) diag.Diagnostics {
		over := map[string]tftypes.Value{
			"protocol":               tftypes.NewValue(tftypes.String, proto),
			"require_sni":            tftypes.NewValue(tftypes.Bool, sni),
			"host_header":            tftypes.NewValue(tftypes.String, host),
			"certificate_thumbprint": thumbVal,
		}
		req := resource.ValidateConfigRequest{Config: bindingConfig(t, over)}
		resp := &resource.ValidateConfigResponse{}
		v.ValidateResource(context.Background(), req, resp)
		return resp.Diagnostics
	}
	unknownThumb := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	if d := runVal("https", false, "example.com", unknownThumb); d.HasError() {
		t.Errorf("https with an unknown thumbprint must defer to apply, got %v", bindingDiagSummaries(d))
	}
	if d := runVal("https", false, "example.com", tftypes.NewValue(tftypes.String, "")); !d.HasError() {
		t.Error("https with an empty-string thumbprint must fail like an omitted one")
	}
	// The certless hostile-SNI exception (#571, F20 fixture): require_sni
	// with a hostile host header cannot carry a certificate, so no
	// thumbprint stays legal there.
	if d := runVal("https", true, "qu`ote.example.com", bindingNullStr()); d.HasError() {
		t.Errorf("certless hostile-SNI https must stay legal, got %v", bindingDiagSummaries(d))
	}
	// Deferral branches of the #571 check: an unknown host header with
	// require_sni = true may still resolve to a hostile header (the
	// exception), and an unknown require_sni may still resolve to true —
	// both defer to apply instead of erroring, so no certificate error
	// (and no other diagnostic) may surface for either shape.
	runValFull := func(sniVal, hostVal, thumbVal tftypes.Value) diag.Diagnostics {
		over := map[string]tftypes.Value{
			"protocol":               tftypes.NewValue(tftypes.String, "https"),
			"require_sni":            sniVal,
			"host_header":            hostVal,
			"certificate_thumbprint": thumbVal,
		}
		req := resource.ValidateConfigRequest{Config: bindingConfig(t, over)}
		resp := &resource.ValidateConfigResponse{}
		v.ValidateResource(context.Background(), req, resp)
		return resp.Diagnostics
	}
	assertNoCertError := func(name string, d diag.Diagnostics) {
		t.Helper()
		if d.HasError() {
			t.Errorf("%s must defer, got %v", name, bindingDiagSummaries(d))
		}
		for _, e := range d.Errors() {
			if e.Summary() == "HTTPS needs a certificate" {
				t.Errorf("%s must not raise the https-needs-a-certificate error, got %v", name, bindingDiagSummaries(d))
			}
		}
	}
	assertNoCertError("https with SNI and an unknown host header",
		runValFull(tftypes.NewValue(tftypes.Bool, true), unknownThumb, bindingNullStr()))
	assertNoCertError("https with an unknown require_sni and a hostile host header",
		runValFull(tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue), tftypes.NewValue(tftypes.String, "qu`ote.example.com"), bindingNullStr()))
}

func TestIISBindingConfigValidator_StoreWithoutThumbprint(t *testing.T) {
	v := iisBindingConfigValidator{}
	// The certless cases run on http: since #571 an https config without a
	// thumbprint is a plan error, which would mask the store warning this
	// test isolates (the warning itself is protocol-independent).
	run := func(proto, thumb, store string) diag.Diagnostics {
		thumbVal := bindingNullStr()
		if thumb != "" {
			thumbVal = tftypes.NewValue(tftypes.String, thumb)
		}
		over := map[string]tftypes.Value{
			"protocol":               tftypes.NewValue(tftypes.String, proto),
			"require_sni":            tftypes.NewValue(tftypes.Bool, false),
			"host_header":            tftypes.NewValue(tftypes.String, "example.com"),
			"certificate_thumbprint": thumbVal,
			"certificate_store_name": tftypes.NewValue(tftypes.String, store),
		}
		req := resource.ValidateConfigRequest{Config: bindingConfig(t, over)}
		resp := &resource.ValidateConfigResponse{}
		v.ValidateResource(context.Background(), req, resp)
		return resp.Diagnostics
	}
	thumb := strings.Repeat("A", 40)
	if d := run("https", thumb, "WebHosting"); d.HasError() {
		t.Errorf("store with a certificate must pass, got %v", bindingDiagSummaries(d))
	}
	if d := run("http", "", "My"); d.HasError() {
		t.Errorf("default store without a certificate must pass, got %v", bindingDiagSummaries(d))
	}
	d := run("http", "", "WebHosting")
	if d.HasError() {
		t.Errorf("non-default store without a certificate must warn, not error, got %v", bindingDiagSummaries(d))
	}
	if len(d.Warnings()) == 0 {
		t.Error("non-default store without a certificate must warn that the store is ignored")
	}
}

// ---------------------------------------------------------------------------
// Canonicalisation + input projection
// ---------------------------------------------------------------------------

func TestCanonicalIISBindingPlan(t *testing.T) {
	m := windowsIISBindingModel{
		Protocol:   types.StringValue("HTTPS"),
		IPAddress:  types.StringValue("2001:DB8::1"),
		HostHeader: types.StringValue("Example.COM"),
		Port:       types.Int64Value(443),
	}
	proto, ip, host, port, diags := canonicalIISBindingPlan(m)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", bindingDiagSummaries(diags))
	}
	if proto != "https" || ip != "2001:db8::1" || host != "example.com" || port != 443 {
		t.Errorf("got (%q, %q, %q, %d)", proto, ip, host, port)
	}
	bad := m
	bad.Port = types.Int64Value(0)
	if _, _, _, _, diags := canonicalIISBindingPlan(bad); !diags.HasError() {
		t.Error("port 0 must fail canonicalisation")
	}
}

func TestModelToIISBindingCreateInput_OnlyConfigured(t *testing.T) {
	m := windowsIISBindingModel{
		SiteName:              types.StringValue("web"),
		RequireSNI:            types.BoolNull(),
		CertificateThumbprint: types.StringNull(),
		CertificateStoreName:  types.StringNull(),
	}
	in := modelToIISBindingCreateInput(m, "http", "*", "", 80)
	if in.RequireSNI != nil {
		t.Error("null require_sni must stay nil (never sent)")
	}
	if in.CertificateThumbprint != nil {
		t.Error("null thumbprint must stay nil (never sent)")
	}
	full := windowsIISBindingModel{
		SiteName:              types.StringValue("web"),
		RequireSNI:            types.BoolValue(true),
		CertificateThumbprint: types.StringValue(strings.ToLower(strings.Repeat("B", 40))),
		CertificateStoreName:  types.StringValue("webhosting"),
	}
	in = modelToIISBindingCreateInput(full, "https", "*", "example.com", 443)
	if in.RequireSNI == nil || !*in.RequireSNI {
		t.Errorf("configured require_sni must be forwarded, got %+v", in.RequireSNI)
	}
	if in.CertificateThumbprint == nil || *in.CertificateThumbprint != strings.Repeat("B", 40) {
		t.Errorf("thumbprint must be normalised to upper-case, got %+v", in.CertificateThumbprint)
	}
	if in.CertificateStoreName != "WebHosting" {
		t.Errorf("store must be canonicalised, got %q", in.CertificateStoreName)
	}
}

func TestIISBindingInPlaceChanged(t *testing.T) {
	base := windowsIISBindingModel{
		RequireSNI:            types.BoolValue(false),
		CertificateThumbprint: types.StringNull(),
		CertificateStoreName:  types.StringValue("My"),
	}
	same := base
	if iisBindingInPlaceChanged(same, base) {
		t.Error("identical models must not report a change")
	}
	changed := base
	changed.RequireSNI = types.BoolValue(true)
	if !iisBindingInPlaceChanged(changed, base) {
		t.Error("require_sni flip must report a change")
	}
	changed = base
	changed.CertificateThumbprint = types.StringValue(strings.Repeat("C", 40))
	if !iisBindingInPlaceChanged(changed, base) {
		t.Error("added thumbprint must report a change")
	}
	// Store-only drift with no certificate bound carries no host meaning.
	changed = base
	changed.CertificateStoreName = types.StringValue("WebHosting")
	if iisBindingInPlaceChanged(changed, base) {
		t.Error("store drift without a certificate must not report a change")
	}
	// Case-only thumbprint drift is the same certificate.
	changed = base
	changed.CertificateThumbprint = types.StringValue(strings.ToLower(strings.Repeat("C", 40)))
	prior := base
	prior.CertificateThumbprint = types.StringValue(strings.Repeat("C", 40))
	if iisBindingInPlaceChanged(changed, prior) {
		t.Error("case-only thumbprint drift must not report a change")
	}
	// Spacing/case drift against a preserved non-canonical prior spelling
	// is the same certificate (state keeps the configured spelling since
	// the canonical-modifier removal): both sides must be normalised
	// before comparison, or every unrelated update would needlessly
	// remove and re-add the certificate.
	spaced := "ab cd " + strings.Repeat("0", 36)
	changed = base
	changed.CertificateThumbprint = types.StringValue(spaced)
	prior = base
	prior.CertificateThumbprint = types.StringValue(spaced)
	if iisBindingInPlaceChanged(changed, prior) {
		t.Error("identical spaced thumbprints must not report a change")
	}
	changed = base
	changed.CertificateThumbprint = types.StringValue(strings.ToUpper(strings.ReplaceAll(spaced, " ", "")))
	if iisBindingInPlaceChanged(changed, prior) {
		t.Error("canonical-vs-spaced spelling of the same certificate must not report a change")
	}
	changed = base
	changed.CertificateThumbprint = types.StringValue(strings.Repeat("D", 40))
	if !iisBindingInPlaceChanged(changed, prior) {
		t.Error("a genuinely different thumbprint must report a change")
	}
}

// ---------------------------------------------------------------------------
// CRUD handlers
// ---------------------------------------------------------------------------

func TestWindowsIISBindingResource_Create_HappyPath(t *testing.T) {
	fc := &fakeIISBindingClient{createOut: okIISBindingState()}
	r := &windowsIISBindingResource{binding: fc}

	req := resource.CreateRequest{Plan: bindingPlan(t)}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background())}}
	r.Create(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if fc.createIn.SiteName != "web" || fc.createIn.Protocol != "https" || fc.createIn.Port != 443 {
		t.Errorf("create identity not forwarded, got %+v", fc.createIn)
	}
	if fc.createIn.HostHeader != "example.com" {
		t.Errorf("host must be lower-cased, got %q", fc.createIn.HostHeader)
	}
	var model windowsIISBindingModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.ID.ValueString() != "web|https|*:443:example.com" {
		t.Errorf("id = %q, want web|https|*:443:example.com", model.ID.ValueString())
	}
	if model.BindingInformation.ValueString() != "*:443:example.com" {
		t.Errorf("binding_information = %q", model.BindingInformation.ValueString())
	}
	if model.CertificateThumbprint.ValueString() != strings.Repeat("A", 40) {
		t.Errorf("thumbprint = %q", model.CertificateThumbprint.ValueString())
	}
}

// #571/#661: a failed auto-start (serverAutoStart) must hard-error on
// Create while the binding is still persisted in state first (tainted),
// so the next apply replaces it and retries the create.
func TestWindowsIISBindingResource_Create_SiteStartFailedErrorsAndPersistsState(t *testing.T) {
	startErr := "The site is stopped and could not be started (boom)"
	out := okIISBindingState()
	out.SiteStartFailed = true
	out.SiteStartError = &startErr
	fc := &fakeIISBindingClient{createOut: out}
	r := &windowsIISBindingResource{binding: fc}

	req := resource.CreateRequest{Plan: bindingPlan(t)}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background())}}
	r.Create(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatalf("a start failure must error, got %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if len(resp.Diagnostics.Warnings()) != 0 {
		t.Errorf("a start failure must not warn, got %v", bindingDiagSummaries(resp.Diagnostics))
	}
	found := false
	for _, e := range resp.Diagnostics.Errors() {
		if e.Summary() == "Site auto-start failed" &&
			strings.Contains(e.Detail(), "auto-start check or start failed") &&
			strings.Contains(e.Detail(), startErr) &&
			strings.Contains(e.Detail(), "web|https|*:443:example.com") &&
			strings.Contains(e.Detail(), "*:443:example.com") &&
			strings.Contains(e.Detail(), "tainted") {
			found = true
		}
	}
	if !found {
		t.Errorf("Create must error 'Site auto-start failed' with the cause, binding identity (site|protocol|bindingInformation) and taint wording, got %v", bindingDiagSummaries(resp.Diagnostics))
	}
	var model windowsIISBindingModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.ID.ValueString() != "web|https|*:443:example.com" {
		t.Errorf("binding must still be recorded in state, got id %q", model.ID.ValueString())
	}
}

func TestWindowsIISBindingResource_Create_TypedErrors(t *testing.T) {
	for _, tc := range []struct {
		kind winclient.IISBindingErrorKind
		want string
	}{
		{winclient.IISBindingErrorWouldLockOut, "would_lock_out"},
		{winclient.IISBindingErrorSiteNotFound, "site_not_found"},
		{winclient.IISBindingErrorConflict, "conflict"},
		{winclient.IISBindingErrorCertificateNoPrivateKey, "certificate_no_private_key"},
	} {
		fc := &fakeIISBindingClient{
			createErr: winclient.NewIISBindingError(tc.kind, "refused", nil, nil),
		}
		r := &windowsIISBindingResource{binding: fc}
		req := resource.CreateRequest{Plan: bindingPlan(t)}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background())}}
		r.Create(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("kind %q must error", tc.kind)
			continue
		}
		joined := strings.Join(bindingDiagSummaries(resp.Diagnostics), "\n")
		if !strings.Contains(joined, tc.want) {
			t.Errorf("diagnostic must name kind %q, got:\n%s", tc.want, joined)
		}
	}
}

func TestWindowsIISBindingResource_Create_NilReadback(t *testing.T) {
	fc := &fakeIISBindingClient{createOut: nil}
	r := &windowsIISBindingResource{binding: fc}
	req := resource.CreateRequest{Plan: bindingPlan(t)}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background())}}
	r.Create(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("nil readback must error")
	}
}

func TestWindowsIISBindingResource_Read_HappyPath(t *testing.T) {
	fc := &fakeIISBindingClient{readOut: okIISBindingState()}
	r := &windowsIISBindingResource{binding: fc}
	req := resource.ReadRequest{State: bindingState(t, nil)}
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background())}}
	r.Read(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if fc.readSite != "web" || fc.readProto != "https" || fc.readBI != "*:443:example.com" {
		t.Errorf("read identity = (%q, %q, %q)", fc.readSite, fc.readProto, fc.readBI)
	}
	var model windowsIISBindingModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.BindingInformation.ValueString() != "*:443:example.com" {
		t.Errorf("binding_information = %q", model.BindingInformation.ValueString())
	}
	if model.ID.ValueString() != "web|https|*:443:example.com" {
		t.Errorf("id must be preserved, got %q", model.ID.ValueString())
	}
}

func TestWindowsIISBindingResource_Read_MissingRemovesResource(t *testing.T) {
	fc := &fakeIISBindingClient{readOut: nil}
	r := &windowsIISBindingResource{binding: fc}
	req := resource.ReadRequest{State: bindingState(t, nil)}
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background()), Raw: bindingObj(nil)}}
	r.Read(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if !resp.State.Raw.IsNull() {
		t.Error("missing binding must remove the resource from state")
	}
}

func TestWindowsIISBindingResource_Read_HTTPProjectsNullThumbprint(t *testing.T) {
	fc := &fakeIISBindingClient{readOut: okIISBindingHTTPState()}
	r := &windowsIISBindingResource{binding: fc}
	over := map[string]tftypes.Value{
		"id":                     tftypes.NewValue(tftypes.String, "web|http|*:80:"),
		"protocol":               tftypes.NewValue(tftypes.String, "http"),
		"port":                   tftypes.NewValue(tftypes.Number, 80),
		"host_header":            tftypes.NewValue(tftypes.String, ""),
		"require_sni":            tftypes.NewValue(tftypes.Bool, false),
		"certificate_thumbprint": bindingNullStr(),
		"binding_information":    bindingNullStr(),
	}
	req := resource.ReadRequest{State: bindingState(t, over)}
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background())}}
	r.Read(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", bindingDiagSummaries(resp.Diagnostics))
	}
	var model windowsIISBindingModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if !model.CertificateThumbprint.IsNull() {
		t.Errorf("http binding thumbprint must stay null, got %q", model.CertificateThumbprint.ValueString())
	}
	if model.CertificateStoreName.ValueString() != "My" {
		t.Errorf("empty observed store must fall back to My, got %q", model.CertificateStoreName.ValueString())
	}
}

// F632-4 (Read leg): under the CCS bit (SslFlags=3) the host reports an
// empty certificateHash by design. Read passes prior state as the plan
// model, so the CCS echo must preserve the prior thumbprint verbatim —
// projecting null here would invent a perpetual diff on every refresh.
func TestWindowsIISBindingResource_Read_CCSPreservesPriorThumbprint(t *testing.T) {
	out := okIISBindingState()
	out.CertificateThumbprint = ""
	out.CertificateStoreName = ""
	out.SslFlags = 3
	fc := &fakeIISBindingClient{readOut: out}
	r := &windowsIISBindingResource{binding: fc}
	req := resource.ReadRequest{State: bindingState(t, nil)} // prior thumbprint = A*40
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background())}}
	r.Read(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", bindingDiagSummaries(resp.Diagnostics))
	}
	var model windowsIISBindingModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.CertificateThumbprint.ValueString() != strings.Repeat("A", 40) {
		t.Errorf("CCS refresh must echo the prior thumbprint, got %q", model.CertificateThumbprint.ValueString())
	}
	if model.ID.ValueString() != "web|https|*:443:example.com" {
		t.Errorf("id must be preserved, got %q", model.ID.ValueString())
	}
}

// F632-4 (Update leg): a rotated thumbprint (plan B vs prior A) whose
// bind-mode read-back reports empty under CCS (SslFlags=3) must echo the
// real plan value, not null — projecting null is the live
// inconsistent-result failure (was certB, now null).
func TestWindowsIISBindingResource_Update_CCSPreservesPlannedThumbprint(t *testing.T) {
	rotated := strings.Repeat("B", 40)
	out := okIISBindingState()
	out.CertificateThumbprint = ""
	out.CertificateStoreName = ""
	out.SslFlags = 3
	fc := &fakeIISBindingClient{updateOut: out}
	r := &windowsIISBindingResource{binding: fc}
	plan := tfsdk.Plan{Raw: bindingObj(map[string]tftypes.Value{
		"certificate_thumbprint": tftypes.NewValue(tftypes.String, rotated),
	}), Schema: windowsIISBindingSchemaDefinition(context.Background())}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background())}}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: bindingState(t, nil)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if !fc.updateCalled {
		t.Fatal("a rotated thumbprint must reach the client Update call")
	}
	var model windowsIISBindingModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.CertificateThumbprint.ValueString() != rotated {
		t.Errorf("CCS update must echo the planned thumbprint, got %q", model.CertificateThumbprint.ValueString())
	}
}

// F632-4 (unknown-plan arm unchanged): with an unknown plan thumbprint the
// CCS echo must not fire — the projection keeps its current behaviour
// (empty observed projects to null) even under SslFlags=3.
func TestWindowsIISBindingResource_Update_CCSUnknownPlanStaysNull(t *testing.T) {
	out := okIISBindingState()
	out.CertificateThumbprint = ""
	out.CertificateStoreName = ""
	out.SslFlags = 3
	fc := &fakeIISBindingClient{updateOut: out}
	r := &windowsIISBindingResource{binding: fc}
	plan := tfsdk.Plan{Raw: bindingObj(map[string]tftypes.Value{
		"certificate_thumbprint": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	}), Schema: windowsIISBindingSchemaDefinition(context.Background())}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background())}}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: bindingState(t, nil)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if !fc.updateCalled {
		t.Fatal("unknown plan thumbprint must reach the client Update call")
	}
	var model windowsIISBindingModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if !model.CertificateThumbprint.IsNull() {
		t.Errorf("unknown plan under CCS must stay null (unchanged arm), got %q", model.CertificateThumbprint.ValueString())
	}
}

func TestWindowsIISBindingResource_Update_OnlyChanged(t *testing.T) {
	fc := &fakeIISBindingClient{updateOut: okIISBindingState()}
	r := &windowsIISBindingResource{binding: fc}
	prior := bindingState(t, map[string]tftypes.Value{
		"require_sni": tftypes.NewValue(tftypes.Bool, false),
	})
	plan := bindingPlan(t) // require_sni true
	req := resource.UpdateRequest{Plan: plan, State: prior}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background())}}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if fc.updateIn.RequireSNI == nil || !*fc.updateIn.RequireSNI {
		t.Errorf("update must forward the flipped require_sni, got %+v", fc.updateIn.RequireSNI)
	}
	if fc.updateIn.HostHeader != "example.com" {
		t.Errorf("update keeps the identity host, got %q", fc.updateIn.HostHeader)
	}
	var model windowsIISBindingModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.ID.ValueString() != "web|https|*:443:example.com" {
		t.Errorf("id must be preserved across update, got %q", model.ID.ValueString())
	}
}

func TestWindowsIISBindingResource_Update_NoChangesRefreshes(t *testing.T) {
	fc := &fakeIISBindingClient{readOut: okIISBindingState()}
	r := &windowsIISBindingResource{binding: fc}
	st := bindingState(t, nil)
	req := resource.UpdateRequest{Plan: bindingPlan(t), State: st}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background())}}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if fc.readSite != "web" {
		t.Errorf("no-op update must refresh via Read, got site %q", fc.readSite)
	}
	if fc.updateOut != nil {
		t.Error("no-op update must not call Update")
	}
}

// #661: Update refuses to detach the last certificate from an https
// binding when the plan thumbprint is a known null (the config validator
// defers unknowns; a count toggle can still resolve to null at apply).
// The certless hostile-SNI shape stays allowed, an unknown plan
// thumbprint never rejects (it inherits the prior certificate), and an
// unknown plan SNI counts as not-SNI (nil built input) even when the
// prior state had SNI on.
func TestWindowsIISBindingResource_Update_HTTPSDetachGuard(t *testing.T) {
	thumb := strings.Repeat("A", 40)
	bt := "back" + "`" + "tick.example.com"
	planWith := func(over map[string]tftypes.Value) tfsdk.Plan {
		return tfsdk.Plan{Raw: bindingObj(over), Schema: windowsIISBindingSchemaDefinition(context.Background())}
	}
	newResp := func() *resource.UpdateResponse {
		return &resource.UpdateResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background())}}
	}

	// Known-null plan thumbprint + prior certificate: attribute error on
	// certificate_thumbprint with the validator's exact detail, and the
	// client is never called.
	fc := &fakeIISBindingClient{updateOut: okIISBindingState()}
	r := &windowsIISBindingResource{binding: fc}
	prior := bindingState(t, nil)
	plan := planWith(map[string]tftypes.Value{
		"certificate_thumbprint": bindingNullStr(),
	})
	resp := newResp()
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatalf("known-null detach of the last https certificate must error, got %v", bindingDiagSummaries(resp.Diagnostics))
	}
	found := false
	for _, e := range resp.Diagnostics.Errors() {
		if dp, ok := e.(diag.DiagnosticWithPath); ok && dp.Path().Equal(path.Root("certificate_thumbprint")) &&
			e.Summary() == "HTTPS needs a certificate" && e.Detail() == iisBindingHTTPSNeedsCertificateDetail {
			found = true
		}
	}
	if !found {
		t.Errorf("https detach error must land on certificate_thumbprint with the validator detail, got %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if fc.updateCalled {
		t.Error("the guard must refuse before the client Update call")
	}
	if fc.updateIn.SiteName != "" {
		t.Errorf("updateIn must stay untouched on guard refusal, got %+v", fc.updateIn)
	}

	// Hostile-SNI detach control: require_sni = true with a hostile host
	// header is the certless exception, so the detach still dispatches.
	hostileOut := okIISBindingState()
	hostileOut.HostHeader = bt
	hostileOut.BindingInformation = "*:443:" + bt
	hostileOut.CertificateThumbprint = ""
	hostileOut.CertificateStoreName = ""
	fc = &fakeIISBindingClient{updateOut: hostileOut}
	r = &windowsIISBindingResource{binding: fc}
	prior = bindingState(t, map[string]tftypes.Value{
		"id":          tftypes.NewValue(tftypes.String, "web|https|*:443:"+bt),
		"host_header": tftypes.NewValue(tftypes.String, bt),
	})
	plan = planWith(map[string]tftypes.Value{
		"host_header":            tftypes.NewValue(tftypes.String, bt),
		"certificate_thumbprint": bindingNullStr(),
	})
	resp = newResp()
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("hostile-SNI detach must stay allowed, got %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if !fc.updateCalled {
		t.Fatal("hostile-SNI detach must reach the client Update call")
	}
	if fc.updateIn.CertificateThumbprint == nil || *fc.updateIn.CertificateThumbprint != "" {
		t.Errorf("hostile-SNI detach must forward the explicit empty thumbprint, got %+v", fc.updateIn.CertificateThumbprint)
	}

	// Unknown plan thumbprint: never rejected by the guard; the built
	// input inherits the prior certificate.
	fc = &fakeIISBindingClient{updateOut: okIISBindingState()}
	r = &windowsIISBindingResource{binding: fc}
	prior = bindingState(t, nil)
	plan = planWith(map[string]tftypes.Value{
		"certificate_thumbprint": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	})
	resp = newResp()
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unknown plan thumbprint must not trip the guard, got %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if !fc.updateCalled {
		t.Fatal("unknown plan thumbprint must reach the client Update call (or the consistent short-circuit)")
	}
	if fc.updateIn.CertificateThumbprint == nil || *fc.updateIn.CertificateThumbprint != thumb {
		t.Errorf("unknown plan thumbprint must inherit the prior certificate, got %+v", fc.updateIn.CertificateThumbprint)
	}

	// Unknown plan SNI + prior SNI true + hostile host + known-null
	// thumbprint: effective SNI comes purely from the built input (nil
	// for an unknown plan SNI, matching winclient dispatch), so the
	// hostile-SNI exception does not apply and the provider guard itself
	// raises the attribute error without calling the client.
	fc = &fakeIISBindingClient{updateOut: hostileOut}
	r = &windowsIISBindingResource{binding: fc}
	prior = bindingState(t, map[string]tftypes.Value{
		"id":          tftypes.NewValue(tftypes.String, "web|https|*:443:"+bt),
		"host_header": tftypes.NewValue(tftypes.String, bt),
	})
	plan = planWith(map[string]tftypes.Value{
		"require_sni":            tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
		"host_header":            tftypes.NewValue(tftypes.String, bt),
		"certificate_thumbprint": bindingNullStr(),
	})
	resp = newResp()
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatalf("unknown plan SNI must not borrow the prior SNI for the hostile exception, got %v", bindingDiagSummaries(resp.Diagnostics))
	}
	found = false
	for _, e := range resp.Diagnostics.Errors() {
		if dp, ok := e.(diag.DiagnosticWithPath); ok && dp.Path().Equal(path.Root("certificate_thumbprint")) &&
			e.Summary() == "HTTPS needs a certificate" && e.Detail() == iisBindingHTTPSNeedsCertificateDetail {
			found = true
		}
	}
	if !found {
		t.Errorf("unknown-SNI detach error must land on certificate_thumbprint with the validator detail, got %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if fc.updateCalled {
		t.Error("the guard must refuse before the client Update call when the plan SNI is unknown")
	}
}

// #661 companion pin: an unknown plan thumbprint against an empty prior
// stays nil (explicit "" only means detach); against a set prior it
// round-trips the canonical prior thumbprint.
func TestModelToIISBindingUpdateInput_UnknownThumbprintPrior(t *testing.T) {
	plan := windowsIISBindingModel{
		RequireSNI:            types.BoolValue(false),
		CertificateThumbprint: types.StringUnknown(),
		CertificateStoreName:  types.StringValue("My"),
	}
	prior := windowsIISBindingModel{
		RequireSNI:            types.BoolValue(false),
		CertificateThumbprint: types.StringValue(""),
		CertificateStoreName:  types.StringValue("My"),
	}
	in := modelToIISBindingUpdateInput(plan, prior, "https", "*", "example.com", 443)
	if in.CertificateThumbprint != nil {
		t.Errorf("unknown plan with empty prior must stay nil, got %q", *in.CertificateThumbprint)
	}
	prior.CertificateThumbprint = types.StringValue(strings.Repeat("a", 40))
	in = modelToIISBindingUpdateInput(plan, prior, "https", "*", "example.com", 443)
	if in.CertificateThumbprint == nil || *in.CertificateThumbprint != strings.Repeat("A", 40) {
		t.Errorf("unknown plan with set prior must round-trip the canonical prior, got %+v", in.CertificateThumbprint)
	}
}

// #632 pin: a known plan require_sni is always forwarded non-nil (managed
// bit only — unmanaged SslFlags bits above bit 0 are preserved winclient-
// side from $OldFlags); an unknown plan SNI stays nil, which the winclient
// Update treats as unmanaged (sentinel: keep observed flags bit-for-bit).
func TestModelToIISBindingUpdateInput_RequireSNINilContract(t *testing.T) {
	prior := windowsIISBindingModel{
		RequireSNI:            types.BoolValue(true),
		CertificateThumbprint: types.StringNull(),
		CertificateStoreName:  types.StringValue("My"),
	}
	planWith := func(sni types.Bool) windowsIISBindingModel {
		return windowsIISBindingModel{
			SiteName:              types.StringValue("web"),
			RequireSNI:            sni,
			CertificateThumbprint: types.StringNull(),
			CertificateStoreName:  types.StringValue("My"),
		}
	}
	in := modelToIISBindingUpdateInput(planWith(types.BoolUnknown()), prior, "https", "*", "example.com", 443)
	if in.RequireSNI != nil {
		t.Errorf("unknown plan require_sni must stay nil (unmanaged sentinel path), got %+v", *in.RequireSNI)
	}
	in = modelToIISBindingUpdateInput(planWith(types.BoolValue(false)), prior, "https", "*", "example.com", 443)
	if in.RequireSNI == nil || *in.RequireSNI {
		t.Errorf("known false require_sni must be forwarded as a non-nil false pointer, got %+v", in.RequireSNI)
	}
	in = modelToIISBindingUpdateInput(planWith(types.BoolValue(true)), prior, "https", "*", "example.com", 443)
	if in.RequireSNI == nil || !*in.RequireSNI {
		t.Errorf("known true require_sni must be forwarded as a non-nil true pointer, got %+v", in.RequireSNI)
	}
}

// #690: the provider mapping into the winclient tri-state. The pointer
// itself is the contract — nil means "no certificate change" (keep,
// script-side), a pointer to "" means explicit detach, a pointer to a
// thumbprint means (re)bind — so nil vs pointer-to-"" must never be
// conflated here. Unknown-plan cases complement
// TestModelToIISBindingUpdateInput_UnknownThumbprintPrior.
func TestModelToIISBindingUpdateInput_CertificateTriState(t *testing.T) {
	thumb := strings.Repeat("A", 40)
	lower := strings.Repeat("a", 40)
	model := func(thumbVal types.String) windowsIISBindingModel {
		return windowsIISBindingModel{
			SiteName:              types.StringValue("web"),
			RequireSNI:            types.BoolValue(false),
			CertificateThumbprint: thumbVal,
			CertificateStoreName:  types.StringValue("My"),
		}
	}
	for _, tc := range []struct {
		name    string
		plan    types.String
		prior   types.String
		wantNil bool
		wantVal string // meaningful only when wantNil is false
	}{
		{"plan null prior null stays nil", types.StringNull(), types.StringNull(), true, ""},
		{"plan null prior empty stays nil", types.StringNull(), types.StringValue(""), true, ""},
		{"plan null prior whitespace stays nil", types.StringNull(), types.StringValue("   "), true, ""},
		{"plan null prior thumbprint detaches", types.StringNull(), types.StringValue(thumb), false, ""},
		{"plan null prior lower-case thumbprint detaches", types.StringNull(), types.StringValue(lower), false, ""},
		{"plan empty prior thumbprint detaches", types.StringValue(""), types.StringValue(thumb), false, ""},
		{"plan empty prior empty detaches", types.StringValue(""), types.StringValue(""), false, ""},
		{"plan unknown prior null stays nil", types.StringUnknown(), types.StringNull(), true, ""},
		{"plan unknown prior empty stays nil", types.StringUnknown(), types.StringValue(""), true, ""},
		{"plan unknown prior thumbprint round-trips canonical", types.StringUnknown(), types.StringValue(lower), false, thumb},
		{"plan thumbprint binds canonical", types.StringValue(lower), types.StringNull(), false, thumb},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := modelToIISBindingUpdateInput(model(tc.plan), model(tc.prior), "https", "*", "example.com", 443)
			if tc.wantNil {
				if in.CertificateThumbprint != nil {
					t.Errorf("thumbprint pointer = %q, want nil (keep)", *in.CertificateThumbprint)
				}
				return
			}
			if in.CertificateThumbprint == nil {
				t.Fatalf("thumbprint pointer = nil, want pointer to %q", tc.wantVal)
			}
			if *in.CertificateThumbprint != tc.wantVal {
				t.Errorf("thumbprint pointer = %q, want %q", *in.CertificateThumbprint, tc.wantVal)
			}
		})
	}
}

// #661 companion to TestWindowsIISBindingResource_Update_HTTPSDetachGuard
// (which pins the known-null plan): an explicitly configured empty
// thumbprint ("") against a prior certificate is the same detach of the
// last https certificate and must be refused at the provider layer
// before the client Update call. The winclient guard is the second
// line (pinned in TestIISBindingUpdate_HTTPSNeedsCertificate).
func TestWindowsIISBindingResource_Update_HTTPSExplicitEmptyDetachGuard(t *testing.T) {
	fc := &fakeIISBindingClient{updateOut: okIISBindingState()}
	r := &windowsIISBindingResource{binding: fc}
	prior := bindingState(t, nil) // prior thumbprint A*40 (bindingObjBase)
	plan := tfsdk.Plan{
		Raw: bindingObj(map[string]tftypes.Value{
			"certificate_thumbprint": tftypes.NewValue(tftypes.String, ""),
		}),
		Schema: windowsIISBindingSchemaDefinition(context.Background()),
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background())}}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatalf("explicit empty detach of the last https certificate must error, got %v", bindingDiagSummaries(resp.Diagnostics))
	}
	found := false
	for _, e := range resp.Diagnostics.Errors() {
		if dp, ok := e.(diag.DiagnosticWithPath); ok && dp.Path().Equal(path.Root("certificate_thumbprint")) &&
			e.Summary() == "HTTPS needs a certificate" && e.Detail() == iisBindingHTTPSNeedsCertificateDetail {
			found = true
		}
	}
	if !found {
		t.Errorf("https explicit-empty detach error must land on certificate_thumbprint with the validator detail, got %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if fc.updateCalled {
		t.Error("the guard must refuse before the client Update call for an explicit empty thumbprint")
	}
	if fc.updateIn.SiteName != "" {
		t.Errorf("updateIn must stay untouched on guard refusal, got %+v", fc.updateIn)
	}
}

func TestWindowsIISBindingResource_Delete_HappyPath(t *testing.T) {
	fc := &fakeIISBindingClient{}
	r := &windowsIISBindingResource{binding: fc}
	req := resource.DeleteRequest{State: bindingState(t, nil)}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if fc.deleteSite != "web" || fc.deleteProto != "https" || fc.deleteBI != "*:443:example.com" {
		t.Errorf("delete identity = (%q, %q, %q)", fc.deleteSite, fc.deleteProto, fc.deleteBI)
	}
}

func TestWindowsIISBindingResource_ImportState_HappyPath(t *testing.T) {
	fc := &fakeIISBindingClient{readOut: okIISBindingState()}
	r := &windowsIISBindingResource{binding: fc}
	req := resource.ImportStateRequest{ID: "web|https|*:443:example.com"}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background())}}
	r.ImportState(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if fc.readSite != "web" || fc.readProto != "https" || fc.readBI != "*:443:example.com" {
		t.Errorf("import read identity = (%q, %q, %q)", fc.readSite, fc.readProto, fc.readBI)
	}
	var model windowsIISBindingModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.ID.ValueString() != "web|https|*:443:example.com" {
		t.Errorf("import id = %q", model.ID.ValueString())
	}
	if model.SiteName.ValueString() != "web" || model.Port.ValueInt64() != 443 {
		t.Errorf("import must project identity, got %+v", model)
	}
}

func TestWindowsIISBindingResource_ImportState_Invalid(t *testing.T) {
	fc := &fakeIISBindingClient{}
	r := &windowsIISBindingResource{binding: fc}
	for _, bad := range []string{"", "web", "web|https", "web|ftp|*:21:x"} {
		req := resource.ImportStateRequest{ID: bad}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsIISBindingSchemaDefinition(context.Background())}}
		r.ImportState(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("import ID %q must fail", bad)
		}
	}
}

// ---------------------------------------------------------------------------
// F19: require_sni with an omitted (null) host_header
// ---------------------------------------------------------------------------

func TestIISBindingConfigValidator_RequireSNIHostOmission(t *testing.T) {
	// F19: an omitted host_header (Optional+Computed+Default, so the Config
	// value is null at ValidateConfig time) is equivalent to the ""
	// default and must trip the SNI rule exactly like the explicit-empty
	// spelling; only unknown defers to the apply-side check.
	v := iisBindingConfigValidator{}
	// A valid thumbprint is set throughout so the #571 https-needs-a-
	// certificate rule cannot mask the host-header rule isolated here.
	run := func(sni bool, hostVal tftypes.Value) diag.Diagnostics {
		over := map[string]tftypes.Value{
			"protocol":               tftypes.NewValue(tftypes.String, "https"),
			"require_sni":            tftypes.NewValue(tftypes.Bool, sni),
			"host_header":            hostVal,
			"certificate_thumbprint": tftypes.NewValue(tftypes.String, strings.Repeat("A", 40)),
		}
		req := resource.ValidateConfigRequest{Config: bindingConfig(t, over)}
		resp := &resource.ValidateConfigResponse{}
		v.ValidateResource(context.Background(), req, resp)
		return resp.Diagnostics
	}
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)

	if d := run(true, str("")); !d.HasError() {
		t.Error("require_sni with explicit empty host_header must fail")
	}
	if d := run(true, bindingNullStr()); !d.HasError() {
		t.Error("require_sni with omitted (null) host_header must fail like the explicit-empty spelling (F19)")
	} else {
		joined := strings.Join(bindingDiagSummaries(d), "\n")
		if !strings.Contains(joined, "Require_sni needs a host header") {
			t.Errorf("null-host rejection must name the SNI rule, got:\n%s", joined)
		}
	}
	if d := run(true, unknown); d.HasError() {
		t.Errorf("require_sni with unknown host_header must defer to the apply-side check, got %v", bindingDiagSummaries(d))
	}
	if d := run(false, bindingNullStr()); d.HasError() {
		t.Errorf("omitted host_header without require_sni must pass, got %v", bindingDiagSummaries(d))
	}
}

// ---------------------------------------------------------------------------
// F20: plan-time rejection of hostile SNI hostnames carrying a certificate
// ---------------------------------------------------------------------------

func TestIISBindingConfigValidator_HostileSNICertReject(t *testing.T) {
	// F20: the combination (hostile host header AND require_sni AND a
	// certificate) cannot be bound by either the MWA cmdlet or netsh
	// (HTTP.sys/MWA limitation, proven live) — fail closed at plan time.
	// Every other shape stays legal: hostile without SNI, hostile SNI
	// without a certificate, plain SNI with a certificate. Unknown values
	// defer to the apply-side check.
	v := iisBindingConfigValidator{}
	run := func(sni bool, hostVal, thumbVal tftypes.Value) diag.Diagnostics {
		over := map[string]tftypes.Value{
			"protocol":               tftypes.NewValue(tftypes.String, "https"),
			"require_sni":            tftypes.NewValue(tftypes.Bool, sni),
			"host_header":            hostVal,
			"certificate_thumbprint": thumbVal,
		}
		req := resource.ValidateConfigRequest{Config: bindingConfig(t, over)}
		resp := &resource.ValidateConfigResponse{}
		v.ValidateResource(context.Background(), req, resp)
		return resp.Diagnostics
	}
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	thumb := tftypes.NewValue(tftypes.String, strings.Repeat("A", 40))

	for _, hostile := range []string{
		"qu`ote.example.com",
		"s$(id).example.com",
		"s${HOME}.example.com",
		"br[acket].example.com",
	} {
		if d := run(true, str(hostile), thumb); !d.HasError() {
			t.Errorf("hostile SNI hostname with a certificate %q must fail, got no error", hostile)
		} else {
			joined := strings.Join(bindingDiagSummaries(d), "\n")
			if !strings.Contains(joined, "Hostile SNI host header cannot carry a certificate") {
				t.Errorf("hostile SNI rejection for %q must name the limitation, got:\n%s", hostile, joined)
			}
		}
	}
	if d := run(true, str("qu`ote.example.com"), bindingNullStr()); d.HasError() {
		t.Errorf("hostile SNI hostname without a certificate must pass, got %v", bindingDiagSummaries(d))
	}
	if d := run(true, str("qu`ote.example.com"), unknown); d.HasError() {
		t.Errorf("hostile SNI hostname with unknown thumbprint must defer, got %v", bindingDiagSummaries(d))
	}
	if d := run(true, unknown, thumb); d.HasError() {
		t.Errorf("unknown host header with SNI and a certificate must defer, got %v", bindingDiagSummaries(d))
	}
	if d := run(false, str("qu`ote.example.com"), thumb); d.HasError() {
		t.Errorf("hostile hostname with a certificate but without SNI must pass, got %v", bindingDiagSummaries(d))
	}
	if d := run(true, str("example.com"), thumb); d.HasError() {
		t.Errorf("plain SNI hostname with a certificate must pass, got %v", bindingDiagSummaries(d))
	}
	httpOver := map[string]tftypes.Value{
		"protocol":               tftypes.NewValue(tftypes.String, "http"),
		"require_sni":            tftypes.NewValue(tftypes.Bool, false),
		"host_header":            str("qu`ote.example.com"),
		"certificate_thumbprint": bindingNullStr(),
	}
	httpReq := resource.ValidateConfigRequest{Config: bindingConfig(t, httpOver)}
	httpResp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), httpReq, httpResp)
	if httpResp.Diagnostics.HasError() {
		t.Errorf("hostile http binding without SNI or certificate must pass, got %v", bindingDiagSummaries(httpResp.Diagnostics))
	}
}

// ---------------------------------------------------------------------------
// F12: ForceNew on hostile headers (ModifyPlan)
// ---------------------------------------------------------------------------

func TestIISBindingHostileReplacementNeeded(t *testing.T) {
	bt := "back" + "`" + "tick.example.com"
	sub := "tfacc-s$(whoami).example.com"
	mk := func(host string, sni bool, thumb types.String) windowsIISBindingModel {
		return windowsIISBindingModel{
			HostHeader:            types.StringValue(host),
			RequireSNI:            types.BoolValue(sni),
			CertificateThumbprint: thumb,
			CertificateStoreName:  types.StringValue("My"),
		}
	}
	nullThumb := types.StringNull()
	thumb := types.StringValue(strings.Repeat("C", 40))
	otherThumb := types.StringValue(strings.Repeat("D", 40))
	for _, tc := range []struct {
		name  string
		plan  windowsIISBindingModel
		prior windowsIISBindingModel
		want  bool
	}{
		{"plain SNI flip stays in place", mk("example.com", true, nullThumb), mk("example.com", false, nullThumb), false},
		{"hostile SNI flip forces replacement", mk(bt, true, nullThumb), mk(bt, false, nullThumb), true},
		{"hostile subexpression SNI flip forces replacement", mk(sub, true, nullThumb), mk(sub, false, nullThumb), true},
		{"hostile headers without in-place change stay put", mk(bt, true, nullThumb), mk(bt, true, nullThumb), false},
		{"hostile cert change forces replacement", mk(bt, false, thumb), mk(bt, false, otherThumb), true},
		{"plain-to-hostile rename with in-place change forces replacement", mk(bt, true, nullThumb), mk("example.com", false, nullThumb), true},
		{"empty headers never hostile", mk("", true, nullThumb), mk("", false, nullThumb), false},
		{"hostile store-only drift without a certificate stays put", func() windowsIISBindingModel {
			m := mk(bt, false, nullThumb)
			m.CertificateStoreName = types.StringValue("WebHosting")
			return m
		}(), mk(bt, false, nullThumb), false},
	} {
		if got := iisBindingHostileReplacementNeeded(tc.plan, tc.prior); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
	// Unknown headers defer (fail-open to the script-side fallback).
	unknown := mk(bt, true, nullThumb)
	unknown.HostHeader = types.StringUnknown()
	if iisBindingHostileReplacementNeeded(unknown, mk(bt, false, nullThumb)) {
		t.Error("unknown plan header must defer (no forced replacement)")
	}
	if iisBindingHostileReplacementNeeded(mk(bt, true, nullThumb), unknown) {
		t.Error("unknown prior header must defer (no forced replacement)")
	}
}

// bindingModifyPlan runs ModifyPlan with the given plan/state raw values.
func bindingModifyPlan(t *testing.T, planRaw, stateRaw tftypes.Value) *resource.ModifyPlanResponse {
	t.Helper()
	s := windowsIISBindingSchemaDefinition(context.Background())
	r := &windowsIISBindingResource{}
	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: planRaw}}
	r.ModifyPlan(context.Background(), resource.ModifyPlanRequest{
		Plan:  tfsdk.Plan{Schema: s, Raw: planRaw},
		State: tfsdk.State{Schema: s, Raw: stateRaw},
	}, resp)
	return resp
}

func TestWindowsIISBindingResource_ModifyPlan_HostileForcesReplacement(t *testing.T) {
	// F12: an in-place change (here the SNI flip) on a backtick header must
	// force replacement (delete+create) with a documenting warning instead
	// of the native in-place mutation that semi-mutates the host.
	bt := "back" + "`" + "tick.example.com"
	base := func(host string, sni bool) map[string]tftypes.Value {
		return map[string]tftypes.Value{
			"id":                     tftypes.NewValue(tftypes.String, "web|https|*:18409:"+host),
			"site_name":              tftypes.NewValue(tftypes.String, "web"),
			"protocol":               tftypes.NewValue(tftypes.String, "https"),
			"ip_address":             tftypes.NewValue(tftypes.String, "*"),
			"port":                   tftypes.NewValue(tftypes.Number, 18409),
			"host_header":            tftypes.NewValue(tftypes.String, host),
			"require_sni":            tftypes.NewValue(tftypes.Bool, sni),
			"certificate_thumbprint": bindingNullStr(),
			"certificate_hash":       bindingNullStr(),
			"certificate_store_name": tftypes.NewValue(tftypes.String, "My"),
			"binding_information":    tftypes.NewValue(tftypes.String, "*:18409:"+host),
			"timeouts":               bindingNullTimeouts(),
		}
	}
	planRaw := tftypes.NewValue(bindingObjType(), base(bt, true))
	stateRaw := tftypes.NewValue(bindingObjType(), base(bt, false))
	resp := bindingModifyPlan(t, planRaw, stateRaw)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan diagnostics: %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if len(resp.RequiresReplace) != 3 {
		t.Fatalf("hostile in-place change must force replacement on the 3 in-place attributes, got %v", resp.RequiresReplace)
	}
	for _, want := range []string{"require_sni", "certificate_thumbprint", "certificate_store_name"} {
		found := false
		for _, p := range resp.RequiresReplace {
			if p.Equal(path.Root(want)) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("RequiresReplace must include %q, got %v", want, resp.RequiresReplace)
		}
	}
	if len(resp.Diagnostics.Warnings()) == 0 {
		t.Error("forced hostile replacement must carry a documenting warning")
	}
	// #632 review (Low 3): replacement goes through Create, which writes
	// exactly the managed SslFlags bit — the warning must say unmanaged
	// bits above bit 0 are reset, not leave the loss silent.
	if len(resp.Diagnostics.Warnings()) > 0 {
		detail := resp.Diagnostics.Warnings()[0].Detail()
		for _, want := range []string{
			"Replacement recreates the binding with exactly the managed SslFlags bit (0 or 1 from require_sni)",
			"unmanaged SslFlags bits above bit 0 on the existing binding are reset",
		} {
			if !strings.Contains(detail, want) {
				t.Errorf("replacement warning must disclose the SslFlags reset, missing %q in %q (#632)", want, detail)
			}
		}
	}
}

func TestWindowsIISBindingResource_ModifyPlan_PlainStaysInPlace(t *testing.T) {
	// The 99% case is untouched: a plain-header SNI flip plans in place
	// with no replacement and no warning.
	base := func(host string, sni bool) map[string]tftypes.Value {
		return map[string]tftypes.Value{
			"id":                     tftypes.NewValue(tftypes.String, "web|https|*:18409:"+host),
			"site_name":              tftypes.NewValue(tftypes.String, "web"),
			"protocol":               tftypes.NewValue(tftypes.String, "https"),
			"ip_address":             tftypes.NewValue(tftypes.String, "*"),
			"port":                   tftypes.NewValue(tftypes.Number, 18409),
			"host_header":            tftypes.NewValue(tftypes.String, host),
			"require_sni":            tftypes.NewValue(tftypes.Bool, sni),
			"certificate_thumbprint": bindingNullStr(),
			"certificate_hash":       bindingNullStr(),
			"certificate_store_name": tftypes.NewValue(tftypes.String, "My"),
			"binding_information":    tftypes.NewValue(tftypes.String, "*:18409:"+host),
			"timeouts":               bindingNullTimeouts(),
		}
	}
	resp := bindingModifyPlan(t,
		tftypes.NewValue(bindingObjType(), base("example.com", true)),
		tftypes.NewValue(bindingObjType(), base("example.com", false)),
	)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan diagnostics: %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if len(resp.RequiresReplace) != 0 {
		t.Errorf("plain in-place change must not force replacement, got %v", resp.RequiresReplace)
	}
	if len(resp.Diagnostics.Warnings()) != 0 {
		t.Errorf("plain in-place change must not warn, got %v", bindingDiagSummaries(resp.Diagnostics))
	}
	// A hostile header with no in-place change plans in place too.
	bt := "back" + "`" + "tick.example.com"
	resp = bindingModifyPlan(t,
		tftypes.NewValue(bindingObjType(), base(bt, true)),
		tftypes.NewValue(bindingObjType(), base(bt, true)),
	)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan diagnostics: %v", bindingDiagSummaries(resp.Diagnostics))
	}
	if len(resp.RequiresReplace) != 0 {
		t.Errorf("hostile header without in-place change must not force replacement, got %v", resp.RequiresReplace)
	}
}
