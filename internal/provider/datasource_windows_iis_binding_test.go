// Package provider — unit tests for the windows_iis_binding data source.
package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// Fake client (implements winclient.WindowsIISBindingClient)
// ---------------------------------------------------------------------------

type fakeIISBindingClientDS struct {
	readOut *winclient.IISBindingState
	readErr error

	// readFunc, when set, overrides readOut/readErr with per-call
	// behavior (e.g. per-protocol responses for filter tests).
	readFunc func(ctx context.Context, site, protocol, bindingInformation string) (*winclient.IISBindingState, error)

	lastSite, lastProto, lastInfo string
	calls                         int
	deadline                      time.Time
	ok                            bool
}

func (f *fakeIISBindingClientDS) Read(ctx context.Context, site, protocol, bindingInformation string) (*winclient.IISBindingState, error) {
	f.lastSite, f.lastProto, f.lastInfo = site, protocol, bindingInformation
	f.calls++
	f.deadline, f.ok = ctx.Deadline()
	if f.readFunc != nil {
		return f.readFunc(ctx, site, protocol, bindingInformation)
	}
	return f.readOut, f.readErr
}

func (f *fakeIISBindingClientDS) Create(_ context.Context, _ winclient.IISBindingInput) (*winclient.IISBindingState, error) {
	panic("Create not used in data source")
}

func (f *fakeIISBindingClientDS) Update(_ context.Context, _ winclient.IISBindingInput) (*winclient.IISBindingState, error) {
	panic("Update not used in data source")
}

func (f *fakeIISBindingClientDS) Delete(_ context.Context, _, _, _ string) error {
	panic("Delete not used in data source")
}

// ---------------------------------------------------------------------------
// tftypes helpers
// ---------------------------------------------------------------------------

func iisBindDSObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                     tftypes.String,
		"site_name":              tftypes.String,
		"binding_information":    tftypes.String,
		"protocol":               tftypes.String,
		"ip_address":             tftypes.String,
		"port":                   tftypes.Number,
		"host_header":            tftypes.String,
		"certificate_hash":       tftypes.String,
		"certificate_thumbprint": tftypes.String,
		"certificate_store_name": tftypes.String,
		"ssl_flags":              tftypes.Number,
		"timeouts":               dsTimeoutsObjType(),
	}}
}

func iisBindDSConfig(site, bindingInfo string, protocol *string) tfsdk.Config {
	d := &windowsIISBindingDataSource{}
	sr := datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, &sr)
	vals := map[string]tftypes.Value{}
	for k, t := range iisBindDSObjType().AttributeTypes {
		switch k {
		case "site_name":
			vals[k] = tftypes.NewValue(t, site)
		case "binding_information":
			vals[k] = tftypes.NewValue(t, bindingInfo)
		case "protocol":
			if protocol == nil {
				vals[k] = tftypes.NewValue(t, nil)
			} else {
				vals[k] = tftypes.NewValue(t, *protocol)
			}
		case "timeouts":
			vals[k] = dsNullTimeoutsValue()
		default:
			vals[k] = tftypes.NewValue(t, nil)
		}
	}
	return tfsdk.Config{
		Schema: sr.Schema,
		Raw:    tftypes.NewValue(iisBindDSObjType(), vals),
	}
}

func okIISBindingDSState() *winclient.IISBindingState {
	return &winclient.IISBindingState{
		SiteName:              "Default Web Site",
		Protocol:              winclient.IISBindingProtocolHTTP,
		IPAddress:             "*",
		Port:                  80,
		HostHeader:            "example.com",
		BindingInformation:    "*:80:example.com",
		CertificateThumbprint: "",
		CertificateStoreName:  "",
		SslFlags:              0,
	}
}

// ---------------------------------------------------------------------------
// Metadata / Schema / Configure
// ---------------------------------------------------------------------------

func TestIISBindingDSMetadata(t *testing.T) {
	d := &windowsIISBindingDataSource{}
	resp := &datasource.MetadataResponse{}
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_iis_binding" {
		t.Errorf("TypeName = %q, want windows_iis_binding", resp.TypeName)
	}
}

func TestNewWindowsIISBindingDataSource_NotNil(t *testing.T) {
	if NewWindowsIISBindingDataSource() == nil {
		t.Fatal("constructor must not return nil")
	}
}

func TestIISBindingDSSchema_Attributes(t *testing.T) {
	d := &windowsIISBindingDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	for _, k := range []string{"id", "site_name", "binding_information", "protocol",
		"ip_address", "port", "host_header", "certificate_hash",
		"certificate_thumbprint", "certificate_store_name", "ssl_flags", "timeouts"} {
		if _, ok := resp.Schema.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	type requiredChecker interface{ IsRequired() bool }
	type computedChecker interface{ IsComputed() bool }
	for _, k := range []string{"site_name", "binding_information"} {
		a := resp.Schema.Attributes[k]
		if a == nil {
			t.Fatalf("attribute %q not found", k)
		}
		if rc, ok := a.(requiredChecker); !ok || !rc.IsRequired() {
			t.Errorf("attribute %q must be Required", k)
		}
	}
	for _, k := range []string{"id", "ip_address", "port", "host_header",
		"certificate_hash", "certificate_thumbprint", "certificate_store_name", "ssl_flags"} {
		a := resp.Schema.Attributes[k]
		if a == nil {
			t.Fatalf("attribute %q not found", k)
		}
		if cc, ok := a.(computedChecker); !ok || !cc.IsComputed() {
			t.Errorf("attribute %q must be Computed", k)
		}
	}
	// protocol is Optional+Computed (lookup filter that is always populated).
	pa := resp.Schema.Attributes["protocol"]
	if pa == nil {
		t.Fatal("attribute protocol not found")
	}
	type optionalChecker interface{ IsOptional() bool }
	if oc, ok := pa.(optionalChecker); !ok || !oc.IsOptional() {
		t.Error("protocol must be Optional (verification filter)")
	}
	if cc, ok := pa.(computedChecker); !ok || !cc.IsComputed() {
		t.Error("protocol must be Computed (always populated in state)")
	}
	// #632 review (Low 4): ssl_flags is the only place the full observed
	// value (unmanaged upper bits included) is visible — the description
	// must say the resource manages only bit 0, preserves the upper bits
	// in place, and that upper-bit drift is invisible on the resource.
	sfAttr, ok := resp.Schema.Attributes["ssl_flags"].(datasourceschema.Int64Attribute)
	if !ok {
		t.Fatalf("ssl_flags is %T, want Int64Attribute", resp.Schema.Attributes["ssl_flags"])
	}
	for _, want := range []string{"bit 0", "`require_sni`", "preserves unmanaged upper bits", "invisible on the resource"} {
		if !strings.Contains(sfAttr.MarkdownDescription, want) {
			t.Errorf("ssl_flags description must mention %q (#632 DS observability), got %q", want, sfAttr.MarkdownDescription)
		}
	}
}

func TestIISBindingDSConfigure_Nil(t *testing.T) {
	d := &windowsIISBindingDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData must not produce error: %v", resp.Diagnostics)
	}
}

func TestIISBindingDSConfigure_WrongType(t *testing.T) {
	d := &windowsIISBindingDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: "wrong"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("wrong ProviderData type must produce error")
	}
}

func TestIISBindingDSConfigure_CorrectType(t *testing.T) {
	d := &windowsIISBindingDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: &winclient.Client{}}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("unexpected error: %v", resp.Diagnostics)
	}
}

// ---------------------------------------------------------------------------
// Read — happy path (no protocol filter: probes http first)
// ---------------------------------------------------------------------------

func TestIISBindingDSRead_HappyPath(t *testing.T) {
	fake := &fakeIISBindingClientDS{readOut: okIISBindingDSState()}
	d := &windowsIISBindingDataSource{client: fake}
	cfg := iisBindDSConfig("Default Web Site", "*:80:example.com", nil)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", resp.Diagnostics)
	}
	if fake.calls == 0 {
		t.Fatal("client Read was not called")
	}
	if fake.lastSite != "Default Web Site" {
		t.Errorf("site = %q, want Default Web Site", fake.lastSite)
	}
	if fake.lastProto != winclient.IISBindingProtocolHTTP {
		t.Errorf("first probe protocol = %q, want http", fake.lastProto)
	}
	var state windowsIISBindingDataSourceModel
	if diags := resp.State.Get(context.Background(), &state); diags.HasError() {
		t.Fatalf("Get state: %v", diags)
	}
	if want := "Default Web Site|http|*:80:example.com"; state.ID.ValueString() != want {
		t.Errorf("ID = %q, want %q", state.ID.ValueString(), want)
	}
	if state.Protocol.ValueString() != "http" {
		t.Errorf("protocol = %q, want http", state.Protocol.ValueString())
	}
	if state.Port.ValueInt64() != 80 {
		t.Errorf("port = %d, want 80", state.Port.ValueInt64())
	}
	if state.HostHeader.ValueString() != "example.com" {
		t.Errorf("host_header = %q, want example.com", state.HostHeader.ValueString())
	}
	if state.IPAddress.ValueString() != "*" {
		t.Errorf("ip_address = %q, want *", state.IPAddress.ValueString())
	}
}

// Read — explicit protocol filter is passed verbatim (https).
func TestIISBindingDSRead_ProtocolFilter(t *testing.T) {
	st := okIISBindingDSState()
	st.Protocol = winclient.IISBindingProtocolHTTPS
	st.BindingInformation = "*:443:example.com"
	st.Port = 443
	fake := &fakeIISBindingClientDS{readOut: st}
	d := &windowsIISBindingDataSource{client: fake}
	proto := "https"
	cfg := iisBindDSConfig("Default Web Site", "*:443:example.com", &proto)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", resp.Diagnostics)
	}
	if fake.calls != 1 {
		t.Errorf("calls = %d, want exactly 1 with explicit filter", fake.calls)
	}
	if fake.lastProto != "https" {
		t.Errorf("protocol = %q, want https", fake.lastProto)
	}
}

// Read — https observation maps certificate_hash/store/ssl_flags.
func TestIISBindingDSRead_HttpsCertMapping(t *testing.T) {
	st := &winclient.IISBindingState{
		SiteName:              "Default Web Site",
		Protocol:              winclient.IISBindingProtocolHTTPS,
		IPAddress:             "*",
		Port:                  443,
		HostHeader:            "example.com",
		BindingInformation:    "*:443:example.com",
		CertificateThumbprint: "ABCDEF0123456789ABCDEF0123456789ABCDEF01",
		CertificateStoreName:  "My",
		SslFlags:              1,
	}
	fake := &fakeIISBindingClientDS{readOut: st}
	d := &windowsIISBindingDataSource{client: fake}
	proto := "https"
	cfg := iisBindDSConfig("Default Web Site", "*:443:example.com", &proto)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", resp.Diagnostics)
	}
	var state windowsIISBindingDataSourceModel
	if diags := resp.State.Get(context.Background(), &state); diags.HasError() {
		t.Fatalf("Get state: %v", diags)
	}
	if state.CertificateHash.ValueString() != "ABCDEF0123456789ABCDEF0123456789ABCDEF01" {
		t.Errorf("certificate_hash = %q", state.CertificateHash.ValueString())
	}
	if state.CertificateStoreName.ValueString() != "My" {
		t.Errorf("certificate_store_name = %q", state.CertificateStoreName.ValueString())
	}
	if state.SSLFlags.ValueInt64() != 1 {
		t.Errorf("ssl_flags = %d, want 1", state.SSLFlags.ValueInt64())
	}
}

// ---------------------------------------------------------------------------
// Read — bounded by timeouts.read
// ---------------------------------------------------------------------------

func TestIISBindingDSRead_BoundedByTimeouts(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name       string
		customRead string
		want       time.Duration
	}{
		{"default", "", iisBindingDSDefaultTimeout},
		{"custom", "8s", 8 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeIISBindingClientDS{readOut: okIISBindingDSState()}
			d := &windowsIISBindingDataSource{client: fake}
			cfg := iisBindDSConfig("Default Web Site", "*:80:example.com", nil)
			if tc.customRead != "" {
				cfg = dsConfigWithReadTimeout(t, cfg, tc.customRead)
			}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
			d.Read(ctx, datasource.ReadRequest{Config: cfg}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Read diags: %v", resp.Diagnostics)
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

func iisBindDSnTimeouts(t *testing.T, read *string) dstimeouts.Value {
	t.Helper()
	var v attr.Value = types.StringNull()
	if read != nil {
		v = types.StringValue(*read)
	}
	obj, diags := types.ObjectValue(
		map[string]attr.Type{"read": types.StringType},
		map[string]attr.Value{"read": v},
	)
	if diags.HasError() {
		t.Fatalf("ObjectValue: %v", diags)
	}
	return dstimeouts.Value{Object: obj}
}

func TestIISBindingDSnTimeouts_NullConfigDefault(t *testing.T) {
	ctx := context.Background()
	got, diags := iisBindDSnTimeouts(t, nil).Read(ctx, iisBindingDSDefaultTimeout)
	if diags.HasError() {
		t.Fatalf("null timeouts diags: %v", diags)
	}
	if got != iisBindingDSDefaultTimeout {
		t.Errorf("null timeouts resolved to %v, want default %v", got, iisBindingDSDefaultTimeout)
	}
	custom := "45s"
	got, diags = iisBindDSnTimeouts(t, &custom).Read(ctx, iisBindingDSDefaultTimeout)
	if diags.HasError() {
		t.Fatalf("custom timeouts diags: %v", diags)
	}
	if got != 45*time.Second {
		t.Errorf("custom timeouts resolved to %v, want 45s", got)
	}
}

// ---------------------------------------------------------------------------
// Read — not found (nil result on both probes) / invalid input / errors
// ---------------------------------------------------------------------------

func TestIISBindingDSRead_NotFound(t *testing.T) {
	fake := &fakeIISBindingClientDS{readOut: nil, readErr: nil}
	d := &windowsIISBindingDataSource{client: fake}
	cfg := iisBindDSConfig("Default Web Site", "*:80:nope.example.com", nil)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error for absent binding")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "not found") {
		t.Errorf("unexpected summary: %s", resp.Diagnostics[0].Summary())
	}
}

func TestIISBindingDSRead_InvalidBindingInfo(t *testing.T) {
	fake := &fakeIISBindingClientDS{readOut: okIISBindingDSState()}
	d := &windowsIISBindingDataSource{client: fake}
	cfg := iisBindDSConfig("Default Web Site", "not-a-binding", nil)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error for invalid binding_information")
	}
	if fake.calls != 0 {
		t.Errorf("invalid binding_information must not reach the host, got %d calls", fake.calls)
	}
}

func TestIISBindingDSRead_SiteNotFound(t *testing.T) {
	fake := &fakeIISBindingClientDS{
		readErr: winclient.NewIISBindingError(winclient.IISBindingErrorSiteNotFound, "no site", nil, nil),
	}
	d := &windowsIISBindingDataSource{client: fake}
	cfg := iisBindDSConfig("Missing Site", "*:80:example.com", nil)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error for site_not_found")
	}
}

func TestIISBindingDSRead_GenericError(t *testing.T) {
	fake := &fakeIISBindingClientDS{readErr: errors.New("transport failure")}
	d := &windowsIISBindingDataSource{client: fake}
	cfg := iisBindDSConfig("Default Web Site", "*:80:example.com", nil)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error from generic read error")
	}
}

// ---------------------------------------------------------------------------
// Read — protocol filter miss disambiguation (F35)
// ---------------------------------------------------------------------------

// Read — filtered miss where the binding exists under the other protocol
// must report the mismatch ("not the requested"), not "does not exist".
func TestIISBindingDSRead_FilterMismatch(t *testing.T) {
	httpState := okIISBindingDSState() // http, *:80:example.com
	fake := &fakeIISBindingClientDS{
		readFunc: func(_ context.Context, _, protocol, _ string) (*winclient.IISBindingState, error) {
			if protocol == winclient.IISBindingProtocolHTTP {
				return httpState, nil
			}
			return nil, nil // filtered protocol misses
		},
	}
	d := &windowsIISBindingDataSource{client: fake}
	proto := "https"
	cfg := iisBindDSConfig("Default Web Site", "*:80:example.com", &proto)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected mismatch error for wrong protocol filter")
	}
	if fake.calls != 2 {
		t.Errorf("calls = %d, want 2 (filtered probe + other-protocol probe)", fake.calls)
	}
	detail := resp.Diagnostics[0].Detail()
	if !strings.Contains(detail, "not the requested") {
		t.Errorf("detail = %q, want the mismatch message", detail)
	}
	if !strings.Contains(detail, `"http"`) || !strings.Contains(detail, `"https"`) {
		t.Errorf("detail = %q, want both protocols named", detail)
	}
}

// Read — filtered miss on both protocols stays "does not exist".
func TestIISBindingDSRead_FilterMissBothProtocols(t *testing.T) {
	fake := &fakeIISBindingClientDS{readOut: nil, readErr: nil}
	d := &windowsIISBindingDataSource{client: fake}
	proto := "https"
	cfg := iisBindDSConfig("Default Web Site", "*:80:example.com", &proto)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected not-found error for absent binding")
	}
	if fake.calls != 2 {
		t.Errorf("calls = %d, want 2 (filtered probe + other-protocol probe)", fake.calls)
	}
	detail := resp.Diagnostics[0].Detail()
	if !strings.Contains(detail, "does not exist") {
		t.Errorf("detail = %q, want the not-found message", detail)
	}
	if strings.Contains(detail, "not the requested") {
		t.Errorf("detail = %q, must not report a mismatch when neither protocol has the binding", detail)
	}
}

// Read — safety-net branch: a client that returns a mismatched-protocol
// state on the filtered probe still yields the mismatch diagnostic.
func TestIISBindingDSRead_ProtocolMismatchSafetyNet(t *testing.T) {
	st := okIISBindingDSState() // http state despite https filter
	fake := &fakeIISBindingClientDS{readOut: st}
	d := &windowsIISBindingDataSource{client: fake}
	proto := "https"
	cfg := iisBindDSConfig("Default Web Site", "*:80:example.com", &proto)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected mismatch error from safety-net branch")
	}
	if detail := resp.Diagnostics[0].Detail(); !strings.Contains(detail, "not the requested") {
		t.Errorf("detail = %q, want the mismatch message", detail)
	}
}
