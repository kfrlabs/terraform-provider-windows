// Package provider — unit tests for the windows_capability data source.
//
// The data source reuses the twin resource's CapabilityClient (already
// covered in internal/winclient/capability_client_impl_test.go); these tests
// cover only the data source layer: Metadata, Schema, Configure and the Read
// mapping. No Create/Update/Delete is exercised — a data source must never
// manage lifecycle, and the fake asserts those methods stay uncalled.
//
// Edge cases covered:
//
//	Metadata / Schema  — name required with the shared name regex,
//	                     computed-only attrs, install_state has no schema
//	                     validator (bad host spelling fails at Read)
//	Configure          — nil (no-op) / wrong type (error) / valid
//	Read happy         — canonical host name wins for id and name (id == name),
//	                     installed derived from install_state, display_name /
//	                     restart_pending mapped
//	Read all states    — Installed, NotPresent, Staged, InstallPending and
//	                     UninstallPending all succeed (a catalog-known
//	                     capability is NOT a not_found error); installed is
//	                     true only for Installed
//	Read not found     — typed not_found error, wrapped not_found error and
//	                     (nil, nil) all surface "Data source not found"
//	Read other errors  — permission_denied / timeout / module_missing /
//	                     plain transport errors raise a diagnostic
//	Read bad state     — unknown host install_state errors; nil client errors
//	Read timeouts      — bounded by timeouts.read (30m default, custom value)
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
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// -----------------------------------------------------------------------------
// Fake deadline wrapper (reuses fakeCapabilityClient from the resource tests)
// -----------------------------------------------------------------------------

// fakeCapabilityClientDS wraps the shared fakeCapabilityClient to capture the
// context deadline the data source Read executes under.
type fakeCapabilityClientDS struct {
	fakeCapabilityClient
	deadline time.Time
	ok       bool
}

func (f *fakeCapabilityClientDS) Read(ctx context.Context, name string) (*winclient.CapabilityState, error) {
	f.deadline, f.ok = ctx.Deadline()
	return f.fakeCapabilityClient.Read(ctx, name)
}

// -----------------------------------------------------------------------------
// Schema-shaped helpers
// -----------------------------------------------------------------------------

func capabilityDSSchema(t *testing.T) datasourceschema.Schema {
	t.Helper()
	d := &windowsCapabilityDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema diags: %v", resp.Diagnostics)
	}
	return resp.Schema
}

func capabilityDSObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":              tftypes.String,
		"name":            tftypes.String,
		"display_name":    tftypes.String,
		"installed":       tftypes.Bool,
		"install_state":   tftypes.String,
		"restart_pending": tftypes.Bool,
		"timeouts":        dsTimeoutsObjType(),
	}}
}

func capabilityDSConfig(t *testing.T, name string) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{
		Schema: capabilityDSSchema(t),
		Raw: tftypes.NewValue(capabilityDSObjType(), map[string]tftypes.Value{
			"id":              tftypes.NewValue(tftypes.String, nil),
			"name":            tftypes.NewValue(tftypes.String, name),
			"display_name":    tftypes.NewValue(tftypes.String, nil),
			"installed":       tftypes.NewValue(tftypes.Bool, nil),
			"install_state":   tftypes.NewValue(tftypes.String, nil),
			"restart_pending": tftypes.NewValue(tftypes.Bool, nil),
			"timeouts":        dsNullTimeoutsValue(),
		}),
	}
}

func capabilityDSModelFromState(t *testing.T, st tfsdk.State) windowsCapabilityDataSourceModel {
	t.Helper()
	var m windowsCapabilityDataSourceModel
	if d := st.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	return m
}

func capabilityDSRead(t *testing.T, ds *windowsCapabilityDataSource, cfg tfsdk.Config) *datasource.ReadResponse {
	t.Helper()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	ds.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	return resp
}

// -----------------------------------------------------------------------------
// Metadata + constructor
// -----------------------------------------------------------------------------

func TestCapabilityDSMetadata(t *testing.T) {
	d := &windowsCapabilityDataSource{}
	resp := &datasource.MetadataResponse{}
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_capability" {
		t.Errorf("TypeName = %q, want windows_capability", resp.TypeName)
	}
}

func TestNewWindowsCapabilityDataSource_NotNil(t *testing.T) {
	if NewWindowsCapabilityDataSource() == nil {
		t.Fatal("constructor must not return nil")
	}
}

func TestCapabilityDSInterfaceAssertions(t *testing.T) {
	var _ datasource.DataSource = (*windowsCapabilityDataSource)(nil)
	var _ datasource.DataSourceWithConfigure = (*windowsCapabilityDataSource)(nil)
}

// -----------------------------------------------------------------------------
// Schema
// -----------------------------------------------------------------------------

func TestCapabilityDSSchema_AllAttributes(t *testing.T) {
	s := capabilityDSSchema(t)
	for _, k := range []string{
		"id", "name", "display_name", "installed", "install_state", "restart_pending", "timeouts",
	} {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != 7 {
		t.Errorf("schema has %d attributes, want 7", len(s.Attributes))
	}
	// A data source must not expose the resource's write-only inputs.
	for _, k := range []string{"source", "limit_access"} {
		if _, ok := s.Attributes[k]; ok {
			t.Errorf("data source schema must not have resource-only attribute %q", k)
		}
	}
}

func TestCapabilityDSSchema_ComputedAttributes(t *testing.T) {
	s := capabilityDSSchema(t)
	for _, k := range []string{"id", "display_name", "install_state"} {
		attr, ok := s.Attributes[k].(datasourceschema.StringAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T", k, s.Attributes[k])
		}
		if !attr.Computed || attr.Optional || attr.Required {
			t.Errorf("%s must be computed only", k)
		}
	}
	for _, k := range []string{"installed", "restart_pending"} {
		attr, ok := s.Attributes[k].(datasourceschema.BoolAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T", k, s.Attributes[k])
		}
		if !attr.Computed || attr.Optional || attr.Required {
			t.Errorf("%s must be computed only", k)
		}
	}
	// install_state is pure-Computed with no validators: an unexpected host
	// spelling must surface as a Read-time error, never plan-time rejection.
	attr, ok := s.Attributes["install_state"].(datasourceschema.StringAttribute)
	if !ok {
		t.Fatalf("install_state attr type = %T", s.Attributes["install_state"])
	}
	if len(attr.Validators) != 0 {
		t.Error("install_state must have no schema validators")
	}
}

func TestCapabilityDSSchema_NameRequiredWithRegexValidator(t *testing.T) {
	s := capabilityDSSchema(t)
	attr, ok := s.Attributes["name"].(datasourceschema.StringAttribute)
	if !ok {
		t.Fatalf("name attr type = %T", s.Attributes["name"])
	}
	if !attr.Required || attr.Computed || attr.Optional {
		t.Error("name must be required only")
	}
	if len(attr.Validators) == 0 {
		t.Fatal("name must carry the shared capability-name regex validator")
	}

	validate := func(v types.String) bool {
		var resp validator.StringResponse
		for _, val := range attr.Validators {
			val.ValidateString(context.Background(), validator.StringRequest{
				Path:        path.Root("name"),
				ConfigValue: v,
			}, &resp)
		}
		return !resp.Diagnostics.HasError()
	}
	for _, okName := range []string{capTestName, "Rsat.Dns.Tools~~~~0.0.1.0", "a"} {
		if !validate(types.StringValue(okName)) {
			t.Errorf("name %q must pass validation", okName)
		}
	}
	for _, koName := range []string{"", "wild*card", "with space", "with/slash", "-leading-dash"} {
		if validate(types.StringValue(koName)) {
			t.Errorf("name %q must fail validation", koName)
		}
	}
	// Null (unset) defers to the Required check, not the regex.
	if !validate(types.StringNull()) {
		t.Error("null name must skip regex validation")
	}
}

// -----------------------------------------------------------------------------
// Configure
// -----------------------------------------------------------------------------

func TestCapabilityDSConfigure_NilProviderData(t *testing.T) {
	d := &windowsCapabilityDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should be a no-op, got %v", resp.Diagnostics)
	}
	if d.client != nil {
		t.Error("nil ProviderData must leave client unset")
	}
}

func TestCapabilityDSConfigure_WrongType(t *testing.T) {
	d := &windowsCapabilityDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong-type ProviderData should error")
	}
}

func TestCapabilityDSConfigure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: winclient.BoolPtr(true)})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	d := &windowsCapabilityDataSource{}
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
// Read — happy path and mapping
// -----------------------------------------------------------------------------

func TestCapabilityDSRead_HappyPath(t *testing.T) {
	st := okCapabilityState()
	// Payload disagrees on Installed: the projection derives it from state.
	st.Installed = false
	fake := &fakeCapabilityClient{readOut: st}
	d := &windowsCapabilityDataSource{client: fake}

	// Configured with different casing: the host's canonical name wins.
	resp := capabilityDSRead(t, d, capabilityDSConfig(t, "openssh.server~~~~0.0.1.0"))
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", capDiagStrings(resp.Diagnostics))
	}
	if fake.lastRead != "openssh.server~~~~0.0.1.0" {
		t.Errorf("Read called with %q, want the configured name", fake.lastRead)
	}
	if fake.createCalls != 0 || fake.updateCalls != 0 || fake.deleteCalls != 0 {
		t.Errorf("data source must never manage lifecycle: create=%d update=%d delete=%d",
			fake.createCalls, fake.updateCalls, fake.deleteCalls)
	}
	m := capabilityDSModelFromState(t, resp.State)
	if m.ID.ValueString() != capTestName || m.Name.ValueString() != capTestName {
		t.Errorf("id/name = %q/%q, want canonical %q for both (id == name)", m.ID.ValueString(), m.Name.ValueString(), capTestName)
	}
	if !m.Installed.ValueBool() || m.InstallState.ValueString() != "Installed" {
		t.Errorf("installed/install_state = %v/%q, want true/Installed (derived from install_state)", m.Installed.ValueBool(), m.InstallState.ValueString())
	}
	if m.DisplayName.ValueString() != "OpenSSH Server" {
		t.Errorf("display_name = %q", m.DisplayName.ValueString())
	}
	if m.RestartPending.ValueBool() {
		t.Error("restart_pending must be false")
	}
}

// Every catalog-known state is a successful read — including NotPresent,
// which is deliberately distinct from not_found (the host enumerates the
// capability, it is simply not installed) so callers can gate on
// install_state.
func TestCapabilityDSRead_AllStatesSucceed(t *testing.T) {
	cases := []struct {
		state     winclient.CapabilityInstallState
		installed bool
	}{
		{winclient.CapabilityInstallStateInstalled, true},
		{winclient.CapabilityInstallStateNotPresent, false},
		{winclient.CapabilityInstallStateStaged, false},
		{winclient.CapabilityInstallStateInstallPending, false},
		{winclient.CapabilityInstallStateUninstallPending, false},
	}
	for _, tc := range cases {
		t.Run(string(tc.state), func(t *testing.T) {
			fake := &fakeCapabilityClient{readOut: &winclient.CapabilityState{
				Name:        capTestName,
				DisplayName: "OpenSSH Server",
				// Payload flag deliberately disagrees: derived value must win.
				Installed:      !tc.installed,
				InstallState:   tc.state,
				RestartPending: tc.state == winclient.CapabilityInstallStateStaged,
			}}
			d := &windowsCapabilityDataSource{client: fake}
			resp := capabilityDSRead(t, d, capabilityDSConfig(t, capTestName))
			if resp.Diagnostics.HasError() {
				t.Fatalf("state %s must succeed, got %v", tc.state, capDiagStrings(resp.Diagnostics))
			}
			m := capabilityDSModelFromState(t, resp.State)
			if m.Installed.ValueBool() != tc.installed {
				t.Errorf("installed = %v, want %v for state %s", m.Installed.ValueBool(), tc.installed, tc.state)
			}
			if m.InstallState.ValueString() != string(tc.state) {
				t.Errorf("install_state = %q, want %q", m.InstallState.ValueString(), tc.state)
			}
			if m.ID.ValueString() != capTestName {
				t.Errorf("id = %q, want %q", m.ID.ValueString(), capTestName)
			}
			wantRestart := tc.state == winclient.CapabilityInstallStateStaged
			if m.RestartPending.ValueBool() != wantRestart {
				t.Errorf("restart_pending = %v, want %v", m.RestartPending.ValueBool(), wantRestart)
			}
		})
	}
}

// F05 regression: the configured-name fallback this test used to pin was
// removed because an empty host Name is the catalog-absent signal (on
// Server 2025 Get returns Name=$null/State=NotPresent for a name in no
// catalog, while a catalog-known NotPresent capability returns its real
// Name and succeeds — see TestCapabilityDSRead_AllStatesSucceed). Echoing
// the configured name as id fabricated a successful read for a bogus
// capability, so an empty/whitespace host Name now hard-errors exactly
// like the nil-state branch.
func TestCapabilityDSRead_EmptyHostNameIsNotFound(t *testing.T) {
	for _, hostName := range []string{"", "   "} {
		fake := &fakeCapabilityClient{readOut: &winclient.CapabilityState{
			Name:         hostName,
			InstallState: winclient.CapabilityInstallStateNotPresent,
		}}
		d := &windowsCapabilityDataSource{client: fake}
		resp := capabilityDSRead(t, d, capabilityDSConfig(t, capTestName))
		assertCapabilityDSNotFound(t, resp, capTestName)
	}
}

// -----------------------------------------------------------------------------
// Read — not found (typed error, wrapped error, nil result)
// -----------------------------------------------------------------------------

func assertCapabilityDSNotFound(t *testing.T, resp *datasource.ReadResponse, name string) {
	t.Helper()
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected a not_found error diagnostic")
	}
	joined := capJoinedDiags(resp.Diagnostics)
	wantSummary := fmt.Sprintf("Data source not found: windows_capability %q", name)
	if !strings.Contains(joined, wantSummary) {
		t.Errorf("diagnostic missing %q, got:\n%s", wantSummary, joined)
	}
	if !strings.Contains(strings.ToLower(joined), "not found") {
		t.Errorf("diagnostic should read as not_found, got:\n%s", joined)
	}
	if !strings.Contains(joined, "Get-WindowsCapability -Online") {
		t.Errorf("diagnostic should hint at host-side discovery, got:\n%s", joined)
	}
}

func TestCapabilityDSRead_NotFoundTypedError(t *testing.T) {
	fake := &fakeCapabilityClient{
		readErr: winclient.NewCapabilityError(winclient.CapabilityErrorNotFound, "no such capability", nil, nil),
	}
	d := &windowsCapabilityDataSource{client: fake}
	resp := capabilityDSRead(t, d, capabilityDSConfig(t, capTestName))
	assertCapabilityDSNotFound(t, resp, capTestName)
}

func TestCapabilityDSRead_NotFoundWrappedError(t *testing.T) {
	fake := &fakeCapabilityClient{
		readErr: fmt.Errorf("capability read: %w",
			winclient.NewCapabilityError(winclient.CapabilityErrorNotFound, "no such capability", nil, nil)),
	}
	d := &windowsCapabilityDataSource{client: fake}
	resp := capabilityDSRead(t, d, capabilityDSConfig(t, capTestName))
	assertCapabilityDSNotFound(t, resp, capTestName)
}

func TestCapabilityDSRead_NotFoundNilResult(t *testing.T) {
	fake := &fakeCapabilityClient{readOut: nil, readErr: nil}
	d := &windowsCapabilityDataSource{client: fake}
	resp := capabilityDSRead(t, d, capabilityDSConfig(t, capTestName))
	assertCapabilityDSNotFound(t, resp, capTestName)
}

// -----------------------------------------------------------------------------
// Read — other errors raise a diagnostic (never a not_found summary)
// -----------------------------------------------------------------------------

func TestCapabilityDSRead_OtherErrors(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		wantSub string
	}{
		{"permission_denied", winclient.NewCapabilityError(winclient.CapabilityErrorPermissionDenied, "access denied", nil, nil), "permission_denied"},
		{"timeout", winclient.NewCapabilityError(winclient.CapabilityErrorTimeout, "operation timed out", nil, nil), "timeout"},
		{"module_missing", winclient.NewCapabilityError(winclient.CapabilityErrorModuleMissing, "DISM cmdlets missing", nil, nil), "module_missing"},
		{"unknown", winclient.NewCapabilityError(winclient.CapabilityErrorUnknown, "weird failure", errors.New("root cause"), nil), "weird failure"},
		{"plain transport error", errors.New("dial tcp: connection refused"), "connection refused"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeCapabilityClient{readErr: tc.err}
			d := &windowsCapabilityDataSource{client: fake}
			resp := capabilityDSRead(t, d, capabilityDSConfig(t, capTestName))
			if !resp.Diagnostics.HasError() {
				t.Fatal("expected an error diagnostic")
			}
			joined := capJoinedDiags(resp.Diagnostics)
			if !strings.Contains(joined, tc.wantSub) {
				t.Errorf("diagnostic missing %q, got:\n%s", tc.wantSub, joined)
			}
			if !strings.Contains(joined, "Read windows_capability failed") {
				t.Errorf("non-not_found errors must use the generic Read summary, got:\n%s", joined)
			}
			if strings.Contains(joined, "Data source not found") {
				t.Errorf("non-not_found errors must not be reported as not found, got:\n%s", joined)
			}
		})
	}
}

func TestCapabilityDSRead_InvalidInstallState(t *testing.T) {
	fake := &fakeCapabilityClient{readOut: &winclient.CapabilityState{
		Name: capTestName, InstallState: "Bogus",
	}}
	d := &windowsCapabilityDataSource{client: fake}
	resp := capabilityDSRead(t, d, capabilityDSConfig(t, capTestName))
	if !resp.Diagnostics.HasError() {
		t.Fatal("unknown host install_state must error on Read")
	}
	joined := capJoinedDiags(resp.Diagnostics)
	if !strings.Contains(joined, "Bogus") || !strings.Contains(joined, "Installed") {
		t.Errorf("diagnostic should name the bad value and the expected values, got:\n%s", joined)
	}
}

func TestCapabilityDSRead_NilClient(t *testing.T) {
	d := &windowsCapabilityDataSource{}
	resp := capabilityDSRead(t, d, capabilityDSConfig(t, capTestName))
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag for unconfigured client")
	}
	if !strings.Contains(capJoinedDiags(resp.Diagnostics), "not configured") {
		t.Errorf("unexpected diag: %s", capJoinedDiags(resp.Diagnostics))
	}
}

func TestCapabilityDSRead_InvalidTimeoutsBlock(t *testing.T) {
	fake := &fakeCapabilityClient{readOut: okCapabilityState()}
	d := &windowsCapabilityDataSource{client: fake}
	cfg := dsConfigWithReadTimeout(t, capabilityDSConfig(t, capTestName), "not-a-duration")
	resp := capabilityDSRead(t, d, cfg)
	if !resp.Diagnostics.HasError() {
		t.Fatal("an unparsable timeouts.read must error before any Read")
	}
	if fake.lastRead != "" {
		t.Errorf("client must not be called when timeouts parsing fails, got Read(%q)", fake.lastRead)
	}
}

// -----------------------------------------------------------------------------
// Read — bounded by timeouts.read
// -----------------------------------------------------------------------------

// TestCapabilityDSRead_BoundedByTimeouts verifies Read runs under a deadline
// derived from timeouts.read: capabilityDSDefaultTimeout when absent, the
// configured value when set.
func TestCapabilityDSRead_BoundedByTimeouts(t *testing.T) {
	cases := []struct {
		name   string
		custom string // empty = absent timeouts block (default)
		want   time.Duration
	}{
		{"default", "", capabilityDSDefaultTimeout},
		{"custom", "8s", 8 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeCapabilityClientDS{}
			fake.readOut = okCapabilityState()
			d := &windowsCapabilityDataSource{client: fake}
			cfg := capabilityDSConfig(t, capTestName)
			if tc.custom != "" {
				cfg = dsConfigWithReadTimeout(t, cfg, tc.custom)
			}
			resp := capabilityDSRead(t, d, cfg)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Read diags: %v", capDiagStrings(resp.Diagnostics))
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
