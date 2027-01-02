// Package provider — unit tests for the windows_domain_membership data source.
//
// windows_domain_membership is a singleton: no Required lookup keys.
// check_secure_channel is Optional+Computed (default true). Tests cover:
// Metadata, Schema, Configure, Read workgroup/joined paths, the
// check_secure_channel=false skip, unknown domain roles, Read errors and
// timeout bounding.
package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// Fake client
// ---------------------------------------------------------------------------

type fakeDomainMembershipClientDS struct {
	readOut  *winclient.DomainMembershipState
	readErr  error
	readOpts *winclient.DomainMembershipReadOptions

	deadline time.Time
	ok       bool
}

func (f *fakeDomainMembershipClientDS) Read(_ context.Context) (*winclient.DomainMembershipState, error) {
	return f.readOut, f.readErr
}

func (f *fakeDomainMembershipClientDS) ReadWithOptions(ctx context.Context, opts winclient.DomainMembershipReadOptions) (*winclient.DomainMembershipState, error) {
	f.deadline, f.ok = ctx.Deadline()
	f.readOpts = &opts
	return f.readOut, f.readErr
}

func (f *fakeDomainMembershipClientDS) Join(_ context.Context, _ winclient.DomainJoinInput) (*winclient.DomainMembershipState, *winclient.DomainJoinResult, error) {
	panic("Join not used in data source")
}

func (f *fakeDomainMembershipClientDS) Unjoin(_ context.Context, _ winclient.DomainUnjoinInput) (*winclient.DomainMembershipState, *winclient.DomainUnjoinResult, error) {
	panic("Unjoin not used in data source")
}

func (f *fakeDomainMembershipClientDS) MoveComputerAccount(_ context.Context, _ winclient.DomainComputerMoveInput) (*winclient.DomainMembershipState, error) {
	panic("MoveComputerAccount not used in data source")
}

// ---------------------------------------------------------------------------
// tftypes helpers
// ---------------------------------------------------------------------------

func domainMembershipDSObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                          tftypes.String,
		"part_of_domain":              tftypes.Bool,
		"domain":                      tftypes.String,
		"workgroup":                   tftypes.String,
		"computer_name":               tftypes.String,
		"dns_host_name":               tftypes.String,
		"fqdn":                        tftypes.String,
		"netbios_domain":              tftypes.String,
		"domain_role":                 tftypes.String,
		"distinguished_name":          tftypes.String,
		"computer_distinguished_name": tftypes.String,
		"ou_path":                     tftypes.String,
		"pending_reboot":              tftypes.Bool,
		"secure_channel_ok":           tftypes.Bool,
		"check_secure_channel":        tftypes.Bool,
		"timeouts":                    dsTimeoutsObjType(),
	}}
}

func domainMembershipDSConfig(checkSecureChannel tftypes.Value) tfsdk.Config {
	d := &windowsDomainMembershipDataSource{}
	sr := datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, &sr)
	return tfsdk.Config{
		Schema: sr.Schema,
		Raw: tftypes.NewValue(domainMembershipDSObjType(), map[string]tftypes.Value{
			"id":                          tftypes.NewValue(tftypes.String, nil),
			"part_of_domain":              tftypes.NewValue(tftypes.Bool, nil),
			"domain":                      tftypes.NewValue(tftypes.String, nil),
			"workgroup":                   tftypes.NewValue(tftypes.String, nil),
			"computer_name":               tftypes.NewValue(tftypes.String, nil),
			"dns_host_name":               tftypes.NewValue(tftypes.String, nil),
			"fqdn":                        tftypes.NewValue(tftypes.String, nil),
			"netbios_domain":              tftypes.NewValue(tftypes.String, nil),
			"domain_role":                 tftypes.NewValue(tftypes.String, nil),
			"distinguished_name":          tftypes.NewValue(tftypes.String, nil),
			"computer_distinguished_name": tftypes.NewValue(tftypes.String, nil),
			"ou_path":                     tftypes.NewValue(tftypes.String, nil),
			"pending_reboot":              tftypes.NewValue(tftypes.Bool, nil),
			"secure_channel_ok":           tftypes.NewValue(tftypes.Bool, nil),
			"check_secure_channel":        checkSecureChannel,
			"timeouts":                    dsNullTimeoutsValue(),
		}),
	}
}

func domainMembershipDSNullConfig() tfsdk.Config {
	return domainMembershipDSConfig(tftypes.NewValue(tftypes.Bool, nil))
}

// ---------------------------------------------------------------------------
// Metadata
// ---------------------------------------------------------------------------

func TestDomainMembershipDSMetadata(t *testing.T) {
	d := &windowsDomainMembershipDataSource{}
	resp := &datasource.MetadataResponse{}
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_domain_membership" {
		t.Errorf("TypeName = %q, want windows_domain_membership", resp.TypeName)
	}
}

func TestNewWindowsDomainMembershipDataSource_NotNil(t *testing.T) {
	if NewWindowsDomainMembershipDataSource() == nil {
		t.Fatal("constructor must not return nil")
	}
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

func TestDomainMembershipDSSchema_AllAttributes(t *testing.T) {
	d := &windowsDomainMembershipDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	want := []string{
		"id", "part_of_domain", "domain", "workgroup", "computer_name",
		"dns_host_name", "fqdn", "netbios_domain", "domain_role",
		"distinguished_name", "computer_distinguished_name", "ou_path",
		"pending_reboot", "secure_channel_ok", "check_secure_channel",
		"timeouts",
	}
	for _, k := range want {
		if _, ok := resp.Schema.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	if len(resp.Schema.Attributes) != len(want) {
		t.Errorf("schema has %d attributes, want %d", len(resp.Schema.Attributes), len(want))
	}
}

// TestDomainMembershipDSTimeouts_PositiveDurationValidator pins the
// data-source half of finding F04 (cycle 2): timeouts.read must carry
// the provider positivity validator so "-5m"/"0s" fail at plan time,
// while a valid positive and null validate cleanly.
func TestDomainMembershipDSTimeouts_PositiveDurationValidator(t *testing.T) {
	d := &windowsDomainMembershipDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	nested, ok := resp.Schema.Attributes["timeouts"].(dsschema.SingleNestedAttribute)
	if !ok {
		t.Fatalf("timeouts attribute must be a SingleNestedAttribute, got %T", resp.Schema.Attributes["timeouts"])
	}
	sa, ok := nested.Attributes["read"].(dsschema.StringAttribute)
	if !ok {
		t.Fatalf("timeouts.read must be a StringAttribute, got %T", nested.Attributes["read"])
	}
	var positivity validator.String
	for _, v := range sa.Validators {
		if _, is := v.(timeoutDurationValidator); is {
			positivity = v
		}
	}
	if positivity == nil {
		t.Fatal("timeouts.read must carry timeoutDurationValidator (positive durations only)")
	}
	for _, tc := range []struct {
		val     types.String
		wantErr bool
	}{
		{types.StringValue("-5m"), true},
		{types.StringValue("0s"), true},
		{types.StringValue("1s"), false},
		{types.StringNull(), false},
	} {
		vresp := &validator.StringResponse{}
		positivity.ValidateString(context.Background(), validator.StringRequest{
			Path:        path.Root("timeouts").AtName("read"),
			ConfigValue: tc.val,
		}, vresp)
		if vresp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("read timeout %q: HasError=%v, want %v (diags: %v)", tc.val.ValueString(), vresp.Diagnostics.HasError(), tc.wantErr, vresp.Diagnostics)
		}
	}
}

func TestDomainMembershipDSSchema_NoRequired(t *testing.T) {
	d := &windowsDomainMembershipDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	for k, attr := range resp.Schema.Attributes {
		type requiredChecker interface{ IsRequired() bool }
		rc, ok := attr.(requiredChecker)
		if ok && rc.IsRequired() {
			t.Errorf("domain membership DS attribute %q is Required, but singleton DS should have no required keys", k)
		}
	}
}

func TestDomainMembershipDSSchema_CheckSecureChannelDefault(t *testing.T) {
	d := &windowsDomainMembershipDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	attr, ok := resp.Schema.Attributes["check_secure_channel"]
	if !ok {
		t.Fatal("schema missing check_secure_channel")
	}
	type optionalChecker interface{ IsOptional() bool }
	type computedChecker interface{ IsComputed() bool }
	if oc, ok := attr.(optionalChecker); !ok || !oc.IsOptional() {
		t.Error("check_secure_channel must be Optional")
	}
	if cc, ok := attr.(computedChecker); !ok || !cc.IsComputed() {
		t.Error("check_secure_channel must be Computed")
	}
}

// TestDomainMembershipDSSchema_DNAttrsComputedOnly pins the #646
// data-source projection shape: distinguished_name and ou_path are
// Computed-only (observed, never configured).
func TestDomainMembershipDSSchema_DNAttrsComputedOnly(t *testing.T) {
	d := &windowsDomainMembershipDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	for _, name := range []string{"distinguished_name", "ou_path"} {
		sa, ok := resp.Schema.Attributes[name].(dsschema.StringAttribute)
		if !ok {
			t.Fatalf("%s must be a StringAttribute, got %T", name, resp.Schema.Attributes[name])
		}
		if !sa.Computed || sa.Optional || sa.Required {
			t.Errorf("%s must be Computed-only, got Computed=%v Optional=%v Required=%v",
				name, sa.Computed, sa.Optional, sa.Required)
		}
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestDomainMembershipDSConfigure_Nil(t *testing.T) {
	d := &windowsDomainMembershipDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData must not produce error: %v", resp.Diagnostics)
	}
}

func TestDomainMembershipDSConfigure_WrongType(t *testing.T) {
	d := &windowsDomainMembershipDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: 42}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong type must produce error")
	}
	if !strings.Contains(resp.Diagnostics[0].Detail(), "winclient.Client") {
		t.Errorf("error detail: %s", resp.Diagnostics[0].Detail())
	}
}

func TestDomainMembershipDSConfigure_CorrectType(t *testing.T) {
	d := &windowsDomainMembershipDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: &winclient.Client{}}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("unexpected error: %v", resp.Diagnostics)
	}
}

// ---------------------------------------------------------------------------
// Read — joined host
// ---------------------------------------------------------------------------

func joinedDMState() *winclient.DomainMembershipState {
	return &winclient.DomainMembershipState{
		Domain:                    "corp.example.com",
		PartOfDomain:              true,
		ComputerName:              "WIN01",
		DNSHostName:               "win01.corp.example.com",
		NetBIOSDomain:             "CORP",
		DomainRole:                "MemberServer",
		MachineID:                 "machine-guid-123",
		PendingReboot:             false,
		SecureChannelOk:           true,
		ComputerDistinguishedName: `CN=WIN01,OU=Servers,DC=corp,DC=example,DC=com`,
		OUPath:                    "OU=Servers,DC=corp,DC=example,DC=com",
		OUPathKnown:               true,
	}
}

func TestDomainMembershipDSRead_Joined(t *testing.T) {
	fake := &fakeDomainMembershipClientDS{readOut: joinedDMState()}
	d := &windowsDomainMembershipDataSource{dm: fake}
	cfg := domainMembershipDSNullConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", resp.Diagnostics)
	}
	var state windowsDomainMembershipDataSourceModel
	resp.State.Get(context.Background(), &state)
	if state.ID.ValueString() != "machine-guid-123" {
		t.Errorf("ID = %q, want machine_id", state.ID.ValueString())
	}
	if !state.PartOfDomain.ValueBool() {
		t.Error("PartOfDomain should be true")
	}
	if state.Domain.ValueString() != "corp.example.com" {
		t.Errorf("Domain = %q", state.Domain.ValueString())
	}
	if state.Workgroup.IsNull() || state.Workgroup.ValueString() != "" {
		t.Errorf("Workgroup = %q, want empty when joined", state.Workgroup.ValueString())
	}
	if state.ComputerName.ValueString() != "WIN01" {
		t.Errorf("ComputerName = %q", state.ComputerName.ValueString())
	}
	if state.DNSHostName.ValueString() != "win01.corp.example.com" {
		t.Errorf("DNSHostName = %q", state.DNSHostName.ValueString())
	}
	if state.FQDN.ValueString() != state.DNSHostName.ValueString() {
		t.Errorf("FQDN = %q, want dns_host_name alias %q", state.FQDN.ValueString(), state.DNSHostName.ValueString())
	}
	if state.NetBIOSDomain.ValueString() != "CORP" {
		t.Errorf("NetBIOSDomain = %q", state.NetBIOSDomain.ValueString())
	}
	if state.DomainRole.ValueString() != "MemberServer" {
		t.Errorf("DomainRole = %q", state.DomainRole.ValueString())
	}
	if state.DistinguishedName.ValueString() != "CN=WIN01,OU=Servers,DC=corp,DC=example,DC=com" {
		t.Errorf("DistinguishedName = %q, want computer DN (#646)", state.DistinguishedName.ValueString())
	}
	if state.OUPath.ValueString() != "OU=Servers,DC=corp,DC=example,DC=com" {
		t.Errorf("OUPath = %q, want parent DN (#646)", state.OUPath.ValueString())
	}
	if state.SecureChannelOk.IsNull() || !state.SecureChannelOk.ValueBool() {
		t.Errorf("SecureChannelOk should be true, got null=%v", state.SecureChannelOk.IsNull())
	}
	if !state.CheckSecureChannel.ValueBool() {
		t.Error("CheckSecureChannel should default to true in state")
	}
	if fake.readOpts == nil || !fake.readOpts.CheckSecureChannel {
		t.Errorf("ReadWithOptions opts = %+v, want CheckSecureChannel=true", fake.readOpts)
	}
}

// ---------------------------------------------------------------------------
// Read — workgroup host
// ---------------------------------------------------------------------------

func TestDomainMembershipDSRead_Workgroup(t *testing.T) {
	fake := &fakeDomainMembershipClientDS{readOut: &winclient.DomainMembershipState{
		PartOfDomain:      false,
		Workgroup:         "WORKGROUP",
		ComputerName:      "WIN01",
		DNSHostName:       "win01",
		DomainRole:        "StandaloneWorkstation",
		MachineID:         "machine-guid-456",
		SecureChannelOk:   false,
		SecureChannelNull: true,
	}}
	d := &windowsDomainMembershipDataSource{dm: fake}
	cfg := domainMembershipDSNullConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", resp.Diagnostics)
	}
	var state windowsDomainMembershipDataSourceModel
	resp.State.Get(context.Background(), &state)
	if state.PartOfDomain.ValueBool() {
		t.Error("PartOfDomain should be false")
	}
	if state.Domain.ValueString() != "" {
		t.Errorf("Domain = %q, want empty (never the workgroup name)", state.Domain.ValueString())
	}
	if state.Workgroup.ValueString() != "WORKGROUP" {
		t.Errorf("Workgroup = %q, want WORKGROUP", state.Workgroup.ValueString())
	}
	if state.NetBIOSDomain.ValueString() != "" {
		t.Errorf("NetBIOSDomain = %q, want empty when not joined", state.NetBIOSDomain.ValueString())
	}
	// #646: a workgroup host has no computer account, so both AD
	// location attributes are empty (never a stale/projected DN).
	if state.DistinguishedName.ValueString() != "" {
		t.Errorf("DistinguishedName = %q, want empty for a workgroup host", state.DistinguishedName.ValueString())
	}
	if state.OUPath.ValueString() != "" {
		t.Errorf("OUPath = %q, want empty for a workgroup host", state.OUPath.ValueString())
	}
	if state.DomainRole.ValueString() != "StandaloneWorkstation" {
		t.Errorf("DomainRole = %q", state.DomainRole.ValueString())
	}
	if !state.SecureChannelOk.IsNull() {
		t.Error("SecureChannelOk should be null for a workgroup host")
	}
	if state.ID.ValueString() != "machine-guid-456" {
		t.Errorf("ID = %q, want machine_id", state.ID.ValueString())
	}
}

// ---------------------------------------------------------------------------
// Read — check_secure_channel=false skips the probe
// ---------------------------------------------------------------------------

func TestDomainMembershipDSRead_SkipSecureChannel(t *testing.T) {
	fake := &fakeDomainMembershipClientDS{readOut: &winclient.DomainMembershipState{
		Domain:            "corp.example.com",
		PartOfDomain:      true,
		ComputerName:      "WIN01",
		DNSHostName:       "win01.corp.example.com",
		NetBIOSDomain:     "CORP",
		DomainRole:        "MemberServer",
		MachineID:         "machine-guid-789",
		SecureChannelOk:   false,
		SecureChannelNull: true,
	}}
	d := &windowsDomainMembershipDataSource{dm: fake}
	cfg := domainMembershipDSConfig(tftypes.NewValue(tftypes.Bool, false))
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", resp.Diagnostics)
	}
	if fake.readOpts == nil || fake.readOpts.CheckSecureChannel {
		t.Errorf("ReadWithOptions opts = %+v, want CheckSecureChannel=false", fake.readOpts)
	}
	var state windowsDomainMembershipDataSourceModel
	resp.State.Get(context.Background(), &state)
	if !state.SecureChannelOk.IsNull() {
		t.Error("SecureChannelOk should be null when the probe is skipped")
	}
	if state.CheckSecureChannel.ValueBool() {
		t.Error("CheckSecureChannel should stay false in state")
	}
}

// ---------------------------------------------------------------------------
// Read — empty machine ID is an error, never a placeholder ID
// ---------------------------------------------------------------------------

func TestDomainMembershipDSRead_EmptyMachineIDErrors(t *testing.T) {
	out := joinedDMState()
	out.MachineID = ""
	d := &windowsDomainMembershipDataSource{dm: &fakeDomainMembershipClientDS{readOut: out}}
	cfg := domainMembershipDSNullConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when MachineGuid is missing")
	}
}

// ---------------------------------------------------------------------------
// Read — error paths
// ---------------------------------------------------------------------------

func TestDomainMembershipDSRead_Error(t *testing.T) {
	d := &windowsDomainMembershipDataSource{dm: &fakeDomainMembershipClientDS{
		readErr: errors.New("SSH unreachable"),
	}}
	cfg := domainMembershipDSNullConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error from read failure")
	}
}

// TestDomainMembershipDSRead_ADUnavailableFailsLoud pins the typed
// failure leg of the #646 DS projection: a joined host whose AD read
// fails (ad_unavailable) surfaces the kind in the diagnostic instead
// of reporting an empty distinguished_name/ou_path.
func TestDomainMembershipDSRead_ADUnavailableFailsLoud(t *testing.T) {
	d := &windowsDomainMembershipDataSource{dm: &fakeDomainMembershipClientDS{
		readErr: winclient.NewDomainMembershipError(
			winclient.DomainMembershipErrorADUnavailable, "DC unreachable", nil, nil),
	}}
	cfg := domainMembershipDSNullConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic from AD read failure")
	}
	if !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "ad_unavailable") {
		t.Errorf("diagnostic must carry the typed kind: %s", resp.Diagnostics.Errors()[0].Detail())
	}
}

func TestDomainMembershipDSRead_NilState(t *testing.T) {
	d := &windowsDomainMembershipDataSource{dm: &fakeDomainMembershipClientDS{}}
	cfg := domainMembershipDSNullConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error from nil state")
	}
}

// TestDomainMembershipDSRead_BoundedByTimeouts verifies the data source
// Read runs under a deadline derived from `timeouts.read` (issue #197):
// domainMembershipDSDefaultTimeout when the block is absent, the configured
// value when set.
func TestDomainMembershipDSRead_BoundedByTimeouts(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name       string
		customRead string // empty = absent timeouts block (default)
		want       time.Duration
	}{
		{"default", "", domainMembershipDSDefaultTimeout},
		{"custom", "8s", 8 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeDomainMembershipClientDS{readOut: joinedDMState()}
			d := &windowsDomainMembershipDataSource{dm: fake}
			cfg := domainMembershipDSNullConfig()
			if tc.customRead != "" {
				cfg = dsConfigWithReadTimeout(t, cfg, tc.customRead)
			}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
			d.Read(ctx, datasource.ReadRequest{Config: cfg}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Read diags: %v", resp.Diagnostics)
			}
			if !fake.ok {
				t.Fatal("Read ran without a context deadline; timeouts.read is not bound (issue #197)")
			}
			if remaining := time.Until(fake.deadline); remaining <= 0 || remaining > tc.want {
				t.Errorf("Read deadline in %v, want (0, %v]", remaining, tc.want)
			}
		})
	}
}
