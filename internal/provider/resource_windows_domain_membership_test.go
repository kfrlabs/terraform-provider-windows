// Package provider — unit tests for the windows_domain_membership resource.
//
// These tests exercise the schema, validators, helpers, and CRUD handlers
// without touching SSH. They use a fakeDomainMembershipClient injected into
// windowsDomainMembershipResource.dm.
package provider

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// -----------------------------------------------------------------------------
// Fake WindowsDomainMembershipClient
// -----------------------------------------------------------------------------

type fakeDomainMembershipClient struct {
	readOut   *winclient.DomainMembershipState
	readErr   error
	joinOut   *winclient.DomainMembershipState
	joinRes   *winclient.DomainJoinResult
	joinErr   error
	joinInput *winclient.DomainJoinInput
	unjoinOut *winclient.DomainMembershipState
	unjoinRes *winclient.DomainUnjoinResult
	unjoinErr error
	unjoinIn  *winclient.DomainUnjoinInput
	moveOut   *winclient.DomainMembershipState
	moveErr   error
	moveIn    *winclient.DomainComputerMoveInput
	// moveUpdatesRead makes MoveComputerAccount rewrite readOut's OU
	// to the move target, simulating a landed move for the verify
	// re-read in Update. Without it the verify re-read still observes
	// the pre-move OU (the mismatch path).
	moveUpdatesRead bool
	readCalls       int
	joinCalls       int
	unjoinCalls     int
	moveCalls       int
}

func (f *fakeDomainMembershipClient) Read(_ context.Context) (*winclient.DomainMembershipState, error) {
	f.readCalls++
	return f.readOut, f.readErr
}

// ReadWithOptions mirrors Read for resource tests: the resource never
// skips the secure-channel probe.
func (f *fakeDomainMembershipClient) ReadWithOptions(_ context.Context, _ winclient.DomainMembershipReadOptions) (*winclient.DomainMembershipState, error) {
	f.readCalls++
	return f.readOut, f.readErr
}

func (f *fakeDomainMembershipClient) Join(_ context.Context, in winclient.DomainJoinInput) (*winclient.DomainMembershipState, *winclient.DomainJoinResult, error) {
	f.joinCalls++
	f.joinInput = &in
	return f.joinOut, f.joinRes, f.joinErr
}

func (f *fakeDomainMembershipClient) Unjoin(_ context.Context, in winclient.DomainUnjoinInput) (*winclient.DomainMembershipState, *winclient.DomainUnjoinResult, error) {
	f.unjoinCalls++
	f.unjoinIn = &in
	return f.unjoinOut, f.unjoinRes, f.unjoinErr
}

func (f *fakeDomainMembershipClient) MoveComputerAccount(_ context.Context, in winclient.DomainComputerMoveInput) (*winclient.DomainMembershipState, error) {
	f.moveCalls++
	f.moveIn = &in
	if f.moveUpdatesRead && f.readOut != nil {
		f.readOut.OUPath = in.TargetOUPath
		f.readOut.OUPathKnown = true
		f.readOut.ComputerDistinguishedName = "CN=" + f.readOut.ComputerName + "," + in.TargetOUPath
	}
	if f.moveOut != nil {
		return f.moveOut, f.moveErr
	}
	return &winclient.DomainMembershipState{
		ComputerName:              in.ComputerName,
		ComputerDistinguishedName: "CN=" + in.ComputerName + "," + in.TargetOUPath,
		OUPath:                    in.TargetOUPath,
		OUPathKnown:               true,
	}, f.moveErr
}

// fakeDMState builds a realistic DomainMembershipState for tests.
func fakeDMState(domain string, partOfDomain bool, pendingReboot bool) *winclient.DomainMembershipState {
	return &winclient.DomainMembershipState{
		Domain:          domain,
		PartOfDomain:    partOfDomain,
		ComputerName:    "WIN01",
		PendingReboot:   pendingReboot,
		SecureChannelOk: partOfDomain,
	}
}

// dmCredentialObjectType is the tftypes form of the join_credential block.
func dmCredentialObjectType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"username":    tftypes.String,
		"password":    tftypes.String,
		"password_wo": tftypes.String,
	}}
}

// dmObjectType mirrors the domain_membership schema attribute set.
func dmObjectType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                          tftypes.String,
		"domain":                      tftypes.String,
		"ou_path":                     tftypes.String,
		"server":                      tftypes.String,
		"join_credential":             dmCredentialObjectType(),
		"restart":                     tftypes.Bool,
		"unjoin_on_destroy":           tftypes.Bool,
		"unjoin_workgroup_name":       tftypes.String,
		"computer_name":               tftypes.String,
		"computer_distinguished_name": tftypes.String,
		"distinguished_name":          tftypes.String,
		"pending_reboot":              tftypes.Bool,
		"secure_channel_ok":           tftypes.Bool,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

// dmNullTimeoutsValue is the absent value for the `timeouts {}` block.
func dmNullTimeoutsValue() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

// dmTimeoutsValue builds a `timeouts {}` value carrying a duration for one
// named operation (create/read/update/delete), the rest null.
func dmTimeoutsValue(op, d string) tftypes.Value {
	vals := map[string]tftypes.Value{
		"create": tftypes.NewValue(tftypes.String, nil),
		"read":   tftypes.NewValue(tftypes.String, nil),
		"update": tftypes.NewValue(tftypes.String, nil),
		"delete": tftypes.NewValue(tftypes.String, nil),
	}
	vals[op] = tftypes.NewValue(tftypes.String, d)
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, vals)
}

// dmCredentialValue builds a join_credential tftypes value.
func dmCredentialValue(username, password, passwordWO string) tftypes.Value {
	strOrNil := func(s string) tftypes.Value {
		if s == "" {
			return tftypes.NewValue(tftypes.String, nil)
		}
		return tftypes.NewValue(tftypes.String, s)
	}
	// passwordWO uses a sentinel: "\x00set" means set-empty-string is not
	// needed — empty string and null are treated the same by the handler.
	return tftypes.NewValue(dmCredentialObjectType(), map[string]tftypes.Value{
		"username":    strOrNil(username),
		"password":    strOrNil(password),
		"password_wo": strOrNil(passwordWO),
	})
}

func dmObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := map[string]tftypes.Value{
		"id":                          tftypes.NewValue(tftypes.String, nil),
		"domain":                      tftypes.NewValue(tftypes.String, nil),
		"ou_path":                     tftypes.NewValue(tftypes.String, nil),
		"server":                      tftypes.NewValue(tftypes.String, nil),
		"join_credential":             tftypes.NewValue(dmCredentialObjectType(), nil),
		"restart":                     tftypes.NewValue(tftypes.Bool, false),
		"unjoin_on_destroy":           tftypes.NewValue(tftypes.Bool, false),
		"unjoin_workgroup_name":       tftypes.NewValue(tftypes.String, nil),
		"computer_name":               tftypes.NewValue(tftypes.String, nil),
		"computer_distinguished_name": tftypes.NewValue(tftypes.String, nil),
		"distinguished_name":          tftypes.NewValue(tftypes.String, nil),
		"pending_reboot":              tftypes.NewValue(tftypes.Bool, nil),
		"secure_channel_ok":           tftypes.NewValue(tftypes.Bool, nil),
		"timeouts":                    dmNullTimeoutsValue(),
	}
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(dmObjectType(), base)
}

// dmConfig wraps a raw value as a tfsdk.Config for Create handlers that read
// WriteOnly values from config.
func dmConfig(t *testing.T, schema resource.SchemaResponse, raw tftypes.Value) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{Schema: schema.Schema, Raw: raw}
}

// -----------------------------------------------------------------------------
// Metadata + Schema
// -----------------------------------------------------------------------------

func TestDomainMembershipMetadata(t *testing.T) {
	r := &windowsDomainMembershipResource{}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_domain_membership" {
		t.Errorf("TypeName = %q, want windows_domain_membership", resp.TypeName)
	}
}

func TestDomainMembershipSchema_HasRequiredAttributes(t *testing.T) {
	s := windowsDomainMembershipSchemaDefinition(context.Background())
	want := []string{"id", "domain", "ou_path", "server", "join_credential", "restart",
		"unjoin_on_destroy", "unjoin_workgroup_name", "computer_name", "computer_distinguished_name", "distinguished_name", "pending_reboot", "secure_channel_ok", "timeouts"}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
}

func TestNewWindowsDomainMembershipResource_NotNil(t *testing.T) {
	if NewWindowsDomainMembershipResource() == nil {
		t.Fatal("NewWindowsDomainMembershipResource must not return nil")
	}
}

func TestDomainMembershipSchema_TimeoutsBlock(t *testing.T) {
	s := windowsDomainMembershipSchemaDefinition(context.Background())
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Fatal("schema missing timeouts block")
	}
}

// TestDomainMembershipTimeouts_PositiveDurationValidators pins finding
// F04 (cycle 2): every nested per-operation timeout must carry the
// provider positivity validator so "-5m"/"0s" are rejected at plan time
// instead of planning cleanly (the upstream framework-timeouts
// validator checks parseability only). Valid positives and null keep
// validating cleanly, mirroring timeoutDurationValidator semantics on
// the provider-level `timeout` attribute.
func TestDomainMembershipTimeouts_PositiveDurationValidators(t *testing.T) {
	s := windowsDomainMembershipSchemaDefinition(context.Background())
	nested, ok := s.Attributes["timeouts"].(schema.SingleNestedAttribute)
	if !ok {
		t.Fatalf("timeouts attribute must be a SingleNestedAttribute, got %T", s.Attributes["timeouts"])
	}
	var positivity validator.String
	for _, op := range []string{"create", "read", "update", "delete"} {
		sa, ok := nested.Attributes[op].(schema.StringAttribute)
		if !ok {
			t.Fatalf("timeouts.%s must be a StringAttribute, got %T", op, nested.Attributes[op])
		}
		found := false
		for _, v := range sa.Validators {
			if _, is := v.(timeoutDurationValidator); is {
				found = true
				positivity = v
			}
		}
		if !found {
			t.Errorf("timeouts.%s must carry timeoutDurationValidator (positive durations only)", op)
		}
	}
	if positivity == nil {
		t.Fatal("no positivity validator found on timeouts attributes")
	}
	for _, tc := range []struct {
		val     types.String
		wantErr bool
	}{
		{types.StringValue("-5m"), true},
		{types.StringValue("0s"), true},
		{types.StringValue("1s"), false},
		{types.StringValue("24h"), false},
		{types.StringNull(), false},
		{types.StringUnknown(), false},
	} {
		resp := &validator.StringResponse{}
		positivity.ValidateString(context.Background(), validator.StringRequest{
			Path:        path.Root("timeouts").AtName("create"),
			ConfigValue: tc.val,
		}, resp)
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("timeout %q: HasError=%v, want %v (diags: %v)", tc.val.ValueString(), resp.Diagnostics.HasError(), tc.wantErr, resp.Diagnostics)
			continue
		}
		if tc.wantErr && (len(resp.Diagnostics) == 0 || !strings.Contains(resp.Diagnostics[0].Detail(), "must be a positive duration")) {
			t.Errorf("timeout %q: diagnostic must demand a positive duration, got %v", tc.val.ValueString(), resp.Diagnostics)
		}
	}
}

// -----------------------------------------------------------------------------
// Configure
// -----------------------------------------------------------------------------

func TestDomainMembershipConfigure_NilProviderData(t *testing.T) {
	r := &windowsDomainMembershipResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should be a no-op: %v", resp.Diagnostics)
	}
}

func TestDomainMembershipConfigure_WrongType(t *testing.T) {
	r := &windowsDomainMembershipResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "bad-type"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong-type ProviderData should produce an error diagnostic")
	}
}

func TestDomainMembershipConfigure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: winclient.BoolPtr(true)})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	r := &windowsDomainMembershipResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if r.dm == nil {
		t.Error("Configure must populate dm field")
	}
}

// -----------------------------------------------------------------------------
// ConfigValidators
// -----------------------------------------------------------------------------

func TestDomainMembershipConfigValidators_UnjoinRequiresStatePassword(t *testing.T) {
	schemaDef := windowsDomainMembershipSchemaDefinition(context.Background())

	// unjoin_on_destroy=true with password_wo only → error.
	raw := dmObj(map[string]tftypes.Value{
		"domain":            tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential":   dmCredentialValue("joiner", "", "wo-secret"),
		"unjoin_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	var model windowsDomainMembershipModel
	cfg := tfsdk.Config{Schema: schemaDef, Raw: raw}
	if diags := cfg.Get(context.Background(), &model); diags.HasError() {
		t.Fatalf("Config.Get: %v", diags)
	}
	v := domainMembershipUnjoinValidator{}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(),
		resource.ValidateConfigRequest{Config: cfg}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("unjoin_on_destroy=true with password_wo must be rejected")
	} else if !strings.Contains(resp.Diagnostics[0].Detail(), "unavailable at destroy time") {
		t.Errorf("diagnostic should explain destroy-time unavailability: %s", resp.Diagnostics[0].Detail())
	}

	// unjoin_on_destroy=true with password → passes.
	rawOK := dmObj(map[string]tftypes.Value{
		"domain":            tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential":   dmCredentialValue("joiner", "state-secret", ""),
		"unjoin_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	respOK := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(),
		resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: schemaDef, Raw: rawOK}}, respOK)
	if respOK.Diagnostics.HasError() {
		t.Errorf("unjoin with state password should pass: %v", respOK.Diagnostics)
	}

	// unjoin_on_destroy=true with unknown password (plan-time reference) →
	// skipped; Delete fails closed if the password is still absent.
	unknownCred := tftypes.NewValue(dmCredentialObjectType(), map[string]tftypes.Value{
		"username":    tftypes.NewValue(tftypes.String, "joiner"),
		"password":    tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"password_wo": tftypes.NewValue(tftypes.String, nil),
	})
	rawUnknown := dmObj(map[string]tftypes.Value{
		"domain":            tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential":   unknownCred,
		"unjoin_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	respUnknown := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(),
		resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: schemaDef, Raw: rawUnknown}}, respUnknown)
	if respUnknown.Diagnostics.HasError() {
		t.Errorf("unjoin with unknown password should be skipped: %v", respUnknown.Diagnostics)
	}

	// unjoin_on_destroy=false with password_wo → passes.
	rawWO := dmObj(map[string]tftypes.Value{
		"domain":            tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential":   dmCredentialValue("joiner", "", "wo-secret"),
		"unjoin_on_destroy": tftypes.NewValue(tftypes.Bool, false),
	})
	respWO := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(),
		resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: schemaDef, Raw: rawWO}}, respWO)
	if respWO.Diagnostics.HasError() {
		t.Errorf("password_wo without unjoin should pass: %v", respWO.Diagnostics)
	}
}

// -----------------------------------------------------------------------------
// Create handler
// -----------------------------------------------------------------------------

func TestDomainMembershipCreate_HappyPath(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		joinOut: fakeDMState("corp.example.com", true, true),
		joinRes: &winclient.DomainJoinResult{RebootScheduled: false},
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	raw := dmObj(map[string]tftypes.Value{
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner@corp.example.com", "S3cret!", ""),
	})
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: raw}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan, Config: dmConfig(t, *schemaResp, raw)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", resp.Diagnostics)
	}
	var m windowsDomainMembershipModel
	resp.State.Get(context.Background(), &m)
	if m.ID.ValueString() != "corp.example.com" {
		t.Errorf("ID = %q, want lower-cased domain", m.ID.ValueString())
	}
	if m.ComputerName.ValueString() != "WIN01" {
		t.Errorf("ComputerName = %q, want WIN01", m.ComputerName.ValueString())
	}
	if !m.PendingReboot.ValueBool() {
		t.Error("PendingReboot should be true after join")
	}
	if fake.joinCalls != 1 {
		t.Errorf("Join calls = %d, want 1", fake.joinCalls)
	}
	if fake.joinInput == nil || fake.joinInput.Password != "S3cret!" {
		t.Error("join password must reach the client input")
	}
	// Restart=false with pending reboot → warning, not error.
	if resp.Diagnostics.HasError() {
		t.Errorf("pending reboot must warn, not error: %v", resp.Diagnostics)
	}
}

func TestDomainMembershipCreate_IDLowerCased(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		joinOut: fakeDMState("corp.example.com", true, false),
		joinRes: &winclient.DomainJoinResult{},
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	raw := dmObj(map[string]tftypes.Value{
		"domain":          tftypes.NewValue(tftypes.String, "CORP.EXAMPLE.COM"),
		"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
	})
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: raw}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan, Config: dmConfig(t, *schemaResp, raw)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", resp.Diagnostics)
	}
	var m windowsDomainMembershipModel
	resp.State.Get(context.Background(), &m)
	if m.ID.ValueString() != "corp.example.com" {
		t.Errorf("ID = %q, want lower-cased domain", m.ID.ValueString())
	}
	if fake.joinInput == nil || fake.joinInput.Domain != "corp.example.com" {
		t.Errorf("client must receive lower-cased domain, got %+v", fake.joinInput)
	}
}

func TestDomainMembershipCreate_PasswordWOFromConfig(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		joinOut: fakeDMState("corp.example.com", true, false),
		joinRes: &winclient.DomainJoinResult{},
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	// Plan carries null password_wo (WriteOnly is null in plan at apply);
	// config carries the value.
	planRaw := dmObj(map[string]tftypes.Value{
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "", ""),
	})
	configRaw := dmObj(map[string]tftypes.Value{
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "", "wo-secret"),
	})
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: planRaw}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan, Config: dmConfig(t, *schemaResp, configRaw)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", resp.Diagnostics)
	}
	if fake.joinInput == nil || fake.joinInput.Password != "wo-secret" {
		t.Errorf("password_wo must be overlaid from config, got %+v", fake.joinInput)
	}
}

// TestDomainMembershipCreate_RefreshesObservedOUFromRead pins the
// post-join refresh leg (#646): the CIM-only Join projection carries no
// OU, so Create re-reads through the AD path and records the observed
// ou_path / computer DN (echoing the planned spelling when equal).
func TestDomainMembershipCreate_RefreshesObservedOUFromRead(t *testing.T) {
	const joinedOU = "OU=Joined,DC=corp,DC=example,DC=com"
	fake := &fakeDomainMembershipClient{
		joinOut: fakeDMState("corp.example.com", true, false), // OUPathKnown=false
		joinRes: &winclient.DomainJoinResult{},
		readOut: dmObservedState(joinedOU),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	raw := dmObj(map[string]tftypes.Value{
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"ou_path":         tftypes.NewValue(tftypes.String, joinedOU),
		"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
	})
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: raw}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan, Config: dmConfig(t, *schemaResp, raw)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", resp.Diagnostics)
	}
	if fake.joinCalls != 1 {
		t.Errorf("Join calls = %d, want 1", fake.joinCalls)
	}
	if fake.readCalls != 1 {
		t.Errorf("Create must refresh once via Read when Join projects no OU (read=%d)", fake.readCalls)
	}
	var m windowsDomainMembershipModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if m.OUPath.ValueString() != joinedOU {
		t.Errorf("state ou_path = %q, want observed %q", m.OUPath.ValueString(), joinedOU)
	}
	if m.ComputerDN.ValueString() != "CN=WIN01,"+joinedOU {
		t.Errorf("state computer_distinguished_name = %q, want observed DN", m.ComputerDN.ValueString())
	}
}

// TestDomainMembershipCreate_PostJoinReadFailureFailsLoud pins the
// fail-loud leg of the post-join refresh: a successful join followed by
// an AD read failure (ad_module_missing) errors instead of silently
// keeping the declared ou_path.
func TestDomainMembershipCreate_PostJoinReadFailureFailsLoud(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		joinOut: fakeDMState("corp.example.com", true, false),
		joinRes: &winclient.DomainJoinResult{},
		readErr: winclient.NewDomainMembershipError(
			winclient.DomainMembershipErrorADModuleMissing, "RSAT missing", nil, nil),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	raw := dmObj(map[string]tftypes.Value{
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"ou_path":         tftypes.NewValue(tftypes.String, "OU=Joined,DC=corp,DC=example,DC=com"),
		"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
	})
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: raw}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan, Config: dmConfig(t, *schemaResp, raw)}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("post-join AD read failure must error, never silently keep the declared ou_path")
	}
	if !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "ad_module_missing") {
		t.Errorf("diagnostic must carry the typed kind: %s", resp.Diagnostics.Errors()[0].Detail())
	}
	if fake.joinCalls != 1 {
		t.Errorf("Join calls = %d, want 1 (the join itself succeeded)", fake.joinCalls)
	}
}

// TestDomainMembershipCreate_ProjectedJoinSkipsRead pins the other
// Create branch: a Join projection that already carries the observed OU
// (OUPathKnown) is recorded as-is without a redundant post-join Read.
func TestDomainMembershipCreate_ProjectedJoinSkipsRead(t *testing.T) {
	const joinedOU = "OU=Joined,DC=corp,DC=example,DC=com"
	fake := &fakeDomainMembershipClient{
		joinOut: dmObservedState(joinedOU),
		joinRes: &winclient.DomainJoinResult{},
		readErr: winclient.NewDomainMembershipError(
			winclient.DomainMembershipErrorADModuleMissing, "must not be read", nil, nil),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	raw := dmObj(map[string]tftypes.Value{
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
	})
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: raw}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan, Config: dmConfig(t, *schemaResp, raw)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("projected join must not trigger the post-join read: %v", resp.Diagnostics)
	}
	if fake.readCalls != 0 {
		t.Errorf("projected Join must skip the refresh Read (read=%d)", fake.readCalls)
	}
	var m windowsDomainMembershipModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if m.OUPath.ValueString() != joinedOU {
		t.Errorf("state ou_path = %q, want join-projected %q", m.OUPath.ValueString(), joinedOU)
	}
}

func TestDomainMembershipCreate_AlreadyJoined(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		joinErr: winclient.NewDomainMembershipError(
			winclient.DomainMembershipErrorAlreadyJoined,
			"already joined to corp.example.com; use terraform import",
			nil, map[string]string{"domain": "corp.example.com"}),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	raw := dmObj(map[string]tftypes.Value{
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
	})
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: raw}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan, Config: dmConfig(t, *schemaResp, raw)}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected already_joined error diagnostic")
	}
}

func TestDomainMembershipCreate_JoinedToOtherDomain(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		joinErr: winclient.NewDomainMembershipError(
			winclient.DomainMembershipErrorJoinedToOtherDomain,
			"already joined to other.example.com",
			nil, nil),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	raw := dmObj(map[string]tftypes.Value{
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
	})
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: raw}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan, Config: dmConfig(t, *schemaResp, raw)}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected joined_to_other_domain error diagnostic")
	}
	if !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "joined_to_other_domain") {
		t.Errorf("detail should contain kind: %s", resp.Diagnostics.Errors()[0].Detail())
	}
}

// -----------------------------------------------------------------------------
// Read handler
// -----------------------------------------------------------------------------

func TestDomainMembershipRead_HappyPath(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		readOut: fakeDMState("corp.example.com", true, false),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	prior := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
	})}
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if resp.State.Raw.IsNull() {
		t.Error("state should not be removed on happy read")
	}
	var m windowsDomainMembershipModel
	resp.State.Get(context.Background(), &m)
	// F01: Read must preserve the prior ID, never refresh it to null.
	if m.ID.IsNull() || m.ID.IsUnknown() || m.ID.ValueString() != "corp.example.com" {
		t.Errorf("ID = %v (%q), want preserved corp.example.com", m.ID, m.ID.ValueString())
	}
	if m.ComputerName.ValueString() != "WIN01" {
		t.Errorf("ComputerName = %q, want WIN01", m.ComputerName.ValueString())
	}
}

// TestDomainMembershipRead_NullPriorIDFallsBackToLiveDomain covers state
// already persisted with a null id by the F01 bug: the next Read of a
// joined host must heal the ID to the lower-cased live domain instead of
// propagating the null.
func TestDomainMembershipRead_NullPriorIDFallsBackToLiveDomain(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		readOut: fakeDMState("CORP.EXAMPLE.COM", true, false),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	prior := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		// id intentionally left null (dmObj default).
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
	})}
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if resp.State.Raw.IsNull() {
		t.Fatal("state should not be removed on happy read")
	}
	var m windowsDomainMembershipModel
	resp.State.Get(context.Background(), &m)
	if m.ID.IsNull() || m.ID.IsUnknown() || m.ID.ValueString() != "corp.example.com" {
		t.Errorf("ID = %v (%q), want lower-cased live domain corp.example.com", m.ID, m.ID.ValueString())
	}
}

func TestDomainMembershipRead_LeftDomain_RemovesResource(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		readOut: fakeDMState("WORKGROUP", false, false),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	prior := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":     tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain": tftypes.NewValue(tftypes.String, "corp.example.com"),
	})}
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("removal must not error: %v", resp.Diagnostics)
	}
	if !resp.State.Raw.IsNull() {
		t.Error("workgroup drift must remove the resource from state")
	}
}

func TestDomainMembershipRead_MismatchRemoves_UnlessPendingReboot(t *testing.T) {
	schemaOf := func() resource.SchemaResponse {
		r := &windowsDomainMembershipResource{}
		s := &resource.SchemaResponse{}
		r.Schema(context.Background(), resource.SchemaRequest{}, s)
		return *s
	}

	// Different domain, no pending reboot → removed.
	fake := &fakeDomainMembershipClient{readOut: fakeDMState("other.example.com", true, false)}
	r := &windowsDomainMembershipResource{dm: fake}
	s := schemaOf()
	prior := tfsdk.State{Schema: s.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":             tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":         tftypes.NewValue(tftypes.String, "corp.example.com"),
		"pending_reboot": tftypes.NewValue(tftypes.Bool, false),
	})}
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: s.Schema, Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("removal must not error: %v", resp.Diagnostics)
	}
	if !resp.State.Raw.IsNull() {
		t.Error("domain mismatch without pending reboot must remove the resource")
	}

	// Different domain, pending reboot → tolerated.
	fake2 := &fakeDomainMembershipClient{readOut: fakeDMState("other.example.com", true, false)}
	r2 := &windowsDomainMembershipResource{dm: fake2}
	s2 := schemaOf()
	prior2 := tfsdk.State{Schema: s2.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":             tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":         tftypes.NewValue(tftypes.String, "corp.example.com"),
		"pending_reboot": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp2 := &resource.ReadResponse{State: tfsdk.State{Schema: s2.Schema, Raw: prior2.Raw.Copy()}}
	r2.Read(context.Background(), resource.ReadRequest{State: prior2}, resp2)
	if resp2.Diagnostics.HasError() {
		t.Fatalf("tolerated mismatch must not error: %v", resp2.Diagnostics)
	}
	if resp2.State.Raw.IsNull() {
		t.Error("domain mismatch while pending_reboot must be tolerated")
	}
	var m windowsDomainMembershipModel
	resp2.State.Get(context.Background(), &m)
	if m.Domain.ValueString() != "corp.example.com" {
		t.Errorf("tolerated read must preserve state domain, got %q", m.Domain.ValueString())
	}
	if m.ID.IsNull() || m.ID.IsUnknown() || m.ID.ValueString() != "corp.example.com" {
		t.Errorf("tolerated read ID = %v (%q), want preserved corp.example.com", m.ID, m.ID.ValueString())
	}

	// Different domain, pending reboot, null prior ID → tolerated, and the
	// healed ID is the lower-cased STATE domain, not the differing live
	// domain: the state domain wins over live in the fallback.
	fake3 := &fakeDomainMembershipClient{readOut: fakeDMState("other.example.com", true, false)}
	r3 := &windowsDomainMembershipResource{dm: fake3}
	s3 := schemaOf()
	prior3 := tfsdk.State{Schema: s3.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":             tftypes.NewValue(tftypes.String, nil),
		"domain":         tftypes.NewValue(tftypes.String, "CORP.EXAMPLE.COM"),
		"pending_reboot": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp3 := &resource.ReadResponse{State: tfsdk.State{Schema: s3.Schema, Raw: prior3.Raw.Copy()}}
	r3.Read(context.Background(), resource.ReadRequest{State: prior3}, resp3)
	if resp3.Diagnostics.HasError() {
		t.Fatalf("tolerated mismatch with null ID must not error: %v", resp3.Diagnostics)
	}
	if resp3.State.Raw.IsNull() {
		t.Fatal("domain mismatch while pending_reboot must be tolerated even with a null ID")
	}
	var m3 windowsDomainMembershipModel
	resp3.State.Get(context.Background(), &m3)
	if m3.Domain.ValueString() != "CORP.EXAMPLE.COM" {
		t.Errorf("tolerated read must preserve state domain spelling, got %q", m3.Domain.ValueString())
	}
	if m3.ID.IsNull() || m3.ID.IsUnknown() || m3.ID.ValueString() != "corp.example.com" {
		t.Errorf("tolerated read with null ID = %v (%q), want lower-cased state domain corp.example.com, not live other.example.com", m3.ID, m3.ID.ValueString())
	}
}

// -----------------------------------------------------------------------------
// Update handler (state-only, Computed refreshed from live)
// -----------------------------------------------------------------------------

func TestDomainMembershipUpdate_RefreshesComputedFromLive(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		// Live host reports changed computed values: Update must surface
		// them instead of copying prior state.
		readOut: &winclient.DomainMembershipState{
			Domain:          "corp.example.com",
			PartOfDomain:    true,
			ComputerName:    "WIN02",
			PendingReboot:   true,
			SecureChannelOk: false,
		},
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"ou_path":         tftypes.NewValue(tftypes.String, "OU=Old,DC=corp,DC=example,DC=com"),
		"server":          tftypes.NewValue(tftypes.String, "dc00.corp.example.com"),
		"restart":         tftypes.NewValue(tftypes.Bool, true),
		"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
		"computer_name":   tftypes.NewValue(tftypes.String, nil), // unknown in real plans
	})}
	priorState := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":                tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":            tftypes.NewValue(tftypes.String, "corp.example.com"),
		"ou_path":           tftypes.NewValue(tftypes.String, "OU=Old,DC=corp,DC=example,DC=com"),
		"server":            tftypes.NewValue(tftypes.String, "dc00.corp.example.com"),
		"join_credential":   dmCredentialValue("joiner", "S3cret!", ""),
		"computer_name":     tftypes.NewValue(tftypes.String, "WIN01"),
		"pending_reboot":    tftypes.NewValue(tftypes.Bool, false),
		"secure_channel_ok": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: priorState.Raw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: priorState}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", resp.Diagnostics)
	}
	if fake.readCalls != 1 {
		t.Errorf("Update must re-Read the live host once (read=%d join=%d unjoin=%d)",
			fake.readCalls, fake.joinCalls, fake.unjoinCalls)
	}
	if fake.joinCalls+fake.unjoinCalls != 0 {
		t.Errorf("Update must not join/unjoin (join=%d unjoin=%d)", fake.joinCalls, fake.unjoinCalls)
	}
	var m windowsDomainMembershipModel
	resp.State.Get(context.Background(), &m)
	if m.ID.IsNull() || m.ID.IsUnknown() || m.ID.ValueString() != "corp.example.com" {
		t.Errorf("Update ID = %v (%q), want preserved corp.example.com", m.ID, m.ID.ValueString())
	}
	if m.ComputerName.ValueString() != "WIN02" {
		t.Errorf("Update must refresh computer_name from live, got %q", m.ComputerName.ValueString())
	}
	if !m.PendingReboot.ValueBool() {
		t.Error("Update must refresh pending_reboot from live (want true)")
	}
	if m.SecureChannelOk.ValueBool() {
		t.Error("Update must refresh secure_channel_ok from live (want false)")
	}
	if !m.Restart.ValueBool() {
		t.Error("Update must apply the planned restart value")
	}
}

// dmObservedState builds a joined fake state with a projected OU (#646).
func dmObservedState(ouPath string) *winclient.DomainMembershipState {
	return &winclient.DomainMembershipState{
		Domain:                    "corp.example.com",
		PartOfDomain:              true,
		ComputerName:              "WIN01",
		SecureChannelOk:           true,
		ComputerDistinguishedName: "CN=WIN01," + ouPath,
		OUPath:                    ouPath,
		OUPathKnown:               true,
	}
}

// runDMUpdate drives Update with plan/prior ou_path values and the given
// fake, returning the fake, the response and the resulting model.
func runDMUpdate(t *testing.T, fake *fakeDomainMembershipClient, planOU, priorOU string) (*resource.UpdateResponse, windowsDomainMembershipModel) {
	t.Helper()
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	mk := func(ou string) tftypes.Value {
		return dmObj(map[string]tftypes.Value{
			"id":              tftypes.NewValue(tftypes.String, "corp.example.com"),
			"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
			"ou_path":         tftypes.NewValue(tftypes.String, ou),
			"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
			"computer_name":   tftypes.NewValue(tftypes.String, "WIN01"),
		})
	}
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: mk(planOU)}
	priorState := tfsdk.State{Schema: schemaResp.Schema, Raw: mk(priorOU)}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: priorState.Raw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan: plan, State: priorState, Config: dmConfig(t, *schemaResp, plan.Raw),
	}, resp)
	var m windowsDomainMembershipModel
	if !resp.Diagnostics.HasError() {
		if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
			t.Fatalf("State.Get: %v", diags)
		}
	}
	return resp, m
}

// TestDomainMembershipUpdate_MovesAccountWhenOUChanges pins C3: desired
// != observed issues exactly one move (never join/unjoin), the move
// carries the join credential, and Update verifies via a second read.
func TestDomainMembershipUpdate_MovesAccountWhenOUChanges(t *testing.T) {
	const ouA = "OU=A,DC=corp,DC=example,DC=com"
	const ouB = "OU=B,DC=corp,DC=example,DC=com"
	fake := &fakeDomainMembershipClient{readOut: dmObservedState(ouA), moveUpdatesRead: true}
	resp, m := runDMUpdate(t, fake, ouB, ouA)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if fake.moveCalls != 1 {
		t.Errorf("moveCalls = %d, want 1", fake.moveCalls)
	}
	if fake.joinCalls+fake.unjoinCalls != 0 {
		t.Errorf("move must not join/unjoin (join=%d unjoin=%d)", fake.joinCalls, fake.unjoinCalls)
	}
	if fake.readCalls != 2 {
		t.Errorf("Update must read, move, then re-read to verify (read=%d)", fake.readCalls)
	}
	if fake.moveIn == nil || fake.moveIn.TargetOUPath != ouB || fake.moveIn.ComputerName != "WIN01" {
		t.Errorf("unexpected move input: %+v", fake.moveIn)
	}
	if fake.moveIn.Password != "S3cret!" || fake.moveIn.Username != "joiner" {
		t.Errorf("move must carry the join credential, got user=%q password-set=%v", fake.moveIn.Username, fake.moveIn.Password != "")
	}
	if m.OUPath.ValueString() != ouB {
		t.Errorf("state ou_path = %q, want verified %q", m.OUPath.ValueString(), ouB)
	}
	if m.ComputerDN.ValueString() != "CN=WIN01,"+ouB {
		t.Errorf("state computer_distinguished_name = %q, want post-move DN", m.ComputerDN.ValueString())
	}
}

// TestDomainMembershipUpdate_MoveUsesPasswordWOFromConfig pins the
// credential resolution for the move: password_wo is null in the plan,
// so the move password must come from Config (the Create pattern).
func TestDomainMembershipUpdate_MoveUsesPasswordWOFromConfig(t *testing.T) {
	const ouA = "OU=A,DC=corp,DC=example,DC=com"
	const ouB = "OU=B,DC=corp,DC=example,DC=com"
	fake := &fakeDomainMembershipClient{readOut: dmObservedState(ouA), moveUpdatesRead: true}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	mk := func(ou, cred string, wo bool) tftypes.Value {
		var c tftypes.Value
		if wo {
			c = dmCredentialValue("joiner", "", "wo-move-secret")
		} else {
			c = dmCredentialValue("joiner", cred, "")
		}
		return dmObj(map[string]tftypes.Value{
			"id":              tftypes.NewValue(tftypes.String, "corp.example.com"),
			"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
			"ou_path":         tftypes.NewValue(tftypes.String, ou),
			"join_credential": c,
			"computer_name":   tftypes.NewValue(tftypes.String, "WIN01"),
			"pending_reboot":  tftypes.NewValue(tftypes.Bool, false),
		})
	}
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: mk(ouB, "", true)}
	priorState := tfsdk.State{Schema: schemaResp.Schema, Raw: mk(ouA, "old-secret", false)}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: priorState.Raw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan: plan, State: priorState,
		Config: dmConfig(t, *schemaResp, mk(ouB, "", true)),
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if fake.moveCalls != 1 || fake.moveIn == nil {
		t.Fatalf("move must run once (calls=%d)", fake.moveCalls)
	}
	if fake.moveIn.Password != "wo-move-secret" {
		t.Errorf("move password = %q, want password_wo from Config", fake.moveIn.Password)
	}
}

// TestDomainMembershipUpdate_MoveVerificationMismatchFails pins the
// fail-loud verification leg of C3: when the post-move read still
// observes the old OU, Update errors instead of recording success.
func TestDomainMembershipUpdate_MoveVerificationMismatchFails(t *testing.T) {
	const ouA = "OU=A,DC=corp,DC=example,DC=com"
	const ouB = "OU=B,DC=corp,DC=example,DC=com"
	fake := &fakeDomainMembershipClient{readOut: dmObservedState(ouA)}
	resp, _ := runDMUpdate(t, fake, ouB, ouA)
	if !resp.Diagnostics.HasError() {
		t.Fatal("post-move verification mismatch must error")
	}
	if fake.moveCalls != 1 {
		t.Errorf("moveCalls = %d, want 1 attempted move", fake.moveCalls)
	}
	if !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "verified parent DN") {
		t.Errorf("diagnostic must name the verification failure: %s", resp.Diagnostics.Errors()[0].Detail())
	}
}

// TestDomainMembershipUpdate_SpellingOnlyNoMove pins C1/C3 at the
// apply layer: a respelled-but-equal desired OU against the observed
// DN issues no move.
func TestDomainMembershipUpdate_SpellingOnlyNoMove(t *testing.T) {
	const ouA = "OU=A,DC=corp,DC=example,DC=com"
	fake := &fakeDomainMembershipClient{readOut: dmObservedState(ouA)}
	resp, m := runDMUpdate(t, fake, "ou=a, dc=CORP,dc=example,dc=com", ouA)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if fake.moveCalls != 0 {
		t.Errorf("spelling-only difference must not move (move=%d)", fake.moveCalls)
	}
	if fake.readCalls != 1 {
		t.Errorf("no-move Update reads once (read=%d)", fake.readCalls)
	}
	// Planned spelling is echoed into state when canonically equal.
	if m.OUPath.ValueString() != "ou=a, dc=CORP,dc=example,dc=com" {
		t.Errorf("state ou_path = %q, want planned spelling preserved", m.OUPath.ValueString())
	}
}

// TestDomainMembershipUpdate_EscapeOnlyNoMove pins the escaped-specials
// leg of C1 at the apply layer (the AD-canonical counterpart of
// TestDomainMembershipUpdate_SpellingOnlyNoMove): desired bare "#"
// against observed escaped "\#" issues no move and echoes the planned
// spelling into state.
func TestDomainMembershipUpdate_EscapeOnlyNoMove(t *testing.T) {
	const observedOU = `OU=A \#B,DC=corp,DC=example,DC=com`
	const plannedOU = `OU=A #B,DC=corp,DC=example,DC=com`
	fake := &fakeDomainMembershipClient{readOut: dmObservedState(observedOU)}
	resp, m := runDMUpdate(t, fake, plannedOU, observedOU)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if fake.moveCalls != 0 {
		t.Errorf("escape-only difference must not move (move=%d)", fake.moveCalls)
	}
	if fake.readCalls != 1 {
		t.Errorf("no-move Update reads once (read=%d)", fake.readCalls)
	}
	if m.OUPath.ValueString() != plannedOU {
		t.Errorf("state ou_path = %q, want planned spelling preserved %q", m.OUPath.ValueString(), plannedOU)
	}
}

// dmUpdateRaw builds an Update plan/state/config raw value with an
// explicit server and ou_path (runDMUpdate leaves server null).
func dmUpdateRaw(server, ou string) tftypes.Value {
	return dmObj(map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"ou_path":         tftypes.NewValue(tftypes.String, ou),
		"server":          tftypes.NewValue(tftypes.String, server),
		"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
		"computer_name":   tftypes.NewValue(tftypes.String, "WIN01"),
		"pending_reboot":  tftypes.NewValue(tftypes.Bool, false),
	})
}

func runDMUpdateRaw(t *testing.T, fake *fakeDomainMembershipClient, planRaw, priorRaw tftypes.Value) (*resource.UpdateResponse, windowsDomainMembershipModel) {
	t.Helper()
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: planRaw}
	priorState := tfsdk.State{Schema: schemaResp.Schema, Raw: priorRaw}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: priorRaw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan: plan, State: priorState, Config: dmConfig(t, *schemaResp, planRaw),
	}, resp)
	var m windowsDomainMembershipModel
	if !resp.Diagnostics.HasError() {
		if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
			t.Fatalf("State.Get: %v", diags)
		}
	}
	return resp, m
}

// TestDomainMembershipUpdate_ServerOnlyNoRemoteMutation pins C2/C3 at
// the apply layer: a server-only change (execution means) is recorded
// in state and mutates nothing remotely — no move, no join/unjoin —
// while the observed ou_path is kept in state.
func TestDomainMembershipUpdate_ServerOnlyNoRemoteMutation(t *testing.T) {
	const ouA = "OU=A,DC=corp,DC=example,DC=com"
	fake := &fakeDomainMembershipClient{readOut: dmObservedState(ouA)}
	resp, m := runDMUpdateRaw(t, fake,
		dmUpdateRaw("dc01.corp.example.com", ouA),
		dmUpdateRaw("dc00.corp.example.com", ouA))
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if fake.moveCalls != 0 || fake.joinCalls != 0 || fake.unjoinCalls != 0 {
		t.Errorf("server-only change must not mutate remotely (move=%d join=%d unjoin=%d)",
			fake.moveCalls, fake.joinCalls, fake.unjoinCalls)
	}
	if fake.readCalls != 1 {
		t.Errorf("server-only Update reads once to refresh (read=%d)", fake.readCalls)
	}
	if m.Server.ValueString() != "dc01.corp.example.com" {
		t.Errorf("state server = %q, want planned dc01.corp.example.com", m.Server.ValueString())
	}
	if m.OUPath.ValueString() != ouA {
		t.Errorf("state ou_path = %q, want observed %q preserved", m.OUPath.ValueString(), ouA)
	}
}

// TestDomainMembershipUpdate_MoveThreadsPlanServer pins the move-pin
// leg of the server semantics: when ou_path changes, the planned
// server value reaches MoveComputerAccount as the fallback -Server pin.
func TestDomainMembershipUpdate_MoveThreadsPlanServer(t *testing.T) {
	const ouA = "OU=A,DC=corp,DC=example,DC=com"
	const ouB = "OU=B,DC=corp,DC=example,DC=com"
	fake := &fakeDomainMembershipClient{readOut: dmObservedState(ouA), moveUpdatesRead: true}
	resp, _ := runDMUpdateRaw(t, fake,
		dmUpdateRaw("dc01.corp.example.com", ouB),
		dmUpdateRaw("dc00.corp.example.com", ouA))
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if fake.moveCalls != 1 || fake.moveIn == nil {
		t.Fatalf("move must run once (calls=%d)", fake.moveCalls)
	}
	if fake.moveIn.Server != "dc01.corp.example.com" {
		t.Errorf("move Server pin = %q, want planned server dc01.corp.example.com", fake.moveIn.Server)
	}
	if fake.moveIn.TargetOUPath != ouB {
		t.Errorf("move target = %q, want %q", fake.moveIn.TargetOUPath, ouB)
	}
}

// TestDomainMembershipUpdate_MoveAccessDeniedSurfaces pins the
// move-error leg of C3 at the resource layer: a typed move_access_denied
// failure surfaces as an error diagnostic carrying the kind, attempts
// exactly one move, and never proceeds to the verification re-read.
func TestDomainMembershipUpdate_MoveAccessDeniedSurfaces(t *testing.T) {
	const ouA = "OU=A,DC=corp,DC=example,DC=com"
	const ouB = "OU=B,DC=corp,DC=example,DC=com"
	fake := &fakeDomainMembershipClient{
		readOut: dmObservedState(ouA),
		moveErr: winclient.NewDomainMembershipError(
			winclient.DomainMembershipErrorMoveAccessDenied,
			"Access is denied", nil, nil),
	}
	resp, _ := runDMUpdate(t, fake, ouB, ouA)
	if !resp.Diagnostics.HasError() {
		t.Fatal("move_access_denied must error, never record success")
	}
	if !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "move_access_denied") {
		t.Errorf("diagnostic must carry the typed kind: %s", resp.Diagnostics.Errors()[0].Detail())
	}
	if fake.moveCalls != 1 {
		t.Errorf("moveCalls = %d, want 1 attempted move", fake.moveCalls)
	}
	if fake.joinCalls+fake.unjoinCalls != 0 {
		t.Errorf("failed move must not join/unjoin (join=%d unjoin=%d)", fake.joinCalls, fake.unjoinCalls)
	}
	if fake.readCalls != 1 {
		t.Errorf("failed move must not reach the verification re-read (read=%d)", fake.readCalls)
	}
}

// TestDomainMembershipRead_ProjectsObservedOU pins C3/C4 at the
// resource layer: refresh records the observed parent DN (never the
// silently-kept declared value) and an AD read failure surfaces as a
// typed diagnostic.
func TestDomainMembershipRead_ProjectsObservedOU(t *testing.T) {
	const observedOU = "OU=Observed,DC=corp,DC=example,DC=com"
	fake := &fakeDomainMembershipClient{readOut: dmObservedState(observedOU)}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	prior := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"ou_path":         tftypes.NewValue(tftypes.String, "OU=StaleDeclared,DC=corp,DC=example,DC=com"),
		"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
	})}
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	var m windowsDomainMembershipModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if m.OUPath.ValueString() != observedOU {
		t.Errorf("Read must project observed ou_path %q, got %q", observedOU, m.OUPath.ValueString())
	}
	if m.ComputerDN.ValueString() != "CN=WIN01,"+observedOU {
		t.Errorf("Read must project computer DN, got %q", m.ComputerDN.ValueString())
	}

	// Missing AD capability on a joined host: typed loud failure.
	fakeErr := &fakeDomainMembershipClient{readErr: winclient.NewDomainMembershipError(
		winclient.DomainMembershipErrorADModuleMissing, "RSAT missing", nil, nil)}
	rErr := &windowsDomainMembershipResource{dm: fakeErr}
	respErr := &resource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: prior.Raw.Copy()}}
	rErr.Read(context.Background(), resource.ReadRequest{State: prior}, respErr)
	if !respErr.Diagnostics.HasError() {
		t.Fatal("AD module missing on a joined host must error, never silently keep declared ou_path")
	}
	if !strings.Contains(respErr.Diagnostics.Errors()[0].Detail(), "ad_module_missing") {
		t.Errorf("diagnostic must carry the typed kind: %s", respErr.Diagnostics.Errors()[0].Detail())
	}
}

// TestDomainMembershipImportState_PopulatesOU pins C4 for import.
func TestDomainMembershipImportState_PopulatesOU(t *testing.T) {
	const observedOU = "OU=Imported,DC=corp,DC=example,DC=com"
	fake := &fakeDomainMembershipClient{readOut: dmObservedState(observedOU)}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)},
	}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "corp.example.com"}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	var m windowsDomainMembershipModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if m.OUPath.ValueString() != observedOU {
		t.Errorf("import ou_path = %q, want observed %q", m.OUPath.ValueString(), observedOU)
	}
	if m.ComputerDN.ValueString() != "CN=WIN01,"+observedOU {
		t.Errorf("import computer_distinguished_name = %q, want observed DN", m.ComputerDN.ValueString())
	}
}

// TestDomainMembershipImportState_ADReadFailure pins the import
// failure leg of C4: when the joined host's AD read fails, import
// errors with the typed kind instead of importing a declared/null OU.
func TestDomainMembershipImportState_ADReadFailure(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		readErr: winclient.NewDomainMembershipError(
			winclient.DomainMembershipErrorADUnavailable, "DC unreachable", nil, nil),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)},
	}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "corp.example.com"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("import with a failing AD read must error")
	}
	if !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "ad_unavailable") {
		t.Errorf("diagnostic must carry the typed kind: %s", resp.Diagnostics.Errors()[0].Detail())
	}
}

// TestDomainMembershipUpdate_NullPriorIDHealedFromPlanDomain pins the
// Update null-ID healing at resource_windows_domain_membership.go: the
// prior (and plan) ID is null, the live domain matches the plan domain,
// and Update must persist the lower-cased plan domain instead of a null id.
func TestDomainMembershipUpdate_NullPriorIDHealedFromPlanDomain(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		readOut: &winclient.DomainMembershipState{
			Domain:          "corp.example.com",
			PartOfDomain:    true,
			ComputerName:    "WIN02",
			PendingReboot:   false,
			SecureChannelOk: true,
		},
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, nil),
		"domain":          tftypes.NewValue(tftypes.String, "CORP.EXAMPLE.COM"),
		"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
		"computer_name":   tftypes.NewValue(tftypes.String, nil),
	})}
	priorState := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":                tftypes.NewValue(tftypes.String, nil),
		"domain":            tftypes.NewValue(tftypes.String, "CORP.EXAMPLE.COM"),
		"join_credential":   dmCredentialValue("joiner", "S3cret!", ""),
		"computer_name":     tftypes.NewValue(tftypes.String, "WIN01"),
		"pending_reboot":    tftypes.NewValue(tftypes.Bool, false),
		"secure_channel_ok": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: priorState.Raw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: priorState}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", resp.Diagnostics)
	}
	var m windowsDomainMembershipModel
	resp.State.Get(context.Background(), &m)
	if m.ID.IsNull() || m.ID.IsUnknown() || m.ID.ValueString() != "corp.example.com" {
		t.Errorf("Update with null prior/plan ID = %v (%q), want healed lower-cased plan domain corp.example.com", m.ID, m.ID.ValueString())
	}
	if m.Domain.ValueString() != "CORP.EXAMPLE.COM" {
		t.Errorf("Update must preserve plan domain spelling, got %q", m.Domain.ValueString())
	}
	if m.ComputerName.ValueString() != "WIN02" {
		t.Errorf("Update must still refresh computer_name from live, got %q", m.ComputerName.ValueString())
	}
}

// TestDomainMembershipUpdate_NullPriorIDToleratedMismatchUsesPlanDomain
// pins the fallback's tolerated-mismatch branch on the Update path: the
// live domain differs but a reboot is pending in prior state, so the
// mismatch is tolerated and the healed ID must be the lower-cased plan
// (state) domain, not the differing live domain.
func TestDomainMembershipUpdate_NullPriorIDToleratedMismatchUsesPlanDomain(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		readOut: fakeDMState("other.example.com", true, false),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, nil),
		"domain":          tftypes.NewValue(tftypes.String, "CORP.EXAMPLE.COM"),
		"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
	})}
	priorState := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":                tftypes.NewValue(tftypes.String, nil),
		"domain":            tftypes.NewValue(tftypes.String, "CORP.EXAMPLE.COM"),
		"join_credential":   dmCredentialValue("joiner", "S3cret!", ""),
		"pending_reboot":    tftypes.NewValue(tftypes.Bool, true),
		"secure_channel_ok": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: priorState.Raw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: priorState}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("tolerated mismatch with null ID must not error: %v", resp.Diagnostics)
	}
	var m windowsDomainMembershipModel
	resp.State.Get(context.Background(), &m)
	if m.ID.IsNull() || m.ID.IsUnknown() || m.ID.ValueString() != "corp.example.com" {
		t.Errorf("Update tolerated mismatch with null ID = %v (%q), want lower-cased plan domain corp.example.com, not live other.example.com", m.ID, m.ID.ValueString())
	}
	if m.Domain.ValueString() != "CORP.EXAMPLE.COM" {
		t.Errorf("Update must preserve plan domain spelling, got %q", m.Domain.ValueString())
	}
}

func TestDomainMembershipUpdate_ReadError(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		readErr: errors.New("transport down"),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	raw := dmObj(map[string]tftypes.Value{
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
	})
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: raw}
	priorState := tfsdk.State{Schema: schemaResp.Schema, Raw: raw.Copy()}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: raw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: priorState}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("Update with a failing refresh Read must error")
	}
}

// dmStateCredential decodes the join_credential object persisted in an
// Update response state.
func dmStateCredential(t *testing.T, m windowsDomainMembershipModel) windowsDomainMembershipCredentialModel {
	t.Helper()
	var cred windowsDomainMembershipCredentialModel
	diags := m.JoinCredential.As(context.Background(), &cred, basetypes.ObjectAsOptions{
		UnhandledNullAsEmpty:    true,
		UnhandledUnknownAsEmpty: true,
	})
	if diags.HasError() {
		t.Fatalf("decode state join_credential: %v", diags)
	}
	return cred
}

// TestDomainMembershipUpdate_CredentialRotationIsStateOnly pins issue
// #541: rotating username+password on an already-joined host must be an
// in-place, state-only update — no Join/Unjoin (never already_joined, no
// reboot) — and the rotated values must be persisted so a future destroy
// with unjoin_on_destroy=true uses them.
func TestDomainMembershipUpdate_CredentialRotationIsStateOnly(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		readOut: fakeDMState("corp.example.com", true, false),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	planRaw := dmObj(map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("rotated-joiner", "new-pw", ""),
	})
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: planRaw}
	priorState := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "old-pw", ""),
	})}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: priorState.Raw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan: plan, State: priorState, Config: dmConfig(t, *schemaResp, planRaw),
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("credential rotation must succeed in place: %v", resp.Diagnostics)
	}
	if fake.joinCalls != 0 || fake.unjoinCalls != 0 {
		t.Errorf("credential rotation must not mutate remotely (join=%d unjoin=%d)", fake.joinCalls, fake.unjoinCalls)
	}
	var m windowsDomainMembershipModel
	resp.State.Get(context.Background(), &m)
	cred := dmStateCredential(t, m)
	if cred.Username.ValueString() != "rotated-joiner" {
		t.Errorf("state username = %q, want rotated value persisted", cred.Username.ValueString())
	}
	if cred.Password.IsNull() || cred.Password.IsUnknown() || cred.Password.ValueString() != "new-pw" {
		t.Errorf("state password = %v (%q), want rotated new-pw persisted", cred.Password, cred.Password.ValueString())
	}
	if !cred.PasswordWO.IsNull() {
		t.Errorf("state password_wo must be null, got %v", cred.PasswordWO)
	}
}

// TestDomainMembershipUpdate_PasswordWOPurgesStatePassword pins the
// password -> password_wo switch: the prior persisted password must be
// purged (never resurrected) once password_wo is the configured
// credential, because WriteOnly values are not persisted to state.
func TestDomainMembershipUpdate_PasswordWOPurgesStatePassword(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		readOut: fakeDMState("corp.example.com", true, false),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	// Plan carries null password/password_wo (WriteOnly is null in plan at
	// apply); config carries password_wo, mirroring
	// TestDomainMembershipCreate_PasswordWOFromConfig.
	planRaw := dmObj(map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "", ""),
	})
	configRaw := dmObj(map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "", "wo-secret"),
	})
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: planRaw}
	priorState := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "old-pw", ""),
	})}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: priorState.Raw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan: plan, State: priorState, Config: dmConfig(t, *schemaResp, configRaw),
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("password_wo switch must succeed in place: %v", resp.Diagnostics)
	}
	if fake.joinCalls != 0 || fake.unjoinCalls != 0 {
		t.Errorf("password_wo switch must not mutate remotely (join=%d unjoin=%d)", fake.joinCalls, fake.unjoinCalls)
	}
	var m windowsDomainMembershipModel
	resp.State.Get(context.Background(), &m)
	cred := dmStateCredential(t, m)
	if !cred.Password.IsNull() {
		t.Errorf("state password must be purged when password_wo is configured, got %v (%q)", cred.Password, cred.Password.ValueString())
	}
	if !cred.PasswordWO.IsNull() {
		t.Errorf("state password_wo must be null, got %v", cred.PasswordWO)
	}
}

// TestDomainMembershipCredentialForState_PasswordWOResolution pins
// issue #647 directly against the purge helper (dmCredentialValue
// cannot represent a known empty password_wo): a known empty
// configured password_wo purges the prior persisted password, an
// unknown configured password_wo preserves it, and a known plan
// password still wins (switch-back).
func TestDomainMembershipCredentialForState_PasswordWOResolution(t *testing.T) {
	credObj := func(password, passwordWO types.String) types.Object {
		t.Helper()
		obj, d := types.ObjectValue(domainMembershipCredentialAttrTypes, map[string]attr.Value{
			"username":    types.StringValue("joiner"),
			"password":    password,
			"password_wo": passwordWO,
		})
		if d.HasError() {
			t.Fatalf("build credential object: %v", d)
		}
		return obj
	}
	for _, tc := range []struct {
		name      string
		plan      types.Object
		prior     types.Object
		config    types.Object
		wantNull  bool
		wantValue string
	}{
		{
			name:      "empty configured password_wo purges prior password",
			plan:      credObj(types.StringNull(), types.StringNull()),
			prior:     credObj(types.StringValue("old-pw"), types.StringNull()),
			config:    credObj(types.StringNull(), types.StringValue("")),
			wantNull:  true,
			wantValue: "",
		},
		{
			name:      "unknown configured password_wo preserves prior password",
			plan:      credObj(types.StringNull(), types.StringNull()),
			prior:     credObj(types.StringValue("old-pw"), types.StringNull()),
			config:    credObj(types.StringNull(), types.StringUnknown()),
			wantNull:  false,
			wantValue: "old-pw",
		},
		{
			name:      "known plan password wins over configured password_wo",
			plan:      credObj(types.StringValue("new-pw"), types.StringNull()),
			prior:     credObj(types.StringNull(), types.StringNull()),
			config:    credObj(types.StringNull(), types.StringValue("")),
			wantNull:  false,
			wantValue: "new-pw",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var diags diag.Diagnostics
			gotObj := domainMembershipCredentialForState(context.Background(), &diags, tc.plan, tc.prior, tc.config)
			if diags.HasError() {
				t.Fatalf("domainMembershipCredentialForState: %v", diags)
			}
			var got windowsDomainMembershipCredentialModel
			if d := gotObj.As(context.Background(), &got, basetypes.ObjectAsOptions{}); d.HasError() {
				t.Fatalf("decode credential object: %v", d)
			}
			if got.Username.ValueString() != "joiner" {
				t.Errorf("state username = %q, want joiner from plan", got.Username.ValueString())
			}
			if tc.wantNull {
				if !got.Password.IsNull() {
					t.Errorf("state password = %v (%q), want null (purged)", got.Password, got.Password.ValueString())
				}
			} else if got.Password.IsNull() || got.Password.IsUnknown() || got.Password.ValueString() != tc.wantValue {
				t.Errorf("state password = %v (%q), want %q", got.Password, got.Password.ValueString(), tc.wantValue)
			}
			if !got.PasswordWO.IsNull() {
				t.Errorf("state password_wo must be null, got %v", got.PasswordWO)
			}
		})
	}
}

// TestDomainMembershipUpdate_PasswordSwitchBackFromWO pins the reverse
// switch: a host joined with password_wo (no persisted password) that
// switches back to password must persist the new password to state.
func TestDomainMembershipUpdate_PasswordSwitchBackFromWO(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		readOut: fakeDMState("corp.example.com", true, false),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	planRaw := dmObj(map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "new-pw", ""),
	})
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: planRaw}
	priorState := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "", ""),
	})}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: priorState.Raw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan: plan, State: priorState, Config: dmConfig(t, *schemaResp, planRaw),
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("password switch-back must succeed in place: %v", resp.Diagnostics)
	}
	if fake.joinCalls != 0 || fake.unjoinCalls != 0 {
		t.Errorf("password switch-back must not mutate remotely (join=%d unjoin=%d)", fake.joinCalls, fake.unjoinCalls)
	}
	var m windowsDomainMembershipModel
	resp.State.Get(context.Background(), &m)
	cred := dmStateCredential(t, m)
	if cred.Password.IsNull() || cred.Password.IsUnknown() || cred.Password.ValueString() != "new-pw" {
		t.Errorf("state password = %v (%q), want new-pw persisted after switch-back", cred.Password, cred.Password.ValueString())
	}
	if !cred.PasswordWO.IsNull() {
		t.Errorf("state password_wo must be null, got %v", cred.PasswordWO)
	}
}

// TestDomainMembershipUpdate_PriorPasswordKeptWithoutConfig pins the
// default/fallback branch of domainMembershipCredentialForState: with a
// null plan password and no Config at all (zero tfsdk.Config, exercising
// the !req.Config.Raw.IsNull() guard), the prior persisted password is
// kept instead of being purged or lost.
func TestDomainMembershipUpdate_PriorPasswordKeptWithoutConfig(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		readOut: fakeDMState("corp.example.com", true, false),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "", ""),
	})}
	priorState := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "old-pw", ""),
	})}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: priorState.Raw.Copy()}}
	// No Config: zero tfsdk.Config with a null Raw.
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: priorState}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("fallback update must succeed: %v", resp.Diagnostics)
	}
	if fake.joinCalls != 0 || fake.unjoinCalls != 0 {
		t.Errorf("fallback update must not mutate remotely (join=%d unjoin=%d)", fake.joinCalls, fake.unjoinCalls)
	}
	var m windowsDomainMembershipModel
	resp.State.Get(context.Background(), &m)
	cred := dmStateCredential(t, m)
	if cred.Password.IsNull() || cred.Password.IsUnknown() || cred.Password.ValueString() != "old-pw" {
		t.Errorf("state password = %v (%q), want prior old-pw kept by the fallback branch", cred.Password, cred.Password.ValueString())
	}
	if !cred.PasswordWO.IsNull() {
		t.Errorf("state password_wo must be null, got %v", cred.PasswordWO)
	}
}

// -----------------------------------------------------------------------------
// Delete handler
// -----------------------------------------------------------------------------

func TestDomainMembershipDelete_NoOpDefault(t *testing.T) {
	fake := &fakeDomainMembershipClient{}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	state := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":                tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":            tftypes.NewValue(tftypes.String, "corp.example.com"),
		"unjoin_on_destroy": tftypes.NewValue(tftypes.Bool, false),
	})}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("default Delete should be a no-op: %v", resp.Diagnostics)
	}
	if fake.unjoinCalls != 0 {
		t.Error("default Delete must not call Unjoin")
	}
}

func TestDomainMembershipDelete_UnjoinHappyPath(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		unjoinOut: fakeDMState("WORKGROUP", false, true),
		unjoinRes: &winclient.DomainUnjoinResult{RebootScheduled: true},
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	state := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":                    tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":                tftypes.NewValue(tftypes.String, "corp.example.com"),
		"unjoin_on_destroy":     tftypes.NewValue(tftypes.Bool, true),
		"unjoin_workgroup_name": tftypes.NewValue(tftypes.String, "WORKGROUP"),
		"restart":               tftypes.NewValue(tftypes.Bool, true),
		"join_credential":       dmCredentialValue("joiner", "S3cret!", ""),
	})}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", resp.Diagnostics)
	}
	if fake.unjoinCalls != 1 {
		t.Fatalf("Unjoin calls = %d, want 1", fake.unjoinCalls)
	}
	if fake.unjoinIn == nil || fake.unjoinIn.Password != "S3cret!" || fake.unjoinIn.WorkgroupName != "WORKGROUP" {
		t.Errorf("unjoin input wrong: %+v", fake.unjoinIn)
	}
	// restart=true with pending reboot → warning, not error.
	var sawWarning bool
	for _, d := range resp.Diagnostics {
		if d.Severity() == diag.SeverityWarning {
			sawWarning = true
		}
	}
	if !sawWarning {
		t.Error("expected a deferred-reboot warning")
	}
}

func TestDomainMembershipDelete_UnjoinRequiresStatePassword(t *testing.T) {
	fake := &fakeDomainMembershipClient{}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	// password_wo can never be in state — Delete with only a null credential.
	state := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":                    tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":                tftypes.NewValue(tftypes.String, "corp.example.com"),
		"unjoin_on_destroy":     tftypes.NewValue(tftypes.Bool, true),
		"unjoin_workgroup_name": tftypes.NewValue(tftypes.String, "WORKGROUP"),
		"join_credential":       dmCredentialValue("joiner", "", ""),
	})}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("unjoin without a state password must fail closed")
	}
	if fake.unjoinCalls != 0 {
		t.Error("failed-closed Delete must not call Unjoin")
	}
}

func TestDomainMembershipDelete_AlreadyAbsentWithoutPassword(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		// Host already left the domain out-of-band: Read reports a
		// workgroup host, so Delete must succeed without the secret.
		readOut: fakeDMState("WORKGROUP", false, false),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	state := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":                    tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":                tftypes.NewValue(tftypes.String, "corp.example.com"),
		"unjoin_on_destroy":     tftypes.NewValue(tftypes.Bool, true),
		"unjoin_workgroup_name": tftypes.NewValue(tftypes.String, "WORKGROUP"),
		"join_credential":       dmCredentialValue("joiner", "", ""),
	})}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("already-absent Delete must succeed without a password: %v", resp.Diagnostics)
	}
	if fake.unjoinCalls != 0 {
		t.Error("already-absent Delete must not call Unjoin")
	}
}

// -----------------------------------------------------------------------------
// ImportState
// -----------------------------------------------------------------------------

func TestDomainMembershipImportState(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		readOut: fakeDMState("corp.example.com", true, false),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)},
	}
	r.ImportState(context.Background(),
		resource.ImportStateRequest{ID: "corp.example.com"}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState unexpected diags: %v", resp.Diagnostics)
	}
	var m windowsDomainMembershipModel
	resp.State.Get(context.Background(), &m)
	if m.ID.ValueString() != "corp.example.com" {
		t.Errorf("ID = %q, want corp.example.com", m.ID.ValueString())
	}
	if m.ComputerName.ValueString() != "WIN01" {
		t.Errorf("ComputerName = %q, want WIN01", m.ComputerName.ValueString())
	}
}

// TestDomainMembershipImportStateThenRead_PreservesID is the F01 import
// leg: terraform import sets the ID, then the framework refreshes via
// Read — that Read must not null the just-imported ID.
func TestDomainMembershipImportStateThenRead_PreservesID(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		readOut: fakeDMState("lab.priv", true, false),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)

	importResp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)},
	}
	r.ImportState(context.Background(),
		resource.ImportStateRequest{ID: "lab.priv"}, importResp)
	if importResp.Diagnostics.HasError() {
		t.Fatalf("ImportState unexpected diags: %v", importResp.Diagnostics)
	}
	var imported windowsDomainMembershipModel
	importResp.State.Get(context.Background(), &imported)
	if imported.ID.ValueString() != "lab.priv" {
		t.Fatalf("imported ID = %q, want lab.priv", imported.ID.ValueString())
	}

	prior := tfsdk.State{Schema: schemaResp.Schema, Raw: importResp.State.Raw.Copy()}
	readResp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, readResp)
	if readResp.Diagnostics.HasError() {
		t.Fatalf("Read after import unexpected diags: %v", readResp.Diagnostics)
	}
	if readResp.State.Raw.IsNull() {
		t.Fatal("state should not be removed on the post-import refresh")
	}
	var m windowsDomainMembershipModel
	readResp.State.Get(context.Background(), &m)
	if m.ID.IsNull() || m.ID.IsUnknown() || m.ID.ValueString() != "lab.priv" {
		t.Errorf("post-import Read ID = %v (%q), want preserved lab.priv", m.ID, m.ID.ValueString())
	}
	if m.Domain.ValueString() != "lab.priv" {
		t.Errorf("post-import Read Domain = %q, want lab.priv", m.Domain.ValueString())
	}
}

func TestDomainMembershipImportState_NotJoined(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		readOut: fakeDMState("WORKGROUP", false, false),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)},
	}
	r.ImportState(context.Background(),
		resource.ImportStateRequest{ID: "corp.example.com"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("importing a workgroup host must fail")
	}
}

func TestDomainMembershipImportState_DomainMismatch(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		readOut: fakeDMState("other.example.com", true, false),
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)},
	}
	r.ImportState(context.Background(),
		resource.ImportStateRequest{ID: "corp.example.com"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("importing a host joined to another domain must fail")
	}
}

// -----------------------------------------------------------------------------
// Schema ForceNew (#646: only domain forces replacement)
// -----------------------------------------------------------------------------

// dmAttrRequiresReplace reports whether a schema string attribute carries
// a RequiresReplace plan modifier. RequiresReplace() describes itself as
// destroy-and-recreate.
func dmAttrRequiresReplace(attr schema.Attribute) bool {
	sa, ok := attr.(schema.StringAttribute)
	if !ok {
		return false
	}
	for _, m := range sa.PlanModifiers {
		if strings.Contains(strings.ToLower(m.Description(context.Background())), "recreate") {
			return true
		}
	}
	return false
}

// TestDomainMembershipSchema_OUPathServerRequireReplace is inverted by
// #646: ou_path is Optional+Computed without RequiresReplace (a change
// moves the account in place) and server is an execution means without
// RequiresReplace; domain keeps RequiresReplace (C2).
func TestDomainMembershipSchema_OUPathServerRequireReplace(t *testing.T) {
	s := windowsDomainMembershipSchemaDefinition(context.Background())
	for _, name := range []string{"ou_path", "server"} {
		a, ok := s.Attributes[name]
		if !ok {
			t.Fatalf("schema missing attribute %q", name)
		}
		if dmAttrRequiresReplace(a) {
			t.Errorf("%s must not be ForceNew since #646 (in-place move / execution means)", name)
		}
	}
	ou, ok := s.Attributes["ou_path"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("ou_path must be a StringAttribute, got %T", s.Attributes["ou_path"])
	}
	if !ou.Optional || !ou.Computed {
		t.Errorf("ou_path must be Optional+Computed, got Optional=%v Computed=%v", ou.Optional, ou.Computed)
	}
	dom, ok := s.Attributes["domain"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("domain must be a StringAttribute, got %T", s.Attributes["domain"])
	}
	if !dom.Required {
		t.Error("domain must stay Required")
	}
	if !dmAttrRequiresReplace(s.Attributes["domain"]) {
		t.Error("domain must keep ForceNew (RequiresReplace)")
	}
	if len(ou.Validators) == 0 {
		t.Error("ou_path must carry the DN validator (invalid DN rejected at plan time)")
	}
	// Descriptions must not retain create-only wording (#646, C6).
	for _, name := range []string{"ou_path", "server"} {
		sa, ok := s.Attributes[name].(schema.StringAttribute)
		if !ok {
			t.Fatalf("%s must be a StringAttribute, got %T", name, s.Attributes[name])
		}
		for _, desc := range []string{sa.Description, sa.MarkdownDescription} {
			if strings.Contains(strings.ToLower(desc), "create-only") {
				t.Errorf("%s description must not claim create-only since #646: %q", name, desc)
			}
		}
	}
}

// TestDomainMembershipSchema_OUPathModifiersAndFlags pins the exact
// flag/modifier shape behind C2 beyond the RequiresReplace description
// scan above: ou_path is Optional+Computed carrying exactly
// UseStateForUnknown (an omitted ou_path plans the prior/observed value
// instead of unknown) and exactly the DN validator; server is
// Optional-only with no plan modifiers at all; domain keeps exactly
// RequiresReplace; computer_distinguished_name is Computed-only.
func TestDomainMembershipSchema_OUPathModifiersAndFlags(t *testing.T) {
	s := windowsDomainMembershipSchemaDefinition(context.Background())
	strAttr := func(name string) schema.StringAttribute {
		t.Helper()
		sa, ok := s.Attributes[name].(schema.StringAttribute)
		if !ok {
			t.Fatalf("%s must be a StringAttribute, got %T", name, s.Attributes[name])
		}
		return sa
	}

	ou := strAttr("ou_path")
	if !ou.Optional || !ou.Computed || ou.Required {
		t.Errorf("ou_path must be Optional+Computed (not Required), got Optional=%v Computed=%v Required=%v",
			ou.Optional, ou.Computed, ou.Required)
	}
	if len(ou.PlanModifiers) != 1 || !reflect.DeepEqual(ou.PlanModifiers[0], stringplanmodifier.UseStateForUnknown()) {
		t.Errorf("ou_path must carry exactly UseStateForUnknown, got %v", ou.PlanModifiers)
	}
	if len(ou.Validators) != 1 {
		t.Fatalf("ou_path must carry exactly one validator, got %d", len(ou.Validators))
	}
	if _, ok := ou.Validators[0].(domainMembershipDNValidator); !ok {
		t.Errorf("ou_path validator must be domainMembershipDNValidator, got %T", ou.Validators[0])
	}

	srv := strAttr("server")
	if !srv.Optional || srv.Computed || srv.Required {
		t.Errorf("server must be Optional-only (execution means), got Optional=%v Computed=%v Required=%v",
			srv.Optional, srv.Computed, srv.Required)
	}
	if len(srv.PlanModifiers) != 0 {
		t.Errorf("server must carry no plan modifiers (never ForceNew), got %v", srv.PlanModifiers)
	}

	dom := strAttr("domain")
	if !dom.Required || dom.Optional || dom.Computed {
		t.Errorf("domain must stay Required-only, got Required=%v Optional=%v Computed=%v",
			dom.Required, dom.Optional, dom.Computed)
	}
	// RequiresReplace carries non-comparable internal state, so pin it
	// via the shared description scan (dmAttrRequiresReplace) instead of
	// DeepEqual; exactly one modifier must be present.
	if len(dom.PlanModifiers) != 1 || !dmAttrRequiresReplace(s.Attributes["domain"]) {
		t.Errorf("domain must carry exactly RequiresReplace, got %v", dom.PlanModifiers)
	}

	dn := strAttr("computer_distinguished_name")
	if !dn.Computed || dn.Optional || dn.Required {
		t.Errorf("computer_distinguished_name must be Computed-only, got Computed=%v Optional=%v Required=%v",
			dn.Computed, dn.Optional, dn.Required)
	}
}

// TestDomainMembershipDNValidator pins C1 at the validator layer:
// valid DNs (including respellings) pass; empty components, missing
// "=" and bare names are rejected at plan time.
func TestDomainMembershipDNValidator(t *testing.T) {
	v := domainMembershipDNValidator{}
	for _, tc := range []struct {
		val     string
		wantErr bool
	}{
		{"OU=Servers,DC=corp,DC=example,DC=com", false},
		{"ou=servers, dc=corp,dc=example,dc=com", false}, // case/spacing respelling is still a DN
		{`OU=A \#B,DC=corp,DC=com`, false},               // escaped canonical spelling
		{`OU=Sales\, EMEA,DC=corp,DC=com`, false},        // escaped comma is value content, not a separator
		{"OU = Servers , DC = corp , DC = com", false},   // spacing around "=" and separators
		{"CN=Computers,DC=corp,DC=com", false},
		{"DC=corp,DC=com", false},
		{"", true},
		{"   ", true},
		{"Servers", true},
		{"OU=,DC=corp,DC=com", true},
		{"OU Servers,DC=corp,DC=com", true},
		{"OU=Servers,,DC=com", true},
		{",DC=com", true},
		{"OU=Servers,DC=corp,", true}, // trailing comma: empty final RDN
		{"=Servers,DC=corp", true},    // empty attribute type
		{"OU=Servers,DCcorp", true},   // later RDN without "="
		{`OU=Servers\`, true},         // trailing escape with nothing after it
	} {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), validator.StringRequest{
			Path:        path.Root("ou_path"),
			ConfigValue: types.StringValue(tc.val),
		}, resp)
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("DN %q: HasError=%v, want %v (diags: %v)", tc.val, resp.Diagnostics.HasError(), tc.wantErr, resp.Diagnostics)
		}
	}
	for _, val := range []types.String{types.StringNull(), types.StringUnknown()} {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), validator.StringRequest{
			Path:        path.Root("ou_path"),
			ConfigValue: val,
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("null/unknown DN must be skipped, got %v", resp.Diagnostics)
		}
	}
}

// TestDomainMembershipModifyPlan_SpellingOnlyFoldsToPrior pins C1 at
// the plan layer: a case/spacing/escape respelling of ou_path folds
// back to the prior-state spelling, so the plan is empty for ou_path.
func TestDomainMembershipModifyPlan_SpellingOnlyFoldsToPrior(t *testing.T) {
	r := &windowsDomainMembershipResource{}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	const priorOU = `OU=Servers,DC=corp,DC=example,DC=com`
	planRaw := dmObj(map[string]tftypes.Value{
		"id":                          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":                      tftypes.NewValue(tftypes.String, "corp.example.com"),
		"ou_path":                     tftypes.NewValue(tftypes.String, "ou=servers, dc=CORP,dc=example,dc=com"),
		"join_credential":             dmCredentialValue("joiner", "S3cret!", ""),
		"computer_name":               tftypes.NewValue(tftypes.String, "WIN01"),
		"computer_distinguished_name": tftypes.NewValue(tftypes.String, "CN=WIN01,"+priorOU),
		"pending_reboot":              tftypes.NewValue(tftypes.Bool, false),
		"secure_channel_ok":           tftypes.NewValue(tftypes.Bool, true),
	})
	stateRaw := dmObj(map[string]tftypes.Value{
		"id":                          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain":                      tftypes.NewValue(tftypes.String, "corp.example.com"),
		"ou_path":                     tftypes.NewValue(tftypes.String, priorOU),
		"join_credential":             dmCredentialValue("joiner", "S3cret!", ""),
		"computer_name":               tftypes.NewValue(tftypes.String, "WIN01"),
		"computer_distinguished_name": tftypes.NewValue(tftypes.String, "CN=WIN01,"+priorOU),
		"pending_reboot":              tftypes.NewValue(tftypes.Bool, false),
		"secure_channel_ok":           tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.ModifyPlanRequest{
		Plan:   tfsdk.Plan{Schema: schemaResp.Schema, Raw: planRaw},
		State:  tfsdk.State{Schema: schemaResp.Schema, Raw: stateRaw},
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: planRaw},
	}
	resp := &resource.ModifyPlanResponse{Plan: req.Plan}
	r.ModifyPlan(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan diags: %v", resp.Diagnostics)
	}
	var m windowsDomainMembershipModel
	if diags := resp.Plan.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Plan.Get: %v", diags)
	}
	if m.OUPath.ValueString() != priorOU {
		t.Errorf("spelling-only ou_path must fold to prior %q, got %q", priorOU, m.OUPath.ValueString())
	}
}

// TestDomainMembershipModifyPlan_EscapesFoldAndDifferentStays pins the
// two remaining ModifyPlan legs of C1: escaped-vs-bare specials and
// case/spacing respellings of an escaped-comma DN fold to the prior
// spelling (empty plan), while a genuinely different DN is left planned
// untouched so Update can move the account (never masked by folding).
func TestDomainMembershipModifyPlan_EscapesFoldAndDifferentStays(t *testing.T) {
	r := &windowsDomainMembershipResource{}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	run := func(t *testing.T, priorOU, planOU string) string {
		t.Helper()
		mk := func(ou string) tftypes.Value {
			return dmObj(map[string]tftypes.Value{
				"id":                          tftypes.NewValue(tftypes.String, "corp.example.com"),
				"domain":                      tftypes.NewValue(tftypes.String, "corp.example.com"),
				"ou_path":                     tftypes.NewValue(tftypes.String, ou),
				"join_credential":             dmCredentialValue("joiner", "S3cret!", ""),
				"computer_name":               tftypes.NewValue(tftypes.String, "WIN01"),
				"computer_distinguished_name": tftypes.NewValue(tftypes.String, "CN=WIN01,"+ou),
				"pending_reboot":              tftypes.NewValue(tftypes.Bool, false),
				"secure_channel_ok":           tftypes.NewValue(tftypes.Bool, true),
			})
		}
		req := resource.ModifyPlanRequest{
			Plan:   tfsdk.Plan{Schema: schemaResp.Schema, Raw: mk(planOU)},
			State:  tfsdk.State{Schema: schemaResp.Schema, Raw: mk(priorOU)},
			Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: mk(planOU)},
		}
		resp := &resource.ModifyPlanResponse{Plan: req.Plan}
		r.ModifyPlan(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diags: %v", resp.Diagnostics)
		}
		var m windowsDomainMembershipModel
		if diags := resp.Plan.Get(context.Background(), &m); diags.HasError() {
			t.Fatalf("Plan.Get: %v", diags)
		}
		return m.OUPath.ValueString()
	}
	for _, tc := range []struct {
		name            string
		priorOU, planOU string
		want            string
	}{
		{
			name:    "bare hash folds to escaped prior",
			priorOU: `OU=A \#B,DC=corp,DC=com`,
			planOU:  `OU=A #B,DC=corp,DC=com`,
			want:    `OU=A \#B,DC=corp,DC=com`,
		},
		{
			name:    "case and spacing respelling of escaped-comma DN folds",
			priorOU: `OU=Sales\, EMEA,DC=corp,DC=com`,
			planOU:  `ou=sales\, emea, dc=CORP,dc=com`,
			want:    `OU=Sales\, EMEA,DC=corp,DC=com`,
		},
		{
			name:    "genuinely different DN stays planned",
			priorOU: "OU=A,DC=corp,DC=com",
			planOU:  "OU=B,DC=corp,DC=com",
			want:    "OU=B,DC=corp,DC=com",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := run(t, tc.priorOU, tc.planOU); got != tc.want {
				t.Errorf("planned ou_path = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestDomainMembershipSchema_CredentialDoesNotRequireReplace pins issue
// #541: the join credential is an action input, not desired host state,
// so rotating username/password/password_wo must be an in-place
// update, never a replacement (which would re-join an already-joined
// host and fail with already_joined). Since #646 only domain keeps
// RequiresReplace; ou_path/server no longer do.
func TestDomainMembershipSchema_CredentialDoesNotRequireReplace(t *testing.T) {
	s := windowsDomainMembershipSchemaDefinition(context.Background())
	// Only domain still forces replacement (#646).
	for _, name := range []string{"domain"} {
		a, ok := s.Attributes[name]
		if !ok {
			t.Fatalf("schema missing attribute %q", name)
		}
		if !dmAttrRequiresReplace(a) {
			t.Errorf("%s must keep ForceNew (RequiresReplace)", name)
		}
	}
	// No credential attribute may force replacement.
	nested, ok := s.Attributes["join_credential"].(schema.SingleNestedAttribute)
	if !ok {
		t.Fatalf("join_credential must be a SingleNestedAttribute, got %T", s.Attributes["join_credential"])
	}
	for _, name := range []string{"username", "password", "password_wo"} {
		a, ok := nested.Attributes[name]
		if !ok {
			t.Fatalf("join_credential missing attribute %q", name)
		}
		if dmAttrRequiresReplace(a) {
			t.Errorf("join_credential.%s must not force replacement (credential rotation is in-place)", name)
		}
		sa, ok := a.(schema.StringAttribute)
		if !ok {
			t.Fatalf("join_credential.%s must be a StringAttribute, got %T", name, a)
		}
		for _, desc := range []string{sa.Description, sa.MarkdownDescription} {
			if strings.Contains(desc, "ForceNew") {
				t.Errorf("join_credential.%s description must not claim ForceNew: %q", name, desc)
			}
		}
	}
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

func TestDomainMembershipAddDiag_StructuredError(t *testing.T) {
	var diags diag.Diagnostics
	de := winclient.NewDomainMembershipError(
		winclient.DomainMembershipErrorBadCredentials,
		"logon failure",
		errors.New("winclient: powershell run: exit 1"),
		map[string]string{"domain": "corp.example.com"},
	)
	addDomainMembershipDiag(&diags, "Create failed", de)
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
	detail := diags.Errors()[0].Detail()
	for _, want := range []string{"logon failure", "bad_credentials", "corp.example.com"} {
		if !strings.Contains(detail, want) {
			t.Errorf("detail should contain %q: %s", want, detail)
		}
	}
}

func TestDomainMembershipAddDiag_PlainError(t *testing.T) {
	var diags diag.Diagnostics
	addDomainMembershipDiag(&diags, "Something failed", errors.New("plain error"))
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
}

func TestDomainMembershipCreate_PreservesTimeouts(t *testing.T) {
	fake := &fakeDomainMembershipClient{
		joinOut: fakeDMState("corp.example.com", true, false),
		joinRes: &winclient.DomainJoinResult{},
	}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	raw := dmObj(map[string]tftypes.Value{
		"domain":          tftypes.NewValue(tftypes.String, "corp.example.com"),
		"join_credential": dmCredentialValue("joiner", "S3cret!", ""),
		"timeouts":        dmTimeoutsValue("create", "15m"),
	})
	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: raw}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan, Config: dmConfig(t, *schemaResp, raw)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create unexpected diags: %v", resp.Diagnostics)
	}
	var m windowsDomainMembershipModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	got, diags := m.Timeouts.Create(context.Background(), domainMembershipDefaultCreateTimeout)
	if diags.HasError() {
		t.Fatalf("Timeouts.Create: %v", diags)
	}
	if got != 15*time.Minute {
		t.Errorf("Timeouts not preserved through Create: create = %v, want 15m", got)
	}
}

func TestDomainMembershipCredentialAttrTypes(t *testing.T) {
	if _, ok := domainMembershipCredentialAttrTypes["username"]; !ok {
		t.Error("credential attr types missing username")
	}
	var _ attr.Type = types.StringType
}

// joinCredentialValidators extracts the string validators of a nested
// join_credential attribute from the windows_domain_membership schema.
func joinCredentialValidators(t *testing.T, attrName string) []validator.String {
	t.Helper()
	s := windowsDomainMembershipSchemaDefinition(context.Background())
	nested, ok := s.Attributes["join_credential"].(schema.SingleNestedAttribute)
	if !ok {
		t.Fatal("join_credential is not a SingleNestedAttribute")
	}
	strAttr, ok := nested.Attributes[attrName].(schema.StringAttribute)
	if !ok {
		t.Fatalf("join_credential.%s is not a StringAttribute", attrName)
	}
	return strAttr.Validators
}

func TestDomainMembershipJoinPassword_NoLineBreak(t *testing.T) {
	assertSecretAttrGuarded(t,
		path.Root("join_credential").AtName("password"),
		joinCredentialValidators(t, "password"))
}

func TestDomainMembershipJoinPasswordWo_NoLineBreak(t *testing.T) {
	assertSecretAttrGuarded(t,
		path.Root("join_credential").AtName("password_wo"),
		joinCredentialValidators(t, "password_wo"))
}

// TestDomainMembershipJoinPassword_EmptyRejected pins issue #647: an
// empty password must fail plan validation, while non-empty, null and
// unknown values pass (framework validators skip null/unknown).
func TestDomainMembershipJoinPassword_EmptyRejected(t *testing.T) {
	attrPath := path.Root("join_credential").AtName("password")
	validators := joinCredentialValidators(t, "password")
	resp := runSecretValidators(t, attrPath, types.StringValue(""), validators)
	if !resp.Diagnostics.HasError() {
		t.Errorf("join_credential.password %q must be rejected", "")
	}
	for name, val := range map[string]types.String{
		"non-empty": types.StringValue("S3cret!"),
		"null":      types.StringNull(),
		"unknown":   types.StringUnknown(),
	} {
		resp := runSecretValidators(t, attrPath, val, validators)
		if resp.Diagnostics.HasError() {
			t.Errorf("join_credential.password %s value must be accepted: %v", name, resp.Diagnostics)
		}
	}
}

// TestDomainMembershipJoinPasswordWo_EmptyRejected pins issue #647: an
// empty password_wo must fail plan validation, while non-empty, null
// and unknown values pass.
func TestDomainMembershipJoinPasswordWo_EmptyRejected(t *testing.T) {
	attrPath := path.Root("join_credential").AtName("password_wo")
	validators := joinCredentialValidators(t, "password_wo")
	resp := runSecretValidators(t, attrPath, types.StringValue(""), validators)
	if !resp.Diagnostics.HasError() {
		t.Errorf("join_credential.password_wo %q must be rejected", "")
	}
	for name, val := range map[string]types.String{
		"non-empty": types.StringValue("S3cret!"),
		"null":      types.StringNull(),
		"unknown":   types.StringUnknown(),
	} {
		resp := runSecretValidators(t, attrPath, val, validators)
		if resp.Diagnostics.HasError() {
			t.Errorf("join_credential.password_wo %s value must be accepted: %v", name, resp.Diagnostics)
		}
	}
}
