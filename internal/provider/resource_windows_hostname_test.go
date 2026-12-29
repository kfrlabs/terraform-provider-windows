// Package provider — unit tests for the windows_hostname resource.
//
// These tests complement the acceptance-test skeletons in
// resource_windows_hostname_test.go by exercising the schema, validators,
// helpers, and CRUD handlers without touching SSH. They use a
// fakeHostnameClient injected into windowsHostnameResource.hn.
package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// -----------------------------------------------------------------------------
// Fake WindowsHostnameClient
// -----------------------------------------------------------------------------

type fakeHostnameClient struct {
	createOut *winclient.HostnameState
	createErr error
	readOut   *winclient.HostnameState
	readErr   error
	updateOut *winclient.HostnameState
	updateErr error
	deleteErr error
	// deleteCalls counts Delete invocations so the EC-7 pure-no-op test can
	// assert the handler never touches the client.
	deleteCalls int
}

func (f *fakeHostnameClient) Create(_ context.Context, _ winclient.HostnameInput) (*winclient.HostnameState, error) {
	return f.createOut, f.createErr
}
func (f *fakeHostnameClient) Read(_ context.Context, _ string) (*winclient.HostnameState, error) {
	return f.readOut, f.readErr
}
func (f *fakeHostnameClient) Update(_ context.Context, _ string, _ winclient.HostnameInput) (*winclient.HostnameState, error) {
	return f.updateOut, f.updateErr
}
func (f *fakeHostnameClient) Delete(_ context.Context, _ string) error {
	f.deleteCalls++
	return f.deleteErr
}

// fakeHnState builds a realistic HostnameState for tests.
func fakeHnState(machineID, current, pending string, rebootPending bool) *winclient.HostnameState {
	return &winclient.HostnameState{
		MachineID:     machineID,
		CurrentName:   current,
		PendingName:   pending,
		RebootPending: rebootPending,
		PartOfDomain:  false,
	}
}

// hn tftypes helpers — mirrors the hostname schema attribute set.
func hnObjectType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":             tftypes.String,
		"name":           tftypes.String,
		"current_name":   tftypes.String,
		"pending_name":   tftypes.String,
		"reboot_pending": tftypes.Bool,
		"machine_id":     tftypes.String,
		"force":          tftypes.Bool,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

// hnNullTimeoutsValue is the absent value for the `timeouts {}` block.
func hnNullTimeoutsValue() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

// hnTimeoutsValue builds a `timeouts {}` value carrying a duration for one
// named operation (create/read/update/delete), the rest null.
func hnTimeoutsValue(op, d string) tftypes.Value {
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

func hnObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := map[string]tftypes.Value{
		"id":             tftypes.NewValue(tftypes.String, nil),
		"name":           tftypes.NewValue(tftypes.String, nil),
		"current_name":   tftypes.NewValue(tftypes.String, ""),
		"pending_name":   tftypes.NewValue(tftypes.String, ""),
		"reboot_pending": tftypes.NewValue(tftypes.Bool, false),
		"machine_id":     tftypes.NewValue(tftypes.String, nil),
		"force":          tftypes.NewValue(tftypes.Bool, false),
		"timeouts":       hnNullTimeoutsValue(),
	}
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(hnObjectType(), base)
}

// hnValidatorStringReq builds a validator.StringRequest for hostname tests.
func hnValidatorStringReq(val string) validator.StringRequest {
	return validator.StringRequest{
		Path:        path.Root("name"),
		ConfigValue: types.StringValue(val),
	}
}

// -----------------------------------------------------------------------------
// Metadata + Schema
// -----------------------------------------------------------------------------

func TestHostnameMetadata(t *testing.T) {
	r := &windowsHostnameResource{}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_hostname" {
		t.Errorf("TypeName = %q, want windows_hostname", resp.TypeName)
	}
}

func TestHostnameSchema_HasRequiredAttributes(t *testing.T) {
	s := windowsHostnameSchemaDefinition(context.Background())
	want := []string{"id", "name", "current_name", "pending_name", "reboot_pending", "machine_id", "force", "timeouts"}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
}

func TestHostnameSchema_ResourceLevelCall(t *testing.T) {
	r := &windowsHostnameResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if len(resp.Schema.Attributes) == 0 {
		t.Error("Schema() produced empty schema")
	}
}

func TestNewWindowsHostnameResource_NotNil(t *testing.T) {
	if NewWindowsHostnameResource() == nil {
		t.Fatal("NewWindowsHostnameResource must not return nil")
	}
}

// -----------------------------------------------------------------------------
// netbiosNameValidator (EC-1)
// -----------------------------------------------------------------------------

func TestNetbiosNameValidator_PureNumericRejected(t *testing.T) {
	v := netbiosNameValidator{}
	req := hnValidatorStringReq("12345")
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("purely numeric name should fail validation")
	}
	if len(resp.Diagnostics) > 0 && !strings.Contains(resp.Diagnostics[0].Detail(), "purely numeric") {
		t.Errorf("diagnostic should mention 'purely numeric': %s", resp.Diagnostics[0].Detail())
	}
}

func TestNetbiosNameValidator_ValidNamePasses(t *testing.T) {
	v := netbiosNameValidator{}
	validNames := []string{"WORKSTATION1", "WEB-SERVER", "Server01", "a"}
	for _, name := range validNames {
		req := hnValidatorStringReq(name)
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("valid hostname %q rejected: %v", name, resp.Diagnostics)
		}
	}
}

func TestNetbiosNameValidator_NullSkipped(t *testing.T) {
	v := netbiosNameValidator{}
	req := validator.StringRequest{
		Path:        path.Root("name"),
		ConfigValue: types.StringNull(),
	}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("null value should be skipped by validator")
	}
}

func TestNetbiosNameValidator_UnknownSkipped(t *testing.T) {
	v := netbiosNameValidator{}
	req := validator.StringRequest{
		Path:        path.Root("name"),
		ConfigValue: types.StringUnknown(),
	}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("unknown value should be skipped by validator")
	}
}

func TestNetbiosNameValidator_Description(t *testing.T) {
	v := netbiosNameValidator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description() must return non-empty string")
	}
	if v.MarkdownDescription(context.Background()) == "" {
		t.Error("MarkdownDescription() must return non-empty string")
	}
}

// -----------------------------------------------------------------------------
// Configure
// -----------------------------------------------------------------------------

func TestHostnameConfigure_NilProviderData(t *testing.T) {
	r := &windowsHostnameResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should be a no-op: %v", resp.Diagnostics)
	}
}

func TestHostnameConfigure_WrongType(t *testing.T) {
	r := &windowsHostnameResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "bad-type"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong-type ProviderData should produce an error diagnostic")
	}
}

func TestHostnameConfigure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: winclient.BoolPtr(true)})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	r := &windowsHostnameResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if r.hn == nil {
		t.Error("Configure must populate hn field")
	}
}

// -----------------------------------------------------------------------------
// ImportState
// -----------------------------------------------------------------------------

func TestHostnameImportState(t *testing.T) {
	const guid = "9a8b7c6d-1234-5678-abcd-ef0123456789"
	fake := &fakeHostnameClient{
		readOut: fakeHnState(guid, "MYHOST", "MYHOST", false),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: hnObj(nil)},
	}
	r.ImportState(context.Background(),
		resource.ImportStateRequest{ID: guid}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState unexpected diags: %v", resp.Diagnostics)
	}
	var m windowsHostnameModel
	resp.State.Get(context.Background(), &m)
	if m.ID.ValueString() != guid {
		t.Errorf("ID = %q, want machine GUID", m.ID.ValueString())
	}
	if m.MachineID.ValueString() != guid {
		t.Errorf("MachineID = %q, want machine GUID", m.MachineID.ValueString())
	}
	if m.CurrentName.ValueString() != "MYHOST" || m.PendingName.ValueString() != "MYHOST" {
		t.Errorf("imported names = %q/%q, want observed live state",
			m.CurrentName.ValueString(), m.PendingName.ValueString())
	}
}

func TestHostnameImportState_BadIDs(t *testing.T) {
	for _, bad := range []string{"", "   ", "not-a-guid", "9a8b7c6d-1234", "MYHOST", "{9a8b7c6d-1234-5678-abcd-ef0123456789}"} {
		fake := &fakeHostnameClient{
			readOut: fakeHnState("9a8b7c6d-1234-5678-abcd-ef0123456789", "MYHOST", "MYHOST", false),
		}
		r := &windowsHostnameResource{hn: fake}
		schemaDef := windowsHostnameSchemaDefinition(context.Background())
		resp := &resource.ImportStateResponse{
			State: tfsdk.State{Schema: schemaDef, Raw: hnObj(nil)},
		}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: bad}, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("ID %q must fail import validation", bad)
		}
	}
}

func TestHostnameImportState_MachineMismatch(t *testing.T) {
	// A well-formed GUID that is not this host's MachineGuid must fail the
	// import: the handler verifies the ID against the live host instead of
	// trusting it blindly.
	fake := &fakeHostnameClient{
		readErr: winclient.NewHostnameError(
			winclient.HostnameErrorMachineMismatch,
			`live MachineGuid "other" does not match state id`,
			nil, nil,
		),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: hnObj(nil)},
	}
	r.ImportState(context.Background(), resource.ImportStateRequest{
		ID: "9a8b7c6d-1234-5678-abcd-ef0123456789",
	}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("import of another machine's GUID must fail")
	}
}

func TestHostnameImportState_ReadError(t *testing.T) {
	fake := &fakeHostnameClient{
		readErr: winclient.NewHostnameError(
			winclient.HostnameErrorUnreachable,
			"ssh: connection refused",
			nil, nil,
		),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: hnObj(nil)},
	}
	r.ImportState(context.Background(), resource.ImportStateRequest{
		ID: "9a8b7c6d-1234-5678-abcd-ef0123456789",
	}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("unreachable host must fail the import")
	}
}

// deadlineHnClient captures the ctx deadline seen by Read.
type deadlineHnClient struct {
	fakeHostnameClient
	deadline time.Time
	ok       bool
}

func (f *deadlineHnClient) Read(ctx context.Context, _ string) (*winclient.HostnameState, error) {
	f.deadline, f.ok = ctx.Deadline()
	return f.readOut, f.readErr
}

func TestHostnameImportState_BoundedByDefaultTimeout(t *testing.T) {
	const guid = "9a8b7c6d-1234-5678-abcd-ef0123456789"
	fake := &deadlineHnClient{fakeHostnameClient: fakeHostnameClient{
		readOut: fakeHnState(guid, "MYHOST", "MYHOST", false),
	}}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: hnObj(nil)},
	}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: guid}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState unexpected diags: %v", resp.Diagnostics)
	}
	if !fake.ok {
		t.Fatal("ImportState ran without a context deadline; the live verify Read is not timeout-bound")
	}
	if remaining := time.Until(fake.deadline); remaining <= 0 || remaining > hostnameDefaultTimeout {
		t.Errorf("ImportState deadline in %v, want (0, %v]", remaining, hostnameDefaultTimeout)
	}
}

// -----------------------------------------------------------------------------
// Create handler
// -----------------------------------------------------------------------------

func TestHostnameCreate_HappyPath(t *testing.T) {
	fake := &fakeHostnameClient{
		createOut: fakeHnState("guid-1", "OLD-NAME", "NEW-NAME", true),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"name":  tftypes.NewValue(tftypes.String, "NEW-NAME"),
			"force": tftypes.NewValue(tftypes.Bool, false),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: hnObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	// reboot_pending warning is expected (pending != current).
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", resp.Diagnostics)
	}
	var m windowsHostnameModel
	resp.State.Get(context.Background(), &m)
	if m.ID.ValueString() != "guid-1" {
		t.Errorf("ID = %q, want guid-1", m.ID.ValueString())
	}
	if m.PendingName.ValueString() != "NEW-NAME" {
		t.Errorf("PendingName = %q, want NEW-NAME", m.PendingName.ValueString())
	}
	// Reboot pending warning should be present (warning does not set HasError).
	if !m.RebootPending.ValueBool() {
		t.Error("RebootPending should be true when pending != current")
	}
}

func TestHostnameCreate_PermissionDenied(t *testing.T) {
	fake := &fakeHostnameClient{
		createErr: winclient.NewHostnameError(
			winclient.HostnameErrorPermission,
			"Access is denied",
			nil, nil,
		),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"name":  tftypes.NewValue(tftypes.String, "MYHOST"),
			"force": tftypes.NewValue(tftypes.Bool, false),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: hnObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected permission_denied error")
	}
}

func TestHostnameCreate_DomainJoined(t *testing.T) {
	fake := &fakeHostnameClient{
		createErr: winclient.NewHostnameError(
			winclient.HostnameErrorDomainJoined,
			"this machine is domain-joined; workgroup renames only (EC-5)",
			nil,
			map[string]string{"domain": "corp.example.com"},
		),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"name":  tftypes.NewValue(tftypes.String, "MYHOST"),
			"force": tftypes.NewValue(tftypes.Bool, false),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: hnObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("EC-5: expected domain_joined error diagnostic")
	}
}

// -----------------------------------------------------------------------------
// Read handler
// -----------------------------------------------------------------------------

func TestHostnameRead_HappyPath(t *testing.T) {
	fake := &fakeHostnameClient{
		readOut: fakeHnState("guid-1", "MYHOST", "MYHOST", false),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, "guid-1"),
			"machine_id":   tftypes.NewValue(tftypes.String, "guid-1"),
			"name":         tftypes.NewValue(tftypes.String, "MYHOST"),
			"current_name": tftypes.NewValue(tftypes.String, "MYHOST"),
			"pending_name": tftypes.NewValue(tftypes.String, "MYHOST"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if resp.State.Raw.IsNull() {
		t.Error("state should not be removed on happy read")
	}
}

func TestHostnameRead_MachineMismatch_RemovesResource(t *testing.T) {
	// EC-10: machine replaced → remove from state.
	fake := &fakeHostnameClient{
		readErr: winclient.NewHostnameError(
			winclient.HostnameErrorMachineMismatch,
			"MachineGuid does not match state ID; machine has been replaced",
			nil,
			map[string]string{"expected": "guid-1", "actual": "guid-NEW"},
		),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"id":         tftypes.NewValue(tftypes.String, "guid-1"),
			"machine_id": tftypes.NewValue(tftypes.String, "guid-1"),
			"name":       tftypes.NewValue(tftypes.String, "MYHOST"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	// machine_mismatch removes resource, does not error.
	if resp.Diagnostics.HasError() {
		t.Fatalf("EC-10: machine_mismatch should trigger RemoveResource, not error: %v", resp.Diagnostics)
	}
	if !resp.State.Raw.IsNull() {
		t.Error("EC-10: state must be removed when machine is replaced")
	}
}

func TestHostnameRead_DomainJoined_ReturnsError(t *testing.T) {
	// EC-5: domain-joined detected at Read → error diagnostic.
	fake := &fakeHostnameClient{
		readErr: winclient.NewHostnameError(
			winclient.HostnameErrorDomainJoined,
			"machine is domain-joined",
			nil, nil,
		),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"id":         tftypes.NewValue(tftypes.String, "guid-1"),
			"machine_id": tftypes.NewValue(tftypes.String, "guid-1"),
			"name":       tftypes.NewValue(tftypes.String, "MYHOST"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("EC-5: expected error diagnostic for domain_joined")
	}
}

func TestHostnameRead_FallbackToID_WhenMachineIDEmpty(t *testing.T) {
	// When machine_id is empty, Read should fall back to id.
	fake := &fakeHostnameClient{
		readOut: fakeHnState("guid-1", "MYHOST", "MYHOST", false),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"id":         tftypes.NewValue(tftypes.String, "guid-1"),
			"machine_id": tftypes.NewValue(tftypes.String, nil), // null machine_id
			"name":       tftypes.NewValue(tftypes.String, "MYHOST"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("fallback to id should work: %v", resp.Diagnostics)
	}
}

func TestHostnameRead_GenericError(t *testing.T) {
	fake := &fakeHostnameClient{
		readErr: winclient.NewHostnameError(
			winclient.HostnameErrorUnreachable,
			"SSH connection refused",
			nil, nil,
		),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"id":         tftypes.NewValue(tftypes.String, "guid-1"),
			"machine_id": tftypes.NewValue(tftypes.String, "guid-1"),
			"name":       tftypes.NewValue(tftypes.String, "MYHOST"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected unreachable error diagnostic")
	}
}

// -----------------------------------------------------------------------------
// Update handler
// -----------------------------------------------------------------------------

func TestHostnameUpdate_HappyPath(t *testing.T) {
	fake := &fakeHostnameClient{
		updateOut: fakeHnState("guid-1", "OLD-NAME", "NEW-NAME", true),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"name":       tftypes.NewValue(tftypes.String, "NEW-NAME"),
			"force":      tftypes.NewValue(tftypes.Bool, false),
			"machine_id": tftypes.NewValue(tftypes.String, "guid-1"),
			"id":         tftypes.NewValue(tftypes.String, "guid-1"),
		}),
	}
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, "guid-1"),
			"machine_id":   tftypes.NewValue(tftypes.String, "guid-1"),
			"name":         tftypes.NewValue(tftypes.String, "OLD-NAME"),
			"current_name": tftypes.NewValue(tftypes.String, "OLD-NAME"),
			"pending_name": tftypes.NewValue(tftypes.String, "OLD-NAME"),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: priorState}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", resp.Diagnostics)
	}
	var m windowsHostnameModel
	resp.State.Get(context.Background(), &m)
	if m.PendingName.ValueString() != "NEW-NAME" {
		t.Errorf("PendingName = %q, want NEW-NAME", m.PendingName.ValueString())
	}
}

func TestHostnameUpdate_MachineMismatch(t *testing.T) {
	fake := &fakeHostnameClient{
		updateErr: winclient.NewHostnameError(
			winclient.HostnameErrorMachineMismatch,
			"machine has been replaced (EC-10)",
			nil, nil,
		),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"name":       tftypes.NewValue(tftypes.String, "NEW-NAME"),
			"machine_id": tftypes.NewValue(tftypes.String, "guid-1"),
			"id":         tftypes.NewValue(tftypes.String, "guid-1"),
		}),
	}
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"id":         tftypes.NewValue(tftypes.String, "guid-1"),
			"machine_id": tftypes.NewValue(tftypes.String, "guid-1"),
			"name":       tftypes.NewValue(tftypes.String, "OLD-NAME"),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: priorState}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("EC-10: expected machine_mismatch error diagnostic on update")
	}
}

func TestHostnameUpdate_FallbackToIDWhenMachineIDEmpty(t *testing.T) {
	fake := &fakeHostnameClient{
		updateOut: fakeHnState("guid-1", "OLD-NAME", "NEW-NAME", true),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"name":  tftypes.NewValue(tftypes.String, "NEW-NAME"),
			"id":    tftypes.NewValue(tftypes.String, "guid-1"),
			"force": tftypes.NewValue(tftypes.Bool, false),
		}),
	}
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"id":         tftypes.NewValue(tftypes.String, "guid-1"),
			"machine_id": tftypes.NewValue(tftypes.String, nil), // null
			"name":       tftypes.NewValue(tftypes.String, "OLD-NAME"),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: priorState}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("fallback to id should work: %v", resp.Diagnostics)
	}
}

// -----------------------------------------------------------------------------
// Delete handler (no-op, EC-7)
// -----------------------------------------------------------------------------

func TestHostnameDelete_NoOp(t *testing.T) {
	fake := &fakeHostnameClient{deleteErr: nil}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	state := tfsdk.State{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, "guid-1"),
			"machine_id":   tftypes.NewValue(tftypes.String, "guid-1"),
			"name":         tftypes.NewValue(tftypes.String, "MYHOST"),
			"current_name": tftypes.NewValue(tftypes.String, "MYHOST"),
			"pending_name": tftypes.NewValue(tftypes.String, "MYHOST"),
		}),
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("EC-7: Delete should be a no-op, got: %v", resp.Diagnostics)
	}
	if fake.deleteCalls != 0 {
		t.Errorf("EC-7: Delete must be a pure no-op without client I/O, client Delete called %d times", fake.deleteCalls)
	}
}

// -----------------------------------------------------------------------------
// modelFromHostnameState helper
// -----------------------------------------------------------------------------

func TestModelFromHostnameState_AllFields(t *testing.T) {
	state := fakeHnState("guid-99", "CUR-HOST", "PEND-HOST", true)
	prior := windowsHostnameModel{
		Name:  hostnameNameValueOf("PEND-HOST"),
		Force: types.BoolValue(true),
	}
	m := modelFromHostnameState(state, prior)

	if m.ID.ValueString() != "guid-99" {
		t.Errorf("ID = %q, want guid-99", m.ID.ValueString())
	}
	if m.MachineID.ValueString() != "guid-99" {
		t.Errorf("MachineID = %q, want guid-99", m.MachineID.ValueString())
	}
	if m.CurrentName.ValueString() != "CUR-HOST" {
		t.Errorf("CurrentName = %q", m.CurrentName.ValueString())
	}
	if m.PendingName.ValueString() != "PEND-HOST" {
		t.Errorf("PendingName = %q", m.PendingName.ValueString())
	}
	if !m.RebootPending.ValueBool() {
		t.Error("RebootPending should be true")
	}
	if !m.Force.ValueBool() {
		t.Error("Force should be true (from prior)")
	}
}

func TestModelFromHostnameState_NullPriorName(t *testing.T) {
	// When prior Name is null, falls back to PendingName.
	state := fakeHnState("guid-1", "OLD-NAME", "NEW-NAME", true)
	prior := windowsHostnameModel{
		Name:  hostnameNameNull(),
		Force: types.BoolNull(),
	}
	m := modelFromHostnameState(state, prior)
	if m.Name.ValueString() != "NEW-NAME" {
		t.Errorf("Name should fall back to PendingName: got %q", m.Name.ValueString())
	}
	if m.Force.ValueBool() {
		t.Error("Force should default to false when null in prior")
	}
}

func TestModelFromHostnameState_EmptyPriorName(t *testing.T) {
	// When prior Name is empty string, falls back to PendingName.
	state := fakeHnState("guid-1", "CUR", "PEND", false)
	prior := windowsHostnameModel{
		Name:  hostnameNameValueOf(""),
		Force: types.BoolValue(false),
	}
	m := modelFromHostnameState(state, prior)
	if m.Name.ValueString() != "PEND" {
		t.Errorf("Name should fall back to PendingName on empty prior: got %q", m.Name.ValueString())
	}
}

// -----------------------------------------------------------------------------
// maybeWarnRebootPending helper
// -----------------------------------------------------------------------------

func TestMaybeWarnRebootPending_WhenPending(t *testing.T) {
	var diags diag.Diagnostics
	m := windowsHostnameModel{
		RebootPending: types.BoolValue(true),
		CurrentName:   types.StringValue("OLD"),
		PendingName:   types.StringValue("NEW"),
	}
	maybeWarnRebootPending(&diags, m, m)
	if diags.HasError() {
		t.Error("reboot pending should emit a warning, not an error")
	}
	var sawWarning bool
	for _, d := range diags {
		if d.Severity() == diag.SeverityWarning {
			sawWarning = true
			if !strings.Contains(d.Summary(), "Reboot pending") {
				t.Errorf("warning summary should mention 'Reboot pending': %s", d.Summary())
			}
		}
	}
	if !sawWarning {
		t.Error("expected a warning diagnostic when reboot is pending")
	}
}

func TestMaybeWarnRebootPending_WhenNotPending(t *testing.T) {
	var diags diag.Diagnostics
	m := windowsHostnameModel{
		RebootPending: types.BoolValue(false),
		CurrentName:   types.StringValue("SAME"),
		PendingName:   types.StringValue("SAME"),
	}
	maybeWarnRebootPending(&diags, m, m)
	if len(diags) > 0 {
		t.Errorf("no diagnostic expected when not pending: %v", diags)
	}
}

// -----------------------------------------------------------------------------
// addHostnameDiag helper
// -----------------------------------------------------------------------------

func TestAddHostnameDiag_StructuredError(t *testing.T) {
	var diags diag.Diagnostics
	he := winclient.NewHostnameError(
		winclient.HostnameErrorDomainJoined,
		"machine is in domain corp.example.com",
		nil,
		map[string]string{"domain": "corp.example.com"},
	)
	addHostnameDiag(&diags, "Read failed", he)
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
	detail := diags.Errors()[0].Detail()
	if !strings.Contains(detail, "corp.example.com") {
		t.Errorf("detail should contain domain name: %s", detail)
	}
	if !strings.Contains(detail, "domain_joined") {
		t.Errorf("detail should contain kind: %s", detail)
	}
}

func TestAddHostnameDiag_PlainError(t *testing.T) {
	var diags diag.Diagnostics
	addHostnameDiag(&diags, "Something failed", errors.New("plain error"))
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
	if !strings.Contains(diags.Errors()[0].Detail(), "plain error") {
		t.Errorf("detail should contain plain error text: %s", diags.Errors()[0].Detail())
	}
}

func TestAddHostnameDiag_WithCause(t *testing.T) {
	var diags diag.Diagnostics
	he := winclient.NewHostnameError(
		winclient.HostnameErrorUnreachable,
		"SSH transport error during \"read\"",
		errors.New("winclient: ssh handshake: host key mismatch"),
		map[string]string{"host": "WIN01", "port": "2222", "transport": "ssh"},
	)
	addHostnameDiag(&diags, "Read failed", he)
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
	detail := diags.Errors()[0].Detail()
	if !strings.Contains(detail, "winclient: ssh handshake") {
		t.Errorf("detail should contain cause: %s", detail)
	}
	if !strings.Contains(detail, "unreachable") {
		t.Errorf("detail should still contain kind: %s", detail)
	}
}

func TestAddHostnameDiag_StructuredErrorNoContext(t *testing.T) {
	var diags diag.Diagnostics
	he := winclient.NewHostnameError(
		winclient.HostnameErrorPermission,
		"Access is denied",
		nil, nil,
	)
	addHostnameDiag(&diags, "Update failed", he)
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
	detail := diags.Errors()[0].Detail()
	if !strings.Contains(detail, "Access is denied") {
		t.Errorf("detail should contain message: %s", detail)
	}
}

// ---------------------------------------------------------------------------
// Timeouts (issue #153): a stalled rename or read-back must surface a bounded
// diagnostic instead of blocking Terraform indefinitely.
// ---------------------------------------------------------------------------

func TestHostnameSchema_HasTimeoutsBlock(t *testing.T) {
	s := windowsHostnameSchemaDefinition(context.Background())
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Fatal("schema missing timeouts block (issue #153: CRUD must be time-bounded)")
	}
}

// hangHostnameClient simulates the stalled transport from issue #153: Update
// blocks until the passed context is done, then returns the context error —
// mirroring a rename/read-back that never answers.
type hangHostnameClient struct {
	fakeHostnameClient
}

func (f *hangHostnameClient) Update(ctx context.Context, _ string, _ winclient.HostnameInput) (*winclient.HostnameState, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestHostnameUpdate_StalledTransportIsBounded(t *testing.T) {
	r := &windowsHostnameResource{hn: &hangHostnameClient{}}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())

	newName := tftypes.NewValue(tftypes.String, "NEW-NAME")
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"name":       newName,
			"machine_id": tftypes.NewValue(tftypes.String, "guid-1"),
			"timeouts":   hnTimeoutsValue("update", "200ms"),
		}),
	}
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"name":       tftypes.NewValue(tftypes.String, "OLD-NAME"),
			"machine_id": tftypes.NewValue(tftypes.String, "guid-1"),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: hnObj(nil)},
	}

	start := time.Now()
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	elapsed := time.Since(start)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag when the transport stalls past the update timeout")
	}
	if elapsed > 30*time.Second {
		t.Errorf("Update blocked for %v with a 200ms timeout; the stalled-transport hang from issue #153 is back", elapsed)
	}
}

func TestHostnameCreate_PreservesTimeouts(t *testing.T) {
	fake := &fakeHostnameClient{
		createOut: fakeHnState("guid-1", "OLD-NAME", "NEW-NAME", true),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())

	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"name":     tftypes.NewValue(tftypes.String, "NEW-NAME"),
			"timeouts": hnTimeoutsValue("create", "5m"),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: hnObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create unexpected diags: %v", resp.Diagnostics)
	}
	var m windowsHostnameModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if m.MachineID.ValueString() != "guid-1" {
		t.Errorf("MachineID = %q, want guid-1", m.MachineID.ValueString())
	}
	got, diags := m.Timeouts.Create(context.Background(), hostnameDefaultTimeout)
	if diags.HasError() {
		t.Fatalf("Timeouts.Create: %v", diags)
	}
	if got != 5*time.Minute {
		t.Errorf("Timeouts not preserved through Create state projection: create = %v, want 5m", got)
	}
}

func TestHostnameImportState_LeavesTimeoutsNull(t *testing.T) {
	// ImportState uses SetAttribute (no full Set), so the timeouts value
	// stays null with the schema's types. Guards against regressions that
	// would break the subsequent Read.
	const guid = "9a8b7c6d-1234-5678-abcd-ef0123456789"
	fake := &fakeHostnameClient{
		readOut: fakeHnState(guid, "MYHOST", "MYHOST", false),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: hnObj(nil)},
	}
	r.ImportState(context.Background(),
		resource.ImportStateRequest{ID: guid}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState unexpected diags: %v", resp.Diagnostics)
	}
	var m windowsHostnameModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if !m.Timeouts.IsNull() {
		t.Errorf("imported timeouts should be null, got %v", m.Timeouts)
	}
}

// ---------------------------------------------------------------------------
// Case-insensitive name equality (F01/F02, EC-2)
// ---------------------------------------------------------------------------

// hnModifyPlan runs resource ModifyPlan over raw plan/state values.
func hnModifyPlan(t *testing.T, planRaw, stateRaw tftypes.Value) windowsHostnameModel {
	t.Helper()
	r := &windowsHostnameResource{}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	ctx := context.Background()
	resp := &resource.ModifyPlanResponse{
		Plan: tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()},
	}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:  tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()},
		State: tfsdk.State{Schema: schemaDef, Raw: stateRaw.Copy()},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan diagnostics: %v", resp.Diagnostics)
	}
	var got windowsHostnameModel
	if d := resp.Plan.Get(ctx, &got); d.HasError() {
		t.Fatalf("plan Get: %v", d)
	}
	return got
}

func TestHostnameNameValue_SemanticEquals_CaseInsensitive(t *testing.T) {
	for _, tc := range []struct{ config, state string }{
		{"tfacc-0741a", "TFACC-0741A"}, {"TFACC-0741A", "tfacc-0741a"},
		{"Web-Server", "WEB-SERVER"}, {"a", "A"},
	} {
		equal, diags := hostnameNameValueOf(tc.config).StringSemanticEquals(
			context.Background(), hostnameNameValueOf(tc.state))
		if diags.HasError() {
			t.Fatalf("name %q vs %q: unexpected diags: %v", tc.config, tc.state, diags)
		}
		if !equal {
			t.Errorf("name %q and state %q should compare equal (EC-2)", tc.config, tc.state)
		}
	}
	for _, tc := range []struct{ config, state string }{
		{"WEB-01", "WEB-02"}, {"HOST-A", "HOST-B"},
	} {
		equal, _ := hostnameNameValueOf(tc.config).StringSemanticEquals(
			context.Background(), hostnameNameValueOf(tc.state))
		if equal {
			t.Errorf("name %q and %q must not compare equal", tc.config, tc.state)
		}
	}
	for _, v := range []hostnameNameValue{
		{StringValue: types.StringNull()},
		{StringValue: types.StringUnknown()},
	} {
		if equal, _ := v.StringSemanticEquals(context.Background(), hostnameNameValueOf("WEB-01")); equal {
			t.Error("null/unknown name must not compare equal to WEB-01")
		}
		if equal, _ := hostnameNameValueOf("WEB-01").StringSemanticEquals(context.Background(), v); equal {
			t.Error("WEB-01 must not compare equal to null/unknown name")
		}
	}
}

func TestHostnameNameValue_SemanticEquals_WrongType(t *testing.T) {
	_, diags := hostnameNameValueOf("WEB-01").StringSemanticEquals(
		context.Background(), types.StringValue("WEB-01"))
	if !diags.HasError() {
		t.Error("semantic equality against a non-custom string value must raise a diagnostic")
	}
}

func TestHostnameNameValue_Equal_CaseInsensitive(t *testing.T) {
	// Equal itself is case-insensitive so the ModifyPlan fold (plan := prior)
	// still Equals the configuration and core never rejects the folded plan
	// with "Provider produced invalid plan" (certificate precedent).
	if !hostnameNameValueOf("tfacc-0741a").Equal(hostnameNameValueOf("TFACC-0741A")) {
		t.Error("Equal must be case-insensitive (EC-2)")
	}
	if hostnameNameValueOf("WEB-01").Equal(hostnameNameValueOf("WEB-02")) {
		t.Error("genuinely different names must not be Equal")
	}
	if hostnameNameValueOf("WEB-01").Equal(types.StringValue("WEB-01")) {
		t.Error("Equal against a non-custom value must be false")
	}
}

func TestHostnameModifyPlan_CaseOnlyFoldsToPrior(t *testing.T) {
	// F01: config changes case only (lower state, upper plan) -> plan folds
	// to the prior so the plan is empty and no rename is proposed. The
	// refresh-accurate computed values are restored from state as well:
	// without that, core blanks them to (known after apply) and the plan
	// exits 2 perpetually on computed-only unknowns (attempt-2 residual).
	planRaw := hnObj(map[string]tftypes.Value{
		"name": tftypes.NewValue(tftypes.String, "TFACC-0741A"),
	})
	stateRaw := hnObj(map[string]tftypes.Value{
		"name":         tftypes.NewValue(tftypes.String, "tfacc-0741a"),
		"current_name": tftypes.NewValue(tftypes.String, "tfacc-0741a"),
		"pending_name": tftypes.NewValue(tftypes.String, "TFACC-0741A"),
	})
	got := hnModifyPlan(t, planRaw, stateRaw)
	if got.Name.ValueString() != "tfacc-0741a" {
		t.Errorf("case-only plan must fold to prior: got %q want %q", got.Name.ValueString(), "tfacc-0741a")
	}
	if got.CurrentName.ValueString() != "tfacc-0741a" {
		t.Errorf("fold must restore current_name from state: got %q", got.CurrentName.ValueString())
	}
	if got.PendingName.ValueString() != "TFACC-0741A" {
		t.Errorf("fold must restore pending_name from state: got %q", got.PendingName.ValueString())
	}
	if got.RebootPending.ValueBool() {
		t.Error("fold must restore reboot_pending=false from state")
	}
	// The folded plan still Equals the uppercase configuration, so core
	// accepts it (no "Provider produced invalid plan").
	if !got.Name.Equal(hostnameNameValueOf("TFACC-0741A")) {
		t.Errorf("folded plan %q must Equal the uppercase configuration (case-insensitive)", got.Name.ValueString())
	}
}

func TestHostnameModifyPlan_CaseOnlyWithForceChangeUntouched(t *testing.T) {
	// F02 canonical spelling: when a real change (`force` false->true) is
	// pending alongside a case-only name difference, ModifyPlan must leave
	// the plan untouched so the Update carries the config-spelled name and
	// persists it into state. Folding here would persist the stale state
	// spelling instead.
	planRaw := hnObj(map[string]tftypes.Value{
		"name":  tftypes.NewValue(tftypes.String, "tfacc-0741a"),
		"force": tftypes.NewValue(tftypes.Bool, true),
	})
	stateRaw := hnObj(map[string]tftypes.Value{
		"name":         tftypes.NewValue(tftypes.String, "TFACC-0741A"),
		"current_name": tftypes.NewValue(tftypes.String, "TFACC-0741A"),
		"pending_name": tftypes.NewValue(tftypes.String, "TFACC-0741A"),
		"force":        tftypes.NewValue(tftypes.Bool, false),
	})
	got := hnModifyPlan(t, planRaw, stateRaw)
	if got.Name.ValueString() != "tfacc-0741a" {
		t.Errorf("plan with pending force change must keep config spelling: got %q want %q",
			got.Name.ValueString(), "tfacc-0741a")
	}
	if !got.Force.ValueBool() {
		t.Error("force hunk must be preserved in the plan")
	}
	if got.CurrentName.ValueString() != "" || got.PendingName.ValueString() != "" {
		t.Errorf("computed must not be folded while a real change is pending: got current=%q pending=%q",
			got.CurrentName.ValueString(), got.PendingName.ValueString())
	}
}

func TestHostnameModifyPlan_GenuineChangeUntouched(t *testing.T) {
	planRaw := hnObj(map[string]tftypes.Value{
		"name": tftypes.NewValue(tftypes.String, "NEW-NAME"),
	})
	stateRaw := hnObj(map[string]tftypes.Value{
		"name":         tftypes.NewValue(tftypes.String, "OLD-NAME"),
		"current_name": tftypes.NewValue(tftypes.String, "OLD-NAME"),
		"pending_name": tftypes.NewValue(tftypes.String, "OLD-NAME"),
	})
	got := hnModifyPlan(t, planRaw, stateRaw)
	if got.Name.ValueString() != "NEW-NAME" {
		t.Errorf("genuine rename must not fold: got %q want NEW-NAME", got.Name.ValueString())
	}
}

func TestHostnameModifyPlan_NullPlanOrStateSkipped(t *testing.T) {
	r := &windowsHostnameResource{}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	ctx := context.Background()
	empty := hnObj(map[string]tftypes.Value{
		"name": tftypes.NewValue(tftypes.String, "WEB-01"),
	})
	nullRaw := tftypes.NewValue(hnObjectType(), nil)
	for _, tc := range []struct {
		name  string
		plan  tftypes.Value
		state tftypes.Value
	}{
		{"null plan", nullRaw, empty},
		{"null state", empty, nullRaw},
	} {
		resp := &resource.ModifyPlanResponse{
			Plan: tfsdk.Plan{Schema: schemaDef, Raw: tc.plan.Copy()},
		}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			Plan:  tfsdk.Plan{Schema: schemaDef, Raw: tc.plan.Copy()},
			State: tfsdk.State{Schema: schemaDef, Raw: tc.state.Copy()},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("%s: ModifyPlan must be a no-op without diagnostics: %v", tc.name, resp.Diagnostics)
		}
	}
}

func TestHostnameImportThenPlan_CaseOnlyEmpty(t *testing.T) {
	// F02: ImportState seeds `name` from the live uppercase PendingName while
	// the configuration is lowercase. ModifyPlan must fold the case-only
	// difference so the post-import plan carries no `name` hunk (the `force`
	// hunk is the documented one-shot convergence, not a bug).
	const guid = "9a8b7c6d-1234-5678-abcd-ef0123456789"
	fake := &fakeHostnameClient{
		readOut: fakeHnState(guid, "TFACC-0741A", "TFACC-0741A", false),
	}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	importResp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: hnObj(nil)},
	}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: guid}, importResp)
	if importResp.Diagnostics.HasError() {
		t.Fatalf("ImportState unexpected diags: %v", importResp.Diagnostics)
	}
	var imported windowsHostnameModel
	if diags := importResp.State.Get(context.Background(), &imported); diags.HasError() {
		t.Fatalf("imported State.Get: %v", diags)
	}
	if imported.Name.ValueString() != "TFACC-0741A" {
		t.Fatalf("import must seed observed live name, got %q", imported.Name.ValueString())
	}
	if imported.MachineID.ValueString() != guid {
		t.Fatalf("import must preserve machine_id (EC-10), got %q", imported.MachineID.ValueString())
	}
	// Post-import plan: lowercase config against the uppercase imported state.
	planRaw := hnObj(map[string]tftypes.Value{
		"name": tftypes.NewValue(tftypes.String, "tfacc-0741a"),
	})
	got := hnModifyPlan(t, planRaw, importResp.State.Raw)
	if got.Name.ValueString() != "TFACC-0741A" {
		t.Errorf("post-import case-only plan must fold to imported state: got %q", got.Name.ValueString())
	}
	// The folded plan still Equals the lowercase configuration, so core
	// accepts it (no "Provider produced invalid plan").
	if !got.Name.Equal(hostnameNameValueOf("tfacc-0741a")) {
		t.Errorf("folded plan %q must Equal the lowercase configuration (case-insensitive)", got.Name.ValueString())
	}
	// Computed values are folded from the imported state as well, so the
	// post-import plan is fully empty (no computed-only unknowns).
	if got.PendingName.ValueString() != "TFACC-0741A" || got.CurrentName.ValueString() != "TFACC-0741A" {
		t.Errorf("fold must restore computed from imported state: got current=%q pending=%q",
			got.CurrentName.ValueString(), got.PendingName.ValueString())
	}
}

func TestModelFromHostnameState_KeepsConfigSpellingOnEqualFold(t *testing.T) {
	// F02 canonical spelling: when the prior (config) spelling and the live
	// state denote the same NetBIOS name modulo case, the state keeps the
	// config spelling — never the live uppercase spelling. This keeps Create
	// and Update coherent (both persist what the configuration asked for).
	live := fakeHnState("guid-1", "WIN-G6T8CUJDV62", "TFACC-0741A", true)
	prior := windowsHostnameModel{
		Name:  hostnameNameValueOf("tfacc-0741a"),
		Force: types.BoolValue(true),
	}
	m := modelFromHostnameState(live, prior)
	if m.Name.ValueString() != "tfacc-0741a" {
		t.Errorf("state name must keep config spelling on EqualFold: got %q want %q",
			m.Name.ValueString(), "tfacc-0741a")
	}
}

func TestHostnameModifyPlan_ExternalRenamePendingMismatchNotFolded(t *testing.T) {
	// Review Medium: case-only plan/state gap concurrent with an out-of-band
	// rename to a genuinely different live name (pending=OTHER) must NOT
	// fold. Refresh keeps state.name at the old spelling (modelFromHostnameState
	// preserves prior on EqualFold) so EqualFold(plan,state) stays true, but
	// live OTHER != desired. Folding would empty the plan and the corrective
	// Update would never run — the plan must stay intact (non-empty).
	planRaw := hnObj(map[string]tftypes.Value{
		"name": tftypes.NewValue(tftypes.String, "tfacc-0741a"),
	})
	stateRaw := hnObj(map[string]tftypes.Value{
		"name":         tftypes.NewValue(tftypes.String, "TFACC-0741A"),
		"current_name": tftypes.NewValue(tftypes.String, "TFACC-0741A"),
		"pending_name": tftypes.NewValue(tftypes.String, "OTHER-HOST"),
	})
	got := hnModifyPlan(t, planRaw, stateRaw)
	if got.Name.ValueString() != "tfacc-0741a" {
		t.Errorf("external rename must not fold: got name %q want config spelling %q",
			got.Name.ValueString(), "tfacc-0741a")
	}
	if got.PendingName.ValueString() == "OTHER-HOST" {
		t.Errorf("computed must not be restored from state when live pending != desired: got pending=%q",
			got.PendingName.ValueString())
	}
	if got.CurrentName.ValueString() == "TFACC-0741A" && got.PendingName.ValueString() == "OTHER-HOST" {
		t.Error("plan looks folded to state despite live pending mismatch; corrective Update would never run")
	}
}

func TestHostnameModifyPlan_ForceUnknownLeavesPlanIntact(t *testing.T) {
	// Low (no behavioral change): an unknown `force` in the plan must leave
	// the plan untouched, even when names differ only by case and live pending
	// matches the desired name. Documents the existing early-return guard.
	planRaw := hnObj(map[string]tftypes.Value{
		"name":  tftypes.NewValue(tftypes.String, "TFACC-0741A"),
		"force": tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
	})
	stateRaw := hnObj(map[string]tftypes.Value{
		"name":         tftypes.NewValue(tftypes.String, "tfacc-0741a"),
		"current_name": tftypes.NewValue(tftypes.String, "tfacc-0741a"),
		"pending_name": tftypes.NewValue(tftypes.String, "TFACC-0741A"),
		"force":        tftypes.NewValue(tftypes.Bool, false),
	})
	got := hnModifyPlan(t, planRaw, stateRaw)
	if got.Name.ValueString() != "TFACC-0741A" {
		t.Errorf("unknown force must keep config spelling: got %q want %q",
			got.Name.ValueString(), "TFACC-0741A")
	}
	if !got.Force.IsUnknown() {
		t.Error("unknown force must stay unknown in the plan")
	}
	if got.PendingName.ValueString() == "TFACC-0741A" && got.CurrentName.ValueString() == "tfacc-0741a" {
		t.Error("computed must not be folded while force is unknown")
	}
}

// -----------------------------------------------------------------------------
// Case-only out-of-band rename (#628, option (b): casing unmanaged, warned)
// -----------------------------------------------------------------------------

func TestHostnameCaseOnlyDrift_Issue628(t *testing.T) {
	cases := []struct {
		name        string
		prior, live string
		want        bool
	}{
		{"identical", "WEB01", "WEB01", false},
		{"external rename to lowercase warns", "WEB01", "web01", true},
		{"external rename to mixed case warns", "WEB01", "Web01", true},
		{"canonical uppercase read-back silent (F01)", "web01", "WEB01", false},
		{"mixed prior to canonical uppercase silent", "Web01", "WEB01", false},
		{"genuine rename is not case-only", "WEB01", "WEB02", false},
		{"empty prior unprovable", "", "web01", false},
		{"empty live unprovable", "WEB01", "", false},
		{"digits and hyphen only", "123-AB", "123-ab", true},
		{"all-digit canonical unchanged", "1234", "1234", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hostnameCaseOnlyDrift(tc.prior, tc.live); got != tc.want {
				t.Errorf("hostnameCaseOnlyDrift(%q, %q) = %v, want %v", tc.prior, tc.live, got, tc.want)
			}
		})
	}
}

func hnReadCaseDriftSetup(t *testing.T, priorName, liveCurrent, livePending string) (*resource.ReadResponse, windowsHostnameModel) {
	t.Helper()
	fake := &fakeHostnameClient{readOut: fakeHnState("guid-1", liveCurrent, livePending, false)}
	r := &windowsHostnameResource{hn: fake}
	schemaDef := windowsHostnameSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: hnObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, "guid-1"),
			"machine_id":   tftypes.NewValue(tftypes.String, "guid-1"),
			"name":         tftypes.NewValue(tftypes.String, priorName),
			"current_name": tftypes.NewValue(tftypes.String, priorName),
			"pending_name": tftypes.NewValue(tftypes.String, priorName),
		}),
	}
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", resp.Diagnostics)
	}
	var got windowsHostnameModel
	if d := resp.State.Get(context.Background(), &got); d.HasError() {
		t.Fatalf("decoded refreshed state: %v", d)
	}
	return resp, got
}

// TestHostnameRead_CaseOnlyRenameWarns_Issue628 (C1, option (b)): an
// out-of-band case-only rename (fake client returns the new spelling)
// surfaces a warning on refresh while state keeps the prior spelling and
// the live spelling is carried in pending_name.
func TestHostnameRead_CaseOnlyRenameWarns_Issue628(t *testing.T) {
	resp, got := hnReadCaseDriftSetup(t, "WEB01", "web01", "web01")
	found := false
	for _, d := range resp.Diagnostics.Warnings() {
		if strings.Contains(d.Summary(), "casing") {
			found = true
		}
	}
	if !found {
		t.Fatalf("#628: expected casing warning on case-only rename, got: %v", resp.Diagnostics)
	}
	if got.Name.ValueString() != "WEB01" {
		t.Errorf("accepted drift must keep prior state spelling, got name=%q", got.Name.ValueString())
	}
	if got.PendingName.ValueString() != "web01" {
		t.Errorf("live spelling must be carried in pending_name, got %q", got.PendingName.ValueString())
	}
}

// TestHostnameRead_CanonicalUppercaseNoWarning_Issue628 (C2): the normal
// F01 path — lowercase prior/config spelling, host merely reporting the
// canonical uppercase name — must not warn and must keep the prior
// spelling (empty-plan behaviour preserved by the ModifyPlan fold tests).
func TestHostnameRead_CanonicalUppercaseNoWarning_Issue628(t *testing.T) {
	resp, got := hnReadCaseDriftSetup(t, "web01", "WEB01", "WEB01")
	if len(resp.Diagnostics.Warnings()) != 0 {
		t.Fatalf("canonical uppercase read-back must not warn, got: %v", resp.Diagnostics.Warnings())
	}
	if got.Name.ValueString() != "web01" {
		t.Errorf("F01 prior spelling must be preserved, got name=%q", got.Name.ValueString())
	}
}
