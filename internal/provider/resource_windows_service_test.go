// Package provider — unit tests for windows_service helpers and validators.
//
// These tests do NOT drive the full TPF Create/Read/Update/Delete request
// lifecycle (that is covered by the acceptance-test skeleton in
// resource_windows_service_acc_test.go, which requires TF_ACC=1 and a real
// Windows host). Instead they exercise:
//
//   - Metadata + Schema shape / attribute presence
//   - builtinAccountRe (EC-11 guard)
//   - serviceAccountPasswordValidator via a real ValidateConfigRequest
//     built from a populated tfsdk.Config (EC-4 + EC-11)
//   - modelFromState projection (null-preserving Description, SS6 password)
//   - addServiceDiag for both *ServiceError and plain error paths
//   - Resource.Configure for nil ProviderData + wrong-type ProviderData
//   - ConfigValidators returns our cross-field validator
package provider

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// -----------------------------------------------------------------------------
// Metadata / Schema
// -----------------------------------------------------------------------------

func TestMetadata(t *testing.T) {
	r := &windowsServiceResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_service" {
		t.Errorf("TypeName = %q, want %q", resp.TypeName, "windows_service")
	}
}

func TestSchema_HasRequiredAttributes(t *testing.T) {
	s := windowsServiceSchemaDefinition(context.Background())
	wantAttrs := []string{
		"id", "name", "display_name", "description", "binary_path",
		"start_type", "status", "current_status", "service_account",
		"service_password", "service_password_wo", "service_password_wo_version", "dependencies",
		"timeouts",
	}
	for _, k := range wantAttrs {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	// Sensitive flag on service_password.
	pwAttr, ok := s.Attributes["service_password"].(interface{ IsSensitive() bool })
	if !ok {
		t.Fatalf("service_password attr does not implement IsSensitive()")
	}
	if !pwAttr.IsSensitive() {
		t.Error("service_password must be Sensitive")
	}
	// Tier 3: legacy service_password must carry a deprecation message.
	depAttr, ok := s.Attributes["service_password"].(interface{ GetDeprecationMessage() string })
	if !ok {
		t.Fatalf("service_password attr does not implement GetDeprecationMessage()")
	}
	if dep := depAttr.GetDeprecationMessage(); dep == "" || !strings.Contains(dep, "service_password_wo") {
		t.Errorf("service_password must be deprecated and point at service_password_wo, got: %q", dep)
	}
	// Tier 3: service_password_wo must be WriteOnly + Sensitive.
	woAttr, ok := s.Attributes["service_password_wo"].(interface {
		IsSensitive() bool
		IsWriteOnly() bool
	})
	if !ok {
		t.Fatalf("service_password_wo attr missing IsSensitive/IsWriteOnly")
	}
	if !woAttr.IsWriteOnly() {
		t.Error("service_password_wo must be WriteOnly (Tier 3 contract: no state persistence)")
	}
	if !woAttr.IsSensitive() {
		t.Error("service_password_wo must be Sensitive")
	}
}

func TestSchema_ResourceLevelCall(t *testing.T) {
	r := &windowsServiceResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if len(resp.Schema.Attributes) == 0 {
		t.Error("Schema() produced empty schema")
	}
}

// TestSchema_OptionalComputedPlanModifiers (issue #322): display_name is
// observed from Windows (its create-time default is the service name, which
// no static Default can express) and dependencies are observed from
// sc.exe, so both carry UseStateForUnknown. service_account defaults to
// LocalSystem on Create (winclient.ServiceInput), expressed as a static
// Default. status (issue #551) is Optional+Computed with
// UseStateForUnknown so the observed writeback never perpetually diffs
// for observe-only (unconfigured) users while still diffing against a
// configured desired state.
func TestSchema_OptionalComputedPlanModifiers(t *testing.T) {
	s := windowsServiceSchemaDefinition(context.Background())
	displayAttr, ok := s.Attributes["display_name"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("display_name: expected schema.StringAttribute, got %T", s.Attributes["display_name"])
	}
	if !displayAttr.Optional || !displayAttr.Computed {
		t.Error("display_name must be Optional+Computed")
	}
	if len(displayAttr.PlanModifiers) != 1 || !reflect.DeepEqual(displayAttr.PlanModifiers[0], stringplanmodifier.UseStateForUnknown()) {
		t.Errorf("display_name must carry exactly UseStateForUnknown, got %v", displayAttr.PlanModifiers)
	}
	accountAttr, ok := s.Attributes["service_account"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("service_account: expected schema.StringAttribute, got %T", s.Attributes["service_account"])
	}
	if !accountAttr.Optional || !accountAttr.Computed {
		t.Error("service_account must be Optional+Computed")
	}
	if !reflect.DeepEqual(accountAttr.Default, stringdefault.StaticString("LocalSystem")) {
		t.Errorf("service_account must default to LocalSystem, got %v", accountAttr.Default)
	}
	depsAttr, ok := s.Attributes["dependencies"].(schema.ListAttribute)
	if !ok {
		t.Fatalf("dependencies: expected schema.ListAttribute, got %T", s.Attributes["dependencies"])
	}
	if !depsAttr.Optional || !depsAttr.Computed {
		t.Error("dependencies must be Optional+Computed")
	}
	// F12: UseStateForUnknown only — plan-time TrimSpace rewriting is dead
	// (core rejects planned != configured for known values); padded entries
	// are rejected fail-closed by the dependencies element validator
	// (serviceDependencyNameValidator) instead, mirroring the F06/EC-14
	// binary_path precedent.
	if len(depsAttr.PlanModifiers) != 1 || !reflect.DeepEqual(depsAttr.PlanModifiers[0], listplanmodifier.UseStateForUnknown()) {
		t.Errorf("dependencies must carry exactly UseStateForUnknown, got %v", depsAttr.PlanModifiers)
	}
	if len(depsAttr.Validators) != 1 {
		t.Errorf("dependencies must carry exactly the fail-closed whitespace validator, got %v", depsAttr.Validators)
	}
	statusAttr, ok := s.Attributes["status"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("status: expected schema.StringAttribute, got %T", s.Attributes["status"])
	}
	if !statusAttr.Optional || !statusAttr.Computed {
		t.Error("status must be Optional+Computed (issue #551: observed writeback)")
	}
	if len(statusAttr.PlanModifiers) != 1 || !reflect.DeepEqual(statusAttr.PlanModifiers[0], stringplanmodifier.UseStateForUnknown()) {
		t.Errorf("status must carry exactly UseStateForUnknown (issue #551), got %v", statusAttr.PlanModifiers)
	}
	if len(statusAttr.Validators) != 1 {
		t.Errorf("status must keep exactly the OneOf validator, got %v", statusAttr.Validators)
	}
}

// -----------------------------------------------------------------------------
// builtinAccountRe (EC-11)
// -----------------------------------------------------------------------------

func TestBuiltinAccountRe(t *testing.T) {
	cases := map[string]bool{
		"LocalSystem":                  true,
		"localsystem":                  true, // case-insensitive
		"NT AUTHORITY\\SYSTEM":         true,
		"NT AUTHORITY\\NetworkService": true,
		"nt authority\\LocalService":   true,
		"DOMAIN\\svc-app":              false,
		".\\svcuser":                   false,
		"":                             false,
	}
	for in, want := range cases {
		if got := builtinAccountRe.MatchString(in); got != want {
			t.Errorf("builtinAccountRe(%q) = %v, want %v", in, got, want)
		}
	}
}

// -----------------------------------------------------------------------------
// serviceAccountPasswordValidator (EC-4 + EC-11)
// -----------------------------------------------------------------------------

// buildValidatorConfig materialises a tfsdk.Config for the resource schema
// with only the 3 attributes relevant to the cross-field validator populated;
// the rest are null to stay valid for the resource schema shape.
func buildValidatorConfig(t *testing.T, account, password *string) tfsdk.Config {
	t.Helper()
	s := windowsServiceSchemaDefinition(context.Background())

	val := func(p *string) tftypes.Value {
		if p == nil {
			return tftypes.NewValue(tftypes.String, nil)
		}
		return tftypes.NewValue(tftypes.String, *p)
	}

	obj := tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                          tftypes.String,
		"name":                        tftypes.String,
		"display_name":                tftypes.String,
		"description":                 tftypes.String,
		"binary_path":                 tftypes.String,
		"start_type":                  tftypes.String,
		"status":                      tftypes.String,
		"current_status":              tftypes.String,
		"service_account":             tftypes.String,
		"service_password":            tftypes.String,
		"service_password_wo":         tftypes.String,
		"service_password_wo_version": tftypes.Number,
		"dependencies":                tftypes.List{ElementType: tftypes.String},
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}, map[string]tftypes.Value{
		"id":                          tftypes.NewValue(tftypes.String, nil),
		"name":                        tftypes.NewValue(tftypes.String, "svc"),
		"display_name":                tftypes.NewValue(tftypes.String, nil),
		"description":                 tftypes.NewValue(tftypes.String, nil),
		"binary_path":                 tftypes.NewValue(tftypes.String, `C:\x.exe`),
		"start_type":                  tftypes.NewValue(tftypes.String, nil),
		"status":                      tftypes.NewValue(tftypes.String, nil),
		"current_status":              tftypes.NewValue(tftypes.String, nil),
		"service_account":             val(account),
		"service_password":            val(password),
		"service_password_wo":         tftypes.NewValue(tftypes.String, nil),
		"service_password_wo_version": tftypes.NewValue(tftypes.Number, nil),
		"dependencies":                tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil),
		"timeouts":                    svcNullTimeoutsValue(),
	})

	return tfsdk.Config{
		Raw:    obj,
		Schema: s,
	}
}

func TestValidator_DescriptionStrings(t *testing.T) {
	v := serviceAccountPasswordValidator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description is empty")
	}
	if v.MarkdownDescription(context.Background()) == "" {
		t.Error("MarkdownDescription is empty")
	}
}

func TestValidator_NoPassword_NoError(t *testing.T) {
	v := serviceAccountPasswordValidator{}
	cfg := buildValidatorConfig(t, nil, nil)
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("expected no error, got %v", resp.Diagnostics)
	}
}

func TestValidator_PasswordWithoutAccount_EC4(t *testing.T) {
	v := serviceAccountPasswordValidator{}
	pw := "secret"
	cfg := buildValidatorConfig(t, nil, &pw)
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected EC-4 error, got none")
	}
	if !strings.Contains(diagSummary(resp.Diagnostics), "EC-4") {
		t.Errorf("error should reference EC-4: %s", diagSummary(resp.Diagnostics))
	}
}

func TestValidator_PasswordWithBuiltinAccount_EC11(t *testing.T) {
	v := serviceAccountPasswordValidator{}
	pw := "secret"
	acct := "LocalSystem"
	cfg := buildValidatorConfig(t, &acct, &pw)
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected EC-11 error, got none")
	}
	if !strings.Contains(diagSummary(resp.Diagnostics), "EC-11") {
		t.Errorf("error should reference EC-11: %s", diagSummary(resp.Diagnostics))
	}
}

func TestValidator_PasswordWithDomainAccount_OK(t *testing.T) {
	v := serviceAccountPasswordValidator{}
	pw := "secret"
	acct := "DOMAIN\\svc-app"
	cfg := buildValidatorConfig(t, &acct, &pw)
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("expected no error for domain account, got %v", resp.Diagnostics)
	}
}

func diagSummary(d diag.Diagnostics) string {
	var b strings.Builder
	for _, x := range d {
		b.WriteString(x.Summary())
		b.WriteString(" / ")
		b.WriteString(x.Detail())
		b.WriteString("\n")
	}
	return b.String()
}

// -----------------------------------------------------------------------------
// modelFromState / addServiceDiag
// -----------------------------------------------------------------------------

func TestModelFromState_NullDescriptionPreserved(t *testing.T) {
	s := &winclient.ServiceState{
		Name: "svc", DisplayName: "Svc", BinaryPath: `C:\x.exe`,
		StartType: "Automatic", CurrentStatus: "Stopped",
		ServiceAccount: "LocalSystem", Description: "",
		Dependencies: []string{},
	}
	prior := windowsServiceModel{
		Description:     types.StringNull(),
		Status:          types.StringValue("Running"),
		ServicePassword: types.StringValue("keep-me"),
	}
	got := modelFromState(s, prior)
	if !got.Description.IsNull() {
		t.Errorf("Description should stay null when prior is null and observed is empty")
	}
	// Issue #551: status is written back from the observed state, not
	// echoed from prior — the prior desired Running must not mask the
	// observed Stopped, or out-of-band drift is invisible to plan.
	if got.Status.ValueString() != "Stopped" {
		t.Errorf("Status must be the observed state (issue #551), got %q", got.Status.ValueString())
	}
	if got.CurrentStatus.ValueString() != "Stopped" {
		t.Errorf("CurrentStatus must be the observed state, got %q", got.CurrentStatus.ValueString())
	}
	if got.ServicePassword.ValueString() != "keep-me" {
		t.Errorf("ServicePassword must be preserved from prior state (SS6), got %q",
			got.ServicePassword.ValueString())
	}
	if got.ID.ValueString() != "svc" {
		t.Error("ID must equal Name")
	}
}

func TestModelFromState_DescriptionSetWhenObserved(t *testing.T) {
	s := &winclient.ServiceState{Name: "svc", Description: "running", Dependencies: []string{"Tcpip", "Dnscache"}}
	prior := windowsServiceModel{Description: types.StringNull()}
	got := modelFromState(s, prior)
	if got.Description.ValueString() != "running" {
		t.Errorf("Description should be set when Windows returns one, got %q", got.Description.ValueString())
	}
	// Dependencies list length.
	if len(got.Dependencies.Elements()) != 2 {
		t.Errorf("expected 2 dependencies, got %d", len(got.Dependencies.Elements()))
	}
}

func TestAddServiceDiag_StructuredError(t *testing.T) {
	diags := &diag.Diagnostics{}
	se := winclient.NewServiceError(
		winclient.ServiceErrorPermission, "access denied",
		nil,
		map[string]string{"host": "WIN01", "service_password": "must-not-leak"},
	)
	addServiceDiag(diags, "Read failed", se)
	if !diags.HasError() {
		t.Fatal("expected error diag")
	}
	detail := (*diags)[0].Detail()
	if !strings.Contains(detail, "permission_denied") {
		t.Errorf("missing kind in detail: %s", detail)
	}
	if strings.Contains(detail, "must-not-leak") {
		t.Errorf("service_password leaked into detail: %s", detail)
	}
}

func TestAddServiceDiag_PlainError(t *testing.T) {
	diags := &diag.Diagnostics{}
	addServiceDiag(diags, "Generic failure", errors.New("boom"))
	if !diags.HasError() {
		t.Fatal("expected error diag")
	}
	if !strings.Contains((*diags)[0].Detail(), "boom") {
		t.Errorf("detail missing underlying text: %s", (*diags)[0].Detail())
	}
}

func TestAddServiceDiag_WithCause(t *testing.T) {
	diags := &diag.Diagnostics{}
	se := winclient.NewServiceError(
		winclient.ServiceErrorUnknown, "SSH transport error during \"read\"",
		errors.New("winclient: dial: connection refused"),
		map[string]string{"host": "WIN01"},
	)
	addServiceDiag(diags, "Read failed", se)
	if !diags.HasError() {
		t.Fatal("expected error diag")
	}
	detail := (*diags)[0].Detail()
	if !strings.Contains(detail, "winclient: dial") {
		t.Errorf("detail missing cause: %s", detail)
	}
}

// -----------------------------------------------------------------------------
// Resource.Configure
// -----------------------------------------------------------------------------

func TestConfigure_NilProviderData_NoOp(t *testing.T) {
	r := &windowsServiceResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should be a no-op, got %v", resp.Diagnostics)
	}
	if r.svc != nil {
		t.Error("svc should remain nil")
	}
}

func TestConfigure_WrongTypeProviderData(t *testing.T) {
	r := &windowsServiceResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong-type ProviderData should yield an error diagnostic")
	}
}

func TestConfigure_ValidClient(t *testing.T) {
	c, err := winclient.New(winclient.Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: winclient.BoolPtr(true)})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	r := &windowsServiceResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("unexpected diagnostics: %v", resp.Diagnostics)
	}
	if r.svc == nil {
		t.Error("Configure must populate svc")
	}
}

// -----------------------------------------------------------------------------
// ConfigValidators + ImportState
// -----------------------------------------------------------------------------

func TestConfigValidators(t *testing.T) {
	r := &windowsServiceResource{}
	vs := r.ConfigValidators(context.Background())
	// Tier 3: 2 validators are now expected.
	//   - serviceAccountPasswordValidator (EC-4 / EC-11)
	//   - resourcevalidator.Conflicting(service_password, service_password_wo)
	if len(vs) != 2 {
		t.Fatalf("expected 2 validators, got %d", len(vs))
	}
	// First validator must remain the serviceAccountPasswordValidator —
	// downstream tests assert on its diagnostics by type.
	if _, ok := vs[0].(serviceAccountPasswordValidator); !ok {
		t.Errorf("validator[0] type = %T, want serviceAccountPasswordValidator", vs[0])
	}
	// Second validator must mention both attributes in its description so
	// `terraform validate` produces an actionable error when both are set.
	desc := vs[1].Description(context.Background())
	if !strings.Contains(desc, "service_password") || !strings.Contains(desc, "service_password_wo") {
		t.Errorf("validator[1] description must reference both service_password and service_password_wo, got: %q", desc)
	}
}

func TestNewWindowsServiceResource_NotNil(t *testing.T) {
	if NewWindowsServiceResource() == nil {
		t.Fatal("constructor must not return nil")
	}
}

// -----------------------------------------------------------------------------
// Name regex from the spec (fast sanity check alongside TPF validator)
// -----------------------------------------------------------------------------

func TestNameRegex(t *testing.T) {
	re := regexp.MustCompile(`^[A-Za-z0-9_\-\.]{1,256}$`)
	ok := []string{"MyService", "my-svc", "my.svc", "a", "svc_01"}
	ko := []string{"", "a b", "slash/name", "percent%", strings.Repeat("a", 257)}
	for _, n := range ok {
		if !re.MatchString(n) {
			t.Errorf("expected %q to match", n)
		}
	}
	for _, n := range ko {
		if re.MatchString(n) {
			t.Errorf("expected %q NOT to match", n)
		}
	}
}

// Static assertion that windowsServiceModel has the expected tfsdk tags used
// by the TPF Get marshaller; this catches accidental tag renames.
func TestWindowsServiceModel_Shape(t *testing.T) {
	m := windowsServiceModel{
		Dependencies: types.ListNull(types.StringType),
	}
	// Quick smoke: just ensure attr.Value fields can be addressed.
	var _ attr.Value = m.ID
	var _ attr.Value = m.Name
}

// -----------------------------------------------------------------------------
// CRUD handler tests driven with a fake WindowsServiceClient
// -----------------------------------------------------------------------------

// fakeSvcClient is an in-memory WindowsServiceClient used to drive the CRUD
// handlers without touching SSH. Each method captures the last input and
// returns a preset response/error for assertion.
type fakeSvcClient struct {
	createIn  winclient.ServiceInput
	createOut *winclient.ServiceState
	createErr error
	readOut   *winclient.ServiceState
	readErr   error
	updateIn  winclient.ServiceInput
	updateOut *winclient.ServiceState
	updateErr error
	// updateCalls counts Update invocations (issue #624 fail-closed tests
	// assert the client is NEVER called on the rejected path, not merely
	// that no input was captured).
	updateCalls int
	deleteName  string
	deleteErr   error
	startCalls  int
	stopCalls   int
	pauseCalls  int
}

func (f *fakeSvcClient) Create(_ context.Context, in winclient.ServiceInput) (*winclient.ServiceState, error) {
	f.createIn = in
	return f.createOut, f.createErr
}
func (f *fakeSvcClient) Read(_ context.Context, _ string) (*winclient.ServiceState, error) {
	return f.readOut, f.readErr
}
func (f *fakeSvcClient) Update(_ context.Context, _ string, in winclient.ServiceInput) (*winclient.ServiceState, error) {
	f.updateCalls++
	f.updateIn = in
	return f.updateOut, f.updateErr
}
func (f *fakeSvcClient) Delete(_ context.Context, name string) error {
	f.deleteName = name
	return f.deleteErr
}
func (f *fakeSvcClient) StartService(_ context.Context, _ string) error { f.startCalls++; return nil }
func (f *fakeSvcClient) StopService(_ context.Context, _ string) error  { f.stopCalls++; return nil }
func (f *fakeSvcClient) PauseService(_ context.Context, _ string) error { f.pauseCalls++; return nil }

// objectType mirrors the resource schema as a tftypes.Object shape.
func serviceObjectType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                          tftypes.String,
		"name":                        tftypes.String,
		"display_name":                tftypes.String,
		"description":                 tftypes.String,
		"binary_path":                 tftypes.String,
		"start_type":                  tftypes.String,
		"status":                      tftypes.String,
		"current_status":              tftypes.String,
		"service_account":             tftypes.String,
		"service_password":            tftypes.String,
		"service_password_wo":         tftypes.String,
		"service_password_wo_version": tftypes.Number,
		"dependencies":                tftypes.List{ElementType: tftypes.String},
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

// svcNullTimeoutsValue is the zero (absent) value for the `timeouts {}`
// nested attribute, matching the shape declared in serviceObjectType.
func svcNullTimeoutsValue() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

// svcObj builds a tftypes.Value for the service model, with nil entries
// represented as null.
func svcObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := map[string]tftypes.Value{
		"id":                          tftypes.NewValue(tftypes.String, nil),
		"name":                        tftypes.NewValue(tftypes.String, nil),
		"display_name":                tftypes.NewValue(tftypes.String, nil),
		"description":                 tftypes.NewValue(tftypes.String, nil),
		"binary_path":                 tftypes.NewValue(tftypes.String, nil),
		"start_type":                  tftypes.NewValue(tftypes.String, nil),
		"status":                      tftypes.NewValue(tftypes.String, nil),
		"current_status":              tftypes.NewValue(tftypes.String, nil),
		"service_account":             tftypes.NewValue(tftypes.String, nil),
		"service_password":            tftypes.NewValue(tftypes.String, nil),
		"service_password_wo":         tftypes.NewValue(tftypes.String, nil),
		"service_password_wo_version": tftypes.NewValue(tftypes.Number, nil),
		"dependencies":                tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil),
		"timeouts":                    svcNullTimeoutsValue(),
	}
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(serviceObjectType(), base)
}

// stateOK is a preset observed state shared by several tests.
func stateOK() *winclient.ServiceState {
	return &winclient.ServiceState{
		Name: "svc", DisplayName: "Svc", Description: "",
		BinaryPath: `C:\svc.exe`, StartType: "Automatic", CurrentStatus: "Stopped",
		ServiceAccount: "LocalSystem", Dependencies: []string{},
	}
}

// TestCreate_Handler_HappyPath drives windowsServiceResource.Create through
// the TPF request flow and asserts that the fake client received the expected
// input and that state is populated.
func TestCreate_Handler_HappyPath(t *testing.T) {
	fake := &fakeSvcClient{createOut: stateOK()}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path": tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"start_type":  tftypes.NewValue(tftypes.String, "Automatic"),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: svcObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if fake.createIn.Name != "svc" || fake.createIn.BinaryPath != `C:\svc.exe` {
		t.Errorf("input mismatch: %+v", fake.createIn)
	}
}

func TestCreate_Handler_ClientError(t *testing.T) {
	fake := &fakeSvcClient{createErr: winclient.NewServiceError(
		winclient.ServiceErrorAlreadyExists, "service 'svc' exists", nil, nil)}
	r := &windowsServiceResource{svc: fake}
	schemaDef := windowsServiceSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path": tftypes.NewValue(tftypes.String, `C:\x.exe`),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: svcObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from already_exists")
	}
}

// TestCreate_PartialStatusFailure_NullsStatus: winclient returns (state,
// err) only when the post-create status reconcile fails (issue #341). The
// unapplied desired status must not be recorded: a recorded Running with a
// really-Stopped service would make the next plan report No changes and
// silently drop the retry. Nulling it preserves the config-vs-state diff.
func TestCreate_PartialStatusFailure_NullsStatus(t *testing.T) {
	fake := &fakeSvcClient{
		createOut: stateOK(),
		createErr: winclient.NewServiceError(
			winclient.ServiceErrorUnknown, "Start-Service failed", nil, nil),
	}
	r := &windowsServiceResource{svc: fake}
	schemaDef := windowsServiceSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path": tftypes.NewValue(tftypes.String, `C:\x.exe`),
			"status":      tftypes.NewValue(tftypes.String, "Running"),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: svcObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from failed reconcile")
	}
	var m windowsServiceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !m.Status.IsNull() {
		t.Errorf("partial-failure state must null status (retry diff), got %q", m.Status.ValueString())
	}
	if m.CurrentStatus.ValueString() != "Stopped" {
		t.Errorf("partial-failure state must keep observed current_status, got %q", m.CurrentStatus.ValueString())
	}
}

// TestCreate_ForwardsWOPassword (issue #194): Create with
// service_password_wo + service_password_wo_version forwards the configured
// secret to Windows and preserves the version in state (the secret itself
// is never persisted).
func TestCreate_ForwardsWOPassword(t *testing.T) {
	fake := &fakeSvcClient{createOut: stateOK()}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	wo := "initial-secret"
	ver := int64(1)
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"service_account":             tftypes.NewValue(tftypes.String, `DOMAIN\svc-app`),
			"service_password_wo_version": tftypes.NewValue(tftypes.Number, 1),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: svcObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{
		Plan:   plan,
		Config: svcUpdateConfig(schemaDef, &wo, &ver),
	}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if fake.createIn.ServicePassword != "initial-secret" {
		t.Errorf("Create must forward the configured secret, got %q", fake.createIn.ServicePassword)
	}
	var m windowsServiceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ServicePasswordWOVersion.ValueInt64() != 1 {
		t.Errorf("state must preserve the version, got %v", m.ServicePasswordWOVersion)
	}
	if !m.ServicePasswordWO.IsNull() {
		t.Error("ServicePasswordWO must stay null in state (WriteOnly, never persisted)")
	}
}

// TestCreate_VersionWithoutSecret_FailsClosed (issue #194): Create with
// service_password_wo_version set but no password supplied fails before
// calling Windows instead of creating the service with a blank credential.
func TestCreate_VersionWithoutSecret_FailsClosed(t *testing.T) {
	fake := &fakeSvcClient{createOut: stateOK()}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	ver := int64(1)
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"service_account":             tftypes.NewValue(tftypes.String, `DOMAIN\svc-app`),
			"service_password_wo_version": tftypes.NewValue(tftypes.Number, 1),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: svcObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{
		Plan:   plan,
		Config: svcUpdateConfig(schemaDef, nil, &ver),
	}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected fail-closed error when the version is set but no secret was supplied")
	}
	if !strings.Contains(diagSummary(resp.Diagnostics), "service_password_wo_version") {
		t.Errorf("error should reference service_password_wo_version: %s", diagSummary(resp.Diagnostics))
	}
	if fake.createIn.Name != "" {
		t.Error("Create must not reach Windows when the secret is missing (fail closed)")
	}
}

// TestCreate_VersionWithoutSecret_BuiltinAccountSkipsGuard (issue #194):
// with a built-in or empty service_account the Create fail-closed guard
// stays out of the way so the EC-4/EC-11 ConfigValidator remains the
// single diagnostic source for those cases.
func TestCreate_VersionWithoutSecret_BuiltinAccountSkipsGuard(t *testing.T) {
	for _, account := range []string{"LocalSystem", ""} {
		fake := &fakeSvcClient{createOut: stateOK()}
		r := &windowsServiceResource{svc: fake}

		schemaDef := windowsServiceSchemaDefinition(context.Background())
		ver := int64(1)
		plan := tfsdk.Plan{
			Schema: schemaDef,
			Raw: svcObj(map[string]tftypes.Value{
				"name":                        tftypes.NewValue(tftypes.String, "svc"),
				"binary_path":                 tftypes.NewValue(tftypes.String, `C:\svc.exe`),
				"service_account":             tftypes.NewValue(tftypes.String, account),
				"service_password_wo_version": tftypes.NewValue(tftypes.Number, 1),
			}),
		}
		resp := &resource.CreateResponse{
			State: tfsdk.State{Schema: schemaDef, Raw: svcObj(nil)},
		}
		r.Create(context.Background(), resource.CreateRequest{
			Plan:   plan,
			Config: svcUpdateConfig(schemaDef, nil, &ver),
		}, resp)

		// The guard must not fire on service_password_wo_version here;
		// any credential/account complaint comes from EC-4/EC-11 at plan
		// time, not from Create.
		for _, d := range resp.Diagnostics {
			if d.Severity() == diag.SeverityError && strings.Contains(d.Summary(), "service_password_wo_version") {
				t.Errorf("account %q: Create guard must defer to EC-4/EC-11, got: %s", account, d.Summary())
			}
		}
		if fake.createIn.Name == "" {
			t.Errorf("account %q: Create must proceed past the guard (EC-4/EC-11 owns the diagnostic)", account)
		}
	}
}

func TestRead_Handler_HappyPath(t *testing.T) {
	fake := &fakeSvcClient{readOut: stateOK()}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":               tftypes.NewValue(tftypes.String, "svc"),
			"name":             tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":      tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"service_password": tftypes.NewValue(tftypes.String, "keep-me"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: priorState}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
}

func TestRead_Handler_NotFound_RemovesResource(t *testing.T) {
	// client returns (nil, nil) → handler must call RemoveResource.
	fake := &fakeSvcClient{readOut: nil, readErr: nil}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":   tftypes.NewValue(tftypes.String, "svc"),
			"name": tftypes.NewValue(tftypes.String, "svc"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: priorState}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	// After RemoveResource, State.Raw should be null.
	if !resp.State.Raw.IsNull() {
		t.Errorf("EC-2: expected state removed, got %v", resp.State.Raw)
	}
}

func TestRead_Handler_ClientError(t *testing.T) {
	fake := &fakeSvcClient{readErr: winclient.NewServiceError(
		winclient.ServiceErrorPermission, "denied", nil, nil)}
	r := &windowsServiceResource{svc: fake}
	schemaDef := windowsServiceSchemaDefinition(context.Background())
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":   tftypes.NewValue(tftypes.String, "svc"),
			"name": tftypes.NewValue(tftypes.String, "svc"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: priorState}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected permission_denied diag")
	}
}

// TestRead_Handler_ErrorPreservesState_Issue626: a non-not-found Read error
// must surface a diagnostic and leave prior state untouched (no
// RemoveResource), unlike the EC-2 genuine-absence case above.
func TestRead_Handler_ErrorPreservesState_Issue626(t *testing.T) {
	fake := &fakeSvcClient{readErr: winclient.NewServiceError(
		winclient.ServiceErrorUnknown, "RPC server unavailable", nil, nil)}
	r := &windowsServiceResource{svc: fake}
	schemaDef := windowsServiceSchemaDefinition(context.Background())
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":   tftypes.NewValue(tftypes.String, "svc"),
			"name": tftypes.NewValue(tftypes.String, "svc"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: priorState}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag on read failure")
	}
	if resp.State.Raw.IsNull() {
		t.Fatal("#626: read error must preserve prior state, got removed (null) state")
	}
	var got windowsServiceModel
	if d := resp.State.Get(context.Background(), &got); d.HasError() {
		t.Fatalf("preserved state must decode: %v", d)
	}
	if got.ID.ValueString() != "svc" || got.Name.ValueString() != "svc" {
		t.Errorf("preserved state identity = %q/%q, want svc/svc", got.ID.ValueString(), got.Name.ValueString())
	}
}

func TestUpdate_Handler_HappyPath(t *testing.T) {
	fake := &fakeSvcClient{updateOut: stateOK()}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":  tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"display_name": tftypes.NewValue(tftypes.String, "New Display"),
			"start_type":   tftypes.NewValue(tftypes.String, "Manual"),
		}),
	}
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":          tftypes.NewValue(tftypes.String, "svc"),
			"name":        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path": tftypes.NewValue(tftypes.String, `C:\svc.exe`),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Update(context.Background(),
		resource.UpdateRequest{Plan: plan, State: priorState},
		resp,
	)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if fake.updateIn.DisplayName != "New Display" || fake.updateIn.StartType != "Manual" {
		t.Errorf("update input mismatch: %+v", fake.updateIn)
	}
}

// TestUpdate_PartialStatusFailure_PreservesPriorStatus: winclient returns
// (state, err) only when the status reconcile fails after the other
// attributes were applied (issue #341). Recording the plan's status would
// pretend the failed Start/Stop/Pause succeeded: the next plan would
// report No changes against a really-unchanged service and silently drop
// the retry. The prior desired status is kept so the retry still diffs
// (mirrors the credential-marker rule in the same error path).
func TestUpdate_PartialStatusFailure_PreservesPriorStatus(t *testing.T) {
	fake := &fakeSvcClient{
		updateOut: stateOK(),
		updateErr: winclient.NewServiceError(
			winclient.ServiceErrorUnknown, "Start-Service failed", nil, nil),
	}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":  tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"display_name": tftypes.NewValue(tftypes.String, "New Display"),
			"status":       tftypes.NewValue(tftypes.String, "Running"),
		}),
	}
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, "svc"),
			"name":         tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":  tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"display_name": tftypes.NewValue(tftypes.String, "Svc"),
			"status":       tftypes.NewValue(tftypes.String, "Stopped"),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Update(context.Background(),
		resource.UpdateRequest{Plan: plan, State: priorState},
		resp,
	)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from failed reconcile")
	}
	var m windowsServiceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.Status.ValueString() != "Stopped" {
		t.Errorf("partial-failure state must keep prior status (retry diff), got %q", m.Status.ValueString())
	}
	if m.DisplayName.ValueString() != "Svc" {
		t.Errorf("partial-failure state must carry the observed display_name, got %q", m.DisplayName.ValueString())
	}
}

func TestDelete_Handler_HappyPath(t *testing.T) {
	fake := &fakeSvcClient{}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":   tftypes.NewValue(tftypes.String, "svc"),
			"name": tftypes.NewValue(tftypes.String, "svc"),
		}),
	}
	resp := &resource.DeleteResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Delete(context.Background(), resource.DeleteRequest{State: priorState}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if fake.deleteName != "svc" {
		t.Errorf("Delete called with %q, want svc", fake.deleteName)
	}
}

func TestDelete_Handler_ClientError(t *testing.T) {
	fake := &fakeSvcClient{deleteErr: winclient.NewServiceError(
		winclient.ServiceErrorTimeout, "did not stop in time", nil, nil)}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":   tftypes.NewValue(tftypes.String, "svc"),
			"name": tftypes.NewValue(tftypes.String, "svc"),
		}),
	}
	resp := &resource.DeleteResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Delete(context.Background(), resource.DeleteRequest{State: priorState}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected timeout error diag")
	}
}

// TestImportState covers the ImportState handler: id + name must be set.
func TestImportState_Handler(t *testing.T) {
	r := &windowsServiceResource{}
	schemaDef := windowsServiceSchemaDefinition(context.Background())
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: svcObj(nil)},
	}
	r.ImportState(context.Background(),
		resource.ImportStateRequest{ID: "svc"}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	// Verify both id and name are set in the resulting state.
	var m windowsServiceModel
	d := resp.State.Get(context.Background(), &m)
	if d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ID.ValueString() != "svc" || m.Name.ValueString() != "svc" {
		t.Errorf("import state = id=%q name=%q", m.ID.ValueString(), m.Name.ValueString())
	}
}

// -----------------------------------------------------------------------------
// Timeouts (issue #109): a stalled remote command must surface a bounded
// diagnostic instead of blocking Terraform indefinitely.
// -----------------------------------------------------------------------------

func TestSchema_HasTimeoutsBlock(t *testing.T) {
	s := windowsServiceSchemaDefinition(context.Background())
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Fatal("schema missing timeouts block (issue #109: CRUD must be time-bounded)")
	}
}

func TestModelFromState_PreservesTimeouts(t *testing.T) {
	s := &winclient.ServiceState{Name: "svc", Dependencies: []string{}}
	prior := windowsServiceModel{
		Timeouts: mustTimeoutsValue(t, map[string]string{"create": "5m"}),
	}
	got := modelFromState(s, prior)
	createTimeout, diags := got.Timeouts.Create(context.Background(), serviceDefaultTimeout)
	if diags.HasError() {
		t.Fatalf("Timeouts.Create: %v", diags)
	}
	if createTimeout != 5*time.Minute {
		t.Errorf("Timeouts not preserved through modelFromState: create = %v, want 5m", createTimeout)
	}
}

// hangSvcClient simulates the stalled transport from issue #109: Create blocks
// until the passed context is done, then returns the context error — mirroring
// a PowerShell/SSH session that never answers.
type hangSvcClient struct {
	fakeSvcClient
}

func (f *hangSvcClient) Create(ctx context.Context, in winclient.ServiceInput) (*winclient.ServiceState, error) {
	f.createIn = in
	<-ctx.Done()
	return nil, ctx.Err()
}

// mustTimeoutsValue builds a timeouts.Value carrying the given per-operation
// durations by decoding through the resource schema, the same path the
// framework takes for real plans.
func mustTimeoutsValue(t *testing.T, durations map[string]string) timeouts.Value {
	t.Helper()
	ctx := context.Background()
	vals := map[string]tftypes.Value{
		"create": tftypes.NewValue(tftypes.String, nil),
		"read":   tftypes.NewValue(tftypes.String, nil),
		"update": tftypes.NewValue(tftypes.String, nil),
		"delete": tftypes.NewValue(tftypes.String, nil),
	}
	for op, d := range durations {
		vals[op] = tftypes.NewValue(tftypes.String, d)
	}
	raw := tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, vals)
	schemaDef := windowsServiceSchemaDefinition(ctx)
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path": tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"timeouts":    raw,
		}),
	}
	var m windowsServiceModel
	if diags := plan.Get(ctx, &m); diags.HasError() {
		t.Fatalf("plan.Get timeouts: %v", diags)
	}
	return m.Timeouts
}

func TestCreate_Handler_StalledTransportIsBounded(t *testing.T) {
	fake := &hangSvcClient{}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path": tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"timeouts": tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
				"create": tftypes.String,
				"read":   tftypes.String,
				"update": tftypes.String,
				"delete": tftypes.String,
			}}, map[string]tftypes.Value{
				"create": tftypes.NewValue(tftypes.String, "200ms"),
				"read":   tftypes.NewValue(tftypes.String, nil),
				"update": tftypes.NewValue(tftypes.String, nil),
				"delete": tftypes.NewValue(tftypes.String, nil),
			}),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: svcObj(nil)},
	}

	start := time.Now()
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	elapsed := time.Since(start)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag when the transport stalls past the create timeout")
	}
	if elapsed > 30*time.Second {
		t.Errorf("Create blocked for %v with a 200ms timeout; the stalled-transport hang from issue #109 is back", elapsed)
	}
}

// -----------------------------------------------------------------------------
// service_password_wo_version rotation (issue #194)
// -----------------------------------------------------------------------------

func TestSchema_ServicePasswordWOVersion(t *testing.T) {
	s := windowsServiceSchemaDefinition(context.Background())
	a, ok := s.Attributes["service_password_wo_version"]
	if !ok {
		t.Fatal("schema missing service_password_wo_version (issue #194)")
	}
	v, ok := a.(schema.Int64Attribute)
	if !ok {
		t.Fatalf("service_password_wo_version must be an Int64Attribute (local_user precedent), got %T", a)
	}
	if !v.Optional {
		t.Error("service_password_wo_version must be Optional")
	}
	if v.Computed {
		t.Error("service_password_wo_version must not be Computed")
	}
	if len(v.Validators) != 1 {
		t.Fatalf("service_password_wo_version must carry exactly one validator (AtLeast(1)), got %d", len(v.Validators))
	}
	if d := v.MarkdownDescription; !strings.Contains(d, "service_password_wo") || !strings.Contains(d, "version") {
		t.Errorf("service_password_wo_version description must explain version-driven rotation, got: %q", d)
	}
}

func TestSchema_ServicePasswordWO_AlsoRequiresVersion(t *testing.T) {
	s := windowsServiceSchemaDefinition(context.Background())
	a, ok := s.Attributes["service_password_wo"]
	if !ok {
		t.Fatal("schema missing service_password_wo")
	}
	wo, ok := a.(schema.StringAttribute)
	if !ok {
		t.Fatalf("service_password_wo must be a StringAttribute, got %T", a)
	}
	found := false
	for _, v := range wo.Validators {
		if strings.Contains(v.Description(context.Background()), "service_password_wo_version") {
			found = true
		}
	}
	if !found {
		t.Error("service_password_wo must AlsoRequires service_password_wo_version (windows_file content_wo precedent)")
	}
	if strings.Contains(wo.MarkdownDescription, "no separate version counter") {
		t.Error("service_password_wo description must not claim no version counter is required (issue #194)")
	}
}

func TestModelFromState_PreservesWOVersion(t *testing.T) {
	s := &winclient.ServiceState{Name: "svc", Dependencies: []string{}}
	prior := windowsServiceModel{
		ServicePasswordWOVersion: types.Int64Value(2),
		ServicePasswordWO:        types.StringNull(),
	}
	got := modelFromState(s, prior)
	if got.ServicePasswordWOVersion.ValueInt64() != 2 {
		t.Errorf("ServicePasswordWOVersion must be preserved from prior state, got %v", got.ServicePasswordWOVersion)
	}
	if !got.ServicePasswordWO.IsNull() {
		t.Error("ServicePasswordWO must stay null in state (WriteOnly, never persisted)")
	}
}

func TestServicePasswordVersionChanged(t *testing.T) {
	v := func(n *int64) types.Int64 {
		if n == nil {
			return types.Int64Null()
		}
		return types.Int64Value(*n)
	}
	one, two := int64(1), int64(2)
	cases := []struct {
		name  string
		plan  types.Int64
		prior types.Int64
		want  bool
	}{
		{"equal is no change", v(&one), v(&one), false},
		{"bump is a change", v(&two), v(&one), true},
		{"null to value is a change", v(&one), v(nil), true},
		{"value to null (removal) is not a rotation", v(nil), v(&one), false},
		{"null to null is no change", v(nil), v(nil), false},
		{"unknown plan is no change", types.Int64Unknown(), v(&one), false},
		{"unknown prior is no change", v(&two), types.Int64Unknown(), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			plan := windowsServiceModel{ServicePasswordWOVersion: c.plan}
			prior := windowsServiceModel{ServicePasswordWOVersion: c.prior}
			if got := servicePasswordVersionChanged(plan, prior); got != c.want {
				t.Errorf("servicePasswordVersionChanged = %v, want %v", got, c.want)
			}
		})
	}
}

// svcUpdateConfig builds a tfsdk.Config carrying the WriteOnly secret, as the
// framework would at apply time (the plan value is null at apply).
func svcUpdateConfig(schemaDef schema.Schema, wo *string, version *int64) tfsdk.Config {
	woVal := tftypes.NewValue(tftypes.String, nil)
	if wo != nil {
		woVal = tftypes.NewValue(tftypes.String, *wo)
	}
	verVal := tftypes.NewValue(tftypes.Number, nil)
	if version != nil {
		verVal = tftypes.NewValue(tftypes.Number, *version)
	}
	return tfsdk.Config{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"service_password_wo":         woVal,
			"service_password_wo_version": verVal,
		}),
	}
}

func TestUpdate_VersionBump_ForwardsWOPassword(t *testing.T) {
	fake := &fakeSvcClient{updateOut: stateOK()}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	wo := "rotated-secret"
	ver := int64(2)
	// service_account is set in both plan and prior (unchanged rotation):
	// since review LOW-3 a sent password with no account anywhere fails
	// closed instead of silently no-oping, so the synthetic plan must
	// name the account being rotated.
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"service_account":             tftypes.NewValue(tftypes.String, `DOMAIN\svc-app`),
			"service_password_wo_version": tftypes.NewValue(tftypes.Number, 2),
		}),
	}
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":                          tftypes.NewValue(tftypes.String, "svc"),
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"service_account":             tftypes.NewValue(tftypes.String, `DOMAIN\svc-app`),
			"service_password_wo_version": tftypes.NewValue(tftypes.Number, 1),
		}),
	}
	req := resource.UpdateRequest{
		Plan:   plan,
		State:  priorState,
		Config: svcUpdateConfig(schemaDef, &wo, &ver),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if fake.updateIn.ServicePassword != "rotated-secret" {
		t.Errorf("version bump must forward the configured secret, got %q", fake.updateIn.ServicePassword)
	}
	var m windowsServiceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ServicePasswordWOVersion.ValueInt64() != 2 {
		t.Errorf("state must preserve the bumped version, got %v", m.ServicePasswordWOVersion)
	}
	if !m.ServicePasswordWO.IsNull() {
		t.Error("ServicePasswordWO must stay null in state (WriteOnly, never persisted)")
	}
}

func TestUpdate_NoVersionBump_DoesNotResendPassword(t *testing.T) {
	fake := &fakeSvcClient{updateOut: stateOK()}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	// The secret was changed in configuration but the version was not
	// bumped: rotation is a no-op (issue #194).
	wo := "changed-without-bump"
	ver := int64(1)
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"service_password_wo_version": tftypes.NewValue(tftypes.Number, 1),
		}),
	}
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":                          tftypes.NewValue(tftypes.String, "svc"),
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"service_password_wo_version": tftypes.NewValue(tftypes.Number, 1),
		}),
	}
	req := resource.UpdateRequest{
		Plan:   plan,
		State:  priorState,
		Config: svcUpdateConfig(schemaDef, &wo, &ver),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	// Empty means "no password change" in the winclient Update script.
	if fake.updateIn.ServicePassword != "" {
		t.Errorf("without a version bump the stored credential must be left untouched, got %q", fake.updateIn.ServicePassword)
	}
}

func TestUpdate_VersionBump_WithoutSecret_FailsClosed(t *testing.T) {
	fake := &fakeSvcClient{updateOut: stateOK()}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"service_password_wo_version": tftypes.NewValue(tftypes.Number, 2),
		}),
	}
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":                          tftypes.NewValue(tftypes.String, "svc"),
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"service_password_wo_version": tftypes.NewValue(tftypes.Number, 1),
		}),
	}
	ver := int64(2)
	req := resource.UpdateRequest{
		Plan:   plan,
		State:  priorState,
		Config: svcUpdateConfig(schemaDef, nil, &ver),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Update(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected fail-closed error when the version bumped but no secret was supplied")
	}
	if !strings.Contains(diagSummary(resp.Diagnostics), "service_password_wo_version") {
		t.Errorf("error should reference service_password_wo_version: %s", diagSummary(resp.Diagnostics))
	}
	if fake.updateIn.Name != "" {
		t.Error("Update must not reach Windows when the rotation secret is missing (fail closed)")
	}
}

func TestUpdate_LegacyPasswordChange_ForwardsPassword(t *testing.T) {
	fake := &fakeSvcClient{updateOut: stateOK()}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	// service_account set in plan and prior (unchanged account, legacy
	// rotation): see TestUpdate_VersionBump_ForwardsWOPassword re LOW-3.
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":             tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":      tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"service_account":  tftypes.NewValue(tftypes.String, `DOMAIN\svc-app`),
			"service_password": tftypes.NewValue(tftypes.String, "new-secret"),
		}),
	}
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":               tftypes.NewValue(tftypes.String, "svc"),
			"name":             tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":      tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"service_account":  tftypes.NewValue(tftypes.String, `DOMAIN\svc-app`),
			"service_password": tftypes.NewValue(tftypes.String, "old-secret"),
		}),
	}
	req := resource.UpdateRequest{Plan: plan, State: priorState}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if fake.updateIn.ServicePassword != "new-secret" {
		t.Errorf("legacy service_password change must be forwarded, got %q", fake.updateIn.ServicePassword)
	}
}

// -----------------------------------------------------------------------------
// Partial state on reconcile failure (issue #341): when winclient returns
// (state, err), the handler must persist the observed state before adding
// the error diagnostic (tainted on create; saved partial state on update).
// A nil state (e.g. already_exists pre-check) stays error-only.
// -----------------------------------------------------------------------------

func TestCreate_PartialStateOnReconcileFailure(t *testing.T) {
	fake := &fakeSvcClient{
		createOut: stateOK(),
		createErr: winclient.NewServiceError(
			winclient.ServiceErrorUnknown, "reconcile failed", nil, nil),
	}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"service_password_wo_version": tftypes.NewValue(tftypes.Number, 2),
			"timeouts": tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
				"create": tftypes.String,
				"read":   tftypes.String,
				"update": tftypes.String,
				"delete": tftypes.String,
			}}, map[string]tftypes.Value{
				"create": tftypes.NewValue(tftypes.String, "5m"),
				"read":   tftypes.NewValue(tftypes.String, nil),
				"update": tftypes.NewValue(tftypes.String, nil),
				"delete": tftypes.NewValue(tftypes.String, nil),
			}),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: svcObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from reconcile failure")
	}
	var m windowsServiceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ID.ValueString() != "svc" {
		t.Errorf("partial state must be persisted (tainted), got id=%q", m.ID.ValueString())
	}
	if !m.ServicePasswordWO.IsNull() {
		t.Error("ServicePasswordWO must stay null in partial state (WriteOnly, never persisted)")
	}
	if m.ServicePasswordWOVersion.ValueInt64() != 2 {
		t.Errorf("partial state must preserve the version, got %v", m.ServicePasswordWOVersion)
	}
	createTimeout, diags := m.Timeouts.Create(context.Background(), serviceDefaultTimeout)
	if diags.HasError() {
		t.Fatalf("Timeouts.Create: %v", diags)
	}
	if createTimeout != 5*time.Minute {
		t.Errorf("partial state must preserve timeouts: create = %v, want 5m", createTimeout)
	}
}

func TestCreate_NilStateOnError_StaysStateless(t *testing.T) {
	fake := &fakeSvcClient{createErr: winclient.NewServiceError(
		winclient.ServiceErrorAlreadyExists, "service 'svc' exists", nil, nil)}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path": tftypes.NewValue(tftypes.String, `C:\x.exe`),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: svcObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from already_exists")
	}
	var m windowsServiceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !m.ID.IsNull() {
		t.Errorf("nil-state error must stay stateless, got id=%q", m.ID.ValueString())
	}
}

func TestUpdate_PartialStateOnReconcileFailure(t *testing.T) {
	fake := &fakeSvcClient{
		updateOut: stateOK(),
		updateErr: winclient.NewServiceError(
			winclient.ServiceErrorUnknown, "reconcile failed", nil, nil),
	}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	wo := "rotated-secret"
	ver := int64(2)
	// service_account set in plan and prior: a sent password with no
	// account anywhere fails closed since review LOW-3, which would
	// pre-empt the partial-state path this test exercises.
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"service_account":             tftypes.NewValue(tftypes.String, `DOMAIN\svc-app`),
			"service_password":            tftypes.NewValue(tftypes.String, "new-secret"),
			"service_password_wo_version": tftypes.NewValue(tftypes.Number, 2),
			"timeouts": tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
				"create": tftypes.String,
				"read":   tftypes.String,
				"update": tftypes.String,
				"delete": tftypes.String,
			}}, map[string]tftypes.Value{
				"create": tftypes.NewValue(tftypes.String, nil),
				"read":   tftypes.NewValue(tftypes.String, nil),
				"update": tftypes.NewValue(tftypes.String, "5m"),
				"delete": tftypes.NewValue(tftypes.String, nil),
			}),
		}),
	}
	// Plan bumps the rotation version (1 -> 2) while prior still holds 1:
	// a failed rotation must not advance the stored version marker, or a
	// retry would no longer diff.
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":                          tftypes.NewValue(tftypes.String, "svc"),
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"service_account":             tftypes.NewValue(tftypes.String, `DOMAIN\svc-app`),
			"service_password":            tftypes.NewValue(tftypes.String, "old-secret"),
			"service_password_wo_version": tftypes.NewValue(tftypes.Number, 1),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Update(context.Background(),
		resource.UpdateRequest{Plan: plan, State: priorState, Config: svcUpdateConfig(schemaDef, &wo, &ver)},
		resp,
	)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from reconcile failure")
	}
	var m windowsServiceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ID.ValueString() != "svc" {
		t.Errorf("partial state must be persisted on update failure, got id=%q", m.ID.ValueString())
	}
	if !m.ServicePasswordWO.IsNull() {
		t.Error("ServicePasswordWO must stay null in partial state (WriteOnly, never persisted)")
	}
	if m.ServicePasswordWOVersion.ValueInt64() != 1 {
		t.Errorf("failed rotation must not advance the stored version (stays at prior 1), got %v", m.ServicePasswordWOVersion)
	}
	if m.ServicePassword.ValueString() != "old-secret" {
		t.Errorf("failed update must restore ServicePassword from prior state, got %q", m.ServicePassword.ValueString())
	}
	updateTimeout, diags := m.Timeouts.Update(context.Background(), serviceDefaultTimeout)
	if diags.HasError() {
		t.Fatalf("Timeouts.Update: %v", diags)
	}
	if updateTimeout != 5*time.Minute {
		t.Errorf("partial state must preserve timeouts: update = %v, want 5m", updateTimeout)
	}
}

// TestUpdate_NilStateOnError_DoesNotOverwriteState: a nil-state Update error
// leaves the prior state untouched (no overwrite, error only).
func TestUpdate_NilStateOnError_DoesNotOverwriteState(t *testing.T) {
	fake := &fakeSvcClient{updateErr: winclient.NewServiceError(
		winclient.ServiceErrorNotFound, "service 'svc' does not exist", nil, nil)}
	r := &windowsServiceResource{svc: fake}

	schemaDef := windowsServiceSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path": tftypes.NewValue(tftypes.String, `C:\svc.exe`),
		}),
	}
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":          tftypes.NewValue(tftypes.String, "svc"),
			"name":        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path": tftypes.NewValue(tftypes.String, `C:\svc.exe`),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Update(context.Background(),
		resource.UpdateRequest{Plan: plan, State: priorState},
		resp,
	)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from not_found")
	}
	var m windowsServiceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ID.ValueString() != "svc" {
		t.Errorf("nil-state error must not overwrite state, got id=%q", m.ID.ValueString())
	}
}

// -----------------------------------------------------------------------------
// F04 plan-time fail-closed + F06 outer-quote rejection + description
// Optional+Computed (acceptance rechecks, run 2612030432)
// -----------------------------------------------------------------------------

// buildValidatorConfigFull materialises a tfsdk.Config covering the
// credential/version cross-field surface: legacy service_password,
// WriteOnly service_password_wo and its version counter.
func buildValidatorConfigFull(t *testing.T, account, legacyPW, woPW *string, version *int64) tfsdk.Config {
	t.Helper()
	s := windowsServiceSchemaDefinition(context.Background())

	strVal := func(p *string) tftypes.Value {
		if p == nil {
			return tftypes.NewValue(tftypes.String, nil)
		}
		return tftypes.NewValue(tftypes.String, *p)
	}
	verVal := tftypes.NewValue(tftypes.Number, nil)
	if version != nil {
		verVal = tftypes.NewValue(tftypes.Number, *version)
	}

	obj := tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                          tftypes.String,
		"name":                        tftypes.String,
		"display_name":                tftypes.String,
		"description":                 tftypes.String,
		"binary_path":                 tftypes.String,
		"start_type":                  tftypes.String,
		"status":                      tftypes.String,
		"current_status":              tftypes.String,
		"service_account":             tftypes.String,
		"service_password":            tftypes.String,
		"service_password_wo":         tftypes.String,
		"service_password_wo_version": tftypes.Number,
		"dependencies":                tftypes.List{ElementType: tftypes.String},
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}, map[string]tftypes.Value{
		"id":                          tftypes.NewValue(tftypes.String, nil),
		"name":                        tftypes.NewValue(tftypes.String, "svc"),
		"display_name":                tftypes.NewValue(tftypes.String, nil),
		"description":                 tftypes.NewValue(tftypes.String, nil),
		"binary_path":                 tftypes.NewValue(tftypes.String, `C:\x.exe`),
		"start_type":                  tftypes.NewValue(tftypes.String, nil),
		"status":                      tftypes.NewValue(tftypes.String, nil),
		"current_status":              tftypes.NewValue(tftypes.String, nil),
		"service_account":             strVal(account),
		"service_password":            strVal(legacyPW),
		"service_password_wo":         strVal(woPW),
		"service_password_wo_version": verVal,
		"dependencies":                tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil),
		"timeouts":                    svcNullTimeoutsValue(),
	})

	return tfsdk.Config{
		Raw:    obj,
		Schema: s,
	}
}

// TestValidator_WOVersionWithoutPassword_FailClosed (F04/regress-F04): a set
// wo_version with no password on a custom account must fail at plan time
// with the same "no password supplied" diagnostic the Create guard raises.
func TestValidator_WOVersionWithoutPassword_FailClosed(t *testing.T) {
	v := serviceAccountPasswordValidator{}
	acct := `TESTLAB\svc-dummy`
	ver := int64(1)
	cfg := buildValidatorConfigFull(t, &acct, nil, nil, &ver)
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected plan-time fail-closed error for wo_version without any password")
	}
	if !strings.Contains(diagSummary(resp.Diagnostics), "no password supplied") {
		t.Errorf("error should mention 'no password supplied': %s", diagSummary(resp.Diagnostics))
	}
}

// TestValidator_WOVersionWithWOPassword_OK (scenario 10 shape A): wo +
// version on a custom account is a legitimate rotation config and must not
// trip the fail-closed branch.
func TestValidator_WOVersionWithWOPassword_OK(t *testing.T) {
	v := serviceAccountPasswordValidator{}
	acct := `TESTLAB\svc-dummy`
	wo := "s3cret"
	ver := int64(1)
	cfg := buildValidatorConfigFull(t, &acct, nil, &wo, &ver)
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("legitimate wo rotation config must not fail plan: %v", resp.Diagnostics)
	}
}

// TestValidator_WOVersionWithUnknownWOPassword_NoFailClosed (F13): a WO
// password sourced from a variable (TF_VAR_*, the only sane secrets pattern)
// is unknown at ValidateConfig time, and credentialAttrSet treats unknown as
// unset. The F04 fail-closed branch must stay silent — the decision is not
// plan-time knowable. Null/empty still fails closed (F04/regress-F04).
func TestValidator_WOVersionWithUnknownWOPassword_NoFailClosed(t *testing.T) {
	v := serviceAccountPasswordValidator{}
	schemaDef := windowsServiceSchemaDefinition(context.Background())
	cfg := tfsdk.Config{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\x.exe`),
			"service_account":             tftypes.NewValue(tftypes.String, `TESTLAB\svc-dummy`),
			"service_password_wo":         tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"service_password_wo_version": tftypes.NewValue(tftypes.Number, 7),
		}),
	}
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("unknown (variable-sourced) WO password must not trip fail-closed (F13): %v", resp.Diagnostics)
	}
}

// TestValidator_WOVersionWithUnknownLegacyPassword_NoFailClosed (F13):
// same unknown-at-plan skip for the legacy service_password attribute.
func TestValidator_WOVersionWithUnknownLegacyPassword_NoFailClosed(t *testing.T) {
	v := serviceAccountPasswordValidator{}
	schemaDef := windowsServiceSchemaDefinition(context.Background())
	cfg := tfsdk.Config{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\x.exe`),
			"service_account":             tftypes.NewValue(tftypes.String, `TESTLAB\svc-dummy`),
			"service_password":            tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"service_password_wo_version": tftypes.NewValue(tftypes.Number, 7),
		}),
	}
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("unknown (variable-sourced) legacy password must not trip fail-closed (F13): %v", resp.Diagnostics)
	}
}

// TestServiceDependencyNameValidator (F12, EC-14 fail-closed precedent
// F06/binaryPathNoOuterQuotesValidator): padded entries, whitespace-only
// entries and empty names are rejected at plan time; valid, null and
// unknown values pass so variable-sourced / computed names never error.
func TestServiceDependencyNameValidator(t *testing.T) {
	v := serviceDependencyNameValidator{}
	cases := []struct {
		name    string
		value   types.String
		wantErr bool
	}{
		{"valid name", types.StringValue("EventLog"), false},
		{"leading space", types.StringValue("  EventLog"), true},
		{"trailing space", types.StringValue("EventLog  "), true},
		{"both padded", types.StringValue("  EventLog  "), true},
		{"tab padded", types.StringValue("\tRpcSs"), true},
		{"whitespace only rejected", types.StringValue("   "), true},
		{"empty rejected", types.StringValue(""), true},
		{"inner space untouched", types.StringValue("a b"), false},
		{"null skipped", types.StringNull(), false},
		{"unknown skipped", types.StringUnknown(), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := validator.StringRequest{
				Path:        path.Root("dependencies"),
				ConfigValue: c.value,
			}
			resp := &validator.StringResponse{}
			v.ValidateString(context.Background(), req, resp)
			if resp.Diagnostics.HasError() != c.wantErr {
				t.Errorf("ValidateString(%q) HasError = %v, want %v (diags: %v)",
					c.value, resp.Diagnostics.HasError(), c.wantErr, resp.Diagnostics)
			}
		})
	}
}

// TestSchema_DependenciesRejectPadding (F12): the schema-wired list
// validator rejects a padded entry fail-closed at plan (exit 1, nothing
// created), while valid, null and unknown lists pass; nil (preserve) vs []
// (clear) semantics are preserved because the validator only inspects
// configured elements.
func TestSchema_DependenciesRejectPadding(t *testing.T) {
	ctx := context.Background()
	s := windowsServiceSchemaDefinition(ctx)
	depsAttr, ok := s.Attributes["dependencies"].(schema.ListAttribute)
	if !ok {
		t.Fatalf("dependencies: expected schema.ListAttribute, got %T", s.Attributes["dependencies"])
	}
	if len(depsAttr.Validators) != 1 {
		t.Fatalf("dependencies must carry exactly one list validator, got %v", depsAttr.Validators)
	}
	validate := func(v types.List) diag.Diagnostics {
		req := validator.ListRequest{
			Path:        path.Root("dependencies"),
			ConfigValue: v,
		}
		resp := &validator.ListResponse{}
		depsAttr.Validators[0].ValidateList(ctx, req, resp)
		return resp.Diagnostics
	}

	padded, d := types.ListValueFrom(ctx, types.StringType, []string{"  EventLog  "})
	if d.HasError() {
		t.Fatalf("ListValueFrom: %v", d)
	}
	if diags := validate(padded); !diags.HasError() {
		t.Error("padded dependency entry must fail plan validation")
	}

	wsOnly, d := types.ListValueFrom(ctx, types.StringType, []string{"   "})
	if d.HasError() {
		t.Fatalf("ListValueFrom: %v", d)
	}
	if diags := validate(wsOnly); !diags.HasError() {
		t.Error("whitespace-only dependency entry must fail plan validation")
	}

	empty, d := types.ListValueFrom(ctx, types.StringType, []string{""})
	if d.HasError() {
		t.Fatalf("ListValueFrom: %v", d)
	}
	if diags := validate(empty); !diags.HasError() {
		t.Error("empty dependency entry must fail plan validation (must never reach sc.exe)")
	}

	valid, d := types.ListValueFrom(ctx, types.StringType, []string{"EventLog", "RpcSs"})
	if d.HasError() {
		t.Fatalf("ListValueFrom: %v", d)
	}
	if diags := validate(valid); diags.HasError() {
		t.Errorf("valid dependencies must pass plan validation: %v", diags)
	}

	cleared, d := types.ListValueFrom(ctx, types.StringType, []string{})
	if d.HasError() {
		t.Fatalf("ListValueFrom: %v", d)
	}
	if diags := validate(cleared); diags.HasError() {
		t.Errorf("empty list (clear) must pass plan validation: %v", diags)
	}

	if diags := validate(types.ListNull(types.StringType)); diags.HasError() {
		t.Errorf("null list (preserve) must pass plan validation: %v", diags)
	}
	if diags := validate(types.ListUnknown(types.StringType)); diags.HasError() {
		t.Errorf("unknown list must pass plan validation: %v", diags)
	}
}

// TestValidator_WOVersionBothPasswords_NoFailClosed (scenario 10 shape B):
// with both password attributes set the Conflicting validator owns the
// diagnostic; the fail-closed branch must stay silent.
func TestValidator_WOVersionBothPasswords_NoFailClosed(t *testing.T) {
	v := serviceAccountPasswordValidator{}
	acct := `TESTLAB\svc-dummy`
	legacy, wo := "legacy-secret", "wo-secret"
	ver := int64(1)
	cfg := buildValidatorConfigFull(t, &acct, &legacy, &wo, &ver)
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	for _, d := range resp.Diagnostics {
		if strings.Contains(d.Summary(), "no password supplied") {
			t.Errorf("fail-closed branch must stay silent when passwords are set (Conflicting owns shape B): %s", d.Summary())
		}
	}
}

// TestValidator_WOVersionBuiltinAccount_NoFailClosed: wo_version without a
// password on a built-in account defers to EC-4/EC-11 (Create guard
// precedent) and must not raise "no password supplied".
func TestValidator_WOVersionBuiltinAccount_NoFailClosed(t *testing.T) {
	v := serviceAccountPasswordValidator{}
	for _, acct := range []string{"LocalSystem", "NT AUTHORITY\\NetworkService"} {
		ver := int64(1)
		cfg := buildValidatorConfigFull(t, &acct, nil, nil, &ver)
		req := resource.ValidateConfigRequest{Config: cfg}
		resp := &resource.ValidateConfigResponse{}
		v.ValidateResource(context.Background(), req, resp)
		for _, d := range resp.Diagnostics {
			if strings.Contains(d.Summary(), "no password supplied") {
				t.Errorf("account %q: fail-closed branch must defer to EC-4/EC-11, got: %s", acct, d.Summary())
			}
		}
	}
}

// TestValidator_WOVersionUnknown_NoError: an unknown version (e.g. computed
// from another resource) never counts as a set version.
func TestValidator_WOVersionUnknown_NoError(t *testing.T) {
	v := serviceAccountPasswordValidator{}
	schemaDef := windowsServiceSchemaDefinition(context.Background())
	cfg := tfsdk.Config{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\x.exe`),
			"service_password_wo_version": tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
		}),
	}
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("unknown wo_version must not fail plan: %v", resp.Diagnostics)
	}
}

// TestBinaryPathNoOuterQuotesValidator (F06/EC-14): symmetric outer quotes
// are rejected; inner argument quoting and plain paths pass; null/unknown
// are skipped.
func TestBinaryPathNoOuterQuotesValidator(t *testing.T) {
	v := binaryPathNoOuterQuotesValidator{}
	cases := []struct {
		name    string
		value   types.String
		wantErr bool
	}{
		{"plain path", types.StringValue(`C:\svc.exe`), false},
		{"inner quoted exe with args", types.StringValue(`"C:\Program Files\app.exe" --flag`), false},
		{"symmetric double quotes", types.StringValue(`"C:\svc.exe"`), true},
		{"symmetric single quotes", types.StringValue(`'C:\svc.exe'`), true},
		{"single char", types.StringValue(`"`), false},
		{"null skipped", types.StringNull(), false},
		{"unknown skipped", types.StringUnknown(), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := validator.StringRequest{
				Path:        path.Root("binary_path"),
				ConfigValue: c.value,
			}
			resp := &validator.StringResponse{}
			v.ValidateString(context.Background(), req, resp)
			if resp.Diagnostics.HasError() != c.wantErr {
				t.Errorf("ValidateString(%q) HasError = %v, want %v (diags: %v)",
					c.value, resp.Diagnostics.HasError(), c.wantErr, resp.Diagnostics)
			}
		})
	}
}

// TestSchema_BinaryPathRejectsOuterQuotes wires the EC-14 validator on the
// binary_path attribute (F06 fail-closed is plan-time, not just unit).
func TestSchema_BinaryPathRejectsOuterQuotes(t *testing.T) {
	s := windowsServiceSchemaDefinition(context.Background())
	a, ok := s.Attributes["binary_path"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("binary_path: expected schema.StringAttribute, got %T", s.Attributes["binary_path"])
	}
	found := false
	for _, val := range a.Validators {
		if _, ok := val.(binaryPathNoOuterQuotesValidator); ok {
			found = true
		}
	}
	if !found {
		t.Error("binary_path must wire binaryPathNoOuterQuotesValidator (F06/EC-14 fail-closed)")
	}
}

// TestSchema_DescriptionOptionalComputed (F07/F08): description is
// Optional+Computed with UseStateForUnknown so removing it from config
// converges to the SCM-preserved value instead of sending
// Set-Service -Description ” (which SCM rejects).
func TestSchema_DescriptionOptionalComputed(t *testing.T) {
	s := windowsServiceSchemaDefinition(context.Background())
	descAttr, ok := s.Attributes["description"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("description: expected schema.StringAttribute, got %T", s.Attributes["description"])
	}
	if !descAttr.Optional || !descAttr.Computed {
		t.Error("description must be Optional+Computed")
	}
	if len(descAttr.PlanModifiers) != 1 || !reflect.DeepEqual(descAttr.PlanModifiers[0], stringplanmodifier.UseStateForUnknown()) {
		t.Errorf("description must carry exactly UseStateForUnknown, got %v", descAttr.PlanModifiers)
	}
}

// -----------------------------------------------------------------------------
// Status drift writeback (issue #551): Read must surface the observed
// runtime state in `status` so a plan diffs against the configured desired
// state and re-enforces it. Previously modelFromState echoed the prior
// desired value, making out-of-band stops/starts invisible.
// -----------------------------------------------------------------------------

// TestModelFromState_StatusObservedWriteback (issue #551): status always
// carries the observed CurrentStatus, whatever the prior desired value
// was — including a null prior (observe-only / first Read after import).
func TestModelFromState_StatusObservedWriteback(t *testing.T) {
	cases := []struct {
		name     string
		prior    types.String
		observed string
		want     string
	}{
		{"prior Running, observed Stopped (stopped out-of-band)", types.StringValue("Running"), "Stopped", "Stopped"},
		{"prior Stopped, observed Running (started out-of-band)", types.StringValue("Stopped"), "Running", "Running"},
		{"prior null, observed Paused", types.StringNull(), "Paused", "Paused"},
		{"prior null, observed Running", types.StringNull(), "Running", "Running"},
		{"prior Running, observed Running (steady, no drift)", types.StringValue("Running"), "Running", "Running"},
		{"prior Stopped, observed Stopped (steady, no drift)", types.StringValue("Stopped"), "Stopped", "Stopped"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := stateOK()
			s.CurrentStatus = c.observed
			prior := windowsServiceModel{Status: c.prior}
			got := modelFromState(s, prior)
			if got.Status.ValueString() != c.want {
				t.Errorf("Status = %q, want observed %q", got.Status.ValueString(), c.want)
			}
			if got.CurrentStatus.ValueString() != c.want {
				t.Errorf("CurrentStatus = %q, want observed %q", got.CurrentStatus.ValueString(), c.want)
			}
		})
	}
}

// TestModelFromState_EmptyObservedStatusKeepsPrior (issue #551 review):
// an empty observed CurrentStatus must not be written into `status`
// (outside the OneOf set); the prior status is kept instead, mirroring
// the null-preserving Description pattern.
func TestModelFromState_EmptyObservedStatusKeepsPrior(t *testing.T) {
	s := stateOK()
	s.CurrentStatus = ""
	prior := windowsServiceModel{Status: types.StringValue("Running")}
	got := modelFromState(s, prior)
	if got.Status.ValueString() != "Running" {
		t.Errorf("Status = %q, want prior %q kept when observed is empty", got.Status.ValueString(), "Running")
	}
	if got.CurrentStatus.ValueString() != "" {
		t.Errorf("CurrentStatus = %q, want empty (projection unchanged)", got.CurrentStatus.ValueString())
	}
}

// svcReadDrift builds a prior state with the given status ("" = status
// omitted/null, the first-Read-after-import shape) and drives one Read
// against a fake client returning the given observed status, returning
// the refreshed state model (issue #551 chain helper).
func svcReadDrift(t *testing.T, priorStatus, observedStatus string) windowsServiceModel {
	t.Helper()
	obs := stateOK()
	obs.CurrentStatus = observedStatus
	fake := &fakeSvcClient{readOut: obs}
	r := &windowsServiceResource{svc: fake}
	schemaDef := windowsServiceSchemaDefinition(context.Background())
	overrides := map[string]tftypes.Value{
		"id":           tftypes.NewValue(tftypes.String, "svc"),
		"name":         tftypes.NewValue(tftypes.String, "svc"),
		"binary_path":  tftypes.NewValue(tftypes.String, `C:\svc.exe`),
		"display_name": tftypes.NewValue(tftypes.String, "Svc"),
	}
	if priorStatus != "" {
		overrides["status"] = tftypes.NewValue(tftypes.String, priorStatus)
	}
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw:    svcObj(overrides),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: priorState}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read: %v", resp.Diagnostics)
	}
	var m windowsServiceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	return m
}

// TestRead_Handler_StatusDrift (issue #551): a refreshed state whose
// observed runtime state diverged from the prior desired status must
// carry the observed value in BOTH `status` and `current_status`, in
// either direction — that is what makes the next plan non-empty.
func TestRead_Handler_StatusDrift(t *testing.T) {
	cases := []struct {
		name     string
		prior    string
		observed string
	}{
		{"Running configured, stopped out-of-band", "Running", "Stopped"},
		{"Stopped configured, started out-of-band", "Stopped", "Running"},
		{"status omitted (null prior, first Read after import)", "", "Running"},
		{"status omitted (null prior), observed Paused", "", "Paused"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := svcReadDrift(t, c.prior, c.observed)
			if m.Status.ValueString() != c.observed {
				t.Errorf("refreshed status = %q, want observed %q (drift must surface)", m.Status.ValueString(), c.observed)
			}
			if m.CurrentStatus.ValueString() != c.observed {
				t.Errorf("refreshed current_status = %q, want observed %q", m.CurrentStatus.ValueString(), c.observed)
			}
		})
	}
}

// TestUpdate_AfterStatusDrift_ForwardsDesiredStatus (issue #551): after a
// drifted Read (state now carries the observed value), the following
// Update with the still-configured desired status must forward that
// desired status to winclient and land back in the desired state —
// i.e. apply restarts a service stopped out-of-band (and stops one
// started out-of-band). The fake records the forwarded input.
func TestUpdate_AfterStatusDrift_ForwardsDesiredStatus(t *testing.T) {
	cases := []struct {
		name       string
		config     string // still-configured desired status
		observed   string // out-of-band runtime state after drift
		reconciled string // fake Update outcome (winclient re-read)
	}{
		{"stopped out-of-band, config Running restarts it", "Running", "Stopped", "Running"},
		{"started out-of-band, config Stopped stops it", "Stopped", "Running", "Stopped"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Step 1: drifted Read rewrites state status to observed.
			drifted := svcReadDrift(t, c.config, c.observed)
			if drifted.Status.ValueString() != c.observed {
				t.Fatalf("precondition: drifted state status = %q, want %q", drifted.Status.ValueString(), c.observed)
			}

			// Step 2: Update with plan = config, prior = drifted state.
			fake := &fakeSvcClient{}
			out := stateOK()
			out.CurrentStatus = c.reconciled
			fake.updateOut = out
			r := &windowsServiceResource{svc: fake}
			schemaDef := windowsServiceSchemaDefinition(context.Background())
			plan := tfsdk.Plan{
				Schema: schemaDef,
				Raw: svcObj(map[string]tftypes.Value{
					"name":         tftypes.NewValue(tftypes.String, "svc"),
					"binary_path":  tftypes.NewValue(tftypes.String, `C:\svc.exe`),
					"display_name": tftypes.NewValue(tftypes.String, "Svc"),
					"status":       tftypes.NewValue(tftypes.String, c.config),
				}),
			}
			priorState := tfsdk.State{
				Schema: schemaDef,
				Raw: svcObj(map[string]tftypes.Value{
					"id":           tftypes.NewValue(tftypes.String, "svc"),
					"name":         tftypes.NewValue(tftypes.String, "svc"),
					"binary_path":  tftypes.NewValue(tftypes.String, `C:\svc.exe`),
					"display_name": tftypes.NewValue(tftypes.String, "Svc"),
					"status":       tftypes.NewValue(tftypes.String, drifted.Status.ValueString()),
				}),
			}
			// Explicit Config mirroring the real handler signature: the
			// configured status is what Update forwards (issue #551).
			cfg := tfsdk.Config{
				Schema: schemaDef,
				Raw: svcObj(map[string]tftypes.Value{
					"name":         tftypes.NewValue(tftypes.String, "svc"),
					"binary_path":  tftypes.NewValue(tftypes.String, `C:\svc.exe`),
					"display_name": tftypes.NewValue(tftypes.String, "Svc"),
					"status":       tftypes.NewValue(tftypes.String, c.config),
				}),
			}
			resp := &resource.UpdateResponse{
				State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
			}
			r.Update(context.Background(),
				resource.UpdateRequest{Plan: plan, State: priorState, Config: cfg}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Update: %v", resp.Diagnostics)
			}
			if fake.updateIn.DesiredStatus != c.config {
				t.Errorf("Update must forward configured DesiredStatus %q after drift, got %q",
					c.config, fake.updateIn.DesiredStatus)
			}
			var m windowsServiceModel
			if d := resp.State.Get(context.Background(), &m); d.HasError() {
				t.Fatalf("State.Get: %v", d)
			}
			if m.Status.ValueString() != c.reconciled {
				t.Errorf("post-apply status = %q, want %q", m.Status.ValueString(), c.reconciled)
			}
		})
	}
}

// TestUpdate_ObserveOnly_DoesNotForwardStatus (issue #551 review): when
// `status` is not configured, the plan carries the observed state copied
// by UseStateForUnknown — that copy must NOT be forwarded as a desired
// status. Update forwards DesiredStatus "" (exact pre-#551 semantics:
// winclient skips the reconcile), avoiding a needless round-trip and a
// spurious Paused failure. The observed writeback still lands in state.
func TestUpdate_ObserveOnly_DoesNotForwardStatus(t *testing.T) {
	fake := &fakeSvcClient{}
	out := stateOK()
	out.CurrentStatus = "Paused"
	fake.updateOut = out
	r := &windowsServiceResource{svc: fake}
	schemaDef := windowsServiceSchemaDefinition(context.Background())

	// Plan status = Paused is what UseStateForUnknown copies from the
	// observed prior; Config status is null (observe-only).
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":  tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"display_name": tftypes.NewValue(tftypes.String, "Svc"),
			"status":       tftypes.NewValue(tftypes.String, "Paused"),
		}),
	}
	cfg := tfsdk.Config{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":  tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"display_name": tftypes.NewValue(tftypes.String, "Svc"),
			// status omitted -> null in config (observe-only).
		}),
	}
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, "svc"),
			"name":         tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":  tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"display_name": tftypes.NewValue(tftypes.String, "Svc"),
			"status":       tftypes.NewValue(tftypes.String, "Paused"),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Update(context.Background(),
		resource.UpdateRequest{Plan: plan, State: priorState, Config: cfg}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update: %v", resp.Diagnostics)
	}
	if fake.updateIn.DesiredStatus != "" {
		t.Errorf("observe-only Update must forward DesiredStatus=\"\", got %q", fake.updateIn.DesiredStatus)
	}
	var m windowsServiceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.Status.ValueString() != "Paused" {
		t.Errorf("post-apply status = %q, want observed %q written back", m.Status.ValueString(), "Paused")
	}
}

// -----------------------------------------------------------------------------
// Credential forwarding on Update (issue #624): an unchanged non-built-in
// account must never be re-applied without a password (the winclient would
// run `sc.exe config obj= <account>` passwordlessly on every unrelated
// update). Behavioural handler tests against fakeSvcClient: they assert the
// exact ServiceInput the provider forwards, or that the client is never
// called on the fail-closed path. Host-side SCM semantics remain lab proof
// (criteria C1/C4-restart), never claimed from these unit tests.
// -----------------------------------------------------------------------------

func svc624Ptr[T any](v T) *T { return &v }

type svc624UpdateCase struct {
	name          string
	planAccount   *string
	priorAccount  *string
	planLegacyPW  *string
	priorLegacyPW *string
	wo            *string
	planVer       *int64
	priorVer      *int64
	useConfig     bool
	// observedAccount is the account the fake winclient reports back on
	// Update (the host-observed spelling projected into state).
	observedAccount string
}

// runSvc624Update drives one windowsServiceResource.Update through the TPF
// request flow for a #624 case: description always changes old -> new
// (the unrelated change that must not drag the account along), and the
// fake winclient returns the observed account in its state.
func runSvc624Update(t *testing.T, tc svc624UpdateCase) (*fakeSvcClient, *resource.UpdateResponse) {
	t.Helper()
	schemaDef := windowsServiceSchemaDefinition(context.Background())
	obs := stateOK()
	obs.ServiceAccount = tc.observedAccount
	obs.Description = "new description"
	fake := &fakeSvcClient{updateOut: obs}
	r := &windowsServiceResource{svc: fake}

	strVal := func(p *string) tftypes.Value {
		if p == nil {
			return tftypes.NewValue(tftypes.String, nil)
		}
		return tftypes.NewValue(tftypes.String, *p)
	}
	numVal := func(p *int64) tftypes.Value {
		if p == nil {
			return tftypes.NewValue(tftypes.Number, nil)
		}
		return tftypes.NewValue(tftypes.Number, *p)
	}

	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"description":                 tftypes.NewValue(tftypes.String, "new description"),
			"service_account":             strVal(tc.planAccount),
			"service_password":            strVal(tc.planLegacyPW),
			"service_password_wo_version": numVal(tc.planVer),
		}),
	}
	priorState := tfsdk.State{
		Schema: schemaDef,
		Raw: svcObj(map[string]tftypes.Value{
			"id":                          tftypes.NewValue(tftypes.String, "svc"),
			"name":                        tftypes.NewValue(tftypes.String, "svc"),
			"binary_path":                 tftypes.NewValue(tftypes.String, `C:\svc.exe`),
			"description":                 tftypes.NewValue(tftypes.String, "old description"),
			"service_account":             strVal(tc.priorAccount),
			"service_password":            strVal(tc.priorLegacyPW),
			"service_password_wo_version": numVal(tc.priorVer),
		}),
	}
	req := resource.UpdateRequest{Plan: plan, State: priorState}
	if tc.useConfig {
		req.Config = svcUpdateConfig(schemaDef, tc.wo, tc.planVer)
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: priorState.Raw.Copy()},
	}
	r.Update(context.Background(), req, resp)
	return fake, resp
}

func svc624StateModel(t *testing.T, resp *resource.UpdateResponse) windowsServiceModel {
	t.Helper()
	var m windowsServiceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	return m
}

func svc624DiagOnPath(resp *resource.UpdateResponse, attr string) (diag.Diagnostic, bool) {
	for _, d := range resp.Diagnostics {
		if dp, ok := d.(diag.DiagnosticWithPath); ok && dp.Path().Equal(path.Root(attr)) {
			return d, true
		}
	}
	return nil, false
}

// TestServiceAccountChanged_Issue624 pins the SS10-normalised comparison
// behind the #624 forwarding decision (direct helper for the spelling
// matrix; the behavioural Update tests below drive the same helper through
// the handler).
func TestServiceAccountChanged_Issue624(t *testing.T) {
	cases := []struct {
		name  string
		plan  string
		prior string
		want  bool
	}{
		{"identical non-built-in", `DOMAIN\svc-app`, `DOMAIN\svc-app`, false},
		{"case-only difference", `domain\SVC-APP`, `DOMAIN\svc-app`, false},
		{"dot-local vs HOST spelling", `.\svc-app`, `WIN01\svc-app`, false},
		{"dot-local case vs host spelling", `.\SVC-APP`, `win01\svc-app`, false},
		{"HOST spelling vs dot-local prior", `WIN01\svc-app`, `.\svc-app`, false},
		{"HOST spelling vs dot-local prior different user", `WIN01\svc-other`, `.\svc-app`, true},
		{"padded plan vs trimmed prior", ` DOMAIN\svc-app `, `DOMAIN\svc-app`, false},
		{"LocalSystem vs NT AUTHORITY SYSTEM", `LocalSystem`, `NT AUTHORITY\SYSTEM`, false},
		{"NT AUTHORITY SYSTEM vs LocalSystem", `nt authority\system`, `LocalSystem`, false},
		{"domain account to other domain account", `DOMAIN\svc-other`, `DOMAIN\svc-app`, true},
		{"dot-local to different local user", `.\svc-other`, `WIN01\svc-app`, true},
		{"LocalSystem to domain account", `LocalSystem`, `DOMAIN\svc-app`, true},
		{"domain account to LocalSystem", `DOMAIN\svc-app`, `LocalSystem`, true},
		{"empty plan account never a change", ``, `DOMAIN\svc-app`, false},
		{"plan set, prior empty is a change", `DOMAIN\svc-app`, ``, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := serviceAccountChanged(c.plan, c.prior); got != c.want {
				t.Errorf("serviceAccountChanged(%q, %q) = %v, want %v", c.plan, c.prior, got, c.want)
			}
		})
	}
}

// TestUpdate_UnchangedNonBuiltin_Omitted_Issue624 (C2): a description-only
// Update with an unchanged non-built-in account and no version bump must
// forward NO account and NO password, so the winclient Update script takes
// neither credential branch (no `obj=` / no Win32_Service.Change). The
// observed account is then projected back into state unchanged.
func TestUpdate_UnchangedNonBuiltin_Omitted_Issue624(t *testing.T) {
	cases := []svc624UpdateCase{
		{
			name:            "exact same domain account, no password configured",
			planAccount:     svc624Ptr(`DOMAIN\svc-app`),
			priorAccount:    svc624Ptr(`DOMAIN\svc-app`),
			observedAccount: `DOMAIN\svc-app`,
		},
		{
			name:            "wo secret present but version not bumped",
			planAccount:     svc624Ptr(`DOMAIN\svc-app`),
			priorAccount:    svc624Ptr(`DOMAIN\svc-app`),
			wo:              svc624Ptr("secret-without-bump-624"),
			planVer:         svc624Ptr(int64(1)),
			priorVer:        svc624Ptr(int64(1)),
			useConfig:       true,
			observedAccount: `DOMAIN\svc-app`,
		},
		{
			name:            "SS10 dot-local plan vs HOST prior",
			planAccount:     svc624Ptr(`.\svc-app`),
			priorAccount:    svc624Ptr(`WIN01\svc-app`),
			observedAccount: `WIN01\svc-app`,
		},
		{
			name:            "SS10 dot-local case variant vs host prior",
			planAccount:     svc624Ptr(`.\SVC-APP`),
			priorAccount:    svc624Ptr(`win01\svc-app`),
			observedAccount: `WIN01\svc-app`,
		},
		{
			name:            "case-only difference",
			planAccount:     svc624Ptr(`domain\svc-app`),
			priorAccount:    svc624Ptr(`DOMAIN\SVC-APP`),
			observedAccount: `DOMAIN\SVC-APP`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake, resp := runSvc624Update(t, tc)
			if resp.Diagnostics.HasError() {
				t.Fatalf("diags: %v", resp.Diagnostics)
			}
			if fake.updateCalls != 1 {
				t.Fatalf("Update calls = %d, want exactly 1 (description change must still apply)", fake.updateCalls)
			}
			if fake.updateIn.Description != "new description" {
				t.Errorf("description-only change must be forwarded, got %q", fake.updateIn.Description)
			}
			if fake.updateIn.ServiceAccount != "" {
				t.Errorf("unchanged account must be OMITTED (#624), got %q", fake.updateIn.ServiceAccount)
			}
			if fake.updateIn.ServicePassword != "" {
				t.Errorf("no password must be sent without bump/legacy change, got %q", fake.updateIn.ServicePassword)
			}
			m := svc624StateModel(t, resp)
			if m.ServiceAccount.ValueString() != tc.observedAccount {
				t.Errorf("state account = %q, want observed prior account %q projected back", m.ServiceAccount.ValueString(), tc.observedAccount)
			}
			if m.Description.ValueString() != "new description" {
				t.Errorf("state description = %q, want new description", m.Description.ValueString())
			}
		})
	}
}

// TestUpdate_ChangedToNonBuiltinWithoutPassword_FailsClosed_Issue624 (C3a):
// changing service_account TO a non-built-in account when no password will
// be sent on this apply fails closed with an AddAttributeError on
// service_account BEFORE any client call — the fake must record zero
// Update invocations.
func TestUpdate_ChangedToNonBuiltinWithoutPassword_FailsClosed_Issue624(t *testing.T) {
	cases := []svc624UpdateCase{
		{
			name:            "LocalSystem to domain account, no password anywhere",
			planAccount:     svc624Ptr(`DOMAIN\svc-app`),
			priorAccount:    svc624Ptr(`LocalSystem`),
			observedAccount: `DOMAIN\svc-app`,
		},
		{
			name:            "domain to domain, wo present but version NOT bumped (password will not be sent)",
			planAccount:     svc624Ptr(`DOMAIN\svc-app`),
			priorAccount:    svc624Ptr(`DOMAIN\old-app`),
			wo:              svc624Ptr("secret-without-bump-624"),
			planVer:         svc624Ptr(int64(1)),
			priorVer:        svc624Ptr(int64(1)),
			useConfig:       true,
			observedAccount: `DOMAIN\svc-app`,
		},
		{
			name:            "LocalSystem to dot-local account, legacy password unchanged",
			planAccount:     svc624Ptr(`.\svc-app`),
			priorAccount:    svc624Ptr(`LocalSystem`),
			planLegacyPW:    svc624Ptr("old-secret"),
			priorLegacyPW:   svc624Ptr("old-secret"),
			observedAccount: `WIN01\svc-app`,
		},
		{
			// LOW-1 (review round 3): trimming the plan account before the
			// built-in check must not weaken the guard — a padded
			// non-built-in spelling is still non-built-in after trim and
			// still fails closed passwordlessly.
			name:            "padded non-built-in domain account, no password anywhere (LOW-1 trim must not weaken)",
			planAccount:     svc624Ptr(` DOMAIN\svc-app `),
			priorAccount:    svc624Ptr(`LocalSystem`),
			observedAccount: `DOMAIN\svc-app`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake, resp := runSvc624Update(t, tc)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected fail-closed error, got none (updateIn=%+v)", fake.updateIn)
			}
			d, ok := svc624DiagOnPath(resp, "service_account")
			if !ok {
				t.Fatalf("expected an error diagnostic on service_account, got: %s", diagSummary(resp.Diagnostics))
			}
			if !strings.Contains(d.Summary(), "Service_account changed to a non-built-in account without a password") {
				t.Errorf("summary = %q, want the #624 fail-closed summary", d.Summary())
			}
			if !strings.Contains(d.Detail(), "fail-closed") {
				t.Errorf("detail must explain the fail-closed rationale: %q", d.Detail())
			}
			if fake.updateCalls != 0 {
				t.Errorf("client Update must NEVER be called on the fail-closed path, got %d calls (input %+v)", fake.updateCalls, fake.updateIn)
			}
		})
	}
}

// TestUpdate_ChangedToNonBuiltinWithPassword_Forwarded_Issue624 (C3b): the
// same account change WITH a password being sent forwards account+password
// (the winclient Change-path inputs). Host-side Change behaviour is a lab
// criterion (C1/C4); this test proves the provider-side input contract.
func TestUpdate_ChangedToNonBuiltinWithPassword_Forwarded_Issue624(t *testing.T) {
	cases := []struct {
		tc      svc624UpdateCase
		wantPW  string
		wantVer *int64
	}{
		{
			tc: svc624UpdateCase{
				name:            "account changed + wo version bump + wo password",
				planAccount:     svc624Ptr(`DOMAIN\svc-app`),
				priorAccount:    svc624Ptr(`LocalSystem`),
				wo:              svc624Ptr("new-secret-624"),
				planVer:         svc624Ptr(int64(2)),
				priorVer:        svc624Ptr(int64(1)),
				useConfig:       true,
				observedAccount: `DOMAIN\svc-app`,
			},
			wantPW:  "new-secret-624",
			wantVer: svc624Ptr(int64(2)),
		},
		{
			tc: svc624UpdateCase{
				name:            "account changed + legacy password change",
				planAccount:     svc624Ptr(`DOMAIN\svc-app`),
				priorAccount:    svc624Ptr(`DOMAIN\old-app`),
				planLegacyPW:    svc624Ptr("new-legacy-secret"),
				priorLegacyPW:   svc624Ptr("old-legacy-secret"),
				observedAccount: `DOMAIN\svc-app`,
			},
			wantPW: "new-legacy-secret",
		},
	}
	for _, c := range cases {
		t.Run(c.tc.name, func(t *testing.T) {
			fake, resp := runSvc624Update(t, c.tc)
			if resp.Diagnostics.HasError() {
				t.Fatalf("diags: %v", resp.Diagnostics)
			}
			if fake.updateCalls != 1 {
				t.Fatalf("Update calls = %d, want 1", fake.updateCalls)
			}
			if fake.updateIn.ServiceAccount != `DOMAIN\svc-app` {
				t.Errorf("changed account must be forwarded with its password, got %q", fake.updateIn.ServiceAccount)
			}
			if fake.updateIn.ServicePassword != c.wantPW {
				t.Errorf("password = %q, want the sent password", fake.updateIn.ServicePassword)
			}
			m := svc624StateModel(t, resp)
			if m.ServiceAccount.ValueString() != `DOMAIN\svc-app` {
				t.Errorf("state account = %q, want DOMAIN\\svc-app", m.ServiceAccount.ValueString())
			}
			if c.wantVer != nil && m.ServicePasswordWOVersion.ValueInt64() != *c.wantVer {
				t.Errorf("state wo version = %v, want %d", m.ServicePasswordWOVersion, *c.wantVer)
			}
		})
	}
}

// TestUpdate_PasswordSent_ForwardsUnchangedAccount_Issue624 (C3c + C4 unit
// part): when a password IS being sent (legacy change or wo version bump)
// the account is forwarded even though it did not change — the winclient
// Change call needs StartName alongside StartPassword. This is the sole
// exception to the C2 omission rule.
func TestUpdate_PasswordSent_ForwardsUnchangedAccount_Issue624(t *testing.T) {
	cases := []struct {
		name   string
		tc     svc624UpdateCase
		wantPW string
	}{
		{
			name: "legacy service_password changed, account unchanged",
			tc: svc624UpdateCase{
				name:            "legacy rotation",
				planAccount:     svc624Ptr(`DOMAIN\svc-app`),
				priorAccount:    svc624Ptr(`DOMAIN\svc-app`),
				planLegacyPW:    svc624Ptr("rotated-legacy-secret"),
				priorLegacyPW:   svc624Ptr("old-legacy-secret"),
				observedAccount: `DOMAIN\svc-app`,
			},
			wantPW: "rotated-legacy-secret",
		},
		{
			name: "wo version bump, account unchanged",
			tc: svc624UpdateCase{
				name:            "wo rotation",
				planAccount:     svc624Ptr(`DOMAIN\svc-app`),
				priorAccount:    svc624Ptr(`DOMAIN\svc-app`),
				wo:              svc624Ptr("rotated-wo-secret"),
				planVer:         svc624Ptr(int64(2)),
				priorVer:        svc624Ptr(int64(1)),
				useConfig:       true,
				observedAccount: `DOMAIN\svc-app`,
			},
			wantPW: "rotated-wo-secret",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fake, resp := runSvc624Update(t, c.tc)
			if resp.Diagnostics.HasError() {
				t.Fatalf("diags: %v", resp.Diagnostics)
			}
			if fake.updateCalls != 1 {
				t.Fatalf("Update calls = %d, want 1", fake.updateCalls)
			}
			if fake.updateIn.ServiceAccount != `DOMAIN\svc-app` {
				t.Errorf("password-sent rotation must forward the (unchanged) account, got %q", fake.updateIn.ServiceAccount)
			}
			if fake.updateIn.ServicePassword != c.wantPW {
				t.Errorf("password = %q, want %q", fake.updateIn.ServicePassword, c.wantPW)
			}
			m := svc624StateModel(t, resp)
			if m.ServiceAccount.ValueString() != `DOMAIN\svc-app` {
				t.Errorf("state account = %q, want DOMAIN\\svc-app", m.ServiceAccount.ValueString())
			}
		})
	}
}

// TestUpdate_ChangedToBuiltinWithoutPassword_Forwarded_Issue624 (C3d/C4
// unit part): changing TO a built-in account needs no password — it is
// forwarded passwordlessly (winclient sc.exe obj= branch) and must not
// trip the fail-closed guard. Leaving a non-built-in account this way
// intentionally drops the stored credential.
func TestUpdate_ChangedToBuiltinWithoutPassword_Forwarded_Issue624(t *testing.T) {
	cases := []struct {
		name            string
		planAccount     string
		priorAccount    string
		observedAccount string
	}{
		{"domain to LocalSystem", `LocalSystem`, `DOMAIN\svc-app`, `LocalSystem`},
		{"domain to NT AUTHORITY NetworkService", `NT AUTHORITY\NetworkService`, `DOMAIN\svc-app`, `NT AUTHORITY\NetworkService`},
		{"host-local to NT AUTHORITY SYSTEM (host normalises to LocalSystem)", `NT AUTHORITY\SYSTEM`, `WIN01\svc-app`, `LocalSystem`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tc := svc624UpdateCase{
				name:            c.name,
				planAccount:     svc624Ptr(c.planAccount),
				priorAccount:    svc624Ptr(c.priorAccount),
				observedAccount: c.observedAccount,
			}
			fake, resp := runSvc624Update(t, tc)
			if resp.Diagnostics.HasError() {
				t.Fatalf("diags: %v", resp.Diagnostics)
			}
			if fake.updateCalls != 1 {
				t.Fatalf("Update calls = %d, want 1", fake.updateCalls)
			}
			if fake.updateIn.ServiceAccount != c.planAccount {
				t.Errorf("built-in target must be forwarded passwordlessly, got %q", fake.updateIn.ServiceAccount)
			}
			if fake.updateIn.ServicePassword != "" {
				t.Errorf("no password must be sent for a built-in target, got %q", fake.updateIn.ServicePassword)
			}
			m := svc624StateModel(t, resp)
			if m.ServiceAccount.ValueString() != c.observedAccount {
				t.Errorf("state account = %q, want observed %q", m.ServiceAccount.ValueString(), c.observedAccount)
			}
		})
	}
}

// TestUpdate_PaddedBuiltinWithoutPassword_Forwarded_Issue624 (LOW-1, review
// round 3): changing TO a built-in account spelled with leading/trailing
// padding (and case variants) must be recognised as built-in after the
// provider trims the plan account, and forwarded passwordlessly TRIMMED —
// no fail-closed diagnostic, exactly one client Update call. Without the
// trim, " LocalSystem" spuriously failed the built-in regex (anchored at
// string start) while "LocalSystem " passed via the $ anchor.
func TestUpdate_PaddedBuiltinWithoutPassword_Forwarded_Issue624(t *testing.T) {
	cases := []struct {
		name            string
		planAccount     string
		priorAccount    string
		wantForwarded   string // TrimSpace(planAccount): case preserved, padding gone
		observedAccount string // what the fake host reports back (SCM-normalised)
	}{
		{"leading-padded LocalSystem", " LocalSystem", `DOMAIN\svc-app`, "LocalSystem", "LocalSystem"},
		{"trailing-padded LocalSystem", "LocalSystem ", `DOMAIN\svc-app`, "LocalSystem", "LocalSystem"},
		{"padded both sides, lower-case localsystem", " localsystem ", `DOMAIN\svc-app`, "localsystem", "LocalSystem"},
		{"leading-padded NT AUTHORITY NetworkService", ` NT AUTHORITY\NetworkService`, `DOMAIN\svc-app`, `NT AUTHORITY\NetworkService`, `NT AUTHORITY\NetworkService`},
		{"trailing-padded NT AUTHORITY NetworkService case variant", `nt authority\networkservice `, `DOMAIN\svc-app`, `nt authority\networkservice`, `NT AUTHORITY\NetworkService`},
		{"padded NT AUTHORITY SYSTEM case variant (host normalises observed to LocalSystem)", ` NT AUTHORITY\SYSTEM `, `WIN01\svc-app`, `NT AUTHORITY\SYSTEM`, "LocalSystem"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tc := svc624UpdateCase{
				name:            c.name,
				planAccount:     svc624Ptr(c.planAccount),
				priorAccount:    svc624Ptr(c.priorAccount),
				observedAccount: c.observedAccount,
			}
			fake, resp := runSvc624Update(t, tc)
			if resp.Diagnostics.HasError() {
				t.Fatalf("padded built-in target must not fail closed (LOW-1): diags: %v", resp.Diagnostics)
			}
			if fake.updateCalls != 1 {
				t.Fatalf("Update calls = %d, want exactly 1 (padded built-in forwarded)", fake.updateCalls)
			}
			if fake.updateIn.ServiceAccount != c.wantForwarded {
				t.Errorf("forwarded account = %q, want trimmed %q (padding stripped, case preserved)", fake.updateIn.ServiceAccount, c.wantForwarded)
			}
			if fake.updateIn.ServicePassword != "" {
				t.Errorf("no password must be sent for a built-in target, got %q", fake.updateIn.ServicePassword)
			}
			m := svc624StateModel(t, resp)
			if m.ServiceAccount.ValueString() != c.observedAccount {
				t.Errorf("state account = %q, want observed %q", m.ServiceAccount.ValueString(), c.observedAccount)
			}
		})
	}
}

// TestUpdate_PasswordSentEmptyAccount_FailsClosed_Issue624 (LOW-3, review
// round 3): when a password WILL be sent on this apply (wo version bump, or
// legacy password change) but service_account resolves to "" in BOTH plan
// and prior state, Update must fail closed with an AddAttributeError on
// service_account BEFORE any client call. Forwarding "" with a password
// would make the winclient skip both credential branches — success while
// the rotation silently never happens (and the version marker advances).
func TestUpdate_PasswordSentEmptyAccount_FailsClosed_Issue624(t *testing.T) {
	cases := []svc624UpdateCase{
		{
			name:            "wo version bump with password, plan and prior account both empty",
			planAccount:     svc624Ptr(""),
			priorAccount:    svc624Ptr(""),
			wo:              svc624Ptr("rotated-wo-secret-624"),
			planVer:         svc624Ptr(int64(2)),
			priorVer:        svc624Ptr(int64(1)),
			useConfig:       true,
			observedAccount: "",
		},
		{
			name:            "legacy password changed, plan and prior account both empty",
			planAccount:     svc624Ptr(""),
			priorAccount:    svc624Ptr(""),
			planLegacyPW:    svc624Ptr("rotated-legacy-secret"),
			priorLegacyPW:   svc624Ptr("old-legacy-secret"),
			observedAccount: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake, resp := runSvc624Update(t, tc)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected LOW-3 fail-closed error, got none (updateIn=%+v)", fake.updateIn)
			}
			d, ok := svc624DiagOnPath(resp, "service_account")
			if !ok {
				t.Fatalf("expected an error diagnostic on service_account, got: %s", diagSummary(resp.Diagnostics))
			}
			if !strings.Contains(d.Summary(), "Service_account is required when a password is sent") {
				t.Errorf("summary = %q, want the LOW-3 fail-closed summary", d.Summary())
			}
			if !strings.Contains(d.Detail(), "fail-closed") || !strings.Contains(d.Detail(), "silently no-op") {
				t.Errorf("detail must explain the fail-closed silent-no-op rationale: %q", d.Detail())
			}
			if fake.updateCalls != 0 {
				t.Errorf("client Update must NEVER be called when a password is sent with an empty resolved account, got %d calls (input %+v)", fake.updateCalls, fake.updateIn)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// Issue #639: case-only name fold in ModifyPlan + spelling-preserving
// modelFromState (windows_service, mirrors windows_capability #549).
// -----------------------------------------------------------------------------

// svc639Str / svc639Num / svc639DepList build raw tftypes values for the
// #639 test objects below.
func svc639Str(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
func svc639Num(n int) tftypes.Value    { return tftypes.NewValue(tftypes.Number, n) }
func svc639DepList(names ...string) tftypes.Value {
	vals := make([]tftypes.Value, len(names))
	for i, n := range names {
		vals[i] = svc639Str(n)
	}
	return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, vals)
}

// svc639FullObj builds a full-schema windows_service object for #639. When
// computedUnknown is set, the pure-Computed attributes (id, current_status)
// are blanked to unknown, mimicking what core does to a plan whose
// RequiresReplace name "changed" only by case. The Optional+Computed /
// configured attributes stay known (the fold guard requires them known and
// equal; an unknown configured attribute is a separate no-fold case).
func svc639FullObj(name string, computedUnknown bool, extra map[string]tftypes.Value) tftypes.Value {
	vals := map[string]tftypes.Value{
		"id":                          svc639Str("MyAgent"),
		"name":                        svc639Str(name),
		"display_name":                svc639Str("My Agent"),
		"description":                 svc639Str("test service"),
		"binary_path":                 svc639Str(`C:\MyAgent\agent.exe`),
		"start_type":                  svc639Str("Automatic"),
		"status":                      svc639Str("Running"),
		"current_status":              svc639Str("Running"),
		"service_account":             svc639Str("LocalSystem"),
		"service_password":            tftypes.NewValue(tftypes.String, nil),
		"service_password_wo":         tftypes.NewValue(tftypes.String, nil),
		"service_password_wo_version": svc639Num(1),
		"dependencies":                svc639DepList("Tcpip"),
	}
	if computedUnknown {
		vals["id"] = tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
		vals["current_status"] = tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	}
	for k, v := range extra {
		vals[k] = v
	}
	return svcObj(vals)
}

// svc639RunModifyPlan drives windowsServiceResource.ModifyPlan through raw
// tftypes plan/state objects built from the live schema shape (svcObj /
// serviceObjectType), mirroring TestCapabilityModifyPlan_CaseOnlyName. A null
// planRaw yields the zero model (nothing to decode); null-plan/state no-op
// assertions check the name of the untouched plan or a clean diagnostic set.
func svc639RunModifyPlan(t *testing.T, planRaw, stateRaw tftypes.Value) windowsServiceModel {
	t.Helper()
	ctx := context.Background()
	schemaDef := windowsServiceSchemaDefinition(ctx)
	r := &windowsServiceResource{}
	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()}}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:  tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()},
		State: tfsdk.State{Schema: schemaDef, Raw: stateRaw.Copy()},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan diags: %v", resp.Diagnostics)
	}
	if planRaw.IsNull() {
		return windowsServiceModel{}
	}
	var m windowsServiceModel
	if d := resp.Plan.Get(ctx, &m); d.HasError() {
		t.Fatalf("plan Get: %v", d)
	}
	return m
}

// TestServiceModifyPlan_CaseOnlyName_Issue639 (C1): a case-only planned name
// ("myagent" vs state "MyAgent") folds to the state spelling and the full
// fold restores the pure-Computed attributes (id, current_status) core
// blanked. A genuinely different name ("OtherAgent") is left untouched in
// the ModifyPlan output (RequiresReplace still applies to it downstream).
// Null plan/state (destroy/create) is a no-op.
func TestServiceModifyPlan_CaseOnlyName_Issue639(t *testing.T) {
	// Full fold: computed attrs unknown in plan are restored from state.
	got := svc639RunModifyPlan(t,
		svc639FullObj("myagent", true, nil),
		svc639FullObj("MyAgent", false, nil))
	if got.Name.ValueString() != "MyAgent" {
		t.Errorf("case-only planned name must fold to state spelling, got %q", got.Name.ValueString())
	}
	if got.ID.IsUnknown() || got.ID.ValueString() != "MyAgent" {
		t.Errorf("full fold must restore id from state, got %v", got.ID)
	}
	if got.CurrentStatus.IsUnknown() || got.CurrentStatus.ValueString() != "Running" {
		t.Errorf("full fold must restore current_status from state, got %v", got.CurrentStatus)
	}
	if got.DisplayName.IsUnknown() || got.DisplayName.ValueString() != "My Agent" ||
		got.Description.IsUnknown() || got.Description.ValueString() != "test service" ||
		got.Status.IsUnknown() || got.Status.ValueString() != "Running" {
		t.Errorf("full fold must keep/restore display_name/description/status, got %+v", got)
	}
	if got.Dependencies.IsUnknown() || got.Dependencies.IsNull() || len(got.Dependencies.Elements()) != 1 {
		t.Errorf("full fold must keep dependencies, got %v", got.Dependencies)
	}

	// Genuine rename: plan flows through untouched (still RequiresReplace).
	got = svc639RunModifyPlan(t,
		svc639FullObj("OtherAgent", true, nil),
		svc639FullObj("MyAgent", false, nil))
	if got.Name.ValueString() != "OtherAgent" {
		t.Errorf("genuine rename must be left untouched in ModifyPlan output, got %q", got.Name.ValueString())
	}
	if !got.ID.IsUnknown() || !got.CurrentStatus.IsUnknown() {
		t.Errorf("genuine rename must not restore computed attrs, got id=%v current_status=%v", got.ID, got.CurrentStatus)
	}

	// Null plan (destroy) and null state (create) are no-ops.
	nullRaw := tftypes.NewValue(serviceObjectType(), nil)
	if got := svc639RunModifyPlan(t, nullRaw, svc639FullObj("MyAgent", false, nil)); !got.Name.IsNull() && got.Name.ValueString() != "" {
		t.Errorf("null plan must be a no-op, got name %q", got.Name.ValueString())
	}
	if got := svc639RunModifyPlan(t, svc639FullObj("myagent", true, nil), nullRaw); got.Name.ValueString() != "myagent" {
		t.Errorf("null state must leave the plan untouched, got %q", got.Name.ValueString())
	}
}

// TestServiceModifyPlan_CaseOnlyGuardExhaustive_Issue639 (C1 guard proof):
// the fold fires ONLY when every other configured attribute is known and
// equal. Enumerated from windowsServiceModel / the schema (14 attributes):
// configured = display_name, description, binary_path, start_type, status,
// service_account, service_password, service_password_wo_version,
// dependencies (9, all looped below in both changed and unknown form);
// identity = name; pure-Computed = id, current_status (restored);
// deliberately excluded = service_password_wo (WriteOnly: rotation intent
// rides on the guarded wo_version) and timeouts (capability precedent).
func TestServiceModifyPlan_CaseOnlyGuardExhaustive_Issue639(t *testing.T) {
	unkStr := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	unkNum := tftypes.NewValue(tftypes.Number, tftypes.UnknownValue)
	unkList := tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, tftypes.UnknownValue)
	timeoutsObj := tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String, "read": tftypes.String, "update": tftypes.String, "delete": tftypes.String,
	}}, map[string]tftypes.Value{
		"create": tftypes.NewValue(tftypes.String, nil),
		"read":   svc639Str("5m"),
		"update": tftypes.NewValue(tftypes.String, nil),
		"delete": tftypes.NewValue(tftypes.String, nil),
	})

	cases := []struct {
		name     string
		extra    map[string]tftypes.Value
		wantFold bool
	}{
		{"display_name changed", map[string]tftypes.Value{"display_name": svc639Str("Other Display")}, false},
		{"description changed", map[string]tftypes.Value{"description": svc639Str("other")}, false},
		{"binary_path changed", map[string]tftypes.Value{"binary_path": svc639Str(`C:\Other\other.exe`)}, false},
		{"start_type changed", map[string]tftypes.Value{"start_type": svc639Str("Manual")}, false},
		{"status changed", map[string]tftypes.Value{"status": svc639Str("Stopped")}, false},
		{"service_account changed", map[string]tftypes.Value{"service_account": svc639Str(`NT AUTHORITY\NetworkService`)}, false},
		{"service_password changed", map[string]tftypes.Value{"service_password": svc639Str("plan-secret")}, false},
		{"service_password_wo_version changed", map[string]tftypes.Value{"service_password_wo_version": svc639Num(2)}, false},
		{"dependencies changed", map[string]tftypes.Value{"dependencies": svc639DepList("Dnscache")}, false},
		{"display_name unknown", map[string]tftypes.Value{"display_name": unkStr}, false},
		{"description unknown", map[string]tftypes.Value{"description": unkStr}, false},
		{"binary_path unknown", map[string]tftypes.Value{"binary_path": unkStr}, false},
		{"start_type unknown", map[string]tftypes.Value{"start_type": unkStr}, false},
		{"status unknown", map[string]tftypes.Value{"status": unkStr}, false},
		{"service_account unknown", map[string]tftypes.Value{"service_account": unkStr}, false},
		{"service_password unknown", map[string]tftypes.Value{"service_password": unkStr}, false},
		{"service_password_wo_version unknown", map[string]tftypes.Value{"service_password_wo_version": unkNum}, false},
		{"dependencies unknown", map[string]tftypes.Value{"dependencies": unkList}, false},
		// Deliberately excluded from the guard: the WriteOnly secret itself
		// (rotation is carried by the guarded wo_version above) and timeouts.
		{"service_password_wo set (excluded)", map[string]tftypes.Value{"service_password_wo": svc639Str("rotated-secret")}, true},
		{"timeouts changed (excluded)", map[string]tftypes.Value{"timeouts": timeoutsObj}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := svc639RunModifyPlan(t,
				svc639FullObj("myagent", true, tc.extra),
				svc639FullObj("MyAgent", false, nil))
			if tc.wantFold {
				if got.Name.ValueString() != "MyAgent" || got.ID.IsUnknown() || got.ID.ValueString() != "MyAgent" {
					t.Errorf("excluded-attr case must fold: name=%q id=%v", got.Name.ValueString(), got.ID)
				}
				return
			}
			if got.Name.ValueString() != "myagent" {
				t.Errorf("guarded change/unknown must block the fold: name=%q, want config spelling myagent", got.Name.ValueString())
			}
			if !got.ID.IsUnknown() || !got.CurrentStatus.IsUnknown() {
				t.Errorf("no-fold case must leave computed attrs untouched (unknown), got id=%v current_status=%v", got.ID, got.CurrentStatus)
			}
		})
	}
}

// TestServiceModelFromState_NameCasingPreserved_Issue639 (C2): the prior
// (config/state) name spelling wins for name when it EqualFolds the host
// name; canonical host casing lands in id only. Null/unknown/empty/different
// prior spellings fall back to the host spelling.
func TestServiceModelFromState_NameCasingPreserved_Issue639(t *testing.T) {
	host := &winclient.ServiceState{
		Name: "MyAgent", DisplayName: "My Agent", Description: "test service",
		BinaryPath: `C:\MyAgent\agent.exe`, StartType: "Automatic",
		CurrentStatus: "Running", ServiceAccount: "LocalSystem",
		Dependencies: []string{"Tcpip"},
	}
	for _, tc := range []struct {
		name      string
		priorName types.String
		wantName  string
	}{
		{"lowercase prior preserved", types.StringValue("myagent"), "myagent"},
		{"uppercase prior preserved", types.StringValue("MYAGENT"), "MYAGENT"},
		{"canonical prior preserved", types.StringValue("MyAgent"), "MyAgent"},
		{"null prior falls back to host", types.StringNull(), "MyAgent"},
		{"unknown prior falls back to host", types.StringUnknown(), "MyAgent"},
		{"empty prior falls back to host", types.StringValue(""), "MyAgent"},
		{"different prior falls back to host", types.StringValue("OtherAgent"), "MyAgent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := windowsServiceModel{Name: tc.priorName}
			got := modelFromState(host, prior)
			if got.Name.ValueString() != tc.wantName {
				t.Errorf("name = %q, want %q", got.Name.ValueString(), tc.wantName)
			}
			if got.ID.ValueString() != "MyAgent" {
				t.Errorf("id must carry canonical host casing, got %q", got.ID.ValueString())
			}
		})
	}
}
