// Package provider — unit tests for windows_local_user resource.
//
// These tests exercise validators, helpers, and CRUD handlers without SSH.
// A fakeLocalUserClient is injected into windowsLocalUserResource.user.
//
// Edge cases covered (aligned with spec EC-* identifiers):
//
//	EC-1  Create: name collision                    -> AlreadyExists diag
//	EC-2  Delete: builtin_account                   -> hard error diag
//	EC-3  Read: user disappears                     -> RemoveResource
//	EC-4  Read: case-fold name normalisation         -> prior name preserved
//	EC-5  Update: rename in place                   -> Rename called, SID stable
//	EC-6  Update: password rotation via wo_version  -> SetPassword called
//	EC-10 Validator: localUserNameValidator rules    -> whitespace / leading-space
//	EC-11 ImportState: SID vs name detection        -> ImportBySID / ImportByName
//	EC-13 Create: account_expires in the past        -> diagnostic error
//	EC-14 Validator: accountExpiresConflictValidator -> mutual exclusion
//	rfc3339Validator: invalid/valid timestamps
//	planToUserInput: field mapping
//	scalarAttrsChanged: changed / unchanged
//	addLocalUserDiag: both error paths
//	Schema: password sensitive, name required, sid computed
package provider

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// fakeLocalUserClient
// ---------------------------------------------------------------------------

type fakeLocalUserClient struct {
	createOut       *winclient.UserState
	createErr       error
	readOut         *winclient.UserState
	readErr         error
	updateOut       *winclient.UserState
	updateErr       error
	renameErr       error
	setPasswordErr  error
	enableErr       error
	disableErr      error
	deleteErr       error
	importByNameOut *winclient.UserState
	importByNameErr error
	importBySIDOut  *winclient.UserState
	importBySIDErr  error

	// Call capture
	lastRenameNewName      string
	lastSetPasswordSID     string
	enableCalled           bool
	disableCalled          bool
	lastDisableUnsafeAllow bool
	lastDeleteUnsafeAllow  bool
	deleteCalled           bool
}

func (f *fakeLocalUserClient) Create(_ context.Context, _ winclient.UserInput, _ string) (*winclient.UserState, error) {
	return f.createOut, f.createErr
}
func (f *fakeLocalUserClient) Read(_ context.Context, _ string) (*winclient.UserState, error) {
	return f.readOut, f.readErr
}
func (f *fakeLocalUserClient) Update(_ context.Context, _ string, _ winclient.UserInput) (*winclient.UserState, error) {
	return f.updateOut, f.updateErr
}
func (f *fakeLocalUserClient) Rename(_ context.Context, _ string, newName string) error {
	f.lastRenameNewName = newName
	return f.renameErr
}
func (f *fakeLocalUserClient) SetPassword(_ context.Context, sid string, _ string) error {
	f.lastSetPasswordSID = sid
	return f.setPasswordErr
}
func (f *fakeLocalUserClient) Enable(_ context.Context, _ string) error {
	f.enableCalled = true
	return f.enableErr
}
func (f *fakeLocalUserClient) Disable(_ context.Context, _ string, unsafeAllowLastAdminRemoval bool) error {
	f.disableCalled = true
	f.lastDisableUnsafeAllow = unsafeAllowLastAdminRemoval
	return f.disableErr
}
func (f *fakeLocalUserClient) Delete(_ context.Context, _ string, unsafeAllowLastAdminRemoval bool) error {
	f.deleteCalled = true
	f.lastDeleteUnsafeAllow = unsafeAllowLastAdminRemoval
	return f.deleteErr
}
func (f *fakeLocalUserClient) ImportByName(_ context.Context, _ string) (*winclient.UserState, error) {
	return f.importByNameOut, f.importByNameErr
}
func (f *fakeLocalUserClient) ImportBySID(_ context.Context, _ string) (*winclient.UserState, error) {
	return f.importBySIDOut, f.importBySIDErr
}

// ---------------------------------------------------------------------------
// tftypes helpers for local_user schema
// ---------------------------------------------------------------------------

func localUserObjectType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                              tftypes.String,
		"sid":                             tftypes.String,
		"name":                            tftypes.String,
		"full_name":                       tftypes.String,
		"description":                     tftypes.String,
		"password":                        tftypes.String,
		"password_wo":                     tftypes.String,
		"password_wo_version":             tftypes.Number,
		"enabled":                         tftypes.Bool,
		"password_never_expires":          tftypes.Bool,
		"user_may_not_change_password":    tftypes.Bool,
		"account_never_expires":           tftypes.Bool,
		"account_expires":                 tftypes.String,
		"last_logon":                      tftypes.String,
		"password_last_set":               tftypes.String,
		"principal_source":                tftypes.String,
		"unsafe_allow_last_admin_removal": tftypes.Bool,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

// luTimeoutsValue builds a `timeouts {}` value carrying a duration for one
// named operation (create/read/update/delete), the rest null.
func luTimeoutsValue(op, d string) tftypes.Value {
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

// luNullTimeoutsValue is the absent value for the `timeouts {}` block.
func luNullTimeoutsValue() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

// luObj builds a complete tftypes.Value with sensible defaults and optional overrides.
func luObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := map[string]tftypes.Value{
		"id":                              tftypes.NewValue(tftypes.String, nil),
		"sid":                             tftypes.NewValue(tftypes.String, nil),
		"name":                            tftypes.NewValue(tftypes.String, "alice"),
		"full_name":                       tftypes.NewValue(tftypes.String, ""),
		"description":                     tftypes.NewValue(tftypes.String, ""),
		"password":                        tftypes.NewValue(tftypes.String, "P@ssw0rd!"),
		"password_wo":                     tftypes.NewValue(tftypes.String, nil),
		"password_wo_version":             tftypes.NewValue(tftypes.Number, nil),
		"enabled":                         tftypes.NewValue(tftypes.Bool, true),
		"password_never_expires":          tftypes.NewValue(tftypes.Bool, false),
		"user_may_not_change_password":    tftypes.NewValue(tftypes.Bool, false),
		"account_never_expires":           tftypes.NewValue(tftypes.Bool, true),
		"account_expires":                 tftypes.NewValue(tftypes.String, nil),
		"last_logon":                      tftypes.NewValue(tftypes.String, nil),
		"password_last_set":               tftypes.NewValue(tftypes.String, nil),
		"principal_source":                tftypes.NewValue(tftypes.String, nil),
		"unsafe_allow_last_admin_removal": tftypes.NewValue(tftypes.Bool, false),
		"timeouts":                        luNullTimeoutsValue(),
	}
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(localUserObjectType(), base)
}

func okUserState(name string) *winclient.UserState {
	return &winclient.UserState{
		Name:                     name,
		SID:                      "S-1-5-21-111-222-333-1001",
		FullName:                 "",
		Description:              "",
		Enabled:                  true,
		PasswordNeverExpires:     false,
		UserMayNotChangePassword: false,
		AccountNeverExpires:      true,
		AccountExpires:           "",
		LastLogon:                "",
		PasswordLastSet:          "",
		PrincipalSource:          "Local",
	}
}

func luDiagDetails(d diag.Diagnostics) []string {
	out := make([]string, 0, len(d))
	for _, x := range d {
		out = append(out, x.Summary()+" / "+x.Detail())
	}
	return out
}

func luValidatorStringReq(val string) validator.StringRequest {
	return validator.StringRequest{
		Path:        path.Root("name"),
		ConfigValue: types.StringValue(val),
	}
}

func luNullValidatorStringReq() validator.StringRequest {
	return validator.StringRequest{
		Path:        path.Root("name"),
		ConfigValue: types.StringNull(),
	}
}

// ---------------------------------------------------------------------------
// Metadata + Schema
// ---------------------------------------------------------------------------

func TestLocalUserMetadata(t *testing.T) {
	r := &windowsLocalUserResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_local_user" {
		t.Errorf("TypeName = %q, want windows_local_user", resp.TypeName)
	}
}

func TestLocalUserSchema_HasRequiredAttributes(t *testing.T) {
	s := windowsLocalUserSchemaDefinition(context.Background())
	want := []string{
		"id", "sid", "name", "full_name", "description", "password",
		"password_wo", "password_wo_version", "enabled", "password_never_expires",
		"user_may_not_change_password", "account_never_expires",
		"account_expires", "last_logon", "password_last_set", "principal_source",
		"unsafe_allow_last_admin_removal", "timeouts",
	}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
}

func TestLocalUserSchema_PasswordIsSensitive(t *testing.T) {
	s := windowsLocalUserSchemaDefinition(context.Background())
	pwAttr, ok := s.Attributes["password"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("password attr is not StringAttribute")
	}
	if !pwAttr.Sensitive {
		t.Error("password attribute must be Sensitive (ADR-LU-3)")
	}
}

// TestLocalUserSchema_PasswordIsDeprecated locks the deprecation contract on
// the legacy state-persisted `password`. Tier 3 introduced `password_wo` as
// the recommended successor; the deprecation message is the only surface
// where Terraform CLI tells operators to migrate.
func TestLocalUserSchema_PasswordIsDeprecated(t *testing.T) {
	s := windowsLocalUserSchemaDefinition(context.Background())
	pwAttr, ok := s.Attributes["password"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("password attr is not StringAttribute")
	}
	if pwAttr.DeprecationMessage == "" {
		t.Error("password must carry a non-empty DeprecationMessage pointing at password_wo")
	}
	if !strings.Contains(pwAttr.DeprecationMessage, "password_wo") {
		t.Errorf("DeprecationMessage must mention `password_wo`, got: %q", pwAttr.DeprecationMessage)
	}
}

// TestLocalUserSchema_PasswordWoIsWriteOnly is the load-bearing assertion of
// Tier 3 on this resource. The framework guarantees that a WriteOnly+
// Sensitive attribute is dropped from state by resp.State.Set; if either
// flag regresses, we silently leak the plaintext into terraform.tfstate.
func TestLocalUserSchema_PasswordWoIsWriteOnly(t *testing.T) {
	s := windowsLocalUserSchemaDefinition(context.Background())
	pwAttr, ok := s.Attributes["password_wo"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("password_wo attr is not StringAttribute")
	}
	if !pwAttr.WriteOnly {
		t.Error("password_wo must be WriteOnly (Tier 3 contract: no state persistence)")
	}
	if !pwAttr.Sensitive {
		t.Error("password_wo must be Sensitive in addition to WriteOnly")
	}
	if !pwAttr.Optional {
		t.Error("password_wo must be Optional (mutually exclusive with password)")
	}
	if pwAttr.Required {
		t.Error("password_wo must NOT be Required (creates a hard incompatibility with the legacy `password` path)")
	}
}

// TestSchema_LocalUserPasswordWO_AlsoRequiresVersion mirrors
// TestSchema_ServicePasswordWO_AlsoRequiresVersion (issue #569): a WriteOnly
// password without its rotation counter can never be rotated, because
// Terraform cannot diff the plaintext.
func TestSchema_LocalUserPasswordWO_AlsoRequiresVersion(t *testing.T) {
	s := windowsLocalUserSchemaDefinition(context.Background())
	a, ok := s.Attributes["password_wo"]
	if !ok {
		t.Fatal("schema missing password_wo")
	}
	wo, ok := a.(rschema.StringAttribute)
	if !ok {
		t.Fatalf("password_wo must be a StringAttribute, got %T", a)
	}
	found := false
	for _, v := range wo.Validators {
		if strings.Contains(v.Description(context.Background()), "password_wo_version") {
			found = true
		}
	}
	if !found {
		t.Error("password_wo must AlsoRequires password_wo_version (windows_service service_password_wo precedent)")
	}
	if !strings.Contains(wo.MarkdownDescription, "requires `password_wo_version`") {
		t.Errorf("password_wo description must state that it requires password_wo_version, got: %q", wo.MarkdownDescription)
	}
}

// TestLocalUserPasswordWO_ValidatorRequiresVersion exercises the
// password_wo validators as the framework would at plan time
// (validator.StringRequest carrying the full tfsdk.Config): password_wo set
// with password_wo_version absent from config must error, while a present
// version (any value — presence, not magnitude, is what AlsoRequires checks)
// or an unset password_wo must pass.
func TestLocalUserPasswordWO_ValidatorRequiresVersion(t *testing.T) {
	s := windowsLocalUserSchemaDefinition(context.Background())
	validators := secretAttrValidators(t, s, "password_wo")
	secret := "P@ssw0rd!"
	version := int64(1)
	cases := []struct {
		name    string
		wo      *string
		version *int64
		wantErr bool
	}{
		{name: "password_wo without version", wo: &secret, version: nil, wantErr: true},
		{name: "password_wo with version", wo: &secret, version: &version},
		{name: "password_wo unset without version"},
		{name: "password_wo unset with version", version: &version},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			woVal := tftypes.NewValue(tftypes.String, nil)
			configValue := types.StringNull()
			if tc.wo != nil {
				woVal = tftypes.NewValue(tftypes.String, *tc.wo)
				configValue = types.StringValue(*tc.wo)
			}
			verVal := tftypes.NewValue(tftypes.Number, nil)
			if tc.version != nil {
				verVal = tftypes.NewValue(tftypes.Number, *tc.version)
			}
			cfg := tfsdk.Config{Schema: s, Raw: luObj(map[string]tftypes.Value{
				"password":            tftypes.NewValue(tftypes.String, nil),
				"password_wo":         woVal,
				"password_wo_version": verVal,
			})}
			resp := &validator.StringResponse{}
			req := validator.StringRequest{
				Path:           path.Root("password_wo"),
				PathExpression: path.MatchRoot("password_wo"),
				Config:         cfg,
				ConfigValue:    configValue,
			}
			for _, v := range validators {
				v.ValidateString(context.Background(), req, resp)
			}
			if gotErr := resp.Diagnostics.HasError(); gotErr != tc.wantErr {
				t.Errorf("HasError() = %t, want %t; diagnostics: %v", gotErr, tc.wantErr, resp.Diagnostics)
			}
			if tc.wantErr && resp.Diagnostics.HasError() && !strings.Contains(resp.Diagnostics[0].Detail(), "password_wo_version") {
				t.Errorf("error must name password_wo_version, got: %q", resp.Diagnostics[0].Detail())
			}
		})
	}
}

// TestLocalUserSchema_AccountExpiresIsObserved (issue #322): account_expires
// is filled by Read from Windows even when unconfigured, so it is
// Optional+Computed with UseStateForUnknown — an unconfigured value keeps
// its prior state instead of planning unknown and failing with
// "inconsistent result after apply".
func TestLocalUserSchema_AccountExpiresIsObserved(t *testing.T) {
	s := windowsLocalUserSchemaDefinition(context.Background())
	aeAttr, ok := s.Attributes["account_expires"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("account_expires attr is not StringAttribute")
	}
	if !aeAttr.Optional || !aeAttr.Computed {
		t.Error("account_expires must be Optional+Computed")
	}
	if len(aeAttr.PlanModifiers) != 1 || !reflect.DeepEqual(aeAttr.PlanModifiers[0], stringplanmodifier.UseStateForUnknown()) {
		t.Errorf("account_expires must carry exactly UseStateForUnknown, got %v", aeAttr.PlanModifiers)
	}
}

// TestLocalUserConfigValidators_ConflictsPasswordAndPasswordWo asserts that
// the resource declares the cross-attribute exclusion. Without it, a user
// could set both attributes and the provider would silently pick one,
// leaking plaintext into state via the legacy field while the operator
// believed they were on the WriteOnly path.
func TestLocalUserConfigValidators_ConflictsPasswordAndPasswordWo(t *testing.T) {
	r := &windowsLocalUserResource{}
	validators := r.ConfigValidators(context.Background())
	if len(validators) == 0 {
		t.Fatal("expected at least one ConfigValidator (password vs password_wo conflict)")
	}
	// Smoke check via Description — we don't introspect the validator's
	// internal state because resourcevalidator.Conflicting is opaque; the
	// description is the public contract.
	found := false
	for _, v := range validators {
		desc := v.Description(context.Background())
		if strings.Contains(desc, "password") && strings.Contains(desc, "password_wo") {
			found = true
			break
		}
	}
	if !found {
		t.Error("no ConfigValidator description mentions both `password` and `password_wo` together")
	}
}

func TestLocalUserSchema_NameIsRequired(t *testing.T) {
	s := windowsLocalUserSchemaDefinition(context.Background())
	nameAttr, ok := s.Attributes["name"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("name attr is not StringAttribute")
	}
	if !nameAttr.Required {
		t.Error("name must be Required")
	}
	// name must NOT have RequiresReplace (renames are in-place, EC-5)
	for _, pm := range nameAttr.PlanModifiers {
		desc := strings.ToLower(pm.Description(context.Background()) + pm.MarkdownDescription(context.Background()))
		if strings.Contains(desc, "replace") || strings.Contains(desc, "recreate") {
			t.Error("name must NOT have RequiresReplace modifier (EC-5)")
		}
	}
}

func TestLocalUserSchema_SIDIsComputed(t *testing.T) {
	s := windowsLocalUserSchemaDefinition(context.Background())
	sidAttr, ok := s.Attributes["sid"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("sid attr is not StringAttribute")
	}
	if !sidAttr.Computed {
		t.Error("sid must be Computed")
	}
	if sidAttr.Required || sidAttr.Optional {
		t.Error("sid must not be Required or Optional")
	}
}

func TestLocalUserSchema_ResourceLevelCall(t *testing.T) {
	r := &windowsLocalUserResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if len(resp.Schema.Attributes) == 0 {
		t.Error("Schema() produced empty schema")
	}
}

// ---------------------------------------------------------------------------
// localUserNameValidator
// ---------------------------------------------------------------------------

func TestLocalUserNameValidator_Description(t *testing.T) {
	v := localUserNameValidator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description must not be empty")
	}
	if v.MarkdownDescription(context.Background()) == "" {
		t.Error("MarkdownDescription must not be empty")
	}
}

func TestLocalUserNameValidator_Null_Skipped(t *testing.T) {
	v := localUserNameValidator{}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), luNullValidatorStringReq(), resp)
	if resp.Diagnostics.HasError() {
		t.Error("null value should not produce errors")
	}
}

func TestLocalUserNameValidator_WhitespaceOnly(t *testing.T) {
	v := localUserNameValidator{}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), luValidatorStringReq("   "), resp)
	if !resp.Diagnostics.HasError() {
		t.Error("whitespace-only name must produce error (EC-10)")
	}
}

func TestLocalUserNameValidator_LeadingSpace(t *testing.T) {
	v := localUserNameValidator{}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), luValidatorStringReq(" alice"), resp)
	if !resp.Diagnostics.HasError() {
		t.Error("leading-space name must produce error (EC-10)")
	}
}

func TestLocalUserNameValidator_TrailingSpace(t *testing.T) {
	v := localUserNameValidator{}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), luValidatorStringReq("alice "), resp)
	if !resp.Diagnostics.HasError() {
		t.Error("trailing-space name must produce error (EC-10)")
	}
}

func TestLocalUserNameValidator_ValidName(t *testing.T) {
	v := localUserNameValidator{}
	for _, name := range []string{"alice", "svc-backup", "JDoe", "user123"} {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), luValidatorStringReq(name), resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("valid name %q should not produce error: %v", name, luDiagDetails(resp.Diagnostics))
		}
	}
}

// ---------------------------------------------------------------------------
// rfc3339Validator
// ---------------------------------------------------------------------------

func TestRFC3339Validator_Description(t *testing.T) {
	v := rfc3339Validator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description must not be empty")
	}
	if v.MarkdownDescription(context.Background()) == "" {
		t.Error("MarkdownDescription must not be empty")
	}
}

func TestRFC3339Validator_Null_Skipped(t *testing.T) {
	v := rfc3339Validator{}
	req := validator.StringRequest{
		Path:        path.Root("account_expires"),
		ConfigValue: types.StringNull(),
	}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("null value should not produce error")
	}
}

func TestRFC3339Validator_EmptyString_Rejected(t *testing.T) {
	v := rfc3339Validator{}
	req := validator.StringRequest{
		Path:        path.Root("account_expires"),
		ConfigValue: types.StringValue(""),
	}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("empty string must produce an error")
	}
	joined := strings.Join(luDiagDetails(resp.Diagnostics), "\n")
	if !strings.Contains(joined, "must not be empty") {
		t.Errorf("diagnostic must say the value must not be empty: %v", luDiagDetails(resp.Diagnostics))
	}
	if !strings.Contains(joined, "omit the attribute") {
		t.Errorf("diagnostic must guide to omit the attribute: %v", luDiagDetails(resp.Diagnostics))
	}
}

func TestRFC3339Validator_ValidTimestamp(t *testing.T) {
	v := rfc3339Validator{}
	for _, ts := range []string{
		"2027-12-31T23:59:59Z",
		"2028-01-01T00:00:00+02:00",
		"2030-06-15T12:00:00-05:00",
	} {
		req := validator.StringRequest{
			Path:        path.Root("account_expires"),
			ConfigValue: types.StringValue(ts),
		}
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("valid RFC3339 %q should not produce error", ts)
		}
	}
}

func TestRFC3339Validator_InvalidTimestamp(t *testing.T) {
	v := rfc3339Validator{}
	for _, ts := range []string{
		"not-a-date",
		"2027/12/31",
		"2027-13-01T00:00:00Z",
	} {
		req := validator.StringRequest{
			Path:        path.Root("account_expires"),
			ConfigValue: types.StringValue(ts),
		}
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("invalid timestamp %q should produce error", ts)
		}
	}
}

// ---------------------------------------------------------------------------
// accountExpiresConflictValidator
// ---------------------------------------------------------------------------

func TestAccountExpiresConflictValidator_Description(t *testing.T) {
	v := accountExpiresConflictValidator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description must not be empty")
	}
	if v.MarkdownDescription(context.Background()) == "" {
		t.Error("MarkdownDescription must not be empty")
	}
}

func TestAccountExpiresConflictValidator_NullValue_Skipped(t *testing.T) {
	v := accountExpiresConflictValidator{}
	s := windowsLocalUserSchemaDefinition(context.Background())
	rawCfg := luObj(nil)
	cfg := tfsdk.Config{Schema: s, Raw: rawCfg}
	req := validator.StringRequest{
		Path:        path.Root("account_expires"),
		ConfigValue: types.StringNull(),
		Config:      cfg,
	}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("null account_expires must not produce error")
	}
}

func TestAccountExpiresConflictValidator_NeverExpiresTrue_WithExpires_Fails(t *testing.T) {
	v := accountExpiresConflictValidator{}
	s := windowsLocalUserSchemaDefinition(context.Background())
	rawCfg := luObj(map[string]tftypes.Value{
		"account_never_expires": tftypes.NewValue(tftypes.Bool, true),
		"account_expires":       tftypes.NewValue(tftypes.String, "2027-12-31T23:59:59Z"),
	})
	cfg := tfsdk.Config{Schema: s, Raw: rawCfg}
	req := validator.StringRequest{
		Path:        path.Root("account_expires"),
		ConfigValue: types.StringValue("2027-12-31T23:59:59Z"),
		Config:      cfg,
	}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("account_expires with account_never_expires=true must produce error (EC-14)")
	}
}

func TestAccountExpiresConflictValidator_EmptyStringWithNeverExpiresTrue_Fails(t *testing.T) {
	v := accountExpiresConflictValidator{}
	s := windowsLocalUserSchemaDefinition(context.Background())
	rawCfg := luObj(map[string]tftypes.Value{
		"account_never_expires": tftypes.NewValue(tftypes.Bool, true),
		"account_expires":       tftypes.NewValue(tftypes.String, ""),
	})
	cfg := tfsdk.Config{Schema: s, Raw: rawCfg}
	req := validator.StringRequest{
		Path:        path.Root("account_expires"),
		ConfigValue: types.StringValue(""),
		Config:      cfg,
	}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("empty account_expires with account_never_expires=true must produce error (EC-14)")
	}
}

func TestAccountExpiresConflictValidator_NeverExpiresFalse_WithExpires_OK(t *testing.T) {
	v := accountExpiresConflictValidator{}
	s := windowsLocalUserSchemaDefinition(context.Background())
	rawCfg := luObj(map[string]tftypes.Value{
		"account_never_expires": tftypes.NewValue(tftypes.Bool, false),
		"account_expires":       tftypes.NewValue(tftypes.String, "2027-12-31T23:59:59Z"),
	})
	cfg := tfsdk.Config{Schema: s, Raw: rawCfg}
	req := validator.StringRequest{
		Path:        path.Root("account_expires"),
		ConfigValue: types.StringValue("2027-12-31T23:59:59Z"),
		Config:      cfg,
	}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("account_expires with account_never_expires=false must be OK: %v", luDiagDetails(resp.Diagnostics))
	}
}

// ---------------------------------------------------------------------------
// planToUserInput
// ---------------------------------------------------------------------------

func TestPlanToUserInput(t *testing.T) {
	m := windowsLocalUserModel{
		Name:                     types.StringValue("alice"),
		FullName:                 types.StringValue("Alice"),
		Description:              types.StringValue("desc"),
		PasswordNeverExpires:     types.BoolValue(true),
		UserMayNotChangePassword: types.BoolValue(true),
		AccountNeverExpires:      types.BoolValue(false),
		AccountExpires:           types.StringValue("2028-01-01T00:00:00Z"),
		Enabled:                  types.BoolValue(true),
	}
	input := planToUserInput(m)
	if input.Name != "alice" {
		t.Errorf("Name = %q", input.Name)
	}
	if input.FullName != "Alice" {
		t.Errorf("FullName = %q", input.FullName)
	}
	if input.Description != "desc" {
		t.Errorf("Description = %q", input.Description)
	}
	if !input.PasswordNeverExpires {
		t.Error("PasswordNeverExpires must be true")
	}
	if !input.UserMayNotChangePassword {
		t.Error("UserMayNotChangePassword must be true")
	}
	if input.AccountNeverExpires {
		t.Error("AccountNeverExpires must be false")
	}
	if input.AccountExpires != "2028-01-01T00:00:00Z" {
		t.Errorf("AccountExpires = %q", input.AccountExpires)
	}
	if !input.Enabled {
		t.Error("Enabled must be true")
	}
}

func TestPlanToUserInput_Defaults(t *testing.T) {
	m := windowsLocalUserModel{
		Name:                     types.StringValue("u"),
		FullName:                 types.StringValue(""),
		Description:              types.StringValue(""),
		PasswordNeverExpires:     types.BoolValue(false),
		UserMayNotChangePassword: types.BoolValue(false),
		AccountNeverExpires:      types.BoolValue(true),
		AccountExpires:           types.StringNull(),
		Enabled:                  types.BoolValue(true),
	}
	input := planToUserInput(m)
	if input.AccountExpires != "" {
		t.Errorf("AccountExpires must be empty for null, got %q", input.AccountExpires)
	}
	if !input.AccountNeverExpires {
		t.Error("AccountNeverExpires must be true")
	}
}

// ---------------------------------------------------------------------------
// scalarAttrsChanged
// ---------------------------------------------------------------------------

func makeModel(desc string, pne, umcp, ane bool, ae string) windowsLocalUserModel {
	m := windowsLocalUserModel{
		Name:                     types.StringValue("u"),
		FullName:                 types.StringValue(""),
		Description:              types.StringValue(desc),
		PasswordNeverExpires:     types.BoolValue(pne),
		UserMayNotChangePassword: types.BoolValue(umcp),
		AccountNeverExpires:      types.BoolValue(ane),
		Enabled:                  types.BoolValue(true),
	}
	if ae != "" {
		m.AccountExpires = types.StringValue(ae)
	} else {
		m.AccountExpires = types.StringNull()
	}
	return m
}

func TestScalarAttrsChanged_Unchanged(t *testing.T) {
	m := makeModel("desc", false, false, true, "")
	if scalarAttrsChanged(m, m) {
		t.Error("identical models must not report scalar change")
	}
}

func TestScalarAttrsChanged_DescriptionChanged(t *testing.T) {
	plan := makeModel("new-desc", false, false, true, "")
	prior := makeModel("old-desc", false, false, true, "")
	if !scalarAttrsChanged(plan, prior) {
		t.Error("description change must be detected")
	}
}

func TestScalarAttrsChanged_PNEChanged(t *testing.T) {
	plan := makeModel("d", true, false, true, "")
	prior := makeModel("d", false, false, true, "")
	if !scalarAttrsChanged(plan, prior) {
		t.Error("password_never_expires change must be detected")
	}
}

func TestScalarAttrsChanged_UMCPChanged(t *testing.T) {
	plan := makeModel("d", false, true, true, "")
	prior := makeModel("d", false, false, true, "")
	if !scalarAttrsChanged(plan, prior) {
		t.Error("user_may_not_change_password change must be detected")
	}
}

func TestScalarAttrsChanged_ANEChanged(t *testing.T) {
	plan := makeModel("d", false, false, false, "2028-01-01T00:00:00Z")
	prior := makeModel("d", false, false, true, "")
	if !scalarAttrsChanged(plan, prior) {
		t.Error("account_never_expires change must be detected")
	}
}

func TestScalarAttrsChanged_AccountExpiresChanged(t *testing.T) {
	plan := makeModel("d", false, false, false, "2029-01-01T00:00:00Z")
	prior := makeModel("d", false, false, false, "2028-01-01T00:00:00Z")
	if !scalarAttrsChanged(plan, prior) {
		t.Error("account_expires change must be detected")
	}
}

// ---------------------------------------------------------------------------
// addLocalUserDiag
// ---------------------------------------------------------------------------

func TestAddLocalUserDiag_LocalUserError(t *testing.T) {
	var diags diag.Diagnostics
	err := winclient.NewLocalUserError(winclient.LocalUserErrorPermission, "access denied", nil,
		map[string]string{"host": "win01"})
	addLocalUserDiag(&diags, "Delete failed", err)
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
	found := false
	for _, d := range diags {
		if d.Summary() == "Delete failed" {
			found = true
			if !strings.Contains(d.Detail(), "access denied") {
				t.Errorf("detail missing message: %q", d.Detail())
			}
			if !strings.Contains(d.Detail(), "permission_denied") {
				t.Errorf("detail missing kind: %q", d.Detail())
			}
		}
	}
	if !found {
		t.Error("expected diagnostic with summary 'Delete failed'")
	}
}

func TestAddLocalUserDiag_PlainError(t *testing.T) {
	var diags diag.Diagnostics
	addLocalUserDiag(&diags, "Oops", errSimple("some plain error"))
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
	if !strings.Contains(luDiagDetails(diags)[0], "some plain error") {
		t.Errorf("detail missing message: %v", luDiagDetails(diags))
	}
}

func TestAddLocalUserDiag_WithCause(t *testing.T) {
	var diags diag.Diagnostics
	err := winclient.NewLocalUserError(winclient.LocalUserErrorUnknown,
		"SSH transport error during \"read\"", errors.New("winclient: dial: connection refused"),
		map[string]string{"host": "win01"})
	addLocalUserDiag(&diags, "Read failed", err)
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
	if !strings.Contains(luDiagDetails(diags)[0], "winclient: dial") {
		t.Errorf("detail missing cause: %v", luDiagDetails(diags))
	}
}

// errSimple implements the error interface for plain errors without winclient.
type errSimple string

func (e errSimple) Error() string { return string(e) }

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestLocalUserResource_Configure_NilData(t *testing.T) {
	r := &windowsLocalUserResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Error("nil ProviderData must not produce error")
	}
}

func TestLocalUserResource_Configure_WrongType(t *testing.T) {
	r := &windowsLocalUserResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong ProviderData type must produce error")
	}
}

// ---------------------------------------------------------------------------
// Create handler — happy path + EC-1 + EC-13 + no password diag
// ---------------------------------------------------------------------------

func TestLocalUserCreate_HappyPath(t *testing.T) {
	fake := &fakeLocalUserClient{
		createOut: okUserState("alice"),
		readOut:   okUserState("alice"),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawPlan := luObj(nil)
	plan := tfsdk.Plan{Schema: s, Raw: rawPlan}
	req := resource.CreateRequest{Plan: plan}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}

	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create() unexpected errors: %v", luDiagDetails(resp.Diagnostics))
	}
}

func TestLocalUserCreate_EC1_AlreadyExists(t *testing.T) {
	fake := &fakeLocalUserClient{
		createErr: winclient.NewLocalUserError(winclient.LocalUserErrorAlreadyExists,
			"user already exists", nil, nil),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawPlan := luObj(nil)
	plan := tfsdk.Plan{Schema: s, Raw: rawPlan}
	req := resource.CreateRequest{Plan: plan}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}

	r.Create(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected already_exists diagnostic")
	}
}

func TestLocalUserCreate_EC13_PastAccountExpires(t *testing.T) {
	fake := &fakeLocalUserClient{}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	past := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	rawPlan := luObj(map[string]tftypes.Value{
		"account_never_expires": tftypes.NewValue(tftypes.Bool, false),
		"account_expires":       tftypes.NewValue(tftypes.String, past),
	})
	plan := tfsdk.Plan{Schema: s, Raw: rawPlan}
	req := resource.CreateRequest{Plan: plan}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}

	r.Create(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error for past account_expires (EC-13)")
	}
}

func TestLocalUserCreate_NoPassword_Error(t *testing.T) {
	fake := &fakeLocalUserClient{}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawPlan := luObj(map[string]tftypes.Value{
		"password": tftypes.NewValue(tftypes.String, nil), // null password
	})
	plan := tfsdk.Plan{Schema: s, Raw: rawPlan}
	req := resource.CreateRequest{Plan: plan}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}

	r.Create(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error for missing password at Create")
	}
}

// ---------------------------------------------------------------------------
// Read handler — EC-3 drift + EC-4 case-fold
// ---------------------------------------------------------------------------

func TestLocalUserRead_EC3_UserDisappeared(t *testing.T) {
	fake := &fakeLocalUserClient{readOut: nil, readErr: nil}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawState := luObj(map[string]tftypes.Value{
		"sid": tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
	})
	st := tfsdk.State{Schema: s, Raw: rawState}
	req := resource.ReadRequest{State: st}
	resp := &resource.ReadResponse{State: st}

	r.Read(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read EC-3 must not produce error: %v", luDiagDetails(resp.Diagnostics))
	}
	// State should be removed (Raw becomes null)
	if !resp.State.Raw.IsNull() {
		t.Error("state must be removed when user is nil (EC-3)")
	}
}

func TestLocalUserRead_EC4_CaseFoldName(t *testing.T) {
	fake := &fakeLocalUserClient{
		readOut: okUserState("ALICE"), // Windows uppercase
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawState := luObj(map[string]tftypes.Value{
		"sid":  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":   tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"name": tftypes.NewValue(tftypes.String, "alice"), // prior state lowercase
	})
	st := tfsdk.State{Schema: s, Raw: rawState}
	req := resource.ReadRequest{State: st}
	resp := &resource.ReadResponse{State: st}

	r.Read(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read EC-4 must not produce error: %v", luDiagDetails(resp.Diagnostics))
	}

	// Extract the name from the new state
	var newState windowsLocalUserModel
	resp.State.Get(context.Background(), &newState)
	// EC-4: prior state name (lowercase) must be preserved
	if newState.Name.ValueString() != "alice" {
		t.Errorf("EC-4: name must be prior state 'alice', got %q", newState.Name.ValueString())
	}
}

func TestLocalUserRead_Error(t *testing.T) {
	fake := &fakeLocalUserClient{
		readErr: winclient.NewLocalUserError(winclient.LocalUserErrorPermission, "access denied", nil, nil),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawState := luObj(map[string]tftypes.Value{
		"sid": tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
	})
	st := tfsdk.State{Schema: s, Raw: rawState}
	req := resource.ReadRequest{State: st}
	resp := &resource.ReadResponse{State: st}

	r.Read(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for read failure")
	}
}

// ---------------------------------------------------------------------------
// Update handler — rename + scalar + password rotation + enable/disable
// ---------------------------------------------------------------------------

func TestLocalUserUpdate_Rename(t *testing.T) {
	fake := &fakeLocalUserClient{
		renameErr: nil,
		readOut:   okUserState("alice-new"),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawPlan := luObj(map[string]tftypes.Value{
		"sid":  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":   tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"name": tftypes.NewValue(tftypes.String, "alice-new"),
	})
	rawState := luObj(map[string]tftypes.Value{
		"sid":  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":   tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"name": tftypes.NewValue(tftypes.String, "alice"),
	})

	req := resource.UpdateRequest{
		Plan:  tfsdk.Plan{Schema: s, Raw: rawPlan},
		State: tfsdk.State{Schema: s, Raw: rawState},
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: rawState}}

	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update Rename unexpected errors: %v", luDiagDetails(resp.Diagnostics))
	}
	if fake.lastRenameNewName != "alice-new" {
		t.Errorf("Rename called with %q, want alice-new", fake.lastRenameNewName)
	}
}

func TestLocalUserUpdate_PasswordRotation(t *testing.T) {
	fake := &fakeLocalUserClient{
		readOut: okUserState("alice"),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	// wo_version changed from 1 to 2
	rawPlan := luObj(map[string]tftypes.Value{
		"sid":                 tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":                  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"password_wo_version": tftypes.NewValue(tftypes.Number, 2),
	})
	rawState := luObj(map[string]tftypes.Value{
		"sid":                 tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":                  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"name":                tftypes.NewValue(tftypes.String, "alice"),
		"password_wo_version": tftypes.NewValue(tftypes.Number, 1),
	})

	req := resource.UpdateRequest{
		Plan:  tfsdk.Plan{Schema: s, Raw: rawPlan},
		State: tfsdk.State{Schema: s, Raw: rawState},
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: rawState}}

	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update PasswordRotation unexpected errors: %v", luDiagDetails(resp.Diagnostics))
	}
	if fake.lastSetPasswordSID == "" {
		t.Error("SetPassword must have been called")
	}
}

func TestLocalUserUpdate_Enable(t *testing.T) {
	fake := &fakeLocalUserClient{
		readOut: okUserState("alice"),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawPlan := luObj(map[string]tftypes.Value{
		"sid":     tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":      tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"enabled": tftypes.NewValue(tftypes.Bool, true),
	})
	rawState := luObj(map[string]tftypes.Value{
		"sid":     tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":      tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"name":    tftypes.NewValue(tftypes.String, "alice"),
		"enabled": tftypes.NewValue(tftypes.Bool, false),
	})

	req := resource.UpdateRequest{
		Plan:  tfsdk.Plan{Schema: s, Raw: rawPlan},
		State: tfsdk.State{Schema: s, Raw: rawState},
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: rawState}}

	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update Enable unexpected errors: %v", luDiagDetails(resp.Diagnostics))
	}
	if !fake.enableCalled {
		t.Error("Enable must have been called")
	}
}

func TestLocalUserUpdate_Disable(t *testing.T) {
	fake := &fakeLocalUserClient{
		readOut: okUserState("alice"),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawPlan := luObj(map[string]tftypes.Value{
		"sid":     tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":      tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"enabled": tftypes.NewValue(tftypes.Bool, false),
	})
	rawState := luObj(map[string]tftypes.Value{
		"sid":     tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":      tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"name":    tftypes.NewValue(tftypes.String, "alice"),
		"enabled": tftypes.NewValue(tftypes.Bool, true),
	})

	req := resource.UpdateRequest{
		Plan:  tfsdk.Plan{Schema: s, Raw: rawPlan},
		State: tfsdk.State{Schema: s, Raw: rawState},
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: rawState}}

	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update Disable unexpected errors: %v", luDiagDetails(resp.Diagnostics))
	}
	if !fake.disableCalled {
		t.Error("Disable must have been called")
	}
}

// ---------------------------------------------------------------------------
// unsafe_allow_last_admin_removal (#645) — schema + threading
// ---------------------------------------------------------------------------

func TestLocalUserSchema_UnsafeAllowLastAdminRemovalDefaults(t *testing.T) {
	a, ok := windowsLocalUserSchemaDefinition(context.Background()).Attributes["unsafe_allow_last_admin_removal"].(rschema.BoolAttribute)
	if !ok {
		t.Fatalf("unsafe_allow_last_admin_removal must be a schema.BoolAttribute")
	}
	if !a.Optional || !a.Computed || a.Default == nil {
		t.Error("unsafe_allow_last_admin_removal must be Optional+Computed with a default (windows_firewall_profile precedent)")
	}
	if !strings.Contains(a.Description, "last_administrator") || !strings.Contains(a.Description, "S-1-5-32-544") {
		t.Errorf("description must document the guard and the Administrators SID, got: %q", a.Description)
	}
	if !unsafeAllowLastAdminRemoval(types.BoolValue(true)) {
		t.Error("explicit true must enable the opt-out")
	}
	if unsafeAllowLastAdminRemoval(types.BoolUnknown()) || unsafeAllowLastAdminRemoval(types.BoolNull()) || unsafeAllowLastAdminRemoval(types.BoolValue(false)) {
		t.Error("unknown/null/false must fail closed (opt-out off)")
	}
}

// TestLocalUserUpdate_DisableUnsafeAllowThreaded: the plan opt-out flows to
// the client Disable call and is preserved in state; an unknown plan value
// fails closed.
func TestLocalUserUpdate_DisableUnsafeAllowThreaded(t *testing.T) {
	cases := []struct {
		name           string
		planUnsafe     tftypes.Value
		wantClient     bool
		wantStateFalse bool
	}{
		{"explicit_true", tftypes.NewValue(tftypes.Bool, true), true, false},
		{"explicit_false", tftypes.NewValue(tftypes.Bool, false), false, true},
		{"unknown_fails_closed", tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue), false, true},
		{"null_fails_closed", tftypes.NewValue(tftypes.Bool, nil), false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeLocalUserClient{readOut: okUserState("alice")}
			r := &windowsLocalUserResource{user: fake}
			s := windowsLocalUserSchemaDefinition(context.Background())

			rawPlan := luObj(map[string]tftypes.Value{
				"sid":                             tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
				"id":                              tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
				"enabled":                         tftypes.NewValue(tftypes.Bool, false),
				"unsafe_allow_last_admin_removal": tc.planUnsafe,
			})
			rawState := luObj(map[string]tftypes.Value{
				"sid":     tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
				"id":      tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
				"name":    tftypes.NewValue(tftypes.String, "alice"),
				"enabled": tftypes.NewValue(tftypes.Bool, true),
			})

			req := resource.UpdateRequest{
				Plan:  tfsdk.Plan{Schema: s, Raw: rawPlan},
				State: tfsdk.State{Schema: s, Raw: rawState},
			}
			resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: rawState}}

			r.Update(context.Background(), req, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Update Disable unexpected errors: %v", luDiagDetails(resp.Diagnostics))
			}
			if !fake.disableCalled {
				t.Fatal("Disable must have been called")
			}
			if fake.lastDisableUnsafeAllow != tc.wantClient {
				t.Errorf("client Disable opt-out = %v, want %v", fake.lastDisableUnsafeAllow, tc.wantClient)
			}
			var m windowsLocalUserModel
			if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
				t.Fatalf("state decode: %v", diags)
			}
			if m.UnsafeAllowLastAdminRemoval.IsUnknown() || m.UnsafeAllowLastAdminRemoval.IsNull() {
				t.Errorf("state opt-out must be a known bool, got null=%v unknown=%v",
					m.UnsafeAllowLastAdminRemoval.IsNull(), m.UnsafeAllowLastAdminRemoval.IsUnknown())
			}
			if tc.wantStateFalse && m.UnsafeAllowLastAdminRemoval.ValueBool() {
				t.Error("state opt-out must be false (fail-closed/default)")
			}
			if !tc.wantStateFalse && !m.UnsafeAllowLastAdminRemoval.ValueBool() {
				t.Error("state opt-out must preserve the planned true")
			}
		})
	}
}

// TestLocalUserDelete_UnsafeAllowThreaded: the state opt-out flows to the
// client Delete call (explicit true lifts the guard; unknown fails closed).
func TestLocalUserDelete_UnsafeAllowThreaded(t *testing.T) {
	cases := []struct {
		name        string
		stateUnsafe tftypes.Value
		wantClient  bool
	}{
		{"explicit_true", tftypes.NewValue(tftypes.Bool, true), true},
		{"explicit_false", tftypes.NewValue(tftypes.Bool, false), false},
		{"unknown_fails_closed", tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue), false},
		{"null_fails_closed", tftypes.NewValue(tftypes.Bool, nil), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeLocalUserClient{}
			r := &windowsLocalUserResource{user: fake}
			s := windowsLocalUserSchemaDefinition(context.Background())

			rawState := luObj(map[string]tftypes.Value{
				"sid":                             tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
				"id":                              tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
				"unsafe_allow_last_admin_removal": tc.stateUnsafe,
			})
			st := tfsdk.State{Schema: s, Raw: rawState}
			req := resource.DeleteRequest{State: st}
			resp := &resource.DeleteResponse{}

			r.Delete(context.Background(), req, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Delete unexpected errors: %v", luDiagDetails(resp.Diagnostics))
			}
			if !fake.deleteCalled {
				t.Fatal("client Delete must have been called")
			}
			if fake.lastDeleteUnsafeAllow != tc.wantClient {
				t.Errorf("client Delete opt-out = %v, want %v", fake.lastDeleteUnsafeAllow, tc.wantClient)
			}
		})
	}
}

// TestLocalUserDelete_LastAdministratorDiagnostic pins C5 at the provider
// layer: a last_administrator client error surfaces naming the account,
// the Administrators group and the opt-out attribute.
func TestLocalUserDelete_LastAdministratorDiagnostic(t *testing.T) {
	fake := &fakeLocalUserClient{
		deleteErr: winclient.NewLocalUserError(winclient.LocalUserErrorLastAdministrator,
			"refusing to delete local user 'alice' (SID: S-1-5-21-111-222-333-1001): it is the sole remaining enabled local administrator of the Administrators group (S-1-5-32-544). Set unsafe_allow_last_admin_removal = true to proceed anyway. Nothing was applied.",
			nil, map[string]string{"group_sid": "S-1-5-32-544", "sid": "S-1-5-21-111-222-333-1001", "name": "alice"}),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawState := luObj(map[string]tftypes.Value{
		"sid":  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":   tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"name": tftypes.NewValue(tftypes.String, "alice"),
	})
	st := tfsdk.State{Schema: s, Raw: rawState}
	req := resource.DeleteRequest{State: st}
	resp := &resource.DeleteResponse{}

	r.Delete(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected last_administrator diagnostic")
	}
	joined := strings.Join(luDiagDetails(resp.Diagnostics), "\n")
	for _, want := range []string{"last_administrator", "alice", "S-1-5-21-111-222-333-1001", "Administrators", "S-1-5-32-544", "unsafe_allow_last_admin_removal"} {
		if !strings.Contains(joined, want) {
			t.Errorf("diagnostic missing %q:\n%s", want, joined)
		}
	}
}

// TestLocalUserUpdate_DisableLastAdministratorDiagnostic pins C5 on the
// Disable path (the Delete path is covered above): a last_administrator
// client error from the enabled=false Update leg surfaces naming the
// account, the Administrators group and the opt-out attribute.
func TestLocalUserUpdate_DisableLastAdministratorDiagnostic(t *testing.T) {
	fake := &fakeLocalUserClient{
		readOut: okUserState("alice"),
		disableErr: winclient.NewLocalUserError(winclient.LocalUserErrorLastAdministrator,
			"refusing to disable local user 'alice' (SID: S-1-5-21-111-222-333-1001): it is the sole remaining enabled local administrator of the Administrators group (S-1-5-32-544). Set unsafe_allow_last_admin_removal = true to proceed anyway. Nothing was applied.",
			nil, map[string]string{"group_sid": "S-1-5-32-544", "sid": "S-1-5-21-111-222-333-1001", "name": "alice"}),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawPlan := luObj(map[string]tftypes.Value{
		"sid":                             tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":                              tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"enabled":                         tftypes.NewValue(tftypes.Bool, false),
		"unsafe_allow_last_admin_removal": tftypes.NewValue(tftypes.Bool, false),
	})
	rawState := luObj(map[string]tftypes.Value{
		"sid":     tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":      tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"name":    tftypes.NewValue(tftypes.String, "alice"),
		"enabled": tftypes.NewValue(tftypes.Bool, true),
	})

	req := resource.UpdateRequest{
		Plan:  tfsdk.Plan{Schema: s, Raw: rawPlan},
		State: tfsdk.State{Schema: s, Raw: rawState},
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: rawState}}

	r.Update(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected last_administrator diagnostic from the Disable leg")
	}
	if !fake.disableCalled {
		t.Fatal("Disable must have been called")
	}
	joined := strings.Join(luDiagDetails(resp.Diagnostics), "\n")
	for _, want := range []string{"last_administrator", "alice", "S-1-5-21-111-222-333-1001", "Administrators", "S-1-5-32-544", "unsafe_allow_last_admin_removal"} {
		if !strings.Contains(joined, want) {
			t.Errorf("diagnostic missing %q:\n%s", want, joined)
		}
	}
}

// TestLocalUserImport_UnsafeAllowDefaultsFalse: imported resources default
// to the fail-closed guard (explicit false in state).
func TestLocalUserImport_UnsafeAllowDefaultsFalse(t *testing.T) {
	fake := &fakeLocalUserClient{importBySIDOut: okUserState("alice")}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	req := resource.ImportStateRequest{ID: "S-1-5-21-111-222-333-1001"}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}

	r.ImportState(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState unexpected errors: %v", luDiagDetails(resp.Diagnostics))
	}
	var m windowsLocalUserModel
	resp.State.Get(context.Background(), &m)
	if m.UnsafeAllowLastAdminRemoval.IsNull() || m.UnsafeAllowLastAdminRemoval.IsUnknown() || m.UnsafeAllowLastAdminRemoval.ValueBool() {
		t.Errorf("imported unsafe_allow_last_admin_removal must be known false, got %v", m.UnsafeAllowLastAdminRemoval)
	}
}

// ---------------------------------------------------------------------------
// ModifyPlan — password_last_set unknown on rotation (issue #99 CI shard)
// ---------------------------------------------------------------------------

func TestLocalUserModifyPlan_RotationMarksPasswordLastSetUnknown(t *testing.T) {
	r := &windowsLocalUserResource{}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawState := luObj(map[string]tftypes.Value{
		"sid":                 tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":                  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"password_wo_version": tftypes.NewValue(tftypes.Number, 1),
		"password_last_set":   tftypes.NewValue(tftypes.String, "2026-10-04T12:50:36Z"),
	})
	// Plan as produced by UseStateForUnknown: prior timestamp preserved,
	// version bumped to rotate.
	rawPlan := luObj(map[string]tftypes.Value{
		"sid":                 tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":                  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"password_wo_version": tftypes.NewValue(tftypes.Number, 2),
		"password_last_set":   tftypes.NewValue(tftypes.String, "2026-10-04T12:50:36Z"),
	})

	req := resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: s, Raw: rawPlan},
		State:  tfsdk.State{Schema: s, Raw: rawState},
		Plan:   tfsdk.Plan{Schema: s, Raw: rawPlan},
	}
	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: rawPlan}}

	r.ModifyPlan(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan unexpected errors: %v", luDiagDetails(resp.Diagnostics))
	}

	var plan windowsLocalUserModel
	resp.Plan.Get(context.Background(), &plan)
	if !plan.PasswordLastSet.IsUnknown() {
		t.Errorf("password_last_set must be Unknown when password_wo_version bumps, got %q", plan.PasswordLastSet.ValueString())
	}
}

func TestLocalUserModifyPlan_NoRotationPreservesPasswordLastSet(t *testing.T) {
	r := &windowsLocalUserResource{}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawState := luObj(map[string]tftypes.Value{
		"sid":                 tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":                  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"password_wo_version": tftypes.NewValue(tftypes.Number, 1),
		"password_last_set":   tftypes.NewValue(tftypes.String, "2026-10-04T12:50:36Z"),
	})
	rawPlan := luObj(map[string]tftypes.Value{
		"sid":                 tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":                  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"password_wo_version": tftypes.NewValue(tftypes.Number, 1),
		"password_last_set":   tftypes.NewValue(tftypes.String, "2026-10-04T12:50:36Z"),
	})

	req := resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: s, Raw: rawPlan},
		State:  tfsdk.State{Schema: s, Raw: rawState},
		Plan:   tfsdk.Plan{Schema: s, Raw: rawPlan},
	}
	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: rawPlan}}

	r.ModifyPlan(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan unexpected errors: %v", luDiagDetails(resp.Diagnostics))
	}

	var plan windowsLocalUserModel
	resp.Plan.Get(context.Background(), &plan)
	if plan.PasswordLastSet.IsUnknown() {
		t.Error("password_last_set must NOT be Unknown when no rotation is planned")
	}
	if plan.PasswordLastSet.ValueString() != "2026-10-04T12:50:36Z" {
		t.Errorf("password_last_set must be preserved, got %q", plan.PasswordLastSet.ValueString())
	}
}

func TestLocalUserModifyPlan_LegacyPasswordChangeMarksPasswordLastSetUnknown(t *testing.T) {
	r := &windowsLocalUserResource{}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawState := luObj(map[string]tftypes.Value{
		"sid":                 tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":                  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"password":            tftypes.NewValue(tftypes.String, "OldP@ssw0rd!"),
		"password_wo_version": tftypes.NewValue(tftypes.Number, 1),
		"password_last_set":   tftypes.NewValue(tftypes.String, "2026-10-04T12:50:36Z"),
	})
	rawPlan := luObj(map[string]tftypes.Value{
		"sid":                 tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":                  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"password":            tftypes.NewValue(tftypes.String, "NewP@ssw0rd!"),
		"password_wo_version": tftypes.NewValue(tftypes.Number, 1),
		"password_last_set":   tftypes.NewValue(tftypes.String, "2026-10-04T12:50:36Z"),
	})

	req := resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: s, Raw: rawPlan},
		State:  tfsdk.State{Schema: s, Raw: rawState},
		Plan:   tfsdk.Plan{Schema: s, Raw: rawPlan},
	}
	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: rawPlan}}

	r.ModifyPlan(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan unexpected errors: %v", luDiagDetails(resp.Diagnostics))
	}

	var plan windowsLocalUserModel
	resp.Plan.Get(context.Background(), &plan)
	if !plan.PasswordLastSet.IsUnknown() {
		t.Errorf("password_last_set must be Unknown when legacy password value changes, got %q", plan.PasswordLastSet.ValueString())
	}
}

// TestLocalUserModifyPlan_AccountExpiresNormalization (#566): a planned
// account_expires is canonicalized to the host read-back form (UTC, seconds
// precision, "Z") so offset / fractional-seconds configs converge instead
// of producing a perpetual diff. Unparseable values are left untouched for
// the validator; F02 (config omitted + never_expires=true) still wins and
// nulls the plan instead of normalizing it.
func TestLocalUserModifyPlan_AccountExpiresNormalization(t *testing.T) {
	strVal := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	nullStr := tftypes.NewValue(tftypes.String, nil)
	unkStr := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)

	tests := []struct {
		name          string
		create        bool
		planExpires   tftypes.Value
		configExpires tftypes.Value
		planNever     bool
		configNever   bool
		want          string
		wantNull      bool
		wantUnknown   bool
		wantUnchanged bool // resp.Plan.Raw still equals the input plan (Set never called)
	}{
		{
			name:          "positive offset converts to UTC",
			planExpires:   strVal("2027-12-31T23:59:59+01:00"),
			configExpires: strVal("2027-12-31T23:59:59+01:00"),
			want:          "2027-12-31T22:59:59Z",
		},
		{
			name:          "negative offset converts to UTC",
			planExpires:   strVal("2027-12-31T23:59:59-05:00"),
			configExpires: strVal("2027-12-31T23:59:59-05:00"),
			want:          "2028-01-01T04:59:59Z",
		},
		{
			name:          "fractional seconds truncated",
			planExpires:   strVal("2027-12-31T23:59:59.500Z"),
			configExpires: strVal("2027-12-31T23:59:59.500Z"),
			want:          "2027-12-31T23:59:59Z",
		},
		{
			name:          "offset plus fractional seconds",
			planExpires:   strVal("2027-12-31T23:59:59.500+01:00"),
			configExpires: strVal("2027-12-31T23:59:59.500+01:00"),
			want:          "2027-12-31T22:59:59Z",
		},
		{
			name:          "plain Z seconds form unchanged",
			planExpires:   strVal("2027-12-31T23:59:59Z"),
			configExpires: strVal("2027-12-31T23:59:59Z"),
			want:          "2027-12-31T23:59:59Z",
			wantUnchanged: true,
		},
		{
			name:          "create path normalizes without prior state",
			create:        true,
			planExpires:   strVal("2027-12-31T23:59:59+01:00"),
			configExpires: strVal("2027-12-31T23:59:59+01:00"),
			want:          "2027-12-31T22:59:59Z",
		},
		{
			name:          "null plan untouched",
			planExpires:   nullStr,
			configExpires: nullStr,
			planNever:     true,
			configNever:   true,
			wantNull:      true,
			wantUnchanged: true,
		},
		{
			name:          "unknown plan untouched",
			planExpires:   unkStr,
			configExpires: unkStr,
			wantUnknown:   true,
			wantUnchanged: true,
		},
		{
			name:          "unparseable value left for validator",
			planExpires:   strVal("not-a-date"),
			configExpires: strVal("not-a-date"),
			want:          "not-a-date",
			wantUnchanged: true,
		},
		{
			name:          "F02 wins over normalization",
			planExpires:   strVal("2027-12-31T23:59:59.500+01:00"),
			configExpires: nullStr,
			planNever:     true,
			configNever:   true,
			wantNull:      true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &windowsLocalUserResource{}
			s := windowsLocalUserSchemaDefinition(context.Background())

			rawPlan := luObj(map[string]tftypes.Value{
				"sid":                   strVal("S-1-5-21-111-222-333-1001"),
				"id":                    strVal("S-1-5-21-111-222-333-1001"),
				"account_expires":       tc.planExpires,
				"account_never_expires": tftypes.NewValue(tftypes.Bool, tc.planNever),
				"password_last_set":     strVal("2026-10-04T12:50:36Z"),
			})
			rawConfig := luObj(map[string]tftypes.Value{
				"account_expires":       tc.configExpires,
				"account_never_expires": tftypes.NewValue(tftypes.Bool, tc.configNever),
			})

			state := tfsdk.State{Schema: s, Raw: tftypes.NewValue(localUserObjectType(), nil)}
			if !tc.create {
				state.Raw = luObj(map[string]tftypes.Value{
					"sid":                   strVal("S-1-5-21-111-222-333-1001"),
					"id":                    strVal("S-1-5-21-111-222-333-1001"),
					"account_expires":       strVal("2027-12-31T22:59:59Z"),
					"account_never_expires": tftypes.NewValue(tftypes.Bool, false),
					"password_last_set":     strVal("2026-10-04T12:50:36Z"),
				})
			}

			req := resource.ModifyPlanRequest{
				Config: tfsdk.Config{Schema: s, Raw: rawConfig},
				State:  state,
				Plan:   tfsdk.Plan{Schema: s, Raw: rawPlan},
			}
			resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: rawPlan}}

			r.ModifyPlan(context.Background(), req, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("ModifyPlan unexpected errors: %v", luDiagDetails(resp.Diagnostics))
			}

			var plan windowsLocalUserModel
			if diags := resp.Plan.Get(context.Background(), &plan); diags.HasError() {
				t.Fatalf("resp.Plan.Get unexpected errors: %v", luDiagDetails(diags))
			}

			switch {
			case tc.wantNull:
				if !plan.AccountExpires.IsNull() {
					t.Errorf("account_expires must be null, got %q", plan.AccountExpires.ValueString())
				}
			case tc.wantUnknown:
				if !plan.AccountExpires.IsUnknown() {
					t.Errorf("account_expires must stay unknown, got %q", plan.AccountExpires.ValueString())
				}
			default:
				if got := plan.AccountExpires.ValueString(); got != tc.want {
					t.Errorf("account_expires = %q, want %q", got, tc.want)
				}
				if plan.AccountExpires.IsNull() || plan.AccountExpires.IsUnknown() {
					t.Errorf("account_expires must be the known value %q, got null=%v unknown=%v",
						tc.want, plan.AccountExpires.IsNull(), plan.AccountExpires.IsUnknown())
				}
			}

			// Rotation marking is part of the state-dependent branches: on
			// create (and without a rotation on update) the known
			// password_last_set must survive untouched.
			if plan.PasswordLastSet.IsUnknown() {
				t.Error("password_last_set must not be marked unknown (no rotation)")
			}

			if tc.wantUnchanged && !resp.Plan.Raw.Equal(rawPlan) {
				t.Error("plan must be untouched (ModifyPlan must not call Plan.Set)")
			}
			if !tc.wantUnchanged && resp.Plan.Raw.Equal(rawPlan) {
				t.Error("plan must have been rewritten by ModifyPlan (Plan.Set)")
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Delete handler — EC-2 builtin guard
// ---------------------------------------------------------------------------

func TestLocalUserDelete_HappyPath(t *testing.T) {
	fake := &fakeLocalUserClient{deleteErr: nil}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawState := luObj(map[string]tftypes.Value{
		"sid": tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
	})
	st := tfsdk.State{Schema: s, Raw: rawState}
	req := resource.DeleteRequest{State: st}
	resp := &resource.DeleteResponse{}

	r.Delete(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete happy path unexpected errors: %v", luDiagDetails(resp.Diagnostics))
	}
}

func TestLocalUserDelete_EC2_BuiltinAccount(t *testing.T) {
	fake := &fakeLocalUserClient{
		deleteErr: winclient.NewLocalUserError(winclient.LocalUserErrorBuiltinAccount,
			"cannot destroy built-in account", nil, map[string]string{"rid": "500"}),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawState := luObj(map[string]tftypes.Value{
		"sid": tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-500"),
		"id":  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-500"),
	})
	st := tfsdk.State{Schema: s, Raw: rawState}
	req := resource.DeleteRequest{State: st}
	resp := &resource.DeleteResponse{}

	r.Delete(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected builtin_account error (EC-2)")
	}
}

func TestLocalUserDelete_NotFound_Idempotent(t *testing.T) {
	fake := &fakeLocalUserClient{
		deleteErr: winclient.NewLocalUserError(winclient.LocalUserErrorNotFound,
			"user not found", nil, nil),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawState := luObj(map[string]tftypes.Value{
		"sid": tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
	})
	st := tfsdk.State{Schema: s, Raw: rawState}
	req := resource.DeleteRequest{State: st}
	resp := &resource.DeleteResponse{}

	r.Delete(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete of a missing user should be a no-op, got: %v", luDiagDetails(resp.Diagnostics))
	}
}

// ---------------------------------------------------------------------------
// ImportState — EC-11 SID vs name detection
// ---------------------------------------------------------------------------

func TestLocalUserImportState_BySID(t *testing.T) {
	fake := &fakeLocalUserClient{
		importBySIDOut: okUserState("alice"),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	req := resource.ImportStateRequest{ID: "S-1-5-21-111-222-333-1001"}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}

	r.ImportState(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState BySID unexpected errors: %v", luDiagDetails(resp.Diagnostics))
	}

	var m windowsLocalUserModel
	resp.State.Get(context.Background(), &m)
	if m.SID.ValueString() != "S-1-5-21-111-222-333-1001" {
		t.Errorf("SID = %q", m.SID.ValueString())
	}
	// Password must be null after import (EC-11, ADR-LU-3)
	if !m.Password.IsNull() {
		t.Error("password must be null after import (EC-11)")
	}
}

func TestLocalUserImportState_ByName(t *testing.T) {
	fake := &fakeLocalUserClient{
		importByNameOut: okUserState("alice"),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	// "alice" does not start with "S-" → ImportByName
	req := resource.ImportStateRequest{ID: "alice"}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}

	r.ImportState(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState ByName unexpected errors: %v", luDiagDetails(resp.Diagnostics))
	}

	var m windowsLocalUserModel
	resp.State.Get(context.Background(), &m)
	if m.Name.ValueString() != "alice" {
		t.Errorf("Name = %q", m.Name.ValueString())
	}
}

func TestLocalUserImportState_BySID_NotFound(t *testing.T) {
	fake := &fakeLocalUserClient{
		importBySIDErr: winclient.NewLocalUserError(winclient.LocalUserErrorNotFound,
			"SID not found", nil, nil),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	req := resource.ImportStateRequest{ID: "S-1-5-21-999-999-999-9999"}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}

	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error for SID not found")
	}
}

func TestLocalUserImportState_ByName_NotFound(t *testing.T) {
	fake := &fakeLocalUserClient{
		importByNameErr: winclient.NewLocalUserError(winclient.LocalUserErrorNotFound,
			"user not found", nil, nil),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	req := resource.ImportStateRequest{ID: "ghost-user"}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}

	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error for name not found")
	}
}

// ---------------------------------------------------------------------------
// Timeouts (issue #133): a stalled account operation must surface a bounded
// diagnostic instead of blocking Terraform indefinitely.
// ---------------------------------------------------------------------------

func TestLocalUserSchema_HasTimeoutsBlock(t *testing.T) {
	s := windowsLocalUserSchemaDefinition(context.Background())
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Fatal("schema missing timeouts block (issue #133: CRUD must be time-bounded)")
	}
}

// hangLocalUserClient simulates the stalled transport from issue #133:
// Delete blocks until the passed context is done, then returns the context
// error — mirroring an account operation that never answers.
type hangLocalUserClient struct {
	fakeLocalUserClient
}

func (f *hangLocalUserClient) Delete(ctx context.Context, _ string, _ bool) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestLocalUserDelete_StalledTransportIsBounded(t *testing.T) {
	r := &windowsLocalUserResource{user: &hangLocalUserClient{}}

	schemaDef := windowsLocalUserSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: luObj(map[string]tftypes.Value{
			"id":       tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
			"sid":      tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
			"name":     tftypes.NewValue(tftypes.String, "alice"),
			"password": tftypes.NewValue(tftypes.String, "P@ssw0rd!"),
			"timeouts": luTimeoutsValue("delete", "200ms"),
		}),
	}
	resp := &resource.DeleteResponse{State: prior}

	start := time.Now()
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	elapsed := time.Since(start)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag when the transport stalls past the delete timeout")
	}
	if elapsed > 30*time.Second {
		t.Errorf("Delete blocked for %v with a 200ms timeout; the stalled-transport hang from issue #133 is back", elapsed)
	}
}

func TestLocalUserCreate_PreservesTimeouts(t *testing.T) {
	fake := &fakeLocalUserClient{
		createOut: okUserState("alice"),
	}
	r := &windowsLocalUserResource{user: fake}
	schemaDef := windowsLocalUserSchemaDefinition(context.Background())

	rawPlan := luObj(map[string]tftypes.Value{
		"timeouts": luTimeoutsValue("create", "5m"),
	})
	plan := tfsdk.Plan{Schema: schemaDef, Raw: rawPlan}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaDef}}

	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create() unexpected errors: %v", luDiagDetails(resp.Diagnostics))
	}
	var m windowsLocalUserModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	got, diags := m.Timeouts.Create(context.Background(), localUserDefaultTimeout)
	if diags.HasError() {
		t.Fatalf("Timeouts.Create: %v", diags)
	}
	if got != 5*time.Minute {
		t.Errorf("Timeouts not preserved through Create state projection: create = %v, want 5m", got)
	}
}

func TestLocalUserImportState_SetsTypedNullTimeouts(t *testing.T) {
	// Exercises the real ImportState handler (SID path) through a fake
	// client. The handler full-Sets a model with no prior timeouts, so a
	// zero timeouts.Value would be rejected by the framework — this fails
	// with error diagnostics unless luNullTimeouts() carries the schema's
	// types.
	fake := &fakeLocalUserClient{
		importBySIDOut: okUserState("alice"),
	}
	r := &windowsLocalUserResource{user: fake}
	schemaDef := windowsLocalUserSchemaDefinition(context.Background())

	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: schemaDef, Raw: luObj(nil)}}
	r.ImportState(context.Background(),
		resource.ImportStateRequest{ID: "S-1-5-21-111-222-333-1001"}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState: unexpected diags: %v", luDiagDetails(resp.Diagnostics))
	}
	var m windowsLocalUserModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if m.SID.ValueString() != "S-1-5-21-111-222-333-1001" {
		t.Errorf("imported sid = %q", m.SID.ValueString())
	}
	if !m.Timeouts.IsNull() {
		t.Errorf("imported timeouts should be null, got %v", m.Timeouts)
	}
}

// ---------------------------------------------------------------------------
// Partial state on failure (ADR-0012): a (state, error) return persists the
// observed state before the error diagnostic (tainted); a nil state stays
// error-only. Credential markers come from prior state on Update: a failed
// rotation must not advance the stored version marker.
// ---------------------------------------------------------------------------

func TestLocalUserCreate_PartialStateOnError(t *testing.T) {
	fake := &fakeLocalUserClient{
		createOut: okUserState("alice"),
		createErr: winclient.NewLocalUserError(winclient.LocalUserErrorUnknown, "reconcile failed", nil, nil),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	// Bump the version marker in the plan to prove the partial state
	// preserves it (the legacy password attribute supplies the credential).
	rawPlan := luObj(map[string]tftypes.Value{
		"password_wo_version": tftypes.NewValue(tftypes.Number, 2),
	})
	plan := tfsdk.Plan{Schema: s, Raw: rawPlan}
	req := resource.CreateRequest{Plan: plan}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}

	r.Create(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from reconcile failure")
	}
	var got windowsLocalUserModel
	if d := resp.State.Get(context.Background(), &got); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if got.Name.ValueString() != "alice" {
		t.Errorf("partial state must be persisted (tainted), got name=%q", got.Name.ValueString())
	}
	if got.SID.ValueString() != "S-1-5-21-111-222-333-1001" {
		t.Errorf("partial state must carry the observed SID, got %q", got.SID.ValueString())
	}
	if !got.PasswordWO.IsNull() {
		t.Error("password_wo must stay null in partial state (WriteOnly, never persisted)")
	}
	if got.PasswordWoVersion.ValueInt64() != 2 {
		t.Errorf("partial state must preserve the version, got %v", got.PasswordWoVersion)
	}
}

func TestLocalUserCreate_NilStateOnError_StaysStateless(t *testing.T) {
	fake := &fakeLocalUserClient{
		createErr: winclient.NewLocalUserError(winclient.LocalUserErrorAlreadyExists,
			"user already exists", nil, nil),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawPlan := luObj(nil)
	plan := tfsdk.Plan{Schema: s, Raw: rawPlan}
	req := resource.CreateRequest{Plan: plan}
	resp := &resource.CreateResponse{State: tfsdk.State{
		Schema: s,
		Raw:    tftypes.NewValue(localUserObjectType(), nil),
	}}

	r.Create(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from already_exists")
	}
	// The handler never touches state on a nil-state error: the raw value
	// is still the null object it was seeded with (State.Get cannot decode
	// a null object into the model struct, so assert on Raw directly).
	if !resp.State.Raw.IsNull() {
		t.Errorf("nil-state error must stay stateless, got raw=%v", resp.State.Raw)
	}
}

func TestLocalUserUpdate_PartialStateOnError_RestoresVersion(t *testing.T) {
	fake := &fakeLocalUserClient{
		readOut: okUserState("alice"),
		readErr: winclient.NewLocalUserError(winclient.LocalUserErrorUnknown, "refresh failed", nil, nil),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawState := luObj(map[string]tftypes.Value{
		"sid":                 tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":                  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"name":                tftypes.NewValue(tftypes.String, "alice"),
		"password":            tftypes.NewValue(tftypes.String, "old-secret"),
		"password_wo_version": tftypes.NewValue(tftypes.Number, 1),
	})
	rawPlan := luObj(map[string]tftypes.Value{
		"sid":                 tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":                  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"name":                tftypes.NewValue(tftypes.String, "alice"),
		"password":            tftypes.NewValue(tftypes.String, "old-secret"),
		"password_wo_version": tftypes.NewValue(tftypes.Number, 2),
	})

	req := resource.UpdateRequest{
		Plan:  tfsdk.Plan{Schema: s, Raw: rawPlan},
		State: tfsdk.State{Schema: s, Raw: rawState},
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: rawState}}

	r.Update(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from refresh failure")
	}
	var got windowsLocalUserModel
	if d := resp.State.Get(context.Background(), &got); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if got.Name.ValueString() != "alice" {
		t.Errorf("partial state must be persisted on update failure, got name=%q", got.Name.ValueString())
	}
	if !got.PasswordWO.IsNull() {
		t.Error("password_wo must stay null in partial state (WriteOnly, never persisted)")
	}
	if got.PasswordWoVersion.ValueInt64() != 1 {
		t.Errorf("failed rotation must not advance the stored version (stays at prior 1), got %v", got.PasswordWoVersion)
	}
	if got.Password.ValueString() != "old-secret" {
		t.Errorf("failed update must restore password from prior state, got %q", got.Password.ValueString())
	}
}

// TestLocalUserRead_UnsupportedOnDC_StatePreserved pins #546: a DC refusal
// on refresh is an error diagnostic, not drift — prior state must be kept
// (contrast EC-3 removal above), so pre-fix state survives until the
// operator runs `terraform state rm` and removes the config.
func TestLocalUserRead_UnsupportedOnDC_StatePreserved(t *testing.T) {
	fake := &fakeLocalUserClient{
		readErr: winclient.NewLocalUserError(winclient.LocalUserErrorUnsupportedOnDC,
			"windows_local_user is not supported on a domain controller", nil,
			map[string]string{"domain_role": "4", "step": "dc_guard"}),
	}
	r := &windowsLocalUserResource{user: fake}
	s := windowsLocalUserSchemaDefinition(context.Background())

	rawState := luObj(map[string]tftypes.Value{
		"sid": tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
		"id":  tftypes.NewValue(tftypes.String, "S-1-5-21-111-222-333-1001"),
	})
	st := tfsdk.State{Schema: s, Raw: rawState}
	req := resource.ReadRequest{State: st}
	resp := &resource.ReadResponse{State: st}

	r.Read(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for unsupported_on_domain_controller read failure")
	}
	if resp.State.Raw.IsNull() {
		t.Error("#546: state must NOT be removed on DC refusal (contrast EC-3 drift removal)")
	}
}
