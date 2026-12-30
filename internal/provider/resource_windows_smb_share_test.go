// Package provider — unit tests for the windows_smb_share resource.
//
// These tests exercise the schema, validators, access-set reconciliation and
// CRUD handlers without SSH. A fakeSmbShareClient is injected into
// windowsSmbShareResource.client.
//
// Edge cases covered (aligned with the windows_smb_share spec, issue #221):
//
//	Metadata                 — returns "windows_smb_share"
//	Schema                   — required/ForceNew/computed attributes, access sets
//	Name validator           — reserved administrative names rejected
//	ConfigValidators         — duplicate principal across sets (plan error),
//	                           SID-aware (Everyone vs S-1-1-0),
//	                           Everyone/Authenticated Users in full/change (warning)
//	AccessManaged            — all-null sets unmanaged vs configured authoritative
//	IdentityMatches          — SID-first, bare-name tolerant
//	Create (happy)           — share + access state populated
//	Create (already_exists)  — diagnostic carries the import hint
//	Create (error)           — client error produces diagnostic
//	Read (happy)             — SID no-diff keeps operator spelling, drift appended
//	Read (not found)         — RemoveResource
//	Read (error)             — client error produces diagnostic
//	Update (happy)           — authoritative settings forwarded incl. ManageAccess
//	Update (unmanaged)       — all-null sets forward ManageAccess=false
//	ObservedAccess (#653)    — computed mirror in both modes, unmanaged
//	                           broad-access warning, SID fallback, empty set
//	ModifyPlan (#653)        — conditional warning for undecided access sets
//	Update (not found)       — diagnostic, no silent recreate
//	Delete (happy / error)
//	ImportState (happy)      — access sets start unmanaged (null)
//	ImportState (not found / special / invalid) — diagnostic errors
package provider

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// fakeSmbShareClient
// ---------------------------------------------------------------------------

type fakeSmbShareClient struct {
	createIn  winclient.SmbShareInput
	createOut *winclient.SmbShareInfo
	createErr error

	readOut *winclient.SmbShareInfo
	readErr error

	updateIn  winclient.SmbShareUpdateInput
	updateOut *winclient.SmbShareInfo
	updateErr error

	deleteErr  error
	deleteName string
}

func (f *fakeSmbShareClient) Create(_ context.Context, in winclient.SmbShareInput) (*winclient.SmbShareInfo, error) {
	f.createIn = in
	return f.createOut, f.createErr
}

func (f *fakeSmbShareClient) Read(_ context.Context, name string) (*winclient.SmbShareInfo, error) {
	return f.readOut, f.readErr
}

func (f *fakeSmbShareClient) Update(_ context.Context, in winclient.SmbShareUpdateInput) (*winclient.SmbShareInfo, error) {
	f.updateIn = in
	return f.updateOut, f.updateErr
}

func (f *fakeSmbShareClient) Delete(_ context.Context, name string) error {
	f.deleteName = name
	return f.deleteErr
}

// ---------------------------------------------------------------------------
// tftypes helpers for the windows_smb_share schema
// ---------------------------------------------------------------------------

func smbSetType() tftypes.Set { return tftypes.Set{ElementType: tftypes.String} }

func smbObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                      tftypes.String,
		"name":                    tftypes.String,
		"path":                    tftypes.String,
		"description":             tftypes.String,
		"folder_enumeration_mode": tftypes.String,
		"caching_mode":            tftypes.String,
		"concurrent_user_limit":   tftypes.Number,
		"encrypt_data":            tftypes.Bool,
		"full_access":             smbSetType(),
		"change_access":           smbSetType(),
		"read_access":             smbSetType(),
		"no_access":               smbSetType(),
		"observed_access":         smbSetType(),
		"special":                 tftypes.Bool,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

func smbNullTimeoutsValue() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

func smbStrSet(vals ...string) tftypes.Value {
	elems := make([]tftypes.Value, 0, len(vals))
	for _, v := range vals {
		elems = append(elems, tftypes.NewValue(tftypes.String, v))
	}
	return tftypes.NewValue(smbSetType(), elems)
}

func smbNullSet() tftypes.Value { return tftypes.NewValue(smbSetType(), nil) }

func smbObjBase() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"id":                      tftypes.NewValue(tftypes.String, "Finance"),
		"name":                    tftypes.NewValue(tftypes.String, "Finance"),
		"path":                    tftypes.NewValue(tftypes.String, `D:\Shares\Finance`),
		"description":             tftypes.NewValue(tftypes.String, nil),
		"folder_enumeration_mode": tftypes.NewValue(tftypes.String, "AccessBased"),
		"caching_mode":            tftypes.NewValue(tftypes.String, "None"),
		"concurrent_user_limit":   tftypes.NewValue(tftypes.Number, 0),
		"encrypt_data":            tftypes.NewValue(tftypes.Bool, true),
		"full_access":             smbStrSet(`BUILTIN\Administrators`),
		"change_access":           smbNullSet(),
		"read_access":             smbStrSet("Everyone"),
		"no_access":               smbNullSet(),
		"observed_access":         smbStrSet(`BUILTIN\Administrators:Full`, "Everyone:Read"),
		"special":                 tftypes.NewValue(tftypes.Bool, false),
		"timeouts":                smbNullTimeoutsValue(),
	}
}

func smbObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := smbObjBase()
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(smbObjType(), base)
}

func smbState(t *testing.T, overrides map[string]tftypes.Value) tfsdk.State {
	t.Helper()
	s := windowsSmbShareSchemaDefinition(context.Background())
	return tfsdk.State{Raw: smbObj(overrides), Schema: s}
}

func smbPlan(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Plan {
	t.Helper()
	s := windowsSmbShareSchemaDefinition(context.Background())
	return tfsdk.Plan{Raw: smbObj(overrides), Schema: s}
}

func smbConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	s := windowsSmbShareSchemaDefinition(context.Background())
	return tfsdk.Config{Raw: smbObj(overrides), Schema: s}
}

func okSmbState(name string) *winclient.SmbShareInfo {
	return &winclient.SmbShareInfo{
		Name:                  name,
		Path:                  `D:\Shares\Finance`,
		Description:           "",
		FolderEnumerationMode: "AccessBased",
		CachingMode:           "None",
		EncryptData:           true,
		FullAccess:            []winclient.SmbShareTrustee{{Name: `BUILTIN\Administrators`, SID: "S-1-5-32-544"}},
		ReadAccess:            []winclient.SmbShareTrustee{{Name: "Everyone", SID: "S-1-1-0"}},
	}
}

func smbDiagSummaries(d diag.Diagnostics) []string {
	out := make([]string, 0, len(d))
	for _, x := range d {
		out = append(out, x.Summary()+": "+x.Detail())
	}
	return out
}

func smbSetStrings(t *testing.T, s types.Set) []string {
	t.Helper()
	if s.IsNull() {
		return nil
	}
	var out []string
	if d := s.ElementsAs(context.Background(), &out, false); d.HasError() {
		t.Fatalf("ElementsAs: %v", d)
	}
	return out
}

func smbContainsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// smbWarningAnchored reports whether ds carries a warning at
// path.Root(attr) (#653 observed_access / conditional ModifyPlan warnings).
func smbWarningAnchored(ds diag.Diagnostics, attr string) bool {
	for _, d := range ds {
		if d.Severity() != diag.SeverityWarning {
			continue
		}
		if dp, ok := d.(diag.DiagnosticWithPath); ok && dp.Path().Equal(path.Root(attr)) {
			return true
		}
	}
	return false
}

func smbJoinedDiags(ds diag.Diagnostics) string {
	joined := ""
	for _, s := range smbDiagSummaries(ds) {
		joined += s
	}
	return joined
}

// ---------------------------------------------------------------------------
// Metadata / Schema
// ---------------------------------------------------------------------------

func TestWindowsSmbShareResource_Metadata(t *testing.T) {
	r := &windowsSmbShareResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_smb_share" {
		t.Errorf("TypeName = %q, want windows_smb_share", resp.TypeName)
	}
}

func TestWindowsSmbShareSchemaDefinition(t *testing.T) {
	s := windowsSmbShareSchemaDefinition(context.Background())
	for _, name := range []string{
		"id", "name", "path", "description", "folder_enumeration_mode",
		"caching_mode", "concurrent_user_limit", "encrypt_data",
		"full_access", "change_access", "read_access", "no_access",
		"observed_access", "special", "timeouts",
	} {
		if _, ok := s.Attributes[name]; !ok {
			t.Errorf("schema missing attribute %q", name)
		}
	}
	for _, name := range []string{"name", "path"} {
		a, ok := s.Attributes[name].(schema.StringAttribute)
		if !ok {
			t.Fatalf("expected schema.StringAttribute, got %T", a)
		}
		if !a.Required {
			t.Errorf("%s must be Required", name)
		}
		if len(a.PlanModifiers) == 0 {
			t.Errorf("%s must be ForceNew", name)
		}
	}
	// Access sets are Optional (null = unmanaged), never Computed.
	for _, name := range []string{"full_access", "change_access", "read_access", "no_access"} {
		a, ok := s.Attributes[name].(schema.SetAttribute)
		if !ok {
			t.Fatalf("expected schema.SetAttribute, got %T", a)
		}
		if !a.Optional || a.Computed {
			t.Errorf("%s must be Optional-only (null means unmanaged)", name)
		}
	}
	// Observed-only attributes must never be writable.
	idAttr, ok := s.Attributes["id"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", idAttr)
	}
	if !idAttr.Computed || idAttr.Optional || idAttr.Required {
		t.Error("id must be computed only")
	}
	specialAttr, ok := s.Attributes["special"].(schema.BoolAttribute)
	if !ok {
		t.Fatalf("expected schema.BoolAttribute, got %T", specialAttr)
	}
	if !specialAttr.Computed || specialAttr.Optional || specialAttr.Required {
		t.Error("special must be computed only")
	}
	// observed_access (#653) is computed-only with string elements and —
	// deliberately — NO plan modifier: the planned value stays unknown, so
	// an ACL legitimately changed by apply (or by replacement) is not
	// pinned to prior state (that would fail inconsistent-result-after-
	// apply; windows_ssh_server config_hash precedent, F12). Core reuses
	// prior state for computed-only attributes when nothing changed, so
	// replans still stay empty.
	observedAttr, ok := s.Attributes["observed_access"].(schema.SetAttribute)
	if !ok {
		t.Fatalf("expected schema.SetAttribute, got %T", s.Attributes["observed_access"])
	}
	if !observedAttr.Computed || observedAttr.Optional || observedAttr.Required {
		t.Error("observed_access must be computed only")
	}
	if !observedAttr.ElementType.Equal(types.StringType) {
		t.Errorf("observed_access element type = %v, want string", observedAttr.ElementType)
	}
	if len(observedAttr.PlanModifiers) != 0 {
		t.Errorf("observed_access must carry NO plan modifier (planned unknown, #653 review), got %#v", observedAttr.PlanModifiers)
	}
}

// ---------------------------------------------------------------------------
// Name validator
// ---------------------------------------------------------------------------

func TestSmbShareNameValidator(t *testing.T) {
	valid := []string{"Finance", "finance-data_2026", "Share1"}
	for _, n := range valid {
		resp := &validator.StringResponse{}
		smbShareNameValidator{}.ValidateString(context.Background(), validator.StringRequest{
			Path:        path.Root("name"),
			ConfigValue: types.StringValue(n),
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("name %q should pass, got %v", n, resp.Diagnostics)
		}
	}
	invalid := []string{"IPC$", "ADMIN$", "C$", "Z$"}
	for _, n := range invalid {
		resp := &validator.StringResponse{}
		smbShareNameValidator{}.ValidateString(context.Background(), validator.StringRequest{
			Path:        path.Root("name"),
			ConfigValue: types.StringValue(n),
		}, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("name %q should be rejected as reserved", n)
		}
	}
	// Null/unknown values are not validated yet.
	for _, v := range []types.String{types.StringNull(), types.StringUnknown()} {
		resp := &validator.StringResponse{}
		smbShareNameValidator{}.ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("name"), ConfigValue: v,
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("null/unknown should skip validation, got %v", resp.Diagnostics)
		}
	}
}

// ---------------------------------------------------------------------------
// ConfigValidators: duplicates + broad-grant warnings
// ---------------------------------------------------------------------------

func smbValidatorDiags(t *testing.T, overrides map[string]tftypes.Value) diag.Diagnostics {
	t.Helper()
	r, ok := NewWindowsSmbShareResource().(*windowsSmbShareResource)
	if !ok {
		t.Fatalf("expected *windowsSmbShareResource, got %T", r)
	}
	var v smbShareConfigValidator
	for _, cv := range r.ConfigValidators(context.Background()) {
		if sv, ok := cv.(smbShareConfigValidator); ok {
			v = sv
		}
	}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), resource.ValidateConfigRequest{
		Config: smbConfig(t, overrides),
	}, resp)
	return resp.Diagnostics
}

func smbDiagCounts(ds diag.Diagnostics) (errors, warnings int) {
	for _, d := range ds {
		switch d.Severity() {
		case diag.SeverityError:
			errors++
		case diag.SeverityWarning:
			warnings++
		}
	}
	return errors, warnings
}

func TestSmbShareConfigValidator_DuplicateAcrossSets(t *testing.T) {
	// Exact duplicate, case-insensitive.
	diags := smbValidatorDiags(t, map[string]tftypes.Value{
		"full_access": smbStrSet(`BUILTIN\Administrators`),
		"read_access": smbStrSet(`builtin\administrators`),
	})
	if gotErr, _ := smbDiagCounts(diags); gotErr != 1 {
		t.Errorf("expected 1 duplicate error, got %v", smbDiagSummaries(diags))
	}
	// SID-aware duplicate: Everyone vs its canonical SID.
	diags = smbValidatorDiags(t, map[string]tftypes.Value{
		"full_access": smbStrSet("Everyone"),
		"read_access": smbStrSet("S-1-1-0"),
	})
	if gotErr, gotWarn := smbDiagCounts(diags); gotErr != 1 {
		t.Errorf("expected 1 duplicate error (Everyone/S-1-1-0), got errors=%d warnings=%d: %v",
			gotErr, gotWarn, smbDiagSummaries(diags))
	}
	// F04 mirror: S-1-1-1 is NOT Everyone's SID, so Everyone + S-1-1-1
	// must not duplicate (the host rejects S-1-1-1 at apply time with
	// principal_not_found instead).
	diags = smbValidatorDiags(t, map[string]tftypes.Value{
		"full_access": smbStrSet("Everyone"),
		"read_access": smbStrSet("S-1-1-1"),
	})
	if gotErr, _ := smbDiagCounts(diags); gotErr != 0 {
		t.Errorf("Everyone/S-1-1-1 are distinct and must not duplicate, got %v", smbDiagSummaries(diags))
	}
}

func TestSmbShareConfigValidator_BroadGrantWarns(t *testing.T) {
	diags := smbValidatorDiags(t, map[string]tftypes.Value{
		"full_access":   smbStrSet("Everyone"),
		"change_access": smbNullSet(),
		"read_access":   smbNullSet(),
	})
	gotErr, gotWarn := smbDiagCounts(diags)
	if gotErr != 0 || gotWarn != 1 {
		t.Errorf("Everyone in full_access should warn once without erroring, got errors=%d warnings=%d: %v",
			gotErr, gotWarn, smbDiagSummaries(diags))
	}
	// Authenticated Users in change_access warns too.
	diags = smbValidatorDiags(t, map[string]tftypes.Value{
		"full_access":   smbNullSet(),
		"change_access": smbStrSet("Authenticated Users"),
		"read_access":   smbNullSet(),
	})
	if gotErr, gotWarn := smbDiagCounts(diags); gotErr != 0 || gotWarn != 1 {
		t.Errorf("Authenticated Users in change_access should warn once, got errors=%d warnings=%d: %v",
			gotErr, gotWarn, smbDiagSummaries(diags))
	}
	// Read access for Everyone is the Windows default shape: no warning.
	diags = smbValidatorDiags(t, map[string]tftypes.Value{
		"full_access":   smbStrSet(`BUILTIN\Administrators`),
		"change_access": smbNullSet(),
		"read_access":   smbStrSet("Everyone"),
	})
	if gotErr, gotWarn := smbDiagCounts(diags); gotErr != 0 || gotWarn != 0 {
		t.Errorf("expected clean config, got errors=%d warnings=%d: %v", gotErr, gotWarn, smbDiagSummaries(diags))
	}
}

func TestSmbShareConfigValidator_NoAccessWarns(t *testing.T) {
	// #557: with all four access sets omitted the share is unmanaged and
	// the Windows default Everyone:Read grant silently remains, so the
	// validator must warn loudly (without erroring).
	allNull := func() map[string]tftypes.Value {
		return map[string]tftypes.Value{
			"full_access":   smbNullSet(),
			"change_access": smbNullSet(),
			"read_access":   smbNullSet(),
			"no_access":     smbNullSet(),
		}
	}
	diags := smbValidatorDiags(t, allNull())
	if gotErr, gotWarn := smbDiagCounts(diags); gotErr != 0 || gotWarn != 1 {
		t.Errorf("all-null access sets should warn once without erroring, got errors=%d warnings=%d: %v",
			gotErr, gotWarn, smbDiagSummaries(diags))
	}
	joined := ""
	for _, s := range smbDiagSummaries(diags) {
		joined += s
	}
	if !contains(joined, "Everyone:Read") {
		t.Errorf("warning must name the Everyone:Read default that remains, got: %s", joined)
	}
	if !contains(joined, "empty set") {
		t.Errorf("warning must give the empty-set opt-in guidance, got: %s", joined)
	}
	// Anchored to full_access, like the broad-grant warnings.
	anchored := false
	for _, d := range diags {
		if dp, ok := d.(diag.DiagnosticWithPath); ok && dp.Path().Equal(path.Root("full_access")) {
			anchored = true
		}
	}
	if !anchored {
		t.Errorf("warning must be anchored to path.Root(%q), got: %v", "full_access", smbDiagSummaries(diags))
	}

	// Any one configured set suppresses the warning.
	for _, tc := range []struct{ attr, principal string }{
		{"full_access", `BUILTIN\Administrators`},
		{"change_access", `BUILTIN\Administrators`},
		{"read_access", `BUILTIN\Administrators`},
		{"no_access", "Everyone"},
	} {
		overrides := allNull()
		overrides[tc.attr] = smbStrSet(tc.principal)
		diags = smbValidatorDiags(t, overrides)
		if gotErr, gotWarn := smbDiagCounts(diags); gotErr != 0 || gotWarn != 0 {
			t.Errorf("%s configured should not warn, got errors=%d warnings=%d: %v",
				tc.attr, gotErr, gotWarn, smbDiagSummaries(diags))
		}
	}

	// An empty but configured set is managed (non-null), so it must not warn.
	overrides := allNull()
	overrides["read_access"] = smbStrSet()
	diags = smbValidatorDiags(t, overrides)
	if gotErr, gotWarn := smbDiagCounts(diags); gotErr != 0 || gotWarn != 0 {
		t.Errorf("empty-but-configured read_access should not warn, got errors=%d warnings=%d: %v",
			gotErr, gotWarn, smbDiagSummaries(diags))
	}

	// An unknown element defers: no warning until the value resolves.
	unknownElem := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	overrides = allNull()
	overrides["change_access"] = tftypes.NewValue(smbSetType(), []tftypes.Value{unknownElem})
	diags = smbValidatorDiags(t, overrides)
	if gotErr, gotWarn := smbDiagCounts(diags); gotErr != 0 || gotWarn != 0 {
		t.Errorf("unknown element should defer without the no-access warning, got errors=%d warnings=%d: %v",
			gotErr, gotWarn, smbDiagSummaries(diags))
	}

	// A wholly unknown set defers the same way.
	overrides = allNull()
	overrides["full_access"] = tftypes.NewValue(smbSetType(), tftypes.UnknownValue)
	diags = smbValidatorDiags(t, overrides)
	if gotErr, gotWarn := smbDiagCounts(diags); gotErr != 0 || gotWarn != 0 {
		t.Errorf("unknown set should defer without the no-access warning, got errors=%d warnings=%d: %v",
			gotErr, gotWarn, smbDiagSummaries(diags))
	}
}

func TestWindowsSmbShareResource_ConfigValidatorsPresent(t *testing.T) {
	smbRes, ok := NewWindowsSmbShareResource().(*windowsSmbShareResource)
	if !ok {
		t.Fatalf("expected *windowsSmbShareResource, got %T", smbRes)
	}
	v := smbRes.ConfigValidators(context.Background())
	if len(v) == 0 {
		t.Fatal("expected at least one config validator")
	}
}

// ---------------------------------------------------------------------------
// Access-managed helper + identity matching
// ---------------------------------------------------------------------------

func TestSmbShareAccessManaged(t *testing.T) {
	allNull := &windowsSmbShareModel{
		FullAccess: types.SetNull(types.StringType), ChangeAccess: types.SetNull(types.StringType),
		ReadAccess: types.SetNull(types.StringType), NoAccess: types.SetNull(types.StringType),
	}
	if smbShareAccessManaged(allNull) {
		t.Error("all-null sets must be unmanaged")
	}
	// A configured-but-empty set is authoritative, not unmanaged.
	empty, d := types.SetValue(types.StringType, []attr.Value{})
	if d.HasError() {
		t.Fatalf("SetValue: %v", d)
	}
	managed := &windowsSmbShareModel{
		FullAccess: types.SetNull(types.StringType), ChangeAccess: types.SetNull(types.StringType),
		ReadAccess: empty, NoAccess: types.SetNull(types.StringType),
	}
	if !smbShareAccessManaged(managed) {
		t.Error("a configured empty set must be managed (authoritative)")
	}
}

func TestSmbShareIdentityMatches(t *testing.T) {
	tests := []struct {
		name         string
		declared     string
		observedName string
		observedSID  string
		want         bool
	}{
		{"exact sid", "S-1-5-32-544", `BUILTIN\Administrators`, "S-1-5-32-544", true},
		{"exact name", `BUILTIN\Administrators`, `BUILTIN\Administrators`, "S-1-5-32-544", true},
		{"case insensitive", `builtin\administrators`, `BUILTIN\Administrators`, "S-1-5-32-544", true},
		{"bare vs qualified", "tfacc", `HOST01\tfacc`, "S-1-5-21-1-2-3-1001", true},
		{"qualified cross-domain does not match (#547)", `DOMAINE1\svc-app`, `DOMAINE2\svc-app`, "S-1-5-21-1-2-3-1001", false},
		{"qualified requested vs bare observed does not match (#547)", `DOMAINE1\svc-app`, "svc-app", "S-1-5-21-1-2-3-1001", false},
		{"bare declared still matches qualified observed (#547)", "svc-app", `DOMAINE2\svc-app`, "S-1-5-21-1-2-3-1001", true},
		{"wrong sid", "S-1-5-32-545", `BUILTIN\Administrators`, "S-1-5-32-544", false},
		{"different account", "svc_app", `HOST01\tfacc`, "S-1-5-21-1-2-3-1001", false},
		{"empty declared", "", "tfacc", "S-1-1", false},
		{"orphaned sid", "S-1-5-21-1-2-3-1002", "S-1-5-21-1-2-3-1002", "S-1-5-21-1-2-3-1002", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := smbShareIdentityMatches(tc.declared, tc.observedName, tc.observedSID); got != tc.want {
				t.Errorf("smbShareIdentityMatches(%q, %q, %q) = %v, want %v",
					tc.declared, tc.observedName, tc.observedSID, got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestWindowsSmbShareResource_Create_HappyPath(t *testing.T) {
	fc := &fakeSmbShareClient{createOut: okSmbState("Finance")}
	r := &windowsSmbShareResource{client: fc}

	req := resource.CreateRequest{Plan: smbPlan(t, nil)}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.Create(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(resp.Diagnostics))
	}
	if fc.createIn.Name != "Finance" || fc.createIn.Path != `D:\Shares\Finance` {
		t.Errorf("unexpected create input: %+v", fc.createIn)
	}
	if !fc.createIn.ManageAccess {
		t.Error("configured access sets must forward ManageAccess=true")
	}
	var model windowsSmbShareModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.ID.ValueString() != "Finance" {
		t.Errorf("id = %q, want Finance", model.ID.ValueString())
	}
	if got := smbSetStrings(t, model.FullAccess); len(got) != 1 || got[0] != `BUILTIN\Administrators` {
		t.Errorf("full_access = %v, want operator spelling preserved", got)
	}
}

// ---------------------------------------------------------------------------
// observed_access (#653): computed mirror + unmanaged broad-access warning
// ---------------------------------------------------------------------------

func smbAllNullAccessOverrides() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"full_access":   smbNullSet(),
		"change_access": smbNullSet(),
		"read_access":   smbNullSet(),
		"no_access":     smbNullSet(),
	}
}

func TestWindowsSmbShareResource_Create_UnmanagedEveryoneReadWarns(t *testing.T) {
	fc := &fakeSmbShareClient{createOut: okSmbState("Finance")}
	r := &windowsSmbShareResource{client: fc}

	req := resource.CreateRequest{Plan: smbPlan(t, smbAllNullAccessOverrides())}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.Create(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(resp.Diagnostics))
	}
	if fc.createIn.ManageAccess {
		t.Error("all-null sets must forward ManageAccess=false on create")
	}
	if _, gotWarn := smbDiagCounts(resp.Diagnostics); gotWarn != 1 {
		t.Errorf("unmanaged create with Everyone:Read observed must warn once, got %v", smbDiagSummaries(resp.Diagnostics))
	}
	if !smbWarningAnchored(resp.Diagnostics, "observed_access") {
		t.Errorf("warning must anchor at observed_access, got %v", smbDiagSummaries(resp.Diagnostics))
	}
	if joined := smbJoinedDiags(resp.Diagnostics); !contains(joined, "Everyone:Read") || !contains(joined, "empty set") {
		t.Errorf("warning must name the broad entry and the empty-set remedy, got: %s", joined)
	}
	var model windowsSmbShareModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	observed := smbSetStrings(t, model.ObservedAccess)
	if len(observed) != 2 || !smbContainsString(observed, "Everyone:Read") {
		t.Errorf("observed_access = %v, want Everyone:Read mirrored on unmanaged create", observed)
	}
}

func TestWindowsSmbShareResource_Create_UnmanagedUsersOnlyNoWarning(t *testing.T) {
	st := okSmbState("Finance")
	st.FullAccess = nil
	st.ReadAccess = []winclient.SmbShareTrustee{{Name: `BUILTIN\Users`, SID: "S-1-5-32-545"}}
	fc := &fakeSmbShareClient{createOut: st}
	r := &windowsSmbShareResource{client: fc}

	req := resource.CreateRequest{Plan: smbPlan(t, smbAllNullAccessOverrides())}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.Create(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(resp.Diagnostics))
	}
	if _, gotWarn := smbDiagCounts(resp.Diagnostics); gotWarn != 0 {
		t.Errorf("non-broad unmanaged observed access must not warn, got %v", smbDiagSummaries(resp.Diagnostics))
	}
	var model windowsSmbShareModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	observed := smbSetStrings(t, model.ObservedAccess)
	if len(observed) != 1 || observed[0] != `BUILTIN\Users:Read` {
		t.Errorf("observed_access = %v, want [BUILTIN\\Users:Read]", observed)
	}
}

func TestWindowsSmbShareResource_Create_ManagedEveryoneReadNoUnmanagedWarning(t *testing.T) {
	fc := &fakeSmbShareClient{createOut: okSmbState("Finance")}
	r := &windowsSmbShareResource{client: fc}

	// Base plan is managed (full_access + read_access configured).
	req := resource.CreateRequest{Plan: smbPlan(t, nil)}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.Create(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(resp.Diagnostics))
	}
	if _, gotWarn := smbDiagCounts(resp.Diagnostics); gotWarn != 0 {
		t.Errorf("managed mode must not emit the unmanaged warning, got %v", smbDiagSummaries(resp.Diagnostics))
	}
	var model windowsSmbShareModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	observed := smbSetStrings(t, model.ObservedAccess)
	if len(observed) != 2 || !smbContainsString(observed, "Everyone:Read") ||
		!smbContainsString(observed, `BUILTIN\Administrators:Full`) {
		t.Errorf("observed_access must mirror in managed mode too, got %v", observed)
	}
	if got := smbSetStrings(t, model.FullAccess); len(got) != 1 || got[0] != `BUILTIN\Administrators` {
		t.Errorf("managed full_access reconcile must stay unchanged, got %v", got)
	}
	if got := smbSetStrings(t, model.ReadAccess); len(got) != 1 || got[0] != "Everyone" {
		t.Errorf("managed read_access reconcile must stay unchanged, got %v", got)
	}
}

func TestWindowsSmbShareResource_Create_PartialFailureUnmanagedPersistsObservedAndWarns(t *testing.T) {
	fc := &fakeSmbShareClient{
		createOut: okSmbState("Finance"),
		createErr: winclient.NewSmbShareError(winclient.SmbShareErrorUnknown, "reconcile failed", nil, nil),
	}
	r := &windowsSmbShareResource{client: fc}

	req := resource.CreateRequest{Plan: smbPlan(t, smbAllNullAccessOverrides())}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.Create(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected the create error diagnostic")
	}
	if _, gotWarn := smbDiagCounts(resp.Diagnostics); gotWarn != 1 {
		t.Errorf("partial-failure unmanaged create must also warn, got %v", smbDiagSummaries(resp.Diagnostics))
	}
	var model windowsSmbShareModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.ID.ValueString() != "Finance" {
		t.Errorf("partial state must be persisted (tainted), got id=%q", model.ID.ValueString())
	}
	if observed := smbSetStrings(t, model.ObservedAccess); !smbContainsString(observed, "Everyone:Read") {
		t.Errorf("partial state observed_access = %v, want Everyone:Read persisted", observed)
	}
}

func TestApplySmbShareInfo_ObservedAccessSIDFallbackAndEmpty(t *testing.T) {
	ctx := context.Background()
	nullSets := func() *windowsSmbShareModel {
		return &windowsSmbShareModel{
			Path:         types.StringValue(`D:\Shares\Finance`),
			FullAccess:   types.SetNull(types.StringType),
			ChangeAccess: types.SetNull(types.StringType),
			ReadAccess:   types.SetNull(types.StringType),
			NoAccess:     types.SetNull(types.StringType),
		}
	}
	// Empty trustee name falls back to the SID (and broad-by-SID warns);
	// every level label matches the winclient script (No for denied).
	m := nullSets()
	st := okSmbState("Finance")
	st.FullAccess = []winclient.SmbShareTrustee{{Name: "", SID: "S-1-1-0"}}
	st.ChangeAccess = []winclient.SmbShareTrustee{{Name: "svc-app", SID: ""}}
	st.ReadAccess = []winclient.SmbShareTrustee{{Name: `BUILTIN\Users`, SID: "S-1-5-32-545"}}
	st.NoAccess = []winclient.SmbShareTrustee{{Name: "badsvc", SID: ""}}
	var diags diag.Diagnostics
	applySmbShareInfo(ctx, m, st, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(diags))
	}
	if _, gotWarn := smbDiagCounts(diags); gotWarn != 1 || !smbWarningAnchored(diags, "observed_access") {
		t.Errorf("broad-by-SID observed entry must warn at observed_access, got %v", smbDiagSummaries(diags))
	}
	observed := smbSetStrings(t, m.ObservedAccess)
	for _, want := range []string{"S-1-1-0:Full", "svc-app:Change", `BUILTIN\Users:Read`, "badsvc:No"} {
		if !smbContainsString(observed, want) {
			t.Errorf("observed_access = %v, want entry %q", observed, want)
		}
	}
	// No host entries: empty but non-null set, never null/unknown.
	m2 := nullSets()
	st2 := okSmbState("Finance")
	st2.FullAccess, st2.ChangeAccess, st2.ReadAccess, st2.NoAccess = nil, nil, nil, nil
	var diags2 diag.Diagnostics
	applySmbShareInfo(ctx, m2, st2, &diags2)
	if diags2.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(diags2))
	}
	if m2.ObservedAccess.IsNull() || m2.ObservedAccess.IsUnknown() || len(m2.ObservedAccess.Elements()) != 0 {
		t.Errorf("empty host access must yield an empty non-null observed_access, got %v", m2.ObservedAccess)
	}
	if _, gotWarn := smbDiagCounts(diags2); gotWarn != 0 {
		t.Errorf("empty observed access must not warn, got %v", smbDiagSummaries(diags2))
	}
	// A trustee with both Name and SID empty (#653 review) produces no
	// entry (not even ":Read") and no warning; other entries are
	// unaffected.
	m3 := nullSets()
	st3 := okSmbState("Finance")
	st3.FullAccess, st3.ChangeAccess, st3.NoAccess = nil, nil, nil
	st3.ReadAccess = []winclient.SmbShareTrustee{
		{Name: "", SID: ""},
		{Name: `BUILTIN\Users`, SID: "S-1-5-32-545"},
	}
	var diags3 diag.Diagnostics
	applySmbShareInfo(ctx, m3, st3, &diags3)
	if diags3.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(diags3))
	}
	if _, gotWarn := smbDiagCounts(diags3); gotWarn != 0 {
		t.Errorf("both-empty trustee must not warn, got %v", smbDiagSummaries(diags3))
	}
	observed3 := smbSetStrings(t, m3.ObservedAccess)
	if len(observed3) != 1 || observed3[0] != `BUILTIN\Users:Read` {
		t.Errorf("both-empty trustee must produce no entry, observed_access = %v, want [BUILTIN\\Users:Read]", observed3)
	}
}

func TestApplySmbShareInfo_ObservedAccessBroadDenyDoesNotWarn(t *testing.T) {
	// #653 review: a broad trustee in the NoAccess bucket is a deny
	// (Everyone:No), not a broad grant — it appears in observed_access
	// but must not trigger the unmanaged broad-access warning.
	ctx := context.Background()
	m := &windowsSmbShareModel{
		Path:         types.StringValue(`D:\Shares\Finance`),
		FullAccess:   types.SetNull(types.StringType),
		ChangeAccess: types.SetNull(types.StringType),
		ReadAccess:   types.SetNull(types.StringType),
		NoAccess:     types.SetNull(types.StringType),
	}
	st := okSmbState("Finance")
	st.FullAccess, st.ChangeAccess, st.ReadAccess = nil, nil, nil
	st.NoAccess = []winclient.SmbShareTrustee{{Name: "Everyone", SID: "S-1-1-0"}}
	var diags diag.Diagnostics
	applySmbShareInfo(ctx, m, st, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(diags))
	}
	if _, gotWarn := smbDiagCounts(diags); gotWarn != 0 {
		t.Errorf("broad deny (Everyone:No) must not warn as a broad grant, got %v", smbDiagSummaries(diags))
	}
	observed := smbSetStrings(t, m.ObservedAccess)
	if len(observed) != 1 || observed[0] != "Everyone:No" {
		t.Errorf("observed_access = %v, want [Everyone:No] (deny still mirrored)", observed)
	}
}

// #613: Windows cannot carry a zero-ACE ACL — an all-empty managed
// configuration ends with the lone Everyone deny floor ACE. The
// provider maps that floor entry to an empty no_access state (so the
// apply converges instead of failing inconsistent-result) while
// observed_access still reports Everyone:No. An explicit
// no_access = ["Everyone"] configuration is unaffected.
func TestApplySmbShareInfo_ZeroAccessFloorNormalisesToEmpty(t *testing.T) {
	ctx := context.Background()
	empty, d := types.SetValue(types.StringType, []attr.Value{})
	if d.HasError() {
		t.Fatalf("SetValue: %v", d)
	}
	m := &windowsSmbShareModel{
		Path:         types.StringValue(`D:\Shares\Finance`),
		FullAccess:   empty,
		ChangeAccess: empty,
		ReadAccess:   empty,
		NoAccess:     empty,
	}
	st := okSmbState("Finance")
	st.FullAccess, st.ChangeAccess, st.ReadAccess = nil, nil, nil
	st.NoAccess = []winclient.SmbShareTrustee{{Name: "Everyone", SID: "S-1-1-0"}}
	var diags diag.Diagnostics
	applySmbShareInfo(ctx, m, st, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(diags))
	}
	if got := smbSetStrings(t, m.NoAccess); len(got) != 0 {
		t.Errorf("all-empty managed config must converge to empty no_access state, got %v", got)
	}
	observed := smbSetStrings(t, m.ObservedAccess)
	if len(observed) != 1 || observed[0] != "Everyone:No" {
		t.Errorf("observed_access = %v, want [Everyone:No] (floor deny still mirrored)", observed)
	}

	// Explicit lone-Everyone deny config: declared non-empty, so the
	// floor entry stays in state verbatim.
	everyoneSet, d := types.SetValue(types.StringType, []attr.Value{types.StringValue("Everyone")})
	if d.HasError() {
		t.Fatalf("SetValue everyone: %v", d)
	}
	m2 := &windowsSmbShareModel{
		Path:         types.StringValue(`D:\Shares\Finance`),
		FullAccess:   types.SetNull(types.StringType),
		ChangeAccess: types.SetNull(types.StringType),
		ReadAccess:   types.SetNull(types.StringType),
		NoAccess:     everyoneSet,
	}
	var diags2 diag.Diagnostics
	applySmbShareInfo(ctx, m2, st, &diags2)
	if diags2.HasError() {
		t.Fatalf("unexpected diagnostics (explicit): %v", smbDiagSummaries(diags2))
	}
	if got := smbSetStrings(t, m2.NoAccess); len(got) != 1 || got[0] != "Everyone" {
		t.Errorf("explicit no_access=[Everyone] must stay in state, got %v", got)
	}

	// Effectively-empty shapes (review round 2): a single empty set with
	// the other three omitted is managed-authoritative-empty — the
	// lone floor deny must still map away (other sets stay null).
	for name, mut := range map[string]func(*windowsSmbShareModel){
		"read_access=[] only": func(mm *windowsSmbShareModel) {
			mm.ReadAccess = empty
		},
		"no_access=[] only": func(mm *windowsSmbShareModel) {},
	} {
		mm := &windowsSmbShareModel{
			Path:         types.StringValue(`D:\Shares\Finance`),
			FullAccess:   types.SetNull(types.StringType),
			ChangeAccess: types.SetNull(types.StringType),
			ReadAccess:   types.SetNull(types.StringType),
			NoAccess:     empty,
		}
		mut(mm)
		var d3 diag.Diagnostics
		applySmbShareInfo(ctx, mm, st, &d3)
		if d3.HasError() {
			t.Fatalf("%s: unexpected diagnostics: %v", name, smbDiagSummaries(d3))
		}
		if got := smbSetStrings(t, mm.NoAccess); len(got) != 0 {
			t.Errorf("%s: lone floor deny must map to empty no_access, got %v", name, got)
		}
		if !mm.FullAccess.IsNull() || !mm.ChangeAccess.IsNull() {
			t.Errorf("%s: omitted sets must stay null, got full=%v change=%v", name, mm.FullAccess, mm.ChangeAccess)
		}
		if obs := smbSetStrings(t, mm.ObservedAccess); len(obs) != 1 || obs[0] != "Everyone:No" {
			t.Errorf("%s: observed_access = %v, want [Everyone:No]", name, obs)
		}
	}
}

// ---------------------------------------------------------------------------
// ModifyPlan (#653): conditional warning for undecided access sets
// ---------------------------------------------------------------------------

func TestWindowsSmbShareResource_ModifyPlan_AccessUnknownWarnings(t *testing.T) {
	ctx := context.Background()
	unknownSet := tftypes.NewValue(smbSetType(), tftypes.UnknownValue)
	unknownElemSet := tftypes.NewValue(smbSetType(), []tftypes.Value{
		tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	})
	unknownName := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	allNull := func() map[string]tftypes.Value { return smbAllNullAccessOverrides() }

	cases := []struct {
		name       string
		overrides  map[string]tftypes.Value
		destroy    bool
		nullConfig bool
		wantWarn   int
	}{
		{name: "all null sets", overrides: allNull(), wantWarn: 0},
		{name: "whole-set unknown with rest null warns once", overrides: func() map[string]tftypes.Value {
			o := allNull()
			o["full_access"] = unknownSet
			return o
		}(), wantWarn: 1},
		{name: "two whole-set unknowns still warn exactly once", overrides: func() map[string]tftypes.Value {
			o := allNull()
			o["full_access"] = unknownSet
			o["read_access"] = unknownSet
			return o
		}(), wantWarn: 1},
		{name: "unknown plus known set", overrides: func() map[string]tftypes.Value {
			o := allNull()
			o["full_access"] = unknownSet
			o["read_access"] = smbStrSet(`BUILTIN\Users`)
			return o
		}(), wantWarn: 0},
		{name: "known set with unknown elements", overrides: func() map[string]tftypes.Value {
			o := allNull()
			o["change_access"] = unknownElemSet
			return o
		}(), wantWarn: 0},
		{name: "empty configured set", overrides: func() map[string]tftypes.Value {
			o := allNull()
			o["read_access"] = smbStrSet()
			return o
		}(), wantWarn: 0},
		{name: "destroy plan", overrides: func() map[string]tftypes.Value {
			o := allNull()
			o["full_access"] = unknownSet
			return o
		}(), destroy: true, wantWarn: 0},
		{name: "null config", overrides: func() map[string]tftypes.Value {
			o := allNull()
			o["full_access"] = unknownSet
			return o
		}(), nullConfig: true, wantWarn: 0},
		{name: "unknown unrelated name does not suppress conditional warning", overrides: func() map[string]tftypes.Value {
			o := allNull()
			o["full_access"] = unknownSet
			o["name"] = unknownName
			return o
		}(), wantWarn: 1},
		{name: "unknown unrelated name with all null sets warns (validator deferred)", overrides: func() map[string]tftypes.Value {
			o := allNull()
			o["name"] = unknownName
			return o
		}(), wantWarn: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			schemaDef := windowsSmbShareSchemaDefinition(ctx)
			plan := smbPlan(t, tc.overrides)
			if tc.destroy {
				plan = tfsdk.Plan{Schema: schemaDef, Raw: tftypes.NewValue(smbObjType(), nil)}
			}
			config := smbConfig(t, tc.overrides)
			if tc.nullConfig {
				config = tfsdk.Config{Schema: schemaDef, Raw: tftypes.NewValue(smbObjType(), nil)}
			}
			resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schemaDef, Raw: plan.Raw.Copy()}}
			r := &windowsSmbShareResource{}
			r.ModifyPlan(ctx, resource.ModifyPlanRequest{
				Config: config,
				Plan:   plan,
				State:  smbState(t, nil),
			}, resp)
			gotErr, gotWarn := smbDiagCounts(resp.Diagnostics)
			if gotErr != 0 || gotWarn != tc.wantWarn {
				t.Errorf("warnings = %d (errors %d), want %d warnings, got %v",
					gotWarn, gotErr, tc.wantWarn, smbDiagSummaries(resp.Diagnostics))
			}
			if tc.wantWarn == 1 {
				if !smbWarningAnchored(resp.Diagnostics, "full_access") {
					t.Errorf("conditional warning must anchor at full_access, got %v", smbDiagSummaries(resp.Diagnostics))
				}
				joined := smbJoinedDiags(resp.Diagnostics)
				if !contains(joined, "Everyone:Read") || !contains(joined, "observed_access") {
					t.Errorf("conditional warning must name Everyone:Read and observed_access, got: %s", joined)
				}
			}
		})
	}
}

func TestWindowsSmbShareResource_Create_AlreadyExists(t *testing.T) {
	fc := &fakeSmbShareClient{createErr: winclient.NewSmbShareError(
		winclient.SmbShareErrorAlreadyExists,
		"SMB share Finance already exists. Import it with: terraform import windows_smb_share.finance Finance",
		nil, nil)}
	r := &windowsSmbShareResource{client: fc}

	req := resource.CreateRequest{Plan: smbPlan(t, nil)}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.Create(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected diagnostics on already_exists")
	}
	joined := ""
	for _, d := range smbDiagSummaries(resp.Diagnostics) {
		joined += d
	}
	if !contains(joined, "terraform import") {
		t.Errorf("already_exists diagnostic must suggest import, got: %s", joined)
	}
}

func TestWindowsSmbShareResource_Create_PathNotFound(t *testing.T) {
	fc := &fakeSmbShareClient{createErr: winclient.NewSmbShareError(
		winclient.SmbShareErrorPathNotFound, "share path missing", nil, nil)}
	r := &windowsSmbShareResource{client: fc}

	req := resource.CreateRequest{Plan: smbPlan(t, nil)}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.Create(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Error("expected diagnostics on path_not_found")
	}
}

// Partial state on failure (ADR-0012): a (state, error) return persists the
// observed state before the error diagnostic (tainted); a nil state stays
// error-only.

func TestWindowsSmbShareResource_Create_PartialStateOnError(t *testing.T) {
	fc := &fakeSmbShareClient{
		createOut: okSmbState("Finance"),
		createErr: winclient.NewSmbShareError(winclient.SmbShareErrorUnknown, "reconcile failed", nil, nil),
	}
	r := &windowsSmbShareResource{client: fc}

	req := resource.CreateRequest{Plan: smbPlan(t, nil)}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.Create(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected diagnostics on reconcile failure")
	}
	var model windowsSmbShareModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.ID.ValueString() != "Finance" {
		t.Errorf("partial state must be persisted (tainted), got id=%q", model.ID.ValueString())
	}
}

func TestWindowsSmbShareResource_Create_NilStateOnError_StaysStateless(t *testing.T) {
	fc := &fakeSmbShareClient{createErr: winclient.NewSmbShareError(
		winclient.SmbShareErrorAlreadyExists,
		"SMB share Finance already exists. Import it with: terraform import windows_smb_share.finance Finance",
		nil, nil)}
	r := &windowsSmbShareResource{client: fc}

	schemaDef := windowsSmbShareSchemaDefinition(context.Background())
	req := resource.CreateRequest{Plan: smbPlan(t, nil)}
	resp := &resource.CreateResponse{State: tfsdk.State{
		Schema: schemaDef,
		Raw:    tftypes.NewValue(smbObjType(), nil),
	}}
	r.Create(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected diagnostics on already_exists")
	}
	// The handler never touches state on a nil-state error: the raw value
	// is still the null object it was seeded with (State.Get cannot decode
	// a null object into the model struct, so assert on Raw directly).
	if !resp.State.Raw.IsNull() {
		t.Errorf("nil-state error must stay stateless, got raw=%v", resp.State.Raw)
	}
}

func TestWindowsSmbShareResource_Update_PartialStateOnError(t *testing.T) {
	fc := &fakeSmbShareClient{
		updateOut: okSmbState("Finance"),
		updateErr: winclient.NewSmbShareError(winclient.SmbShareErrorUnknown, "reconcile failed", nil, nil),
	}
	r := &windowsSmbShareResource{client: fc}

	req := resource.UpdateRequest{Plan: smbPlan(t, nil), State: smbState(t, nil)}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.Update(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected diagnostics on reconcile failure")
	}
	var model windowsSmbShareModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.ID.ValueString() != "Finance" {
		t.Errorf("partial state must be persisted on update failure (tainted), got id=%q", model.ID.ValueString())
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestWindowsSmbShareResource_Read_HappyPath_SIDNoDiff(t *testing.T) {
	observed := okSmbState("Finance")
	observed.ReadAccess = []winclient.SmbShareTrustee{
		{Name: `HOST01\tfacc`, SID: "S-1-5-21-1-2-3-1001"},
		{Name: `HOST01\intruder`, SID: "S-1-5-21-1-2-3-1099"},
	}
	fc := &fakeSmbShareClient{readOut: observed}
	r := &windowsSmbShareResource{client: fc}

	req := resource.ReadRequest{State: smbState(t, map[string]tftypes.Value{
		"read_access": smbStrSet("tfacc"),
	})}
	resp := &resource.ReadResponse{State: smbState(t, map[string]tftypes.Value{
		"read_access": smbStrSet("tfacc"),
	})}
	r.Read(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(resp.Diagnostics))
	}
	var model windowsSmbShareModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	got := smbSetStrings(t, model.ReadAccess)
	if len(got) != 2 {
		t.Fatalf("read_access = %v, want [tfacc intruder-drift]", got)
	}
	if got[0] != "tfacc" {
		t.Errorf("operator spelling must survive a SID match, got %v", got)
	}
}

func TestWindowsSmbShareResource_Read_UnmanagedKeepsNull(t *testing.T) {
	fc := &fakeSmbShareClient{readOut: okSmbState("Finance")}
	r := &windowsSmbShareResource{client: fc}

	overrides := map[string]tftypes.Value{
		"full_access": smbNullSet(), "change_access": smbNullSet(),
		"read_access": smbNullSet(), "no_access": smbNullSet(),
	}
	req := resource.ReadRequest{State: smbState(t, overrides)}
	resp := &resource.ReadResponse{State: smbState(t, overrides)}
	r.Read(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(resp.Diagnostics))
	}
	// #653: the unmanaged broad Everyone:Read entry warns on every refresh,
	// anchored at observed_access and naming the entry.
	if _, gotWarn := smbDiagCounts(resp.Diagnostics); gotWarn != 1 {
		t.Errorf("unmanaged Everyone:Read must warn once on Read, got %v", smbDiagSummaries(resp.Diagnostics))
	}
	if !smbWarningAnchored(resp.Diagnostics, "observed_access") {
		t.Errorf("unmanaged warning must anchor at observed_access, got %v", smbDiagSummaries(resp.Diagnostics))
	}
	if joined := smbJoinedDiags(resp.Diagnostics); !contains(joined, "Everyone:Read") {
		t.Errorf("unmanaged warning must name the broad observed entry, got: %s", joined)
	}
	var model windowsSmbShareModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if !model.FullAccess.IsNull() || !model.ReadAccess.IsNull() {
		t.Error("unmanaged (all-null) sets must stay null after Read")
	}
	// The observed mirror is populated even though the declared sets stay
	// null, so the remaining grant is visible in state.
	observed := smbSetStrings(t, model.ObservedAccess)
	if len(observed) != 2 || !smbContainsString(observed, "Everyone:Read") ||
		!smbContainsString(observed, `BUILTIN\Administrators:Full`) {
		t.Errorf("observed_access = %v, want [Everyone:Read BUILTIN\\Administrators:Full]", observed)
	}
}

func TestWindowsSmbShareResource_Read_ManagedPartialNull_ShowsDrift(t *testing.T) {
	// Full is configured (managed) while read is omitted (null): the host's
	// Everyone:Read entry — the New-SmbShare default — must surface as drift
	// instead of staying invisible, so the next plan revokes it.
	observed := okSmbState("Finance")
	observed.ReadAccess = []winclient.SmbShareTrustee{{Name: "Everyone", SID: "S-1-1-0"}}
	fc := &fakeSmbShareClient{readOut: observed}
	r := &windowsSmbShareResource{client: fc}

	overrides := map[string]tftypes.Value{
		"full_access": smbStrSet(`BUILTIN\Administrators`), "change_access": smbNullSet(),
		"read_access": smbNullSet(), "no_access": smbNullSet(),
	}
	req := resource.ReadRequest{State: smbState(t, overrides)}
	resp := &resource.ReadResponse{State: smbState(t, overrides)}
	r.Read(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(resp.Diagnostics))
	}
	var model windowsSmbShareModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.ReadAccess.IsNull() {
		t.Fatal("managed null read_access must become non-null when the host carries Everyone:Read (drift invisible otherwise)")
	}
	got := smbSetStrings(t, model.ReadAccess)
	if len(got) != 1 || got[0] != "Everyone" {
		t.Errorf("read_access = %v, want [Everyone] so the plan revokes it", got)
	}
}

func TestWindowsSmbShareResource_Read_ManagedPartialNull_EmptyStaysNull(t *testing.T) {
	// Managed but nothing observed at that level: keep null so a null plan
	// converges instead of perpetual-diffing null vs empty.
	observed := okSmbState("Finance")
	observed.ChangeAccess = []winclient.SmbShareTrustee{}
	fc := &fakeSmbShareClient{readOut: observed}
	r := &windowsSmbShareResource{client: fc}

	overrides := map[string]tftypes.Value{
		"change_access": smbNullSet(),
	}
	req := resource.ReadRequest{State: smbState(t, overrides)}
	resp := &resource.ReadResponse{State: smbState(t, overrides)}
	r.Read(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(resp.Diagnostics))
	}
	var model windowsSmbShareModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if !model.ChangeAccess.IsNull() {
		t.Errorf("managed null change_access with nothing observed must stay null, got %v", smbSetStrings(t, model.ChangeAccess))
	}
}

func TestSmbShareAccessManaged_UnknownIsNotManaged(t *testing.T) {
	m := &windowsSmbShareModel{
		FullAccess: types.SetUnknown(types.StringType), ChangeAccess: types.SetNull(types.StringType),
		ReadAccess: types.SetNull(types.StringType), NoAccess: types.SetNull(types.StringType),
	}
	if smbShareAccessManaged(m) {
		t.Error("an unknown set must not flip the access list into managed mode")
	}
	var diags diag.Diagnostics
	if _, ok := smbShareSettingsFromModel(context.Background(), m, &diags); ok {
		t.Error("unknown access sets must abort settings with a deferring diagnostic")
	}
	if !diags.HasError() {
		t.Error("expected a deferring diagnostic for unknown access sets")
	}
}

func TestSmbShareConfigValidator_UnknownElementDefers(t *testing.T) {
	// A known set with an unknown element (e.g.
	// change_access=[windows_local_group.x.name]) cannot be validated yet:
	// the validator defers with no diagnostics instead of failing.
	unknownElem := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	diags := smbValidatorDiags(t, map[string]tftypes.Value{
		"change_access": tftypes.NewValue(smbSetType(), []tftypes.Value{unknownElem}),
	})
	if gotErr, gotWarn := smbDiagCounts(diags); gotErr != 0 || gotWarn != 0 {
		t.Errorf("unknown element should defer without diagnostics, got errors=%d warnings=%d: %v",
			gotErr, gotWarn, smbDiagSummaries(diags))
	}
	// A mixed known + unknown element set (e.g. ["Admin", unknown]) is
	// still undecided: the helper reports it and the validator defers.
	mixed, d := types.SetValue(types.StringType, []attr.Value{types.StringValue("Admin"), types.StringUnknown()})
	if d.HasError() {
		t.Fatalf("SetValue: %v", d)
	}
	if !smbShareSetHasUnknownElements(mixed) {
		t.Error("mixed known+unknown elements must count as having unknown elements")
	}
	knownElem := tftypes.NewValue(tftypes.String, "Admin")
	mixedDiags := smbValidatorDiags(t, map[string]tftypes.Value{
		"change_access": tftypes.NewValue(smbSetType(), []tftypes.Value{knownElem, unknownElem}),
	})
	if gotErr, gotWarn := smbDiagCounts(mixedDiags); gotErr != 0 || gotWarn != 0 {
		t.Errorf("mixed known+unknown elements should defer without diagnostics, got errors=%d warnings=%d: %v",
			gotErr, gotWarn, smbDiagSummaries(mixedDiags))
	}
}

func TestSmbShareSettingsFromModel_UnknownElementDefers(t *testing.T) {
	ctx := context.Background()
	change, d := types.SetValue(types.StringType, []attr.Value{types.StringUnknown()})
	if d.HasError() {
		t.Fatalf("SetValue: %v", d)
	}
	m := &windowsSmbShareModel{
		FullAccess: types.SetNull(types.StringType), ChangeAccess: change,
		ReadAccess: types.SetNull(types.StringType), NoAccess: types.SetNull(types.StringType),
	}
	var diags diag.Diagnostics
	settings, ok := smbShareSettingsFromModel(ctx, m, &diags)
	if ok {
		t.Error("a known set with unknown elements must abort settings")
	}
	if !diags.HasError() {
		t.Error("expected a deferring diagnostic for unknown access-set elements")
	}
	if settings.ManageAccess {
		t.Error("aborted settings on unknown elements must leave ManageAccess unset/false")
	}
}

func TestSmbShareAccessManaged_UnknownElementIsNotManaged(t *testing.T) {
	change, d := types.SetValue(types.StringType, []attr.Value{types.StringUnknown()})
	if d.HasError() {
		t.Fatalf("SetValue: %v", d)
	}
	m := &windowsSmbShareModel{
		FullAccess: types.SetNull(types.StringType), ChangeAccess: change,
		ReadAccess: types.SetNull(types.StringType), NoAccess: types.SetNull(types.StringType),
	}
	if smbShareAccessManaged(m) {
		t.Error("a known set with unknown elements must not flip the access list into managed mode")
	}
}

func TestReconcileSmbShareSet_UnknownElementPassthrough(t *testing.T) {
	ctx := context.Background()
	declared, d := types.SetValue(types.StringType, []attr.Value{types.StringUnknown()})
	if d.HasError() {
		t.Fatalf("SetValue: %v", d)
	}
	var diags diag.Diagnostics
	got := reconcileSmbShareSet(ctx, declared,
		[]winclient.SmbShareTrustee{{Name: "Everyone", SID: "S-1-1-0"}}, true, &diags)
	if diags.HasError() {
		t.Errorf("unknown elements must pass through without error, got %v", smbDiagSummaries(diags))
	}
	if !got.Equal(declared) {
		t.Error("a known set with unknown elements must be returned unchanged")
	}
}

func TestWindowsSmbShareResource_Read_NotFound_RemovesResource(t *testing.T) {
	fc := &fakeSmbShareClient{readOut: nil}
	r := &windowsSmbShareResource{client: fc}

	req := resource.ReadRequest{State: smbState(t, nil)}
	resp := &resource.ReadResponse{State: smbState(t, nil)}
	r.Read(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(resp.Diagnostics))
	}
	if !resp.State.Raw.IsNull() {
		t.Error("expected state to be removed (null) when the share is absent")
	}
}

func TestWindowsSmbShareResource_Read_Error(t *testing.T) {
	fc := &fakeSmbShareClient{readErr: winclient.NewSmbShareError(winclient.SmbShareErrorAccessDenied, "denied", nil, nil)}
	r := &windowsSmbShareResource{client: fc}

	req := resource.ReadRequest{State: smbState(t, nil)}
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.Read(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Error("expected diagnostics on client error")
	}
}

// ---------------------------------------------------------------------------
// Update / Delete
// ---------------------------------------------------------------------------

func TestWindowsSmbShareResource_Update_HappyPath(t *testing.T) {
	updated := okSmbState("Finance")
	updated.EncryptData = true
	fc := &fakeSmbShareClient{updateOut: updated}
	r := &windowsSmbShareResource{client: fc}

	req := resource.UpdateRequest{Plan: smbPlan(t, nil), State: smbState(t, nil)}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(resp.Diagnostics))
	}
	if fc.updateIn.Name != "Finance" {
		t.Errorf("unexpected update input: %+v", fc.updateIn)
	}
	if !fc.updateIn.ManageAccess {
		t.Error("configured access sets must forward ManageAccess=true on update")
	}
}

func TestWindowsSmbShareResource_Update_Unmanaged(t *testing.T) {
	fc := &fakeSmbShareClient{updateOut: okSmbState("Finance")}
	r := &windowsSmbShareResource{client: fc}

	overrides := map[string]tftypes.Value{
		"full_access": smbNullSet(), "change_access": smbNullSet(),
		"read_access": smbNullSet(), "no_access": smbNullSet(),
	}
	req := resource.UpdateRequest{Plan: smbPlan(t, overrides), State: smbState(t, overrides)}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(resp.Diagnostics))
	}
	if fc.updateIn.ManageAccess {
		t.Error("all-null sets must forward ManageAccess=false on update")
	}
	// #653: unmanaged update keeps the broad-grant warning and the mirror.
	if _, gotWarn := smbDiagCounts(resp.Diagnostics); gotWarn != 1 {
		t.Errorf("unmanaged update with Everyone:Read observed must warn once, got %v", smbDiagSummaries(resp.Diagnostics))
	}
	if !smbWarningAnchored(resp.Diagnostics, "observed_access") {
		t.Errorf("unmanaged update warning must anchor at observed_access, got %v", smbDiagSummaries(resp.Diagnostics))
	}
	var model windowsSmbShareModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if observed := smbSetStrings(t, model.ObservedAccess); !smbContainsString(observed, "Everyone:Read") {
		t.Errorf("observed_access = %v, want Everyone:Read mirrored on unmanaged update", observed)
	}
}

func TestWindowsSmbShareResource_Update_NotFound(t *testing.T) {
	fc := &fakeSmbShareClient{updateErr: winclient.NewSmbShareError(winclient.SmbShareErrorNotFound, "gone", nil, nil)}
	r := &windowsSmbShareResource{client: fc}

	req := resource.UpdateRequest{Plan: smbPlan(t, nil), State: smbState(t, nil)}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.Update(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Error("expected diagnostics when the share vanished (no silent recreate)")
	}
}

func TestWindowsSmbShareResource_Delete_HappyPath(t *testing.T) {
	fc := &fakeSmbShareClient{}
	r := &windowsSmbShareResource{client: fc}

	req := resource.DeleteRequest{State: smbState(t, nil)}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(resp.Diagnostics))
	}
	if fc.deleteName != "Finance" {
		t.Errorf("unexpected delete name: %q", fc.deleteName)
	}
}

func TestWindowsSmbShareResource_Delete_Error(t *testing.T) {
	fc := &fakeSmbShareClient{deleteErr: winclient.NewSmbShareError(winclient.SmbShareErrorAccessDenied, "denied", nil, nil)}
	r := &windowsSmbShareResource{client: fc}

	req := resource.DeleteRequest{State: smbState(t, nil)}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Error("expected diagnostics on client error")
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

func TestWindowsSmbShareResource_ImportState_HappyPath(t *testing.T) {
	fc := &fakeSmbShareClient{readOut: okSmbState("Finance")}
	r := &windowsSmbShareResource{client: fc}

	req := resource.ImportStateRequest{ID: "Finance"}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.ImportState(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", smbDiagSummaries(resp.Diagnostics))
	}
	var model windowsSmbShareModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.Name.ValueString() != "Finance" || model.Path.ValueString() != `D:\Shares\Finance` {
		t.Errorf("unexpected imported state: name=%q path=%q", model.Name.ValueString(), model.Path.ValueString())
	}
	// Import starts unmanaged: declaring the sets takes over authoritatively.
	if !model.FullAccess.IsNull() || !model.ReadAccess.IsNull() {
		t.Error("imported access sets must start null (unmanaged)")
	}
	// #653: observed_access is NOT nulled on import — the host list (incl.
	// the broad Everyone:Read) is visible in the immediate state.
	observed := smbSetStrings(t, model.ObservedAccess)
	if len(observed) != 2 || !smbContainsString(observed, "Everyone:Read") ||
		!smbContainsString(observed, `BUILTIN\Administrators:Full`) {
		t.Errorf("imported observed_access = %v, want [Everyone:Read BUILTIN\\Administrators:Full]", observed)
	}
	if model.Special.ValueBool() {
		t.Error("imported special must be false for a regular share")
	}
}

func TestWindowsSmbShareResource_ImportState_NotFound(t *testing.T) {
	fc := &fakeSmbShareClient{readOut: nil}
	r := &windowsSmbShareResource{client: fc}

	req := resource.ImportStateRequest{ID: "Finance"}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.ImportState(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Error("expected diagnostic error when importing a non-existent share")
	}
}

// Special shares that still pass name validation (e.g. the print$ printer
// driver share) are refused with a dedicated diagnostic; reserved names such
// as ADMIN$/C$/IPC$ never reach this guard because ID validation stops them.
func TestWindowsSmbShareResource_ImportState_SpecialRejected(t *testing.T) {
	special := okSmbState("print$")
	special.Special = true
	fc := &fakeSmbShareClient{readOut: special}
	r := &windowsSmbShareResource{client: fc}

	req := resource.ImportStateRequest{ID: "print$"}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
	r.ImportState(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected diagnostic error when importing a special share")
	}
	found := false
	for _, d := range smbDiagSummaries(resp.Diagnostics) {
		if contains(d, "special") {
			found = true
		}
	}
	if !found {
		t.Errorf("special-share rejection must say so, got: %v", smbDiagSummaries(resp.Diagnostics))
	}
}

func TestWindowsSmbShareResource_ImportState_InvalidID(t *testing.T) {
	r := &windowsSmbShareResource{client: &fakeSmbShareClient{}}
	for _, id := range []string{"", "IPC$", "C$"} {
		req := resource.ImportStateRequest{ID: id}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}
		r.ImportState(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("expected diagnostic error for import ID %q", id)
		}
	}
}

// -----------------------------------------------------------------------------
// Timeouts: a stalled remote command must surface a bounded diagnostic
// instead of blocking Terraform indefinitely.
// -----------------------------------------------------------------------------

func TestWindowsSmbShareSchema_HasTimeoutsBlock(t *testing.T) {
	s := windowsSmbShareSchemaDefinition(context.Background())
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Fatal("schema missing timeouts block: CRUD must be time-bounded")
	}
}

// hangSmbShareClient simulates a stalled transport: Create blocks until the
// passed context is done, then returns the context error.
type hangSmbShareClient struct {
	fakeSmbShareClient
}

func (f *hangSmbShareClient) Create(ctx context.Context, in winclient.SmbShareInput) (*winclient.SmbShareInfo, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// smbTimeoutsRaw builds the raw tftypes value for a timeouts block carrying
// the given per-operation durations.
func smbTimeoutsRaw(durations map[string]string) tftypes.Value {
	vals := map[string]tftypes.Value{
		"create": tftypes.NewValue(tftypes.String, nil),
		"read":   tftypes.NewValue(tftypes.String, nil),
		"update": tftypes.NewValue(tftypes.String, nil),
		"delete": tftypes.NewValue(tftypes.String, nil),
	}
	for op, d := range durations {
		vals[op] = tftypes.NewValue(tftypes.String, d)
	}
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, vals)
}

// mustSmbTimeouts decodes smbTimeoutsRaw through the resource schema, the
// same path the framework takes for real plans.
func mustSmbTimeouts(t *testing.T, durations map[string]string) timeouts.Value {
	t.Helper()
	ctx := context.Background()
	plan := tfsdk.Plan{
		Schema: windowsSmbShareSchemaDefinition(ctx),
		Raw: smbObj(map[string]tftypes.Value{
			"timeouts": smbTimeoutsRaw(durations),
		}),
	}
	var m windowsSmbShareModel
	if diags := plan.Get(ctx, &m); diags.HasError() {
		t.Fatalf("plan.Get timeouts: %v", diags)
	}
	return m.Timeouts
}

func TestWindowsSmbShareModelFromState_PreservesTimeouts(t *testing.T) {
	prior := windowsSmbShareModel{
		Timeouts: mustSmbTimeouts(t, map[string]string{"create": "5m"}),
	}
	// applySmbShareInfo projects onto the caller's model; timeouts configured
	// by the operator must survive the projection.
	m := prior
	applySmbShareInfo(context.Background(), &m, okSmbState("Finance"), &diag.Diagnostics{})
	got, diags := m.Timeouts.Create(context.Background(), smbShareDefaultTimeout)
	if diags.HasError() {
		t.Fatalf("Timeouts.Create: %v", diags)
	}
	if got != 5*time.Minute {
		t.Errorf("Timeouts not preserved through applySmbShareInfo: create = %v, want 5m", got)
	}
}

func TestWindowsSmbShareResource_Create_StalledTransportIsBounded(t *testing.T) {
	r := &windowsSmbShareResource{client: &hangSmbShareClient{}}

	req := resource.CreateRequest{Plan: smbPlan(t, map[string]tftypes.Value{
		"timeouts": smbTimeoutsRaw(map[string]string{"create": "200ms"}),
	})}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsSmbShareSchemaDefinition(context.Background())}}

	start := time.Now()
	r.Create(context.Background(), req, resp)
	elapsed := time.Since(start)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag when the transport stalls past the create timeout")
	}
	if elapsed > 30*time.Second {
		t.Errorf("Create blocked for %v with a 200ms timeout", elapsed)
	}
}

// ---------------------------------------------------------------------------
// F01: description counts runes, not bytes
// ---------------------------------------------------------------------------

func TestSmbShareDescriptionValidator_RunesNotBytes(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name    string
		val     types.String
		wantErr bool
	}{
		{"256 ascii passes", types.StringValue(strings.Repeat("A", 256)), false},
		{"256 multi-byte runes pass", types.StringValue(strings.Repeat("é", 256)), false},
		// F01: 200 ASCII + 50 e-acute + 6 CJK = 256 runes / 318 UTF-8 bytes.
		{"F01 256 runes 318 bytes passes", types.StringValue(
			strings.Repeat("A", 200) + strings.Repeat("é", 50) + "日本語日本語"), false},
		{"257 ascii fails", types.StringValue(strings.Repeat("A", 257)), true},
		{"257 multi-byte runes fail", types.StringValue(strings.Repeat("é", 257)), true},
		{"null skips", types.StringNull(), false},
		{"unknown skips", types.StringUnknown(), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := &validator.StringResponse{}
			smbShareDescriptionValidator{}.ValidateString(ctx, validator.StringRequest{
				Path: path.Root("description"), ConfigValue: tc.val,
			}, resp)
			if resp.Diagnostics.HasError() != tc.wantErr {
				t.Errorf("wantErr=%v, got %v", tc.wantErr, resp.Diagnostics)
			}
		})
	}
	var descValidator smbShareDescriptionValidator
	if got := descValidator.Description(ctx); got == "" {
		t.Error("validator Description must not be empty")
	}
}

// The schema must carry the rune-counting validator (not LengthAtMost).
func TestWindowsSmbShareSchema_DescriptionValidatorIsRuneCounting(t *testing.T) {
	s := windowsSmbShareSchemaDefinition(context.Background())
	a, ok := s.Attributes["description"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", s.Attributes["description"])
	}
	found := false
	for _, v := range a.Validators {
		if _, ok := v.(smbShareDescriptionValidator); ok {
			found = true
		}
	}
	if !found {
		t.Fatal("description must carry smbShareDescriptionValidator (rune counting, F01)")
	}
	// A 256-rune / 318-byte description must survive schema validation.
	resp := &validator.StringResponse{}
	for _, v := range a.Validators {
		v.ValidateString(context.Background(), validator.StringRequest{
			Path:        path.Root("description"),
			ConfigValue: types.StringValue(strings.Repeat("A", 200) + strings.Repeat("é", 50) + "日本語日本語"),
		}, resp)
	}
	if resp.Diagnostics.HasError() {
		t.Errorf("F01 description must pass schema validation, got %v", resp.Diagnostics)
	}
}

// ---------------------------------------------------------------------------
// F02: trailing-backslash path preserves the planned spelling in state
// ---------------------------------------------------------------------------

func TestApplySmbShareInfo_PreservesPlannedPathSpelling(t *testing.T) {
	ctx := context.Background()
	var diags diag.Diagnostics
	// Planned with trailing backslash, host stores the normalised form:
	// state keeps the planned spelling so plan and state agree (F02).
	m := &windowsSmbShareModel{Path: types.StringValue(`D:\Shares\Trail\`)}
	st := okSmbState("Finance")
	st.Path = `D:\Shares\Trail`
	applySmbShareInfo(ctx, m, st, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	if got := m.Path.ValueString(); got != `D:\Shares\Trail\` {
		t.Errorf("planned path spelling must be preserved, got %q", got)
	}
	// A genuinely different directory surfaces the observed value.
	m2 := &windowsSmbShareModel{Path: types.StringValue(`D:\Shares\Other`)}
	applySmbShareInfo(ctx, m2, st, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	if got := m2.Path.ValueString(); got != `D:\Shares\Trail` {
		t.Errorf("out-of-band path must surface the observed value, got %q", got)
	}
}

// ---------------------------------------------------------------------------
// F03: `special` keeps prior state while unknown (no perpetual diff)
// ---------------------------------------------------------------------------

func TestSmbShareSpecialUsesStateForUnknown(t *testing.T) {
	s := windowsSmbShareSchemaDefinition(context.Background())
	a, ok := s.Attributes["special"].(schema.BoolAttribute)
	if !ok {
		t.Fatalf("expected schema.BoolAttribute, got %T", s.Attributes["special"])
	}
	if len(a.PlanModifiers) != 1 || !reflect.DeepEqual(a.PlanModifiers[0], boolplanmodifier.UseStateForUnknown()) {
		t.Errorf("special must carry boolplanmodifier.UseStateForUnknown() (F03), got %#v", a.PlanModifiers)
	}
}

// ---------------------------------------------------------------------------
// F03: Read echoes the configured max spelling when the host reports 0
// ---------------------------------------------------------------------------

func TestApplySmbShareInfo_PreservesConfiguredUnlimitedLimit(t *testing.T) {
	ctx := context.Background()
	var diags diag.Diagnostics
	// Configured max (plan on create / update-from-nonzero, or prior on
	// Read) with the host reporting 0: state keeps the max spelling so plan
	// and state agree (F03, same echo pattern as the F02 path preservation).
	m := &windowsSmbShareModel{ConcurrentUserLimit: types.Int64Value(winclient.SmbShareMaxConcurrentUserLimit)}
	st := okSmbState("Finance")
	st.ConcurrentUserLimit = 0
	applySmbShareInfo(ctx, m, st, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	if got := m.ConcurrentUserLimit.ValueInt64(); got != winclient.SmbShareMaxConcurrentUserLimit {
		t.Errorf("configured max must be preserved when the host reports 0, got %d", got)
	}
	// A genuinely different host limit surfaces the observed value.
	m2 := &windowsSmbShareModel{ConcurrentUserLimit: types.Int64Value(10)}
	st2 := okSmbState("Finance")
	st2.ConcurrentUserLimit = 20
	applySmbShareInfo(ctx, m2, st2, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	if got := m2.ConcurrentUserLimit.ValueInt64(); got != 20 {
		t.Errorf("out-of-band limit must surface the observed value, got %d", got)
	}
	// Prior 0 with host 0 stays 0.
	m3 := &windowsSmbShareModel{ConcurrentUserLimit: types.Int64Value(0)}
	st3 := okSmbState("Finance")
	st3.ConcurrentUserLimit = 0
	applySmbShareInfo(ctx, m3, st3, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	if got := m3.ConcurrentUserLimit.ValueInt64(); got != 0 {
		t.Errorf("zero limit must stay 0, got %d", got)
	}
}

// ---------------------------------------------------------------------------
// F03: concurrent_user_limit 4294967295 normalises to 0 at plan time
// ---------------------------------------------------------------------------

func TestSmbShareConcurrentUserLimitModifier(t *testing.T) {
	ctx := context.Background()
	s := windowsSmbShareSchemaDefinition(ctx)
	a, ok := s.Attributes["concurrent_user_limit"].(schema.Int64Attribute)
	if !ok {
		t.Fatalf("expected schema.Int64Attribute, got %T", s.Attributes["concurrent_user_limit"])
	}
	found := false
	for _, pm := range a.PlanModifiers {
		if _, ok := pm.(smbShareConcurrentUserLimitModifier); ok {
			found = true
		}
	}
	if !found {
		t.Fatal("concurrent_user_limit must carry smbShareConcurrentUserLimitModifier (F03)")
	}
	var mod smbShareConcurrentUserLimitModifier
	if got := mod.Description(ctx); got == "" {
		t.Error("modifier Description must not be empty")
	}
	// The unlimited upper bound normalises to 0 with a warning, but ONLY
	// when prior state is known and already 0 (plan==prior keeps the plan
	// valid under core's config-OR-prior rule, F03 attempt 3).
	req := planmodifier.Int64Request{
		Path:        path.Root("concurrent_user_limit"),
		ConfigValue: types.Int64Value(winclient.SmbShareMaxConcurrentUserLimit),
		PlanValue:   types.Int64Value(winclient.SmbShareMaxConcurrentUserLimit),
		StateValue:  types.Int64Value(0),
	}
	resp := &planmodifier.Int64Response{PlanValue: req.PlanValue}
	mod.PlanModifyInt64(ctx, req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diagnostics: %v", resp.Diagnostics)
	}
	if !resp.PlanValue.Equal(types.Int64Value(0)) {
		t.Errorf("PlanValue = %v, want 0 (unlimited normalised, prior 0, F03)", resp.PlanValue)
	}
	warned := false
	for _, d := range resp.Diagnostics {
		if d.Severity() == diag.SeverityWarning {
			warned = true
		}
	}
	if !warned {
		t.Error("normalisation must warn so the operator sees why the state reads 0")
	}
	// Any other prior (null on create, foreign value on update) keeps the
	// configured max so plan and destroy stay valid; convergence to the
	// host's 0 happens via the handler (send 0) and Read's echo.
	for _, tc := range []struct {
		name   string
		config types.Int64
		state  types.Int64
	}{
		{"zero stays", types.Int64Value(0), types.Int64Value(0)},
		{"ordinary value stays", types.Int64Value(10), types.Int64Value(10)},
		{"null no-op", types.Int64Null(), types.Int64Null()},
		{"unknown no-op", types.Int64Unknown(), types.Int64Null()},
		{"max on create (null prior) keeps config", types.Int64Value(winclient.SmbShareMaxConcurrentUserLimit), types.Int64Null()},
		{"max on update from nonzero keeps config", types.Int64Value(winclient.SmbShareMaxConcurrentUserLimit), types.Int64Value(10)},
		{"max on prior max keeps config", types.Int64Value(winclient.SmbShareMaxConcurrentUserLimit), types.Int64Value(winclient.SmbShareMaxConcurrentUserLimit)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := planmodifier.Int64Request{
				Path: path.Root("concurrent_user_limit"), ConfigValue: tc.config,
				PlanValue: tc.config, StateValue: tc.state,
			}
			rs := &planmodifier.Int64Response{PlanValue: r.PlanValue}
			mod.PlanModifyInt64(ctx, r, rs)
			if rs.Diagnostics.HasError() {
				t.Fatalf("unexpected diagnostics: %v", rs.Diagnostics)
			}
			if !rs.PlanValue.Equal(tc.config) {
				t.Errorf("PlanValue = %v, want untouched %v", rs.PlanValue, tc.config)
			}
		})
	}
}

func TestSmbShareSettingsFromModel_NormalisesUnlimitedLimit(t *testing.T) {
	ctx := context.Background()
	m := &windowsSmbShareModel{
		Description:           types.StringNull(),
		FolderEnumerationMode: types.StringValue(winclient.SmbShareFolderEnumerationUnrestricted),
		CachingMode:           types.StringValue(winclient.SmbShareCachingManual),
		ConcurrentUserLimit:   types.Int64Value(winclient.SmbShareMaxConcurrentUserLimit),
		EncryptData:           types.BoolValue(false),
		FullAccess:            types.SetNull(types.StringType),
		ChangeAccess:          types.SetNull(types.StringType),
		ReadAccess:            types.SetNull(types.StringType),
		NoAccess:              types.SetNull(types.StringType),
	}
	var diags diag.Diagnostics
	settings, ok := smbShareSettingsFromModel(ctx, m, &diags)
	if !ok {
		t.Fatalf("settings must decode, got %v", diags)
	}
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	if settings.ConcurrentUserLimit != 0 {
		t.Errorf("ConcurrentUserLimit = %d, want 0 (unlimited normalised for the host, F03)", settings.ConcurrentUserLimit)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
