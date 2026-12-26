// Package provider — unit tests for windows_feature.
//
// These tests exercise schema, CRUD handlers, ImportState, helpers and
// addFeatureDiag without touching SSH. CRUD handlers are driven via a
// fakeFeatureClient injected into windowsFeatureResource.feat.
//
// The 9 spec edge cases are covered:
//
//	EC-1 unknown feature   -> Create returns not_found error diag
//	EC-2 drift removal     -> Read sees nil info, RemoveResource called
//	EC-3 source missing    -> Create returns source_missing diag
//	EC-4 reboot warning    -> Install reports RestartNeeded -> warning diag
//	EC-5 permission denied -> Read returns permission_denied diag
//	EC-6 ForceNew on include_* -> schema-level RequiresReplace asserted
//	EC-7 dependency missing -> Create returns dependency_missing diag
//	EC-8 timeout           -> Install returns timeout diag
//	EC-9 unsupported SKU   -> Read returns unsupported_sku diag
package provider

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// -----------------------------------------------------------------------------
// Metadata + Schema
// -----------------------------------------------------------------------------

func TestFeatureMetadata(t *testing.T) {
	r := &windowsFeatureResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_feature" {
		t.Errorf("TypeName = %q, want windows_feature", resp.TypeName)
	}
}

func TestFeatureSchema_HasRequiredAttributes(t *testing.T) {
	s := windowsFeatureSchemaDefinition(context.Background())
	want := []string{
		"id", "name", "display_name", "description", "installed",
		"include_sub_features", "include_management_tools", "source",
		"restart", "restart_pending", "install_state",
	}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
}

func TestFeatureSchema_ResourceLevelCall(t *testing.T) {
	r := &windowsFeatureResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if len(resp.Schema.Attributes) == 0 {
		t.Error("Schema() produced empty schema")
	}
}

// EC-6: name / include_sub_features / include_management_tools must use
// RequiresReplace plan modifiers.
func TestFeatureSchema_ForceNewAttributes_EC6(t *testing.T) {
	s := windowsFeatureSchemaDefinition(context.Background())

	matchesReplace := func(desc string) bool {
		l := strings.ToLower(desc)
		return strings.Contains(l, "replace") || strings.Contains(l, "recreate")
	}

	// name -> StringAttribute
	nameAttr, ok := s.Attributes["name"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("name attr type = %T", s.Attributes["name"])
	}
	foundName := false
	for _, m := range nameAttr.PlanModifiers {
		if matchesReplace(m.Description(context.Background())) ||
			matchesReplace(m.MarkdownDescription(context.Background())) {
			foundName = true
		}
	}
	if !foundName {
		t.Error("EC-6: name must have RequiresReplace plan modifier")
	}

	for _, name := range []string{"include_sub_features", "include_management_tools"} {
		boolAttr, ok := s.Attributes[name].(rschema.BoolAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T", name, s.Attributes[name])
		}
		found := false
		for _, m := range boolAttr.PlanModifiers {
			if matchesReplace(m.Description(context.Background())) ||
				matchesReplace(m.MarkdownDescription(context.Background())) {
				found = true
			}
		}
		if !found {
			t.Errorf("EC-6: %s must have RequiresReplace plan modifier", name)
		}
	}
}

// Name regex sanity, mirrors the spec validation.
func TestFeatureNameRegex(t *testing.T) {
	re := regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]*$")
	ok := []string{"Web-Server", "DNS", "RSAT-AD-PowerShell", "a", "Foo.Bar", "X_Y"}
	ko := []string{"", "-Web", ".dot", "with space", "with/slash", "%pc"}
	for _, s := range ok {
		if !re.MatchString(s) {
			t.Errorf("expected %q to match", s)
		}
	}
	for _, s := range ko {
		if re.MatchString(s) {
			t.Errorf("expected %q NOT to match", s)
		}
	}
}

// -----------------------------------------------------------------------------
// addFeatureDiag
// -----------------------------------------------------------------------------

func TestAddFeatureDiag_StructuredError(t *testing.T) {
	diags := &diag.Diagnostics{}
	fe := winclient.NewFeatureError(
		winclient.FeatureErrorPermission,
		"access denied", nil,
		map[string]string{"name": "Web-Server", "host": "WIN01"},
	)
	addFeatureDiag(diags, "Read failed", fe)
	if !diags.HasError() {
		t.Fatal("expected error diag")
	}
	detail := (*diags)[0].Detail()
	if !strings.Contains(detail, "permission_denied") {
		t.Errorf("missing kind in detail: %s", detail)
	}
	if !strings.Contains(detail, "access denied") {
		t.Errorf("missing message in detail: %s", detail)
	}
	if !strings.Contains(detail, "Web-Server") {
		t.Errorf("missing context name: %s", detail)
	}
}

func TestAddFeatureDiag_PlainError(t *testing.T) {
	diags := &diag.Diagnostics{}
	addFeatureDiag(diags, "Generic", errors.New("boom"))
	if !diags.HasError() {
		t.Fatal("expected error diag")
	}
	if !strings.Contains((*diags)[0].Detail(), "boom") {
		t.Errorf("missing underlying text: %s", (*diags)[0].Detail())
	}
}

func TestAddFeatureDiag_WithCause(t *testing.T) {
	diags := &diag.Diagnostics{}
	fe := winclient.NewFeatureError(
		winclient.FeatureErrorUnknown,
		"SSH transport error during \"read\"",
		errors.New("winclient: dial: connection refused"),
		map[string]string{"host": "WIN01"},
	)
	addFeatureDiag(diags, "Read failed", fe)
	if !diags.HasError() {
		t.Fatal("expected error diag")
	}
	if !strings.Contains((*diags)[0].Detail(), "winclient: dial") {
		t.Errorf("missing cause in detail: %s", (*diags)[0].Detail())
	}
}

// -----------------------------------------------------------------------------
// modelFromFeature + applyInstallResult
// -----------------------------------------------------------------------------

func TestModelFromFeature_AllFields(t *testing.T) {
	info := &winclient.FeatureInfo{
		Name: "Web-Server", DisplayName: "Web Server", Description: "IIS",
		Installed: true, InstallState: "Installed", RestartPending: false,
	}
	prior := windowsFeatureModel{
		IncludeSubFeatures:     types.BoolValue(true),
		IncludeManagementTools: types.BoolValue(false),
		Source:                 types.StringValue(`\\srv\share`),
		Restart:                types.BoolValue(true),
	}
	got, md := modelFromFeature(info, prior)
	if md.HasError() {
		t.Fatalf("modelFromFeature diags: %v", md)
	}
	if got.ID.ValueString() != "Web-Server" || got.Name.ValueString() != "Web-Server" {
		t.Errorf("ID/Name mismatch: %+v", got)
	}
	if !got.Installed.ValueBool() || got.InstallState.ValueString() != "Installed" {
		t.Errorf("Installed/InstallState mismatch")
	}
	if !got.IncludeSubFeatures.ValueBool() || got.Source.ValueString() != `\\srv\share` || !got.Restart.ValueBool() {
		t.Errorf("desired-input fields not preserved: %+v", got)
	}
}

func TestModelFromFeature_NullDefaults(t *testing.T) {
	info := &winclient.FeatureInfo{Name: "X", InstallState: "Available"}
	prior := windowsFeatureModel{
		IncludeSubFeatures:     types.BoolNull(),
		IncludeManagementTools: types.BoolUnknown(),
		Restart:                types.BoolNull(),
	}
	got, md := modelFromFeature(info, prior)
	if md.HasError() {
		t.Fatalf("modelFromFeature diags: %v", md)
	}
	if got.IncludeSubFeatures.ValueBool() {
		t.Error("IncludeSubFeatures default should be false")
	}
	if got.IncludeManagementTools.ValueBool() {
		t.Error("IncludeManagementTools default should be false")
	}
	if got.Restart.ValueBool() {
		t.Error("Restart default should be false")
	}
}

func TestModelFromFeature_InvalidInstallState(t *testing.T) {
	// install_state is pure-Computed (no schema validator): an unexpected
	// host spelling must surface as an error diagnostic from the
	// projection, not as schema rejection.
	info := &winclient.FeatureInfo{Name: "Web-Server", InstallState: "Bogus"}
	_, md := modelFromFeature(info, windowsFeatureModel{})
	if !md.HasError() {
		t.Fatal("expected error diagnostic for unknown host install_state")
	}
}

// Name casing (#549): canonical host casing lives only in id; name
// preserves the prior (config/state) spelling when it matches the host name
// case-insensitively, so a lowercase config never triggers RequiresReplace
// on the next plan. A missing/different prior spelling falls back to the
// canonical host spelling.
func TestModelFromFeature_NameCasingPreserved(t *testing.T) {
	for _, tc := range []struct {
		name      string
		priorName types.String
		wantName  string
	}{
		{"lowercase prior preserved", types.StringValue("web-server"), "web-server"},
		{"uppercase prior preserved", types.StringValue("WEB-SERVER"), "WEB-SERVER"},
		{"canonical prior preserved", types.StringValue("Web-Server"), "Web-Server"},
		{"null prior falls back to host", types.StringNull(), "Web-Server"},
		{"unknown prior falls back to host", types.StringUnknown(), "Web-Server"},
		{"empty prior falls back to host", types.StringValue(""), "Web-Server"},
		{"different prior falls back to host", types.StringValue("DNS"), "Web-Server"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := windowsFeatureModel{Name: tc.priorName}
			info := &winclient.FeatureInfo{Name: "Web-Server", InstallState: "Installed", Installed: true}
			got, md := modelFromFeature(info, prior)
			if md.HasError() {
				t.Fatalf("diags: %v", md)
			}
			if got.Name.ValueString() != tc.wantName {
				t.Errorf("name = %q, want %q", got.Name.ValueString(), tc.wantName)
			}
			if got.ID.ValueString() != "Web-Server" {
				t.Errorf("id must carry canonical host casing, got %q", got.ID.ValueString())
			}
		})
	}
}

// ModifyPlan (#549): a case-only planned name folds back to the state
// spelling (no replacement) — a FULL fold that also restores the
// pure-Computed attributes core blanks to (known after apply) on the
// RequiresReplace trigger (windows_hostname attempt-2 residual; live CI
// regression: name-only fold left a non-empty update plan). The fold fires
// ONLY when no other configured attribute changes (unknown counts as
// changing); otherwise, and for a genuinely different name, the plan flows
// through untouched so RequiresReplace/Update persist the config spelling.
// Null plan/state (create/destroy) is a no-op.
func TestFeatureModifyPlan_CaseOnlyName(t *testing.T) {
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	ctx := context.Background()
	r := &windowsFeatureResource{}

	run := func(planRaw, stateRaw tftypes.Value) windowsFeatureModel {
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()}}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			Plan:  tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()},
			State: tfsdk.State{Schema: schemaDef, Raw: stateRaw.Copy()},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diags: %v", resp.Diagnostics)
		}
		if planRaw.IsNull() {
			return windowsFeatureModel{} // null plan: nothing to decode
		}
		var m windowsFeatureModel
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return m
	}
	nameObj := func(name string) tftypes.Value {
		return featObj(map[string]tftypes.Value{
			"id":   tftypes.NewValue(tftypes.String, "Web-Server"),
			"name": tftypes.NewValue(tftypes.String, name),
		})
	}

	// Case-only difference folds to the state spelling.
	if got := run(nameObj("web-server"), nameObj("Web-Server")); got.Name.ValueString() != "Web-Server" {
		t.Errorf("case-only planned name must fold to state spelling, got %q", got.Name.ValueString())
	}

	// Full-fold regression (live CI): core blanks the pure-Computed attrs
	// to unknown on the RequiresReplace trigger; the fold must restore them
	// from state so the folded plan equals prior state (empty plan).
	unkStr := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	unkBool := tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)
	fullObj := func(name string, computedUnknown bool, extra map[string]tftypes.Value) tftypes.Value {
		vals := map[string]tftypes.Value{
			"id":              tftypes.NewValue(tftypes.String, "Web-Server"),
			"name":            tftypes.NewValue(tftypes.String, name),
			"display_name":    tftypes.NewValue(tftypes.String, "Web Server"),
			"description":     tftypes.NewValue(tftypes.String, "IIS"),
			"installed":       tftypes.NewValue(tftypes.Bool, true),
			"install_state":   tftypes.NewValue(tftypes.String, "Installed"),
			"restart_pending": tftypes.NewValue(tftypes.Bool, false),
		}
		if computedUnknown {
			vals["display_name"] = unkStr
			vals["description"] = unkStr
			vals["installed"] = unkBool
			vals["install_state"] = unkStr
			vals["restart_pending"] = unkBool
		}
		for k, v := range extra {
			vals[k] = v
		}
		return featObj(vals)
	}
	got := run(fullObj("web-server", true, nil), fullObj("Web-Server", false, nil))
	if got.Name.ValueString() != "Web-Server" {
		t.Errorf("full fold: name = %q, want state spelling Web-Server", got.Name.ValueString())
	}
	if got.DisplayName.IsUnknown() || got.DisplayName.ValueString() != "Web Server" ||
		got.Description.IsUnknown() || got.Description.ValueString() != "IIS" ||
		got.Installed.IsUnknown() || !got.Installed.ValueBool() ||
		got.InstallState.IsUnknown() || got.InstallState.ValueString() != "Installed" ||
		got.RestartPending.IsUnknown() || got.RestartPending.ValueBool() {
		t.Errorf("full fold must restore pure-Computed attrs from state, got %+v", got)
	}

	// Case-only name + another configured attr changed: NOT folded (the
	// pending change must persist the config spelling via Update).
	got = run(
		fullObj("web-server", true, map[string]tftypes.Value{"include_management_tools": tftypes.NewValue(tftypes.Bool, true)}),
		fullObj("Web-Server", false, nil),
	)
	if got.Name.ValueString() != "web-server" {
		t.Errorf("case+change must not fold: name = %q, want config spelling web-server", got.Name.ValueString())
	}
	if !got.DisplayName.IsUnknown() {
		t.Errorf("case+change must leave computed attrs untouched (still unknown), got display_name=%q", got.DisplayName.ValueString())
	}
	if !got.IncludeManagementTools.ValueBool() {
		t.Error("case+change: planned include_management_tools must be preserved")
	}

	// Case-only name + another configured attr unknown: NOT folded.
	got = run(
		fullObj("web-server", true, map[string]tftypes.Value{"include_sub_features": unkBool}),
		fullObj("Web-Server", false, nil),
	)
	if got.Name.ValueString() != "web-server" || !got.DisplayName.IsUnknown() {
		t.Errorf("case+unknown must not fold: name=%q display_name_unknown=%v", got.Name.ValueString(), got.DisplayName.IsUnknown())
	}
	// A genuinely different name must NOT fold (real rename still replaces).
	if got := run(nameObj("DNS"), nameObj("Web-Server")); got.Name.ValueString() != "DNS" {
		t.Errorf("different planned name must be left untouched, got %q", got.Name.ValueString())
	}
	// Null plan (destroy) and null state (create) are no-ops.
	nullRaw := tftypes.NewValue(featureObjectType(), nil)
	if got := run(nullRaw, nameObj("Web-Server")); !got.Name.IsNull() && got.Name.ValueString() != "" {
		t.Errorf("null plan must be a no-op, got name %q", got.Name.ValueString())
	}
	if got := run(nameObj("web-server"), nullRaw); got.Name.ValueString() != "web-server" {
		t.Errorf("null state must leave the plan untouched, got %q", got.Name.ValueString())
	}
}

// ModifyPlan drift (#556): a state that knows the feature is NOT
// installed (Available/Removed persisted after an out-of-band uninstall)
// must force a non-empty update so the next apply reinstalls, instead of
// an empty plan against a lying state. Steady Installed=true stays
// untouched (the #549/#577 case-fold must remain plan-empty) and an
// unknown state installed is untouched. The drift marking composes AFTER
// the case-fold: a case-only name with Installed=false folds the name but
// still marks the computed attributes unknown.
func TestFeatureModifyPlan_DriftNotInstalled556(t *testing.T) {
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	ctx := context.Background()
	r := &windowsFeatureResource{}

	run := func(planRaw, stateRaw tftypes.Value) windowsFeatureModel {
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()}}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			Plan:  tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()},
			State: tfsdk.State{Schema: schemaDef, Raw: stateRaw.Copy()},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diags: %v", resp.Diagnostics)
		}
		var m windowsFeatureModel
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return m
	}
	obj := func(name string, installed, installState tftypes.Value) tftypes.Value {
		return featObj(map[string]tftypes.Value{
			"id":              tftypes.NewValue(tftypes.String, "Web-Server"),
			"name":            tftypes.NewValue(tftypes.String, name),
			"display_name":    tftypes.NewValue(tftypes.String, "Web Server"),
			"description":     tftypes.NewValue(tftypes.String, "IIS"),
			"installed":       installed,
			"install_state":   installState,
			"restart_pending": tftypes.NewValue(tftypes.Bool, false),
		})
	}
	knownFalse := tftypes.NewValue(tftypes.Bool, false)
	knownTrue := tftypes.NewValue(tftypes.Bool, true)
	available := tftypes.NewValue(tftypes.String, "Available")
	installedState := tftypes.NewValue(tftypes.String, "Installed")
	unkBool := tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)
	unkStr := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)

	// Drift: identical name, state knows installed=false (Available).
	got := run(obj("Web-Server", knownFalse, available), obj("Web-Server", knownFalse, available))
	if !got.Installed.IsUnknown() || !got.InstallState.IsUnknown() {
		t.Errorf("drift (Available state) must mark installed+install_state unknown to force reinstall, got installed unknown=%v state=%q", got.Installed.IsUnknown(), got.InstallState.ValueString())
	}
	if !got.DisplayName.IsUnknown() || !got.Description.IsUnknown() || !got.RestartPending.IsUnknown() {
		t.Errorf("drift must mark the other pure-Computed attrs unknown too, got %+v", got)
	}

	// Steady Installed=true: untouched.
	got = run(obj("Web-Server", knownTrue, installedState), obj("Web-Server", knownTrue, installedState))
	if got.Installed.IsUnknown() || !got.Installed.ValueBool() || got.InstallState.ValueString() != "Installed" {
		t.Errorf("steady Installed must stay untouched, got %+v", got)
	}

	// Unknown state installed: untouched (install_state stays known).
	got = run(obj("Web-Server", unkBool, available), obj("Web-Server", unkBool, available))
	if !got.Installed.IsUnknown() || got.InstallState.IsUnknown() || got.InstallState.ValueString() != "Available" {
		t.Errorf("unknown state installed must be untouched, got %+v", got)
	}

	// Case-only fold when Installed=true: still folds to plan-empty (#577).
	got = run(obj("web-server", unkBool, unkStr), obj("Web-Server", knownTrue, installedState))
	if got.Name.ValueString() != "Web-Server" || got.Installed.IsUnknown() || !got.Installed.ValueBool() ||
		got.InstallState.ValueString() != "Installed" {
		t.Errorf("case-only fold with Installed=true must restore state values, got %+v", got)
	}

	// Null state installed (#556 LOW8): untouched — the plan's known
	// values stay known (no computed marked unknown), for both an
	// identical name and a case-only name (fold behaviour as existing:
	// with computed values present in both plan and state, nothing is
	// blanked by core here so the plan simply flows through).
	nullBool := tftypes.NewValue(tftypes.Bool, nil)
	got = run(obj("Web-Server", knownFalse, available), obj("Web-Server", nullBool, available))
	if got.Installed.IsUnknown() || got.Installed.ValueBool() || got.InstallState.IsUnknown() || got.InstallState.ValueString() != "Available" {
		t.Errorf("null state installed must be untouched (plan keeps known false/Available), got %+v", got)
	}
	got = run(obj("web-server", knownFalse, available), obj("Web-Server", nullBool, available))
	if got.Name.ValueString() != "Web-Server" {
		t.Errorf("null state installed + case-only: name fold must still apply, got %q", got.Name.ValueString())
	}
	if got.Installed.IsUnknown() || got.InstallState.IsUnknown() {
		t.Errorf("null state installed + case-only: computed must not be marked unknown by drift, got %+v", got)
	}

	// Case-only + drift: name folds, computed attributes marked unknown.
	got = run(obj("web-server", unkBool, unkStr), obj("Web-Server", knownFalse, available))
	if got.Name.ValueString() != "Web-Server" {
		t.Errorf("case+drift: name must still fold to state spelling, got %q", got.Name.ValueString())
	}
	if !got.Installed.IsUnknown() || !got.InstallState.IsUnknown() {
		t.Errorf("case+drift: installed+install_state must be unknown (forces reinstall update), got %+v", got)
	}
}

// Second-plan lowercase test (#549): a Create with name="web-server"
// against a host reporting canonical "Web-Server" must persist
// name="web-server" (id="Web-Server"), so the next plan with the same
// lowercase config sees planned == state and RequiresReplace does not
// fire.
func TestFeatureSecondPlan_LowercaseNameNoReplace(t *testing.T) {
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	ctx := context.Background()
	fake := &fakeFeatureClient{
		installOut: okFeatureInfo(),
		installRes: &winclient.InstallResult{Success: true, ExitCode: "Success"},
	}
	r := &windowsFeatureResource{feat: fake}
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"name": tftypes.NewValue(tftypes.String, "web-server"),
		}),
	}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaDef, Raw: featObj(nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %v", resp.Diagnostics)
	}
	var created windowsFeatureModel
	if d := resp.State.Get(ctx, &created); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if created.Name.ValueString() != "web-server" || created.ID.ValueString() != "Web-Server" {
		t.Fatalf("created state must preserve config spelling in name, canonical in id: name=%q id=%q", created.Name.ValueString(), created.ID.ValueString())
	}

	secondPlanRaw := featObj(map[string]tftypes.Value{
		"name": tftypes.NewValue(tftypes.String, "web-server"),
	})
	mpResp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schemaDef, Raw: secondPlanRaw.Copy()}}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:  tfsdk.Plan{Schema: schemaDef, Raw: secondPlanRaw.Copy()},
		State: tfsdk.State{Schema: schemaDef, Raw: resp.State.Raw.Copy()},
	}, mpResp)
	if mpResp.Diagnostics.HasError() {
		t.Fatalf("second-plan ModifyPlan diags: %v", mpResp.Diagnostics)
	}
	var planned windowsFeatureModel
	if d := mpResp.Plan.Get(ctx, &planned); d.HasError() {
		t.Fatalf("second-plan Get: %v", d)
	}
	if planned.Name.ValueString() != created.Name.ValueString() {
		t.Errorf("second plan name %q must equal state name %q exactly (otherwise RequiresReplace fires on every apply)", planned.Name.ValueString(), created.Name.ValueString())
	}
}

// Import with a lowercase ID (#549): ImportState seeds name=id="web-server"
// and the first Read must preserve that spelling in name (canonical casing
// only in id), so the imported resource converges with a lowercase config.
func TestFeatureImport_LowercaseIDReadPreservesSpelling(t *testing.T) {
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	ctx := context.Background()
	r := &windowsFeatureResource{feat: &fakeFeatureClient{readOut: okFeatureInfo()}}

	importResp := &resource.ImportStateResponse{State: tfsdk.State{Schema: schemaDef, Raw: featObj(nil)}}
	r.ImportState(ctx, resource.ImportStateRequest{ID: "web-server"}, importResp)
	if importResp.Diagnostics.HasError() {
		t.Fatalf("ImportState diags: %v", importResp.Diagnostics)
	}
	readResp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaDef, Raw: importResp.State.Raw.Copy()}}
	r.Read(ctx, resource.ReadRequest{State: importResp.State}, readResp)
	if readResp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %v", readResp.Diagnostics)
	}
	var m windowsFeatureModel
	if d := readResp.State.Get(ctx, &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.Name.ValueString() != "web-server" || m.ID.ValueString() != "Web-Server" {
		t.Errorf("after import+Read: name=%q id=%q, want name=web-server (import spelling) id=Web-Server (canonical)", m.Name.ValueString(), m.ID.ValueString())
	}
}

func TestFeatureRead_Handler_InvalidInstallState(t *testing.T) {
	bad := okFeatureInfo()
	bad.InstallState = "Bogus"
	fake := &fakeFeatureClient{readOut: bad}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"id":   tftypes.NewValue(tftypes.String, "Web-Server"),
			"name": tftypes.NewValue(tftypes.String, "Web-Server"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("Read must fail when the host reports an unknown install_state")
	}
}

func TestApplyInstallResult_RestartWarning_EC4(t *testing.T) {
	d := &diag.Diagnostics{}
	m := &windowsFeatureModel{
		Name:           types.StringValue("Web-Server"),
		RestartPending: types.BoolValue(false),
	}
	plan := windowsFeatureModel{Restart: types.BoolValue(false)}
	r := &winclient.InstallResult{RestartNeeded: true, ExitCode: "SuccessRestartRequired"}
	applyInstallResult(d, m, plan, r)
	if !m.RestartPending.ValueBool() {
		t.Error("EC-4: RestartPending should be set true")
	}
	if d.WarningsCount() == 0 {
		t.Error("EC-4: a warning diagnostic must be emitted")
	}
}

func TestApplyInstallResult_RestartTrueScheduled_Warns(t *testing.T) {
	d := &diag.Diagnostics{}
	m := &windowsFeatureModel{Name: types.StringValue("X")}
	plan := windowsFeatureModel{Restart: types.BoolValue(true)}
	r := &winclient.InstallResult{RestartNeeded: true, ExitCode: "SuccessRestartRequired", RebootScheduled: true}
	applyInstallResult(d, m, plan, r)
	if !m.RestartPending.ValueBool() {
		t.Error("RestartPending should be set true")
	}
	if d.WarningsCount() != 1 {
		t.Fatalf("expected one deferred-reboot warning when restart=true and scheduled; got %d", d.WarningsCount())
	}
	if got := (*d)[0].Summary() + " / " + (*d)[0].Detail(); !strings.Contains(strings.ToLower(got), "60s") && !strings.Contains(strings.ToLower(got), "60 s") {
		t.Errorf("scheduled warning should mention the ~60s window, got: %q", got)
	}
}

func TestApplyInstallResult_RestartTrueScheduleFailure_Warns(t *testing.T) {
	d := &diag.Diagnostics{}
	m := &windowsFeatureModel{Name: types.StringValue("X")}
	plan := windowsFeatureModel{Restart: types.BoolValue(true)}
	r := &winclient.InstallResult{RestartNeeded: true, ExitCode: "SuccessRestartRequired", RebootScheduled: false}
	applyInstallResult(d, m, plan, r)
	if !m.RestartPending.ValueBool() {
		t.Error("RestartPending should be set true even when scheduling failed")
	}
	if d.WarningsCount() != 1 {
		t.Fatalf("expected one schedule-failure warning when reboot_scheduled=false; got %d", d.WarningsCount())
	}
}

func TestApplyInstallResult_NoRebootNeeded_NoWarning(t *testing.T) {
	d := &diag.Diagnostics{}
	m := &windowsFeatureModel{Name: types.StringValue("X")}
	plan := windowsFeatureModel{Restart: types.BoolValue(true)}
	r := &winclient.InstallResult{RestartNeeded: false, ExitCode: "Success", RebootScheduled: false}
	applyInstallResult(d, m, plan, r)
	if d.WarningsCount() != 0 || d.HasError() {
		t.Errorf("no warning expected when no reboot is needed; got %v", d)
	}
}

func TestApplyInstallResult_NilResult(t *testing.T) {
	d := &diag.Diagnostics{}
	m := &windowsFeatureModel{}
	applyInstallResult(d, m, windowsFeatureModel{}, nil)
	if d.HasError() || d.WarningsCount() != 0 {
		t.Error("nil result must be a no-op")
	}
}

// #200: restart=true with RestartNeeded records restart_pending and warns
// about the incoming deferred reboot (~60s out, per-resource window).
func TestApplyInstallResult_RestartTrue_SetsPendingWarns(t *testing.T) {
	d := &diag.Diagnostics{}
	m := &windowsFeatureModel{
		Name:           types.StringValue("AD-Domain-Services"),
		RestartPending: types.BoolValue(false),
	}
	plan := windowsFeatureModel{Restart: types.BoolValue(true)}
	r := &winclient.InstallResult{RestartNeeded: true, ExitCode: "SuccessRestartRequired", RebootScheduled: true}
	applyInstallResult(d, m, plan, r)
	if !m.RestartPending.ValueBool() {
		t.Error("RestartPending should be set true when RestartNeeded, even with restart=true")
	}
	if d.HasError() || d.WarningsCount() != 1 {
		t.Errorf("one deferred-reboot warning expected when restart=true and scheduled; got %v", d)
	}
}

// #200: the restart description must document the deferred-reboot contract
// (detached shutdown ~60s after state is recorded, only when required).
func TestFeatureSchema_RestartDeferredReboot(t *testing.T) {
	s := windowsFeatureSchemaDefinition(context.Background())
	attr, ok := s.Attributes["restart"].(rschema.BoolAttribute)
	if !ok {
		t.Fatalf("restart attr type = %T", s.Attributes["restart"])
	}
	desc := attr.Description
	for _, want := range []string{"60", "shutdown", "restart_pending", "at most one", "per-resource", "separately"} {
		if !strings.Contains(strings.ToLower(desc), strings.ToLower(want)) {
			t.Errorf("restart description should mention %q, got: %q", want, desc)
		}
	}
}

// -----------------------------------------------------------------------------
// Configure
// -----------------------------------------------------------------------------

func TestFeatureConfigure_NilProviderData(t *testing.T) {
	r := &windowsFeatureResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should be a no-op, got %v", resp.Diagnostics)
	}
}

func TestFeatureConfigure_WrongType(t *testing.T) {
	r := &windowsFeatureResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong-type ProviderData should error")
	}
}

func TestFeatureConfigure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: winclient.BoolPtr(true)})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	r := &windowsFeatureResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if r.feat == nil {
		t.Error("Configure must populate feat")
	}
}

func TestNewWindowsFeatureResource_NotNil(t *testing.T) {
	if NewWindowsFeatureResource() == nil {
		t.Fatal("constructor must not return nil")
	}
}

// -----------------------------------------------------------------------------
// Fake WindowsFeatureClient
// -----------------------------------------------------------------------------

type fakeFeatureClient struct {
	readOut    *winclient.FeatureInfo
	readErr    error
	installIn  winclient.FeatureInput
	installOut *winclient.FeatureInfo
	installRes *winclient.InstallResult
	installErr error
	uninstIn   winclient.FeatureInput
	uninstOut  *winclient.FeatureInfo
	uninstRes  *winclient.InstallResult
	uninstErr  error
}

func (f *fakeFeatureClient) Read(_ context.Context, _ string) (*winclient.FeatureInfo, error) {
	return f.readOut, f.readErr
}
func (f *fakeFeatureClient) Install(_ context.Context, in winclient.FeatureInput) (*winclient.FeatureInfo, *winclient.InstallResult, error) {
	f.installIn = in
	return f.installOut, f.installRes, f.installErr
}
func (f *fakeFeatureClient) Uninstall(_ context.Context, in winclient.FeatureInput) (*winclient.FeatureInfo, *winclient.InstallResult, error) {
	f.uninstIn = in
	return f.uninstOut, f.uninstRes, f.uninstErr
}

// -----------------------------------------------------------------------------
// Schema-shaped tftypes object helpers
// -----------------------------------------------------------------------------

func featureObjectType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                       tftypes.String,
		"name":                     tftypes.String,
		"display_name":             tftypes.String,
		"description":              tftypes.String,
		"installed":                tftypes.Bool,
		"include_sub_features":     tftypes.Bool,
		"include_management_tools": tftypes.Bool,
		"source":                   tftypes.String,
		"restart":                  tftypes.Bool,
		"restart_pending":          tftypes.Bool,
		"install_state":            tftypes.String,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

// featureNullTimeoutsValue is the zero (absent) value for the `timeouts {}`
// nested attribute, matching the shape declared in featureObjectType.
func featureNullTimeoutsValue() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

// featureTimeoutsWithRead builds a `timeouts {}` value carrying a read duration.
func featureTimeoutsWithRead(d string) tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, map[string]tftypes.Value{
		"create": tftypes.NewValue(tftypes.String, nil),
		"read":   tftypes.NewValue(tftypes.String, d),
		"update": tftypes.NewValue(tftypes.String, nil),
		"delete": tftypes.NewValue(tftypes.String, nil),
	})
}

func featObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := map[string]tftypes.Value{
		"id":                       tftypes.NewValue(tftypes.String, nil),
		"name":                     tftypes.NewValue(tftypes.String, nil),
		"display_name":             tftypes.NewValue(tftypes.String, nil),
		"description":              tftypes.NewValue(tftypes.String, nil),
		"installed":                tftypes.NewValue(tftypes.Bool, nil),
		"include_sub_features":     tftypes.NewValue(tftypes.Bool, false),
		"include_management_tools": tftypes.NewValue(tftypes.Bool, false),
		"source":                   tftypes.NewValue(tftypes.String, nil),
		"restart":                  tftypes.NewValue(tftypes.Bool, false),
		"restart_pending":          tftypes.NewValue(tftypes.Bool, nil),
		"install_state":            tftypes.NewValue(tftypes.String, nil),
		"timeouts":                 featureNullTimeoutsValue(),
	}
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(featureObjectType(), base)
}

func okFeatureInfo() *winclient.FeatureInfo {
	return &winclient.FeatureInfo{
		Name: "Web-Server", DisplayName: "Web Server", Description: "IIS",
		Installed: true, InstallState: "Installed", RestartPending: false,
	}
}

// -----------------------------------------------------------------------------
// CRUD handler tests
// -----------------------------------------------------------------------------

func TestFeatureCreate_Handler_HappyPath(t *testing.T) {
	fake := &fakeFeatureClient{
		installOut: okFeatureInfo(),
		installRes: &winclient.InstallResult{Success: true, ExitCode: "Success"},
	}
	r := &windowsFeatureResource{feat: fake}

	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"name":                     tftypes.NewValue(tftypes.String, "Web-Server"),
			"include_sub_features":     tftypes.NewValue(tftypes.Bool, true),
			"include_management_tools": tftypes.NewValue(tftypes.Bool, true),
			"source":                   tftypes.NewValue(tftypes.String, `\\srv\sxs`),
			"restart":                  tftypes.NewValue(tftypes.Bool, false),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: featObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if fake.installIn.Name != "Web-Server" {
		t.Errorf("Install input Name = %q", fake.installIn.Name)
	}
	if !fake.installIn.IncludeSubFeatures || !fake.installIn.IncludeManagementTools {
		t.Errorf("include_* not propagated: %+v", fake.installIn)
	}
	if fake.installIn.Source != `\\srv\sxs` {
		t.Errorf("Source not propagated: %q", fake.installIn.Source)
	}
}

func TestFeatureCreate_Handler_RestartWarning_EC4(t *testing.T) {
	fake := &fakeFeatureClient{
		installOut: okFeatureInfo(),
		installRes: &winclient.InstallResult{Success: true, RestartNeeded: true, ExitCode: "SuccessRestartRequired"},
	}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"name":    tftypes.NewValue(tftypes.String, "Web-Server"),
			"restart": tftypes.NewValue(tftypes.Bool, false),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: featObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", resp.Diagnostics)
	}
	if resp.Diagnostics.WarningsCount() == 0 {
		t.Error("EC-4: expected a reboot warning when RestartNeeded && restart=false")
	}
}

func TestFeatureCreate_Handler_NotFound_EC1(t *testing.T) {
	fake := &fakeFeatureClient{
		installErr: winclient.NewFeatureError(winclient.FeatureErrorNotFound,
			"Feature 'Bogus' was not found", nil, map[string]string{"name": "Bogus"}),
	}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"name": tftypes.NewValue(tftypes.String, "Bogus"),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: featObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("EC-1 expected error diag")
	}
}

func TestFeatureCreate_Handler_SourceMissing_EC3(t *testing.T) {
	fake := &fakeFeatureClient{
		installErr: winclient.NewFeatureError(winclient.FeatureErrorSourceMissing,
			"install_state=Removed; provide source", nil, nil),
	}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"name": tftypes.NewValue(tftypes.String, "Web-Server"),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: featObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("EC-3 expected error diag")
	}
	if !strings.Contains(strings.Join(diagDetails(resp.Diagnostics), "\n"), "source_missing") {
		t.Errorf("EC-3 expected source_missing kind, got: %v", diagDetails(resp.Diagnostics))
	}
}

func TestFeatureCreate_Handler_DependencyMissing_EC7(t *testing.T) {
	fake := &fakeFeatureClient{
		installErr: winclient.NewFeatureError(winclient.FeatureErrorDependencyMissing,
			"depends on Web-Server", nil, nil),
	}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"name": tftypes.NewValue(tftypes.String, "Web-Mgmt-Service"),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: featObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("EC-7 expected error diag")
	}
}

func TestFeatureCreate_Handler_Timeout_EC8(t *testing.T) {
	fake := &fakeFeatureClient{
		installErr: winclient.NewFeatureError(winclient.FeatureErrorTimeout,
			"timed out installing Web-Server", context.DeadlineExceeded, nil),
	}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"name": tftypes.NewValue(tftypes.String, "Web-Server"),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: featObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("EC-8 expected error diag for timeout")
	}
}

func TestFeatureRead_Handler_HappyPath(t *testing.T) {
	fake := &fakeFeatureClient{readOut: okFeatureInfo()}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"id":   tftypes.NewValue(tftypes.String, "Web-Server"),
			"name": tftypes.NewValue(tftypes.String, "Web-Server"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if resp.State.Raw.IsNull() {
		t.Error("state should NOT be removed on happy read")
	}
}

func TestFeatureRead_Handler_DriftRemoved_EC2(t *testing.T) {
	fake := &fakeFeatureClient{readOut: nil, readErr: nil}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"id":   tftypes.NewValue(tftypes.String, "Web-Server"),
			"name": tftypes.NewValue(tftypes.String, "Web-Server"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if !resp.State.Raw.IsNull() {
		t.Error("EC-2: state should be removed when feature is gone")
	}
}

func TestFeatureRead_Handler_PermissionDenied_EC5(t *testing.T) {
	fake := &fakeFeatureClient{
		readErr: winclient.NewFeatureError(winclient.FeatureErrorPermission,
			"Access is denied (Local Administrator on the target host is required.)", nil, nil),
	}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"id":   tftypes.NewValue(tftypes.String, "Web-Server"),
			"name": tftypes.NewValue(tftypes.String, "Web-Server"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("EC-5 expected permission_denied error")
	}
}

func TestFeatureRead_Handler_UnsupportedSKU_EC9(t *testing.T) {
	fake := &fakeFeatureClient{
		readErr: winclient.NewFeatureError(winclient.FeatureErrorUnsupportedSKU,
			"ServerManager not available; use Enable-WindowsOptionalFeature", nil, nil),
	}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"id":   tftypes.NewValue(tftypes.String, "Web-Server"),
			"name": tftypes.NewValue(tftypes.String, "Web-Server"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("EC-9 expected unsupported_sku error")
	}
	if !strings.Contains(strings.Join(diagDetails(resp.Diagnostics), "\n"), "Enable-WindowsOptionalFeature") {
		t.Errorf("EC-9 should hint at Enable-WindowsOptionalFeature: %v", diagDetails(resp.Diagnostics))
	}
}

func TestFeatureUpdate_Handler_HappyPath(t *testing.T) {
	fake := &fakeFeatureClient{
		installOut: okFeatureInfo(),
		installRes: &winclient.InstallResult{Success: true},
	}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"name":   tftypes.NewValue(tftypes.String, "Web-Server"),
			"source": tftypes.NewValue(tftypes.String, `\\new\sxs`),
		}),
	}
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"id":   tftypes.NewValue(tftypes.String, "Web-Server"),
			"name": tftypes.NewValue(tftypes.String, "Web-Server"),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Update(context.Background(),
		resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if fake.installIn.Source != `\\new\sxs` {
		t.Errorf("source not propagated to Update: %q", fake.installIn.Source)
	}
}

func TestFeatureDelete_Handler_HappyPath(t *testing.T) {
	fake := &fakeFeatureClient{
		uninstOut: nil,
		uninstRes: &winclient.InstallResult{Success: true, ExitCode: "Success"},
	}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"id":      tftypes.NewValue(tftypes.String, "Web-Server"),
			"name":    tftypes.NewValue(tftypes.String, "Web-Server"),
			"restart": tftypes.NewValue(tftypes.Bool, false),
		}),
	}
	resp := &resource.DeleteResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if fake.uninstIn.Name != "Web-Server" {
		t.Errorf("Uninstall called with %q", fake.uninstIn.Name)
	}
}

func TestFeatureDelete_Handler_AlreadyAbsent_NotFound(t *testing.T) {
	// not_found from Uninstall must be swallowed (idempotent).
	fake := &fakeFeatureClient{
		uninstErr: winclient.NewFeatureError(winclient.FeatureErrorNotFound, "gone", nil, nil),
	}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"id":   tftypes.NewValue(tftypes.String, "Web-Server"),
			"name": tftypes.NewValue(tftypes.String, "Web-Server"),
		}),
	}
	resp := &resource.DeleteResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete should be idempotent for not_found, got %v", resp.Diagnostics)
	}
}

func TestFeatureDelete_Handler_RestartWarning(t *testing.T) {
	fake := &fakeFeatureClient{
		uninstRes: &winclient.InstallResult{Success: true, RestartNeeded: true, ExitCode: "SuccessRestartRequired"},
	}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"id":      tftypes.NewValue(tftypes.String, "Web-Server"),
			"name":    tftypes.NewValue(tftypes.String, "Web-Server"),
			"restart": tftypes.NewValue(tftypes.Bool, false),
		}),
	}
	resp := &resource.DeleteResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	if resp.Diagnostics.WarningsCount() == 0 {
		t.Error("expected a reboot warning when uninstall reports RestartNeeded && restart=false")
	}
}

func TestFeatureDelete_Handler_RestartTrueScheduled_Warns(t *testing.T) {
	for _, scheduled := range []bool{true, false} {
		fake := &fakeFeatureClient{
			uninstRes: &winclient.InstallResult{Success: true, RestartNeeded: true, ExitCode: "SuccessRestartRequired", RebootScheduled: scheduled},
		}
		r := &windowsFeatureResource{feat: fake}
		schemaDef := windowsFeatureSchemaDefinition(context.Background())
		prior := tfsdk.State{
			Schema: schemaDef,
			Raw: featObj(map[string]tftypes.Value{
				"id":      tftypes.NewValue(tftypes.String, "Web-Server"),
				"name":    tftypes.NewValue(tftypes.String, "Web-Server"),
				"restart": tftypes.NewValue(tftypes.Bool, true),
			}),
		}
		resp := &resource.DeleteResponse{
			State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
		}
		r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("scheduled=%v: unexpected error: %v", scheduled, resp.Diagnostics)
		}
		if resp.Diagnostics.WarningsCount() != 1 {
			t.Errorf("scheduled=%v: expected one warning on the restart=true uninstall path, got %d", scheduled, resp.Diagnostics.WarningsCount())
		}
	}
}

func TestFeatureDelete_Handler_PermissionDenied(t *testing.T) {
	fake := &fakeFeatureClient{
		uninstErr: winclient.NewFeatureError(winclient.FeatureErrorPermission, "denied", nil, nil),
	}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: featObj(map[string]tftypes.Value{
			"id":   tftypes.NewValue(tftypes.String, "Web-Server"),
			"name": tftypes.NewValue(tftypes.String, "Web-Server"),
		}),
	}
	resp := &resource.DeleteResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("permission_denied during Delete must surface as error")
	}
}

// deadlineFeatureClient captures the ctx deadline seen by Read (issue #196).
type deadlineFeatureClient struct {
	fakeFeatureClient
	deadline time.Time
	ok       bool
}

func (f *deadlineFeatureClient) Read(ctx context.Context, _ string) (*winclient.FeatureInfo, error) {
	f.deadline, f.ok = ctx.Deadline()
	return okFeatureInfo(), nil
}

// TestFeatureRead_BoundedByTimeouts verifies Read runs under a deadline derived
// from `timeouts.read` (issue #196): featureDefaultTimeout when the block is
// absent, the configured value when set.
func TestFeatureRead_BoundedByTimeouts(t *testing.T) {
	cases := []struct {
		name     string
		timeouts tftypes.Value
		want     time.Duration
	}{
		{"default", featureNullTimeoutsValue(), featureDefaultTimeout},
		{"custom", featureTimeoutsWithRead("5s"), 5 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &deadlineFeatureClient{}
			r := &windowsFeatureResource{feat: fake}
			schemaDef := windowsFeatureSchemaDefinition(context.Background())
			prior := tfsdk.State{
				Schema: schemaDef,
				Raw: featObj(map[string]tftypes.Value{
					"id":       tftypes.NewValue(tftypes.String, "Web-Server"),
					"name":     tftypes.NewValue(tftypes.String, "Web-Server"),
					"timeouts": tc.timeouts,
				}),
			}
			resp := &resource.ReadResponse{
				State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
			}
			r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Read diags: %v", resp.Diagnostics)
			}
			if !fake.ok {
				t.Fatal("Read ran without a context deadline; timeouts.read is not bound (issue #196)")
			}
			if remaining := time.Until(fake.deadline); remaining <= 0 || remaining > tc.want {
				t.Errorf("Read deadline in %v, want (0, %v]", remaining, tc.want)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// ImportState
// -----------------------------------------------------------------------------

func TestFeatureImportState_Handler(t *testing.T) {
	r := &windowsFeatureResource{}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: featObj(nil)},
	}
	r.ImportState(context.Background(),
		resource.ImportStateRequest{ID: "Web-Server"}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	var m windowsFeatureModel
	d := resp.State.Get(context.Background(), &m)
	if d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ID.ValueString() != "Web-Server" || m.Name.ValueString() != "Web-Server" {
		t.Errorf("import state = id=%q name=%q", m.ID.ValueString(), m.Name.ValueString())
	}
}

// -----------------------------------------------------------------------------
// Utility used by detail assertions
// -----------------------------------------------------------------------------

func diagDetails(d diag.Diagnostics) []string {
	out := make([]string, 0, len(d))
	for _, x := range d {
		out = append(out, x.Summary()+" / "+x.Detail())
	}
	return out
}
