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
		"observed_subfeatures":     tftypes.List{ElementType: tftypes.String},
		"management_tools":         tftypes.List{ElementType: tftypes.String},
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
		"observed_subfeatures":     tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{}),
		"management_tools":         tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{}),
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

// -----------------------------------------------------------------------------
// #687 ModifyPlan observed-drift matrix, mgmt-tools warning, model semantics
// -----------------------------------------------------------------------------
//
// These tests drive ModifyPlan / modelFromFeature with the schema-shaped
// tftypes helpers above: refreshed state carries observed_subfeatures (and
// the persisted management_tools set) exactly as a Read would leave it, and
// the plan requests sub-features / management tools. Drift must mark the
// pure-Computed attributes (including the new lists) unknown so the next
// apply repairs via Update; converged observations must leave the plan
// untouched (no computed unknowns). Host behaviour itself (the -WhatIf
// probe shape, the recursive walk on a real host) is tier-B lab_pending and
// is not claimed proven here.

func feat687List(values []string) tftypes.Value {
	if values == nil {
		return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil)
	}
	elems := make([]tftypes.Value, 0, len(values))
	for _, v := range values {
		elems = append(elems, tftypes.NewValue(tftypes.String, v))
	}
	return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, elems)
}

func feat687UnknownList() tftypes.Value {
	return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, tftypes.UnknownValue)
}

// feat687Obj builds a known Installed Web-Server object with the given
// overrides on top of featObj defaults (flags false, empty lists).
func feat687Obj(overrides map[string]tftypes.Value) tftypes.Value {
	base := map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, "Web-Server"),
		"name":            tftypes.NewValue(tftypes.String, "Web-Server"),
		"display_name":    tftypes.NewValue(tftypes.String, "Web Server"),
		"description":     tftypes.NewValue(tftypes.String, "IIS"),
		"installed":       tftypes.NewValue(tftypes.Bool, true),
		"install_state":   tftypes.NewValue(tftypes.String, "Installed"),
		"restart_pending": tftypes.NewValue(tftypes.Bool, false),
	}
	for k, v := range overrides {
		base[k] = v
	}
	return featObj(base)
}

func feat687RunModifyPlan(t *testing.T, planRaw, stateRaw tftypes.Value) (windowsFeatureModel, diag.Diagnostics) {
	t.Helper()
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	ctx := context.Background()
	r := &windowsFeatureResource{}
	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()}}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:  tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()},
		State: tfsdk.State{Schema: schemaDef, Raw: stateRaw.Copy()},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan diags: %v", resp.Diagnostics)
	}
	var m windowsFeatureModel
	if !planRaw.IsNull() {
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
	}
	return m, resp.Diagnostics
}

func feat687Join(values []string) string { return strings.Join(values, "|") }

func feat687AssertDrift(t *testing.T, got windowsFeatureModel, wantDrift bool) {
	t.Helper()
	if wantDrift {
		if !got.DisplayName.IsUnknown() || !got.Description.IsUnknown() ||
			!got.Installed.IsUnknown() || !got.InstallState.IsUnknown() ||
			!got.RestartPending.IsUnknown() ||
			!got.ObservedSubfeatures.IsUnknown() || !got.ManagementTools.IsUnknown() {
			t.Errorf("drift must mark all pure-Computed attrs (incl. lists) unknown, got %+v", got)
		}
		return
	}
	if got.DisplayName.IsUnknown() || got.Description.IsUnknown() ||
		got.Installed.IsUnknown() || got.InstallState.IsUnknown() ||
		got.RestartPending.IsUnknown() {
		t.Errorf("converged plan must have no computed unknowns, got %+v", got)
	}
	if !got.Installed.ValueBool() || got.InstallState.ValueString() != "Installed" {
		t.Errorf("converged plan must keep known Installed state, got %+v", got)
	}
}

func TestFeatureModifyPlan687_ObservedDriftMatrix(t *testing.T) {
	boolVal := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	cases := []struct {
		name      string
		overrides map[string]tftypes.Value
		wantDrift bool
		// listsKnown asserts the plan lists stay known (not unknown) when
		// no drift fires; false for the null/unknown-observed shapes where
		// the input list itself is null/unknown.
		listsKnown bool
	}{
		{
			name: "converged sub-features and mgmt tools: empty plan",
			overrides: map[string]tftypes.Value{
				"include_sub_features":     boolVal(true),
				"include_management_tools": boolVal(true),
				"observed_subfeatures":     feat687List([]string{"Web-Ftp-Server=Installed", "Web-Mgmt-Console=Installed"}),
				"management_tools":         feat687List([]string{"Web-Mgmt-Console"}),
			},
			wantDrift:  false,
			listsKnown: true,
		},
		{
			name: "sub-feature Available drifts",
			overrides: map[string]tftypes.Value{
				"include_sub_features": boolVal(true),
				"observed_subfeatures": feat687List([]string{"Web-Ftp-Server=Available", "Web-Mgmt-Console=Installed"}),
			},
			wantDrift: true,
		},
		{
			name: "sub-feature Removed drifts",
			overrides: map[string]tftypes.Value{
				"include_sub_features": boolVal(true),
				"observed_subfeatures": feat687List([]string{"Web-Ftp-Server=Removed"}),
			},
			wantDrift: true,
		},
		{
			name: "InstallPending with restart_pending converged",
			overrides: map[string]tftypes.Value{
				"include_sub_features": boolVal(true),
				"restart_pending":      boolVal(true),
				"observed_subfeatures": feat687List([]string{"Web-Ftp-Server=InstallPending"}),
			},
			wantDrift:  false,
			listsKnown: true,
		},
		{
			name: "InstallPending case-insensitive with restart_pending converged",
			overrides: map[string]tftypes.Value{
				"include_sub_features": boolVal(true),
				"restart_pending":      boolVal(true),
				"observed_subfeatures": feat687List([]string{"web-ftp-server=installpending"}),
			},
			wantDrift:  false,
			listsKnown: true,
		},
		{
			name: "InstallPending without restart_pending drifts",
			overrides: map[string]tftypes.Value{
				"include_sub_features": boolVal(true),
				"observed_subfeatures": feat687List([]string{"Web-Ftp-Server=InstallPending"}),
			},
			wantDrift: true,
		},
		{
			name: "verified mgmt tool not installed in observed drifts",
			overrides: map[string]tftypes.Value{
				"include_management_tools": boolVal(true),
				"observed_subfeatures":     feat687List([]string{"Web-Ftp-Server=Installed", "Web-Mgmt-Console=Available"}),
				"management_tools":         feat687List([]string{"Web-Mgmt-Console"}),
			},
			wantDrift: true,
		},
		{
			name: "verified mgmt tool missing from observed drifts",
			overrides: map[string]tftypes.Value{
				"include_management_tools": boolVal(true),
				"observed_subfeatures":     feat687List([]string{"Web-Ftp-Server=Installed"}),
				"management_tools":         feat687List([]string{"Web-Mgmt-Console"}),
			},
			wantDrift: true,
		},
		{
			name: "verified mgmt tool case-fold match converged",
			overrides: map[string]tftypes.Value{
				"include_management_tools": boolVal(true),
				"observed_subfeatures":     feat687List([]string{"Web-Mgmt-Console=Installed"}),
				"management_tools":         feat687List([]string{"web-mgmt-console"}),
			},
			wantDrift:  false,
			listsKnown: true,
		},
		{
			name: "verified mgmt tool InstallPending with restart_pending converged",
			overrides: map[string]tftypes.Value{
				"include_management_tools": boolVal(true),
				"restart_pending":          boolVal(true),
				"observed_subfeatures":     feat687List([]string{"Web-Mgmt-Console=InstallPending"}),
				"management_tools":         feat687List([]string{"Web-Mgmt-Console"}),
			},
			wantDrift:  false,
			listsKnown: true,
		},
		{
			name: "verified mgmt tool InstallPending without restart_pending drifts",
			overrides: map[string]tftypes.Value{
				"include_management_tools": boolVal(true),
				"observed_subfeatures":     feat687List([]string{"Web-Mgmt-Console=InstallPending"}),
				"management_tools":         feat687List([]string{"Web-Mgmt-Console"}),
			},
			wantDrift: true,
		},
		{
			name: "empty verified set never drifts on the mgmt axis",
			overrides: map[string]tftypes.Value{
				"include_management_tools": boolVal(true),
				"observed_subfeatures":     feat687List([]string{"Web-Ftp-Server=Available"}),
				"management_tools":         feat687List([]string{}),
			},
			wantDrift:  false,
			listsKnown: true,
		},
		{
			name: "both flags false: Available sub and missing mgmt tool do not drift",
			overrides: map[string]tftypes.Value{
				"include_sub_features": boolVal(false),
				"observed_subfeatures": feat687List([]string{"Web-Ftp-Server=Available"}),
				"management_tools":     feat687List([]string{"Web-Mgmt-Console"}),
			},
			wantDrift:  false,
			listsKnown: true,
		},
		{
			name: "null observed_subfeatures never drifts",
			overrides: map[string]tftypes.Value{
				"include_sub_features": boolVal(true),
				"observed_subfeatures": feat687List(nil),
				"management_tools":     feat687List([]string{"Web-Mgmt-Console"}),
			},
			wantDrift: false,
		},
		{
			name: "unknown observed_subfeatures never drifts",
			overrides: map[string]tftypes.Value{
				"include_sub_features":     boolVal(true),
				"include_management_tools": boolVal(true),
				"observed_subfeatures":     feat687UnknownList(),
				"management_tools":         feat687List([]string{"Web-Mgmt-Console"}),
			},
			wantDrift: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := feat687Obj(tc.overrides)
			got, _ := feat687RunModifyPlan(t, raw, raw)
			feat687AssertDrift(t, got, tc.wantDrift)
			if !tc.wantDrift && tc.listsKnown {
				if got.ObservedSubfeatures.IsUnknown() || got.ObservedSubfeatures.IsNull() ||
					got.ManagementTools.IsUnknown() || got.ManagementTools.IsNull() {
					t.Errorf("converged plan must keep both lists known, got observed=%v mgmt=%v",
						got.ObservedSubfeatures, got.ManagementTools)
				}
			}
		})
	}
}

// Case-fold + observed drift (#687 over #549): a case-only planned name folds
// to the state spelling in both outcomes; converged observed state restores
// the computed values (including the new lists) from state, while drifted
// observed state still marks them unknown for a repairing update.
func TestFeatureModifyPlan687_CaseFoldWithObservedDrift(t *testing.T) {
	boolVal := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	unkStr := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	unkBool := tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)
	planObj := func() tftypes.Value {
		return feat687Obj(map[string]tftypes.Value{
			"name":                     tftypes.NewValue(tftypes.String, "web-server"),
			"display_name":             unkStr,
			"description":              unkStr,
			"installed":                unkBool,
			"install_state":            unkStr,
			"restart_pending":          unkBool,
			"include_sub_features":     boolVal(true),
			"include_management_tools": boolVal(true),
			"observed_subfeatures":     feat687UnknownList(),
			"management_tools":         feat687UnknownList(),
		})
	}
	stateObj := func(observed []string) tftypes.Value {
		return feat687Obj(map[string]tftypes.Value{
			"include_sub_features":     boolVal(true),
			"include_management_tools": boolVal(true),
			"observed_subfeatures":     feat687List(observed),
			"management_tools":         feat687List([]string{"Web-Mgmt-Console"}),
		})
	}

	// Converged: full fold restores scalars and both lists from state.
	got, _ := feat687RunModifyPlan(t, planObj(),
		stateObj([]string{"Web-Ftp-Server=Installed", "Web-Mgmt-Console=Installed"}))
	if got.Name.ValueString() != "Web-Server" {
		t.Errorf("case-fold converged: name = %q, want state spelling Web-Server", got.Name.ValueString())
	}
	if got.DisplayName.IsUnknown() || got.Installed.IsUnknown() || !got.Installed.ValueBool() ||
		got.InstallState.IsUnknown() || got.ObservedSubfeatures.IsUnknown() || got.ManagementTools.IsUnknown() {
		t.Errorf("case-fold converged must restore all computed values, got %+v", got)
	}
	if feat687Join(featureListStrings(got.ObservedSubfeatures)) != "Web-Ftp-Server=Installed|Web-Mgmt-Console=Installed" {
		t.Errorf("case-fold converged must restore observed_subfeatures from state, got %v", featureListStrings(got.ObservedSubfeatures))
	}
	if feat687Join(featureListStrings(got.ManagementTools)) != "Web-Mgmt-Console" {
		t.Errorf("case-fold converged must restore management_tools from state, got %v", featureListStrings(got.ManagementTools))
	}

	// Drifted sub-feature: name still folds, computed values go unknown.
	got, _ = feat687RunModifyPlan(t, planObj(),
		stateObj([]string{"Web-Ftp-Server=Available", "Web-Mgmt-Console=Installed"}))
	if got.Name.ValueString() != "Web-Server" {
		t.Errorf("case-fold drift: name = %q, want folded state spelling Web-Server", got.Name.ValueString())
	}
	feat687AssertDrift(t, got, true)
}

// Plan-time management-tools warning (#687 C1): present whenever the planned
// include_management_tools is known true (create with null state included),
// absent on destroy (null plan) and when the flag is false or unknown.
func TestFeatureModifyPlan687_ManagementToolsWarningMatrix(t *testing.T) {
	boolVal := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	unkBool := tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)
	nullRaw := tftypes.NewValue(featureObjectType(), nil)

	warningText := func(diags diag.Diagnostics) string {
		var sb strings.Builder
		for _, d := range diags {
			if d.Severity() == diag.SeverityWarning {
				sb.WriteString(d.Summary() + " " + d.Detail() + "\n")
			}
		}
		return sb.String()
	}
	cases := []struct {
		name     string
		planRaw  tftypes.Value
		stateRaw tftypes.Value
		wantWarn bool
		wantText string // required substring when wantWarn
	}{
		{
			name:     "create (null state) with mgmt true warns",
			planRaw:  feat687Obj(map[string]tftypes.Value{"include_management_tools": boolVal(true)}),
			stateRaw: nullRaw,
			wantWarn: true,
			wantText: "RSAT-style",
		},
		{
			name:     "create (null state) with mgmt false does not warn",
			planRaw:  feat687Obj(map[string]tftypes.Value{"include_management_tools": boolVal(false)}),
			stateRaw: nullRaw,
			wantWarn: false,
		},
		{
			name:     "create (null state) with mgmt unknown does not warn",
			planRaw:  feat687Obj(map[string]tftypes.Value{"include_management_tools": unkBool}),
			stateRaw: nullRaw,
			wantWarn: false,
		},
		{
			name: "update with mgmt true warns",
			planRaw: feat687Obj(map[string]tftypes.Value{
				"include_management_tools": boolVal(true),
				"observed_subfeatures":     feat687List([]string{"Web-Mgmt-Console=Installed"}),
				"management_tools":         feat687List([]string{"Web-Mgmt-Console"}),
			}),
			stateRaw: feat687Obj(map[string]tftypes.Value{
				"include_management_tools": boolVal(true),
				"observed_subfeatures":     feat687List([]string{"Web-Mgmt-Console=Installed"}),
				"management_tools":         feat687List([]string{"Web-Mgmt-Console"}),
			}),
			wantWarn: true,
			wantText: "outside that tree",
		},
		{
			name:     "update with mgmt false does not warn",
			planRaw:  feat687Obj(map[string]tftypes.Value{"include_management_tools": boolVal(false)}),
			stateRaw: feat687Obj(map[string]tftypes.Value{"include_management_tools": boolVal(false)}),
			wantWarn: false,
		},
		{
			name:     "update with mgmt unknown does not warn",
			planRaw:  feat687Obj(map[string]tftypes.Value{"include_management_tools": unkBool}),
			stateRaw: feat687Obj(map[string]tftypes.Value{"include_management_tools": boolVal(true)}),
			wantWarn: false,
		},
		{
			name:     "destroy (null plan) never warns even when state mgmt true",
			planRaw:  nullRaw,
			stateRaw: feat687Obj(map[string]tftypes.Value{"include_management_tools": boolVal(true)}),
			wantWarn: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, diags := feat687RunModifyPlan(t, tc.planRaw, tc.stateRaw)
			text := warningText(diags)
			if tc.wantWarn {
				if diags.WarningsCount() == 0 {
					t.Fatalf("expected management-tools warning, got none (diags %v)", diags)
				}
				if !strings.Contains(text, tc.wantText) {
					t.Errorf("warning must contain %q, got %q", tc.wantText, text)
				}
				if !strings.Contains(text, "not covered") {
					t.Errorf("warning must state the coverage limitation, got %q", text)
				}
			} else if diags.WarningsCount() != 0 {
				t.Errorf("expected no warnings, got %q", text)
			}
		})
	}
}

// modelFromFeature management-tools semantics (#687): a nil
// FeatureInfo.ManagementTools (Read path) preserves the prior persisted set;
// a non-nil set (Install path) is authoritative, including explicit empty.
func TestModelFromFeature687_ManagementToolsPreserveVsAuthoritative(t *testing.T) {
	baseInfo := func(mgmt []string) *winclient.FeatureInfo {
		return &winclient.FeatureInfo{
			Name: "Web-Server", DisplayName: "Web Server", Description: "IIS",
			Installed: true, InstallState: "Installed",
			SubFeatures: []winclient.FeatureSubfeatureState{
				{Name: "Web-Mgmt-Console", InstallState: "Installed"},
				{Name: "Web-Ftp-Server", InstallState: "Available"},
				{Name: "", InstallState: "Installed"},
			},
			ManagementTools: mgmt,
		}
	}
	priorWith := func(mgmt types.List) windowsFeatureModel {
		return windowsFeatureModel{
			IncludeSubFeatures:     types.BoolValue(true),
			IncludeManagementTools: types.BoolValue(true),
			ManagementTools:        mgmt,
			ObservedSubfeatures:    featureStringListValue([]string{"stale=Installed"}),
		}
	}

	// Read shape (nil): prior persisted set preserved verbatim.
	got, md := modelFromFeature(baseInfo(nil), priorWith(featureStringListValue([]string{"Web-Mgmt-Console"})))
	if md.HasError() {
		t.Fatalf("diags: %v", md)
	}
	if feat687Join(featureListStrings(got.ManagementTools)) != "Web-Mgmt-Console" {
		t.Errorf("preserve-on-Read: ManagementTools = %v, want persisted [Web-Mgmt-Console]", featureListStrings(got.ManagementTools))
	}
	// Observed always refreshed from info, sorted, empty names skipped.
	if feat687Join(featureListStrings(got.ObservedSubfeatures)) != "Web-Ftp-Server=Available|Web-Mgmt-Console=Installed" {
		t.Errorf("observed must refresh sorted from info, got %v", featureListStrings(got.ObservedSubfeatures))
	}

	// Read shape (nil) with unknown prior (Create plan): known empty list.
	got, md = modelFromFeature(baseInfo(nil), priorWith(types.ListUnknown(types.StringType)))
	if md.HasError() {
		t.Fatalf("diags: %v", md)
	}
	if got.ManagementTools.IsNull() || got.ManagementTools.IsUnknown() || len(got.ManagementTools.Elements()) != 0 {
		t.Errorf("nil info + unknown prior must yield known empty list, got %v", got.ManagementTools)
	}

	// Install shape (non-nil empty): authoritative empty erases prior set.
	got, md = modelFromFeature(baseInfo([]string{}), priorWith(featureStringListValue([]string{"Old-Tool"})))
	if md.HasError() {
		t.Fatalf("diags: %v", md)
	}
	if got.ManagementTools.IsNull() || got.ManagementTools.IsUnknown() || len(got.ManagementTools.Elements()) != 0 {
		t.Errorf("authoritative empty must erase prior set with known empty list, got %v", got.ManagementTools)
	}

	// Install shape (non-nil unsorted): authoritative set, sorted.
	got, md = modelFromFeature(baseInfo([]string{"Web-Mgmt-Z", "dns-Mgmt"}), priorWith(featureStringListValue([]string{"Old-Tool"})))
	if md.HasError() {
		t.Fatalf("diags: %v", md)
	}
	if feat687Join(featureListStrings(got.ManagementTools)) != "dns-Mgmt|Web-Mgmt-Z" {
		t.Errorf("authoritative set must replace prior and sort, got %v", featureListStrings(got.ManagementTools))
	}
}

// Read handler (#687): a refreshed Read preserves the persisted verified
// management-tools set while replacing observed_subfeatures with the newly
// walked tree (including an out-of-band Available sub-feature).
func TestFeatureRead687_PreservesManagementToolsRefreshesObserved(t *testing.T) {
	fake := &fakeFeatureClient{readOut: &winclient.FeatureInfo{
		Name: "Web-Server", DisplayName: "Web Server", Description: "IIS",
		Installed: true, InstallState: "Installed", RestartPending: false,
		SubFeatures: []winclient.FeatureSubfeatureState{
			{Name: "Web-Mgmt-Console", InstallState: "Available"},
			{Name: "Web-Ftp-Server", InstallState: "Installed"},
		},
		ManagementTools: nil, // Read never computes the identity set
	}}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	boolVal := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: feat687Obj(map[string]tftypes.Value{
			"include_sub_features":     boolVal(true),
			"include_management_tools": boolVal(true),
			"observed_subfeatures":     feat687List([]string{"Web-Ftp-Server=Installed"}),
			"management_tools":         feat687List([]string{"Web-Mgmt-Console"}),
		}),
	}
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %v", resp.Diagnostics)
	}
	var m windowsFeatureModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if feat687Join(featureListStrings(m.ManagementTools)) != "Web-Mgmt-Console" {
		t.Errorf("Read must preserve persisted management_tools, got %v", featureListStrings(m.ManagementTools))
	}
	if feat687Join(featureListStrings(m.ObservedSubfeatures)) != "Web-Ftp-Server=Installed|Web-Mgmt-Console=Available" {
		t.Errorf("Read must refresh observed_subfeatures (sorted), got %v", featureListStrings(m.ObservedSubfeatures))
	}
}

// Create handler (#687): the install-authoritative verified set (non-nil from
// the client) is persisted sorted into state.
func TestFeatureCreate687_InstallManagementToolsAuthoritative(t *testing.T) {
	fake := &fakeFeatureClient{
		installOut: &winclient.FeatureInfo{
			Name: "Web-Server", DisplayName: "Web Server", Description: "IIS",
			Installed: true, InstallState: "Installed",
			SubFeatures: []winclient.FeatureSubfeatureState{
				{Name: "Web-Mgmt-Z", InstallState: "Installed"},
				{Name: "dns-Mgmt", InstallState: "Installed"},
			},
			ManagementTools: []string{"Web-Mgmt-Z", "dns-Mgmt"},
		},
		installRes: &winclient.InstallResult{Success: true, ExitCode: "Success"},
	}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	boolVal := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: feat687Obj(map[string]tftypes.Value{
			"include_sub_features":     boolVal(true),
			"include_management_tools": boolVal(true),
			"management_tools":         feat687UnknownList(),
			"observed_subfeatures":     feat687UnknownList(),
		}),
	}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaDef, Raw: featObj(nil)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %v", resp.Diagnostics)
	}
	var m windowsFeatureModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if feat687Join(featureListStrings(m.ManagementTools)) != "dns-Mgmt|Web-Mgmt-Z" {
		t.Errorf("Create must persist authoritative management_tools sorted, got %v", featureListStrings(m.ManagementTools))
	}
	if feat687Join(featureListStrings(m.ObservedSubfeatures)) != "dns-Mgmt=Installed|Web-Mgmt-Z=Installed" {
		t.Errorf("Create must persist observed_subfeatures sorted, got %v", featureListStrings(m.ObservedSubfeatures))
	}
}

// Import/defaults (#687): after import + first Read, the flags default false
// (config absent), management_tools is a known empty list, observed state is
// recorded, and the next plan against that state shows no spurious drift
// even though an observed sub-feature is Available (neither flag requests it).
func TestFeatureImport687_ReadDefaultsNoSpuriousDrift(t *testing.T) {
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	ctx := context.Background()
	r := &windowsFeatureResource{feat: &fakeFeatureClient{readOut: &winclient.FeatureInfo{
		Name: "Web-Server", DisplayName: "Web Server", Description: "IIS",
		Installed: true, InstallState: "Installed",
		SubFeatures:     []winclient.FeatureSubfeatureState{{Name: "Web-Ftp-Server", InstallState: "Available"}},
		ManagementTools: nil,
	}}}

	importResp := &resource.ImportStateResponse{State: tfsdk.State{Schema: schemaDef, Raw: featObj(nil)}}
	r.ImportState(ctx, resource.ImportStateRequest{ID: "Web-Server"}, importResp)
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
	if m.IncludeSubFeatures.ValueBool() || m.IncludeManagementTools.ValueBool() {
		t.Errorf("import defaults must keep both include flags false, got %+v", m)
	}
	if m.ManagementTools.IsNull() || m.ManagementTools.IsUnknown() || len(m.ManagementTools.Elements()) != 0 {
		t.Errorf("import+Read must yield known empty management_tools, got %v", m.ManagementTools)
	}
	if feat687Join(featureListStrings(m.ObservedSubfeatures)) != "Web-Ftp-Server=Available" {
		t.Errorf("import+Read must record observed_subfeatures, got %v", featureListStrings(m.ObservedSubfeatures))
	}

	// Next plan against the refreshed state (plan raw = state raw): no drift
	// marking, no warning, computed values stay known.
	_, diags := feat687RunModifyPlan(t, readResp.State.Raw.Copy(), readResp.State.Raw.Copy())
	if diags.WarningsCount() != 0 {
		t.Errorf("flags false must not warn, got %v", diags)
	}
	got, _ := feat687RunModifyPlan(t, readResp.State.Raw.Copy(), readResp.State.Raw.Copy())
	feat687AssertDrift(t, got, false)
	if got.ObservedSubfeatures.IsUnknown() || got.ManagementTools.IsUnknown() {
		t.Errorf("flags false must not mark lists unknown (no spurious drift), got %+v", got)
	}
}

// Schema surface (#687): both new attributes are computed-only string lists
// and the limitation / identity text is present for the docs generation
// (C3 unit-side text pin; docs/ regeneration itself is quality-gate work).
func TestFeatureSchema687_ComputedListsAndLimitationText(t *testing.T) {
	s := windowsFeatureSchemaDefinition(context.Background())
	for _, name := range []string{"observed_subfeatures", "management_tools"} {
		attr, ok := s.Attributes[name].(rschema.ListAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T, want ListAttribute", name, s.Attributes[name])
		}
		if !attr.Computed {
			t.Errorf("%s must be Computed", name)
		}
		if attr.ElementType != types.StringType {
			t.Errorf("%s element type = %v, want String", name, attr.ElementType)
		}
		type reqOpt interface {
			IsRequired() bool
			IsOptional() bool
		}
		if ro, ok := s.Attributes[name].(reqOpt); ok && (ro.IsRequired() || ro.IsOptional()) {
			t.Errorf("%s must be computed-only (not required/optional)", name)
		}
	}
	top := s.MarkdownDescription
	for _, want := range []string{"install_failed", "RSAT", "depth-1", "observed_subfeatures", "outside the feature tree"} {
		if !strings.Contains(top, want) {
			t.Errorf("top-level description must mention %q, got: %.200q", want, top)
		}
	}
	// F1/F4/F2 schema text (attempt 3): the fallback is not persisted,
	// the plan-time warning fires only for a value known true at plan
	// time, and the legacy empty-set caveat is documented at resource
	// level (not only in the CHANGELOG).
	for _, want := range []string{
		"the fallback set is not persisted as `management_tools`",
		"a fallback install preserves the prior persisted identity set on Update",
		"leaves it empty on Create",
		"`include_management_tools` known true at plan time therefore warns at plan time",
		"a value unknown at plan time that resolves true at apply does not warn that plan",
		"**Legacy state caveat:** state created before #687",
		"`include_management_tools = true`, `include_sub_features = false` and empty `management_tools`",
		"has no persisted identity set to compare against `observed_subfeatures`",
		"it does not drift on the management-tools axis until an install-ing apply (or replacement) repopulates the identity set",
		// F04 (#687 follow-up): RSAT-separate tools ARE installed by
		// -IncludeManagementTools (verified on LAB 203 with DNS /
		// RSAT-DNS-Server); only the identity verification and drift
		// detection do not cover them. The old "not installed by"
		// parenthetical must not return.
		"even when `-IncludeManagementTools` installs them for the parent itself",
	} {
		if !strings.Contains(top, want) {
			t.Errorf("top-level description must mention %q (F1/F2/F4 text), got: %.400q", want, top)
		}
	}
	if strings.Contains(top, "not installed by `-IncludeManagementTools`") {
		t.Errorf("top-level description must not claim RSAT-separate tools are not installed by -IncludeManagementTools (F04, falsified on LAB 203), got: %.400q", top)
	}
	mgmtAttr, ok := s.Attributes["include_management_tools"].(rschema.BoolAttribute)
	if !ok {
		t.Fatalf("include_management_tools attr type = %T, want BoolAttribute", s.Attributes["include_management_tools"])
	}
	for _, want := range []string{"RSAT", "warning", "install_failed"} {
		if !strings.Contains(mgmtAttr.Description, want) {
			t.Errorf("include_management_tools description must mention %q, got: %q", want, mgmtAttr.Description)
		}
	}
	// F4 attribute-level wording (attempt 3): qualified to plan-time
	// known-true, not "whenever true".
	for _, want := range []string{
		"when this is known true at plan time (unknown at plan time resolving true at apply does not warn that plan; ForceNew replacement re-plans)",
	} {
		if !strings.Contains(mgmtAttr.Description, want) {
			t.Errorf("include_management_tools description must mention %q (F4 text), got: %q", want, mgmtAttr.Description)
		}
	}
	toolsAttr, ok := s.Attributes["management_tools"].(rschema.ListAttribute)
	if !ok {
		t.Fatalf("management_tools attr type = %T, want ListAttribute", s.Attributes["management_tools"])
	}
	for _, want := range []string{
		"the depth-1 pattern fallback that only gates the host-side post-check when that probe is empty/unreliable is NOT persisted here",
		"preserved across Read/import and across fallback installs on Update (prior state set kept)",
		"empty on Create when fallback was used",
	} {
		if !strings.Contains(toolsAttr.Description, want) {
			t.Errorf("management_tools description must mention %q (F1 text), got: %q", want, toolsAttr.Description)
		}
	}
}

// modelFromFeatureWithPriorState (#687 F1, attempt 3): the Update path
// threads req.State (not the plan) as the preserve source. A nil
// (fallback / non-authoritative) install result must keep the PRIOR
// STATE identity set even when the planned management_tools is
// unknown (drift-marked) or carries a different known value; a
// non-nil identity result stays authoritative, including explicit
// empty. modelFromFeature (Read/Create) cannot prove this because
// its single prior argument is both plan and preserve source there.
func TestModelFromFeatureWithPriorState687_PreserveVsAuthoritative(t *testing.T) {
	baseInfo := func(mgmt []string) *winclient.FeatureInfo {
		return &winclient.FeatureInfo{
			Name: "Web-Server", DisplayName: "Web Server", Description: "IIS",
			Installed: true, InstallState: "Installed",
			SubFeatures: []winclient.FeatureSubfeatureState{
				{Name: "Custom-Tool", InstallState: "Installed"},
				{Name: "Web-Mgmt-Console", InstallState: "Installed"},
			},
			ManagementTools: mgmt,
		}
	}
	planWith := func(mgmt types.List) windowsFeatureModel {
		return windowsFeatureModel{
			Name:                   types.StringValue("Web-Server"),
			IncludeSubFeatures:     types.BoolValue(true),
			IncludeManagementTools: types.BoolValue(true),
			ManagementTools:        mgmt,
			ObservedSubfeatures:    types.ListUnknown(types.StringType),
		}
	}
	priorStateWith := func(mgmt types.List) windowsFeatureModel {
		return windowsFeatureModel{
			Name:                   types.StringValue("Web-Server"),
			IncludeSubFeatures:     types.BoolValue(true),
			IncludeManagementTools: types.BoolValue(true),
			ManagementTools:        mgmt,
			ObservedSubfeatures:    featureStringListValue([]string{"stale=Installed"}),
		}
	}

	// Fallback (nil) + drift-marked unknown planned list: prior state
	// set preserved verbatim (incl. the non-pattern Custom-Tool that
	// a depth-1 fallback set could never have produced).
	priorSet := featureStringListValue([]string{"Custom-Tool", "Web-Mgmt-Console"})
	got, md := modelFromFeatureWithPriorState(baseInfo(nil), planWith(types.ListUnknown(types.StringType)), priorStateWith(priorSet))
	if md.HasError() {
		t.Fatalf("fallback+unknown-plan diags: %v", md)
	}
	if got.ManagementTools.IsNull() || got.ManagementTools.IsUnknown() ||
		feat687Join(featureListStrings(got.ManagementTools)) != "Custom-Tool|Web-Mgmt-Console" {
		t.Errorf("fallback must preserve prior STATE set on Update, got %v (plan was unknown)", featureListStrings(got.ManagementTools))
	}
	if feat687Join(featureListStrings(got.ObservedSubfeatures)) != "Custom-Tool=Installed|Web-Mgmt-Console=Installed" {
		t.Errorf("observed must still refresh from install info, got %v", featureListStrings(got.ObservedSubfeatures))
	}

	// Fallback (nil) + known-but-different planned list: prior state
	// still wins. This pins that the preserve source is req.State,
	// not the planned model threaded as `plan`.
	got, md = modelFromFeatureWithPriorState(baseInfo(nil),
		planWith(featureStringListValue([]string{"Plan-Stale-Tool"})),
		priorStateWith(priorSet))
	if md.HasError() {
		t.Fatalf("fallback+known-plan diags: %v", md)
	}
	if feat687Join(featureListStrings(got.ManagementTools)) != "Custom-Tool|Web-Mgmt-Console" {
		t.Errorf("fallback must preserve prior STATE set over a known planned list, got %v", featureListStrings(got.ManagementTools))
	}

	// Identity (non-nil set): authoritative overwrite of prior state.
	got, md = modelFromFeatureWithPriorState(baseInfo([]string{"Web-Mgmt-Z", "dns-Mgmt"}),
		planWith(types.ListUnknown(types.StringType)), priorStateWith(priorSet))
	if md.HasError() {
		t.Fatalf("identity diags: %v", md)
	}
	if feat687Join(featureListStrings(got.ManagementTools)) != "dns-Mgmt|Web-Mgmt-Z" {
		t.Errorf("identity set must overwrite prior state (sorted), got %v", featureListStrings(got.ManagementTools))
	}

	// Identity (non-nil empty): authoritative empty erases prior state.
	got, md = modelFromFeatureWithPriorState(baseInfo([]string{}),
		planWith(types.ListUnknown(types.StringType)), priorStateWith(priorSet))
	if md.HasError() {
		t.Fatalf("identity-empty diags: %v", md)
	}
	if got.ManagementTools.IsNull() || got.ManagementTools.IsUnknown() || len(got.ManagementTools.Elements()) != 0 {
		t.Errorf("authoritative empty must erase prior state with a known empty list, got %v", got.ManagementTools)
	}

	// Fallback (nil) + unknown prior state (no persisted set to
	// preserve, e.g. legacy/imported): known empty, never unknown.
	got, md = modelFromFeatureWithPriorState(baseInfo(nil),
		planWith(types.ListUnknown(types.StringType)),
		priorStateWith(types.ListUnknown(types.StringType)))
	if md.HasError() {
		t.Fatalf("fallback+unknown-prior diags: %v", md)
	}
	if got.ManagementTools.IsNull() || got.ManagementTools.IsUnknown() || len(got.ManagementTools.Elements()) != 0 {
		t.Errorf("nil info + unknown prior state must yield a known empty list, got %v", got.ManagementTools)
	}
}

// Update handler (#687 F1, attempt 3): a converged-host fallback
// install (client returns nil ManagementTools) with a drift-marked
// plan (management_tools unknown) must persist the PRIOR STATE
// identity set, not the depth-1 fallback pattern set and not empty.
// Behavioural handler-level proof via the fake client; the script
// emit split itself is pinned in the winclient tests.
func TestFeatureUpdate687_FallbackNilPreservesPriorStateManagementTools(t *testing.T) {
	fake := &fakeFeatureClient{
		installOut: &winclient.FeatureInfo{
			Name: "Web-Server", DisplayName: "Web Server", Description: "IIS",
			Installed: true, InstallState: "Installed",
			SubFeatures: []winclient.FeatureSubfeatureState{
				{Name: "Web-Mgmt-Console", InstallState: "Installed"},
				{Name: "Custom-Tool", InstallState: "Installed"},
				{Name: "Web-Ftp-Server", InstallState: "Installed"},
			},
			ManagementTools: nil, // fallback scope: non-authoritative
		},
		installRes: &winclient.InstallResult{Success: true, ExitCode: "Success"},
	}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	boolVal := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	// Drift-marked plan: computed lists unknown at apply time.
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: feat687Obj(map[string]tftypes.Value{
			"include_sub_features":     boolVal(true),
			"include_management_tools": boolVal(true),
			"management_tools":         feat687UnknownList(),
			"observed_subfeatures":     feat687UnknownList(),
		}),
	}
	// Prior state carries the probe-verified identity set, including
	// a non-pattern tool a depth-1 fallback could never reproduce.
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: feat687Obj(map[string]tftypes.Value{
			"include_sub_features":     boolVal(true),
			"include_management_tools": boolVal(true),
			"management_tools":         feat687List([]string{"Custom-Tool", "Web-Mgmt-Console"}),
			"observed_subfeatures":     feat687List([]string{"Custom-Tool=Installed", "Web-Ftp-Server=Available", "Web-Mgmt-Console=Installed"}),
		}),
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %v", resp.Diagnostics)
	}
	if !fake.installIn.IncludeManagementTools {
		t.Fatalf("Update must run Install with management tools requested, got %+v", fake.installIn)
	}
	var m windowsFeatureModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ManagementTools.IsNull() || m.ManagementTools.IsUnknown() {
		t.Fatalf("fallback Update must write a known management_tools list, got %v", m.ManagementTools)
	}
	if feat687Join(featureListStrings(m.ManagementTools)) != "Custom-Tool|Web-Mgmt-Console" {
		t.Errorf("fallback Update must preserve prior state management_tools, got %v", featureListStrings(m.ManagementTools))
	}
	if feat687Join(featureListStrings(m.ObservedSubfeatures)) != "Custom-Tool=Installed|Web-Ftp-Server=Installed|Web-Mgmt-Console=Installed" {
		t.Errorf("fallback Update must still refresh observed_subfeatures from install, got %v", featureListStrings(m.ObservedSubfeatures))
	}
}

// Update handler (#687 F1, attempt 3): a non-nil identity result is
// authoritative on Update — it overwrites the prior state set,
// including an explicit empty identity result (authoritative empty).
func TestFeatureUpdate687_IdentityAuthoritativeOverwritesPriorState(t *testing.T) {
	runUpdate := func(t *testing.T, mgmt []string) windowsFeatureModel {
		t.Helper()
		fake := &fakeFeatureClient{
			installOut: &winclient.FeatureInfo{
				Name: "Web-Server", DisplayName: "Web Server", Description: "IIS",
				Installed: true, InstallState: "Installed",
				SubFeatures:     []winclient.FeatureSubfeatureState{{Name: "Web-Ftp-Server", InstallState: "Installed"}},
				ManagementTools: mgmt,
			},
			installRes: &winclient.InstallResult{Success: true, ExitCode: "Success"},
		}
		r := &windowsFeatureResource{feat: fake}
		schemaDef := windowsFeatureSchemaDefinition(context.Background())
		boolVal := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
		plan := tfsdk.Plan{
			Schema: schemaDef,
			Raw: feat687Obj(map[string]tftypes.Value{
				"include_sub_features":     boolVal(true),
				"include_management_tools": boolVal(true),
				"management_tools":         feat687UnknownList(),
				"observed_subfeatures":     feat687UnknownList(),
			}),
		}
		prior := tfsdk.State{
			Schema: schemaDef,
			Raw: feat687Obj(map[string]tftypes.Value{
				"include_sub_features":     boolVal(true),
				"include_management_tools": boolVal(true),
				"management_tools":         feat687List([]string{"Old-Tool"}),
				"observed_subfeatures":     feat687List([]string{"Web-Ftp-Server=Available"}),
			}),
		}
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()}}
		r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Update diags: %v", resp.Diagnostics)
		}
		var m windowsFeatureModel
		if d := resp.State.Get(context.Background(), &m); d.HasError() {
			t.Fatalf("State.Get: %v", d)
		}
		return m
	}

	t.Run("non-nil identity set overwrites prior state", func(t *testing.T) {
		m := runUpdate(t, []string{"Web-Mgmt-Z", "dns-Mgmt"})
		if feat687Join(featureListStrings(m.ManagementTools)) != "dns-Mgmt|Web-Mgmt-Z" {
			t.Errorf("identity Update must overwrite prior state (sorted), got %v", featureListStrings(m.ManagementTools))
		}
	})
	t.Run("non-nil empty identity set overwrites prior state to empty", func(t *testing.T) {
		m := runUpdate(t, []string{})
		if m.ManagementTools.IsNull() || m.ManagementTools.IsUnknown() || len(m.ManagementTools.Elements()) != 0 {
			t.Errorf("authoritative empty identity Update must erase prior state with a known empty list, got %v", m.ManagementTools)
		}
	})
}

// Create handler (#687 F1, attempt 3): a fallback install on Create
// (nil ManagementTools, no prior state to preserve) must persist a
// known empty list — never unknown/null and never the pattern
// fallback set presented as a verified identity set.
func TestFeatureCreate687_FallbackNilManagementToolsKnownEmpty(t *testing.T) {
	fake := &fakeFeatureClient{
		installOut: &winclient.FeatureInfo{
			Name: "Web-Server", DisplayName: "Web Server", Description: "IIS",
			Installed: true, InstallState: "Installed",
			SubFeatures: []winclient.FeatureSubfeatureState{
				{Name: "Web-Mgmt-Console", InstallState: "Installed"},
			},
			ManagementTools: nil, // fallback scope: non-authoritative
		},
		installRes: &winclient.InstallResult{Success: true, ExitCode: "Success"},
	}
	r := &windowsFeatureResource{feat: fake}
	schemaDef := windowsFeatureSchemaDefinition(context.Background())
	boolVal := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: feat687Obj(map[string]tftypes.Value{
			"include_sub_features":     boolVal(true),
			"include_management_tools": boolVal(true),
			"management_tools":         feat687UnknownList(),
			"observed_subfeatures":     feat687UnknownList(),
		}),
	}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaDef, Raw: featObj(nil)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %v", resp.Diagnostics)
	}
	var m windowsFeatureModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ManagementTools.IsNull() || m.ManagementTools.IsUnknown() || len(m.ManagementTools.Elements()) != 0 {
		t.Errorf("fallback Create must persist a known empty management_tools list, got %v", m.ManagementTools)
	}
	if feat687Join(featureListStrings(m.ObservedSubfeatures)) != "Web-Mgmt-Console=Installed" {
		t.Errorf("fallback Create must still persist observed_subfeatures from install, got %v", featureListStrings(m.ObservedSubfeatures))
	}
}
