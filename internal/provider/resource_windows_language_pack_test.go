// Package provider — unit tests for windows_language_pack resource.
//
// These tests exercise schema, helpers, and CRUD handlers without SSH.
// A fakeLanguagePackClient is injected into windowsLanguagePackResource.client.
//
// Edge cases covered:
//
//	Metadata                        — returns "windows_language_pack"
//	Schema                          — all attributes present, ForceNew on
//	                                  language/type/install_via_capability,
//	                                  regional_format Optional+Computed
//	Configure                       — nil (no-op) / wrong type (error) / valid
//	ConfigValidators                — user/input_method/FoD guards, unknown deferral
//	addLanguagePackDiag             — privileges / invalid tag / source /
//	                                  capability / remove_failed / default / plain error
//	languagePackInputFromPlan       — defaults (type, viaCap) + passthrough
//	languagePackModelFromState      — computed mapped, plan nulls preserved
//	refreshLanguagePackComputed     — preserves configured, refreshes computed
//	Create (happy FoD)              — input forwarded, state recorded
//	Create (DISM guard)             — viaCap=false without source errors, no call
//	Create (error)                  — client error produces diagnostic
//	Read (happy)                    — computed refreshed
//	Read (drift)                    — (nil, nil) removes resource from state
//	Read (error)                    — client error produces diagnostic
//	Read (missing language)         — empty state errors
//	Update (happy in-place)         — settings forwarded
//	Update (not installed)          — not_installed surfaces clear error
//	Update (error)                  — client error produces diagnostic
//	Delete (happy)                  — Delete called with tag
//	Delete (error)                  — client error produces diagnostic
//	Delete (empty)                  — malformed state is a no-op
//	ImportState (happy)             — model populated from live state
//	ImportState (bad ID)            — non-BCP47 rejected
//	ImportState (not found)         — error, not RemoveResource
//	ImportState (client error)      — diagnostic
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
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// fakeLanguagePackClient
// ---------------------------------------------------------------------------

type fakeLanguagePackClient struct {
	createOut *winclient.LanguagePackState
	createErr error
	readOut   *winclient.LanguagePackState
	readErr   error
	updateOut *winclient.LanguagePackState
	updateErr error
	deleteErr error

	lastCreateInput winclient.LanguagePackInput
	lastUpdateInput winclient.LanguagePackInput
	createCalls     int
	lastRead        string
	lastDelete      string
	deleteCalled    bool

	// deadlines captures each op's context deadline (#568 wiring test).
	deadlines map[string]time.Time
	has       map[string]bool
}

func (f *fakeLanguagePackClient) capture(op string, ctx context.Context) {
	if f.deadlines == nil {
		f.deadlines = map[string]time.Time{}
		f.has = map[string]bool{}
	}
	f.deadlines[op], f.has[op] = ctx.Deadline()
}

func (f *fakeLanguagePackClient) Create(ctx context.Context, in winclient.LanguagePackInput) (*winclient.LanguagePackState, error) {
	f.capture("create", ctx)
	f.lastCreateInput = in
	f.createCalls++
	return f.createOut, f.createErr
}

func (f *fakeLanguagePackClient) Read(ctx context.Context, language string) (*winclient.LanguagePackState, error) {
	f.capture("read", ctx)
	f.lastRead = language
	return f.readOut, f.readErr
}

func (f *fakeLanguagePackClient) Update(ctx context.Context, in winclient.LanguagePackInput) (*winclient.LanguagePackState, error) {
	f.capture("update", ctx)
	f.lastUpdateInput = in
	return f.updateOut, f.updateErr
}

func (f *fakeLanguagePackClient) Delete(ctx context.Context, language string) error {
	f.capture("delete", ctx)
	f.deleteCalled = true
	f.lastDelete = language
	return f.deleteErr
}

func okLanguagePackState() *winclient.LanguagePackState {
	return &winclient.LanguagePackState{
		Language:              "fr-FR",
		Type:                  "LanguagePack",
		Source:                "",
		InstallViaCapability:  true,
		SetAsSystemUILanguage: false,
		SetAsUserUILanguage:   false,
		User:                  "",
		InputMethod:           "",
		AddInputMethod:        false,
		RegionalFormat:        "fr-FR",
		InstallSpeech:         false,
		InstallHandwriting:    false,
		InstallOCR:            false,
		RemoveUnusedLanguages: false,
		Installed:             true,
		CapabilityName:        "Language.Basic~~~fr-FR~0.0.1.0",
		SystemUILanguage:      "en-US",
		UserUILanguages:       []string{"fr-FR", "en-US"},
		InputMethods:          []string{"0409:00000409"},
		SpeechInstalled:       false,
		HandwritingInstalled:  false,
		OCRInstalled:          false,
		RebootRequired:        false,
	}
}

// ---------------------------------------------------------------------------
// tftypes helpers for the windows_language_pack schema
// ---------------------------------------------------------------------------

var langPackListType = tftypes.List{ElementType: tftypes.String}

var langPackTimeoutsType = tftypes.Object{AttributeTypes: map[string]tftypes.Type{
	"create": tftypes.String,
	"read":   tftypes.String,
	"update": tftypes.String,
	"delete": tftypes.String,
}}

func langPackNullTimeouts() tftypes.Value {
	return tftypes.NewValue(langPackTimeoutsType, nil)
}

func langPackObjectType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                        tftypes.String,
		"language":                  tftypes.String,
		"type":                      tftypes.String,
		"source":                    tftypes.String,
		"install_via_capability":    tftypes.Bool,
		"set_as_system_ui_language": tftypes.Bool,
		"set_as_user_ui_language":   tftypes.Bool,
		"user":                      tftypes.String,
		"input_method":              tftypes.String,
		"add_input_method":          tftypes.Bool,
		"regional_format":           tftypes.String,
		"install_speech":            tftypes.Bool,
		"install_handwriting":       tftypes.Bool,
		"install_ocr":               tftypes.Bool,
		"remove_unused_languages":   tftypes.Bool,
		"installed":                 tftypes.Bool,
		"capability_name":           tftypes.String,
		"system_ui_language":        tftypes.String,
		"user_ui_languages":         langPackListType,
		"input_methods":             langPackListType,
		"speech_installed":          tftypes.Bool,
		"handwriting_installed":     tftypes.Bool,
		"ocr_installed":             tftypes.Bool,
		"reboot_required":           tftypes.Bool,
		"timeouts":                  langPackTimeoutsType,
	}}
}

func langPackNullList() tftypes.Value { return tftypes.NewValue(langPackListType, nil) }

func langPackObjBase() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"id":                        tftypes.NewValue(tftypes.String, nil),
		"language":                  tftypes.NewValue(tftypes.String, "fr-FR"),
		"type":                      tftypes.NewValue(tftypes.String, nil),
		"source":                    tftypes.NewValue(tftypes.String, nil),
		"install_via_capability":    tftypes.NewValue(tftypes.Bool, nil),
		"set_as_system_ui_language": tftypes.NewValue(tftypes.Bool, nil),
		"set_as_user_ui_language":   tftypes.NewValue(tftypes.Bool, nil),
		"user":                      tftypes.NewValue(tftypes.String, nil),
		"input_method":              tftypes.NewValue(tftypes.String, nil),
		"add_input_method":          tftypes.NewValue(tftypes.Bool, nil),
		"regional_format":           tftypes.NewValue(tftypes.String, nil),
		"install_speech":            tftypes.NewValue(tftypes.Bool, nil),
		"install_handwriting":       tftypes.NewValue(tftypes.Bool, nil),
		"install_ocr":               tftypes.NewValue(tftypes.Bool, nil),
		"remove_unused_languages":   tftypes.NewValue(tftypes.Bool, nil),
		"installed":                 tftypes.NewValue(tftypes.Bool, nil),
		"capability_name":           tftypes.NewValue(tftypes.String, nil),
		"system_ui_language":        tftypes.NewValue(tftypes.String, nil),
		"user_ui_languages":         langPackNullList(),
		"input_methods":             langPackNullList(),
		"speech_installed":          tftypes.NewValue(tftypes.Bool, nil),
		"handwriting_installed":     tftypes.NewValue(tftypes.Bool, nil),
		"ocr_installed":             tftypes.NewValue(tftypes.Bool, nil),
		"reboot_required":           tftypes.NewValue(tftypes.Bool, nil),
		"timeouts":                  langPackNullTimeouts(),
	}
}

func langPackObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := langPackObjBase()
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(langPackObjectType(), base)
}

// langPackTestSchema returns the live resource schema for tfsdk Plan/State helpers.
func langPackTestSchema(ctx context.Context) rschema.Schema {
	r := &windowsLanguagePackResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(ctx, resource.SchemaRequest{}, resp)
	return resp.Schema
}

func langPackState(t *testing.T, overrides map[string]tftypes.Value) tfsdk.State {
	t.Helper()
	s := langPackTestSchema(context.Background())
	return tfsdk.State{Raw: langPackObj(overrides), Schema: s}
}

func langPackPlan(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Plan {
	t.Helper()
	s := langPackTestSchema(context.Background())
	return tfsdk.Plan{Raw: langPackObj(overrides), Schema: s}
}

func langPackDiagSummaries(d diag.Diagnostics) []string {
	out := make([]string, 0, len(d))
	for _, x := range d {
		out = append(out, x.Summary()+": "+x.Detail())
	}
	return out
}

// ---------------------------------------------------------------------------
// Metadata + Schema
// ---------------------------------------------------------------------------

func TestLanguagePackMetadata(t *testing.T) {
	r := &windowsLanguagePackResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_language_pack" {
		t.Errorf("TypeName = %q, want windows_language_pack", resp.TypeName)
	}
}

func TestLanguagePackSchema_HasAllAttributes(t *testing.T) {
	s := langPackTestSchema(context.Background())
	for _, k := range []string{
		"id", "language", "type", "source", "install_via_capability",
		"set_as_system_ui_language", "set_as_user_ui_language", "user",
		"input_method", "add_input_method", "regional_format",
		"install_speech", "install_handwriting", "install_ocr",
		"remove_unused_languages", "installed", "capability_name",
		"system_ui_language", "user_ui_languages", "input_methods",
		"speech_installed", "handwriting_installed", "ocr_installed",
		"reboot_required",
	} {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
}

func TestLanguagePackSchema_ResourceLevelCall(t *testing.T) {
	r := &windowsLanguagePackResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if len(resp.Schema.Attributes) == 0 {
		t.Error("Schema() produced empty schema")
	}
}

func TestLanguagePackSchema_ForceNewAttributes(t *testing.T) {
	s := langPackTestSchema(context.Background())
	matchesReplace := func(desc string) bool {
		l := strings.ToLower(desc)
		return strings.Contains(l, "replace") || strings.Contains(l, "recreate") || strings.Contains(l, "forcenew") || strings.Contains(l, "force")
	}
	// language -> StringAttribute with RequiresReplace
	langAttr, ok := s.Attributes["language"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("language attr type = %T", s.Attributes["language"])
	}
	found := false
	for _, m := range langAttr.PlanModifiers {
		if matchesReplace(m.Description(context.Background())) ||
			matchesReplace(m.MarkdownDescription(context.Background())) {
			found = true
		}
	}
	if !found {
		t.Error("language must have RequiresReplace plan modifier")
	}
	for _, name := range []string{"type", "install_via_capability", "source"} {
		attr := s.Attributes[name]
		var mods []interface {
			Description(context.Context) string
			MarkdownDescription(context.Context) string
		}
		switch a := attr.(type) {
		case rschema.StringAttribute:
			for _, m := range a.PlanModifiers {
				mods = append(mods, m)
			}
		case rschema.BoolAttribute:
			for _, m := range a.PlanModifiers {
				mods = append(mods, m)
			}
		default:
			t.Fatalf("%s attr type = %T", name, attr)
		}
		okFound := false
		for _, m := range mods {
			if matchesReplace(m.Description(context.Background())) ||
				matchesReplace(m.MarkdownDescription(context.Background())) {
				okFound = true
			}
		}
		if !okFound {
			t.Errorf("%s must have RequiresReplace plan modifier", name)
		}
	}
}

func TestLanguagePackSchema_ComputedAndOptional(t *testing.T) {
	s := langPackTestSchema(context.Background())
	// id computed only
	idAttr, ok := s.Attributes["id"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("id attr type = %T", s.Attributes["id"])
	}
	if !idAttr.Computed || idAttr.Required || idAttr.Optional {
		t.Error("id must be computed only")
	}
	// regional_format Optional+Computed
	regAttr, ok := s.Attributes["regional_format"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("regional_format attr type = %T", s.Attributes["regional_format"])
	}
	if !regAttr.Optional || !regAttr.Computed {
		t.Error("regional_format must be Optional+Computed")
	}
	// installed computed only
	instAttr, ok := s.Attributes["installed"].(rschema.BoolAttribute)
	if !ok {
		t.Fatalf("installed attr type = %T", s.Attributes["installed"])
	}
	if !instAttr.Computed || instAttr.Optional || instAttr.Required {
		t.Error("installed must be computed only")
	}
}

func TestLanguagePackTagRegex(t *testing.T) {
	for _, okTag := range []string{"fr-FR", "de-DE", "ja-JP", "zh-CN", "en-US"} {
		if !languagePackTagRegex.MatchString(okTag) {
			t.Errorf("expected %q to match tag regex", okTag)
		}
	}
	for _, bad := range []string{"", "x", "fr", "fr-", "f-FR-too-long-segment-xxxxxxxxx", "fr_FR"} {
		if languagePackTagRegex.MatchString(bad) {
			t.Errorf("expected %q NOT to match tag regex", bad)
		}
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestLanguagePackConfigure_NilProviderData(t *testing.T) {
	r := &windowsLanguagePackResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should be a no-op, got %v", resp.Diagnostics)
	}
}

func TestLanguagePackConfigure_WrongType(t *testing.T) {
	r := &windowsLanguagePackResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong-type ProviderData should error")
	}
}

func TestLanguagePackConfigure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: winclient.BoolPtr(true)})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	r := &windowsLanguagePackResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if r.client == nil {
		t.Error("Configure must populate client")
	}
}

func TestNewWindowsLanguagePackResource_NotNil(t *testing.T) {
	if NewWindowsLanguagePackResource() == nil {
		t.Fatal("constructor must not return nil")
	}
}

// ---------------------------------------------------------------------------
// addLanguagePackDiag
// ---------------------------------------------------------------------------

func TestAddLanguagePackDiag_Branches(t *testing.T) {
	cases := []struct {
		name        string
		kind        winclient.LanguagePackErrorKind
		wantSummary string
	}{
		{"privileges", winclient.LanguagePackErrorInsufficientPrivileges, "Permission denied"},
		{"invalid tag", winclient.LanguagePackErrorInvalidLanguageTag, "Invalid language tag"},
		{"source not found", winclient.LanguagePackErrorSourceNotFound, "DISM source problem"},
		{"source invalid", winclient.LanguagePackErrorSourceInvalid, "DISM source problem"},
		{"capability", winclient.LanguagePackErrorCapabilityNotAvailable, "Capability payload unavailable"},
		{"remove refused", winclient.LanguagePackErrorRemoveFailed, "removal refused"},
		{"default", winclient.LanguagePackErrorInstallFailed, "windows_language_pack"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var d diag.Diagnostics
			err := winclient.NewLanguagePackError(tc.kind, "boom-msg", nil, nil)
			addLanguagePackDiag(&d, "Create", err)
			if !d.HasError() {
				t.Fatal("expected error diagnostic")
			}
			if !strings.Contains(d[0].Summary(), tc.wantSummary) {
				t.Errorf("summary = %q, want substring %q", d[0].Summary(), tc.wantSummary)
			}
		})
	}
}

func TestAddLanguagePackDiag_PlainError(t *testing.T) {
	var d diag.Diagnostics
	addLanguagePackDiag(&d, "Delete", errors.New("some plain error"))
	if !d.HasError() {
		t.Fatal("expected error diagnostic")
	}
	if !strings.Contains(d[0].Detail(), "some plain error") {
		t.Errorf("unexpected detail: %s", d[0].Detail())
	}
}

func TestAddLanguagePackDiag_UsesPath(t *testing.T) {
	// path import guard: attribute path for source must render.
	p := path.Root("source")
	if p.String() != "source" && p.String() != `path.Root("source")` && p.String() == "" {
		t.Error("path.Root(source) must be usable")
	}
}

// ---------------------------------------------------------------------------
// languagePackInputFromPlan / model helpers
// ---------------------------------------------------------------------------

func TestLanguagePackInputFromPlan_Defaults(t *testing.T) {
	var m windowsLanguagePackModel
	m.Language = types.StringValue("fr-FR")
	// everything else null -> defaults
	in := languagePackInputFromPlan(m)
	if in.Type != "LanguagePack" {
		t.Errorf("default Type = %q, want LanguagePack", in.Type)
	}
	if !in.InstallViaCapability {
		t.Error("default InstallViaCapability must be true (FoD preferred)")
	}
	if in.Language != "fr-FR" {
		t.Errorf("Language = %q", in.Language)
	}
	if in.SetAsSystemUILanguage || in.AddInputMethod || in.InstallSpeech {
		t.Errorf("default bools must be false: %+v", in)
	}
	if in.Source != "" || in.User != "" || in.RegionalFormat != "" {
		t.Errorf("default strings must be empty: %+v", in)
	}
}

func TestLanguagePackInputFromPlan_Passthrough(t *testing.T) {
	m := windowsLanguagePackModel{
		Language:              types.StringValue("de-DE"),
		Type:                  types.StringValue("LanguageInterfacePack"),
		Source:                types.StringValue(`D:\lp\de-DE.cab`),
		InstallViaCapability:  types.BoolValue(false),
		SetAsSystemUILanguage: types.BoolValue(true),
		SetAsUserUILanguage:   types.BoolValue(true),
		User:                  types.StringValue("Admin"),
		InputMethod:           types.StringValue("de-DE-MS-IME"),
		AddInputMethod:        types.BoolValue(true),
		RegionalFormat:        types.StringValue("de-DE"),
		InstallSpeech:         types.BoolValue(true),
		InstallHandwriting:    types.BoolValue(true),
		InstallOCR:            types.BoolValue(true),
		RemoveUnusedLanguages: types.BoolValue(true),
	}
	in := languagePackInputFromPlan(m)
	if in.Type != "LanguageInterfacePack" || in.InstallViaCapability {
		t.Errorf("explicit type/viaCap not preserved: %+v", in)
	}
	if in.Source != `D:\lp\de-DE.cab` || in.User != "Admin" || in.RegionalFormat != "de-DE" {
		t.Errorf("strings not preserved: %+v", in)
	}
	if !in.SetAsSystemUILanguage || !in.AddInputMethod || !in.InstallOCR || !in.RemoveUnusedLanguages {
		t.Errorf("bools not preserved: %+v", in)
	}
}

func TestLanguagePackModelFromState_MapsComputed(t *testing.T) {
	// Build a real plan model with nulls via helper to avoid type mistakes.
	p := windowsLanguagePackModel{
		Language: types.StringValue("fr-FR"),
	}
	st := okLanguagePackState()
	model, d := languagePackModelFromState(p, st)
	if d.HasError() {
		t.Fatalf("modelFromState diags: %v", d)
	}
	if model.ID.ValueString() != "fr-FR" || model.Language.ValueString() != "fr-FR" {
		t.Errorf("ID/Language = %q/%q", model.ID.ValueString(), model.Language.ValueString())
	}
	if !model.Type.IsNull() {
		t.Errorf("null Type must stay null post-apply (Optional non-Computed), got %q", model.Type.ValueString())
	}
	if !model.InstallViaCapability.IsNull() {
		t.Error("null InstallViaCapability must stay null post-apply (Optional non-Computed)")
	}
	if !model.Installed.ValueBool() || model.CapabilityName.ValueString() != "Language.Basic~~~fr-FR~0.0.1.0" {
		t.Errorf("computed not mapped: installed=%v cap=%q", model.Installed.ValueBool(), model.CapabilityName.ValueString())
	}
	if model.RegionalFormat.ValueString() != "fr-FR" {
		t.Errorf("regional_format = %q", model.RegionalFormat.ValueString())
	}
	if model.RebootRequired.ValueBool() {
		t.Error("RebootRequired must be false")
	}
}

func TestRefreshLanguagePackComputed_PreservesConfigured(t *testing.T) {
	state := windowsLanguagePackModel{
		Language:              types.StringValue("fr-FR"),
		Type:                  types.StringValue("LanguagePack"),
		InstallViaCapability:  types.BoolValue(true),
		SetAsSystemUILanguage: types.BoolValue(true),
		RegionalFormat:        types.StringValue("en-US"),
	}
	st := okLanguagePackState()
	st.SystemUILanguage = "fr-FR"
	st.RebootRequired = true
	if d := refreshLanguagePackComputed(&state, st); d.HasError() {
		t.Fatalf("refresh diags: %v", d)
	}
	if state.Language.ValueString() != "fr-FR" || !state.SetAsSystemUILanguage.ValueBool() {
		t.Error("configured values must be preserved")
	}
	if state.SystemUILanguage.ValueString() != "fr-FR" || !state.RebootRequired.ValueBool() {
		t.Error("computed values must refresh from live state")
	}
	if state.RegionalFormat.ValueString() != "fr-FR" {
		t.Errorf("regional_format must follow live value, got %q", state.RegionalFormat.ValueString())
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestLanguagePackCreate_HappyPath(t *testing.T) {
	fake := &fakeLanguagePackClient{createOut: okLanguagePackState()}
	r := &windowsLanguagePackResource{client: fake}

	req := resource.CreateRequest{Plan: langPackPlan(t, nil)}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: langPackTestSchema(context.Background())},
	}
	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", langPackDiagSummaries(resp.Diagnostics))
	}
	if fake.lastCreateInput.Language != "fr-FR" {
		t.Errorf("Create language = %q, want fr-FR", fake.lastCreateInput.Language)
	}
	if fake.lastCreateInput.Type != "LanguagePack" || !fake.lastCreateInput.InstallViaCapability {
		t.Errorf("defaults not applied: %+v", fake.lastCreateInput)
	}
	var m windowsLanguagePackModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ID.ValueString() != "fr-FR" || !m.Installed.ValueBool() {
		t.Errorf("state id/installed = %q/%v", m.ID.ValueString(), m.Installed.ValueBool())
	}
}

// #568: configured timeouts must reach the client context on every
// operation (a dropped .Create()/.Read()/.Update()/.Delete() call in
// the handlers would silently fall back to the 30m default).
func TestLanguagePackTimeoutsHonoured(t *testing.T) {
	timeoutsObj := func(create, read, update, del string) tftypes.Value {
		strOrNull := func(s string) tftypes.Value {
			if s == "" {
				return tftypes.NewValue(tftypes.String, nil)
			}
			return tftypes.NewValue(tftypes.String, s)
		}
		return tftypes.NewValue(langPackTimeoutsType, map[string]tftypes.Value{
			"create": strOrNull(create),
			"read":   strOrNull(read),
			"update": strOrNull(update),
			"delete": strOrNull(del),
		})
	}
	assertDeadline := func(t *testing.T, fake *fakeLanguagePackClient, op string, want time.Duration) {
		t.Helper()
		if !fake.has[op] {
			t.Fatalf("%s: client ctx carries no deadline", op)
		}
		got := time.Until(fake.deadlines[op])
		if got < want-30*time.Second || got > want+5*time.Second {
			t.Errorf("%s: deadline is %s away, want ~%s (configured timeouts block not honoured?)", op, got.Round(time.Second), want)
		}
	}
	schema := langPackTestSchema(context.Background())

	// Create honours timeouts.create.
	fake := &fakeLanguagePackClient{createOut: okLanguagePackState()}
	r := &windowsLanguagePackResource{client: fake}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schema}}
	r.Create(context.Background(), resource.CreateRequest{Plan: langPackPlan(t, map[string]tftypes.Value{
		"timeouts": timeoutsObj("42m", "", "", ""),
	})}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create with timeouts: %v", langPackDiagSummaries(resp.Diagnostics))
	}
	assertDeadline(t, fake, "create", 42*time.Minute)

	// Read honours timeouts.read from state.
	fake = &fakeLanguagePackClient{readOut: okLanguagePackState()}
	r = &windowsLanguagePackResource{client: fake}
	prior := langPackState(t, map[string]tftypes.Value{
		"id":       tftypes.NewValue(tftypes.String, "fr-FR"),
		"language": tftypes.NewValue(tftypes.String, "fr-FR"),
		"timeouts": timeoutsObj("", "43m", "", ""),
	})
	rresp := &resource.ReadResponse{State: tfsdk.State{Schema: schema, Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, rresp)
	if rresp.Diagnostics.HasError() {
		t.Fatalf("Read with timeouts: %v", langPackDiagSummaries(rresp.Diagnostics))
	}
	assertDeadline(t, fake, "read", 43*time.Minute)

	// Update honours timeouts.update.
	fake = &fakeLanguagePackClient{updateOut: okLanguagePackState()}
	r = &windowsLanguagePackResource{client: fake}
	uresp := &resource.UpdateResponse{State: tfsdk.State{Schema: schema}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan: langPackPlan(t, map[string]tftypes.Value{
			"timeouts": timeoutsObj("", "", "44m", ""),
		}),
		State: langPackState(t, nil),
	}, uresp)
	if uresp.Diagnostics.HasError() {
		t.Fatalf("Update with timeouts: %v", langPackDiagSummaries(uresp.Diagnostics))
	}
	assertDeadline(t, fake, "update", 44*time.Minute)

	// Delete honours timeouts.delete from state.
	fake = &fakeLanguagePackClient{}
	r = &windowsLanguagePackResource{client: fake}
	dresp := &resource.DeleteResponse{State: tfsdk.State{Schema: schema}}
	r.Delete(context.Background(), resource.DeleteRequest{State: langPackState(t, map[string]tftypes.Value{
		"id":       tftypes.NewValue(tftypes.String, "fr-FR"),
		"language": tftypes.NewValue(tftypes.String, "fr-FR"),
		"timeouts": timeoutsObj("", "", "", "45m"),
	})}, dresp)
	if dresp.Diagnostics.HasError() {
		t.Fatalf("Delete with timeouts: %v", langPackDiagSummaries(dresp.Diagnostics))
	}
	assertDeadline(t, fake, "delete", 45*time.Minute)
}

func TestLanguagePackCreate_DISMGuard_NoSource(t *testing.T) {
	fake := &fakeLanguagePackClient{createOut: okLanguagePackState()}
	r := &windowsLanguagePackResource{client: fake}

	req := resource.CreateRequest{Plan: langPackPlan(t, map[string]tftypes.Value{
		"install_via_capability": tftypes.NewValue(tftypes.Bool, false),
		"source":                 tftypes.NewValue(tftypes.String, nil),
	})}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: langPackTestSchema(context.Background())},
	}
	r.Create(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("install_via_capability=false without source must error")
	}
	if fake.createCalls != 0 {
		t.Error("guard must fail before any client call")
	}
}

func TestLanguagePackCreate_ClientError(t *testing.T) {
	fake := &fakeLanguagePackClient{
		createErr: winclient.NewLanguagePackError(winclient.LanguagePackErrorCapabilityNotAvailable, "no payload", nil, nil),
	}
	r := &windowsLanguagePackResource{client: fake}
	req := resource.CreateRequest{Plan: langPackPlan(t, nil)}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: langPackTestSchema(context.Background())},
	}
	r.Create(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic from client Create error")
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestLanguagePackRead_HappyPath(t *testing.T) {
	fake := &fakeLanguagePackClient{readOut: okLanguagePackState()}
	r := &windowsLanguagePackResource{client: fake}
	prior := langPackState(t, map[string]tftypes.Value{
		"id":       tftypes.NewValue(tftypes.String, "fr-FR"),
		"language": tftypes.NewValue(tftypes.String, "fr-FR"),
	})
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: langPackTestSchema(context.Background()), Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", langPackDiagSummaries(resp.Diagnostics))
	}
	if fake.lastRead != "fr-FR" {
		t.Errorf("Read language = %q, want fr-FR", fake.lastRead)
	}
	if resp.State.Raw.IsNull() {
		t.Error("state should NOT be removed on happy read")
	}
}

func TestLanguagePackRead_Drift_RemovesResource(t *testing.T) {
	fake := &fakeLanguagePackClient{readOut: nil, readErr: nil}
	r := &windowsLanguagePackResource{client: fake}
	prior := langPackState(t, map[string]tftypes.Value{
		"id":       tftypes.NewValue(tftypes.String, "fr-FR"),
		"language": tftypes.NewValue(tftypes.String, "fr-FR"),
	})
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: langPackTestSchema(context.Background()), Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error on drift: %v", langPackDiagSummaries(resp.Diagnostics))
	}
	if !resp.State.Raw.IsNull() {
		t.Error("state should be null (RemoveResource) when pack is gone")
	}
}

func TestLanguagePackRead_ClientError(t *testing.T) {
	fake := &fakeLanguagePackClient{
		readErr: winclient.NewLanguagePackError(winclient.LanguagePackErrorUnknown, "transport failed", nil, nil),
	}
	r := &windowsLanguagePackResource{client: fake}
	prior := langPackState(t, nil)
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: langPackTestSchema(context.Background())},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic from client Read error")
	}
}

func TestLanguagePackRead_MissingLanguage(t *testing.T) {
	fake := &fakeLanguagePackClient{}
	r := &windowsLanguagePackResource{client: fake}
	prior := langPackState(t, map[string]tftypes.Value{
		"id":       tftypes.NewValue(tftypes.String, nil),
		"language": tftypes.NewValue(tftypes.String, nil),
	})
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: langPackTestSchema(context.Background())},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error when state carries no language tag")
	}
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

func TestLanguagePackUpdate_HappyPath(t *testing.T) {
	updated := okLanguagePackState()
	updated.RegionalFormat = "de-DE"
	fake := &fakeLanguagePackClient{updateOut: updated}
	r := &windowsLanguagePackResource{client: fake}

	req := resource.UpdateRequest{
		Plan: langPackPlan(t, map[string]tftypes.Value{
			"language":        tftypes.NewValue(tftypes.String, "fr-FR"),
			"regional_format": tftypes.NewValue(tftypes.String, "de-DE"),
		}),
		State: langPackState(t, nil),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: langPackTestSchema(context.Background())},
	}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", langPackDiagSummaries(resp.Diagnostics))
	}
	if fake.lastUpdateInput.Language != "fr-FR" {
		t.Errorf("Update language = %q", fake.lastUpdateInput.Language)
	}
}

func TestLanguagePackUpdate_NotInstalled(t *testing.T) {
	fake := &fakeLanguagePackClient{
		updateErr: winclient.NewLanguagePackError(winclient.LanguagePackErrorNotInstalled, "gone", nil, nil),
	}
	r := &windowsLanguagePackResource{client: fake}
	req := resource.UpdateRequest{Plan: langPackPlan(t, nil), State: langPackState(t, nil)}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: langPackTestSchema(context.Background())},
	}
	r.Update(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error when pack vanished before update")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "not installed") {
		t.Errorf("unexpected summary: %s", resp.Diagnostics[0].Summary())
	}
}

func TestLanguagePackUpdate_ClientError(t *testing.T) {
	fake := &fakeLanguagePackClient{
		updateErr: winclient.NewLanguagePackError(winclient.LanguagePackErrorInstallFailed, "cap failed", nil, nil),
	}
	r := &windowsLanguagePackResource{client: fake}
	req := resource.UpdateRequest{Plan: langPackPlan(t, nil), State: langPackState(t, nil)}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: langPackTestSchema(context.Background())},
	}
	r.Update(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic from client Update error")
	}
}

func TestLanguagePackUpdate_DISMGuard(t *testing.T) {
	fake := &fakeLanguagePackClient{updateOut: okLanguagePackState()}
	r := &windowsLanguagePackResource{client: fake}
	req := resource.UpdateRequest{
		Plan: langPackPlan(t, map[string]tftypes.Value{
			"install_via_capability": tftypes.NewValue(tftypes.Bool, false),
			"source":                 tftypes.NewValue(tftypes.String, nil),
		}),
		State: langPackState(t, nil),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: langPackTestSchema(context.Background())},
	}
	r.Update(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("install_via_capability=false without source must error on update")
	}
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

func TestLanguagePackDelete_HappyPath(t *testing.T) {
	fake := &fakeLanguagePackClient{}
	r := &windowsLanguagePackResource{client: fake}
	req := resource.DeleteRequest{State: langPackState(t, map[string]tftypes.Value{
		"id":       tftypes.NewValue(tftypes.String, "fr-FR"),
		"language": tftypes.NewValue(tftypes.String, "fr-FR"),
	})}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", langPackDiagSummaries(resp.Diagnostics))
	}
	if !fake.deleteCalled || fake.lastDelete != "fr-FR" {
		t.Errorf("Delete called = %v tag = %q", fake.deleteCalled, fake.lastDelete)
	}
}

func TestLanguagePackDelete_ClientError(t *testing.T) {
	fake := &fakeLanguagePackClient{
		deleteErr: winclient.NewLanguagePackError(winclient.LanguagePackErrorRemoveFailed, "in use", nil, nil),
	}
	r := &windowsLanguagePackResource{client: fake}
	req := resource.DeleteRequest{State: langPackState(t, nil)}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic from client Delete error")
	}
}

func TestLanguagePackDelete_EmptyState_Noop(t *testing.T) {
	fake := &fakeLanguagePackClient{}
	r := &windowsLanguagePackResource{client: fake}
	req := resource.DeleteRequest{State: langPackState(t, map[string]tftypes.Value{
		"id":       tftypes.NewValue(tftypes.String, nil),
		"language": tftypes.NewValue(tftypes.String, nil),
	})}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("empty state during Delete should be a silent no-op")
	}
	if fake.deleteCalled {
		t.Error("Delete should not call the client for empty state")
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

func TestLanguagePackImportState_HappyPath(t *testing.T) {
	fake := &fakeLanguagePackClient{readOut: okLanguagePackState()}
	r := &windowsLanguagePackResource{client: fake}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: langPackTestSchema(context.Background())},
	}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "fr-FR"}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", langPackDiagSummaries(resp.Diagnostics))
	}
	var m windowsLanguagePackModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ID.ValueString() != "fr-FR" || m.Language.ValueString() != "fr-FR" {
		t.Errorf("import id/language = %q/%q", m.ID.ValueString(), m.Language.ValueString())
	}
	if !m.Installed.ValueBool() {
		t.Error("imported installed must be true")
	}
	if fake.lastRead != "fr-FR" {
		t.Errorf("ImportState Read tag = %q", fake.lastRead)
	}
}

func TestLanguagePackImportState_BadID(t *testing.T) {
	fake := &fakeLanguagePackClient{}
	r := &windowsLanguagePackResource{client: fake}
	for _, bad := range []string{"", "xx", "fr_FR", "fr-", "toolongsegment-xxxxxxxxxx"} {
		resp := &resource.ImportStateResponse{
			State: tfsdk.State{Schema: langPackTestSchema(context.Background())},
		}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: bad}, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("expected error for import ID %q", bad)
		}
	}
}

func TestLanguagePackImportState_NotFound(t *testing.T) {
	fake := &fakeLanguagePackClient{readOut: nil, readErr: nil}
	r := &windowsLanguagePackResource{client: fake}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: langPackTestSchema(context.Background())},
	}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "fr-FR"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error when importing a non-installed pack")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "not found") {
		t.Errorf("unexpected summary: %s", resp.Diagnostics[0].Summary())
	}
}

func TestLanguagePackImportState_ClientError(t *testing.T) {
	fake := &fakeLanguagePackClient{
		readErr: winclient.NewLanguagePackError(winclient.LanguagePackErrorUnknown, "boom", nil, nil),
	}
	r := &windowsLanguagePackResource{client: fake}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: langPackTestSchema(context.Background())},
	}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "fr-FR"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error from client Read failure")
	}
}

func TestLanguagePackCabRegex_Separators(t *testing.T) {
	for _, ok := range []string{`D:\LangPacks\fr-FR.cab`, `D:/LangPacks/fr-FR.cab`, `d:\lp\de-DE.CAB`} {
		if !languagePackCabRegex.MatchString(ok) {
			t.Errorf("expected %q to match cab regex", ok)
		}
	}
	for _, bad := range []string{"", `fr-FR.cab`, `D:\LangPacks\fr-FR.msu`, `\\share\lp\fr-FR.cab`, `D:LangPacks\fr-FR.cab`} {
		if languagePackCabRegex.MatchString(bad) {
			t.Errorf("expected %q NOT to match cab regex", bad)
		}
	}
}

// langPackConfig builds a tfsdk.Config for ConfigValidator tests.
func langPackConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	s := langPackTestSchema(context.Background())
	return tfsdk.Config{Raw: langPackObj(overrides), Schema: s}
}

func TestLanguagePackConfigValidator(t *testing.T) {
	v := languagePackConfigValidator{}
	run := func(overrides map[string]tftypes.Value) diag.Diagnostics {
		req := resource.ValidateConfigRequest{Config: langPackConfig(t, overrides)}
		resp := &resource.ValidateConfigResponse{}
		v.ValidateResource(context.Background(), req, resp)
		return resp.Diagnostics
	}
	if d := run(nil); d.HasError() {
		t.Errorf("empty config must pass, got %v", langPackDiagSummaries(d))
	}
	// H4: any non-empty user is rejected at plan time.
	if d := run(map[string]tftypes.Value{"user": tftypes.NewValue(tftypes.String, "Admin")}); !d.HasError() {
		t.Error("non-empty user must fail plan-time validation")
	} else if joined := strings.Join(langPackDiagSummaries(d), "\n"); !strings.Contains(joined, "SSH") {
		t.Errorf("user refusal must mention SSH, got:\n%s", joined)
	}
	// M2: input_method without add_input_method=true is rejected.
	if d := run(map[string]tftypes.Value{"input_method": tftypes.NewValue(tftypes.String, "zh-CN-Pinyin")}); !d.HasError() {
		t.Error("input_method without add_input_method=true must fail")
	}
	if d := run(map[string]tftypes.Value{
		"input_method":     tftypes.NewValue(tftypes.String, "zh-CN-Pinyin"),
		"add_input_method": tftypes.NewValue(tftypes.Bool, true),
	}); d.HasError() {
		t.Errorf("input_method with add_input_method=true must pass, got %v", langPackDiagSummaries(d))
	}
	// L1: FeatureOnDemand contradicts install_via_capability=false.
	if d := run(map[string]tftypes.Value{
		"type":                   tftypes.NewValue(tftypes.String, "FeatureOnDemand"),
		"install_via_capability": tftypes.NewValue(tftypes.Bool, false),
	}); !d.HasError() {
		t.Error("FeatureOnDemand with install_via_capability=false must fail")
	}
	if d := run(map[string]tftypes.Value{
		"type":                   tftypes.NewValue(tftypes.String, "FeatureOnDemand"),
		"install_via_capability": tftypes.NewValue(tftypes.Bool, true),
	}); d.HasError() {
		t.Errorf("FeatureOnDemand with install_via_capability=true must pass, got %v", langPackDiagSummaries(d))
	}
	if d := run(map[string]tftypes.Value{
		"type": tftypes.NewValue(tftypes.String, "LanguagePack"),
	}); d.HasError() {
		t.Errorf("plain LanguagePack type must pass, got %v", langPackDiagSummaries(d))
	}
}

func TestLanguagePackConfigValidator_UnknownsDefer(t *testing.T) {
	v := languagePackConfigValidator{}
	s := langPackTestSchema(context.Background())
	over := map[string]tftypes.Value{
		"user":                   tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"input_method":           tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"add_input_method":       tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
		"type":                   tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"install_via_capability": tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
	}
	req := resource.ValidateConfigRequest{Config: tfsdk.Config{Raw: langPackObj(over), Schema: s}}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("unknown values must defer validation, got %v", langPackDiagSummaries(resp.Diagnostics))
	}
}

func TestLanguagePackResource_ConfigValidators(t *testing.T) {
	r := &windowsLanguagePackResource{}
	if got := r.ConfigValidators(context.Background()); len(got) == 0 {
		t.Error("ConfigValidators must return at least the cross-field validator")
	}
}
