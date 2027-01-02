// Package provider — unit tests for windows_powershell_profile.
//
// These tests exercise schema, validators, CRUD handlers, ModifyPlan
// (D-2 drift + write-only version token), ImportState (decision (b) with
// BOM seeding) and helpers without SSH. A fakePowershellProfileClient is
// injected into windowsPowershellProfileResource.client.
//
// Edge cases covered:
//
//	Metadata / Schema            — 16 attributes, ForceNew on edition and
//	                               profile_type, write-only contract on
//	                               content_wo, computed observability
//	Validators                   — edition/profile_type/encoding enums,
//	                               composite id and SHA-256 regexes,
//	                               null/unknown skipped; resource-level
//	                               CV-1 (exactly one content source) and
//	                               CV-3 (encoding conflicts)
//	Configure                    — nil (no-op) / wrong type / valid
//	Helpers                      — identity fallback to composite id,
//	                               composite id synthesis, write-only
//	                               nullification, state projection,
//	                               diagnostic hints per kind, BOM helpers
//	Content resolution           — content/content_base64/source at plan
//	                               and apply, unknown deferral, bad
//	                               base64 / bad encoding / missing source
//	ModifyPlan                   — desired digest computed locally,
//	                               drift marks size/last_write_time
//	                               unknown, unknown content defers,
//	                               write-only unchanged-version carry-over
//	                               vs bumped-version unknown, destroy no-op
//	Create                       — happy (content, content_base64, source,
//	                               content_wo), typed errors, nil client,
//	                               large-content warning, timeouts deadline
//	Read                         — happy (identity fallback to id, WO
//	                               nullification), drift removal, errors
//	Update                       — in-place happy (overwrite forced true),
//	                               no-op refresh on identical SHA, no-op
//	                               read nil/error, typed errors, nil client
//	Delete                       — happy, identity fallback to id,
//	                               not_found swallowed, other errors
//	ImportState                  — composite ID validation, UTF-8 / UTF-8
//	                               BOM / UTF-16LE BOM / binary seeding,
//	                               truncated warning, not-found and other
//	                               errors, padded-ID trimming
package provider

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	schemavalidator "github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// -----------------------------------------------------------------------------
// Fake PowershellProfileClient (records inputs + observed ctx deadline)
// -----------------------------------------------------------------------------

type fakePowershellProfileClient struct {
	createOut *winclient.PowershellProfileState
	createErr error
	readOut   *winclient.PowershellProfileState
	readErr   error
	updateOut *winclient.PowershellProfileState
	updateErr error
	deleteErr error

	readContentOut *winclient.PowershellProfileContent
	readContentErr error

	lastCreateInput       winclient.PowershellProfileInput
	lastUpdateInput       winclient.PowershellProfileInput
	lastDeleteInput       winclient.PowershellProfileInput
	lastReadEdition       string
	lastReadProfileType   string
	lastContentEdition    string
	lastContentProfileTyp string
	lastContentMaxBytes   int64
	createCalls           int
	readCalls             int
	updateCalls           int
	deleteCalls           int
	readContentCalls      int

	deadline   time.Time
	deadlineOK bool
}

func (f *fakePowershellProfileClient) noteDeadline(ctx context.Context) {
	f.deadline, f.deadlineOK = ctx.Deadline()
}

func (f *fakePowershellProfileClient) Create(ctx context.Context, in winclient.PowershellProfileInput) (*winclient.PowershellProfileState, error) {
	f.noteDeadline(ctx)
	f.lastCreateInput = in
	f.createCalls++
	return f.createOut, f.createErr
}

func (f *fakePowershellProfileClient) Read(ctx context.Context, edition, profileType string) (*winclient.PowershellProfileState, error) {
	f.noteDeadline(ctx)
	f.readCalls++
	f.lastReadEdition = edition
	f.lastReadProfileType = profileType
	return f.readOut, f.readErr
}

func (f *fakePowershellProfileClient) Update(ctx context.Context, in winclient.PowershellProfileInput) (*winclient.PowershellProfileState, error) {
	f.noteDeadline(ctx)
	f.lastUpdateInput = in
	f.updateCalls++
	return f.updateOut, f.updateErr
}

func (f *fakePowershellProfileClient) Delete(ctx context.Context, in winclient.PowershellProfileInput) error {
	f.noteDeadline(ctx)
	f.lastDeleteInput = in
	f.deleteCalls++
	return f.deleteErr
}

func (f *fakePowershellProfileClient) ReadContent(ctx context.Context, edition, profileType string, maxBytes int64) (*winclient.PowershellProfileContent, error) {
	f.noteDeadline(ctx)
	f.readContentCalls++
	f.lastContentEdition = edition
	f.lastContentProfileTyp = profileType
	f.lastContentMaxBytes = maxBytes
	return f.readContentOut, f.readContentErr
}

func pspUnitOKState() *winclient.PowershellProfileState {
	return &winclient.PowershellProfileState{
		Edition:       winclient.PowershellProfileEditionPwsh,
		ProfileType:   winclient.PowershellProfileTypeAllUsersAllHosts,
		Path:          `C:\Program Files\PowerShell\7\profile.ps1`,
		ContentSHA256: pspUnitSHAFor("hello"),
		SizeBytes:     int64(len("hello")) + 3,
		LastWriteTime: "2026-12-24T00:00:00Z",
	}
}

// pspUnitSHAFor is the expected digest of content encoded as utf8bom
// (the default encoding used throughout these tests).
func pspUnitSHAFor(content string) string {
	b, err := encodeFileContent(content, fileEncodingUTF8BOM)
	if err != nil {
		panic(err)
	}
	return sha256Hex(b)
}

func pspUnitB64For(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// -----------------------------------------------------------------------------
// Schema-shaped helpers (built from the live schema type)
// -----------------------------------------------------------------------------

func pspUnitSchema(t *testing.T) rschema.Schema {
	t.Helper()
	r := &windowsPowershellProfileResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema diags: %v", resp.Diagnostics)
	}
	return resp.Schema
}

func pspUnitObjType(t *testing.T) tftypes.Object {
	t.Helper()
	typ := pspUnitSchema(t).Type().TerraformType(context.Background())
	objTyp, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("schema terraform type = %T, want tftypes.Object", typ)
	}
	return objTyp
}

func pspUnitObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objTyp := pspUnitObjType(t)
	vals := make(map[string]tftypes.Value, len(objTyp.AttributeTypes))
	for name, typ := range objTyp.AttributeTypes {
		vals[name] = tftypes.NewValue(typ, nil)
	}
	for k, v := range overrides {
		if _, ok := objTyp.AttributeTypes[k]; !ok {
			t.Fatalf("unknown attribute %q in overrides", k)
		}
		vals[k] = v
	}
	return tftypes.NewValue(objTyp, vals)
}

// pspUnitBaseOverrides is a coherent, fully-populated object (the "steady
// state" of a pwsh all_users_all_hosts profile holding "hello").
func pspUnitBaseOverrides(t *testing.T) map[string]tftypes.Value {
	t.Helper()
	return map[string]tftypes.Value{
		"id":              pspUnitStr("pwsh:all_users_all_hosts"),
		"edition":         pspUnitStr("pwsh"),
		"profile_type":    pspUnitStr("all_users_all_hosts"),
		"content":         pspUnitStr("hello"),
		"encoding":        pspUnitStr(fileEncodingUTF8BOM),
		"overwrite":       pspUnitBool(true),
		"create_parents":  pspUnitBool(true),
		"path":            pspUnitStr(`C:\Program Files\PowerShell\7\profile.ps1`),
		"content_sha256":  pspUnitStr(pspUnitSHAFor("hello")),
		"size_bytes":      pspUnitInt64(8),
		"last_write_time": pspUnitStr("2026-12-24T00:00:00Z"),
	}
}

func pspUnitFullObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	vals := pspUnitBaseOverrides(t)
	for k, v := range overrides {
		vals[k] = v
	}
	return pspUnitObj(t, vals)
}

func pspUnitState(t *testing.T, overrides map[string]tftypes.Value) tfsdk.State {
	t.Helper()
	return tfsdk.State{Schema: pspUnitSchema(t), Raw: pspUnitObj(t, overrides)}
}

func pspUnitFullState(t *testing.T, overrides map[string]tftypes.Value) tfsdk.State {
	t.Helper()
	return tfsdk.State{Schema: pspUnitSchema(t), Raw: pspUnitFullObj(t, overrides)}
}

func pspUnitFullPlan(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Plan {
	t.Helper()
	return tfsdk.Plan{Schema: pspUnitSchema(t), Raw: pspUnitFullObj(t, overrides)}
}

func pspUnitConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{Schema: pspUnitSchema(t), Raw: pspUnitObj(t, overrides)}
}

func pspUnitFullConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{Schema: pspUnitSchema(t), Raw: pspUnitFullObj(t, overrides)}
}

func pspUnitStr(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
func pspUnitBool(b bool) tftypes.Value  { return tftypes.NewValue(tftypes.Bool, b) }
func pspUnitInt64(n int64) tftypes.Value {
	return tftypes.NewValue(tftypes.Number, n)
}
func pspUnitUnknownStr() tftypes.Value {
	return tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
}
func pspUnitUnknownInt64() tftypes.Value {
	return tftypes.NewValue(tftypes.Number, tftypes.UnknownValue)
}
func pspUnitNullStr() tftypes.Value { return tftypes.NewValue(tftypes.String, nil) }

func pspUnitTimeoutsNull(t *testing.T) tftypes.Value {
	t.Helper()
	objTyp := pspUnitObjType(t)
	return tftypes.NewValue(objTyp.AttributeTypes["timeouts"], nil)
}

// pspUnitTimeouts builds a timeouts {} value carrying a "5s" duration
// for one operation.
func pspUnitTimeouts(t *testing.T, op string) tftypes.Value {
	t.Helper()
	objTyp := pspUnitObjType(t)
	toTyp, ok := objTyp.AttributeTypes["timeouts"].(tftypes.Object)
	if !ok {
		t.Fatalf("timeouts type = %T, want tftypes.Object", objTyp.AttributeTypes["timeouts"])
	}
	vals := make(map[string]tftypes.Value, len(toTyp.AttributeTypes))
	for name, typ := range toTyp.AttributeTypes {
		vals[name] = tftypes.NewValue(typ, nil)
	}
	if _, ok := vals[op]; !ok {
		t.Fatalf("timeouts attributes %v missing %q", vals, op)
	}
	vals[op] = tftypes.NewValue(tftypes.String, "5s")
	return tftypes.NewValue(toTyp, vals)
}

func pspUnitModel(t *testing.T, st tfsdk.State) windowsPowershellProfileModel {
	t.Helper()
	var m windowsPowershellProfileModel
	if d := st.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	return m
}

func pspUnitJoinedDiags(d diag.Diagnostics) string {
	parts := make([]string, 0, len(d))
	for _, x := range d {
		parts = append(parts, x.Summary()+": "+x.Detail())
	}
	return strings.Join(parts, "\n")
}

// -----------------------------------------------------------------------------
// Metadata, constructor, schema
// -----------------------------------------------------------------------------

func TestPowershellProfileMetadata(t *testing.T) {
	r := &windowsPowershellProfileResource{}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_powershell_profile" {
		t.Errorf("TypeName = %q, want windows_powershell_profile", resp.TypeName)
	}
}

func TestPowershellProfileConstructor(t *testing.T) {
	got := NewWindowsPowershellProfileResource()
	if got == nil {
		t.Fatal("constructor must not return nil")
	}
	r, ok := got.(*windowsPowershellProfileResource)
	if !ok {
		t.Fatalf("constructor type = %T", got)
	}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_powershell_profile" {
		t.Errorf("TypeName = %q", resp.TypeName)
	}
}

func TestPowershellProfileSchema_AllAttributes(t *testing.T) {
	s := pspUnitSchema(t)
	for _, k := range []string{
		"id", "edition", "profile_type", "content", "content_base64",
		"content_wo", "content_wo_version", "source", "encoding",
		"overwrite", "create_parents", "path", "content_sha256",
		"size_bytes", "last_write_time", "timeouts",
	} {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != 16 {
		t.Errorf("expected 16 attributes, got %d", len(s.Attributes))
	}
	if s.MarkdownDescription == "" {
		t.Error("MarkdownDescription should be non-empty")
	}
	for _, want := range []string{"SSH", "session account", "syntax-validated"} {
		if !strings.Contains(s.MarkdownDescription, want) {
			t.Errorf("resource description must contain %q (CurrentUser / no-syntax-validation contract):\n%s", want, s.MarkdownDescription)
		}
	}
}

func TestPowershellProfileSchema_AttributeShapes(t *testing.T) {
	s := pspUnitSchema(t)

	strAttr := func(name string) rschema.StringAttribute {
		t.Helper()
		a, ok := s.Attributes[name].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T", name, s.Attributes[name])
		}
		return a
	}

	if a := strAttr("id"); !a.Computed || a.Required || a.Optional {
		t.Error("id must be computed only")
	}
	if a := strAttr("edition"); !a.Optional || !a.Computed || a.Required {
		t.Error("edition must be Optional+Computed (defaults to pwsh)")
	}
	if a := strAttr("profile_type"); !a.Required || a.Computed || a.Optional {
		t.Error("profile_type must be required only")
	}
	for _, k := range []string{"content", "content_base64", "content_wo", "content_wo_version", "source"} {
		if a := strAttr(k); !a.Optional || a.Computed || a.Required {
			t.Errorf("%s must be optional only", k)
		}
	}
	// #634: plain content attributes are Sensitive (masked in plan output)
	// but still persist in state; descriptions steer secrets to content_wo.
	// Same treatment as windows_file (identical content shape).
	for _, k := range []string{"content", "content_base64"} {
		a := strAttr(k)
		if !a.Sensitive {
			t.Errorf("%s must be Sensitive (#634)", k)
		}
		if a.WriteOnly {
			t.Errorf("%s must not be WriteOnly (plain variant)", k)
		}
		if desc := a.GetDescription(); !strings.Contains(desc, "persists in state") || !strings.Contains(desc, "content_wo") {
			t.Errorf("%s description must state it persists in state and point to content_wo (#634 C5), got: %q", k, desc)
		}
	}
	if a := strAttr("encoding"); !a.Optional || !a.Computed || a.Required {
		t.Error("encoding must be Optional+Computed (defaults to utf8bom)")
	}
	for _, k := range []string{"path", "content_sha256", "last_write_time"} {
		if a := strAttr(k); !a.Computed || a.Optional || a.Required {
			t.Errorf("%s must be computed only", k)
		}
	}

	// Write-only contract: sensitive, write-only, never computed, and it
	// carries the AlsoRequires(content_wo_version) validator (CV-2).
	wo := strAttr("content_wo")
	if !wo.WriteOnly {
		t.Error("content_wo must be WriteOnly")
	}
	if !wo.Sensitive {
		t.Error("content_wo must be Sensitive")
	}
	if wo.Computed {
		t.Error("content_wo must not be Computed")
	}
	if len(wo.Validators) == 0 {
		t.Error("content_wo must require content_wo_version (CV-2)")
	}

	intAttr, ok := s.Attributes["size_bytes"].(rschema.Int64Attribute)
	if !ok {
		t.Fatalf("size_bytes attr type = %T", s.Attributes["size_bytes"])
	}
	if !intAttr.Computed || intAttr.Optional || intAttr.Required {
		t.Error("size_bytes must be computed only")
	}

	for _, k := range []string{"overwrite", "create_parents"} {
		ba, ok := s.Attributes[k].(rschema.BoolAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T", k, s.Attributes[k])
		}
		if !ba.Optional || !ba.Computed || ba.Required {
			t.Errorf("%s must be Optional+Computed", k)
		}
	}
}

// edition and profile_type are ForceNew (RequiresReplace); content-like
// attributes must not be. Asserted behaviorally: a changed value through
// the attribute's plan modifiers must set RequiresReplace.
func TestPowershellProfileSchema_ForceNewModifiers(t *testing.T) {
	s := pspUnitSchema(t)
	ctx := context.Background()
	requiresReplace := func(attrName string) bool {
		a, ok := s.Attributes[attrName].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T, want rschema.StringAttribute", attrName, s.Attributes[attrName])
		}
		for _, m := range a.PlanModifiers {
			resp := &planmodifier.StringResponse{
				PlanValue: types.StringValue("new-value"),
			}
			m.PlanModifyString(ctx, planmodifier.StringRequest{
				Path:        path.Root(attrName),
				ConfigValue: types.StringValue("new-value"),
				PlanValue:   types.StringValue("new-value"),
				StateValue:  types.StringValue("old-value"),
				// RequiresReplaceIf early-returns on create (null state)
				// and destroy (null plan) raw values, so supply real ones.
				State:  pspUnitFullState(t, nil),
				Plan:   pspUnitFullPlan(t, nil),
				Config: pspUnitFullConfig(t, nil),
			}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("%s plan modifier diags: %v", attrName, resp.Diagnostics)
			}
			if resp.RequiresReplace {
				return true
			}
		}
		return false
	}
	for _, tc := range []struct {
		attr string
		want bool
	}{
		{"edition", true},
		{"profile_type", true},
		{"content", false},
		{"content_wo_version", false},
		{"encoding", false},
	} {
		if got := requiresReplace(tc.attr); got != tc.want {
			t.Errorf("%s RequiresReplace (behavioral) = %v, want %v", tc.attr, got, tc.want)
		}
	}
}

// -----------------------------------------------------------------------------
// Validators
// -----------------------------------------------------------------------------

func pspUnitAttrValid(t *testing.T, attrName string, val types.String) bool {
	t.Helper()
	s := pspUnitSchema(t)
	a, ok := s.Attributes[attrName].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("%s attr type = %T", attrName, s.Attributes[attrName])
	}
	if len(a.Validators) == 0 {
		t.Fatalf("%s must carry validators", attrName)
	}
	resp := &schemavalidator.StringResponse{}
	for _, v := range a.Validators {
		v.ValidateString(context.Background(), schemavalidator.StringRequest{
			Path: path.Root(attrName), ConfigValue: val,
		}, resp)
	}
	return !resp.Diagnostics.HasError()
}

func TestPowershellProfileValidators_Edition(t *testing.T) {
	for _, okVal := range []string{"pwsh", "powershell"} {
		if !pspUnitAttrValid(t, "edition", types.StringValue(okVal)) {
			t.Errorf("edition %q must be valid", okVal)
		}
	}
	for _, bad := range []string{"", "PWSH", "Pwsh", "powershell7", "powershell51", "51", "pwsh7", " pwsh"} {
		if pspUnitAttrValid(t, "edition", types.StringValue(bad)) {
			t.Errorf("edition %q must be invalid (exact lowercase enum)", bad)
		}
	}
	for _, skip := range []types.String{types.StringNull(), types.StringUnknown()} {
		if !pspUnitAttrValid(t, "edition", skip) {
			t.Errorf("edition %v (null/unknown) must be skipped by validators", skip)
		}
	}
}

func TestPowershellProfileValidators_ProfileType(t *testing.T) {
	for _, okVal := range []string{
		"all_users_all_hosts", "all_users_current_host",
		"current_user_all_hosts", "current_user_current_host",
	} {
		if !pspUnitAttrValid(t, "profile_type", types.StringValue(okVal)) {
			t.Errorf("profile_type %q must be valid", okVal)
		}
	}
	for _, bad := range []string{
		"", "AllUsersAllHosts", "allusersallhosts", "all_users", "profile",
		"current_user_all_host", "ALL_USERS_ALL_HOSTS",
	} {
		if pspUnitAttrValid(t, "profile_type", types.StringValue(bad)) {
			t.Errorf("profile_type %q must be invalid", bad)
		}
	}
	for _, skip := range []types.String{types.StringNull(), types.StringUnknown()} {
		if !pspUnitAttrValid(t, "profile_type", skip) {
			t.Errorf("profile_type %v (null/unknown) must be skipped by validators", skip)
		}
	}
}

func TestPowershellProfileValidators_Encoding(t *testing.T) {
	for _, okVal := range fileEncodings {
		if !pspUnitAttrValid(t, "encoding", types.StringValue(okVal)) {
			t.Errorf("encoding %q must be valid", okVal)
		}
	}
	for _, bad := range []string{"", "utf-8", "UTF8", "utf8_bom", "ebcdic"} {
		if pspUnitAttrValid(t, "encoding", types.StringValue(bad)) {
			t.Errorf("encoding %q must be invalid", bad)
		}
	}
	if !pspUnitAttrValid(t, "encoding", types.StringNull()) {
		t.Error("null encoding must be skipped (default applies)")
	}
	if !pspUnitAttrValid(t, "encoding", types.StringUnknown()) {
		t.Error("unknown encoding must be skipped")
	}
}

// #761: content_wo_version is a free-form String token (unlike the
// validated Int64 *_wo_version counters elsewhere), so at minimum an
// empty token must be rejected — it would otherwise silently skip or
// mishandle the write-only content update. Any non-empty token
// ("1", "v1", ...) stays valid; null/unknown are skipped (the
// attribute is Optional and the AlsoRequires validator on content_wo
// already enforces presence where required). The description must
// keep documenting the exception and the planned Int64 alignment at
// the next major version.
func TestPowershellProfileValidators_ContentWOVersion(t *testing.T) {
	for _, okVal := range []string{"1", "2", "v1", "release-2027-01"} {
		if !pspUnitAttrValid(t, "content_wo_version", types.StringValue(okVal)) {
			t.Errorf("content_wo_version %q must be valid (free-form token, #761)", okVal)
		}
	}
	if pspUnitAttrValid(t, "content_wo_version", types.StringValue("")) {
		t.Error("empty content_wo_version must be invalid (LengthAtLeast(1), #761)")
	}
	for _, skip := range []types.String{types.StringNull(), types.StringUnknown()} {
		if !pspUnitAttrValid(t, "content_wo_version", skip) {
			t.Errorf("content_wo_version %v (null/unknown) must be skipped by validators", skip)
		}
	}
	s := pspUnitSchema(t)
	a, ok := s.Attributes["content_wo_version"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("content_wo_version attr type = %T", s.Attributes["content_wo_version"])
	}
	desc := a.GetDescription()
	if !strings.Contains(desc, "free-form string token") || !strings.Contains(desc, "`Int64`") || !strings.Contains(desc, "next major version") {
		t.Errorf("content_wo_version description must document the free-form exception vs Int64 counters and the planned alignment (#761), got: %q", desc)
	}
}

func TestPowershellProfileValidators_IDAndSHA256(t *testing.T) {
	for _, okVal := range []string{
		"pwsh:all_users_all_hosts", "pwsh:all_users_current_host",
		"pwsh:current_user_all_hosts", "pwsh:current_user_current_host",
		"powershell:all_users_all_hosts", "powershell:current_user_current_host",
	} {
		if !pspUnitAttrValid(t, "id", types.StringValue(okVal)) {
			t.Errorf("id %q must match the composite regex", okVal)
		}
	}
	for _, bad := range []string{
		"", "pwsh", "pwsh:", ":all_users_all_hosts", "pwsh:all_users_all_hosts:x",
		"PWSH:all_users_all_hosts", "pwsh7:all_users_all_hosts",
		"pwsh:AllUsersAllHosts", "pwsh:profile", "pwsh/all_users_all_hosts",
	} {
		if pspUnitAttrValid(t, "id", types.StringValue(bad)) {
			t.Errorf("id %q must not match the composite regex", bad)
		}
	}

	good := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if !pspUnitAttrValid(t, "content_sha256", types.StringValue(good)) {
		t.Error("lowercase 64-hex digest must be valid")
	}
	for _, bad := range []string{
		"", "abc", strings.ToUpper(good), good + "0", good[:63],
		"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
	} {
		if pspUnitAttrValid(t, "content_sha256", types.StringValue(bad)) {
			t.Errorf("content_sha256 %q must be invalid", bad)
		}
	}
	for _, skip := range []types.String{types.StringNull(), types.StringUnknown()} {
		if !pspUnitAttrValid(t, "content_sha256", skip) {
			t.Errorf("content_sha256 %v (null/unknown) must be skipped", skip)
		}
	}
}

// CV-1 (exactly one content source) and CV-3 (encoding conflicts) are
// resource-level validators; CV-2 is attribute-level on content_wo.
func TestPowershellProfileConfigValidators(t *testing.T) {
	r := &windowsPowershellProfileResource{}
	validators := r.ConfigValidators(context.Background())
	if len(validators) != 3 {
		t.Fatalf("got %d config validators, want 3 (ExactlyOneOf + 2 Conflicting)", len(validators))
	}

	validate := func(overrides map[string]tftypes.Value) diag.Diagnostics {
		cfg := pspUnitConfig(t, overrides)
		// The framework validators ASSIGN resp.Diagnostics (the server
		// appends per-validator results), so each validator needs a
		// fresh response whose diagnostics are then aggregated.
		var all diag.Diagnostics
		for _, v := range validators {
			resp := &resource.ValidateConfigResponse{}
			v.ValidateResource(context.Background(), resource.ValidateConfigRequest{Config: cfg}, resp)
			all.Append(resp.Diagnostics...)
		}
		return all
	}

	// Exactly one source: OK.
	if d := validate(map[string]tftypes.Value{"content": pspUnitStr("$x=1")}); d.HasError() {
		t.Errorf("content alone must validate: %v", d)
	}
	if d := validate(map[string]tftypes.Value{"content_base64": pspUnitStr("aGk=")}); d.HasError() {
		t.Errorf("content_base64 alone must validate: %v", d)
	}
	if d := validate(map[string]tftypes.Value{"content_wo": pspUnitStr("secret"), "content_wo_version": pspUnitStr("1")}); d.HasError() {
		t.Errorf("content_wo alone must validate (resource-level): %v", d)
	}
	if d := validate(map[string]tftypes.Value{"source": pspUnitStr(`C:\src\profile.ps1`)}); d.HasError() {
		t.Errorf("source alone must validate: %v", d)
	}

	// No source / two sources: CV-1 error.
	if d := validate(nil); !d.HasError() {
		t.Error("no content source must fail CV-1")
	}
	if d := validate(map[string]tftypes.Value{
		"content":        pspUnitStr("x"),
		"content_base64": pspUnitStr("eA=="),
	}); !d.HasError() {
		t.Error("two content sources must fail CV-1")
	}
	if d := validate(map[string]tftypes.Value{
		"content": pspUnitStr("x"),
		"source":  pspUnitStr(`C:\src\profile.ps1`),
	}); !d.HasError() {
		t.Error("content + source must fail CV-1")
	}

	// CV-3: encoding conflicts with content_base64 and source, but not
	// with text content.
	if d := validate(map[string]tftypes.Value{
		"content_base64": pspUnitStr("aGk="),
		"encoding":       pspUnitStr("utf8bom"),
	}); !d.HasError() {
		t.Error("encoding + content_base64 must fail CV-3")
	}
	if d := validate(map[string]tftypes.Value{
		"source":   pspUnitStr(`C:\src\profile.ps1`),
		"encoding": pspUnitStr("utf8"),
	}); !d.HasError() {
		t.Error("encoding + source must fail CV-3")
	}
	if d := validate(map[string]tftypes.Value{
		"content":  pspUnitStr("x"),
		"encoding": pspUnitStr("utf8bom"),
	}); d.HasError() {
		t.Errorf("encoding + content must validate: %v", d)
	}
}

// -----------------------------------------------------------------------------
// Configure
// -----------------------------------------------------------------------------

func TestPowershellProfileConfigure_NilProviderData(t *testing.T) {
	r := &windowsPowershellProfileResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData must be a no-op, got %v", resp.Diagnostics)
	}
	if r.client != nil {
		t.Error("nil ProviderData must leave client unset")
	}
}

func TestPowershellProfileConfigure_WrongType(t *testing.T) {
	r := &windowsPowershellProfileResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("wrong-type ProviderData must error")
	}
}

func TestPowershellProfileConfigure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: winclient.BoolPtr(true)})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	r := &windowsPowershellProfileResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if r.client == nil {
		t.Error("Configure must populate client")
	}
}

// -----------------------------------------------------------------------------
// Small helpers: value casts, composite id, identity, nullification
// -----------------------------------------------------------------------------

func TestPowershellProfileStringAndBoolHelpers(t *testing.T) {
	if got := powershellProfileStringValue(types.StringValue("x")); got != "x" {
		t.Errorf("string value = %q", got)
	}
	if got := powershellProfileStringValue(types.StringNull()); got != "" {
		t.Errorf("null string must degrade to empty, got %q", got)
	}
	if got := powershellProfileStringValue(types.StringUnknown()); got != "" {
		t.Errorf("unknown string must degrade to empty, got %q", got)
	}
	if !powershellProfileBoolValue(types.BoolValue(true)) {
		t.Error("true bool must pass through")
	}
	if powershellProfileBoolValue(types.BoolValue(false)) ||
		powershellProfileBoolValue(types.BoolNull()) ||
		powershellProfileBoolValue(types.BoolUnknown()) {
		t.Error("false/null/unknown bool must degrade to false")
	}
}

func TestPowershellProfileCompositeIDAndRegex(t *testing.T) {
	if got := powershellProfileCompositeID("pwsh", "all_users_all_hosts"); got != "pwsh:all_users_all_hosts" {
		t.Errorf("composite = %q", got)
	}
	for _, okVal := range []string{"pwsh:all_users_all_hosts", "powershell:current_user_current_host"} {
		if !powershellProfileIDRegex.MatchString(okVal) {
			t.Errorf("%q must match", okVal)
		}
	}
	for _, bad := range []string{"", "pwsh", "pwsh:", "pwsh:a:b", "PWSH:all_users_all_hosts"} {
		if powershellProfileIDRegex.MatchString(bad) {
			t.Errorf("%q must not match", bad)
		}
	}
}

func TestPowershellProfileIdentity(t *testing.T) {
	// Direct fields win.
	m := &windowsPowershellProfileModel{
		Edition:     types.StringValue("powershell"),
		ProfileType: types.StringValue("current_user_current_host"),
		ID:          types.StringValue("pwsh:all_users_all_hosts"),
	}
	if e, pt := powershellProfileIdentity(m); e != "powershell" || pt != "current_user_current_host" {
		t.Errorf("identity = %q/%q, want field values", e, pt)
	}
	// Fallback to parsing the composite ID (post-import shape).
	m2 := &windowsPowershellProfileModel{ID: types.StringValue("pwsh:all_users_current_host")}
	if e, pt := powershellProfileIdentity(m2); e != "pwsh" || pt != "all_users_current_host" {
		t.Errorf("identity fallback = %q/%q, want id parse", e, pt)
	}
	// Partial fallback: edition set, profile_type from id.
	m3 := &windowsPowershellProfileModel{
		Edition: types.StringValue("powershell"),
		ID:      types.StringValue("pwsh:all_users_all_hosts"),
	}
	if e, pt := powershellProfileIdentity(m3); e != "powershell" || pt != "all_users_all_hosts" {
		t.Errorf("partial fallback = %q/%q", e, pt)
	}
	// Unknown fields degrade like nulls.
	m4 := &windowsPowershellProfileModel{
		Edition:     types.StringUnknown(),
		ProfileType: types.StringUnknown(),
		ID:          types.StringValue("powershell:current_user_all_hosts"),
	}
	if e, pt := powershellProfileIdentity(m4); e != "powershell" || pt != "current_user_all_hosts" {
		t.Errorf("unknown fallback = %q/%q", e, pt)
	}
	// Nothing usable.
	m5 := &windowsPowershellProfileModel{}
	if e, pt := powershellProfileIdentity(m5); e != "" || pt != "" {
		t.Errorf("empty identity = %q/%q, want empty", e, pt)
	}
	m6 := &windowsPowershellProfileModel{ID: types.StringValue("nocolon")}
	if e, pt := powershellProfileIdentity(m6); e != "" || pt != "" {
		t.Errorf("malformed id identity = %q/%q, want empty", e, pt)
	}
}

func TestNullifyPowershellProfileWriteOnly(t *testing.T) {
	m := &windowsPowershellProfileModel{ContentWO: types.StringValue("secret")}
	nullifyPowershellProfileWriteOnly(m)
	if !m.ContentWO.IsNull() {
		t.Error("write-only value must never reach the state")
	}
}

func TestApplyPowershellProfileState(t *testing.T) {
	m := &windowsPowershellProfileModel{
		Edition:     types.StringValue("pwsh"),
		ProfileType: types.StringValue("all_users_all_hosts"),
		Content:     types.StringValue("keep-me"),
		Encoding:    types.StringValue("utf8bom"),
	}
	var diags diag.Diagnostics
	st := &winclient.PowershellProfileState{
		Path:          `C:\Program Files\PowerShell\7\profile.ps1`,
		ContentSHA256: strings.Repeat("b", 64),
		SizeBytes:     42,
		LastWriteTime: "2026-12-24T01:02:03Z",
		// Edition/ProfileType empty: identity must come from the model.
	}
	applyPowershellProfileState(m, st, &diags)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if m.ID.ValueString() != "pwsh:all_users_all_hosts" {
		t.Errorf("id = %q", m.ID.ValueString())
	}
	if m.Path.ValueString() != st.Path || m.ContentSHA256.ValueString() != st.ContentSHA256 ||
		m.SizeBytes.ValueInt64() != 42 || m.LastWriteTime.ValueString() != st.LastWriteTime {
		t.Errorf("computed not folded: %+v", m)
	}
	if m.Content.ValueString() != "keep-me" || m.Encoding.ValueString() != "utf8bom" {
		t.Errorf("config-echoed fields must be preserved: %+v", m)
	}

	// Observed identity wins when present.
	m2 := &windowsPowershellProfileModel{ID: types.StringValue("pwsh:all_users_all_hosts")}
	applyPowershellProfileState(m2, &winclient.PowershellProfileState{
		Edition: "powershell", ProfileType: "current_user_all_hosts", Path: `C:\x\profile.ps1`,
	}, &diags)
	if m2.ID.ValueString() != "powershell:current_user_all_hosts" || m2.Edition.ValueString() != "powershell" {
		t.Errorf("observed identity must win: %+v", m2)
	}
}

// -----------------------------------------------------------------------------
// addPowershellProfileDiag
// -----------------------------------------------------------------------------

func TestAddPowershellProfileDiag_Structured(t *testing.T) {
	var diags diag.Diagnostics
	pe := winclient.NewPowershellProfileError(
		winclient.PowershellProfileErrorAlreadyExists,
		"profile exists", errors.New("inner cause"),
		map[string]string{"profile_type": "all_users_all_hosts", "edition": "pwsh", "host": "win01"},
	)
	addPowershellProfileDiag(&diags, "Create", pe)
	if !diags.HasError() {
		t.Fatal("expected error diag")
	}
	d := diags[0]
	if !strings.Contains(d.Summary(), "Create windows_powershell_profile failed [already_exists]") {
		t.Errorf("summary = %q", d.Summary())
	}
	for _, want := range []string{"profile exists", "import the existing profile", "inner cause", "pwsh", "win01"} {
		if !strings.Contains(d.Detail(), want) {
			t.Errorf("detail missing %q: %s", want, d.Detail())
		}
	}
	detail := d.Detail()
	if strings.Index(detail, "edition=") > strings.Index(detail, "host=") ||
		strings.Index(detail, "host=") > strings.Index(detail, "profile_type=") {
		t.Errorf("context keys must be sorted: %s", detail)
	}
}

func TestAddPowershellProfileDiag_AllKindsAndPlain(t *testing.T) {
	kinds := []winclient.PowershellProfileErrorKind{
		winclient.PowershellProfileErrorNotFound,
		winclient.PowershellProfileErrorAlreadyExists,
		winclient.PowershellProfileErrorPermissionDenied,
		winclient.PowershellProfileErrorPathNotFound,
		winclient.PowershellProfileErrorInvalidInput,
		winclient.PowershellProfileErrorChecksumMismatch,
		winclient.PowershellProfileErrorEditionNotAvailable,
		winclient.PowershellProfileErrorPathResolutionFailed,
		winclient.PowershellProfileErrorTimeout,
		winclient.PowershellProfileErrorUnknown,
	}
	for _, kind := range kinds {
		var diags diag.Diagnostics
		addPowershellProfileDiag(&diags, "Update", winclient.NewPowershellProfileError(kind, "msg", nil, nil))
		if !diags.HasError() || !strings.Contains(diags[0].Summary(), string(kind)) {
			t.Errorf("kind %s must surface in the summary: %v", kind, diags)
		}
	}

	// Actionable hints per kind.
	hints := map[winclient.PowershellProfileErrorKind]string{
		winclient.PowershellProfileErrorAlreadyExists:        "set overwrite = true",
		winclient.PowershellProfileErrorPathNotFound:         "create_parents = true",
		winclient.PowershellProfileErrorPermissionDenied:     "elevated/local-admin",
		winclient.PowershellProfileErrorEditionNotAvailable:  "never guesses a path",
		winclient.PowershellProfileErrorPathResolutionFailed: "nothing was written",
		winclient.PowershellProfileErrorNotFound:             "does not exist on the target host",
		winclient.PowershellProfileErrorChecksumMismatch:     "retry the apply",
	}
	for kind, want := range hints {
		var diags diag.Diagnostics
		addPowershellProfileDiag(&diags, "Create", winclient.NewPowershellProfileError(kind, "msg", nil, nil))
		if !strings.Contains(diags[0].Detail(), want) {
			t.Errorf("kind %s detail missing hint %q: %s", kind, want, diags[0].Detail())
		}
	}

	var diags diag.Diagnostics
	addPowershellProfileDiag(&diags, "Delete", errors.New("plain boom"))
	if !diags.HasError() || !strings.Contains(diags[0].Summary(), "Delete windows_powershell_profile failed") ||
		!strings.Contains(diags[0].Detail(), "plain boom") {
		t.Errorf("plain error mapping wrong: %v", diags)
	}
	if strings.Contains(diags[0].Summary(), "[") {
		t.Errorf("plain error summary must not carry a kind bracket: %q", diags[0].Summary())
	}
}

// -----------------------------------------------------------------------------
// BOM helpers
// -----------------------------------------------------------------------------

func TestPowershellProfileBOMHelpers(t *testing.T) {
	if !hasUTF8BOM([]byte{0xEF, 0xBB, 0xBF, 'a'}) || hasUTF8BOM([]byte("ab")) || hasUTF8BOM(nil) {
		t.Error("hasUTF8BOM wrong")
	}
	if !hasUTF16LEBOM([]byte{0xFF, 0xFE, 'a'}) || hasUTF16LEBOM([]byte{0xEF, 0xBB}) || hasUTF16LEBOM(nil) {
		t.Error("hasUTF16LEBOM wrong")
	}
	// "ab" in UTF-16LE with BOM.
	raw := []byte{0xFF, 0xFE, 'a', 0, 'b', 0}
	text, ok := decodeUTF16LEBOM(raw)
	if !ok || text != "ab" {
		t.Errorf("decodeUTF16LEBOM = %q,%v, want ab,true", text, ok)
	}
	// Odd-length body cannot be UTF-16LE.
	if _, ok := decodeUTF16LEBOM([]byte{0xFF, 0xFE, 'a'}); ok {
		t.Error("odd UTF-16LE body must report ok=false")
	}
	// Unpaired surrogates (utf16.Decode would substitute U+FFFD) must be
	// rejected so the caller falls back to content_base64.
	unpaired := [][]byte{
		{0xFF, 0xFE, 0x00, 0xD8, 'a', 0},     // lone high surrogate
		{0xFF, 0xFE, 0x00, 0xDC, 'a', 0},     // lone low surrogate
		{0xFF, 0xFE, 'a', 0, 0x00, 0xD8},     // trailing high surrogate
		{0xFF, 0xFE, 0x00, 0xD8, 0x00, 0xD8}, // high followed by high
	}
	for i, raw := range unpaired {
		if _, ok := decodeUTF16LEBOM(raw); ok {
			t.Errorf("unpaired surrogate case %d must report ok=false: % x", i, raw)
		}
	}
	// UTF-32LE BOM prefix (FF FE 00 00) is not UTF-16LE and must be rejected.
	if _, ok := decodeUTF16LEBOM([]byte{0xFF, 0xFE, 0x00, 0x00, 'a', 0, 0, 0}); ok {
		t.Error("UTF-32LE BOM prefix must report ok=false")
	}
	if _, ok := decodeUTF16LEBOM([]byte{0xFF, 0xFE, 0x00, 0x00}); ok {
		t.Error("bare UTF-32LE BOM must report ok=false")
	}
	// A valid supplementary-plane character (proper surrogate pair) still
	// decodes: U+1F600 as units D83D DE00.
	emojiRaw := []byte{0xFF, 0xFE, 0x3D, 0xD8, 0x00, 0xDE}
	if text, ok := decodeUTF16LEBOM(emojiRaw); !ok || text != "\U0001F600" {
		t.Errorf("valid surrogate pair = %q,%v, want U+1F600,true", text, ok)
	}
}

// -----------------------------------------------------------------------------
// Content resolution (plan-time and apply-time)
// -----------------------------------------------------------------------------

func TestPlanPowershellProfileSHA256(t *testing.T) {
	// content + encoding.
	m := &windowsPowershellProfileModel{
		Content:  types.StringValue("hello"),
		Encoding: types.StringValue(fileEncodingUTF8BOM),
	}
	var diags diag.Diagnostics
	sha, ok := planPowershellProfileSHA256(m, &diags)
	if !ok || sha != pspUnitSHAFor("hello") || diags.HasError() {
		t.Errorf("content sha = %q,%v diags=%v", sha, ok, diags)
	}

	// content_base64 bytes verbatim.
	m2 := &windowsPowershellProfileModel{
		ContentBase64: types.StringValue(pspUnitB64For([]byte{0, 1, 2, 0xFF})),
	}
	diags = nil
	sha, ok = planPowershellProfileSHA256(m2, &diags)
	if !ok || sha != sha256Hex([]byte{0, 1, 2, 0xFF}) {
		t.Errorf("content_base64 sha = %q,%v", sha, ok)
	}

	// source file bytes verbatim.
	srcPath := filepath.Join(t.TempDir(), "profile.ps1")
	if err := os.WriteFile(srcPath, []byte("from-source"), 0o600); err != nil {
		t.Fatalf("write source fixture: %v", err)
	}
	m3 := &windowsPowershellProfileModel{Source: types.StringValue(srcPath)}
	diags = nil
	sha, ok = planPowershellProfileSHA256(m3, &diags)
	if !ok || sha != sha256Hex([]byte("from-source")) {
		t.Errorf("source sha = %q,%v diags=%v", sha, ok, diags)
	}

	// Unknown content defers silently.
	m4 := &windowsPowershellProfileModel{Content: types.StringUnknown(), Encoding: types.StringValue(fileEncodingUTF8)}
	diags = nil
	if sha, ok := planPowershellProfileSHA256(m4, &diags); ok || sha != "" || diags.HasError() {
		t.Errorf("unknown content = %q,%v diags=%v, want deferral", sha, ok, diags)
	}
	// Unknown encoding with known content also defers.
	m5 := &windowsPowershellProfileModel{Content: types.StringValue("x"), Encoding: types.StringUnknown()}
	diags = nil
	if _, ok := planPowershellProfileSHA256(m5, &diags); ok || diags.HasError() {
		t.Errorf("unknown encoding must defer without diags, ok=%v diags=%v", ok, diags)
	}
	// No source at all (write-only shape at plan time): deferral.
	m6 := &windowsPowershellProfileModel{ContentWO: types.StringNull()}
	diags = nil
	if _, ok := planPowershellProfileSHA256(m6, &diags); ok || diags.HasError() {
		t.Errorf("absent content must defer without diags, ok=%v diags=%v", ok, diags)
	}

	// Invalid base64 -> attribute error.
	m7 := &windowsPowershellProfileModel{ContentBase64: types.StringValue("!!!")}
	diags = nil
	if _, ok := planPowershellProfileSHA256(m7, &diags); ok || !diags.HasError() {
		t.Errorf("bad base64 must error, ok=%v diags=%v", ok, diags)
	}
	// Non-ASCII with ascii encoding -> attribute error.
	m8 := &windowsPowershellProfileModel{
		Content:  types.StringValue("caf\u00e9"),
		Encoding: types.StringValue(fileEncodingASCII),
	}
	diags = nil
	if _, ok := planPowershellProfileSHA256(m8, &diags); ok || !diags.HasError() {
		t.Errorf("ascii encoding of non-ASCII must error, ok=%v diags=%v", ok, diags)
	}
	// Missing source file -> attribute error.
	m9 := &windowsPowershellProfileModel{Source: types.StringValue(filepath.Join(t.TempDir(), "missing.ps1"))}
	diags = nil
	if _, ok := planPowershellProfileSHA256(m9, &diags); ok || !diags.HasError() {
		t.Errorf("missing source must error, ok=%v diags=%v", ok, diags)
	}
}

func TestResolvePowershellProfileApplyBytes(t *testing.T) {
	// Write-only content is read from config and encoded with plan encoding.
	plan := &windowsPowershellProfileModel{Encoding: types.StringValue(fileEncodingUTF8)}
	cfg := &windowsPowershellProfileModel{ContentWO: types.StringValue("secret")}
	var diags diag.Diagnostics
	b, ok := resolvePowershellProfileApplyBytes(plan, cfg, &diags)
	if !ok || string(b) != "secret" || diags.HasError() {
		t.Errorf("WO bytes = %q,%v diags=%v", b, ok, diags)
	}
	// WO encoding failure surfaces on content_wo.
	planBad := &windowsPowershellProfileModel{Encoding: types.StringValue(fileEncodingASCII)}
	cfgBad := &windowsPowershellProfileModel{ContentWO: types.StringValue("caf\u00e9")}
	diags = nil
	if _, ok := resolvePowershellProfileApplyBytes(planBad, cfgBad, &diags); ok || !diags.HasError() {
		t.Errorf("WO ascii failure must error, ok=%v diags=%v", ok, diags)
	}
	// No WO in config: inline resolution from the plan.
	planInline := &windowsPowershellProfileModel{
		Content:  types.StringValue("inline"),
		Encoding: types.StringValue(fileEncodingUTF8),
	}
	diags = nil
	b, ok = resolvePowershellProfileApplyBytes(planInline, &windowsPowershellProfileModel{}, &diags)
	if !ok || string(b) != "inline" {
		t.Errorf("inline bytes = %q,%v diags=%v", b, ok, diags)
	}
}

func TestPowershellProfileUpdateIsNoop(t *testing.T) {
	sha := strings.Repeat("a", 64)
	plan := windowsPowershellProfileModel{ContentSHA256: types.StringValue(sha)}
	state := windowsPowershellProfileModel{ContentSHA256: types.StringValue(sha)}
	if !powershellProfileUpdateIsNoop(plan, state) {
		t.Error("equal known digests must be a no-op")
	}
	state.ContentSHA256 = types.StringValue(strings.Repeat("b", 64))
	if powershellProfileUpdateIsNoop(plan, state) {
		t.Error("differing digests must not be a no-op")
	}
	plan.ContentSHA256 = types.StringUnknown()
	state.ContentSHA256 = types.StringValue(sha)
	if powershellProfileUpdateIsNoop(plan, state) {
		t.Error("unknown plan digest must never be a no-op (fail-closed)")
	}
	plan.ContentSHA256 = types.StringValue(sha)
	state.ContentSHA256 = types.StringNull()
	if powershellProfileUpdateIsNoop(plan, state) {
		t.Error("null state digest must never be a no-op")
	}
}

func TestWarnLargePowershellProfileContent(t *testing.T) {
	var diags diag.Diagnostics
	warnLargePowershellProfileContent(10, &diags)
	if diags.HasError() || len(diags) != 0 {
		t.Errorf("small content must not warn: %v", diags)
	}
	warnLargePowershellProfileContent(winclient.FileWarnContentBytes+1, &diags)
	found := false
	for _, d := range diags {
		if strings.Contains(d.Summary(), "Large profile content") {
			found = true
		}
	}
	if !found {
		t.Errorf("oversized content must warn, got %v", diags)
	}
}

// -----------------------------------------------------------------------------
// ModifyPlan
// -----------------------------------------------------------------------------

func pspUnitRunModifyPlan(t *testing.T, planRaw, stateRaw, configRaw tftypes.Value) (windowsPowershellProfileModel, diag.Diagnostics) {
	t.Helper()
	schema := pspUnitSchema(t)
	ctx := context.Background()
	resp := &resource.ModifyPlanResponse{
		Plan: tfsdk.Plan{Schema: schema, Raw: planRaw.Copy()},
	}
	r := &windowsPowershellProfileResource{}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:   tfsdk.Plan{Schema: schema, Raw: planRaw.Copy()},
		State:  tfsdk.State{Schema: schema, Raw: stateRaw.Copy()},
		Config: tfsdk.Config{Schema: schema, Raw: configRaw.Copy()},
	}, resp)
	if resp.Diagnostics.HasError() {
		return windowsPowershellProfileModel{}, resp.Diagnostics
	}
	if planRaw.IsNull() {
		// Destroy plan: ModifyPlan is a no-op and there is no model to read.
		return windowsPowershellProfileModel{}, resp.Diagnostics
	}
	var m windowsPowershellProfileModel
	if d := resp.Plan.Get(ctx, &m); d.HasError() {
		t.Fatalf("plan Get: %v", d)
	}
	return m, resp.Diagnostics
}

func TestPowershellProfileModifyPlan_ContentDigestAndDrift(t *testing.T) {
	nullState := tftypes.NewValue(pspUnitObjType(t), nil)
	cfgNull := pspUnitObj(t, nil)

	// Create (null state): desired digest lands in the plan.
	plan := pspUnitFullObj(t, map[string]tftypes.Value{
		"id":              pspUnitUnknownStr(),
		"content_sha256":  pspUnitUnknownStr(),
		"size_bytes":      pspUnitUnknownInt64(),
		"last_write_time": pspUnitUnknownStr(),
	})
	got, d := pspUnitRunModifyPlan(t, plan, nullState, cfgNull)
	if d.HasError() {
		t.Fatalf("create ModifyPlan diags: %v", d)
	}
	if got.ContentSHA256.ValueString() != pspUnitSHAFor("hello") {
		t.Errorf("planned sha = %q, want desired digest", got.ContentSHA256.ValueString())
	}
	if !got.SizeBytes.IsUnknown() {
		t.Errorf("create plan size must stay unknown (untouched), got %v", got.SizeBytes)
	}

	// Steady state: digest matches state, size/lwt stay known.
	steadyPlan := pspUnitFullObj(t, map[string]tftypes.Value{
		"content_sha256": pspUnitUnknownStr(),
	})
	state := pspUnitFullObj(t, nil)
	got, d = pspUnitRunModifyPlan(t, steadyPlan, state, cfgNull)
	if d.HasError() {
		t.Fatalf("steady ModifyPlan diags: %v", d)
	}
	if got.ContentSHA256.ValueString() != pspUnitSHAFor("hello") ||
		got.SizeBytes.IsUnknown() || got.LastWriteTime.IsUnknown() {
		t.Errorf("steady second plan must be clean: sha=%v size=%v lwt=%v", got.ContentSHA256, got.SizeBytes, got.LastWriteTime)
	}

	// Drift: desired content changed vs state digest → size/lwt unknown.
	driftPlan := pspUnitFullObj(t, map[string]tftypes.Value{
		"content":        pspUnitStr("changed"),
		"content_sha256": pspUnitUnknownStr(),
	})
	got, d = pspUnitRunModifyPlan(t, driftPlan, state, cfgNull)
	if d.HasError() {
		t.Fatalf("drift ModifyPlan diags: %v", d)
	}
	if got.ContentSHA256.ValueString() != pspUnitSHAFor("changed") {
		t.Errorf("drift planned sha = %q", got.ContentSHA256.ValueString())
	}
	if !got.SizeBytes.IsUnknown() || !got.LastWriteTime.IsUnknown() {
		t.Errorf("drift must mark size/lwt unknown: size=%v lwt=%v", got.SizeBytes, got.LastWriteTime)
	}
}

func TestPowershellProfileModifyPlan_UnknownContentDefers(t *testing.T) {
	// Content interpolating a computed value (unknown at first plan):
	// observed attributes go unknown, no diagnostic.
	plan := pspUnitFullObj(t, map[string]tftypes.Value{
		"content":         pspUnitUnknownStr(),
		"content_sha256":  pspUnitUnknownStr(),
		"size_bytes":      pspUnitInt64(8),
		"last_write_time": pspUnitStr("2026-12-24T00:00:00Z"),
	})
	state := pspUnitFullObj(t, nil)
	cfg := pspUnitObj(t, map[string]tftypes.Value{"content": pspUnitUnknownStr()})
	got, d := pspUnitRunModifyPlan(t, plan, state, cfg)
	if d.HasError() {
		t.Fatalf("unknown-content ModifyPlan diags: %v", d)
	}
	if !got.ContentSHA256.IsUnknown() || !got.SizeBytes.IsUnknown() || !got.LastWriteTime.IsUnknown() {
		t.Errorf("unknown content must mark observed attrs unknown: %+v", got)
	}
}

func TestPowershellProfileModifyPlan_SourceAndBase64(t *testing.T) {
	nullState := tftypes.NewValue(pspUnitObjType(t), nil)
	cfgNull := pspUnitObj(t, nil)

	// content_base64 desired digest.
	b64Plan := pspUnitObj(t, map[string]tftypes.Value{
		"edition":        pspUnitStr("pwsh"),
		"profile_type":   pspUnitStr("all_users_all_hosts"),
		"content_base64": pspUnitStr(pspUnitB64For([]byte("rawbytes"))),
		"content_sha256": pspUnitUnknownStr(),
		"timeouts":       pspUnitTimeoutsNull(t),
	})
	got, d := pspUnitRunModifyPlan(t, b64Plan, nullState, cfgNull)
	if d.HasError() {
		t.Fatalf("base64 ModifyPlan diags: %v", d)
	}
	if got.ContentSHA256.ValueString() != sha256Hex([]byte("rawbytes")) {
		t.Errorf("base64 planned sha = %q", got.ContentSHA256.ValueString())
	}

	// source: editing the local file changes the planned digest (drift
	// against the state digest marks size/lwt unknown).
	srcPath := filepath.Join(t.TempDir(), "profile.ps1")
	if err := os.WriteFile(srcPath, []byte("edited-source"), 0o600); err != nil {
		t.Fatalf("write source fixture: %v", err)
	}
	srcPlan := pspUnitObj(t, map[string]tftypes.Value{
		"edition":         pspUnitStr("pwsh"),
		"profile_type":    pspUnitStr("all_users_all_hosts"),
		"source":          pspUnitStr(srcPath),
		"content_sha256":  pspUnitUnknownStr(),
		"size_bytes":      pspUnitInt64(8),
		"last_write_time": pspUnitStr("2026-12-24T00:00:00Z"),
		"timeouts":        pspUnitTimeoutsNull(t),
	})
	state := pspUnitFullObj(t, nil) // sha of "hello" utf8bom
	got, d = pspUnitRunModifyPlan(t, srcPlan, state, cfgNull)
	if d.HasError() {
		t.Fatalf("source ModifyPlan diags: %v", d)
	}
	if got.ContentSHA256.ValueString() != sha256Hex([]byte("edited-source")) {
		t.Errorf("source planned sha = %q", got.ContentSHA256.ValueString())
	}
	if !got.SizeBytes.IsUnknown() || !got.LastWriteTime.IsUnknown() {
		t.Errorf("source drift must mark size/lwt unknown: size=%v lwt=%v", got.SizeBytes, got.LastWriteTime)
	}

	// Invalid base64 surfaces as a plan diagnostic.
	badPlan := pspUnitObj(t, map[string]tftypes.Value{
		"edition":        pspUnitStr("pwsh"),
		"profile_type":   pspUnitStr("all_users_all_hosts"),
		"content_base64": pspUnitStr("!!!"),
		"content_sha256": pspUnitUnknownStr(),
		"timeouts":       pspUnitTimeoutsNull(t),
	})
	if _, d := pspUnitRunModifyPlan(t, badPlan, nullState, cfgNull); !d.HasError() {
		t.Error("invalid content_base64 must error at plan time")
	}
}

func TestPowershellProfileModifyPlan_WriteOnlyVersionToken(t *testing.T) {
	sha := pspUnitSHAFor("hello")
	state := pspUnitFullObj(t, map[string]tftypes.Value{
		"content":            pspUnitNullStr(),
		"content_wo_version": pspUnitStr("1"),
		"content_sha256":     pspUnitStr(sha),
	})

	// Unchanged version: observed state carries over untouched.
	plan := pspUnitObj(t, map[string]tftypes.Value{
		"edition":            pspUnitStr("pwsh"),
		"profile_type":       pspUnitStr("all_users_all_hosts"),
		"content_wo_version": pspUnitStr("1"),
		"encoding":           pspUnitStr(fileEncodingUTF8BOM),
		"content_sha256":     pspUnitUnknownStr(),
		"size_bytes":         pspUnitInt64(8),
		"last_write_time":    pspUnitStr("2026-12-24T00:00:00Z"),
		"timeouts":           pspUnitTimeoutsNull(t),
	})
	cfg := pspUnitObj(t, map[string]tftypes.Value{
		"edition":            pspUnitStr("pwsh"),
		"profile_type":       pspUnitStr("all_users_all_hosts"),
		"content_wo":         pspUnitStr("hello"),
		"content_wo_version": pspUnitStr("1"),
		"timeouts":           pspUnitTimeoutsNull(t),
	})
	got, d := pspUnitRunModifyPlan(t, plan, state, cfg)
	if d.HasError() {
		t.Fatalf("WO unchanged ModifyPlan diags: %v", d)
	}
	if got.ContentSHA256.ValueString() != sha {
		t.Errorf("unchanged WO version must carry the state digest, got %q", got.ContentSHA256.ValueString())
	}
	if got.SizeBytes.IsUnknown() || got.LastWriteTime.IsUnknown() {
		t.Errorf("unchanged WO version must leave size/lwt known: size=%v lwt=%v", got.SizeBytes, got.LastWriteTime)
	}

	// Bumped version: observed attributes go unknown.
	planBumped := pspUnitObj(t, map[string]tftypes.Value{
		"edition":            pspUnitStr("pwsh"),
		"profile_type":       pspUnitStr("all_users_all_hosts"),
		"content_wo_version": pspUnitStr("2"),
		"encoding":           pspUnitStr(fileEncodingUTF8BOM),
		"content_sha256":     pspUnitUnknownStr(),
		"size_bytes":         pspUnitInt64(8),
		"last_write_time":    pspUnitStr("2026-12-24T00:00:00Z"),
		"timeouts":           pspUnitTimeoutsNull(t),
	})
	cfgBumped := pspUnitObj(t, map[string]tftypes.Value{
		"edition":            pspUnitStr("pwsh"),
		"profile_type":       pspUnitStr("all_users_all_hosts"),
		"content_wo":         pspUnitStr("hello v2"),
		"content_wo_version": pspUnitStr("2"),
		"timeouts":           pspUnitTimeoutsNull(t),
	})
	got, d = pspUnitRunModifyPlan(t, planBumped, state, cfgBumped)
	if d.HasError() {
		t.Fatalf("WO bumped ModifyPlan diags: %v", d)
	}
	if !got.ContentSHA256.IsUnknown() || !got.SizeBytes.IsUnknown() || !got.LastWriteTime.IsUnknown() {
		t.Errorf("bumped WO version must mark observed attrs unknown: %+v", got)
	}

	// Create with WO (null state): early return, plan untouched.
	nullState := tftypes.NewValue(pspUnitObjType(t), nil)
	got, d = pspUnitRunModifyPlan(t, plan, nullState, cfg)
	if d.HasError() {
		t.Fatalf("WO create ModifyPlan diags: %v", d)
	}
	if !got.ContentSHA256.IsUnknown() {
		t.Errorf("WO create plan sha must stay as planned (unknown), got %v", got.ContentSHA256)
	}
	if got.SizeBytes.IsUnknown() {
		t.Error("WO create must leave the plan untouched")
	}
}

func TestPowershellProfileModifyPlan_WriteOnlySwitchToContentRetainedToken(t *testing.T) {
	// (a) WO -> content switch with the version token retained: the token
	// alone must not trigger the WO carry-over. The inline content digest
	// is planned instead, so the new content actually reaches the host.
	state := pspUnitFullObj(t, map[string]tftypes.Value{
		"content":            pspUnitNullStr(),
		"content_wo_version": pspUnitStr("1"),
		"encoding":           pspUnitStr(fileEncodingUTF8BOM),
		"content_sha256":     pspUnitStr(pspUnitSHAFor("hello")),
	})
	plan := pspUnitObj(t, map[string]tftypes.Value{
		"edition":            pspUnitStr("pwsh"),
		"profile_type":       pspUnitStr("all_users_all_hosts"),
		"content":            pspUnitStr("from content"),
		"content_wo_version": pspUnitStr("1"), // retained token
		"encoding":           pspUnitStr(fileEncodingUTF8BOM),
		"content_sha256":     pspUnitUnknownStr(),
		"size_bytes":         pspUnitInt64(8),
		"last_write_time":    pspUnitStr("2026-12-24T00:00:00Z"),
		"timeouts":           pspUnitTimeoutsNull(t),
	})
	cfg := pspUnitObj(t, map[string]tftypes.Value{
		"edition":      pspUnitStr("pwsh"),
		"profile_type": pspUnitStr("all_users_all_hosts"),
		"content":      pspUnitStr("from content"),
		// content_wo absent (null); the token is deliberately left behind.
		"content_wo_version": pspUnitStr("1"),
		"encoding":           pspUnitStr(fileEncodingUTF8BOM),
		"timeouts":           pspUnitTimeoutsNull(t),
	})
	got, d := pspUnitRunModifyPlan(t, plan, state, cfg)
	if d.HasError() {
		t.Fatalf("WO->content ModifyPlan diags: %v", d)
	}
	if got.ContentSHA256.ValueString() != pspUnitSHAFor("from content") {
		t.Errorf("WO->content switch must plan the inline digest, not carry the state digest: got %q", got.ContentSHA256.ValueString())
	}
	if !got.SizeBytes.IsUnknown() || !got.LastWriteTime.IsUnknown() {
		t.Errorf("WO->content switch with a differing digest must mark size/lwt unknown: size=%v lwt=%v", got.SizeBytes, got.LastWriteTime)
	}
}

func TestPowershellProfileModifyPlan_WriteOnlyEncodingOnlyChange(t *testing.T) {
	// (b) Encoding-only change with the WO source and token retained: the
	// state digest must not carry over, otherwise Update would no-op on a
	// matching digest and the file would silently keep its old encoding.
	state := pspUnitFullObj(t, map[string]tftypes.Value{
		"content":            pspUnitNullStr(),
		"content_wo_version": pspUnitStr("1"),
		"encoding":           pspUnitStr(fileEncodingUTF8BOM),
		"content_sha256":     pspUnitStr(pspUnitSHAFor("hello")),
	})
	plan := pspUnitObj(t, map[string]tftypes.Value{
		"edition":            pspUnitStr("pwsh"),
		"profile_type":       pspUnitStr("all_users_all_hosts"),
		"content_wo_version": pspUnitStr("1"),
		"encoding":           pspUnitStr(fileEncodingUTF8), // changed only
		"content_sha256":     pspUnitUnknownStr(),
		"size_bytes":         pspUnitInt64(8),
		"last_write_time":    pspUnitStr("2026-12-24T00:00:00Z"),
		"timeouts":           pspUnitTimeoutsNull(t),
	})
	cfg := pspUnitObj(t, map[string]tftypes.Value{
		"edition":            pspUnitStr("pwsh"),
		"profile_type":       pspUnitStr("all_users_all_hosts"),
		"content_wo":         pspUnitStr("hello"),
		"content_wo_version": pspUnitStr("1"),
		"encoding":           pspUnitStr(fileEncodingUTF8),
		"timeouts":           pspUnitTimeoutsNull(t),
	})
	got, d := pspUnitRunModifyPlan(t, plan, state, cfg)
	if d.HasError() {
		t.Fatalf("WO encoding-only ModifyPlan diags: %v", d)
	}
	if !got.ContentSHA256.IsUnknown() || !got.SizeBytes.IsUnknown() || !got.LastWriteTime.IsUnknown() {
		t.Errorf("encoding-only WO change must mark observed attrs unknown, not carry the state digest: sha=%v size=%v lwt=%v", got.ContentSHA256, got.SizeBytes, got.LastWriteTime)
	}
}

func TestPowershellProfileModifyPlan_NullPlanIsDestroyNoop(t *testing.T) {
	nullRaw := tftypes.NewValue(pspUnitObjType(t), nil)
	cfg := pspUnitObj(t, nil)
	if _, d := pspUnitRunModifyPlan(t, nullRaw, pspUnitFullObj(t, nil), cfg); d.HasError() {
		t.Errorf("destroy plan must be a no-op, got %v", d)
	}
}

// -----------------------------------------------------------------------------
// Create
// -----------------------------------------------------------------------------

func TestPowershellProfileCreate_HappyContent(t *testing.T) {
	fake := &fakePowershellProfileClient{createOut: pspUnitOKState()}
	r := &windowsPowershellProfileResource{client: fake}
	overrides := map[string]tftypes.Value{
		"overwrite":      pspUnitBool(false),
		"create_parents": pspUnitBool(true),
	}
	plan := pspUnitFullPlan(t, overrides)
	cfg := pspUnitFullConfig(t, overrides)
	resp := &resource.CreateResponse{State: pspUnitState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan, Config: cfg}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.createCalls != 1 {
		t.Fatalf("Create calls = %d, want 1", fake.createCalls)
	}
	in := fake.lastCreateInput
	wantBytes, _ := encodeFileContent("hello", fileEncodingUTF8BOM)
	if in.Edition != "pwsh" || in.ProfileType != "all_users_all_hosts" {
		t.Errorf("identity not propagated: %+v", in)
	}
	if in.ContentBase64 != pspUnitB64For(wantBytes) {
		t.Errorf("content not encoded/propagated: %q", in.ContentBase64)
	}
	if in.Overwrite || !in.CreateParents {
		t.Errorf("overwrite=false must propagate on Create: %+v", in)
	}
	m := pspUnitModel(t, resp.State)
	if m.ID.ValueString() != "pwsh:all_users_all_hosts" || m.Path.ValueString() != `C:\Program Files\PowerShell\7\profile.ps1` {
		t.Errorf("state identity/path wrong: %+v", m)
	}
	if m.ContentSHA256.ValueString() != pspUnitSHAFor("hello") || m.SizeBytes.ValueInt64() != 8 {
		t.Errorf("computed not populated: %+v", m)
	}
	if m.Content.ValueString() != "hello" || !m.ContentWO.IsNull() {
		t.Errorf("config echo / WO nullification wrong: %+v", m)
	}
}

func TestPowershellProfileCreate_ContentBase64SourceAndWriteOnly(t *testing.T) {
	// content_base64: verbatim bytes, encoding does not apply (null here).
	t.Run("content_base64 verbatim", func(t *testing.T) {
		fake := &fakePowershellProfileClient{createOut: pspUnitOKState()}
		r := &windowsPowershellProfileResource{client: fake}
		overrides := map[string]tftypes.Value{
			"content":        pspUnitNullStr(),
			"content_base64": pspUnitStr(pspUnitB64For([]byte{0xEF, 0x00, 0xFF})),
			"encoding":       pspUnitNullStr(),
		}
		resp := &resource.CreateResponse{State: pspUnitState(t, nil)}
		r.Create(context.Background(), resource.CreateRequest{
			Plan:   pspUnitFullPlan(t, overrides),
			Config: pspUnitFullConfig(t, overrides),
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
		}
		raw, err := base64.StdEncoding.DecodeString(fake.lastCreateInput.ContentBase64)
		if err != nil || string(raw) != string([]byte{0xEF, 0x00, 0xFF}) {
			t.Errorf("base64 payload not verbatim: %q %v", raw, err)
		}
	})

	// source: local file bytes verbatim.
	t.Run("source verbatim", func(t *testing.T) {
		srcPath := filepath.Join(t.TempDir(), "profile.ps1")
		payload := []byte("# from source\r\n$x=1\r\n")
		if err := os.WriteFile(srcPath, payload, 0o600); err != nil {
			t.Fatalf("write source fixture: %v", err)
		}
		fake := &fakePowershellProfileClient{createOut: pspUnitOKState()}
		r := &windowsPowershellProfileResource{client: fake}
		overrides := map[string]tftypes.Value{
			"content":  pspUnitNullStr(),
			"source":   pspUnitStr(srcPath),
			"encoding": pspUnitNullStr(),
		}
		resp := &resource.CreateResponse{State: pspUnitState(t, nil)}
		r.Create(context.Background(), resource.CreateRequest{
			Plan:   pspUnitFullPlan(t, overrides),
			Config: pspUnitFullConfig(t, overrides),
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
		}
		if fake.lastCreateInput.ContentBase64 != pspUnitB64For(payload) {
			t.Errorf("source payload mismatch: %q", fake.lastCreateInput.ContentBase64)
		}
	})

	// content_wo: read from config at apply time, never persisted.
	t.Run("content_wo from config", func(t *testing.T) {
		fake := &fakePowershellProfileClient{createOut: pspUnitOKState()}
		r := &windowsPowershellProfileResource{client: fake}
		planOverrides := map[string]tftypes.Value{
			"content":            pspUnitNullStr(),
			"content_wo_version": pspUnitStr("7"),
			"encoding":           pspUnitStr(fileEncodingUTF8),
		}
		cfgOverrides := map[string]tftypes.Value{
			"content":            pspUnitNullStr(),
			"content_wo":         pspUnitStr("s3cr3t-profile"),
			"content_wo_version": pspUnitStr("7"),
			"encoding":           pspUnitStr(fileEncodingUTF8),
		}
		resp := &resource.CreateResponse{State: pspUnitState(t, nil)}
		r.Create(context.Background(), resource.CreateRequest{
			Plan:   pspUnitFullPlan(t, planOverrides),
			Config: pspUnitFullConfig(t, cfgOverrides),
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
		}
		if fake.lastCreateInput.ContentBase64 != pspUnitB64For([]byte("s3cr3t-profile")) {
			t.Errorf("WO payload mismatch: %q", fake.lastCreateInput.ContentBase64)
		}
		m := pspUnitModel(t, resp.State)
		if !m.ContentWO.IsNull() {
			t.Errorf("content_wo must be nullified in state, got %v", m.ContentWO)
		}
		if m.ContentWOVersion.ValueString() != "7" {
			t.Errorf("version token must persist, got %q", m.ContentWOVersion.ValueString())
		}
	})
}

func TestPowershellProfileCreate_ErrorKinds(t *testing.T) {
	for _, tc := range []struct {
		kind    winclient.PowershellProfileErrorKind
		hintSub string
	}{
		{winclient.PowershellProfileErrorAlreadyExists, "import the existing profile"},
		{winclient.PowershellProfileErrorPermissionDenied, ""},
		{winclient.PowershellProfileErrorEditionNotAvailable, "never guesses a path"},
		{winclient.PowershellProfileErrorPathResolutionFailed, "nothing was written"},
		{winclient.PowershellProfileErrorChecksumMismatch, ""},
		{winclient.PowershellProfileErrorTimeout, ""},
	} {
		t.Run(string(tc.kind), func(t *testing.T) {
			fake := &fakePowershellProfileClient{
				createErr: winclient.NewPowershellProfileError(tc.kind, "remote failure", nil,
					map[string]string{"edition": "pwsh"}),
			}
			r := &windowsPowershellProfileResource{client: fake}
			plan := pspUnitFullPlan(t, nil)
			resp := &resource.CreateResponse{State: pspUnitState(t, nil)}
			r.Create(context.Background(), resource.CreateRequest{Plan: plan, Config: pspUnitFullConfig(t, nil)}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatal("expected error diag")
			}
			joined := pspUnitJoinedDiags(resp.Diagnostics)
			if !strings.Contains(joined, string(tc.kind)) {
				t.Errorf("expected kind %s in diag:\n%s", tc.kind, joined)
			}
			if tc.hintSub != "" && !strings.Contains(joined, tc.hintSub) {
				t.Errorf("expected hint %q in diag:\n%s", tc.hintSub, joined)
			}
		})
	}

	// Plain (unstructured) client error -> generic summary, no kind bracket.
	fake := &fakePowershellProfileClient{createErr: errors.New("socket exploded")}
	r := &windowsPowershellProfileResource{client: fake}
	resp := &resource.CreateResponse{State: pspUnitState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: pspUnitFullPlan(t, nil), Config: pspUnitFullConfig(t, nil)}, resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(pspUnitJoinedDiags(resp.Diagnostics), "socket exploded") {
		t.Errorf("plain error mapping wrong: %v", resp.Diagnostics)
	}
}

func TestPowershellProfileCreate_NilClientAndLargeWarningAndDeadline(t *testing.T) {
	// Nil client.
	r := &windowsPowershellProfileResource{}
	resp := &resource.CreateResponse{State: pspUnitState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: pspUnitFullPlan(t, nil), Config: pspUnitFullConfig(t, nil)}, resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(pspUnitJoinedDiags(resp.Diagnostics), "not configured") {
		t.Errorf("nil client must error as not configured: %v", resp.Diagnostics)
	}

	// Large content warns (>1 MiB) but still succeeds.
	t.Run("large content warning", func(t *testing.T) {
		fake := &fakePowershellProfileClient{createOut: pspUnitOKState()}
		r := &windowsPowershellProfileResource{client: fake}
		big := strings.Repeat("a", int(winclient.FileWarnContentBytes+1))
		overrides := map[string]tftypes.Value{
			"content":  pspUnitStr(big),
			"encoding": pspUnitStr(fileEncodingUTF8),
		}
		resp := &resource.CreateResponse{State: pspUnitState(t, nil)}
		r.Create(context.Background(), resource.CreateRequest{
			Plan:   pspUnitFullPlan(t, overrides),
			Config: pspUnitFullConfig(t, overrides),
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
		}
		found := false
		for _, d := range resp.Diagnostics.Warnings() {
			if strings.Contains(d.Summary(), "Large profile content") {
				found = true
			}
		}
		if !found {
			t.Errorf("expected large-content warning, got %v", resp.Diagnostics)
		}
	})

	// Timeouts bound the client context (default and custom create).
	for _, tc := range []struct {
		name     string
		timeouts tftypes.Value
		want     time.Duration
	}{
		{"default", pspUnitTimeoutsNull(t), powershellProfileDefaultTimeout},
		{"custom", pspUnitTimeouts(t, "create"), 5 * time.Second},
	} {
		t.Run("deadline "+tc.name, func(t *testing.T) {
			fake := &fakePowershellProfileClient{createOut: pspUnitOKState()}
			r := &windowsPowershellProfileResource{client: fake}
			overrides := map[string]tftypes.Value{"timeouts": tc.timeouts}
			resp := &resource.CreateResponse{State: pspUnitState(t, nil)}
			r.Create(context.Background(), resource.CreateRequest{
				Plan:   pspUnitFullPlan(t, overrides),
				Config: pspUnitFullConfig(t, overrides),
			}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
			}
			if !fake.deadlineOK {
				t.Fatal("Create ran without a context deadline; timeouts.create is not bound")
			}
			if remaining := time.Until(fake.deadline); remaining <= 0 || remaining > tc.want {
				t.Errorf("Create deadline in %v, want (0, %v]", remaining, tc.want)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// Read
// -----------------------------------------------------------------------------

func TestPowershellProfileRead_HappyPath(t *testing.T) {
	fake := &fakePowershellProfileClient{readOut: &winclient.PowershellProfileState{
		Edition:       "pwsh",
		ProfileType:   "all_users_all_hosts",
		Path:          `C:\Program Files\PowerShell\7\profile.ps1`,
		ContentSHA256: strings.Repeat("c", 64),
		SizeBytes:     99,
		LastWriteTime: "2026-12-24T02:00:00Z",
	}}
	r := &windowsPowershellProfileResource{client: fake}
	prior := pspUnitFullState(t, map[string]tftypes.Value{
		"content_wo": pspUnitStr("must-be-nullified"),
	})
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: pspUnitSchema(t), Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.lastReadEdition != "pwsh" || fake.lastReadProfileType != "all_users_all_hosts" {
		t.Errorf("Read called with (%q,%q)", fake.lastReadEdition, fake.lastReadProfileType)
	}
	m := pspUnitModel(t, resp.State)
	if m.ContentSHA256.ValueString() != strings.Repeat("c", 64) || m.SizeBytes.ValueInt64() != 99 || m.LastWriteTime.ValueString() != "2026-12-24T02:00:00Z" {
		t.Errorf("computed not refreshed: %+v", m)
	}
	if m.Content.ValueString() != "hello" || m.Encoding.ValueString() != fileEncodingUTF8BOM {
		t.Errorf("config-echoed attrs must survive Read: %+v", m)
	}
	if !m.ContentWO.IsNull() {
		t.Error("Read must nullify any write-only value in state")
	}
	if m.ID.ValueString() != "pwsh:all_users_all_hosts" {
		t.Errorf("id = %q", m.ID.ValueString())
	}
}

func TestPowershellProfileRead_IdentityFallsBackToID(t *testing.T) {
	// The real client echoes the requested identity; the apply step
	// prefers the observed pair, so the fixture carries the id's pair.
	fake := &fakePowershellProfileClient{readOut: &winclient.PowershellProfileState{
		Edition:       "powershell",
		ProfileType:   "current_user_current_host",
		Path:          `C:\Users\u\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1`,
		ContentSHA256: strings.Repeat("d", 64),
		SizeBytes:     3,
		LastWriteTime: "2026-12-24T00:00:00Z",
	}}
	r := &windowsPowershellProfileResource{client: fake}
	prior := pspUnitState(t, map[string]tftypes.Value{
		"id": pspUnitStr("powershell:current_user_current_host"),
		// edition / profile_type intentionally null (post-import shape).
	})
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: pspUnitSchema(t), Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.lastReadEdition != "powershell" || fake.lastReadProfileType != "current_user_current_host" {
		t.Errorf("Read must parse identity from id, got (%q,%q)", fake.lastReadEdition, fake.lastReadProfileType)
	}
	m := pspUnitModel(t, resp.State)
	if m.Edition.ValueString() != "powershell" || m.ProfileType.ValueString() != "current_user_current_host" {
		t.Errorf("identity fields must be repopulated from id/observed: %+v", m)
	}
}

func TestPowershellProfileRead_DriftRemovesResource(t *testing.T) {
	fake := &fakePowershellProfileClient{readOut: nil}
	r := &windowsPowershellProfileResource{client: fake}
	prior := pspUnitFullState(t, nil)
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: pspUnitSchema(t), Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
	}
	if !resp.State.Raw.IsNull() {
		t.Error("absent profile must remove the resource from state (drift)")
	}
}

func TestPowershellProfileRead_ErrorsNilClientAndDeadline(t *testing.T) {
	fake := &fakePowershellProfileClient{
		readErr: winclient.NewPowershellProfileError(winclient.PowershellProfileErrorEditionNotAvailable, "no pwsh", nil, nil),
	}
	r := &windowsPowershellProfileResource{client: fake}
	prior := pspUnitFullState(t, nil)
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: pspUnitSchema(t), Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(pspUnitJoinedDiags(resp.Diagnostics), "edition_not_available") {
		t.Errorf("expected edition_not_available diag: %v", resp.Diagnostics)
	}

	r2 := &windowsPowershellProfileResource{}
	resp2 := &resource.ReadResponse{State: tfsdk.State{Schema: pspUnitSchema(t), Raw: prior.Raw.Copy()}}
	r2.Read(context.Background(), resource.ReadRequest{State: prior}, resp2)
	if !resp2.Diagnostics.HasError() || !strings.Contains(pspUnitJoinedDiags(resp2.Diagnostics), "not configured") {
		t.Errorf("nil client must error as not configured: %v", resp2.Diagnostics)
	}

	// Custom read timeout bounds the context with the default fallback too.
	for _, tc := range []struct {
		name     string
		timeouts tftypes.Value
		want     time.Duration
	}{
		{"default", pspUnitTimeoutsNull(t), powershellProfileDefaultTimeout},
		{"custom", pspUnitTimeouts(t, "read"), 5 * time.Second},
	} {
		t.Run("deadline "+tc.name, func(t *testing.T) {
			f := &fakePowershellProfileClient{readOut: pspUnitOKState()}
			rr := &windowsPowershellProfileResource{client: f}
			st := pspUnitFullState(t, map[string]tftypes.Value{"timeouts": tc.timeouts})
			rresp := &resource.ReadResponse{State: tfsdk.State{Schema: pspUnitSchema(t), Raw: st.Raw.Copy()}}
			rr.Read(context.Background(), resource.ReadRequest{State: st}, rresp)
			if rresp.Diagnostics.HasError() {
				t.Fatalf("diags: %v", pspUnitJoinedDiags(rresp.Diagnostics))
			}
			if !f.deadlineOK {
				t.Fatal("Read ran without a context deadline; timeouts.read is not bound")
			}
			if remaining := time.Until(f.deadline); remaining <= 0 || remaining > tc.want {
				t.Errorf("Read deadline in %v, want (0, %v]", remaining, tc.want)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// Update
// -----------------------------------------------------------------------------

func pspUnitUpdateReq(t *testing.T, planOverrides, stateOverrides, cfgOverrides map[string]tftypes.Value) (resource.UpdateRequest, *resource.UpdateResponse) {
	t.Helper()
	schema := pspUnitSchema(t)
	plan := pspUnitFullPlan(t, planOverrides)
	state := pspUnitFullState(t, stateOverrides)
	cfg := pspUnitFullConfig(t, cfgOverrides)
	req := resource.UpdateRequest{Plan: plan, State: state, Config: cfg}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schema, Raw: state.Raw.Copy()}}
	return req, resp
}

func TestPowershellProfileUpdate_HappyInPlaceForcesOverwrite(t *testing.T) {
	fake := &fakePowershellProfileClient{updateOut: &winclient.PowershellProfileState{
		Edition:       "pwsh",
		ProfileType:   "all_users_all_hosts",
		Path:          `C:\Program Files\PowerShell\7\profile.ps1`,
		ContentSHA256: pspUnitSHAFor("v2"),
		SizeBytes:     5,
		LastWriteTime: "2026-12-24T03:00:00Z",
	}}
	r := &windowsPowershellProfileResource{client: fake}
	planOverrides := map[string]tftypes.Value{
		"content":        pspUnitStr("v2"),
		"overwrite":      pspUnitBool(false), // forced true only on the client input by Update
		"content_sha256": pspUnitUnknownStr(),
	}
	req, resp := pspUnitUpdateReq(t, planOverrides, nil, planOverrides)
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.updateCalls != 1 {
		t.Fatalf("Update calls = %d, want 1", fake.updateCalls)
	}
	if !fake.lastUpdateInput.Overwrite {
		t.Error("Update must force overwrite=true (create-only guardrail)")
	}
	wantBytes, _ := encodeFileContent("v2", fileEncodingUTF8BOM)
	if fake.lastUpdateInput.ContentBase64 != pspUnitB64For(wantBytes) {
		t.Errorf("update payload mismatch: %q", fake.lastUpdateInput.ContentBase64)
	}
	m := pspUnitModel(t, resp.State)
	if m.Content.ValueString() != "v2" || m.ContentSHA256.ValueString() != pspUnitSHAFor("v2") {
		t.Errorf("state after update wrong: %+v", m)
	}
	if m.ID.ValueString() != "pwsh:all_users_all_hosts" {
		t.Errorf("id must be preserved, got %q", m.ID.ValueString())
	}
	if m.Overwrite.ValueBool() {
		t.Error("state overwrite must echo the configured false, not the forced client overwrite (perpetual diff)")
	}
}

func TestPowershellProfileUpdate_NoopRefreshSkipsWrite(t *testing.T) {
	sha := pspUnitSHAFor("hello")
	fake := &fakePowershellProfileClient{readOut: &winclient.PowershellProfileState{
		Edition:       "pwsh",
		ProfileType:   "all_users_all_hosts",
		Path:          `C:\Program Files\PowerShell\7\profile.ps1`,
		ContentSHA256: sha,
		SizeBytes:     8,
		LastWriteTime: "2026-12-24T04:00:00Z",
	}}
	r := &windowsPowershellProfileResource{client: fake}
	overrides := map[string]tftypes.Value{
		"content_sha256": pspUnitStr(sha),
		"overwrite":      pspUnitBool(false),
	}
	req, resp := pspUnitUpdateReq(t, overrides, nil, overrides)
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.updateCalls != 0 {
		t.Errorf("identical digest must skip the write, updateCalls=%d", fake.updateCalls)
	}
	if fake.readCalls != 1 {
		t.Errorf("no-op update must refresh via Read once, readCalls=%d", fake.readCalls)
	}
	m := pspUnitModel(t, resp.State)
	if m.LastWriteTime.ValueString() != "2026-12-24T04:00:00Z" {
		t.Errorf("state must carry the refreshed observation: %+v", m)
	}
	if m.Overwrite.ValueBool() {
		t.Error("no-op refresh must echo the configured overwrite=false, not a forced true")
	}
}

func TestPowershellProfileUpdate_NoopReadFailures(t *testing.T) {
	sha := pspUnitSHAFor("hello")
	overrides := map[string]tftypes.Value{"content_sha256": pspUnitStr(sha)}

	// Read returns (nil,nil): the owned file vanished → explicit error.
	t.Run("read nil is not found", func(t *testing.T) {
		fake := &fakePowershellProfileClient{readOut: nil}
		r := &windowsPowershellProfileResource{client: fake}
		req, resp := pspUnitUpdateReq(t, overrides, nil, overrides)
		r.Update(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() || !strings.Contains(pspUnitJoinedDiags(resp.Diagnostics), "profile not found") {
			t.Errorf("expected not-found diag: %v", resp.Diagnostics)
		}
		if fake.updateCalls != 0 {
			t.Errorf("update must not write after a nil refresh, calls=%d", fake.updateCalls)
		}
	})

	// Read errors: typed kind survives the refresh wrapping.
	t.Run("read error surfaces kind", func(t *testing.T) {
		fake := &fakePowershellProfileClient{
			readErr: winclient.NewPowershellProfileError(winclient.PowershellProfileErrorPermissionDenied, "denied", nil, nil),
		}
		r := &windowsPowershellProfileResource{client: fake}
		req, resp := pspUnitUpdateReq(t, overrides, nil, overrides)
		r.Update(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() || !strings.Contains(pspUnitJoinedDiags(resp.Diagnostics), "permission_denied") {
			t.Errorf("expected permission_denied diag: %v", resp.Diagnostics)
		}
	})
}

func TestPowershellProfileUpdate_WriteOnlyAndErrors(t *testing.T) {
	// Write-only update: secret comes from config.
	t.Run("content_wo update", func(t *testing.T) {
		fake := &fakePowershellProfileClient{updateOut: pspUnitOKState()}
		r := &windowsPowershellProfileResource{client: fake}
		planOverrides := map[string]tftypes.Value{
			"content":            pspUnitNullStr(),
			"content_wo_version": pspUnitStr("2"),
			"encoding":           pspUnitStr(fileEncodingUTF8),
			"content_sha256":     pspUnitUnknownStr(),
		}
		cfgOverrides := map[string]tftypes.Value{
			"content":            pspUnitNullStr(),
			"content_wo":         pspUnitStr("new-secret"),
			"content_wo_version": pspUnitStr("2"),
			"encoding":           pspUnitStr(fileEncodingUTF8),
		}
		stateOverrides := map[string]tftypes.Value{
			"content":            pspUnitNullStr(),
			"content_wo_version": pspUnitStr("1"),
		}
		req, resp := pspUnitUpdateReq(t, planOverrides, stateOverrides, cfgOverrides)
		r.Update(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
		}
		if fake.lastUpdateInput.ContentBase64 != pspUnitB64For([]byte("new-secret")) {
			t.Errorf("WO update payload mismatch: %q", fake.lastUpdateInput.ContentBase64)
		}
		m := pspUnitModel(t, resp.State)
		if !m.ContentWO.IsNull() || m.ContentWOVersion.ValueString() != "2" {
			t.Errorf("state WO handling wrong: WO null=%v version=%q", m.ContentWO.IsNull(), m.ContentWOVersion.ValueString())
		}
	})

	// Typed error on the write path.
	t.Run("typed write error", func(t *testing.T) {
		fake := &fakePowershellProfileClient{
			updateErr: winclient.NewPowershellProfileError(winclient.PowershellProfileErrorPermissionDenied, "denied", nil, nil),
		}
		r := &windowsPowershellProfileResource{client: fake}
		overrides := map[string]tftypes.Value{"content_sha256": pspUnitUnknownStr()}
		req, resp := pspUnitUpdateReq(t, overrides, nil, overrides)
		r.Update(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() || !strings.Contains(pspUnitJoinedDiags(resp.Diagnostics), "permission_denied") {
			t.Errorf("expected permission_denied diag: %v", resp.Diagnostics)
		}
	})

	// Nil client.
	t.Run("nil client", func(t *testing.T) {
		r := &windowsPowershellProfileResource{}
		overrides := map[string]tftypes.Value{"content_sha256": pspUnitUnknownStr()}
		req, resp := pspUnitUpdateReq(t, overrides, nil, overrides)
		r.Update(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() || !strings.Contains(pspUnitJoinedDiags(resp.Diagnostics), "not configured") {
			t.Errorf("nil client must error as not configured: %v", resp.Diagnostics)
		}
	})

	// Custom update timeout bounds the context.
	t.Run("deadline custom", func(t *testing.T) {
		fake := &fakePowershellProfileClient{updateOut: pspUnitOKState()}
		r := &windowsPowershellProfileResource{client: fake}
		overrides := map[string]tftypes.Value{
			"content_sha256": pspUnitUnknownStr(),
			"timeouts":       pspUnitTimeouts(t, "update"),
		}
		req, resp := pspUnitUpdateReq(t, overrides, nil, overrides)
		r.Update(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
		}
		if !fake.deadlineOK || time.Until(fake.deadline) <= 0 || time.Until(fake.deadline) > 5*time.Second {
			t.Errorf("update timeout not bound: ok=%v deadline=%v", fake.deadlineOK, fake.deadline)
		}
	})
}

// -----------------------------------------------------------------------------
// Delete
// -----------------------------------------------------------------------------

func TestPowershellProfileDelete_HappyPath(t *testing.T) {
	fake := &fakePowershellProfileClient{}
	r := &windowsPowershellProfileResource{client: fake}
	prior := pspUnitFullState(t, nil)
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.deleteCalls != 1 {
		t.Fatalf("Delete calls = %d, want 1", fake.deleteCalls)
	}
	in := fake.lastDeleteInput
	if in.Edition != "pwsh" || in.ProfileType != "all_users_all_hosts" {
		t.Errorf("delete identity not propagated: %+v", in)
	}
	if in.ContentBase64 != "" {
		t.Errorf("delete must not carry content: %+v", in)
	}
}

func TestPowershellProfileDelete_IdentityFallsBackToIDAndDeadline(t *testing.T) {
	fake := &fakePowershellProfileClient{}
	r := &windowsPowershellProfileResource{client: fake}
	prior := pspUnitState(t, map[string]tftypes.Value{
		"id":       pspUnitStr("powershell:current_user_all_hosts"),
		"timeouts": pspUnitTimeouts(t, "delete"),
		// edition / profile_type intentionally null.
	})
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.lastDeleteInput.Edition != "powershell" || fake.lastDeleteInput.ProfileType != "current_user_all_hosts" {
		t.Errorf("Delete must fall back to id, got %+v", fake.lastDeleteInput)
	}
	if !fake.deadlineOK || time.Until(fake.deadline) <= 0 || time.Until(fake.deadline) > 5*time.Second {
		t.Errorf("delete timeout not bound: ok=%v deadline=%v", fake.deadlineOK, fake.deadline)
	}
}

func TestPowershellProfileDelete_NotFoundSwallowed(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"structured", winclient.NewPowershellProfileError(winclient.PowershellProfileErrorNotFound, "gone", nil, nil)},
		{"sentinel", winclient.ErrPowershellProfileNotFound},
		{"wrapped sentinel", fmt.Errorf("delete: %w", winclient.ErrPowershellProfileNotFound)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePowershellProfileClient{deleteErr: tc.err}
			r := &windowsPowershellProfileResource{client: fake}
			prior := pspUnitFullState(t, nil)
			resp := &resource.DeleteResponse{}
			r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Delete not_found must be swallowed (idempotent), got %v", resp.Diagnostics)
			}
		})
	}
}

func TestPowershellProfileDelete_ErrorsAndNilClient(t *testing.T) {
	prior := pspUnitFullState(t, nil)

	fake := &fakePowershellProfileClient{
		deleteErr: winclient.NewPowershellProfileError(winclient.PowershellProfileErrorPermissionDenied, "denied", nil, nil),
	}
	r := &windowsPowershellProfileResource{client: fake}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(pspUnitJoinedDiags(resp.Diagnostics), "permission_denied") {
		t.Errorf("expected permission_denied diag: %v", resp.Diagnostics)
	}

	fake2 := &fakePowershellProfileClient{deleteErr: errors.New("plain")}
	r2 := &windowsPowershellProfileResource{client: fake2}
	resp2 := &resource.DeleteResponse{}
	r2.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp2)
	if !resp2.Diagnostics.HasError() || !strings.Contains(pspUnitJoinedDiags(resp2.Diagnostics), "plain") {
		t.Errorf("plain delete error must surface: %v", resp2.Diagnostics)
	}

	r3 := &windowsPowershellProfileResource{}
	resp3 := &resource.DeleteResponse{}
	r3.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp3)
	if !resp3.Diagnostics.HasError() || !strings.Contains(pspUnitJoinedDiags(resp3.Diagnostics), "not configured") {
		t.Errorf("nil client must error as not configured: %v", resp3.Diagnostics)
	}
}

// -----------------------------------------------------------------------------
// Second plan after Create (no permadiff)
// -----------------------------------------------------------------------------

// Create with the fake, then run ModifyPlan against the resulting state
// with the same config: the planned digest must match state and the
// observed attributes must stay known, so the second plan is empty.
func TestPowershellProfileSecondPlan_NoDrift(t *testing.T) {
	fake := &fakePowershellProfileClient{createOut: pspUnitOKState()}
	r := &windowsPowershellProfileResource{client: fake}
	plan := pspUnitFullPlan(t, map[string]tftypes.Value{
		"id":              pspUnitUnknownStr(),
		"path":            pspUnitUnknownStr(),
		"content_sha256":  pspUnitUnknownStr(),
		"size_bytes":      pspUnitUnknownInt64(),
		"last_write_time": pspUnitUnknownStr(),
	})
	createResp := &resource.CreateResponse{State: pspUnitState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan, Config: pspUnitFullConfig(t, nil)}, createResp)
	if createResp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %v", pspUnitJoinedDiags(createResp.Diagnostics))
	}
	created := pspUnitModel(t, createResp.State)
	createdRaw := createResp.State.Raw.Copy()

	// Terraform core plans computed-only attributes from state, so the
	// raw plan carries the created size/last_write_time as known values.
	secondPlan := pspUnitFullObj(t, map[string]tftypes.Value{
		"content_sha256":  pspUnitUnknownStr(),
		"size_bytes":      pspUnitInt64(created.SizeBytes.ValueInt64()),
		"last_write_time": pspUnitStr(created.LastWriteTime.ValueString()),
	})
	got, d := pspUnitRunModifyPlan(t, secondPlan, createdRaw, pspUnitObj(t, nil))
	if d.HasError() {
		t.Fatalf("second-plan ModifyPlan diags: %v", d)
	}
	if got.ContentSHA256.ValueString() != created.ContentSHA256.ValueString() {
		t.Errorf("second plan sha %q must equal state %q", got.ContentSHA256.ValueString(), created.ContentSHA256.ValueString())
	}
	if got.SizeBytes.IsUnknown() || got.LastWriteTime.IsUnknown() {
		t.Error("second plan must not force an update (size/lwt stay known)")
	}
}

// -----------------------------------------------------------------------------
// ImportState
// -----------------------------------------------------------------------------

func pspUnitImportResponse(t *testing.T) *resource.ImportStateResponse {
	t.Helper()
	return &resource.ImportStateResponse{
		State: tfsdk.State{Schema: pspUnitSchema(t), Raw: pspUnitObj(t, nil)},
	}
}

func pspUnitImportAttr(t *testing.T, resp *resource.ImportStateResponse, name string) types.String {
	t.Helper()
	var v types.String
	resp.Diagnostics.Append(resp.State.GetAttribute(context.Background(), path.Root(name), &v)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("GetAttribute %q: %v", name, resp.Diagnostics)
	}
	return v
}

func pspUnitImportBool(t *testing.T, resp *resource.ImportStateResponse, name string) types.Bool {
	t.Helper()
	var v types.Bool
	resp.Diagnostics.Append(resp.State.GetAttribute(context.Background(), path.Root(name), &v)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("GetAttribute %q: %v", name, resp.Diagnostics)
	}
	return v
}

func TestPowershellProfileImportState_InvalidIDs(t *testing.T) {
	r := &windowsPowershellProfileResource{}
	for _, id := range []string{
		"", "   ", "pwsh", "pwsh:", ":all_users_all_hosts",
		"pwsh:all_users_all_hosts:extra", "PWSH:all_users_all_hosts",
		"pwsh7:all_users_all_hosts", "powershell51:all_users_all_hosts",
		"pwsh:AllUsersAllHosts", "pwsh:profile", "pwsh/all_users_all_hosts",
		" pwsh:all_users_all_hosts:x", "pwsh:all_users_all_hosts;evil",
	} {
		t.Run(fmt.Sprintf("id=%q", id), func(t *testing.T) {
			resp := pspUnitImportResponse(t)
			r.ImportState(context.Background(), resource.ImportStateRequest{ID: id}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("import ID %q must be rejected", id)
			}
			joined := pspUnitJoinedDiags(resp.Diagnostics)
			if !strings.Contains(joined, "Invalid import ID") || !strings.Contains(joined, "<edition>:<profile_type>") {
				t.Errorf("diag must show the format, got:\n%s", joined)
			}
		})
	}
}

func TestPowershellProfileImportState_SeedsWithoutClient(t *testing.T) {
	// No client configured: identity + defaults are seeded and the
	// follow-up Read (framework) would populate the rest.
	r := &windowsPowershellProfileResource{}
	resp := pspUnitImportResponse(t)
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "powershell:current_user_all_hosts"}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("valid import must not error: %v", resp.Diagnostics)
	}
	if got := pspUnitImportAttr(t, resp, "id"); got.ValueString() != "powershell:current_user_all_hosts" {
		t.Errorf("id = %q", got.ValueString())
	}
	if got := pspUnitImportAttr(t, resp, "edition"); got.ValueString() != "powershell" {
		t.Errorf("edition = %q", got.ValueString())
	}
	if got := pspUnitImportAttr(t, resp, "profile_type"); got.ValueString() != "current_user_all_hosts" {
		t.Errorf("profile_type = %q", got.ValueString())
	}
	if got := pspUnitImportBool(t, resp, "overwrite"); !got.ValueBool() {
		t.Error("overwrite must be seeded true")
	}
	if got := pspUnitImportBool(t, resp, "create_parents"); !got.ValueBool() {
		t.Error("create_parents must be seeded true")
	}
	if got := pspUnitImportAttr(t, resp, "content"); !got.IsNull() {
		t.Errorf("content must stay null without a client, got %v", got)
	}
}

func TestPowershellProfileImportState_ContentSeeding(t *testing.T) {
	utf16LEBOM := func(s string) []byte {
		b, err := encodeFileContent(s, fileEncodingUTF16LEBOM)
		if err != nil {
			t.Fatalf("encode fixture: %v", err)
		}
		return b
	}
	for _, tc := range []struct {
		name         string
		raw          []byte
		wantEncoding string
		wantContent  string // "" when wantBase64 is set
		wantBase64   bool
	}{
		{
			name:         "plain utf8",
			raw:          []byte("Write-Host hi"),
			wantEncoding: fileEncodingUTF8,
			wantContent:  "Write-Host hi",
		},
		{
			name:         "utf8bom stripped",
			raw:          append([]byte{0xEF, 0xBB, 0xBF}, []byte("caf\u00e9")...),
			wantEncoding: fileEncodingUTF8BOM,
			wantContent:  "caf\u00e9",
		},
		{
			name:         "utf16le bom decoded",
			raw:          utf16LEBOM("hi profile"),
			wantEncoding: fileEncodingUTF16LEBOM,
			wantContent:  "hi profile",
		},
		{
			name:         "utf16le bom odd body falls back to base64",
			raw:          []byte{0xFF, 0xFE, 'a'},
			wantEncoding: fileEncodingUTF8,
			wantBase64:   true,
		},
		{
			name:         "utf16le bom unpaired surrogate falls back to base64",
			raw:          []byte{0xFF, 0xFE, 0x00, 0xD8, 'a', 0},
			wantEncoding: fileEncodingUTF8,
			wantBase64:   true,
		},
		{
			name:         "utf32le bom prefix falls back to base64",
			raw:          []byte{0xFF, 0xFE, 0x00, 0x00, 'a', 0, 0, 0},
			wantEncoding: fileEncodingUTF8,
			wantBase64:   true,
		},
		{
			name:         "utf8bom with invalid utf8 body falls back to base64",
			raw:          []byte{0xEF, 0xBB, 0xBF, 0xFF, 0xFE},
			wantEncoding: fileEncodingUTF8BOM,
			wantBase64:   true,
		},
		{
			name:         "binary falls back to base64",
			raw:          []byte{0x00, 0xFF, 0x10, 0x80},
			wantEncoding: fileEncodingUTF8,
			wantBase64:   true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePowershellProfileClient{
				readContentOut: &winclient.PowershellProfileContent{
					ContentBase64: pspUnitB64For(tc.raw),
					SizeBytes:     int64(len(tc.raw)),
					ContentSHA256: sha256Hex(tc.raw),
				},
			}
			r := &windowsPowershellProfileResource{client: fake}
			resp := pspUnitImportResponse(t)
			r.ImportState(context.Background(), resource.ImportStateRequest{ID: "pwsh:all_users_all_hosts"}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("import diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
			}
			if fake.readContentCalls != 1 || fake.lastContentEdition != "pwsh" ||
				fake.lastContentProfileTyp != "all_users_all_hosts" ||
				fake.lastContentMaxBytes != winclient.FileImportMaxBytes {
				t.Errorf("ReadContent called wrong: calls=%d edition=%q type=%q max=%d",
					fake.readContentCalls, fake.lastContentEdition, fake.lastContentProfileTyp, fake.lastContentMaxBytes)
			}
			if got := pspUnitImportAttr(t, resp, "encoding"); got.ValueString() != tc.wantEncoding {
				t.Errorf("encoding = %q, want %q", got.ValueString(), tc.wantEncoding)
			}
			if tc.wantBase64 {
				if got := pspUnitImportAttr(t, resp, "content_base64"); got.ValueString() != pspUnitB64For(tc.raw) {
					t.Errorf("content_base64 = %q, want %q", got.ValueString(), pspUnitB64For(tc.raw))
				}
				if got := pspUnitImportAttr(t, resp, "content"); !got.IsNull() {
					t.Errorf("content must stay null on the base64 path, got %v", got)
				}
			} else {
				if got := pspUnitImportAttr(t, resp, "content"); got.ValueString() != tc.wantContent {
					t.Errorf("content = %q, want %q", got.ValueString(), tc.wantContent)
				}
			}
			if got := pspUnitImportAttr(t, resp, "id"); got.ValueString() != "pwsh:all_users_all_hosts" {
				t.Errorf("id = %q", got.ValueString())
			}
		})
	}
}

// #634 review (Low5): a non-truncated import seeds the plain
// content/content_base64 state attribute and must warn that the imported
// content persists in state until a content_wo apply clears it. Covered
// on both the direct-return (UTF-16LE BOM) and fall-through branches.
func TestPowershellProfileImportState_ContentSeedingWarnsStatePersistence(t *testing.T) {
	utf16, err := encodeFileContent("hi profile", fileEncodingUTF16LEBOM)
	if err != nil {
		t.Fatalf("encode fixture: %v", err)
	}
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"plain utf8", []byte("Write-Host hi")},
		{"utf16le bom early return", utf16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePowershellProfileClient{
				readContentOut: &winclient.PowershellProfileContent{
					ContentBase64: pspUnitB64For(tc.raw),
					SizeBytes:     int64(len(tc.raw)),
					ContentSHA256: sha256Hex(tc.raw),
				},
			}
			r := &windowsPowershellProfileResource{client: fake}
			resp := pspUnitImportResponse(t)
			r.ImportState(context.Background(), resource.ImportStateRequest{ID: "pwsh:all_users_all_hosts"}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("import diags: %v", pspUnitJoinedDiags(resp.Diagnostics))
			}
			found := false
			for _, d := range resp.Diagnostics.Warnings() {
				if strings.Contains(d.Summary(), "Imported content stored in state") &&
					strings.Contains(d.Detail(), "persists in state") && strings.Contains(d.Detail(), "content_wo") {
					found = true
				}
			}
			if !found {
				t.Errorf("expected imported-content state-persistence warning (#634), got %v", resp.Diagnostics)
			}
		})
	}
}

func TestPowershellProfileImportState_TruncatedWarns(t *testing.T) {
	fake := &fakePowershellProfileClient{
		readContentOut: &winclient.PowershellProfileContent{
			SizeBytes: winclient.FileImportMaxBytes + 5,
			Truncated: true,
		},
	}
	r := &windowsPowershellProfileResource{client: fake}
	resp := pspUnitImportResponse(t)
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "pwsh:current_user_all_hosts"}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("truncated import must warn, not error: %v", resp.Diagnostics)
	}
	found := false
	for _, d := range resp.Diagnostics.Warnings() {
		if strings.Contains(d.Summary(), "Profile content not imported") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected truncation warning, got %v", resp.Diagnostics)
	}
	if got := pspUnitImportAttr(t, resp, "encoding"); got.ValueString() != fileEncodingUTF8BOM {
		t.Errorf("truncated import must seed the default encoding, got %q", got.ValueString())
	}
	if got := pspUnitImportAttr(t, resp, "content"); !got.IsNull() {
		t.Errorf("truncated import must not adopt empty content, got %v", got)
	}
}

func TestPowershellProfileImportState_Errors(t *testing.T) {
	// Typed not_found -> "cannot import" diagnostic.
	t.Run("not found", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			out  *winclient.PowershellProfileContent
			err  error
		}{
			{"structured error", nil, winclient.NewPowershellProfileError(winclient.PowershellProfileErrorNotFound, "gone", nil, nil)},
			{"wrapped sentinel", nil, fmt.Errorf("read_content: %w", winclient.ErrPowershellProfileNotFound)},
			{"nil content", nil, nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fake := &fakePowershellProfileClient{readContentOut: tc.out, readContentErr: tc.err}
				r := &windowsPowershellProfileResource{client: fake}
				resp := pspUnitImportResponse(t)
				r.ImportState(context.Background(), resource.ImportStateRequest{ID: "pwsh:all_users_all_hosts"}, resp)
				if !resp.Diagnostics.HasError() || !strings.Contains(pspUnitJoinedDiags(resp.Diagnostics), "Cannot import: profile does not exist") {
					t.Errorf("expected cannot-import diag: %v", resp.Diagnostics)
				}
			})
		}
	})

	// Other typed errors go through addPowershellProfileDiag...
	t.Run("permission denied", func(t *testing.T) {
		fake := &fakePowershellProfileClient{
			readContentErr: winclient.NewPowershellProfileError(winclient.PowershellProfileErrorPermissionDenied, "denied", nil, nil),
		}
		r := &windowsPowershellProfileResource{client: fake}
		resp := pspUnitImportResponse(t)
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: "pwsh:all_users_all_hosts"}, resp)
		if !resp.Diagnostics.HasError() || !strings.Contains(pspUnitJoinedDiags(resp.Diagnostics), "[permission_denied]") {
			t.Errorf("expected permission_denied diag: %v", resp.Diagnostics)
		}
	})

	// ...and undecodable content from the client is a hard error.
	t.Run("undecodable content", func(t *testing.T) {
		fake := &fakePowershellProfileClient{
			readContentOut: &winclient.PowershellProfileContent{ContentBase64: "!!!"},
		}
		r := &windowsPowershellProfileResource{client: fake}
		resp := pspUnitImportResponse(t)
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: "pwsh:all_users_all_hosts"}, resp)
		if !resp.Diagnostics.HasError() || !strings.Contains(pspUnitJoinedDiags(resp.Diagnostics), "Cannot decode imported content") {
			t.Errorf("expected decode diag: %v", resp.Diagnostics)
		}
	})
}

func TestPowershellProfileImportState_PaddedIDTrimmed(t *testing.T) {
	fake := &fakePowershellProfileClient{
		readContentOut: &winclient.PowershellProfileContent{
			ContentBase64: pspUnitB64For([]byte("x")),
			SizeBytes:     1,
			ContentSHA256: sha256Hex([]byte("x")),
		},
	}
	r := &windowsPowershellProfileResource{client: fake}
	resp := pspUnitImportResponse(t)
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "  pwsh:current_user_current_host  "}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("padded import ID must be trimmed, got %v", resp.Diagnostics)
	}
	if got := pspUnitImportAttr(t, resp, "id"); got.ValueString() != "pwsh:current_user_current_host" {
		t.Errorf("id = %q, want canonical trimmed composite", got.ValueString())
	}
}
