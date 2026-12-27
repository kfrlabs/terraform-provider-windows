// Package provider — unit tests for the windows_pagefile resource.
//
// These tests exercise the schema, validators, model projection and CRUD
// handlers without SSH. A fakePagefileClient is injected into
// windowsPagefileResource.pagefile.
//
// Edge cases covered:
//
//	Metadata                 — returns "windows_pagefile"
//	Schema                   — id computed-only, automatic_managed
//	                           Optional+Computed, volumes Optional+Computed
//	                           ListNested (drive_letter Required + regex,
//	                           sizes range-validated, no_pagefile default),
//	                           totals/reboot computed-only, active_volumes
//	                           computed-only, restore default, timeouts 10m
//	Drive-letter validator   — C/c:/C accepted, CC/1:/empty rejected
//	ConfigValidator matrix   — volumes forbidden in automatic mode,
//	                           required non-empty in custom mode, missing
//	                           sizes, no_pagefile+sizes, mixed 0/non-zero,
//	                           duplicate canonical letters; unknown
//	                           automatic/volumes/element attributes defer
//	Volumes plan modifier    — canonical sort + spelling guarded to
//	                           prior-state-matching leaves (F02 create
//	                           path leaves config untouched), UseState
//	                           for unconfigured volumes (unknown and
//	                           null plans), invalid/null/unknown
//	                           elements and empty lists left untouched,
//	                           custom -> automatic switch plans empty
//	                           (F03), config/plan/bare automatic
//	                           resolution
//	F09 (apply order)        — Create/Update applied volumes equal
//	                           the planned value element-for-element
//	                           (unsorted create, reorder+resize,
//	                           spelling preserved); refresh, import
//	                           and the data source stay sorted
//	ModifyPlan (F02)         — computed-only outputs rescued from
//	                           state only when nothing else changed
//	                           ("c" vs "C:" convergence, no blanket
//	                           UseStateForUnknown), genuine changes
//	                           and null plan/state left untouched
//	Create (happy)           — snapshot captured when restore_on_destroy,
//	                           Set input forwarded, computed mapped,
//	                           reboot warning emitted iff reboot_required,
//	                           transient warnings surfaced
//	Create (automatic)       — volumes projected empty, totals zero
//	Create (no_pagefile)     — managed no_pagefile row merged into state,
//	                           totals exclude it; out-of-band entry on such
//	                           a drive surfaces instead of being hidden
//	Create (spelling)        — configured drive-letter spelling preserved
//	Create (errors)          — pre-read failure, Set failure (kind in
//	                           diagnostic), invalid input never reaches
//	                           Set, missing MachineGuid
//	Read                     — drift refresh, machine change updates id
//	                           (never removed), automatic projection,
//	                           spelling preserved, errors, and no
//	                           reboot/state warnings on refresh
//	Update                   — in-place Set funnel, snapshot untouched
//	                           when present, snapshot captured when
//	                           restore_on_destroy is newly enabled,
//	                           errors, invalid input
//	Delete                   — default no-op, restore re-applies snapshot
//	                           (custom and automatic), missing/corrupt/
//	                           invalid/machine-mismatched snapshot warns
//	                           and leaves the host untouched, restore
//	                           read/Set failures error
//	ImportState              — any ID accepted/ignored, live config
//	                           adopted, snapshot captured, restore=false,
//	                           empty ID and unconfigured client error
//	Configure                — nil ProviderData tolerated, wrong type
//	                           diagnostic, valid client wired
package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// fakePagefileClient
// ---------------------------------------------------------------------------

type fakePagefileClient struct {
	readOut  *winclient.PagefileState
	readErr  error
	readCall int

	setIn    winclient.PagefileInput
	setCalls int
	setOut   *winclient.PagefileState
	setErr   error
}

func (f *fakePagefileClient) Read(_ context.Context) (*winclient.PagefileState, error) {
	f.readCall++
	return f.readOut, f.readErr
}

func (f *fakePagefileClient) Set(_ context.Context, in winclient.PagefileInput) (*winclient.PagefileState, error) {
	f.setIn = in
	f.setCalls++
	return f.setOut, f.setErr
}

const pfTestMachineID = "11111111-2222-3333-4444-555555555555"

func okPagefileState() *winclient.PagefileState {
	return &winclient.PagefileState{
		MachineID:          pfTestMachineID,
		AutomaticManaged:   false,
		Volumes:            []winclient.PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048}},
		ActiveVolumes:      []winclient.PagefileActiveVolume{{DriveLetter: "C:", AllocatedSizeMB: 1024, CurrentUsageMB: 10, PeakUsageMB: 20}},
		TotalInitialSizeMB: 1024,
		TotalMaximumSizeMB: 2048,
		RebootRequired:     false,
	}
}

func okPagefileAutomaticState() *winclient.PagefileState {
	return &winclient.PagefileState{
		MachineID:        pfTestMachineID,
		AutomaticManaged: true,
		Volumes:          []winclient.PagefileVolume{},
		ActiveVolumes:    []winclient.PagefileActiveVolume{{DriveLetter: "C:", AllocatedSizeMB: 4096, CurrentUsageMB: 10, PeakUsageMB: 20}},
		RebootRequired:   false,
	}
}

// ---------------------------------------------------------------------------
// tftypes helpers for the windows_pagefile schema
// ---------------------------------------------------------------------------

type pfVolSpec struct {
	drive   string
	initial *int64
	maximum *int64
	noPage  bool
}

func pfI64p(v int64) *int64 { return &v }

func pfVolumeElemObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"drive_letter":    tftypes.String,
		"initial_size_mb": tftypes.Number,
		"maximum_size_mb": tftypes.Number,
		"no_pagefile":     tftypes.Bool,
	}}
}

func pfVolumesListType() tftypes.List {
	return tftypes.List{ElementType: pfVolumeElemObjType()}
}

func pfVolumesValue(vols []pfVolSpec) tftypes.Value {
	vals := make([]tftypes.Value, 0, len(vols))
	for _, v := range vols {
		initial := tftypes.NewValue(tftypes.Number, nil)
		if v.initial != nil {
			initial = tftypes.NewValue(tftypes.Number, *v.initial)
		}
		maximum := tftypes.NewValue(tftypes.Number, nil)
		if v.maximum != nil {
			maximum = tftypes.NewValue(tftypes.Number, *v.maximum)
		}
		vals = append(vals, tftypes.NewValue(pfVolumeElemObjType(), map[string]tftypes.Value{
			"drive_letter":    tftypes.NewValue(tftypes.String, v.drive),
			"initial_size_mb": initial,
			"maximum_size_mb": maximum,
			"no_pagefile":     tftypes.NewValue(tftypes.Bool, v.noPage),
		}))
	}
	return tftypes.NewValue(pfVolumesListType(), vals)
}

func pfNullVolumesValue() tftypes.Value {
	return tftypes.NewValue(pfVolumesListType(), nil)
}

func pfUnknownVolumesValue() tftypes.Value {
	return tftypes.NewValue(pfVolumesListType(), tftypes.UnknownValue)
}

// pfVolumesValueRaw builds a volumes list from raw per-element attribute
// values (for elements carrying unknown attributes).
func pfVolumesValueRaw(elems []map[string]tftypes.Value) tftypes.Value {
	vals := make([]tftypes.Value, 0, len(elems))
	for _, e := range elems {
		vals = append(vals, tftypes.NewValue(pfVolumeElemObjType(), e))
	}
	return tftypes.NewValue(pfVolumesListType(), vals)
}

func pfRawVolume(drive tftypes.Value, initial, maximum, noPage tftypes.Value) map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"drive_letter":    drive,
		"initial_size_mb": initial,
		"maximum_size_mb": maximum,
		"no_pagefile":     noPage,
	}
}

func pfStrVal(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
func pfNumVal(n int64) tftypes.Value  { return tftypes.NewValue(tftypes.Number, n) }
func pfBoolVal(b bool) tftypes.Value  { return tftypes.NewValue(tftypes.Bool, b) }
func pfUnknownVal(ty tftypes.Type) tftypes.Value {
	return tftypes.NewValue(ty, tftypes.UnknownValue)
}
func pfNullVal(ty tftypes.Type) tftypes.Value { return tftypes.NewValue(ty, nil) }

func pfActiveElemObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"drive_letter":      tftypes.String,
		"allocated_size_mb": tftypes.Number,
		"current_usage_mb":  tftypes.Number,
		"peak_usage_mb":     tftypes.Number,
	}}
}

func pfActiveListType() tftypes.List {
	return tftypes.List{ElementType: pfActiveElemObjType()}
}

type pfActiveSpec struct {
	drive     string
	allocated int64
	current   int64
	peak      int64
}

func pfActiveValue(actives []pfActiveSpec) tftypes.Value {
	vals := make([]tftypes.Value, 0, len(actives))
	for _, a := range actives {
		vals = append(vals, tftypes.NewValue(pfActiveElemObjType(), map[string]tftypes.Value{
			"drive_letter":      tftypes.NewValue(tftypes.String, a.drive),
			"allocated_size_mb": tftypes.NewValue(tftypes.Number, a.allocated),
			"current_usage_mb":  tftypes.NewValue(tftypes.Number, a.current),
			"peak_usage_mb":     tftypes.NewValue(tftypes.Number, a.peak),
		}))
	}
	return tftypes.NewValue(pfActiveListType(), vals)
}

func pfObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                        tftypes.String,
		"automatic_managed":         tftypes.Bool,
		"volumes":                   pfVolumesListType(),
		"total_initial_size_mb":     tftypes.Number,
		"total_maximum_size_mb":     tftypes.Number,
		"reboot_required":           tftypes.Bool,
		"active_volumes":            pfActiveListType(),
		"restore_on_destroy":        tftypes.Bool,
		"restore_snapshot_captured": tftypes.Bool,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

func pfNullTimeoutsValue() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

func pfObjBase() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"id":                tftypes.NewValue(tftypes.String, nil),
		"automatic_managed": tftypes.NewValue(tftypes.Bool, false),
		"volumes": pfVolumesValue([]pfVolSpec{
			{drive: "C:", initial: pfI64p(1024), maximum: pfI64p(2048)},
		}),
		"total_initial_size_mb":     tftypes.NewValue(tftypes.Number, nil),
		"total_maximum_size_mb":     tftypes.NewValue(tftypes.Number, nil),
		"reboot_required":           tftypes.NewValue(tftypes.Bool, nil),
		"active_volumes":            tftypes.NewValue(pfActiveListType(), nil),
		"restore_on_destroy":        tftypes.NewValue(tftypes.Bool, false),
		"restore_snapshot_captured": tftypes.NewValue(tftypes.Bool, false),
		"timeouts":                  pfNullTimeoutsValue(),
	}
}

func pfObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := pfObjBase()
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(pfObjType(), base)
}

func pfState(t *testing.T, overrides map[string]tftypes.Value) tfsdk.State {
	t.Helper()
	s := windowsPagefileSchemaDefinition(context.Background())
	return tfsdk.State{Raw: pfObj(overrides), Schema: s}
}

func pfPlan(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Plan {
	t.Helper()
	s := windowsPagefileSchemaDefinition(context.Background())
	return tfsdk.Plan{Raw: pfObj(overrides), Schema: s}
}

func pfConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	s := windowsPagefileSchemaDefinition(context.Background())
	return tfsdk.Config{Raw: pfObj(overrides), Schema: s}
}

func pfModelVolumes(t *testing.T, m windowsPagefileModel) []windowsPagefileVolumeModel {
	t.Helper()
	if m.Volumes.IsNull() || m.Volumes.IsUnknown() {
		t.Fatalf("volumes must be a known list, got null=%v unknown=%v", m.Volumes.IsNull(), m.Volumes.IsUnknown())
	}
	var elems []windowsPagefileVolumeModel
	if diags := m.Volumes.ElementsAs(context.Background(), &elems, false); diags.HasError() {
		t.Fatalf("volumes ElementsAs: %v", diags)
	}
	return elems
}

func pfMarshalSnapshot(t *testing.T, st *winclient.PagefileState) []byte {
	t.Helper()
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	return raw
}

func pfDiagText(d diag.Diagnostics) string {
	var sb strings.Builder
	for _, x := range d {
		sb.WriteString(x.Summary())
		sb.WriteString(": ")
		sb.WriteString(x.Detail())
		sb.WriteString("\n")
	}
	return sb.String()
}

// ---------------------------------------------------------------------------
// Metadata / Schema / Configure
// ---------------------------------------------------------------------------

func TestWindowsPagefileResource_Metadata(t *testing.T) {
	r := &windowsPagefileResource{}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_pagefile" {
		t.Errorf("TypeName = %q, want windows_pagefile", resp.TypeName)
	}
}

func TestWindowsPagefileResource_Schema(t *testing.T) {
	s := windowsPagefileSchemaDefinition(context.Background())
	for _, name := range []string{
		"id", "automatic_managed", "volumes", "total_initial_size_mb",
		"total_maximum_size_mb", "reboot_required", "active_volumes",
		"restore_on_destroy", "timeouts",
	} {
		if _, ok := s.Attributes[name]; !ok {
			t.Errorf("schema missing attribute %q", name)
		}
	}

	idAttr, ok := s.Attributes["id"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", s.Attributes["id"])
	}
	if !idAttr.Computed || idAttr.Optional || idAttr.Required {
		t.Error("id must be computed only")
	}

	autoAttr, ok := s.Attributes["automatic_managed"].(schema.BoolAttribute)
	if !ok {
		t.Fatalf("expected schema.BoolAttribute, got %T", s.Attributes["automatic_managed"])
	}
	if !autoAttr.Optional || !autoAttr.Computed {
		t.Error("automatic_managed must be Optional+Computed")
	}

	volAttr, ok := s.Attributes["volumes"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("expected schema.ListNestedAttribute, got %T", s.Attributes["volumes"])
	}
	if !volAttr.Optional || !volAttr.Computed {
		t.Error("volumes must be Optional+Computed")
	}
	if len(volAttr.PlanModifiers) != 1 {
		t.Errorf("volumes must carry exactly one plan modifier (UseState-when-unconfigured + canonical sort), got %d", len(volAttr.PlanModifiers))
	} else if _, ok := volAttr.PlanModifiers[0].(windowsPagefileVolumesPlanModifier); !ok {
		t.Errorf("volumes plan modifier = %T, want windowsPagefileVolumesPlanModifier", volAttr.PlanModifiers[0])
	}
	driveAttr, ok := volAttr.NestedObject.Attributes["drive_letter"].(schema.StringAttribute)
	if !ok || !driveAttr.Required || len(driveAttr.Validators) == 0 {
		t.Errorf("volumes[].drive_letter must be Required with validators, got %T required=%v validators=%d",
			volAttr.NestedObject.Attributes["drive_letter"], driveAttr.Required, len(driveAttr.Validators))
	}
	for _, n := range []string{"initial_size_mb", "maximum_size_mb"} {
		ia, ok := volAttr.NestedObject.Attributes[n].(schema.Int64Attribute)
		if !ok || !ia.Optional || len(ia.Validators) == 0 {
			t.Errorf("volumes[].%s must be Optional with validators", n)
		}
	}
	npAttr, ok := volAttr.NestedObject.Attributes["no_pagefile"].(schema.BoolAttribute)
	if !ok || !npAttr.Optional || !npAttr.Computed {
		t.Error("volumes[].no_pagefile must be Optional+Computed")
	}

	for _, n := range []string{"total_initial_size_mb", "total_maximum_size_mb", "reboot_required"} {
		if !isComputedOnlyAttr(s.Attributes[n]) {
			t.Errorf("%s must be computed-only, got %T", n, s.Attributes[n])
		}
	}
	// F02: the four computed-only outputs must NOT carry blanket
	// UseStateForUnknown plan modifiers — their values legitimately
	// change on a genuine update, so pinning prior state would trip
	// core's inconsistent-result check at apply. The gated
	// resource-level ModifyPlan rescue replaces them (see ModifyPlan).
	for _, n := range []string{"total_initial_size_mb", "total_maximum_size_mb", "reboot_required", "active_volumes"} {
		if mods := planModifiersOf(s.Attributes[n]); len(mods) != 0 {
			t.Errorf("%s must not carry blanket plan modifiers (gated ModifyPlan rescue instead), got %v", n, mods)
		}
	}
	actAttr, ok := s.Attributes["active_volumes"].(schema.ListNestedAttribute)
	if !ok || !actAttr.Computed || actAttr.Optional || actAttr.Required {
		t.Errorf("active_volumes must be computed-only ListNestedAttribute, got %T", s.Attributes["active_volumes"])
	} else {
		for _, n := range []string{"drive_letter", "allocated_size_mb", "current_usage_mb", "peak_usage_mb"} {
			na, present := actAttr.NestedObject.Attributes[n]
			if !present || !isComputedOnlyAttr(na) {
				t.Errorf("active_volumes[].%s must be computed-only", n)
			}
		}
	}
	restoreAttr, ok := s.Attributes["restore_on_destroy"].(schema.BoolAttribute)
	if !ok || !restoreAttr.Optional || !restoreAttr.Computed {
		t.Error("restore_on_destroy must be Optional+Computed")
	}
	// No attribute is ForceNew: no RequiresReplace plan modifier anywhere.
	for name, a := range s.Attributes {
		for _, pm := range planModifiersOf(a) {
			if strings.Contains(fmt.Sprintf("%T", pm), "RequiresReplace") {
				t.Errorf("attribute %q must update in place (found RequiresReplace)", name)
			}
		}
	}
	if pagefileDefaultTimeout != 10*time.Minute {
		t.Errorf("pagefileDefaultTimeout = %v, want 10m", pagefileDefaultTimeout)
	}
}

// planModifiersOf extracts plan modifiers from the attribute kinds the
// pagefile schema uses.
func planModifiersOf(a schema.Attribute) []any {
	var out []any
	switch at := a.(type) {
	case schema.StringAttribute:
		for _, pm := range at.PlanModifiers {
			out = append(out, pm)
		}
	case schema.BoolAttribute:
		for _, pm := range at.PlanModifiers {
			out = append(out, pm)
		}
	case schema.Int64Attribute:
		for _, pm := range at.PlanModifiers {
			out = append(out, pm)
		}
	case schema.ListNestedAttribute:
		for _, pm := range at.PlanModifiers {
			out = append(out, pm)
		}
	}
	return out
}

func TestWindowsPagefileResource_ConfigValidatorsPresent(t *testing.T) {
	r := &windowsPagefileResource{}
	if got := len(r.ConfigValidators(context.Background())); got != 1 {
		t.Fatalf("ConfigValidators len = %d, want 1", got)
	}
	v := r.ConfigValidators(context.Background())[0]
	if v.Description(context.Background()) == "" {
		t.Error("validator description must not be empty")
	}
}

func TestWindowsPagefileResource_Configure(t *testing.T) {
	t.Run("nil provider data is tolerated", func(t *testing.T) {
		r := &windowsPagefileResource{}
		resp := &resource.ConfigureResponse{}
		r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("nil ProviderData must not diag, got %v", resp.Diagnostics)
		}
		if r.pagefile != nil {
			t.Error("nil ProviderData must leave the client unset")
		}
	})
	t.Run("wrong provider data type errors", func(t *testing.T) {
		r := &windowsPagefileResource{}
		resp := &resource.ConfigureResponse{}
		r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: 42}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("wrong ProviderData type must error")
		}
		if !strings.Contains(pfDiagText(resp.Diagnostics), "Unexpected provider data type") {
			t.Errorf("diagnostic must name the type problem, got %v", resp.Diagnostics)
		}
	})
}

func TestWindowsPagefileResource_DriveLetterValidator(t *testing.T) {
	s := windowsPagefileSchemaDefinition(context.Background())
	volAttr, ok := s.Attributes["volumes"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("expected schema.ListNestedAttribute, got %T", volAttr)
	}
	driveAttr, ok := volAttr.NestedObject.Attributes["drive_letter"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", driveAttr)
	}
	if len(driveAttr.Validators) == 0 {
		t.Fatal("drive_letter must carry the regex validator")
	}
	for _, tc := range []struct {
		val     types.String
		wantErr bool
	}{
		{types.StringValue("C"), false},
		{types.StringValue("c"), false},
		{types.StringValue("C:"), false},
		{types.StringValue("c:"), false},
		{types.StringValue("Z"), false},
		{types.StringValue("CC"), true},
		{types.StringValue("1:"), true},
		{types.StringValue(""), true},
		{types.StringValue("C::"), true},
		{types.StringValue(`C:\pagefile.sys`), true},
		{types.StringNull(), false},
		{types.StringUnknown(), false},
	} {
		var resp validator.StringResponse
		for _, v := range driveAttr.Validators {
			v.ValidateString(context.Background(), validator.StringRequest{
				Path: path.Root("drive_letter"), ConfigValue: tc.val,
			}, &resp)
		}
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("drive_letter %v: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
}

func TestWindowsPagefileResource_SizeValidators(t *testing.T) {
	s := windowsPagefileSchemaDefinition(context.Background())
	volAttr, ok := s.Attributes["volumes"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("expected schema.ListNestedAttribute, got %T", volAttr)
	}
	for _, name := range []string{"initial_size_mb", "maximum_size_mb"} {
		ia, ok := volAttr.NestedObject.Attributes[name].(schema.Int64Attribute)
		if !ok {
			t.Fatalf("%s: expected schema.Int64Attribute, got %T", name, ia)
		}
		if len(ia.Validators) == 0 {
			t.Fatalf("%s must carry the range validator", name)
		}
		// Ensure the bounds really are [0, PagefileMaxSizeMB] by probing
		// the edges (int64validator.Between semantics).
		for _, tc := range []struct {
			val     types.Int64
			wantErr bool
		}{
			{types.Int64Value(-1), true},
			{types.Int64Value(0), false},
			{types.Int64Value(2), false},
			{types.Int64Value(winclient.PagefileMaxSizeMB), false},
			{types.Int64Value(winclient.PagefileMaxSizeMB + 1), true},
			{types.Int64Null(), false},
			{types.Int64Unknown(), false},
		} {
			var resp validator.Int64Response
			for _, v := range ia.Validators {
				v.ValidateInt64(context.Background(), validator.Int64Request{
					Path: path.Root(name), ConfigValue: tc.val,
				}, &resp)
			}
			if resp.Diagnostics.HasError() != tc.wantErr {
				t.Errorf("%s %v: wantErr=%v, got %v", name, tc.val, tc.wantErr, resp.Diagnostics)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// ConfigValidator matrix
// ---------------------------------------------------------------------------

func TestWindowsPagefileConfigValidator_Matrix(t *testing.T) {
	v := windowsPagefileConfigValidator{}
	sized := pfVolSpec{drive: "C:", initial: pfI64p(1024), maximum: pfI64p(2048)}
	for _, tc := range []struct {
		name     string
		over     map[string]tftypes.Value
		wantErr  bool
		wantPath string
	}{
		{
			name: "automatic with null volumes is valid",
			over: map[string]tftypes.Value{
				"automatic_managed": tftypes.NewValue(tftypes.Bool, true),
				"volumes":           pfNullVolumesValue(),
			},
		},
		{
			name: "automatic with empty volumes is valid",
			over: map[string]tftypes.Value{
				"automatic_managed": tftypes.NewValue(tftypes.Bool, true),
				"volumes":           pfVolumesValue(nil),
			},
		},
		{
			name: "automatic with volumes is forbidden",
			over: map[string]tftypes.Value{
				"automatic_managed": tftypes.NewValue(tftypes.Bool, true),
				"volumes":           pfVolumesValue([]pfVolSpec{sized}),
			},
			wantErr:  true,
			wantPath: "volumes",
		},
		{
			name: "custom with null volumes is missing",
			over: map[string]tftypes.Value{
				"automatic_managed": tftypes.NewValue(tftypes.Bool, false),
				"volumes":           pfNullVolumesValue(),
			},
			wantErr:  true,
			wantPath: "volumes",
		},
		{
			name: "null automatic defaults to custom and requires volumes",
			over: map[string]tftypes.Value{
				"automatic_managed": tftypes.NewValue(tftypes.Bool, nil),
				"volumes":           pfNullVolumesValue(),
			},
			wantErr:  true,
			wantPath: "volumes",
		},
		{
			name: "custom with empty volumes is missing",
			over: map[string]tftypes.Value{
				"automatic_managed": tftypes.NewValue(tftypes.Bool, false),
				"volumes":           pfVolumesValue(nil),
			},
			wantErr:  true,
			wantPath: "volumes",
		},
		{
			name: "custom sized is valid",
			over: map[string]tftypes.Value{
				"automatic_managed": tftypes.NewValue(tftypes.Bool, false),
				"volumes":           pfVolumesValue([]pfVolSpec{sized}),
			},
		},
		{
			name: "custom 0/0 system-managed is valid",
			over: map[string]tftypes.Value{
				"volumes": pfVolumesValue([]pfVolSpec{{drive: "C:", initial: pfI64p(0), maximum: pfI64p(0)}}),
			},
		},
		{
			name: "custom no_pagefile only is valid",
			over: map[string]tftypes.Value{
				"volumes": pfVolumesValue([]pfVolSpec{{drive: "D:", noPage: true}}),
			},
		},
		{
			name: "sized volume without sizes is missing sizes",
			over: map[string]tftypes.Value{
				"volumes": pfVolumesValue([]pfVolSpec{{drive: "C:"}}),
			},
			wantErr:  true,
			wantPath: "volumes",
		},
		{
			name: "no_pagefile with sizes is invalid",
			over: map[string]tftypes.Value{
				"volumes": pfVolumesValue([]pfVolSpec{{drive: "C:", initial: pfI64p(1024), maximum: pfI64p(2048), noPage: true}}),
			},
			wantErr:  true,
			wantPath: "volumes",
		},
		{
			name: "mixed 0 and non-zero is invalid",
			over: map[string]tftypes.Value{
				"volumes": pfVolumesValue([]pfVolSpec{{drive: "C:", initial: pfI64p(0), maximum: pfI64p(2048)}}),
			},
			wantErr:  true,
			wantPath: "volumes",
		},
		{
			name: "maximum below initial is invalid",
			over: map[string]tftypes.Value{
				"volumes": pfVolumesValue([]pfVolSpec{{drive: "C:", initial: pfI64p(2048), maximum: pfI64p(1024)}}),
			},
			wantErr:  true,
			wantPath: "volumes",
		},
		{
			name: "duplicate canonical letters are invalid",
			over: map[string]tftypes.Value{
				"volumes": pfVolumesValue([]pfVolSpec{
					{drive: "C", initial: pfI64p(1024), maximum: pfI64p(2048)},
					{drive: "c:", initial: pfI64p(512), maximum: pfI64p(512)},
				}),
			},
			wantErr:  true,
			wantPath: "volumes",
		},
		{
			name: "unknown automatic defers validation",
			over: map[string]tftypes.Value{
				"automatic_managed": tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
				"volumes":           pfNullVolumesValue(),
			},
		},
		{
			name: "unknown volumes defers validation",
			over: map[string]tftypes.Value{
				"volumes": pfUnknownVolumesValue(),
			},
		},
		{
			name: "unknown no_pagefile defers the size requirement",
			over: map[string]tftypes.Value{
				"volumes": pfVolumesValueRaw([]map[string]tftypes.Value{
					pfRawVolume(pfStrVal("C:"), pfNullVal(tftypes.Number), pfNullVal(tftypes.Number), pfUnknownVal(tftypes.Bool)),
				}),
			},
		},
		{
			name: "unknown initial size defers the size requirement",
			over: map[string]tftypes.Value{
				"volumes": pfVolumesValueRaw([]map[string]tftypes.Value{
					pfRawVolume(pfStrVal("C:"), pfUnknownVal(tftypes.Number), pfNumVal(2048), pfBoolVal(false)),
				}),
			},
		},
		{
			name: "unknown maximum size defers the size requirement",
			over: map[string]tftypes.Value{
				"volumes": pfVolumesValueRaw([]map[string]tftypes.Value{
					pfRawVolume(pfStrVal("C:"), pfNumVal(1024), pfUnknownVal(tftypes.Number), pfBoolVal(false)),
				}),
			},
		},
		{
			name: "unknown drive letter defers validation",
			over: map[string]tftypes.Value{
				"volumes": pfVolumesValueRaw([]map[string]tftypes.Value{
					pfRawVolume(pfUnknownVal(tftypes.String), pfNumVal(1024), pfNumVal(2048), pfBoolVal(false)),
				}),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := pfConfig(t, tc.over)
			resp := &resource.ValidateConfigResponse{}
			v.ValidateResource(context.Background(), resource.ValidateConfigRequest{Config: cfg}, resp)
			if resp.Diagnostics.HasError() != tc.wantErr {
				t.Fatalf("wantErr=%v, got %v (%s)", tc.wantErr, resp.Diagnostics.HasError(), pfDiagText(resp.Diagnostics))
			}
			if tc.wantErr && tc.wantPath != "" {
				found := false
				for _, d := range resp.Diagnostics.Errors() {
					if dp, ok := d.(diag.DiagnosticWithPath); ok && dp.Path().String() == tc.wantPath {
						found = true
					}
				}
				if !found {
					t.Errorf("expected an error on path %q, got %s", tc.wantPath, pfDiagText(resp.Diagnostics))
				}
			}
		})
	}
}

func TestWindowsPagefileConfigValidator_UnknownOrNullElementDefers(t *testing.T) {
	// A wholly unknown (or null) volumes element cannot be judged yet:
	// the nested size/letter rules defer instead of raising spurious
	// errors at validate time.
	v := windowsPagefileConfigValidator{}
	for _, tc := range []struct {
		name string
		vols tftypes.Value
	}{
		{
			name: "unknown object element",
			vols: tftypes.NewValue(pfVolumesListType(), []tftypes.Value{
				tftypes.NewValue(pfVolumeElemObjType(), tftypes.UnknownValue),
			}),
		},
		{
			name: "null object element",
			vols: tftypes.NewValue(pfVolumesListType(), []tftypes.Value{
				tftypes.NewValue(pfVolumeElemObjType(), nil),
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := pfConfig(t, map[string]tftypes.Value{"volumes": tc.vols})
			resp := &resource.ValidateConfigResponse{}
			v.ValidateResource(context.Background(), resource.ValidateConfigRequest{Config: cfg}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("unknown/null element must defer validation, got %s", pfDiagText(resp.Diagnostics))
			}
		})
	}
}

// ---------------------------------------------------------------------------
// volumes plan modifier (canonical sort + UseState when unconfigured)
// ---------------------------------------------------------------------------

func pfTypesVolume(drive types.String, initial, maximum types.Int64, noPage types.Bool) types.Object {
	return types.ObjectValueMust(pagefileVolumeElementAttrTypes(), map[string]attr.Value{
		"drive_letter":    drive,
		"initial_size_mb": initial,
		"maximum_size_mb": maximum,
		"no_pagefile":     noPage,
	})
}

func pfTypesVolumesList(elems ...types.Object) types.List {
	vals := make([]attr.Value, 0, len(elems))
	for _, e := range elems {
		vals = append(vals, e)
	}
	return types.ListValueMust(pagefileVolumeElementObjectType(), vals)
}

// pfBoolTF renders a types.Bool as a tftypes value for pfConfig/pfPlan
// overrides (null and unknown included).
func pfBoolTF(b types.Bool) tftypes.Value {
	if b.IsUnknown() {
		return tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)
	}
	if b.IsNull() {
		return tftypes.NewValue(tftypes.Bool, nil)
	}
	return tftypes.NewValue(tftypes.Bool, b.ValueBool())
}

// pfApplyVolumesModifier drives the volumes plan modifier with the
// custom-mode (automatic_managed=false) config/plan the framework
// would supply by default.
func pfApplyVolumesModifier(t *testing.T, planned, cfg, stateVal types.List) types.List {
	t.Helper()
	return pfApplyVolumesModifierAuto(t, planned, cfg, stateVal, types.BoolValue(false), types.BoolValue(false))
}

// pfApplyVolumesModifierAuto is pfApplyVolumesModifier with explicit
// config/plan automatic_managed values (F03 mode-switch cases). The
// prior state is the custom-mode pfState default.
func pfApplyVolumesModifierAuto(t *testing.T, planned, cfg, stateVal types.List, autoCfg, autoPlan types.Bool) types.List {
	t.Helper()
	s := windowsPagefileSchemaDefinition(context.Background())
	volAttr, ok := s.Attributes["volumes"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("volumes: expected schema.ListNestedAttribute, got %T", s.Attributes["volumes"])
	}
	for _, mod := range volAttr.PlanModifiers {
		resp := &planmodifier.ListResponse{PlanValue: planned}
		mod.PlanModifyList(context.Background(), planmodifier.ListRequest{
			Path:        path.Root("volumes"),
			ConfigValue: cfg,
			PlanValue:   planned,
			StateValue:  stateVal,
			State:       pfState(t, nil),
			Config:      pfConfig(t, map[string]tftypes.Value{"automatic_managed": pfBoolTF(autoCfg)}),
			Plan:        pfPlan(t, map[string]tftypes.Value{"automatic_managed": pfBoolTF(autoPlan)}),
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("volumes plan modifier diagnostics: %v", resp.Diagnostics)
		}
		planned = resp.PlanValue
	}
	return planned
}

func TestWindowsPagefileVolumesPlanModifier_SortsAndCanonicalises(t *testing.T) {
	planned := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("d"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
		pfTypesVolume(types.StringValue("E:"), types.Int64Null(), types.Int64Null(), types.BoolValue(true)),
		pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
	)
	// Prior state is the sorted canonical list: the F02 guard only
	// admits the sorted/canonical candidate when it matches prior
	// state leaf-for-leaf at each index (a genuine reorder of
	// otherwise unchanged volumes). With no prior state (create) the
	// same candidate would violate core's planned-vs-config rule and
	// is left untouched — see
	// TestWindowsPagefileVolumesPlanModifier_CreateLeavesConfigUntouched.
	prior := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("C:"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
		pfTypesVolume(types.StringValue("D:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
		pfTypesVolume(types.StringValue("E:"), types.Int64Null(), types.Int64Null(), types.BoolValue(true)),
	)
	got := pfApplyVolumesModifier(t, planned, planned, prior)
	vols := pfModelVolumes(t, windowsPagefileModel{Volumes: got})
	if len(vols) != 3 {
		t.Fatalf("volumes = %+v, want 3 elements", vols)
	}
	wantLetters := []string{"C:", "D:", "E:"}
	for i, want := range wantLetters {
		if vols[i].DriveLetter.ValueString() != want {
			t.Errorf("volumes[%d].drive_letter = %q, want canonical %q (sorted)", i, vols[i].DriveLetter.ValueString(), want)
		}
	}
	if vols[0].InitialSizeMB.ValueInt64() != 1024 || vols[0].MaximumSizeMB.ValueInt64() != 2048 {
		t.Errorf("C: sizes = %v/%v, want preserved 1024/2048", vols[0].InitialSizeMB, vols[0].MaximumSizeMB)
	}
	if vols[1].InitialSizeMB.ValueInt64() != 512 || vols[1].MaximumSizeMB.ValueInt64() != 1024 {
		t.Errorf("D: sizes = %v/%v, want preserved 512/1024", vols[1].InitialSizeMB, vols[1].MaximumSizeMB)
	}
	if !vols[2].NoPagefile.ValueBool() || !vols[2].InitialSizeMB.IsNull() {
		t.Errorf("E: no_pagefile element = %+v, want true with null sizes", vols[2])
	}
}

func TestWindowsPagefileVolumesPlanModifier_UseStateWhenUnconfigured(t *testing.T) {
	emptyState := pfTypesVolumesList()
	cfgNull := types.ListNull(pagefileVolumeElementObjectType())
	plannedUnknown := types.ListUnknown(pagefileVolumeElementObjectType())

	// Automatic mode with volumes omitted: the computed list must reuse
	// the known (empty) prior state instead of staying unknown forever.
	got := pfApplyVolumesModifier(t, plannedUnknown, cfgNull, emptyState)
	if got.IsUnknown() || got.IsNull() || len(got.Elements()) != 0 {
		t.Errorf("unconfigured volumes with known state = %v, want the known empty state list", got)
	}

	// Create: no known prior state, so the planned value stays unknown.
	gotCreate := pfApplyVolumesModifier(t, plannedUnknown, cfgNull, types.ListUnknown(pagefileVolumeElementObjectType()))
	if !gotCreate.IsUnknown() {
		t.Errorf("unconfigured volumes on create = %v, want unknown", gotCreate)
	}

	// Known config with an unknown plan (e.g. computed elements pending):
	// the state is NOT substituted — only unconfigured volumes reuse it.
	knownCfg := pfTypesVolumesList(pfTypesVolume(types.StringValue("C:"), types.Int64Value(1), types.Int64Value(2), types.BoolValue(false)))
	gotKnown := pfApplyVolumesModifier(t, plannedUnknown, knownCfg, emptyState)
	if !gotKnown.IsUnknown() {
		t.Errorf("known-config unknown plan = %v, want unknown preserved", gotKnown)
	}
}

func TestWindowsPagefileVolumesPlanModifier_UnknownElementsLeftUntouched(t *testing.T) {
	planned := pfTypesVolumesList(
		pfTypesVolume(types.StringUnknown(), types.Int64Value(512), types.Int64Value(512), types.BoolValue(false)),
		pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
	)
	got := pfApplyVolumesModifier(t, planned, planned, pfTypesVolumesList())
	if !got.Equal(planned) {
		t.Errorf("plan with an unknown drive letter must be left untouched, got %v want %v", got, planned)
	}
}

func TestWindowsPagefileVolumesPlanModifier_SortsWithUnknownSizes(t *testing.T) {
	planned := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("d"), types.Int64Unknown(), types.Int64Value(1024), types.BoolValue(false)),
		pfTypesVolume(types.StringValue("C:"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
	)
	// Prior state matches the sorted candidate leaf-for-leaf
	// (including the unknown D: initial size), so the F02 guard
	// admits the sort exactly as for known sizes.
	prior := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("C:"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
		pfTypesVolume(types.StringValue("D:"), types.Int64Unknown(), types.Int64Value(1024), types.BoolValue(false)),
	)
	got := pfApplyVolumesModifier(t, planned, planned, prior)
	vols := pfModelVolumes(t, windowsPagefileModel{Volumes: got})
	if len(vols) != 2 || vols[0].DriveLetter.ValueString() != "C:" || vols[1].DriveLetter.ValueString() != "D:" {
		t.Fatalf("volumes = %+v, want sorted canonical C:,D: despite the unknown size", vols)
	}
	if !vols[1].InitialSizeMB.IsUnknown() {
		t.Errorf("D: initial size = %v, want unknown preserved", vols[1].InitialSizeMB)
	}
}

// TestWindowsPagefileVolumesPlanModifier_CreateLeavesConfigUntouched
// pins the F02 create path: with no prior state to match (null or
// unknown StateValue on create, or an empty prior automatic list),
// the modifier must not canonicalise "c" to "C:" nor sort an
// unsorted list. Terraform core rejects any planned leaf that
// differs from its config leaf without an exactly equal prior-state
// leaf ("Provider produced invalid plan: planned C: does not match
// config c"), and there is no prior state on create. The configured
// spelling/order therefore stays planned (equal to config); the
// Create state projection preserves the configured spelling (see
// TestWindowsPagefileResource_CreatePreservesDriveSpelling), so the
// next plan converges empty.
func TestWindowsPagefileVolumesPlanModifier_CreateLeavesConfigUntouched(t *testing.T) {
	elemType := pagefileVolumeElementObjectType()
	lowerC := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(1024), types.BoolValue(false)),
	)
	unsortedLower := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("d"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
		pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
	)
	unsortedCanonical := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("D:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
		pfTypesVolume(types.StringValue("C:"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
	)
	cases := []struct {
		name    string
		planned types.List
		state   types.List
	}{
		{"create null state lowercase c", lowerC, types.ListNull(elemType)},
		{"create unknown state lowercase c", lowerC, types.ListUnknown(elemType)},
		{"empty prior state lowercase c", lowerC, pfTypesVolumesList()},
		{"create unsorted lowercase", unsortedLower, types.ListNull(elemType)},
		{"create unsorted canonical", unsortedCanonical, types.ListNull(elemType)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := pfApplyVolumesModifier(t, tc.planned, tc.planned, tc.state)
			if !got.Equal(tc.planned) {
				t.Errorf("create plan = %v, want untouched config %v (planned must equal config)", got, tc.planned)
			}
		})
	}
}

// TestWindowsPagefileVolumesPlanModifier_GenuineChangeNotRewritten
// pins the other half of the F02 guard: a candidate leaf that
// matches neither config nor prior state at its index is never
// planned. A new drive letter is not rewritten to the prior
// canonical letter, and a resize combined with a reorder is left
// entirely untouched even though the sorted drive letters alone
// would match prior state (the size leaf at the landing index
// matches neither config nor prior — core would reject it). A
// resize at the same index with a lowercase spelling still
// canonicalises, because its drive leaf exactly matches prior
// state and its size leaves equal config.
func TestWindowsPagefileVolumesPlanModifier_GenuineChangeNotRewritten(t *testing.T) {
	priorC := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("C:"), types.Int64Value(1024), types.Int64Value(1024), types.BoolValue(false)),
	)
	newDrive := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("d"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
	)
	got := pfApplyVolumesModifier(t, newDrive, newDrive, priorC)
	if !got.Equal(newDrive) {
		t.Errorf("new-drive plan = %v, want untouched config %v", got, newDrive)
	}

	priorCD := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("C:"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
		pfTypesVolume(types.StringValue("D:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
	)
	reorderResize := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("d"), types.Int64Value(999), types.Int64Value(1024), types.BoolValue(false)),
		pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
	)
	got = pfApplyVolumesModifier(t, reorderResize, reorderResize, priorCD)
	if !got.Equal(reorderResize) {
		t.Errorf("reorder+resize plan = %v, want untouched config %v", got, reorderResize)
	}
	// F09: the apply projection for that untouched plan must equal
	// the planned value exactly (the live read-back is sorted
	// canonical [C:, D:]; ordering by plan yields [d 999/1024,
	// c 1024/2048] == planned, or core rejects the apply).
	liveReorder := &winclient.PagefileState{
		MachineID: pfTestMachineID,
		Volumes: []winclient.PagefileVolume{
			{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048},
			{DriveLetter: "D:", InitialSizeMB: 999, MaximumSizeMB: 1024},
		},
	}
	applied, projDiags := pagefileStateToModelPlannedOrder(liveReorder, windowsPagefileModel{Volumes: got})
	if projDiags.HasError() {
		t.Fatalf("reorder+resize projection diagnostics: %v", projDiags)
	}
	if !applied.Volumes.Equal(got) {
		t.Errorf("reorder+resize applied = %v, want exactly the planned value %v (core consistency, F09)", applied.Volumes, got)
	}

	resizeLower := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("c"), types.Int64Value(2048), types.Int64Value(2048), types.BoolValue(false)),
	)
	got = pfApplyVolumesModifier(t, resizeLower, resizeLower, priorC)
	vols := pfModelVolumes(t, windowsPagefileModel{Volumes: got})
	if len(vols) != 1 || vols[0].DriveLetter.ValueString() != "C:" ||
		vols[0].InitialSizeMB.ValueInt64() != 2048 || vols[0].MaximumSizeMB.ValueInt64() != 2048 {
		t.Errorf("same-index resize plan = %+v, want canonical C: 2048/2048 (drive leaf matches prior, sizes equal config)", vols)
	}
}

// TestWindowsPagefileVolumesPlanModifier_ReorderedUpdateStillSorts
// pins the preserved update behaviour: a merely reordered,
// non-canonical-spelling config whose sorted/canonical candidate
// exactly matches prior state is sorted back to prior order, so
// (with ModifyPlan) the plan is empty rather than a reorder diff.
func TestWindowsPagefileVolumesPlanModifier_ReorderedUpdateStillSorts(t *testing.T) {
	prior := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("C:"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
		pfTypesVolume(types.StringValue("D:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
	)
	planned := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("d"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
		pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
	)
	got := pfApplyVolumesModifier(t, planned, planned, prior)
	vols := pfModelVolumes(t, windowsPagefileModel{Volumes: got})
	if len(vols) != 2 || vols[0].DriveLetter.ValueString() != "C:" || vols[1].DriveLetter.ValueString() != "D:" {
		t.Fatalf("volumes = %+v, want sorted canonical C:,D: matching prior state", vols)
	}
	if vols[0].InitialSizeMB.ValueInt64() != 1024 || vols[0].MaximumSizeMB.ValueInt64() != 2048 ||
		vols[1].InitialSizeMB.ValueInt64() != 512 || vols[1].MaximumSizeMB.ValueInt64() != 1024 {
		t.Errorf("sizes = %+v, want per-drive sizes preserved through the sort", vols)
	}
}

// TestWindowsPagefileVolumesPlanModifier_CreateProjectionSecondPassConverges
// pins the chained F02+F09 trace end to end: a create with an
// unsorted, non-canonical config ([d, c]) leaves the plan equal to
// config, the Create projection must then equal the PLANNED value
// exactly ([d, c] — F09: applied must equal planned or core rejects
// the apply as inconsistent), the intervening Read refresh sorts
// state to [c, d], and the second modifier pass (config [d, c] vs
// that refreshed prior state) must rebuild the prior state exactly
// via the prior-spelling fallback — the canonical candidate
// [C:, D:] matches neither config leaf0 ("d") nor prior leaf0 ("c"),
// so without the fallback the reorder diff would repeat forever.
func TestWindowsPagefileVolumesPlanModifier_CreateProjectionSecondPassConverges(t *testing.T) {
	configList := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("d"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
		pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
	)

	// Create pass: no prior state, so nothing may be rewritten.
	gotCreate := pfApplyVolumesModifier(t, configList, configList, types.ListNull(pagefileVolumeElementObjectType()))
	if !gotCreate.Equal(configList) {
		t.Fatalf("create plan = %v, want untouched config %v", gotCreate, configList)
	}

	// Create projection, exactly as Create builds it from the plan
	// (F09 planned-order projection): the live host reports sorted
	// canonical letters, but applied state must equal the planned
	// value element-for-element, preserving the configured
	// spellings and the planned order [d, c].
	live := &winclient.PagefileState{
		MachineID: pfTestMachineID,
		Volumes: []winclient.PagefileVolume{
			{DriveLetter: "D:", InitialSizeMB: 512, MaximumSizeMB: 1024},
			{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048},
		},
	}
	projected, diags := pagefileStateToModelPlannedOrder(live, windowsPagefileModel{Volumes: gotCreate})
	if diags.HasError() {
		t.Fatalf("create projection diagnostics: %v", diags)
	}
	if !projected.Volumes.Equal(gotCreate) {
		t.Fatalf("applied state = %v, want exactly the planned value %v (core consistency, F09)", projected.Volumes, gotCreate)
	}
	projVols := pfModelVolumes(t, projected)
	if len(projVols) != 2 || projVols[0].DriveLetter.ValueString() != "d" ||
		projVols[0].InitialSizeMB.ValueInt64() != 512 || projVols[0].MaximumSizeMB.ValueInt64() != 1024 ||
		projVols[1].DriveLetter.ValueString() != "c" ||
		projVols[1].InitialSizeMB.ValueInt64() != 1024 || projVols[1].MaximumSizeMB.ValueInt64() != 2048 {
		t.Fatalf("projected state volumes = %+v, want planned-order spelling-preserved [d 512/1024, c 1024/2048]", projVols)
	}

	// Intervening refresh: Read sorts state canonically, preserving
	// the spellings recorded by the apply.
	refreshed, diags := pagefileStateToModel(live, projected)
	if diags.HasError() {
		t.Fatalf("refresh projection diagnostics: %v", diags)
	}
	refVols := pfModelVolumes(t, refreshed)
	if len(refVols) != 2 || refVols[0].DriveLetter.ValueString() != "c" ||
		refVols[0].InitialSizeMB.ValueInt64() != 1024 || refVols[0].MaximumSizeMB.ValueInt64() != 2048 ||
		refVols[1].DriveLetter.ValueString() != "d" ||
		refVols[1].InitialSizeMB.ValueInt64() != 512 || refVols[1].MaximumSizeMB.ValueInt64() != 1024 {
		t.Fatalf("refreshed state volumes = %+v, want sorted spelling-preserved [c 1024/2048, d 512/1024]", refVols)
	}

	// Second plan: the modifier must converge planned == refreshed
	// prior state (and stay stable when the same pass runs again).
	gotSecond := pfApplyVolumesModifier(t, configList, configList, refreshed.Volumes)
	if !gotSecond.Equal(refreshed.Volumes) {
		t.Errorf("second-pass plan = %v, want refreshed prior state %v (spelling-preserved sorted fallback)", gotSecond, refreshed.Volumes)
	}
	gotThird := pfApplyVolumesModifier(t, configList, configList, refreshed.Volumes)
	if !gotThird.Equal(refreshed.Volumes) {
		t.Errorf("third-pass plan = %v, want refreshed prior state %v (stable, no perpetual reorder diff)", gotThird, refreshed.Volumes)
	}
}

// TestWindowsPagefileVolumesF09_AppliedEqualsPlanned chains
// modifier -> apply projection -> core-consistency assertion
// (applied volumes Equal planned volumes element-for-element) for
// every F09 arm, using the exact live repro shapes. The cycle-1 F02
// tests chained modifier->projection->modifier without this
// assertion and shipped F09: the sorted projection mismatched the
// config-order plan and core rejected the apply even though the host
// write had landed. Refresh convergence is asserted separately by
// simulating the intervening sorted Read.
func TestWindowsPagefileVolumesF09_AppliedEqualsPlanned(t *testing.T) {
	elemType := pagefileVolumeElementObjectType()

	// assertAppliedEqualsPlanned projects live (the sorted canonical
	// read-back a successful Set returns) through the Create/Update
	// planned-order projection and asserts applied == planned.
	assertAppliedEqualsPlanned := func(t *testing.T, live *winclient.PagefileState, planned types.List) windowsPagefileModel {
		t.Helper()
		applied, diags := pagefileStateToModelPlannedOrder(live, windowsPagefileModel{Volumes: planned})
		if diags.HasError() {
			t.Fatalf("apply projection diagnostics: %v", diags)
		}
		if !applied.Volumes.Equal(planned) {
			t.Fatalf("applied volumes = %v, want exactly the planned value %v (core consistency, F09)", applied.Volumes, planned)
		}
		return applied
	}
	// assertRefreshConverges simulates the next plan's refresh: Read
	// sorts the applied state, and the modifier must then plan
	// exactly that refreshed state for the unchanged configuration.
	assertRefreshConverges := func(t *testing.T, live *winclient.PagefileState, applied windowsPagefileModel, configList types.List) windowsPagefileModel {
		t.Helper()
		refreshed, diags := pagefileStateToModel(live, applied)
		if diags.HasError() {
			t.Fatalf("refresh projection diagnostics: %v", diags)
		}
		second := pfApplyVolumesModifier(t, configList, configList, refreshed.Volumes)
		if !second.Equal(refreshed.Volumes) {
			t.Fatalf("second-pass plan = %v, want refreshed prior state %v (no perpetual reorder diff)", second, refreshed.Volumes)
		}
		return refreshed
	}

	t.Run("create unsorted canonical E,C (minimal repro)", func(t *testing.T) {
		configList := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("E:"), types.Int64Value(256), types.Int64Value(512), types.BoolValue(false)),
			pfTypesVolume(types.StringValue("C:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
		)
		planned := pfApplyVolumesModifier(t, configList, configList, types.ListNull(elemType))
		if !planned.Equal(configList) {
			t.Fatalf("create plan = %v, want untouched config %v", planned, configList)
		}
		live := &winclient.PagefileState{
			MachineID: pfTestMachineID,
			Volumes: []winclient.PagefileVolume{
				{DriveLetter: "C:", InitialSizeMB: 512, MaximumSizeMB: 1024},
				{DriveLetter: "E:", InitialSizeMB: 256, MaximumSizeMB: 512},
			},
		}
		applied := assertAppliedEqualsPlanned(t, live, planned)
		assertRefreshConverges(t, live, applied, configList)
	})

	t.Run("create unsorted noncanonical e:,c (scenario 02)", func(t *testing.T) {
		configList := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("e:"), types.Int64Value(256), types.Int64Value(512), types.BoolValue(false)),
			pfTypesVolume(types.StringValue("c"), types.Int64Value(768), types.Int64Value(1536), types.BoolValue(false)),
		)
		planned := pfApplyVolumesModifier(t, configList, configList, types.ListNull(elemType))
		if !planned.Equal(configList) {
			t.Fatalf("create plan = %v, want untouched config %v", planned, configList)
		}
		live := &winclient.PagefileState{
			MachineID: pfTestMachineID,
			Volumes: []winclient.PagefileVolume{
				{DriveLetter: "C:", InitialSizeMB: 768, MaximumSizeMB: 1536},
				{DriveLetter: "E:", InitialSizeMB: 256, MaximumSizeMB: 512},
			},
		}
		applied := assertAppliedEqualsPlanned(t, live, planned)
		refreshed := assertRefreshConverges(t, live, applied, configList)
		if vols := pfModelVolumes(t, refreshed); len(vols) != 2 ||
			vols[0].DriveLetter.ValueString() != "c" || vols[1].DriveLetter.ValueString() != "e:" {
			t.Fatalf("refreshed volumes = %+v, want sorted spelling-preserved [c, e:]", vols)
		}
	})

	t.Run("update reorder only sorts to prior", func(t *testing.T) {
		prior := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("C:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
			pfTypesVolume(types.StringValue("D:"), types.Int64Value(256), types.Int64Value(512), types.BoolValue(false)),
		)
		configList := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("d"), types.Int64Value(256), types.Int64Value(512), types.BoolValue(false)),
			pfTypesVolume(types.StringValue("c"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
		)
		planned := pfApplyVolumesModifier(t, configList, configList, prior)
		if !planned.Equal(prior) {
			t.Fatalf("reorder-only plan = %v, want prior state %v (whole-list exemption)", planned, prior)
		}
		live := &winclient.PagefileState{
			MachineID: pfTestMachineID,
			Volumes: []winclient.PagefileVolume{
				{DriveLetter: "C:", InitialSizeMB: 512, MaximumSizeMB: 1024},
				{DriveLetter: "D:", InitialSizeMB: 256, MaximumSizeMB: 512},
			},
		}
		assertAppliedEqualsPlanned(t, live, planned)
	})

	t.Run("update reorder+resize E,C (scenario 11)", func(t *testing.T) {
		prior := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("C:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
			pfTypesVolume(types.StringValue("E:"), types.Int64Value(256), types.Int64Value(512), types.BoolValue(false)),
		)
		configList := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("E:"), types.Int64Value(256), types.Int64Value(768), types.BoolValue(false)),
			pfTypesVolume(types.StringValue("C:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
		)
		planned := pfApplyVolumesModifier(t, configList, configList, prior)
		if !planned.Equal(configList) {
			t.Fatalf("reorder+resize plan = %v, want untouched config %v", planned, configList)
		}
		live := &winclient.PagefileState{
			MachineID: pfTestMachineID,
			Volumes: []winclient.PagefileVolume{
				{DriveLetter: "C:", InitialSizeMB: 512, MaximumSizeMB: 1024},
				{DriveLetter: "E:", InitialSizeMB: 256, MaximumSizeMB: 768},
			},
		}
		applied := assertAppliedEqualsPlanned(t, live, planned)
		assertRefreshConverges(t, live, applied, configList)
	})

	t.Run("update resize only sorted config", func(t *testing.T) {
		prior := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("C:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
			pfTypesVolume(types.StringValue("E:"), types.Int64Value(256), types.Int64Value(512), types.BoolValue(false)),
		)
		configList := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("C:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
			pfTypesVolume(types.StringValue("E:"), types.Int64Value(256), types.Int64Value(768), types.BoolValue(false)),
		)
		planned := pfApplyVolumesModifier(t, configList, configList, prior)
		if !planned.Equal(configList) {
			t.Fatalf("resize-only plan = %v, want config %v", planned, configList)
		}
		live := &winclient.PagefileState{
			MachineID: pfTestMachineID,
			Volumes: []winclient.PagefileVolume{
				{DriveLetter: "C:", InitialSizeMB: 512, MaximumSizeMB: 1024},
				{DriveLetter: "E:", InitialSizeMB: 256, MaximumSizeMB: 768},
			},
		}
		assertAppliedEqualsPlanned(t, live, planned)
	})

	t.Run("create unsorted with no_pagefile element", func(t *testing.T) {
		configList := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("D:"), types.Int64Null(), types.Int64Null(), types.BoolValue(true)),
			pfTypesVolume(types.StringValue("C:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
		)
		planned := pfApplyVolumesModifier(t, configList, configList, types.ListNull(elemType))
		if !planned.Equal(configList) {
			t.Fatalf("create plan = %v, want untouched config %v", planned, configList)
		}
		// The live read-back carries only the sized C: entry; the
		// merged no_pagefile element must take its planned position
		// (index 0), not the sorted position the old projection used.
		live := &winclient.PagefileState{
			MachineID: pfTestMachineID,
			Volumes: []winclient.PagefileVolume{
				{DriveLetter: "C:", InitialSizeMB: 512, MaximumSizeMB: 1024},
			},
		}
		assertAppliedEqualsPlanned(t, live, planned)
	})

	t.Run("planned-order extras appended sorted", func(t *testing.T) {
		// A read-back element absent from the plan (out-of-band drift)
		// is appended after the planned positions in sorted order, so
		// drift still surfaces instead of being hidden.
		planned := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("E:"), types.Int64Value(256), types.Int64Value(512), types.BoolValue(false)),
		)
		live := &winclient.PagefileState{
			MachineID: pfTestMachineID,
			Volumes: []winclient.PagefileVolume{
				{DriveLetter: "D:", InitialSizeMB: 512, MaximumSizeMB: 512},
				{DriveLetter: "E:", InitialSizeMB: 256, MaximumSizeMB: 512},
				{DriveLetter: "C:", InitialSizeMB: 512, MaximumSizeMB: 1024},
			},
		}
		applied, diags := pagefileStateToModelPlannedOrder(live, windowsPagefileModel{Volumes: planned})
		if diags.HasError() {
			t.Fatalf("projection diagnostics: %v", diags)
		}
		vols := pfModelVolumes(t, applied)
		if len(vols) != 3 || vols[0].DriveLetter.ValueString() != "E:" ||
			vols[1].DriveLetter.ValueString() != "C:" || vols[2].DriveLetter.ValueString() != "D:" {
			t.Fatalf("volumes = %+v, want planned E: first, then sorted extras [C:, D:]", vols)
		}
	})

	t.Run("automatic switch plans and applies empty", func(t *testing.T) {
		priorCustom := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("C:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
		)
		planned := pfApplyVolumesModifierAuto(t, types.ListUnknown(elemType), types.ListNull(elemType), priorCustom, types.BoolValue(true), types.BoolValue(true))
		if planned.IsNull() || planned.IsUnknown() || len(planned.Elements()) != 0 {
			t.Fatalf("automatic-switch plan = %v, want the known empty list", planned)
		}
		assertAppliedEqualsPlanned(t, okPagefileAutomaticState(), planned)
	})

	t.Run("import stays sorted", func(t *testing.T) {
		live := &winclient.PagefileState{
			MachineID: pfTestMachineID,
			Volumes: []winclient.PagefileVolume{
				{DriveLetter: "E:", InitialSizeMB: 256, MaximumSizeMB: 512},
				{DriveLetter: "C:", InitialSizeMB: 512, MaximumSizeMB: 1024},
			},
		}
		imported, diags := pagefileStateToModel(live, windowsPagefileModel{})
		if diags.HasError() {
			t.Fatalf("import projection diagnostics: %v", diags)
		}
		want := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("C:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
			pfTypesVolume(types.StringValue("E:"), types.Int64Value(256), types.Int64Value(512), types.BoolValue(false)),
		)
		if !imported.Volumes.Equal(want) {
			t.Fatalf("imported volumes = %v, want sorted canonical %v", imported.Volumes, want)
		}
	})

	t.Run("datasource stays sorted", func(t *testing.T) {
		fake := &fakePagefileClient{readOut: &winclient.PagefileState{
			MachineID: pfTestMachineID,
			Volumes: []winclient.PagefileVolume{
				{DriveLetter: "E:", InitialSizeMB: 256, MaximumSizeMB: 512},
				{DriveLetter: "C:", InitialSizeMB: 512, MaximumSizeMB: 1024},
			},
		}}
		d := &windowsPagefileDataSource{client: fake}
		resp := pfDSDoRead(t, d, pfDSConfig(t))
		if resp.Diagnostics.HasError() {
			t.Fatalf("datasource Read diags: %s", pfDiagText(resp.Diagnostics))
		}
		vols := pfDSVolumes(t, pfDSModel(t, resp))
		if len(vols) != 2 || vols[0].DriveLetter.ValueString() != "C:" || vols[1].DriveLetter.ValueString() != "E:" {
			t.Fatalf("datasource volumes = %+v, want sorted canonical [C:, E:]", vols)
		}
	})
}

// TestWindowsPagefileResource_F09CreateUpdateAppliedEqualsPlanned
// drives the real Create/Update handlers with a fake client whose
// Set returns the sorted canonical read-back, and asserts the state
// each handler writes equals the planned volumes value presented to
// it — the handler-level core-consistency check for the F09 arms
// (including the exact live repro shapes). The projection-level
// wiring alone would not prove Create/Update use the planned-order
// projection.
func TestWindowsPagefileResource_F09CreateUpdateAppliedEqualsPlanned(t *testing.T) {
	sized := func(drive string, initial, maximum int64) pfVolSpec {
		return pfVolSpec{drive: drive, initial: pfI64p(initial), maximum: pfI64p(maximum)}
	}
	liveCustom := func(vols ...winclient.PagefileVolume) *winclient.PagefileState {
		return &winclient.PagefileState{MachineID: pfTestMachineID, Volumes: vols}
	}
	for _, tc := range []struct {
		name      string
		update    bool
		planAuto  bool
		planVols  []pfVolSpec
		priorVols []pfVolSpec
		setOut    *winclient.PagefileState
	}{
		{
			name:     "create unsorted canonical E,C",
			planVols: []pfVolSpec{sized("E:", 256, 512), sized("C:", 512, 1024)},
			setOut: liveCustom(
				winclient.PagefileVolume{DriveLetter: "C:", InitialSizeMB: 512, MaximumSizeMB: 1024},
				winclient.PagefileVolume{DriveLetter: "E:", InitialSizeMB: 256, MaximumSizeMB: 512},
			),
		},
		{
			name:     "create unsorted noncanonical e:,c",
			planVols: []pfVolSpec{sized("e:", 256, 512), sized("c", 768, 1536)},
			setOut: liveCustom(
				winclient.PagefileVolume{DriveLetter: "C:", InitialSizeMB: 768, MaximumSizeMB: 1536},
				winclient.PagefileVolume{DriveLetter: "E:", InitialSizeMB: 256, MaximumSizeMB: 512},
			),
		},
		{
			name:      "update reorder only planned sorted prior",
			update:    true,
			planVols:  []pfVolSpec{sized("C:", 512, 1024), sized("D:", 256, 512)},
			priorVols: []pfVolSpec{sized("C:", 512, 1024), sized("D:", 256, 512)},
			setOut: liveCustom(
				winclient.PagefileVolume{DriveLetter: "C:", InitialSizeMB: 512, MaximumSizeMB: 1024},
				winclient.PagefileVolume{DriveLetter: "D:", InitialSizeMB: 256, MaximumSizeMB: 512},
			),
		},
		{
			name:      "update reorder+resize E,C",
			update:    true,
			planVols:  []pfVolSpec{sized("E:", 256, 768), sized("C:", 512, 1024)},
			priorVols: []pfVolSpec{sized("C:", 512, 1024), sized("E:", 256, 512)},
			setOut: liveCustom(
				winclient.PagefileVolume{DriveLetter: "C:", InitialSizeMB: 512, MaximumSizeMB: 1024},
				winclient.PagefileVolume{DriveLetter: "E:", InitialSizeMB: 256, MaximumSizeMB: 768},
			),
		},
		{
			name:      "update resize only sorted config",
			update:    true,
			planVols:  []pfVolSpec{sized("C:", 512, 1024), sized("E:", 256, 768)},
			priorVols: []pfVolSpec{sized("C:", 512, 1024), sized("E:", 256, 512)},
			setOut: liveCustom(
				winclient.PagefileVolume{DriveLetter: "C:", InitialSizeMB: 512, MaximumSizeMB: 1024},
				winclient.PagefileVolume{DriveLetter: "E:", InitialSizeMB: 256, MaximumSizeMB: 768},
			),
		},
		{
			name:      "update automatic switch empty volumes",
			update:    true,
			planAuto:  true,
			planVols:  nil,
			priorVols: []pfVolSpec{sized("C:", 512, 1024)},
			setOut:    okPagefileAutomaticState(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			over := map[string]tftypes.Value{"volumes": pfVolumesValue(tc.planVols)}
			if tc.planAuto {
				over["automatic_managed"] = tftypes.NewValue(tftypes.Bool, true)
			}
			plan := pfPlan(t, over)
			var plannedModel windowsPagefileModel
			if diags := plan.Get(context.Background(), &plannedModel); diags.HasError() {
				t.Fatalf("planned model decode: %v", diags)
			}
			fc := &fakePagefileClient{setOut: tc.setOut}
			r := &windowsPagefileResource{pagefile: fc}
			resp := &resource.CreateResponse{State: pfState(t, nil)}
			var respUpdate *resource.UpdateResponse
			if tc.update {
				respUpdate = &resource.UpdateResponse{State: pfState(t, nil)}
				r.Update(context.Background(), resource.UpdateRequest{
					Plan: plan,
					State: pfState(t, map[string]tftypes.Value{
						"volumes": pfVolumesValue(tc.priorVols),
					}),
				}, respUpdate)
				if respUpdate.Diagnostics.HasError() {
					t.Fatalf("Update diags: %s", pfDiagText(respUpdate.Diagnostics))
				}
			} else {
				r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
				if resp.Diagnostics.HasError() {
					t.Fatalf("Create diags: %s", pfDiagText(resp.Diagnostics))
				}
			}
			if fc.setCalls != 1 {
				t.Fatalf("Set calls = %d, want 1", fc.setCalls)
			}
			var m windowsPagefileModel
			appliedState := resp.State
			if tc.update {
				appliedState = respUpdate.State
			}
			if diags := appliedState.Get(context.Background(), &m); diags.HasError() {
				t.Fatalf("applied state decode: %v", diags)
			}
			if !m.Volumes.Equal(plannedModel.Volumes) {
				t.Fatalf("applied volumes = %v, want exactly the planned value %v (core consistency, F09)", m.Volumes, plannedModel.Volumes)
			}
		})
	}
}

// TestWindowsPagefileResource_ReadSortsUnsortedAppliedState pins the
// refresh half of F09: a state recorded in planned (unsorted) order by
// a Create/Update apply is sorted canonically by the next Read, which
// is what lets the plan modifier converge the unchanged configuration
// to the refreshed state on the following plan.
func TestWindowsPagefileResource_ReadSortsUnsortedAppliedState(t *testing.T) {
	fc := &fakePagefileClient{readOut: &winclient.PagefileState{
		MachineID: pfTestMachineID,
		Volumes: []winclient.PagefileVolume{
			{DriveLetter: "C:", InitialSizeMB: 512, MaximumSizeMB: 1024},
			{DriveLetter: "E:", InitialSizeMB: 256, MaximumSizeMB: 512},
		},
	}}
	r := &windowsPagefileResource{pagefile: fc}
	prior := pfState(t, map[string]tftypes.Value{
		"volumes": pfVolumesValue([]pfVolSpec{
			{drive: "E:", initial: pfI64p(256), maximum: pfI64p(512)},
			{drive: "C:", initial: pfI64p(512), maximum: pfI64p(1024)},
		}),
	})
	resp := &resource.ReadResponse{State: pfState(t, nil)}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %s", pfDiagText(resp.Diagnostics))
	}
	var m windowsPagefileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	vols := pfModelVolumes(t, m)
	if len(vols) != 2 || vols[0].DriveLetter.ValueString() != "C:" || vols[1].DriveLetter.ValueString() != "E:" {
		t.Fatalf("refreshed volumes = %+v, want sorted canonical [C:, E:]", vols)
	}
}

// TestWindowsPagefileVolumesPlanModifier_SpellingPreservedFallback
// pins the candidates behind the canonical one: the prior-spelling
// candidate borrows the prior drive_letter spelling at each landing
// index when the canonical letters match, so a config whose spelling
// or order differs from a non-canonical prior state still plans
// exactly the prior state when nothing semantically changed; a
// genuine reorder+resize against such a prior state is still left
// untouched (every fallback goes through the same guard).
func TestWindowsPagefileVolumesPlanModifier_SpellingPreservedFallback(t *testing.T) {
	t.Run("prior spelling borrowed over upper-case unsorted config", func(t *testing.T) {
		prior := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
			pfTypesVolume(types.StringValue("d"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
		)
		configList := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("D:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
			pfTypesVolume(types.StringValue("C:"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
		)
		got := pfApplyVolumesModifier(t, configList, configList, prior)
		if !got.Equal(prior) {
			t.Errorf("plan = %v, want prior state %v via prior-spelling fallback", got, prior)
		}
	})

	t.Run("single spelling-only change borrows prior spelling", func(t *testing.T) {
		prior := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(1024), types.BoolValue(false)),
		)
		configList := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("C"), types.Int64Value(1024), types.Int64Value(1024), types.BoolValue(false)),
		)
		got := pfApplyVolumesModifier(t, configList, configList, prior)
		if !got.Equal(prior) {
			t.Errorf("plan = %v, want prior state %v via prior-spelling fallback", got, prior)
		}
	})

	t.Run("genuine reorder resize against lower-case prior rejected", func(t *testing.T) {
		prior := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
			pfTypesVolume(types.StringValue("d"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
		)
		configList := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("d"), types.Int64Value(999), types.Int64Value(1024), types.BoolValue(false)),
			pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
		)
		got := pfApplyVolumesModifier(t, configList, configList, prior)
		if !got.Equal(configList) {
			t.Errorf("plan = %v, want untouched config %v (genuine change must not be rewritten to prior)", got, configList)
		}
	})

	t.Run("new drive against lower-case prior leaves config", func(t *testing.T) {
		prior := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
		)
		configList := pfTypesVolumesList(
			pfTypesVolume(types.StringValue("d"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
		)
		got := pfApplyVolumesModifier(t, configList, configList, prior)
		if !got.Equal(configList) {
			t.Errorf("plan = %v, want untouched config %v", got, configList)
		}
	})
}

// TestWindowsPagefileVolumesPlanModifier_NullNoPagefileConfigException
// pins the computed-null exception in the F02 guard at modifier level:
// config drive_letter "c" with no_pagefile unset (null in raw config),
// planned no_pagefile filled to false by the schema default, prior
// state canonical "C:" — the canonical candidate is admitted (drive
// leaf via prior state, no_pagefile leaf via the null-config
// exception).
func TestWindowsPagefileVolumesPlanModifier_NullNoPagefileConfigException(t *testing.T) {
	planned := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(1024), types.BoolValue(false)),
	)
	cfg := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(1024), types.BoolNull()),
	)
	prior := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("C:"), types.Int64Value(1024), types.Int64Value(1024), types.BoolValue(false)),
	)
	got := pfApplyVolumesModifier(t, planned, cfg, prior)
	if !got.Equal(prior) {
		t.Errorf("plan = %v, want prior state %v (null no_pagefile config leaf must not block admission)", got, prior)
	}
}

// TestPagefileVolumesCandidateAllowed_NullNoPagefileException isolates
// the guard exception directly: candidate no_pagefile=false against a
// null config leaf is admitted even when the prior leaf differs (true),
// because core allows a computed default to fill a null config leaf —
// while the same candidate against a non-null config leaf (true) is
// rejected.
func TestPagefileVolumesCandidateAllowed_NullNoPagefileException(t *testing.T) {
	candidate := []types.Object{
		pfTypesVolume(types.StringValue("C:"), types.Int64Value(1024), types.Int64Value(1024), types.BoolValue(false)),
	}
	configNull := []types.Object{
		pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(1024), types.BoolNull()),
	}
	stateTrue := []types.Object{
		pfTypesVolume(types.StringValue("C:"), types.Int64Value(1024), types.Int64Value(1024), types.BoolValue(true)),
	}
	if !pagefileVolumesCandidateAllowed(candidate, configNull, stateTrue, []bool{true}, []bool{true}) {
		t.Error("candidate with no_pagefile=false vs null config leaf must be admitted via the computed-null exception")
	}
	configTrue := []types.Object{
		pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(1024), types.BoolValue(true)),
	}
	if pagefileVolumesCandidateAllowed(candidate, configTrue, stateTrue, []bool{true}, []bool{true}) {
		t.Error("candidate with no_pagefile=false vs non-null config leaf true must be rejected")
	}
}

func TestWindowsPagefileVolumesPlanModifier_InvalidOrNullElementsLeftUntouched(t *testing.T) {
	// Elements that cannot be canonicalised (invalid or null drive
	// letter, null/unknown object) must be left exactly as planned:
	// validation/apply surfaces the real problem instead of a sorted
	// or half-canonicalised list masking it.
	cases := []struct {
		name    string
		planned types.List
	}{
		{
			name: "invalid drive letter",
			planned: pfTypesVolumesList(
				pfTypesVolume(types.StringValue("d"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
				pfTypesVolume(types.StringValue("CC"), types.Int64Value(1), types.Int64Value(2), types.BoolValue(false)),
			),
		},
		{
			name: "null drive letter",
			planned: pfTypesVolumesList(
				pfTypesVolume(types.StringValue("d"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
				pfTypesVolume(types.StringNull(), types.Int64Value(1), types.Int64Value(2), types.BoolValue(false)),
			),
		},
		{
			name: "null object element",
			planned: pfTypesVolumesList(
				pfTypesVolume(types.StringValue("d"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
				types.ObjectNull(pagefileVolumeElementAttrTypes()),
			),
		},
		{
			name: "unknown object element",
			planned: pfTypesVolumesList(
				pfTypesVolume(types.StringValue("d"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
				types.ObjectUnknown(pagefileVolumeElementAttrTypes()),
			),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := pfApplyVolumesModifier(t, tc.planned, tc.planned, pfTypesVolumesList())
			if !got.Equal(tc.planned) {
				t.Errorf("plan must be left untouched, got %v want %v", got, tc.planned)
			}
		})
	}
}

func TestWindowsPagefileVolumesPlanModifier_NullPlanReusesStateAndEmptyStaysEmpty(t *testing.T) {
	mod := windowsPagefileVolumesPlanModifierFunc()
	if mod.Description(context.Background()) == "" || mod.MarkdownDescription(context.Background()) == "" {
		t.Error("plan modifier descriptions must not be empty")
	}
	elemType := pagefileVolumeElementObjectType()
	knownState := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("C:"), types.Int64Value(1024), types.Int64Value(2048), types.BoolValue(false)),
	)
	cfgNull := types.ListNull(elemType)

	// Unconfigured volumes with a null (not just unknown) planned value
	// also reuse the known prior state.
	got := pfApplyVolumesModifier(t, types.ListNull(elemType), cfgNull, knownState)
	if !got.Equal(knownState) {
		t.Errorf("null plan with known state = %v, want the prior state %v", got, knownState)
	}

	// Unconfigured volumes with a null prior state stay unknown: there
	// is nothing to reuse (Create path).
	gotCreate := pfApplyVolumesModifier(t, types.ListUnknown(elemType), cfgNull, types.ListNull(elemType))
	if !gotCreate.IsUnknown() {
		t.Errorf("null state on create = %v, want unknown preserved", gotCreate)
	}

	// An explicitly empty planned list stays empty (no elements to sort).
	gotEmpty := pfApplyVolumesModifier(t, pfTypesVolumesList(), pfTypesVolumesList(), knownState)
	if gotEmpty.IsNull() || gotEmpty.IsUnknown() || len(gotEmpty.Elements()) != 0 {
		t.Errorf("empty planned volumes = %v, want the empty list", gotEmpty)
	}
}

// TestWindowsPagefileVolumesPlanModifier_AutomaticSwitchPlansEmpty pins
// F03: flipping custom -> automatic by omitting volumes (config null,
// planned unknown, prior state a non-empty custom list) must plan the
// empty list when automatic_managed is true — reusing the prior custom
// entries planned automatic_managed=true with volumes=[...], which
// apply then rejected with automatic_managed_conflict. Custom mode
// still reuses prior state, a null automatic_managed takes the schema
// default false (reuse), and an unknown automatic_managed leaves the
// planned value untouched.
func TestWindowsPagefileVolumesPlanModifier_AutomaticSwitchPlansEmpty(t *testing.T) {
	priorCustom := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("C:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
	)
	cfgNull := types.ListNull(pagefileVolumeElementObjectType())
	plannedUnknown := types.ListUnknown(pagefileVolumeElementObjectType())

	// Custom -> automatic: known true in config (and plan) plans the
	// typed empty list regardless of the prior custom state.
	got := pfApplyVolumesModifierAuto(t, plannedUnknown, cfgNull, priorCustom, types.BoolValue(true), types.BoolValue(true))
	if got.IsNull() || got.IsUnknown() || len(got.Elements()) != 0 {
		t.Errorf("custom->automatic unconfigured volumes = %v, want the known empty list", got)
	}

	// Custom mode still reuses the prior state volumes.
	gotCustom := pfApplyVolumesModifierAuto(t, plannedUnknown, cfgNull, priorCustom, types.BoolValue(false), types.BoolValue(false))
	if !gotCustom.Equal(priorCustom) {
		t.Errorf("custom unconfigured volumes = %v, want prior state %v", gotCustom, priorCustom)
	}

	// Null automatic_managed in config takes the schema default false:
	// reuse prior state (the plan-side default false agrees).
	gotNullAuto := pfApplyVolumesModifierAuto(t, plannedUnknown, cfgNull, priorCustom, types.BoolNull(), types.BoolValue(false))
	if !gotNullAuto.Equal(priorCustom) {
		t.Errorf("null automatic_managed unconfigured volumes = %v, want prior state %v", gotNullAuto, priorCustom)
	}

	// Unknown automatic_managed (e.g. from a not-yet-known variable):
	// undecidable, so the planned value is left untouched.
	gotUnknown := pfApplyVolumesModifierAuto(t, plannedUnknown, cfgNull, priorCustom, types.BoolUnknown(), types.BoolUnknown())
	if !gotUnknown.IsUnknown() {
		t.Errorf("unknown automatic_managed unconfigured volumes = %v, want unknown preserved", gotUnknown)
	}

	// Already-automatic state stays the known empty list.
	gotAuto := pfApplyVolumesModifierAuto(t, plannedUnknown, cfgNull, pfTypesVolumesList(), types.BoolValue(true), types.BoolValue(true))
	if gotAuto.IsNull() || gotAuto.IsUnknown() || len(gotAuto.Elements()) != 0 {
		t.Errorf("already-automatic unconfigured volumes = %v, want the known empty list", gotAuto)
	}
}

// TestWindowsPagefileVolumesPlanModifier_AutomaticPlanFallback pins the
// sibling-resolution fallbacks behind F03: when the config carries no
// readable automatic_managed (bare request, no config schema), the
// plan value decides; when neither config nor plan is readable the
// planned value is left untouched rather than guessed.
func TestWindowsPagefileVolumesPlanModifier_AutomaticPlanFallback(t *testing.T) {
	priorCustom := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("C:"), types.Int64Value(512), types.Int64Value(1024), types.BoolValue(false)),
	)
	cfgNull := types.ListNull(pagefileVolumeElementObjectType())
	plannedUnknown := types.ListUnknown(pagefileVolumeElementObjectType())
	mod := windowsPagefileVolumesPlanModifierFunc()
	ctx := context.Background()

	run := func(req planmodifier.ListRequest) types.List {
		t.Helper()
		resp := &planmodifier.ListResponse{PlanValue: req.PlanValue}
		mod.PlanModifyList(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("volumes plan modifier diagnostics: %v", resp.Diagnostics)
		}
		return resp.PlanValue
	}

	// No config schema, plan automatic_managed=true: plan decides.
	got := run(planmodifier.ListRequest{
		Path:        path.Root("volumes"),
		ConfigValue: cfgNull,
		PlanValue:   plannedUnknown,
		StateValue:  priorCustom,
		State:       pfState(t, nil),
		Plan:        pfPlan(t, map[string]tftypes.Value{"automatic_managed": tftypes.NewValue(tftypes.Bool, true)}),
	})
	if got.IsNull() || got.IsUnknown() || len(got.Elements()) != 0 {
		t.Errorf("plan-fallback automatic volumes = %v, want the known empty list", got)
	}

	// Neither config nor plan readable: untouched unknown.
	gotBare := run(planmodifier.ListRequest{
		Path:        path.Root("volumes"),
		ConfigValue: cfgNull,
		PlanValue:   plannedUnknown,
		StateValue:  priorCustom,
		State:       pfState(t, nil),
	})
	if !gotBare.IsUnknown() {
		t.Errorf("bare-request unconfigured volumes = %v, want unknown preserved", gotBare)
	}
}

// ---------------------------------------------------------------------------
// ModifyPlan — computed-only rescue when nothing changed (F02)
// ---------------------------------------------------------------------------

// pfRunModifyPlan drives resource ModifyPlan with the given plan/state
// overrides (config is the pfConfig default object) and returns the
// resulting plan model, mirroring the ssh_server ModifyPlan harness.
func pfRunModifyPlan(t *testing.T, planOver, stateOver map[string]tftypes.Value) windowsPagefileModel {
	t.Helper()
	ctx := context.Background()
	plan := pfPlan(t, planOver)
	state := pfState(t, stateOver)
	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: plan.Schema, Raw: plan.Raw.Copy()}}
	r := &windowsPagefileResource{}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Config: pfConfig(t, nil),
		Plan:   tfsdk.Plan{Schema: plan.Schema, Raw: plan.Raw.Copy()},
		State:  state,
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan diagnostics: %v", resp.Diagnostics)
	}
	var got windowsPagefileModel
	if d := resp.Plan.Get(ctx, &got); d.HasError() {
		t.Fatalf("plan Get: %v", d)
	}
	return got
}

// pfComputedUnknownOver returns the framework-proposed unknown values
// for the four computed-only attributes (config null + proposed plan
// differing from prior state, pre-rescue shape).
func pfComputedUnknownOver() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"total_initial_size_mb": pfUnknownVal(tftypes.Number),
		"total_maximum_size_mb": pfUnknownVal(tftypes.Number),
		"reboot_required":       pfUnknownVal(tftypes.Bool),
		"active_volumes":        pfUnknownVal(pfActiveListType()),
	}
}

func pfAssertComputedUnknown(t *testing.T, m windowsPagefileModel) {
	t.Helper()
	if !m.TotalInitialSizeMB.IsUnknown() || !m.TotalMaximumSizeMB.IsUnknown() ||
		!m.RebootRequired.IsUnknown() || !m.ActiveVolumes.IsUnknown() {
		t.Errorf("computed outputs = totals %v/%v reboot %v active %v, want all unknown (no rescue)",
			m.TotalInitialSizeMB, m.TotalMaximumSizeMB, m.RebootRequired, m.ActiveVolumes)
	}
}

// pfCustomStateOver is the canonical custom-mode prior state for the
// ModifyPlan cases: C: 1024/1024 with matching totals and one active
// volume.
func pfCustomStateOver() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"id":                    pfStrVal(pfTestMachineID),
		"volumes":               pfVolumesValue([]pfVolSpec{{drive: "C:", initial: pfI64p(1024), maximum: pfI64p(1024)}}),
		"total_initial_size_mb": pfNumVal(1024),
		"total_maximum_size_mb": pfNumVal(1024),
		"reboot_required":       pfBoolVal(false),
		"active_volumes":        pfActiveValue([]pfActiveSpec{{drive: "C:", allocated: 1024, current: 10, peak: 20}}),
	}
}

// TestWindowsPagefileModifyPlan_CanonicalSpellingConverges pins F02
// end to end at the modifier level: config drive_letter "c" against
// canonical state "C:" is canonicalised by the volumes attribute
// modifier to a plan equal to prior state, and ModifyPlan then rescues
// the four computed-only outputs the framework marked unknown before
// that modifier ran — so the plan is empty instead of a perpetual
// update-in-place.
func TestWindowsPagefileModifyPlan_CanonicalSpellingConverges(t *testing.T) {
	stateList := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("C:"), types.Int64Value(1024), types.Int64Value(1024), types.BoolValue(false)),
	)
	configList := pfTypesVolumesList(
		pfTypesVolume(types.StringValue("c"), types.Int64Value(1024), types.Int64Value(1024), types.BoolValue(false)),
	)
	canonical := pfApplyVolumesModifier(t, configList, configList, stateList)
	if !canonical.Equal(stateList) {
		t.Fatalf("canonicalised planned volumes = %v, want prior state %v", canonical, stateList)
	}

	planOver := pfComputedUnknownOver()
	planOver["id"] = pfStrVal(pfTestMachineID)
	planOver["volumes"] = pfVolumesValue([]pfVolSpec{{drive: "C:", initial: pfI64p(1024), maximum: pfI64p(1024)}})

	got := pfRunModifyPlan(t, planOver, pfCustomStateOver())
	if got.TotalInitialSizeMB.IsUnknown() || got.TotalInitialSizeMB.ValueInt64() != 1024 ||
		got.TotalMaximumSizeMB.IsUnknown() || got.TotalMaximumSizeMB.ValueInt64() != 1024 {
		t.Errorf("totals after ModifyPlan = %v/%v, want rescued state 1024/1024", got.TotalInitialSizeMB, got.TotalMaximumSizeMB)
	}
	if got.RebootRequired.IsUnknown() || got.RebootRequired.ValueBool() {
		t.Errorf("reboot_required after ModifyPlan = %v, want rescued state false", got.RebootRequired)
	}
	var actives []windowsPagefileActiveVolumeModel
	if diags := got.ActiveVolumes.ElementsAs(context.Background(), &actives, false); diags.HasError() {
		t.Fatalf("active_volumes decode: %v", diags)
	}
	if len(actives) != 1 || actives[0].DriveLetter.ValueString() != "C:" ||
		actives[0].AllocatedSizeMB.ValueInt64() != 1024 || actives[0].CurrentUsageMB.ValueInt64() != 10 {
		t.Errorf("active_volumes after ModifyPlan = %+v, want rescued state C: 1024/10", actives)
	}
}

// TestWindowsPagefileModifyPlan_NoRescueOnGenuineChange pins the F02
// gate: any genuine user-configurable change (resize, mode flip,
// restore flip, timeouts change, unknown planned volumes) leaves the
// computed outputs unknown so apply returns fresh values — blanket
// prior-state pinning here would trip core's inconsistent-result
// check (see the ModifyPlan implementation comment).
func TestWindowsPagefileModifyPlan_NoRescueOnGenuineChange(t *testing.T) {
	basePlan := func() map[string]tftypes.Value {
		over := pfComputedUnknownOver()
		over["id"] = pfStrVal(pfTestMachineID)
		over["volumes"] = pfVolumesValue([]pfVolSpec{{drive: "C:", initial: pfI64p(1024), maximum: pfI64p(1024)}})
		return over
	}

	t.Run("resize", func(t *testing.T) {
		over := basePlan()
		over["volumes"] = pfVolumesValue([]pfVolSpec{{drive: "C:", initial: pfI64p(2048), maximum: pfI64p(2048)}})
		pfAssertComputedUnknown(t, pfRunModifyPlan(t, over, pfCustomStateOver()))
	})

	t.Run("custom to automatic flip", func(t *testing.T) {
		over := basePlan()
		over["automatic_managed"] = pfBoolVal(true)
		over["volumes"] = pfVolumesValue([]pfVolSpec{})
		pfAssertComputedUnknown(t, pfRunModifyPlan(t, over, pfCustomStateOver()))
	})

	t.Run("automatic to custom flip", func(t *testing.T) {
		stateOver := pfCustomStateOver()
		stateOver["automatic_managed"] = pfBoolVal(true)
		stateOver["volumes"] = pfVolumesValue([]pfVolSpec{})
		stateOver["total_initial_size_mb"] = pfNumVal(0)
		stateOver["total_maximum_size_mb"] = pfNumVal(0)
		pfAssertComputedUnknown(t, pfRunModifyPlan(t, basePlan(), stateOver))
	})

	t.Run("restore_on_destroy flip", func(t *testing.T) {
		over := basePlan()
		over["restore_on_destroy"] = pfBoolVal(true)
		pfAssertComputedUnknown(t, pfRunModifyPlan(t, over, pfCustomStateOver()))
	})

	t.Run("timeouts change", func(t *testing.T) {
		over := basePlan()
		timeoutAttrs := map[string]tftypes.Type{
			"create": tftypes.String, "read": tftypes.String,
			"update": tftypes.String, "delete": tftypes.String,
		}
		over["timeouts"] = tftypes.NewValue(tftypes.Object{AttributeTypes: timeoutAttrs}, map[string]tftypes.Value{
			"create": pfStrVal("5m"),
			"read":   pfNullVal(tftypes.String),
			"update": pfNullVal(tftypes.String),
			"delete": pfNullVal(tftypes.String),
		})
		pfAssertComputedUnknown(t, pfRunModifyPlan(t, over, pfCustomStateOver()))
	})

	t.Run("unknown planned volumes", func(t *testing.T) {
		over := basePlan()
		over["volumes"] = pfUnknownVolumesValue()
		pfAssertComputedUnknown(t, pfRunModifyPlan(t, over, pfCustomStateOver()))
	})
}

// TestWindowsPagefileModifyPlan_NullPlanOrStateNoop pins create
// (null prior state: outputs stay unknown for apply to fill) and
// destroy (null plan stays null) pass-through.
func TestWindowsPagefileModifyPlan_NullPlanOrStateNoop(t *testing.T) {
	ctx := context.Background()
	s := windowsPagefileSchemaDefinition(ctx)
	r := &windowsPagefileResource{}

	planOver := pfComputedUnknownOver()
	planOver["id"] = pfStrVal(pfTestMachineID)
	fullPlan := pfPlan(t, planOver)
	fullState := pfState(t, pfCustomStateOver())
	nullPlan := tfsdk.Plan{Schema: s, Raw: tftypes.NewValue(pfObjType(), nil)}
	nullState := tfsdk.State{Schema: s, Raw: tftypes.NewValue(pfObjType(), nil)}

	// Create: null prior state — ModifyPlan must not touch the plan.
	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: fullPlan.Raw.Copy()}}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Config: pfConfig(t, nil),
		Plan:   tfsdk.Plan{Schema: s, Raw: fullPlan.Raw.Copy()},
		State:  nullState,
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("create ModifyPlan diagnostics: %v", resp.Diagnostics)
	}
	if !resp.Plan.Raw.Equal(fullPlan.Raw) {
		t.Errorf("create ModifyPlan must leave the plan untouched, got %v want %v", resp.Plan.Raw, fullPlan.Raw)
	}

	// Destroy: null plan stays null.
	respDestroy := &resource.ModifyPlanResponse{Plan: nullPlan}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{Plan: nullPlan, State: fullState}, respDestroy)
	if respDestroy.Diagnostics.HasError() {
		t.Fatalf("destroy ModifyPlan diagnostics: %v", respDestroy.Diagnostics)
	}
	if !respDestroy.Plan.Raw.IsNull() {
		t.Errorf("destroy ModifyPlan must leave the null plan untouched, got %v", respDestroy.Plan.Raw)
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestWindowsPagefileResource_CreateHappyWithRestoreAndRebootWarning(t *testing.T) {
	live := okPagefileState()
	live.RebootRequired = true
	live.Warnings = []string{"maximum_size_mb exceeds free space (warning only)"}
	fc := &fakePagefileClient{readOut: okPagefileState(), setOut: live}
	r := &windowsPagefileResource{pagefile: fc}

	req := resource.CreateRequest{Plan: pfPlan(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp := &resource.CreateResponse{State: pfState(t, nil)}
	allocPrivate(t, resp)
	r.Create(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %s", pfDiagText(resp.Diagnostics))
	}
	if fc.setCalls != 1 {
		t.Fatalf("Set calls = %d, want 1", fc.setCalls)
	}
	if fc.setIn.AutomaticManaged || len(fc.setIn.Volumes) != 1 ||
		fc.setIn.Volumes[0].DriveLetter != "C:" || fc.setIn.Volumes[0].InitialSizeMB != 1024 || fc.setIn.Volumes[0].MaximumSizeMB != 2048 {
		t.Errorf("Set input = %+v", fc.setIn)
	}
	raw, diags := resp.Private.GetKey(context.Background(), pagefilePrivateKey)
	if diags.HasError() || len(raw) == 0 {
		t.Fatalf("expected snapshot in private state, diags=%v len=%d", diags, len(raw))
	}
	var m windowsPagefileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %s", pfDiagText(resp.Diagnostics))
	}
	if m.ID.ValueString() != pfTestMachineID {
		t.Errorf("id = %q, want machine %q", m.ID.ValueString(), pfTestMachineID)
	}
	if m.AutomaticManaged.ValueBool() {
		t.Error("automatic_managed must be false")
	}
	vols := pfModelVolumes(t, m)
	if len(vols) != 1 || vols[0].DriveLetter.ValueString() != "C:" ||
		vols[0].InitialSizeMB.ValueInt64() != 1024 || vols[0].MaximumSizeMB.ValueInt64() != 2048 ||
		vols[0].NoPagefile.ValueBool() {
		t.Errorf("volumes = %+v", vols)
	}
	if m.TotalInitialSizeMB.ValueInt64() != 1024 || m.TotalMaximumSizeMB.ValueInt64() != 2048 {
		t.Errorf("totals = %d/%d, want 1024/2048", m.TotalInitialSizeMB.ValueInt64(), m.TotalMaximumSizeMB.ValueInt64())
	}
	if !m.RebootRequired.ValueBool() {
		t.Error("reboot_required must be true")
	}
	if !m.RestoreOnDestroy.ValueBool() {
		t.Error("restore_on_destroy intent must be preserved")
	}
	// Reboot warning + transient state warning, never errors.
	text := pfDiagText(resp.Diagnostics)
	if resp.Diagnostics.WarningsCount() < 2 || !strings.Contains(text, "require a reboot") {
		t.Errorf("expected reboot + state warnings, got %q", text)
	}
}

func TestWindowsPagefileResource_CreateNoRestoreSkipsSnapshotAndQuietStateHasNoWarning(t *testing.T) {
	live := okPagefileState() // RebootRequired false, no warnings
	fc := &fakePagefileClient{readOut: okPagefileState(), setOut: live}
	r := &windowsPagefileResource{pagefile: fc}

	resp := &resource.CreateResponse{State: pfState(t, nil)}
	allocPrivate(t, resp)
	r.Create(context.Background(), resource.CreateRequest{Plan: pfPlan(t, nil)}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %s", pfDiagText(resp.Diagnostics))
	}
	if raw, _ := resp.Private.GetKey(context.Background(), pagefilePrivateKey); len(raw) != 0 {
		t.Error("restore disabled: no snapshot expected in private state")
	}
	if resp.Diagnostics.WarningsCount() != 0 {
		t.Errorf("quiet state must not warn, got %s", pfDiagText(resp.Diagnostics))
	}
}

func TestWindowsPagefileResource_CreateAutomatic(t *testing.T) {
	live := okPagefileAutomaticState()
	// Vestigial pending entries in the fake state must still project to an
	// empty volumes list with zero totals in automatic mode.
	live.Volumes = []winclient.PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 0, MaximumSizeMB: 0}}
	live.TotalInitialSizeMB = 999
	fc := &fakePagefileClient{setOut: live}
	r := &windowsPagefileResource{pagefile: fc}

	plan := pfPlan(t, map[string]tftypes.Value{
		"automatic_managed": tftypes.NewValue(tftypes.Bool, true),
		"volumes":           pfNullVolumesValue(),
	})
	resp := &resource.CreateResponse{State: pfState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %s", pfDiagText(resp.Diagnostics))
	}
	if !fc.setIn.AutomaticManaged || len(fc.setIn.Volumes) != 0 {
		t.Errorf("Set input = %+v, want automatic with no volumes", fc.setIn)
	}
	var m windowsPagefileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %s", pfDiagText(resp.Diagnostics))
	}
	if vols := pfModelVolumes(t, m); len(vols) != 0 {
		t.Errorf("automatic volumes must project empty, got %+v", vols)
	}
	if m.TotalInitialSizeMB.ValueInt64() != 0 || m.TotalMaximumSizeMB.ValueInt64() != 0 {
		t.Errorf("automatic totals must be zero, got %d/%d", m.TotalInitialSizeMB.ValueInt64(), m.TotalMaximumSizeMB.ValueInt64())
	}
}

func TestWindowsPagefileResource_CreateMergesNoPagefile(t *testing.T) {
	live := okPagefileState() // pending: only C, as the client reports
	fc := &fakePagefileClient{setOut: live}
	r := &windowsPagefileResource{pagefile: fc}

	plan := pfPlan(t, map[string]tftypes.Value{
		"volumes": pfVolumesValue([]pfVolSpec{
			{drive: "C:", initial: pfI64p(1024), maximum: pfI64p(2048)},
			{drive: "D:", noPage: true},
		}),
	})
	resp := &resource.CreateResponse{State: pfState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %s", pfDiagText(resp.Diagnostics))
	}
	var m windowsPagefileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	vols := pfModelVolumes(t, m)
	if len(vols) != 2 {
		t.Fatalf("volumes = %+v, want merged C sized + D no_pagefile", vols)
	}
	if vols[1].DriveLetter.ValueString() != "D:" || !vols[1].NoPagefile.ValueBool() ||
		!vols[1].InitialSizeMB.IsNull() || !vols[1].MaximumSizeMB.IsNull() {
		t.Errorf("no_pagefile element = %+v, want D: true with null sizes", vols[1])
	}
	if m.TotalInitialSizeMB.ValueInt64() != 1024 || m.TotalMaximumSizeMB.ValueInt64() != 2048 {
		t.Errorf("totals must exclude no_pagefile, got %d/%d", m.TotalInitialSizeMB.ValueInt64(), m.TotalMaximumSizeMB.ValueInt64())
	}
}

func TestWindowsPagefileResource_CreateNoPagefileDriftSurfaces(t *testing.T) {
	// The host unexpectedly has a pending entry on the no_pagefile drive:
	// the sized entry must surface in state (drift), not be hidden by the
	// managed no_pagefile assertion.
	live := okPagefileState()
	live.Volumes = append(live.Volumes, winclient.PagefileVolume{DriveLetter: "D:", InitialSizeMB: 512, MaximumSizeMB: 512})
	fc := &fakePagefileClient{setOut: live}
	r := &windowsPagefileResource{pagefile: fc}

	plan := pfPlan(t, map[string]tftypes.Value{
		"volumes": pfVolumesValue([]pfVolSpec{
			{drive: "C:", initial: pfI64p(1024), maximum: pfI64p(2048)},
			{drive: "D:", noPage: true},
		}),
	})
	resp := &resource.CreateResponse{State: pfState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %s", pfDiagText(resp.Diagnostics))
	}
	var m windowsPagefileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	vols := pfModelVolumes(t, m)
	if len(vols) != 2 || vols[1].NoPagefile.ValueBool() || vols[1].InitialSizeMB.ValueInt64() != 512 {
		t.Errorf("volumes = %+v, want out-of-band D entry to surface as sized", vols)
	}
}

func TestWindowsPagefileResource_CreatePreservesDriveSpelling(t *testing.T) {
	fc := &fakePagefileClient{setOut: okPagefileState()} // live canonical C:
	r := &windowsPagefileResource{pagefile: fc}

	plan := pfPlan(t, map[string]tftypes.Value{
		"volumes": pfVolumesValue([]pfVolSpec{
			{drive: "c", initial: pfI64p(1024), maximum: pfI64p(2048)},
		}),
	})
	resp := &resource.CreateResponse{State: pfState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %s", pfDiagText(resp.Diagnostics))
	}
	var m windowsPagefileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	vols := pfModelVolumes(t, m)
	if len(vols) != 1 || vols[0].DriveLetter.ValueString() != "c" {
		t.Errorf("drive spelling = %+v, want configured spelling %q preserved", vols, "c")
	}
}

func TestWindowsPagefileResource_CreatePreReadError(t *testing.T) {
	fc := &fakePagefileClient{
		readErr: winclient.NewPagefileError(winclient.PagefileErrorAccessDenied, "denied", nil, nil),
		setOut:  okPagefileState(),
	}
	r := &windowsPagefileResource{pagefile: fc}

	plan := pfPlan(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	resp := &resource.CreateResponse{State: pfState(t, nil)}
	allocPrivate(t, resp)
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when the snapshot pre-read fails")
	}
	if fc.setCalls != 0 {
		t.Error("snapshot failure must abort before Set")
	}
}

func TestWindowsPagefileResource_CreateSetErrorCarriesKind(t *testing.T) {
	fc := &fakePagefileClient{
		setErr: winclient.NewPagefileError(winclient.PagefileErrorVolumeNotFound, "no such volume", nil, map[string]string{"drive_letter": "D:"}),
	}
	r := &windowsPagefileResource{pagefile: fc}

	resp := &resource.CreateResponse{State: pfState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: pfPlan(t, nil)}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when Set fails")
	}
	text := pfDiagText(resp.Diagnostics)
	if !strings.Contains(text, "volume_not_found") || !strings.Contains(text, "drive_letter=D:") {
		t.Errorf("diagnostic must carry kind and context, got %q", text)
	}
}

func TestWindowsPagefileResource_CreateInvalidInputNeverCallsSet(t *testing.T) {
	for _, tc := range []struct {
		name string
		plan tfsdk.Plan
	}{
		{"custom without volumes", pfPlan(t, map[string]tftypes.Value{"volumes": pfNullVolumesValue()})},
		{"automatic with volumes", pfPlan(t, map[string]tftypes.Value{
			"automatic_managed": tftypes.NewValue(tftypes.Bool, true),
		})},
		{"sized without sizes", pfPlan(t, map[string]tftypes.Value{
			"volumes": pfVolumesValue([]pfVolSpec{{drive: "C:"}}),
		})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := &fakePagefileClient{setOut: okPagefileState()}
			r := &windowsPagefileResource{pagefile: fc}
			resp := &resource.CreateResponse{State: pfState(t, nil)}
			r.Create(context.Background(), resource.CreateRequest{Plan: tc.plan}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatal("expected error diagnostic for invalid input")
			}
			if fc.setCalls != 0 {
				t.Error("invalid input must never reach Set")
			}
		})
	}
}

func TestWindowsPagefileResource_CreateMissingMachineIDErrors(t *testing.T) {
	live := okPagefileState()
	live.MachineID = " "
	fc := &fakePagefileClient{setOut: live}
	r := &windowsPagefileResource{pagefile: fc}

	resp := &resource.CreateResponse{State: pfState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: pfPlan(t, nil)}, resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(pfDiagText(resp.Diagnostics), "MachineGuid") {
		t.Fatalf("missing MachineGuid must error with a MachineGuid hint, got %s", pfDiagText(resp.Diagnostics))
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestWindowsPagefileResource_ReadHappyRefreshesDrift(t *testing.T) {
	live := okPagefileState()
	live.Volumes = []winclient.PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 4096, MaximumSizeMB: 4096}}
	live.TotalInitialSizeMB = 1 // stale: projection must recompute
	live.TotalMaximumSizeMB = 1
	live.RebootRequired = true
	live.Warnings = []string{"transient host warning that Read must not surface"}
	fc := &fakePagefileClient{readOut: live}
	r := &windowsPagefileResource{pagefile: fc}

	prior := pfState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.ReadRequest{State: prior}
	allocPrivate(t, &req)
	if diags := req.Private.SetKey(context.Background(), pagefilePrivateKey, pfMarshalSnapshot(t, okPagefileState())); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.ReadResponse{State: pfState(t, nil)}
	r.Read(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %s", pfDiagText(resp.Diagnostics))
	}
	var m windowsPagefileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %s", pfDiagText(resp.Diagnostics))
	}
	vols := pfModelVolumes(t, m)
	if len(vols) != 1 || vols[0].InitialSizeMB.ValueInt64() != 4096 {
		t.Errorf("volumes = %+v, want drifted live sizes", vols)
	}
	if m.TotalInitialSizeMB.ValueInt64() != 4096 || m.TotalMaximumSizeMB.ValueInt64() != 4096 {
		t.Errorf("totals must be recomputed from pending, got %d/%d", m.TotalInitialSizeMB.ValueInt64(), m.TotalMaximumSizeMB.ValueInt64())
	}
	if !m.RebootRequired.ValueBool() {
		t.Error("reboot_required must refresh from live state")
	}
	if !m.RestoreOnDestroy.ValueBool() {
		t.Error("restore_on_destroy intent must be preserved on Read")
	}
	if len(pfModelVolumes(t, m)) > 0 && m.ActiveVolumes.IsNull() {
		t.Error("active_volumes must be projected")
	}
	var actives []windowsPagefileActiveVolumeModel
	if diags := m.ActiveVolumes.ElementsAs(context.Background(), &actives, false); diags.HasError() || len(actives) != 1 ||
		actives[0].DriveLetter.ValueString() != "C:" || actives[0].AllocatedSizeMB.ValueInt64() != 1024 {
		t.Errorf("active_volumes = %+v diags=%v", actives, diags)
	}
	if resp.Diagnostics.WarningsCount() != 0 {
		t.Errorf("Read must not emit reboot/state warnings on refresh (Create/Update/Delete-restore only), got %s", pfDiagText(resp.Diagnostics))
	}
}

func TestWindowsPagefileResource_ReadMachineChangeUpdatesID(t *testing.T) {
	live := okPagefileState()
	live.MachineID = "99999999-2222-3333-4444-555555555555"
	fc := &fakePagefileClient{readOut: live}
	r := &windowsPagefileResource{pagefile: fc}

	resp := &resource.ReadResponse{State: pfState(t, nil)}
	r.Read(context.Background(), resource.ReadRequest{State: pfState(t, nil)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %s", pfDiagText(resp.Diagnostics))
	}
	var m windowsPagefileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if m.ID.ValueString() != live.MachineID {
		t.Errorf("id = %q, want refreshed live machine %q (never removed)", m.ID.ValueString(), live.MachineID)
	}
}

func TestWindowsPagefileResource_ReadAutomaticProjectsEmpty(t *testing.T) {
	live := okPagefileAutomaticState()
	live.Volumes = []winclient.PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 512, MaximumSizeMB: 512}}
	fc := &fakePagefileClient{readOut: live}
	r := &windowsPagefileResource{pagefile: fc}

	resp := &resource.ReadResponse{State: pfState(t, nil)}
	r.Read(context.Background(), resource.ReadRequest{State: pfState(t, nil)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %s", pfDiagText(resp.Diagnostics))
	}
	var m windowsPagefileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if !m.AutomaticManaged.ValueBool() || len(pfModelVolumes(t, m)) != 0 {
		t.Errorf("automatic read = auto %v volumes %+v, want true/empty", m.AutomaticManaged.ValueBool(), pfModelVolumes(t, m))
	}
}

func TestWindowsPagefileResource_ReadPreservesSpellingAndMergesNoPagefile(t *testing.T) {
	fc := &fakePagefileClient{readOut: okPagefileState()}
	r := &windowsPagefileResource{pagefile: fc}

	prior := pfState(t, map[string]tftypes.Value{
		"volumes": pfVolumesValue([]pfVolSpec{
			{drive: "c:", initial: pfI64p(1024), maximum: pfI64p(2048)},
			{drive: "d", noPage: true},
		}),
	})
	resp := &resource.ReadResponse{State: pfState(t, nil)}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %s", pfDiagText(resp.Diagnostics))
	}
	var m windowsPagefileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	vols := pfModelVolumes(t, m)
	if len(vols) != 2 || vols[0].DriveLetter.ValueString() != "c:" {
		t.Fatalf("volumes = %+v, want configured spelling preserved + merged no_pagefile", vols)
	}
	// The merged no_pagefile row also preserves the configured spelling
	// ("d" here), so a case/colon-only config spelling never diffs.
	if vols[1].DriveLetter.ValueString() != "d" || !vols[1].NoPagefile.ValueBool() {
		t.Errorf("merged no_pagefile element = %+v, want configured spelling %q preserved", vols[1], "d")
	}
}

func TestWindowsPagefileResource_ReadError(t *testing.T) {
	fc := &fakePagefileClient{readErr: winclient.NewPagefileError(winclient.PagefileErrorTimeout, "slow", nil, nil)}
	r := &windowsPagefileResource{pagefile: fc}

	resp := &resource.ReadResponse{State: pfState(t, nil)}
	r.Read(context.Background(), resource.ReadRequest{State: pfState(t, nil)}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when Read fails (singleton is never silently removed)")
	}
	if !strings.Contains(pfDiagText(resp.Diagnostics), "timeout") {
		t.Errorf("diagnostic must carry the kind, got %s", pfDiagText(resp.Diagnostics))
	}
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

func TestWindowsPagefileResource_UpdateHappy(t *testing.T) {
	live := okPagefileState()
	live.Volumes = []winclient.PagefileVolume{{DriveLetter: "D:", InitialSizeMB: 512, MaximumSizeMB: 1024}}
	live.TotalInitialSizeMB = 512
	live.TotalMaximumSizeMB = 1024
	live.RebootRequired = true
	fc := &fakePagefileClient{setOut: live}
	r := &windowsPagefileResource{pagefile: fc}

	req := resource.UpdateRequest{
		Plan: pfPlan(t, map[string]tftypes.Value{
			"volumes": pfVolumesValue([]pfVolSpec{{drive: "D:", initial: pfI64p(512), maximum: pfI64p(1024)}}),
		}),
		State: pfState(t, nil),
	}
	resp := &resource.UpdateResponse{State: pfState(t, nil)}
	allocPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %s", pfDiagText(resp.Diagnostics))
	}
	if fc.setCalls != 1 || len(fc.setIn.Volumes) != 1 || fc.setIn.Volumes[0].DriveLetter != "D:" {
		t.Errorf("Set input = %+v calls=%d", fc.setIn, fc.setCalls)
	}
	if raw, _ := resp.Private.GetKey(context.Background(), pagefilePrivateKey); len(raw) != 0 {
		t.Error("Update without restore_on_destroy must not capture a snapshot")
	}
	if fc.readCall != 0 {
		t.Errorf("Update without restore_on_destroy must not read for a snapshot, reads=%d", fc.readCall)
	}
	var m windowsPagefileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if vols := pfModelVolumes(t, m); len(vols) != 1 || vols[0].DriveLetter.ValueString() != "D:" {
		t.Errorf("volumes = %+v", vols)
	}
	if !m.RebootRequired.ValueBool() || resp.Diagnostics.WarningsCount() == 0 {
		t.Error("changed update with reboot_required must warn")
	}
}

func TestWindowsPagefileResource_UpdateErrorAndInvalid(t *testing.T) {
	t.Run("set error", func(t *testing.T) {
		fc := &fakePagefileClient{setErr: winclient.NewPagefileError(winclient.PagefileErrorAccessDenied, "denied", nil, nil)}
		r := &windowsPagefileResource{pagefile: fc}
		resp := &resource.UpdateResponse{State: pfState(t, nil)}
		r.Update(context.Background(), resource.UpdateRequest{Plan: pfPlan(t, nil), State: pfState(t, nil)}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic when Set fails")
		}
	})
	t.Run("invalid input never reaches Set", func(t *testing.T) {
		fc := &fakePagefileClient{setOut: okPagefileState()}
		r := &windowsPagefileResource{pagefile: fc}
		resp := &resource.UpdateResponse{State: pfState(t, nil)}
		plan := pfPlan(t, map[string]tftypes.Value{"volumes": pfNullVolumesValue()})
		r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: pfState(t, nil)}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected error diagnostic for invalid update input")
		}
		if fc.setCalls != 0 {
			t.Error("invalid update must never reach Set")
		}
	})
}

func TestWindowsPagefileResource_UpdateCapturesSnapshotWhenRestoreEnabledWithoutOne(t *testing.T) {
	// restore_on_destroy flipped false -> true on Update: no snapshot was
	// captured at Create, so the live pre-update state must be captured
	// before Set (otherwise a later destroy would have nothing to restore).
	pre := okPagefileState()
	live := okPagefileState()
	live.Volumes = []winclient.PagefileVolume{{DriveLetter: "D:", InitialSizeMB: 512, MaximumSizeMB: 1024}}
	fc := &fakePagefileClient{readOut: pre, setOut: live}
	r := &windowsPagefileResource{pagefile: fc}

	req := resource.UpdateRequest{
		Plan: pfPlan(t, map[string]tftypes.Value{
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
			"volumes":            pfVolumesValue([]pfVolSpec{{drive: "D:", initial: pfI64p(512), maximum: pfI64p(1024)}}),
		}),
		State: pfState(t, nil),
	}
	allocPrivate(t, &req)
	resp := &resource.UpdateResponse{State: pfState(t, nil)}
	allocPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %s", pfDiagText(resp.Diagnostics))
	}
	if fc.readCall != 1 {
		t.Errorf("snapshot capture must read the live pre-update state once, reads=%d", fc.readCall)
	}
	if fc.setCalls != 1 {
		t.Fatalf("Set calls = %d, want 1", fc.setCalls)
	}
	raw, diags := resp.Private.GetKey(context.Background(), pagefilePrivateKey)
	if diags.HasError() || len(raw) == 0 {
		t.Fatalf("expected a captured snapshot in private state, diags=%v len=%d", diags, len(raw))
	}
	var snap winclient.PagefileState
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("snapshot decode: %v", err)
	}
	if snap.MachineID != pfTestMachineID || len(snap.Volumes) != 1 ||
		snap.Volumes[0].DriveLetter != "C:" || snap.Volumes[0].InitialSizeMB != 1024 {
		t.Errorf("captured snapshot = %+v, want the pre-update live state (C: 1024/2048)", snap)
	}
}

func TestWindowsPagefileResource_UpdateNeverOverwritesExistingSnapshot(t *testing.T) {
	// A snapshot captured at Create must survive Update verbatim: Update
	// must not re-read/replace it with the pre-update state.
	existing := okPagefileState()
	existing.Volumes = []winclient.PagefileVolume{{DriveLetter: "E:", InitialSizeMB: 256, MaximumSizeMB: 256}}
	fc := &fakePagefileClient{readOut: okPagefileState(), setOut: okPagefileState()}
	r := &windowsPagefileResource{pagefile: fc}

	req := resource.UpdateRequest{
		Plan: pfPlan(t, map[string]tftypes.Value{
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: pfState(t, nil),
	}
	allocPrivate(t, &req)
	if diags := req.Private.SetKey(context.Background(), pagefilePrivateKey, pfMarshalSnapshot(t, existing)); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.UpdateResponse{State: pfState(t, nil)}
	allocPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %s", pfDiagText(resp.Diagnostics))
	}
	if fc.readCall != 0 {
		t.Errorf("existing snapshot must not trigger a pre-update read, reads=%d", fc.readCall)
	}
	raw, _ := resp.Private.GetKey(context.Background(), pagefilePrivateKey)
	var snap winclient.PagefileState
	if len(raw) == 0 || json.Unmarshal(raw, &snap) != nil {
		t.Fatalf("expected the existing snapshot carried forward, raw len=%d", len(raw))
	}
	if len(snap.Volumes) != 1 || snap.Volumes[0].DriveLetter != "E:" || snap.Volumes[0].InitialSizeMB != 256 {
		t.Errorf("snapshot after Update = %+v, want the original Create-time snapshot verbatim", snap)
	}
}

func TestWindowsPagefileResource_UpdateSnapshotCaptureFailureAbortsBeforeSet(t *testing.T) {
	fc := &fakePagefileClient{
		readErr: winclient.NewPagefileError(winclient.PagefileErrorAccessDenied, "denied", nil, nil),
		setOut:  okPagefileState(),
	}
	r := &windowsPagefileResource{pagefile: fc}

	req := resource.UpdateRequest{
		Plan: pfPlan(t, map[string]tftypes.Value{
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: pfState(t, nil),
	}
	allocPrivate(t, &req)
	resp := &resource.UpdateResponse{State: pfState(t, nil)}
	allocPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("snapshot capture read failure must error")
	}
	if fc.setCalls != 0 {
		t.Error("host must not be changed when the restore snapshot cannot be captured")
	}
}

func TestWindowsPagefileResource_UpdateRestoreDisabledDropsSnapshot(t *testing.T) {
	// restore_on_destroy flipped true -> false: the snapshot captured
	// earlier is not carried forward and no pre-update read happens, so
	// a later destroy is a plain state removal.
	fc := &fakePagefileClient{readOut: okPagefileState(), setOut: okPagefileState()}
	r := &windowsPagefileResource{pagefile: fc}

	req := resource.UpdateRequest{
		Plan:  pfPlan(t, nil), // restore_on_destroy defaults to false
		State: pfState(t, nil),
	}
	allocPrivate(t, &req)
	if diags := req.Private.SetKey(context.Background(), pagefilePrivateKey, pfMarshalSnapshot(t, okPagefileState())); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.UpdateResponse{State: pfState(t, nil)}
	allocPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %s", pfDiagText(resp.Diagnostics))
	}
	if fc.readCall != 0 || fc.setCalls != 1 {
		t.Errorf("restore disabled: reads=%d sets=%d, want 0/1", fc.readCall, fc.setCalls)
	}
	if raw, _ := resp.Private.GetKey(context.Background(), pagefilePrivateKey); len(raw) != 0 {
		t.Error("restore_on_destroy=false must drop the snapshot from private state")
	}
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

func TestWindowsPagefileResource_DeleteDefaultIsNoop(t *testing.T) {
	fc := &fakePagefileClient{setOut: okPagefileState(), readOut: okPagefileState()}
	r := &windowsPagefileResource{pagefile: fc}

	resp := &resource.DeleteResponse{State: pfState(t, nil)}
	r.Delete(context.Background(), resource.DeleteRequest{State: pfState(t, nil)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete diags: %s", pfDiagText(resp.Diagnostics))
	}
	if fc.setCalls != 0 || fc.readCall != 0 {
		t.Errorf("default destroy must make no remote change, got sets=%d reads=%d", fc.setCalls, fc.readCall)
	}
}

func pfDeleteReqWithSnapshot(t *testing.T, snap *winclient.PagefileState) resource.DeleteRequest {
	t.Helper()
	req := resource.DeleteRequest{State: pfState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})}
	allocPrivate(t, &req)
	if diags := req.Private.SetKey(context.Background(), pagefilePrivateKey, pfMarshalSnapshot(t, snap)); diags.HasError() {
		t.Fatalf("SetKey: %v", diags)
	}
	return req
}

func TestWindowsPagefileResource_DeleteRestoreCustom(t *testing.T) {
	snap := okPagefileState()
	restored := okPagefileState()
	restored.RebootRequired = true
	fc := &fakePagefileClient{readOut: okPagefileState(), setOut: restored}
	r := &windowsPagefileResource{pagefile: fc}

	resp := &resource.DeleteResponse{State: pfState(t, nil)}
	r.Delete(context.Background(), pfDeleteReqWithSnapshot(t, snap), resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete diags: %s", pfDiagText(resp.Diagnostics))
	}
	if fc.setCalls != 1 {
		t.Fatalf("restore destroy must re-apply the snapshot, got %d Set calls", fc.setCalls)
	}
	if fc.readCall != 1 {
		t.Errorf("restore must verify the live MachineGuid first, reads=%d", fc.readCall)
	}
	if fc.setIn.AutomaticManaged || len(fc.setIn.Volumes) != 1 ||
		fc.setIn.Volumes[0].DriveLetter != "C:" || fc.setIn.Volumes[0].InitialSizeMB != 1024 {
		t.Errorf("restore Set input = %+v, want snapshot verbatim", fc.setIn)
	}
	if resp.Diagnostics.WarningsCount() == 0 {
		t.Error("restore that sets reboot_required must warn")
	}
}

func TestWindowsPagefileResource_DeleteRestoreAutomaticSnapshot(t *testing.T) {
	snap := okPagefileAutomaticState()
	fc := &fakePagefileClient{readOut: okPagefileAutomaticState(), setOut: okPagefileAutomaticState()}
	r := &windowsPagefileResource{pagefile: fc}

	resp := &resource.DeleteResponse{State: pfState(t, nil)}
	r.Delete(context.Background(), pfDeleteReqWithSnapshot(t, snap), resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete diags: %s", pfDiagText(resp.Diagnostics))
	}
	if !fc.setIn.AutomaticManaged || len(fc.setIn.Volumes) != 0 {
		t.Errorf("automatic restore input = %+v, want automatic with no volumes", fc.setIn)
	}
}

func TestWindowsPagefileResource_DeleteRestoreMissingSnapshotWarns(t *testing.T) {
	fc := &fakePagefileClient{setOut: okPagefileState()}
	r := &windowsPagefileResource{pagefile: fc}

	// No snapshot seeded (Private unallocated): warn, host untouched.
	req := resource.DeleteRequest{State: pfState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp := &resource.DeleteResponse{State: pfState(t, nil)}
	r.Delete(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("missing snapshot must warn, not error: %s", pfDiagText(resp.Diagnostics))
	}
	if resp.Diagnostics.WarningsCount() == 0 {
		t.Fatal("missing snapshot must warn")
	}
	if fc.setCalls != 0 {
		t.Error("missing snapshot: host must be left untouched")
	}
}

func TestWindowsPagefileResource_DeleteRestoreCorruptSnapshotWarns(t *testing.T) {
	fc := &fakePagefileClient{setOut: okPagefileState()}
	r := &windowsPagefileResource{pagefile: fc}

	req := resource.DeleteRequest{State: pfState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})}
	allocPrivate(t, &req)
	if diags := req.Private.SetKey(context.Background(), pagefilePrivateKey, []byte(`"corrupt"`)); diags.HasError() {
		t.Fatalf("seed corrupt snapshot: %v", diags)
	}
	resp := &resource.DeleteResponse{State: pfState(t, nil)}
	r.Delete(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("corrupt snapshot must warn, not error: %s", pfDiagText(resp.Diagnostics))
	}
	if resp.Diagnostics.WarningsCount() == 0 || fc.setCalls != 0 {
		t.Errorf("corrupt snapshot must warn and leave host untouched, warnings=%d sets=%d", resp.Diagnostics.WarningsCount(), fc.setCalls)
	}
}

func TestWindowsPagefileResource_DeleteRestoreMachineMismatchWarns(t *testing.T) {
	snap := okPagefileState()
	snap.MachineID = "aaaaaaaa-0000-0000-0000-000000000000"
	fc := &fakePagefileClient{readOut: okPagefileState(), setOut: okPagefileState()}
	r := &windowsPagefileResource{pagefile: fc}

	resp := &resource.DeleteResponse{State: pfState(t, nil)}
	r.Delete(context.Background(), pfDeleteReqWithSnapshot(t, snap), resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("machine mismatch must warn, not error: %s", pfDiagText(resp.Diagnostics))
	}
	if !strings.Contains(pfDiagText(resp.Diagnostics), "machine mismatch") {
		t.Errorf("expected machine-mismatch warning, got %s", pfDiagText(resp.Diagnostics))
	}
	if fc.setCalls != 0 {
		t.Error("snapshot must never be replayed onto a different machine")
	}
}

func TestWindowsPagefileResource_DeleteRestoreEmptyMachineIDWarns(t *testing.T) {
	// An empty snapshot MachineID must count as a mismatch: the guard
	// requires a non-empty snapshot ID equal to the live host's, otherwise
	// a snapshot with a lost ID would be replayed unchecked.
	snap := okPagefileState()
	snap.MachineID = ""
	fc := &fakePagefileClient{readOut: okPagefileState(), setOut: okPagefileState()}
	r := &windowsPagefileResource{pagefile: fc}

	resp := &resource.DeleteResponse{State: pfState(t, nil)}
	r.Delete(context.Background(), pfDeleteReqWithSnapshot(t, snap), resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("empty snapshot MachineID must warn, not error: %s", pfDiagText(resp.Diagnostics))
	}
	if !strings.Contains(pfDiagText(resp.Diagnostics), "machine mismatch") {
		t.Errorf("expected machine-mismatch warning for empty snapshot MachineID, got %s", pfDiagText(resp.Diagnostics))
	}
	if fc.setCalls != 0 {
		t.Error("snapshot with empty MachineID must never be replayed")
	}
}

func TestWindowsPagefileResource_DeleteRestoreWhitespaceMachineIDWarns(t *testing.T) {
	// A whitespace-only snapshot MachineID is as unusable as an empty
	// one: the guard trims before comparing, so it must warn and skip.
	snap := okPagefileState()
	snap.MachineID = "   "
	fc := &fakePagefileClient{readOut: okPagefileState(), setOut: okPagefileState()}
	r := &windowsPagefileResource{pagefile: fc}

	resp := &resource.DeleteResponse{State: pfState(t, nil)}
	r.Delete(context.Background(), pfDeleteReqWithSnapshot(t, snap), resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("whitespace snapshot MachineID must warn, not error: %s", pfDiagText(resp.Diagnostics))
	}
	if !strings.Contains(pfDiagText(resp.Diagnostics), "machine mismatch") {
		t.Errorf("expected machine-mismatch warning, got %s", pfDiagText(resp.Diagnostics))
	}
	if fc.setCalls != 0 {
		t.Error("snapshot with whitespace MachineID must never be replayed")
	}
}

func TestWindowsPagefileResource_DeleteRestoreInvalidSnapshotWarns(t *testing.T) {
	// Snapshot with matching machine but an invalid pending configuration
	// (custom mode with no volumes) must warn and leave the host untouched.
	snap := &winclient.PagefileState{MachineID: pfTestMachineID, AutomaticManaged: false}
	fc := &fakePagefileClient{readOut: okPagefileState(), setOut: okPagefileState()}
	r := &windowsPagefileResource{pagefile: fc}

	resp := &resource.DeleteResponse{State: pfState(t, nil)}
	r.Delete(context.Background(), pfDeleteReqWithSnapshot(t, snap), resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("invalid snapshot must warn, not error: %s", pfDiagText(resp.Diagnostics))
	}
	if fc.setCalls != 0 {
		t.Error("invalid snapshot: host must be left untouched")
	}
}

func TestWindowsPagefileResource_DeleteRestoreFailures(t *testing.T) {
	t.Run("live read failure errors", func(t *testing.T) {
		fc := &fakePagefileClient{readErr: winclient.NewPagefileError(winclient.PagefileErrorWMI, "cimbroken", nil, nil), setOut: okPagefileState()}
		r := &windowsPagefileResource{pagefile: fc}
		resp := &resource.DeleteResponse{State: pfState(t, nil)}
		r.Delete(context.Background(), pfDeleteReqWithSnapshot(t, okPagefileState()), resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("live-read failure before restore must error")
		}
		if fc.setCalls != 0 {
			t.Error("restore must not proceed after a failed live read")
		}
	})
	t.Run("restore set failure errors", func(t *testing.T) {
		fc := &fakePagefileClient{readOut: okPagefileState(), setErr: winclient.NewPagefileError(winclient.PagefileErrorAccessDenied, "denied", nil, nil)}
		r := &windowsPagefileResource{pagefile: fc}
		resp := &resource.DeleteResponse{State: pfState(t, nil)}
		r.Delete(context.Background(), pfDeleteReqWithSnapshot(t, okPagefileState()), resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("restore failure must surface an error diagnostic")
		}
	})
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

func TestWindowsPagefileResource_ImportState(t *testing.T) {
	live := okPagefileState()
	fc := &fakePagefileClient{readOut: live}
	r := &windowsPagefileResource{pagefile: fc}

	resp := &resource.ImportStateResponse{State: pfState(t, nil)}
	allocPrivate(t, resp)
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "current"}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Import diags: %s", pfDiagText(resp.Diagnostics))
	}
	var m windowsPagefileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %s", pfDiagText(resp.Diagnostics))
	}
	if m.ID.ValueString() != pfTestMachineID {
		t.Errorf("id = %q, want live machine %q (import ID ignored)", m.ID.ValueString(), pfTestMachineID)
	}
	if vols := pfModelVolumes(t, m); len(vols) != 1 || vols[0].DriveLetter.ValueString() != "C:" {
		t.Errorf("imported volumes = %+v, want live pending adopted", vols)
	}
	if m.RestoreOnDestroy.ValueBool() {
		t.Error("imported restore_on_destroy must start false")
	}
	if raw, diags := resp.Private.GetKey(context.Background(), pagefilePrivateKey); diags.HasError() || len(raw) == 0 {
		t.Errorf("import must capture the snapshot for a later restore, diags=%v len=%d", diags, len(raw))
	}
}

func TestWindowsPagefileResource_ImportStateAutomaticAndMachineGuidID(t *testing.T) {
	fc := &fakePagefileClient{readOut: okPagefileAutomaticState()}
	r := &windowsPagefileResource{pagefile: fc}

	resp := &resource.ImportStateResponse{State: pfState(t, nil)}
	allocPrivate(t, resp)
	// The MachineGuid itself is also accepted (and ignored) as an ID.
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: pfTestMachineID}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Import diags: %s", pfDiagText(resp.Diagnostics))
	}
	var m windowsPagefileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if !m.AutomaticManaged.ValueBool() || len(pfModelVolumes(t, m)) != 0 {
		t.Errorf("automatic import = auto %v volumes %+v", m.AutomaticManaged.ValueBool(), pfModelVolumes(t, m))
	}
}

func TestWindowsPagefileResource_ImportStateEmptyID(t *testing.T) {
	r := &windowsPagefileResource{pagefile: &fakePagefileClient{}}
	for _, id := range []string{"", "   "} {
		resp := &resource.ImportStateResponse{State: pfState(t, nil)}
		allocPrivate(t, resp)
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: id}, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("import ID %q must error", id)
		}
	}
}

func TestWindowsPagefileResource_ImportStateErrors(t *testing.T) {
	t.Run("read failure", func(t *testing.T) {
		fc := &fakePagefileClient{readErr: winclient.NewPagefileError(winclient.PagefileErrorWMI, "broken", nil, nil)}
		r := &windowsPagefileResource{pagefile: fc}
		resp := &resource.ImportStateResponse{State: pfState(t, nil)}
		allocPrivate(t, resp)
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: "current"}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("read failure during import must error")
		}
	})
	t.Run("unconfigured client", func(t *testing.T) {
		r := &windowsPagefileResource{}
		resp := &resource.ImportStateResponse{State: pfState(t, nil)}
		allocPrivate(t, resp)
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: "current"}, resp)
		if !resp.Diagnostics.HasError() || !strings.Contains(pfDiagText(resp.Diagnostics), "Provider not configured") {
			t.Fatalf("unconfigured import must report Provider not configured, got %s", pfDiagText(resp.Diagnostics))
		}
	})
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

func TestPagefileStateToModel_NilAndMissingMachine(t *testing.T) {
	if _, diags := pagefileStateToModel(nil, windowsPagefileModel{}); !diags.HasError() {
		t.Error("nil state must error")
	}
	bad := okPagefileState()
	bad.MachineID = ""
	if _, diags := pagefileStateToModel(bad, windowsPagefileModel{}); !diags.HasError() ||
		!strings.Contains(pfDiagText(diags), "MachineGuid") {
		t.Errorf("missing MachineGuid must error with hint, got %s", pfDiagText(diags))
	}
}

func TestPagefileHelpers(t *testing.T) {
	// Canonical letter with invalid fallback.
	if got := pagefileCanonicalLetter("c"); got != "C:" {
		t.Errorf("canonical(c) = %q, want C:", got)
	}
	if got := pagefileCanonicalLetter("cc:"); got != "CC" {
		t.Errorf("canonical fallback(cc:) = %q, want CC", got)
	}
	if got := pagefileCanonicalLetter("  d  "); got != "D" {
		// TrimSpace then upper-case (no colon to trim): "D".
		t.Errorf("canonical fallback('  d  ') = %q, want D", got)
	}

	// Snapshot -> input: automatic drops volumes, custom copies verbatim.
	in := pagefileSnapshotToInput(&winclient.PagefileState{
		AutomaticManaged: true,
		Volumes:          []winclient.PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 1, MaximumSizeMB: 1}},
	})
	if !in.AutomaticManaged || len(in.Volumes) != 0 {
		t.Errorf("automatic snapshot input = %+v", in)
	}
	in = pagefileSnapshotToInput(okPagefileState())
	if len(in.Volumes) != 1 || in.Volumes[0].DriveLetter != "C:" || in.Volumes[0].InitialSizeMB != 1024 {
		t.Errorf("custom snapshot input = %+v", in)
	}

	// Null timeouts carry the schema attribute types (State.Set must not
	// reject the zero value on import).
	nt := pagefileNullTimeouts()
	if !nt.IsNull() {
		t.Error("pagefileNullTimeouts must be a typed null")
	}

	// Warnings: reboot warning only when required; state warnings skip
	// blanks and are never errors.
	var quiet diag.Diagnostics
	maybeWarnPagefileReboot(&quiet, &winclient.PagefileState{RebootRequired: false})
	maybeWarnPagefileReboot(&quiet, nil)
	addPagefileStateWarnings(&quiet, nil)
	addPagefileStateWarnings(&quiet, &winclient.PagefileState{Warnings: []string{" ", ""}})
	if quiet.HasError() || quiet.WarningsCount() != 0 {
		t.Errorf("quiet warnings = %v", quiet)
	}
	var loud diag.Diagnostics
	maybeWarnPagefileReboot(&loud, &winclient.PagefileState{RebootRequired: true})
	addPagefileStateWarnings(&loud, &winclient.PagefileState{Warnings: []string{"free space low"}})
	if loud.HasError() || loud.WarningsCount() != 2 {
		t.Errorf("loud warnings = %v", loud)
	}

	// Generic (non-PagefileError) diagnostic conversion.
	var generic diag.Diagnostics
	addPagefileDiag(&generic, "Summary", fmt.Errorf("plain failure"))
	if !generic.HasError() || !strings.Contains(pfDiagText(generic), "plain failure") {
		t.Errorf("generic diag = %s", pfDiagText(generic))
	}

	// Imported attr types used by the list projections.
	if got := pagefileVolumeElementAttrTypes()["drive_letter"]; got != types.StringType {
		t.Errorf("volume element attr types = %v", pagefileVolumeElementAttrTypes())
	}
	if got := pagefileActiveVolumeElementAttrTypes()["allocated_size_mb"]; got != types.Int64Type {
		t.Errorf("active element attr types = %v", pagefileActiveVolumeElementAttrTypes())
	}

	// Prior volumes: null/unknown prior yields nothing to merge.
	if got := pagefilePriorVolumes(windowsPagefileModel{Volumes: types.ListNull(pagefileVolumeElementObjectType())}); got != nil {
		t.Errorf("null prior volumes = %v, want nil", got)
	}
	if got := pagefilePriorVolumes(windowsPagefileModel{}); got != nil {
		// Zero model Volumes is null-ish with no elements; must be nil.
		t.Errorf("zero prior volumes = %v, want nil", got)
	}
}

func TestPagefileSnapshotRoundTripHelpers(t *testing.T) {
	ctx := context.Background()
	var captured []byte
	setKey := func(_ context.Context, _ string, v []byte) diag.Diagnostics {
		captured = append(captured, v...)
		return nil
	}
	if err := setPagefileSnapshot(ctx, setKey, okPagefileState()); err != nil {
		t.Fatalf("setPagefileSnapshot: %v", err)
	}
	getKey := func(_ context.Context, _ string) ([]byte, diag.Diagnostics) { return captured, nil }
	snap, ok := getPagefileSnapshot(ctx, getKey)
	if !ok || snap == nil || snap.MachineID != pfTestMachineID {
		t.Fatalf("snapshot round trip = %+v ok=%v", snap, ok)
	}
	// Missing snapshot: empty bytes -> nil,true.
	snap, ok = getPagefileSnapshot(ctx, func(_ context.Context, _ string) ([]byte, diag.Diagnostics) { return nil, nil })
	if !ok || snap != nil {
		t.Errorf("missing snapshot = %+v ok=%v, want nil/true", snap, ok)
	}
	// Corrupt snapshot: !ok.
	_, ok = getPagefileSnapshot(ctx, func(_ context.Context, _ string) ([]byte, diag.Diagnostics) {
		return []byte(`"corrupt"`), nil
	})
	if ok {
		t.Error("corrupt snapshot must report !ok")
	}
	// GetKey diagnostics: !ok.
	_, ok = getPagefileSnapshot(ctx, func(_ context.Context, _ string) ([]byte, diag.Diagnostics) {
		var d diag.Diagnostics
		d.AddError("boom", "boom")
		return nil, d
	})
	if ok {
		t.Error("getKey error must report !ok")
	}
	// SetKey diagnostics surface as an error.
	errSetKey := func(_ context.Context, _ string, _ []byte) diag.Diagnostics {
		var d diag.Diagnostics
		d.AddError("boom", "boom")
		return d
	}
	if err := setPagefileSnapshot(ctx, errSetKey, okPagefileState()); err == nil {
		t.Error("setPagefileSnapshot must surface SetKey diagnostics as error")
	}
}

func TestPagefileModelToInput_UnknownVolumesAndNullAutomatic(t *testing.T) {
	// Null automatic + unknown volumes: automatic=false, no volumes ->
	// validation error from ValidatePagefileInput, surfaced as diag.
	m := windowsPagefileModel{
		AutomaticManaged: types.BoolNull(),
		Volumes:          types.ListUnknown(pagefileVolumeElementObjectType()),
	}
	if _, diags := pagefileModelToInput(context.Background(), m); !diags.HasError() {
		t.Error("unknown volumes in custom mode must error (empty volumes)")
	}
	// Unknown automatic is treated as false (schema default).
	m2 := windowsPagefileModel{
		AutomaticManaged: types.BoolUnknown(),
		Volumes: types.ListValueMust(pagefileVolumeElementObjectType(), []attr.Value{
			types.ObjectValueMust(pagefileVolumeElementAttrTypes(), map[string]attr.Value{
				"drive_letter":    types.StringValue("C:"),
				"initial_size_mb": types.Int64Null(),
				"maximum_size_mb": types.Int64Null(),
				"no_pagefile":     types.BoolValue(true),
			}),
		}),
	}
	in, diags := pagefileModelToInput(context.Background(), m2)
	if diags.HasError() {
		t.Fatalf("no_pagefile input diags: %s", pfDiagText(diags))
	}
	if in.AutomaticManaged || len(in.Volumes) != 1 || !in.Volumes[0].NoPagefile {
		t.Errorf("input = %+v", in)
	}
}

var _ attr.Type

// ---------------------------------------------------------------------------
// Restore snapshot (#658): ModifyPlan detection interacting with F02
// ---------------------------------------------------------------------------

func TestWindowsPagefileRestoreSnapshot658(t *testing.T) {
	ctx := context.Background()
	trueVal := map[string]tftypes.Value{"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true)}
	snapRaw := pfMarshalSnapshot(t, okPagefileState())

	runModifyPlan := func(t *testing.T, planOver, stateOver, configOver map[string]tftypes.Value, seed []byte) (windowsPagefileModel, diag.Diagnostics) {
		t.Helper()
		plan := pfPlan(t, planOver)
		state := pfState(t, stateOver)
		req := resource.ModifyPlanRequest{
			Config: pfConfig(t, configOver),
			Plan:   tfsdk.Plan{Schema: plan.Schema, Raw: plan.Raw.Copy()},
			State:  state,
		}
		allocPrivate(t, &req)
		if seed != nil {
			if diags := req.Private.SetKey(ctx, pagefilePrivateKey, seed); diags.HasError() {
				t.Fatalf("seed snapshot: %v", diags)
			}
		}
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: plan.Schema, Raw: plan.Raw.Copy()}}
		(&windowsPagefileResource{}).ModifyPlan(ctx, req, resp)
		var got windowsPagefileModel
		if d := resp.Plan.Get(ctx, &got); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return got, resp.Diagnostics
	}
	baseUnknownPlan := func() map[string]tftypes.Value {
		over := pfComputedUnknownOver()
		over["id"] = pfStrVal(pfTestMachineID)
		over["volumes"] = pfVolumesValue([]pfVolSpec{{drive: "C:", initial: pfI64p(1024), maximum: pfI64p(1024)}})
		over["restore_on_destroy"] = pfBoolVal(true)
		return over
	}
	stateTrue := func() map[string]tftypes.Value {
		over := pfCustomStateOver()
		over["restore_on_destroy"] = pfBoolVal(true)
		return over
	}

	t.Run("ModifyPlan true+absent detection wins over F02 rescue", func(t *testing.T) {
		got, diags := runModifyPlan(t, baseUnknownPlan(), stateTrue(), trueVal, nil)
		if !got.RestoreSnapshotCaptured.IsUnknown() {
			t.Errorf("captured = %v, want unknown", got.RestoreSnapshotCaptured)
		}
		if !strings.Contains(pfDiagText(diags), "Destroy will not restore") {
			t.Errorf("missing warning = %q", pfDiagText(diags))
		}
		// Detection wins: the F02 rescue must not fire, so the four
		// computed outputs stay unknown for the re-baselining Update.
		pfAssertComputedUnknown(t, got)
	})
	t.Run("ModifyPlan true+present plans true and F02 rescue unchanged", func(t *testing.T) {
		got, diags := runModifyPlan(t, baseUnknownPlan(), stateTrue(), trueVal, snapRaw)
		if !got.RestoreSnapshotCaptured.ValueBool() {
			t.Errorf("captured = %v, want true", got.RestoreSnapshotCaptured)
		}
		if strings.Contains(pfDiagText(diags), "Destroy will not restore") {
			t.Errorf("present snapshot must not warn, got %q", pfDiagText(diags))
		}
		if got.TotalInitialSizeMB.IsUnknown() || got.TotalInitialSizeMB.ValueInt64() != 1024 {
			t.Errorf("F02 rescue totals = %v, want rescued 1024", got.TotalInitialSizeMB)
		}
	})
	t.Run("ModifyPlan false plans false", func(t *testing.T) {
		over := baseUnknownPlan()
		over["restore_on_destroy"] = pfBoolVal(false)
		got, diags := runModifyPlan(t, over, pfCustomStateOver(), nil, nil)
		if got.RestoreSnapshotCaptured.IsUnknown() || got.RestoreSnapshotCaptured.ValueBool() {
			t.Errorf("captured = %v, want known false", got.RestoreSnapshotCaptured)
		}
		if strings.Contains(pfDiagText(diags), "Destroy will not restore") {
			t.Errorf("false flag must not warn, got %q", pfDiagText(diags))
		}
	})
	t.Run("ModifyPlan null plan/state noop and nil Private safety", func(t *testing.T) {
		s := windowsPagefileSchemaDefinition(ctx)
		fullPlan := pfPlan(t, baseUnknownPlan())
		nullState := tfsdk.State{Schema: s, Raw: tftypes.NewValue(pfObjType(), nil)}
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: fullPlan.Raw.Copy()}}
		(&windowsPagefileResource{}).ModifyPlan(ctx, resource.ModifyPlanRequest{
			Config: pfConfig(t, trueVal),
			Plan:   tfsdk.Plan{Schema: s, Raw: fullPlan.Raw.Copy()},
			State:  nullState,
		}, resp)
		if resp.Diagnostics.HasError() || !resp.Plan.Raw.Equal(fullPlan.Raw) {
			t.Error("null-state ModifyPlan must be a no-op")
		}
		nullPlan := tfsdk.Plan{Schema: s, Raw: tftypes.NewValue(pfObjType(), nil)}
		respDestroy := &resource.ModifyPlanResponse{Plan: nullPlan}
		(&windowsPagefileResource{}).ModifyPlan(ctx, resource.ModifyPlanRequest{Plan: nullPlan, State: pfState(t, stateTrue())}, respDestroy)
		if respDestroy.Diagnostics.HasError() || !respDestroy.Plan.Raw.IsNull() {
			t.Error("null-plan ModifyPlan must be a no-op")
		}
		// Existing pfRunModifyPlan harness carries no Private: must not
		// panic, and the base false flag plans captured=false.
		got := pfRunModifyPlan(t, nil, pfCustomStateOver())
		if got.RestoreSnapshotCaptured.IsUnknown() || got.RestoreSnapshotCaptured.ValueBool() {
			t.Errorf("nil-Private harness captured = %v, want known false", got.RestoreSnapshotCaptured)
		}
	})
	t.Run("Read missing/present/legacy", func(t *testing.T) {
		fc := &fakePagefileClient{readOut: okPagefileState()}
		r := &windowsPagefileResource{pagefile: fc}
		req := resource.ReadRequest{State: pfState(t, trueVal)}
		allocPrivate(t, &req)
		resp := &resource.ReadResponse{State: pfState(t, nil)}
		r.Read(ctx, req, resp)
		var m windowsPagefileModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if m.RestoreSnapshotCaptured.ValueBool() || !strings.Contains(pfDiagText(resp.Diagnostics), "Destroy will not restore") {
			t.Errorf("absent: captured=%v diags=%q", m.RestoreSnapshotCaptured.ValueBool(), pfDiagText(resp.Diagnostics))
		}
		legacyOver := map[string]tftypes.Value{
			"restore_on_destroy":        tftypes.NewValue(tftypes.Bool, true),
			"restore_snapshot_captured": tftypes.NewValue(tftypes.Bool, nil),
		}
		fc2 := &fakePagefileClient{readOut: okPagefileState()}
		r2 := &windowsPagefileResource{pagefile: fc2}
		req2 := resource.ReadRequest{State: pfState(t, legacyOver)}
		allocPrivate(t, &req2)
		_ = req2.Private.SetKey(ctx, pagefilePrivateKey, snapRaw)
		resp2 := &resource.ReadResponse{State: pfState(t, nil)}
		r2.Read(ctx, req2, resp2)
		var m2 windowsPagefileModel
		resp2.Diagnostics.Append(resp2.State.Get(ctx, &m2)...)
		if !m2.RestoreSnapshotCaptured.ValueBool() || strings.Contains(pfDiagText(resp2.Diagnostics), "Destroy will not restore") {
			t.Errorf("present/legacy: captured=%v diags=%q", m2.RestoreSnapshotCaptured.ValueBool(), pfDiagText(resp2.Diagnostics))
		}
	})
	t.Run("Update re-baseline/late-enable/capture-failure", func(t *testing.T) {
		fc := &fakePagefileClient{readOut: okPagefileState(), setOut: okPagefileState()}
		r := &windowsPagefileResource{pagefile: fc}
		req := resource.UpdateRequest{Plan: pfPlan(t, trueVal), State: pfState(t, trueVal)}
		allocPrivate(t, &req)
		resp := &resource.UpdateResponse{State: pfState(t, nil)}
		allocPrivate(t, resp)
		r.Update(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("re-baseline diags: %s", pfDiagText(resp.Diagnostics))
		}
		var m windowsPagefileModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if !m.RestoreSnapshotCaptured.ValueBool() || !strings.Contains(pfDiagText(resp.Diagnostics), "pre-Terraform values were never captured") {
			t.Errorf("re-baseline: captured=%v diags=%q", m.RestoreSnapshotCaptured.ValueBool(), pfDiagText(resp.Diagnostics))
		}
		if meta := getRestoreSnapshotMeta(ctx, resp.Private.GetKey); meta.Origin != restoreOriginRebaseline {
			t.Errorf("meta=%q want rebaseline", meta.Origin)
		}
		fc2 := &fakePagefileClient{readOut: okPagefileState(), setOut: okPagefileState()}
		r2 := &windowsPagefileResource{pagefile: fc2}
		req2 := resource.UpdateRequest{Plan: pfPlan(t, trueVal), State: pfState(t, nil)}
		allocPrivate(t, &req2)
		resp2 := &resource.UpdateResponse{State: pfState(t, nil)}
		allocPrivate(t, resp2)
		r2.Update(ctx, req2, resp2)
		if strings.Contains(pfDiagText(resp2.Diagnostics), "re-baselined") || getRestoreSnapshotMeta(ctx, resp2.Private.GetKey).Origin != restoreOriginLateEnable {
			t.Errorf("late-enable: diags=%q meta=%q", pfDiagText(resp2.Diagnostics), getRestoreSnapshotMeta(ctx, resp2.Private.GetKey).Origin)
		}
		fc3 := &fakePagefileClient{
			readErr: winclient.NewPagefileError(winclient.PagefileErrorAccessDenied, "denied", nil, nil),
			setOut:  okPagefileState(),
		}
		r3 := &windowsPagefileResource{pagefile: fc3}
		req3 := resource.UpdateRequest{Plan: pfPlan(t, trueVal), State: pfState(t, trueVal)}
		allocPrivate(t, &req3)
		resp3 := &resource.UpdateResponse{State: pfState(t, nil)}
		allocPrivate(t, resp3)
		r3.Update(ctx, req3, resp3)
		if !resp3.Diagnostics.HasError() || fc3.setCalls != 0 {
			t.Errorf("capture failure: hasError=%v setCalls=%d, want error + 0", resp3.Diagnostics.HasError(), fc3.setCalls)
		}
	})
	t.Run("Create captured follows flag with meta create", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			plan map[string]tftypes.Value
			want bool
		}{{"false", nil, false}, {"true", trueVal, true}} {
			fc := &fakePagefileClient{readOut: okPagefileState(), setOut: okPagefileState()}
			r := &windowsPagefileResource{pagefile: fc}
			resp := &resource.CreateResponse{State: pfState(t, nil)}
			allocPrivate(t, resp)
			r.Create(ctx, resource.CreateRequest{Plan: pfPlan(t, tc.plan)}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("%s Create diags: %s", tc.name, pfDiagText(resp.Diagnostics))
			}
			var m windowsPagefileModel
			resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
			if m.RestoreSnapshotCaptured.ValueBool() != tc.want || (tc.want && getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin != restoreOriginCreate) {
				t.Errorf("%s captured=%v want %v meta=%q", tc.name, m.RestoreSnapshotCaptured.ValueBool(), tc.want, getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin)
			}
		}
	})
	t.Run("Import captured false + meta import", func(t *testing.T) {
		fc := &fakePagefileClient{readOut: okPagefileState()}
		r := &windowsPagefileResource{pagefile: fc}
		resp := &resource.ImportStateResponse{State: pfState(t, nil)}
		allocPrivate(t, resp)
		r.ImportState(ctx, resource.ImportStateRequest{ID: "current"}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Import diags: %s", pfDiagText(resp.Diagnostics))
		}
		var m windowsPagefileModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if m.RestoreSnapshotCaptured.ValueBool() || getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin != restoreOriginImport {
			t.Errorf("import captured=%v meta=%q", m.RestoreSnapshotCaptured.ValueBool(), getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin)
		}
	})
	t.Run("Delete origin rebaseline and legacy", func(t *testing.T) {
		metaRaw, _ := encodeRestoreSnapshotMeta(restoreSnapshotMeta{Origin: restoreOriginRebaseline, CapturedAt: "2026-12-27T01:02:03Z"})
		fc := &fakePagefileClient{readOut: okPagefileState(), setOut: okPagefileState()}
		r := &windowsPagefileResource{pagefile: fc}
		req := resource.DeleteRequest{State: pfState(t, trueVal)}
		allocPrivate(t, &req)
		_ = req.Private.SetKey(ctx, pagefilePrivateKey, snapRaw)
		_ = req.Private.SetKey(ctx, restoreSnapshotMetaPrivateKey, metaRaw)
		resp := &resource.DeleteResponse{}
		r.Delete(ctx, req, resp)
		if !strings.Contains(pfDiagText(resp.Diagnostics), "re-baselined at 2026-12-27T01:02:03Z") {
			t.Errorf("Delete origin missing: %q", pfDiagText(resp.Diagnostics))
		}
		fc2 := &fakePagefileClient{readOut: okPagefileState(), setOut: okPagefileState()}
		r2 := &windowsPagefileResource{pagefile: fc2}
		req2 := resource.DeleteRequest{State: pfState(t, trueVal)}
		allocPrivate(t, &req2)
		_ = req2.Private.SetKey(ctx, pagefilePrivateKey, snapRaw)
		resp2 := &resource.DeleteResponse{}
		r2.Delete(ctx, req2, resp2)
		if fc2.setCalls != 1 || strings.Contains(pfDiagText(resp2.Diagnostics), "Restoring values") {
			t.Errorf("legacy Delete: setCalls=%d diags=%q, want restore without origin line", fc2.setCalls, pfDiagText(resp2.Diagnostics))
		}
	})
}
