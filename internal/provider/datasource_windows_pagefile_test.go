// Package provider — unit tests for the windows_pagefile data source.
//
// The data source is a singleton (no lookup keys) and reuses the twin
// resource's PagefileClient.Read, which is already covered by the winclient
// tests (pagefile_client_impl_test.go) and the resource tests
// (resource_windows_pagefile_test.go). These tests therefore cover only the
// data-source layer: schema, Configure, and the Read projection onto the
// computed attributes, using the shared fakePagefileClient / okPagefileState
// helpers from the resource test file (same package).
//
// Edge cases covered:
//
//	Metadata                 — returns "windows_pagefile", constructor non-nil
//	Schema                   — exact attribute set, every attribute computed
//	                           (no lookup keys, no restore_on_destroy), nested
//	                           volumes/active_volumes computed-only, 10m default
//	Configure                — nil ProviderData tolerated, wrong type errors,
//	                           valid *winclient.Client wired
//	Read (custom happy)      — MachineGuid id synthesis (trimmed), canonical
//	                           sort + spelling of volumes, active passthrough
//	                           (sorted), reboot passthrough, totals recomputed
//	Read (automatic)         — volumes=[], totals=0 even with vestigial
//	                           pending entries and stale client totals
//	Read (totals)            — 0/0 system-managed pairs contribute 0 and
//	                           no_pagefile is always projected false
//	Read (empty lists)       — empty pending/active project as empty lists,
//	                           never null
//	Read (missing MachineGuid) — empty/whitespace/nil state errors, never a
//	                           placeholder id
//	Read (client errors)     — timeout / access_denied / wmi_error kinds and
//	                           generic errors surface as diagnostics; there is
//	                           no not-found outcome for this singleton
//	Read (nil client)        — "Provider not configured" diagnostic
//	Timeouts                 — Read bounded by timeouts.read (default 10m,
//	                           custom value honoured, invalid value errors
//	                           before any client call)
package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// Deadline-capturing fake wrapper (embeds the resource test's fake)
// ---------------------------------------------------------------------------

type fakePagefileClientDS struct {
	*fakePagefileClient
	deadline time.Time
	ok       bool
}

func (f *fakePagefileClientDS) Read(ctx context.Context) (*winclient.PagefileState, error) {
	f.deadline, f.ok = ctx.Deadline()
	return f.fakePagefileClient.Read(ctx)
}

// ---------------------------------------------------------------------------
// tftypes helpers for the windows_pagefile data source schema
// ---------------------------------------------------------------------------

func pfDSObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                    tftypes.String,
		"automatic_managed":     tftypes.Bool,
		"volumes":               pfVolumesListType(),
		"total_initial_size_mb": tftypes.Number,
		"total_maximum_size_mb": tftypes.Number,
		"reboot_required":       tftypes.Bool,
		"active_volumes":        pfActiveListType(),
		"timeouts":              dsTimeoutsObjType(),
	}}
}

func pfDSConfig(t *testing.T) tfsdk.Config {
	t.Helper()
	d := &windowsPagefileDataSource{}
	sr := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, sr)
	if sr.Diagnostics.HasError() {
		t.Fatalf("data source Schema diags: %v", sr.Diagnostics)
	}
	return tfsdk.Config{
		Schema: sr.Schema,
		Raw: tftypes.NewValue(pfDSObjType(), map[string]tftypes.Value{
			"id":                    tftypes.NewValue(tftypes.String, nil),
			"automatic_managed":     tftypes.NewValue(tftypes.Bool, nil),
			"volumes":               tftypes.NewValue(pfVolumesListType(), nil),
			"total_initial_size_mb": tftypes.NewValue(tftypes.Number, nil),
			"total_maximum_size_mb": tftypes.NewValue(tftypes.Number, nil),
			"reboot_required":       tftypes.NewValue(tftypes.Bool, nil),
			"active_volumes":        tftypes.NewValue(pfActiveListType(), nil),
			"timeouts":              dsNullTimeoutsValue(),
		}),
	}
}

func pfDSDoRead(t *testing.T, d *windowsPagefileDataSource, cfg tfsdk.Config) *datasource.ReadResponse {
	t.Helper()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	return resp
}

func pfDSModel(t *testing.T, resp *datasource.ReadResponse) windowsPagefileDataSourceModel {
	t.Helper()
	var m windowsPagefileDataSourceModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %s", pfDiagText(resp.Diagnostics))
	}
	return m
}

func pfDSVolumes(t *testing.T, m windowsPagefileDataSourceModel) []windowsPagefileDataSourceVolumeModel {
	t.Helper()
	if m.Volumes.IsNull() || m.Volumes.IsUnknown() {
		t.Fatalf("volumes must be a known (possibly empty) list, got null=%v unknown=%v", m.Volumes.IsNull(), m.Volumes.IsUnknown())
	}
	var elems []windowsPagefileDataSourceVolumeModel
	if diags := m.Volumes.ElementsAs(context.Background(), &elems, false); diags.HasError() {
		t.Fatalf("volumes ElementsAs: %v", diags)
	}
	return elems
}

func pfDSActiveVolumes(t *testing.T, m windowsPagefileDataSourceModel) []windowsPagefileDataSourceActiveVolumeModel {
	t.Helper()
	if m.ActiveVolumes.IsNull() || m.ActiveVolumes.IsUnknown() {
		t.Fatalf("active_volumes must be a known (possibly empty) list, got null=%v unknown=%v", m.ActiveVolumes.IsNull(), m.ActiveVolumes.IsUnknown())
	}
	var elems []windowsPagefileDataSourceActiveVolumeModel
	if diags := m.ActiveVolumes.ElementsAs(context.Background(), &elems, false); diags.HasError() {
		t.Fatalf("active_volumes ElementsAs: %v", diags)
	}
	return elems
}

// ---------------------------------------------------------------------------
// Metadata / Schema / Configure
// ---------------------------------------------------------------------------

func TestWindowsPagefileDataSource_Metadata(t *testing.T) {
	d := &windowsPagefileDataSource{}
	resp := &datasource.MetadataResponse{}
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_pagefile" {
		t.Errorf("TypeName = %q, want windows_pagefile", resp.TypeName)
	}
	if NewWindowsPagefileDataSource() == nil {
		t.Error("constructor must not return nil")
	}
}

func TestWindowsPagefileDataSource_Schema(t *testing.T) {
	d := &windowsPagefileDataSource{}
	sr := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, sr)
	if sr.Diagnostics.HasError() {
		t.Fatalf("Schema diags: %v", sr.Diagnostics)
	}
	s := sr.Schema

	// Exact attribute set: singleton with no lookup keys and no
	// resource-only restore_on_destroy input.
	want := []string{
		"id", "automatic_managed", "volumes",
		"total_initial_size_mb", "total_maximum_size_mb",
		"reboot_required", "active_volumes", "timeouts",
	}
	if len(s.Attributes) != len(want) {
		t.Errorf("schema has %d attributes, want %d (%v)", len(s.Attributes), len(want), want)
	}
	for _, name := range want {
		if _, ok := s.Attributes[name]; !ok {
			t.Errorf("schema missing attribute %q", name)
		}
	}
	if _, ok := s.Attributes["restore_on_destroy"]; ok {
		t.Error("restore_on_destroy is a resource-only input and must be absent from the data source")
	}

	// Every singleton attribute is computed-only.
	checkString := func(where string, a datasourceschema.StringAttribute) {
		if !a.Computed || a.Optional || a.Required {
			t.Errorf("%s must be computed only", where)
		}
	}
	checkBool := func(where string, a datasourceschema.BoolAttribute) {
		if !a.Computed || a.Optional || a.Required {
			t.Errorf("%s must be computed only", where)
		}
	}
	checkInt := func(where string, a datasourceschema.Int64Attribute) {
		if !a.Computed || a.Optional || a.Required {
			t.Errorf("%s must be computed only", where)
		}
	}

	idAttr, ok := s.Attributes["id"].(datasourceschema.StringAttribute)
	if !ok {
		t.Fatalf("id: expected StringAttribute, got %T", s.Attributes["id"])
	}
	checkString("id", idAttr)

	autoAttr, ok := s.Attributes["automatic_managed"].(datasourceschema.BoolAttribute)
	if !ok {
		t.Fatalf("automatic_managed: expected BoolAttribute, got %T", s.Attributes["automatic_managed"])
	}
	checkBool("automatic_managed", autoAttr)

	rebootAttr, ok := s.Attributes["reboot_required"].(datasourceschema.BoolAttribute)
	if !ok {
		t.Fatalf("reboot_required: expected BoolAttribute, got %T", s.Attributes["reboot_required"])
	}
	checkBool("reboot_required", rebootAttr)

	for _, name := range []string{"total_initial_size_mb", "total_maximum_size_mb"} {
		ia, ok := s.Attributes[name].(datasourceschema.Int64Attribute)
		if !ok {
			t.Fatalf("%s: expected Int64Attribute, got %T", name, s.Attributes[name])
		}
		checkInt(name, ia)
	}

	volAttr, ok := s.Attributes["volumes"].(datasourceschema.ListNestedAttribute)
	if !ok {
		t.Fatalf("volumes: expected ListNestedAttribute, got %T", s.Attributes["volumes"])
	}
	if !volAttr.Computed || volAttr.Optional || volAttr.Required {
		t.Error("volumes must be computed only")
	}
	drv, ok := volAttr.NestedObject.Attributes["drive_letter"].(datasourceschema.StringAttribute)
	if !ok {
		t.Fatalf("volumes.drive_letter: expected StringAttribute, got %T", volAttr.NestedObject.Attributes["drive_letter"])
	}
	checkString("volumes.drive_letter", drv)
	for _, name := range []string{"initial_size_mb", "maximum_size_mb"} {
		ia, ok := volAttr.NestedObject.Attributes[name].(datasourceschema.Int64Attribute)
		if !ok {
			t.Fatalf("volumes.%s: expected Int64Attribute, got %T", name, volAttr.NestedObject.Attributes[name])
		}
		checkInt("volumes."+name, ia)
	}
	np, ok := volAttr.NestedObject.Attributes["no_pagefile"].(datasourceschema.BoolAttribute)
	if !ok {
		t.Fatalf("volumes.no_pagefile: expected BoolAttribute, got %T", volAttr.NestedObject.Attributes["no_pagefile"])
	}
	checkBool("volumes.no_pagefile", np)
	if len(volAttr.NestedObject.Attributes) != 4 {
		t.Errorf("volumes has %d nested attributes, want 4", len(volAttr.NestedObject.Attributes))
	}

	actAttr, ok := s.Attributes["active_volumes"].(datasourceschema.ListNestedAttribute)
	if !ok {
		t.Fatalf("active_volumes: expected ListNestedAttribute, got %T", s.Attributes["active_volumes"])
	}
	if !actAttr.Computed || actAttr.Optional || actAttr.Required {
		t.Error("active_volumes must be computed only")
	}
	adrv, ok := actAttr.NestedObject.Attributes["drive_letter"].(datasourceschema.StringAttribute)
	if !ok {
		t.Fatalf("active_volumes.drive_letter: expected StringAttribute, got %T", actAttr.NestedObject.Attributes["drive_letter"])
	}
	checkString("active_volumes.drive_letter", adrv)
	for _, name := range []string{"allocated_size_mb", "current_usage_mb", "peak_usage_mb"} {
		ia, ok := actAttr.NestedObject.Attributes[name].(datasourceschema.Int64Attribute)
		if !ok {
			t.Fatalf("active_volumes.%s: expected Int64Attribute, got %T", name, actAttr.NestedObject.Attributes[name])
		}
		checkInt("active_volumes."+name, ia)
	}
	if len(actAttr.NestedObject.Attributes) != 4 {
		t.Errorf("active_volumes has %d nested attributes, want 4", len(actAttr.NestedObject.Attributes))
	}

	if pagefileDSDefaultTimeout != 10*time.Minute {
		t.Errorf("pagefileDSDefaultTimeout = %v, want 10m", pagefileDSDefaultTimeout)
	}
	if pagefileDSDefaultTimeout != pagefileDefaultTimeout {
		t.Errorf("pagefileDSDefaultTimeout = %v, want the twin resource default %v", pagefileDSDefaultTimeout, pagefileDefaultTimeout)
	}
}

func TestWindowsPagefileDataSource_Configure(t *testing.T) {
	t.Run("nil provider data is tolerated", func(t *testing.T) {
		d := &windowsPagefileDataSource{}
		resp := &datasource.ConfigureResponse{}
		d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("nil ProviderData must not diag, got %v", resp.Diagnostics)
		}
		if d.client != nil {
			t.Error("nil ProviderData must leave the client unset")
		}
	})
	t.Run("wrong provider data type errors", func(t *testing.T) {
		d := &windowsPagefileDataSource{}
		resp := &datasource.ConfigureResponse{}
		d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: 42}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("wrong ProviderData type must error")
		}
		if !strings.Contains(pfDiagText(resp.Diagnostics), "Unexpected provider data type") {
			t.Errorf("diagnostic must name the type problem, got %v", resp.Diagnostics)
		}
		if d.client != nil {
			t.Error("wrong ProviderData type must leave the client unset")
		}
	})
	t.Run("valid client is wired", func(t *testing.T) {
		d := &windowsPagefileDataSource{}
		resp := &datasource.ConfigureResponse{}
		d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: &winclient.Client{}}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("valid ProviderData must not diag, got %v", resp.Diagnostics)
		}
		if d.client == nil {
			t.Error("valid ProviderData must wire the PagefileClient")
		}
	})
}

// ---------------------------------------------------------------------------
// Read — happy paths
// ---------------------------------------------------------------------------

func TestWindowsPagefileDataSource_Read_HappyCustom(t *testing.T) {
	fake := &fakePagefileClient{readOut: &winclient.PagefileState{
		MachineID: "  " + pfTestMachineID + "  ",
		// Unsorted pending list with a non-canonical spelling: the data
		// source must sort canonically by letter (C: before D:).
		Volumes: []winclient.PagefileVolume{
			{DriveLetter: "D:", InitialSizeMB: 512, MaximumSizeMB: 1024},
			{DriveLetter: "c", InitialSizeMB: 1024, MaximumSizeMB: 2048},
		},
		// Unsorted active list: must be projected sorted by letter.
		ActiveVolumes: []winclient.PagefileActiveVolume{
			{DriveLetter: "D:", AllocatedSizeMB: 512, CurrentUsageMB: 5, PeakUsageMB: 6},
			{DriveLetter: "C:", AllocatedSizeMB: 1500, CurrentUsageMB: 10, PeakUsageMB: 20},
		},
		// Stale totals on the client state: the data source recomputes.
		TotalInitialSizeMB: 9999,
		TotalMaximumSizeMB: 9999,
		RebootRequired:     true,
	}}
	d := &windowsPagefileDataSource{client: fake}

	resp := pfDSDoRead(t, d, pfDSConfig(t))
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %s", pfDiagText(resp.Diagnostics))
	}
	if fake.readCall != 1 {
		t.Fatalf("client Read calls = %d, want 1", fake.readCall)
	}

	m := pfDSModel(t, resp)
	if m.ID.ValueString() != pfTestMachineID {
		t.Errorf("id = %q, want trimmed MachineGuid %q", m.ID.ValueString(), pfTestMachineID)
	}
	if m.AutomaticManaged.ValueBool() {
		t.Error("automatic_managed must be false in custom mode")
	}
	vols := pfDSVolumes(t, m)
	if len(vols) != 2 {
		t.Fatalf("volumes = %+v, want 2 elements", vols)
	}
	if vols[0].DriveLetter.ValueString() != "C:" || vols[0].InitialSizeMB.ValueInt64() != 1024 ||
		vols[0].MaximumSizeMB.ValueInt64() != 2048 || vols[0].NoPagefile.ValueBool() {
		t.Errorf("volumes[0] = %+v, want canonical C: 1024/2048 no_pagefile=false", vols[0])
	}
	if vols[1].DriveLetter.ValueString() != "D:" || vols[1].InitialSizeMB.ValueInt64() != 512 ||
		vols[1].MaximumSizeMB.ValueInt64() != 1024 || vols[1].NoPagefile.ValueBool() {
		t.Errorf("volumes[1] = %+v, want canonical D: 512/1024 no_pagefile=false", vols[1])
	}
	if m.TotalInitialSizeMB.ValueInt64() != 1536 || m.TotalMaximumSizeMB.ValueInt64() != 3072 {
		t.Errorf("totals = %d/%d, want recomputed 1536/3072", m.TotalInitialSizeMB.ValueInt64(), m.TotalMaximumSizeMB.ValueInt64())
	}
	if !m.RebootRequired.ValueBool() {
		t.Error("reboot_required must pass through from the client state")
	}
	actives := pfDSActiveVolumes(t, m)
	if len(actives) != 2 {
		t.Fatalf("active_volumes = %+v, want 2 elements", actives)
	}
	if actives[0].DriveLetter.ValueString() != "C:" || actives[0].AllocatedSizeMB.ValueInt64() != 1500 ||
		actives[0].CurrentUsageMB.ValueInt64() != 10 || actives[0].PeakUsageMB.ValueInt64() != 20 {
		t.Errorf("active_volumes[0] = %+v, want sorted C: 1500/10/20 passthrough", actives[0])
	}
	if actives[1].DriveLetter.ValueString() != "D:" || actives[1].AllocatedSizeMB.ValueInt64() != 512 ||
		actives[1].CurrentUsageMB.ValueInt64() != 5 || actives[1].PeakUsageMB.ValueInt64() != 6 {
		t.Errorf("active_volumes[1] = %+v, want sorted D: 512/5/6 passthrough", actives[1])
	}
}

func TestWindowsPagefileDataSource_Read_AutomaticProjection(t *testing.T) {
	live := okPagefileAutomaticState()
	// Vestigial pending entries and stale totals must still project to an
	// empty volumes list with zero totals in automatic mode.
	live.Volumes = []winclient.PagefileVolume{
		{DriveLetter: "C:", InitialSizeMB: 0, MaximumSizeMB: 0},
		{DriveLetter: "D:", InitialSizeMB: 1024, MaximumSizeMB: 2048},
	}
	live.TotalInitialSizeMB = 777
	live.TotalMaximumSizeMB = 777
	live.RebootRequired = true
	fake := &fakePagefileClient{readOut: live}
	d := &windowsPagefileDataSource{client: fake}

	resp := pfDSDoRead(t, d, pfDSConfig(t))
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %s", pfDiagText(resp.Diagnostics))
	}
	m := pfDSModel(t, resp)
	if m.ID.ValueString() != pfTestMachineID {
		t.Errorf("id = %q, want MachineGuid %q", m.ID.ValueString(), pfTestMachineID)
	}
	if !m.AutomaticManaged.ValueBool() {
		t.Error("automatic_managed must be true")
	}
	if vols := pfDSVolumes(t, m); len(vols) != 0 {
		t.Errorf("automatic volumes must project empty, got %+v", vols)
	}
	if m.TotalInitialSizeMB.ValueInt64() != 0 || m.TotalMaximumSizeMB.ValueInt64() != 0 {
		t.Errorf("automatic totals must be zero, got %d/%d", m.TotalInitialSizeMB.ValueInt64(), m.TotalMaximumSizeMB.ValueInt64())
	}
	if !m.RebootRequired.ValueBool() {
		t.Error("reboot_required must pass through in automatic mode")
	}
	actives := pfDSActiveVolumes(t, m)
	if len(actives) != 1 || actives[0].DriveLetter.ValueString() != "C:" || actives[0].AllocatedSizeMB.ValueInt64() != 4096 {
		t.Errorf("active_volumes = %+v, want the automatic-mode active passthrough", actives)
	}
}

func TestWindowsPagefileDataSource_Read_TotalsZeroPairAndNoPagefileForcedFalse(t *testing.T) {
	fake := &fakePagefileClient{readOut: &winclient.PagefileState{
		MachineID: pfTestMachineID,
		Volumes: []winclient.PagefileVolume{
			{DriveLetter: "C:", InitialSizeMB: 0, MaximumSizeMB: 0},
			// A client-side no_pagefile row (never synthesised by the real
			// Read) must be projected with no_pagefile=false: listed
			// volumes in the data source are sized pending entries only.
			{DriveLetter: "D:", NoPagefile: true},
			{DriveLetter: "E:", InitialSizeMB: 512, MaximumSizeMB: 512},
		},
		TotalInitialSizeMB: 9999,
		TotalMaximumSizeMB: 9999,
	}}
	d := &windowsPagefileDataSource{client: fake}

	resp := pfDSDoRead(t, d, pfDSConfig(t))
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %s", pfDiagText(resp.Diagnostics))
	}
	m := pfDSModel(t, resp)
	vols := pfDSVolumes(t, m)
	if len(vols) != 3 {
		t.Fatalf("volumes = %+v, want 3 elements", vols)
	}
	for i, v := range vols {
		if v.NoPagefile.ValueBool() {
			t.Errorf("volumes[%d] (%s) no_pagefile must always be false in the data source", i, v.DriveLetter.ValueString())
		}
	}
	if vols[0].DriveLetter.ValueString() != "C:" || vols[0].InitialSizeMB.ValueInt64() != 0 || vols[0].MaximumSizeMB.ValueInt64() != 0 {
		t.Errorf("volumes[0] = %+v, want the preserved 0/0 system-managed pair", vols[0])
	}
	if m.TotalInitialSizeMB.ValueInt64() != 512 || m.TotalMaximumSizeMB.ValueInt64() != 512 {
		t.Errorf("totals = %d/%d, want 512/512 (0/0 contributes 0, recomputed not 9999)",
			m.TotalInitialSizeMB.ValueInt64(), m.TotalMaximumSizeMB.ValueInt64())
	}
	if m.RebootRequired.ValueBool() {
		t.Error("reboot_required=false must pass through")
	}
}

func TestWindowsPagefileDataSource_Read_RebootPassthrough(t *testing.T) {
	for _, want := range []bool{false, true} {
		live := okPagefileState()
		live.RebootRequired = want
		d := &windowsPagefileDataSource{client: &fakePagefileClient{readOut: live}}
		resp := pfDSDoRead(t, d, pfDSConfig(t))
		if resp.Diagnostics.HasError() {
			t.Fatalf("reboot=%v: Read diags: %s", want, pfDiagText(resp.Diagnostics))
		}
		if got := pfDSModel(t, resp).RebootRequired.ValueBool(); got != want {
			t.Errorf("reboot_required = %v, want passthrough %v", got, want)
		}
	}
}

func TestWindowsPagefileDataSource_Read_EmptyPendingAndActiveProjectAsEmptyLists(t *testing.T) {
	fake := &fakePagefileClient{readOut: &winclient.PagefileState{
		MachineID: pfTestMachineID,
		// Custom mode with no pending entries and no active runtime
		// pagefiles (e.g. a minimal container image): both lists must
		// project as empty computed lists, never null.
	}}
	d := &windowsPagefileDataSource{client: fake}

	resp := pfDSDoRead(t, d, pfDSConfig(t))
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %s", pfDiagText(resp.Diagnostics))
	}
	m := pfDSModel(t, resp)
	if vols := pfDSVolumes(t, m); len(vols) != 0 {
		t.Errorf("volumes = %+v, want empty list", vols)
	}
	if actives := pfDSActiveVolumes(t, m); len(actives) != 0 {
		t.Errorf("active_volumes = %+v, want empty list", actives)
	}
	if m.TotalInitialSizeMB.ValueInt64() != 0 || m.TotalMaximumSizeMB.ValueInt64() != 0 {
		t.Errorf("totals = %d/%d, want 0/0", m.TotalInitialSizeMB.ValueInt64(), m.TotalMaximumSizeMB.ValueInt64())
	}
}

// ---------------------------------------------------------------------------
// Read — identity and client failures
// ---------------------------------------------------------------------------

func TestWindowsPagefileDataSource_Read_MissingMachineIDErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  *winclient.PagefileState
	}{
		{"empty MachineGuid", &winclient.PagefileState{MachineID: ""}},
		{"whitespace MachineGuid", &winclient.PagefileState{MachineID: "   "}},
		{"nil state", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &windowsPagefileDataSource{client: &fakePagefileClient{readOut: tc.out}}
			resp := pfDSDoRead(t, d, pfDSConfig(t))
			if !resp.Diagnostics.HasError() {
				t.Fatal("unreadable MachineGuid must error, never synthesize a placeholder id")
			}
			if !strings.Contains(pfDiagText(resp.Diagnostics), "MachineGuid") {
				t.Errorf("diagnostic must hint the MachineGuid, got %s", pfDiagText(resp.Diagnostics))
			}
		})
	}
}

func TestWindowsPagefileDataSource_Read_ClientErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		wantSub string
	}{
		{
			name:    "timeout kind",
			err:     winclient.NewPagefileError(winclient.PagefileErrorTimeout, "operation timed out", context.DeadlineExceeded, nil),
			wantSub: "timeout",
		},
		{
			name:    "access denied kind",
			err:     winclient.NewPagefileError(winclient.PagefileErrorAccessDenied, "denied", nil, nil),
			wantSub: "access_denied",
		},
		{
			name:    "wmi error kind",
			err:     winclient.NewPagefileError(winclient.PagefileErrorWMI, "CIM class unavailable", nil, nil),
			wantSub: "wmi_error",
		},
		{
			name:    "generic transport error",
			err:     errors.New("SSH unreachable"),
			wantSub: "SSH unreachable",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &windowsPagefileDataSource{client: &fakePagefileClient{readErr: tc.err}}
			resp := pfDSDoRead(t, d, pfDSConfig(t))
			if !resp.Diagnostics.HasError() {
				t.Fatal("client failure must surface as an error diagnostic")
			}
			if !strings.Contains(pfDiagText(resp.Diagnostics), tc.wantSub) {
				t.Errorf("diagnostic must contain %q, got %s", tc.wantSub, pfDiagText(resp.Diagnostics))
			}
		})
	}
}

func TestWindowsPagefileDataSource_Read_NilClient(t *testing.T) {
	d := &windowsPagefileDataSource{}
	resp := pfDSDoRead(t, d, pfDSConfig(t))
	if !resp.Diagnostics.HasError() {
		t.Fatal("unconfigured data source must error")
	}
	if !strings.Contains(pfDiagText(resp.Diagnostics), "Provider not configured") {
		t.Errorf("diagnostic must say the provider is not configured, got %s", pfDiagText(resp.Diagnostics))
	}
}

// ---------------------------------------------------------------------------
// Read — timeouts
// ---------------------------------------------------------------------------

func TestWindowsPagefileDataSource_Read_BoundedByTimeouts(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		customRead string
		want       time.Duration
	}{
		{"default", "", pagefileDSDefaultTimeout},
		{"custom", "8s", 8 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePagefileClientDS{fakePagefileClient: &fakePagefileClient{readOut: okPagefileState()}}
			d := &windowsPagefileDataSource{client: fake}
			cfg := pfDSConfig(t)
			if tc.customRead != "" {
				cfg = dsConfigWithReadTimeout(t, cfg, tc.customRead)
			}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
			d.Read(ctx, datasource.ReadRequest{Config: cfg}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Read diags: %s", pfDiagText(resp.Diagnostics))
			}
			if !fake.ok {
				t.Fatal("Read ran without a context deadline; timeouts.read is not bound")
			}
			if remaining := time.Until(fake.deadline); remaining <= 0 || remaining > tc.want {
				t.Errorf("Read deadline in %v, want (0, %v]", remaining, tc.want)
			}
		})
	}
}

func TestWindowsPagefileDataSource_Read_InvalidTimeoutErrorsBeforeClientCall(t *testing.T) {
	fake := &fakePagefileClient{readOut: okPagefileState()}
	d := &windowsPagefileDataSource{client: fake}
	cfg := dsConfigWithReadTimeout(t, pfDSConfig(t), "not-a-duration")
	resp := pfDSDoRead(t, d, cfg)
	if !resp.Diagnostics.HasError() {
		t.Fatal("invalid timeouts.read must error")
	}
	if fake.readCall != 0 {
		t.Errorf("client Read calls = %d, want 0 (timeout parse must fail first)", fake.readCall)
	}
}
