// Package provider — unit tests for the windows_partition data source.
//
// These tests exercise the data source schema, Metadata, Configure and Read
// handlers without SSH. The fakePartitionClient, okPartitionInfo and
// okPartitionID helpers defined in resource_windows_partition_test.go are
// reused (same package); the data source reuses the sibling resource's
// WindowsPartitionClient.Read, so no new winclient code is under test here.
//
// Edge cases covered:
//
//	Metadata     — returns "windows_partition"
//	Schema       — 16 attributes present (incl. timeouts.read)
//	Configure    — nil ProviderData / wrong type / valid client
//	Lookup key   — GPT GUID (case/braces), MBR offset, none/both/unknown
//	Read (GPT)   — happy path, state populated, id = <disk>|<GUID>
//	Read (MBR)   — offset lookup, guid null, mbr_type canonical, id = <disk>|<offset>
//	Read (nil)   — (nil, nil) result → "not found" diagnostic (never silent)
//	Read (kind)  — typed not_found error → diagnostic carries the not_found kind
//	Read (other) — unknown/transport error → diagnostic error
//	Read (guard) — missing/ambiguous lookup or nil client → error, no remote call
//	Read (time)  — bounded by timeouts.read (default + custom)
package provider

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// Schema-shaped tftypes helpers
// ---------------------------------------------------------------------------

func dsPartitionObjectType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                 tftypes.String,
		"disk_unique_id":     tftypes.String,
		"guid":               tftypes.String,
		"offset_bytes":       tftypes.Number,
		"partition_number":   tftypes.Number,
		"size_bytes":         tftypes.Number,
		"drive_letter":       tftypes.String,
		"gpt_type":           tftypes.String,
		"mbr_type":           tftypes.String,
		"is_hidden":          tftypes.Bool,
		"is_active":          tftypes.Bool,
		"is_boot":            tftypes.Bool,
		"is_system":          tftypes.Bool,
		"operational_status": tftypes.String,
		"access_paths": tftypes.List{
			ElementType: tftypes.String,
		},
		"timeouts": dsTimeoutsObjType(),
	}}
}

func dsPartitionObj(overrides map[string]tftypes.Value) tftypes.Value {
	emptyList := tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil)
	base := map[string]tftypes.Value{
		"id":                 tftypes.NewValue(tftypes.String, nil),
		"disk_unique_id":     tftypes.NewValue(tftypes.String, nil),
		"guid":               tftypes.NewValue(tftypes.String, nil),
		"offset_bytes":       tftypes.NewValue(tftypes.Number, nil),
		"partition_number":   tftypes.NewValue(tftypes.Number, nil),
		"size_bytes":         tftypes.NewValue(tftypes.Number, nil),
		"drive_letter":       tftypes.NewValue(tftypes.String, nil),
		"gpt_type":           tftypes.NewValue(tftypes.String, nil),
		"mbr_type":           tftypes.NewValue(tftypes.String, nil),
		"is_hidden":          tftypes.NewValue(tftypes.Bool, nil),
		"is_active":          tftypes.NewValue(tftypes.Bool, nil),
		"is_boot":            tftypes.NewValue(tftypes.Bool, nil),
		"is_system":          tftypes.NewValue(tftypes.Bool, nil),
		"operational_status": tftypes.NewValue(tftypes.String, nil),
		"access_paths":       emptyList,
		"timeouts":           dsNullTimeoutsValue(),
	}
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(dsPartitionObjectType(), base)
}

func dsPartitionSchema() datasourceschema.Schema {
	ds := &windowsPartitionDataSource{}
	resp := &datasource.SchemaResponse{}
	ds.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	return resp.Schema
}

func dsPartitionConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{
		Schema: dsPartitionSchema(),
		Raw:    dsPartitionObj(overrides),
	}
}

// ---------------------------------------------------------------------------
// Metadata + Schema
// ---------------------------------------------------------------------------

func TestPartitionDataSource_Metadata(t *testing.T) {
	ds := &windowsPartitionDataSource{}
	req := datasource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &datasource.MetadataResponse{}
	ds.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_partition" {
		t.Errorf("TypeName = %q, want windows_partition (same TF type as the resource)", resp.TypeName)
	}
}

func TestPartitionDataSource_Schema_HasAttributes(t *testing.T) {
	s := dsPartitionSchema()
	want := []string{
		"id", "disk_unique_id", "guid", "offset_bytes",
		"partition_number", "size_bytes", "drive_letter",
		"gpt_type", "mbr_type", "is_hidden", "is_active",
		"is_boot", "is_system", "operational_status",
		"access_paths", "timeouts",
	}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("datasource schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != len(want) {
		t.Errorf("datasource schema has %d attributes, want %d", len(s.Attributes), len(want))
	}
}

func TestPartitionDataSource_Schema_DiskRequired(t *testing.T) {
	s := dsPartitionSchema()
	attr, ok := s.Attributes["disk_unique_id"]
	if !ok {
		t.Fatal("missing disk_unique_id attribute")
	}
	type requiredAttr interface{ IsRequired() bool }
	ra, ok := attr.(requiredAttr)
	if !ok {
		t.Fatal("disk_unique_id has no IsRequired (unexpected attribute type)")
	}
	if !ra.IsRequired() {
		t.Error("disk_unique_id should be Required")
	}
}

func TestPartitionDataSource_Schema_LookupKeysOptionalComputed(t *testing.T) {
	s := dsPartitionSchema()
	for _, name := range []string{"guid", "offset_bytes"} {
		attr, ok := s.Attributes[name]
		if !ok {
			t.Fatalf("missing %s attribute", name)
		}
		type optComp interface {
			IsOptional() bool
			IsComputed() bool
		}
		oc, ok := attr.(optComp)
		if !ok {
			t.Fatalf("%s has unexpected attribute type %T", name, attr)
		}
		if !oc.IsOptional() || !oc.IsComputed() {
			t.Errorf("%s should be Optional+Computed, got optional=%v computed=%v", name, oc.IsOptional(), oc.IsComputed())
		}
	}
	// guid carries a GUID-format validator (braces tolerated); offset_bytes
	// carries AtLeast(0). Presence (not exact messages) is what converges
	// with the implementation.
	guidAttr, _ := s.Attributes["guid"].(datasourceschema.StringAttribute)
	if len(guidAttr.Validators) == 0 {
		t.Error("guid should carry a GUID-format validator")
	}
	offsetAttr, _ := s.Attributes["offset_bytes"].(datasourceschema.Int64Attribute)
	if len(offsetAttr.Validators) == 0 {
		t.Error("offset_bytes should carry an AtLeast(0) validator")
	}
}

func TestPartitionDataSource_ConfigValidators_ExactlyOneOf(t *testing.T) {
	ds := &windowsPartitionDataSource{}
	validators := ds.ConfigValidators(context.Background())
	if len(validators) != 1 {
		t.Fatalf("want exactly 1 ConfigValidator (ExactlyOneOf guid/offset_bytes), got %d", len(validators))
	}
	desc := validators[0].Description(context.Background()) + "\n" + validators[0].MarkdownDescription(context.Background())
	for _, want := range []string{"guid", "offset_bytes"} {
		if !strings.Contains(desc, want) {
			t.Errorf("ExactlyOneOf description should mention %q, got: %q", want, desc)
		}
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestPartitionDataSource_Configure_NilProviderData(t *testing.T) {
	ds := &windowsPartitionDataSource{}
	resp := &datasource.ConfigureResponse{}
	ds.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should be a no-op, got %v", resp.Diagnostics)
	}
	if ds.partitions != nil {
		t.Error("nil ProviderData must leave partitions unset")
	}
}

func TestPartitionDataSource_Configure_WrongType(t *testing.T) {
	ds := &windowsPartitionDataSource{}
	resp := &datasource.ConfigureResponse{}
	ds.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong-type ProviderData should error")
	}
}

func TestPartitionDataSource_Configure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: winclient.BoolPtr(true)})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	ds := &windowsPartitionDataSource{}
	resp := &datasource.ConfigureResponse{}
	ds.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if ds.partitions == nil {
		t.Error("Configure must populate partitions")
	}
}

// ---------------------------------------------------------------------------
// partitionDSLookupKeyFromTF / partitionDSStringOrNull (pure-Go)
// ---------------------------------------------------------------------------

func TestPartitionDSLookupKeyFromTF_Table(t *testing.T) {
	guid := "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
	strVal := func(s string) types.String {
		if s == "{unknown}" {
			return types.StringUnknown()
		}
		if s == "" {
			return types.StringNull()
		}
		return types.StringValue(s)
	}
	intVal := func(n *int64) types.Int64 {
		if n == nil {
			return types.Int64Null()
		}
		return types.Int64Value(*n)
	}
	cases := []struct {
		name   string
		guid   string // "" = null; "{unknown}" = unknown
		offset *int64
		want   string
		ok     bool
	}{
		{"gpt upper", guid, nil, guid, true},
		{"gpt lower canonicalises", "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", nil, guid, true},
		{"gpt braced tolerated", "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}", nil, guid, true},
		{"gpt padded tolerated", "  " + guid + "  ", nil, guid, true},
		{"mbr offset", "", partitionDSInt64Ptr(1048576), "1048576", true},
		{"mbr zero offset", "", partitionDSInt64Ptr(0), "0", true},
		{"none set", "", nil, "", false},
		{"blank guid counts as unset", "   ", nil, "", false},
		{"both set refused", guid, partitionDSInt64Ptr(1048576), "", false},
		{"unknown guid counts as unset", "{unknown}", nil, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := partitionDSLookupKeyFromTF(strVal(tc.guid), intVal(tc.offset))
			if ok != tc.ok || got != tc.want {
				t.Errorf("lookup = (%q, %v), want (%q, %v)", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func partitionDSInt64Ptr(n int64) *int64 { return &n }

func TestPartitionDSStringOrNull(t *testing.T) {
	if got := partitionDSStringOrNull(""); !got.IsNull() {
		t.Errorf("empty must become null, got %v", got)
	}
	if got := partitionDSStringOrNull("   "); !got.IsNull() {
		t.Errorf("blank must become null, got %v", got)
	}
	if got := partitionDSStringOrNull("E"); got.IsNull() || got.ValueString() != "E" {
		t.Errorf("non-empty must stay a value, got %v", got)
	}
}

// ---------------------------------------------------------------------------
// Read — happy paths
// ---------------------------------------------------------------------------

func TestPartitionDataSource_Read_HappyPath_GPT(t *testing.T) {
	info := okPartitionInfo()
	fake := &fakePartitionClient{readOut: info}
	ds := &windowsPartitionDataSource{partitions: fake}

	req := datasource.ReadRequest{
		Config: dsPartitionConfig(t, map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, info.DiskUniqueID),
			"guid":           tftypes.NewValue(tftypes.String, info.GUID),
		}),
	}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsPartitionSchema()}}
	ds.Read(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if fake.readID != info.DiskUniqueID || fake.readKey != info.GUID {
		t.Errorf("Read should resolve by (disk, guid) = (%q, %q), got (%q, %q)",
			info.DiskUniqueID, info.GUID, fake.readID, fake.readKey)
	}
	var m windowsPartitionDataSourceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ID.ValueString() != okPartitionID() {
		t.Errorf("id = %q, want %q", m.ID.ValueString(), okPartitionID())
	}
	if m.DiskUniqueID.ValueString() != info.DiskUniqueID {
		t.Errorf("disk_unique_id = %q, want %q", m.DiskUniqueID.ValueString(), info.DiskUniqueID)
	}
	if m.GUID.ValueString() != info.GUID {
		t.Errorf("guid = %q, want %q", m.GUID.ValueString(), info.GUID)
	}
	if m.OffsetBytes.ValueInt64() != info.OffsetBytes {
		t.Errorf("offset_bytes = %d, want %d", m.OffsetBytes.ValueInt64(), info.OffsetBytes)
	}
	if m.PartitionNumber.ValueInt64() != int64(info.PartitionNumber) {
		t.Errorf("partition_number = %d, want %d", m.PartitionNumber.ValueInt64(), info.PartitionNumber)
	}
	if m.SizeBytes.ValueInt64() != info.SizeBytes {
		t.Errorf("size_bytes = %d, want %d", m.SizeBytes.ValueInt64(), info.SizeBytes)
	}
	if m.DriveLetter.ValueString() != "E" {
		t.Errorf("drive_letter = %v, want E", m.DriveLetter)
	}
	if m.GptType.ValueString() != info.GptType {
		t.Errorf("gpt_type = %q, want %q", m.GptType.ValueString(), info.GptType)
	}
	if !m.MbrType.IsNull() {
		t.Errorf("mbr_type must be null on GPT, got %v", m.MbrType)
	}
	if m.IsHidden.ValueBool() != info.IsHidden || m.IsActive.ValueBool() != info.IsActive ||
		m.IsBoot.ValueBool() != info.IsBoot || m.IsSystem.ValueBool() != info.IsSystem {
		t.Errorf("flags not projected: hidden=%v active=%v boot=%v system=%v",
			m.IsHidden, m.IsActive, m.IsBoot, m.IsSystem)
	}
	if m.OperationalStatus.ValueString() != "Online" {
		t.Errorf("operational_status = %q, want Online", m.OperationalStatus.ValueString())
	}
	if got := len(m.AccessPaths.Elements()); got != 1 {
		t.Errorf("access_paths has %d elements, want 1", got)
	}
}

// Lower-case braced GUID input still resolves to the canonical upper-case key.
func TestPartitionDataSource_Read_GUIDInputCanonicalised(t *testing.T) {
	info := okPartitionInfo()
	fake := &fakePartitionClient{readOut: info}
	ds := &windowsPartitionDataSource{partitions: fake}

	req := datasource.ReadRequest{
		Config: dsPartitionConfig(t, map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, info.DiskUniqueID),
			"guid":           tftypes.NewValue(tftypes.String, "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}"),
		}),
	}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsPartitionSchema()}}
	ds.Read(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if fake.readKey != info.GUID {
		t.Errorf("lookup key = %q, want canonical %q", fake.readKey, info.GUID)
	}
}

func mbrPartitionInfo() *winclient.PartitionInfo {
	return &winclient.PartitionInfo{
		DiskUniqueID:      okPartitionInfo().DiskUniqueID,
		PartitionNumber:   1,
		GUID:              "",
		OffsetBytes:       1048576,
		SizeBytes:         16777216,
		DriveLetter:       "",
		GptType:           "",
		MbrType:           "0x07",
		IsHidden:          false,
		IsActive:          true,
		IsBoot:            false,
		IsSystem:          false,
		OperationalStatus: "Online",
		AccessPaths:       []string{},
	}
}

func TestPartitionDataSource_Read_HappyPath_MBR(t *testing.T) {
	info := mbrPartitionInfo()
	fake := &fakePartitionClient{readOut: info}
	ds := &windowsPartitionDataSource{partitions: fake}

	req := datasource.ReadRequest{
		Config: dsPartitionConfig(t, map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, info.DiskUniqueID),
			"offset_bytes":   tftypes.NewValue(tftypes.Number, 1048576),
		}),
	}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsPartitionSchema()}}
	ds.Read(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if fake.readID != info.DiskUniqueID || fake.readKey != "1048576" {
		t.Errorf("Read should resolve by (disk, offset) = (%q, %q), got (%q, %q)",
			info.DiskUniqueID, "1048576", fake.readID, fake.readKey)
	}
	var m windowsPartitionDataSourceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	wantID, err := winclient.BuildPartitionID(info.DiskUniqueID, "1048576")
	if err != nil {
		t.Fatalf("BuildPartitionID: %v", err)
	}
	if m.ID.ValueString() != wantID {
		t.Errorf("id = %q, want %q", m.ID.ValueString(), wantID)
	}
	if !m.GUID.IsNull() {
		t.Errorf("guid must be null on MBR, got %v", m.GUID)
	}
	if m.OffsetBytes.ValueInt64() != 1048576 {
		t.Errorf("offset_bytes = %v, want 1048576", m.OffsetBytes)
	}
	if m.MbrType.ValueString() != "0x07" {
		t.Errorf("mbr_type = %v, want 0x07", m.MbrType)
	}
	if !m.GptType.IsNull() {
		t.Errorf("gpt_type must be null on MBR, got %v", m.GptType)
	}
	if !m.DriveLetter.IsNull() {
		t.Errorf("letterless partition must map to null, got %v", m.DriveLetter)
	}
	if !m.IsActive.ValueBool() {
		t.Error("is_active must reflect the observed MBR flag")
	}
}

// ---------------------------------------------------------------------------
// Read — not found / errors / guards
// ---------------------------------------------------------------------------

func TestPartitionDataSource_Read_NilResult_NotFound(t *testing.T) {
	info := okPartitionInfo()
	fake := &fakePartitionClient{readOut: nil, readErr: nil}
	ds := &windowsPartitionDataSource{partitions: fake}

	req := datasource.ReadRequest{
		Config: dsPartitionConfig(t, map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, info.DiskUniqueID),
			"guid":           tftypes.NewValue(tftypes.String, info.GUID),
		}),
	}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsPartitionSchema()}}
	ds.Read(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("nil result must surface a not-found error (data sources never drop state silently)")
	}
	joined := strings.Join(partitionDSDiagTexts(resp), "\n")
	if !strings.Contains(strings.ToLower(joined), "not found") {
		t.Errorf("diagnostic should say not found, got:\n%s", joined)
	}
}

// A typed not_found error from the client must surface with its kind.
func TestPartitionDataSource_Read_NotFoundKind(t *testing.T) {
	info := okPartitionInfo()
	fake := &fakePartitionClient{
		readErr: winclient.NewPartitionError(winclient.PartitionErrorNotFound,
			"partition not found", nil, map[string]string{"key": info.GUID}),
	}
	ds := &windowsPartitionDataSource{partitions: fake}

	req := datasource.ReadRequest{
		Config: dsPartitionConfig(t, map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, info.DiskUniqueID),
			"guid":           tftypes.NewValue(tftypes.String, info.GUID),
		}),
	}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsPartitionSchema()}}
	ds.Read(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("typed not_found error must surface a diagnostic")
	}
	joined := strings.Join(partitionDSDiagTexts(resp), "\n")
	if !strings.Contains(joined, "not_found") {
		t.Errorf("diagnostic should carry the not_found kind, got:\n%s", joined)
	}
}

func TestPartitionDataSource_Read_UnknownError(t *testing.T) {
	info := okPartitionInfo()
	fake := &fakePartitionClient{
		readErr: winclient.NewPartitionError(winclient.PartitionErrorUnknown,
			"SSH timeout", nil, nil),
	}
	ds := &windowsPartitionDataSource{partitions: fake}

	req := datasource.ReadRequest{
		Config: dsPartitionConfig(t, map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, info.DiskUniqueID),
			"guid":           tftypes.NewValue(tftypes.String, info.GUID),
		}),
	}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsPartitionSchema()}}
	ds.Read(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("transport/unknown error must surface a diagnostic")
	}
}

func TestPartitionDataSource_Read_MissingLookup_NoRemoteCall(t *testing.T) {
	info := okPartitionInfo()
	newReq := func(overrides map[string]tftypes.Value) datasource.ReadRequest {
		return datasource.ReadRequest{Config: dsPartitionConfig(t, overrides)}
	}
	cases := map[string]datasource.ReadRequest{
		"none set": newReq(map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, info.DiskUniqueID),
		}),
		"both set": newReq(map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, info.DiskUniqueID),
			"guid":           tftypes.NewValue(tftypes.String, info.GUID),
			"offset_bytes":   tftypes.NewValue(tftypes.Number, 1048576),
		}),
		"empty disk": newReq(map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, "  "),
			"guid":           tftypes.NewValue(tftypes.String, info.GUID),
		}),
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			fake := &fakePartitionClient{readOut: info}
			ds := &windowsPartitionDataSource{partitions: fake}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsPartitionSchema()}}
			ds.Read(context.Background(), req, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatal("ambiguous/missing lookup must error")
			}
			if len(fake.calls) != 0 {
				t.Errorf("invalid lookup must not reach the host, calls=%v", fake.calls)
			}
			joined := strings.Join(partitionDSDiagTexts(resp), "\n")
			if !strings.Contains(joined, "Missing partition lookup") {
				t.Errorf("diagnostic should explain the missing lookup, got:\n%s", joined)
			}
		})
	}
}

func TestPartitionDataSource_Read_NilClient(t *testing.T) {
	info := okPartitionInfo()
	ds := &windowsPartitionDataSource{}
	req := datasource.ReadRequest{
		Config: dsPartitionConfig(t, map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, info.DiskUniqueID),
			"guid":           tftypes.NewValue(tftypes.String, info.GUID),
		}),
	}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsPartitionSchema()}}
	ds.Read(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("nil client must error with 'Provider not configured'")
	}
	joined := strings.Join(partitionDSDiagTexts(resp), "\n")
	if !strings.Contains(joined, "Provider not configured") {
		t.Errorf("diagnostic should say Provider not configured, got:\n%s", joined)
	}
}

// ---------------------------------------------------------------------------
// Read — bounded by timeouts.read
// ---------------------------------------------------------------------------

type deadlinePartitionDSClient struct {
	*fakePartitionClient
	deadline time.Time
	ok       bool
}

func (f *deadlinePartitionDSClient) Read(ctx context.Context, diskUniqueID, key string) (*winclient.PartitionInfo, error) {
	f.deadline, f.ok = ctx.Deadline()
	return f.fakePartitionClient.Read(ctx, diskUniqueID, key)
}

func TestPartitionDataSource_Read_BoundedByTimeouts(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name       string
		customRead string
		want       time.Duration
	}{
		{"default", "", partitionDSDefaultTimeout},
		{"custom", "8s", 8 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info := okPartitionInfo()
			fake := &deadlinePartitionDSClient{fakePartitionClient: &fakePartitionClient{readOut: info}}
			ds := &windowsPartitionDataSource{partitions: fake}
			cfg := dsPartitionConfig(t, map[string]tftypes.Value{
				"disk_unique_id": tftypes.NewValue(tftypes.String, info.DiskUniqueID),
				"guid":           tftypes.NewValue(tftypes.String, info.GUID),
			})
			if tc.customRead != "" {
				cfg = dsConfigWithReadTimeout(t, cfg, tc.customRead)
			}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsPartitionSchema()}}
			ds.Read(ctx, datasource.ReadRequest{Config: cfg}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected diags: %v", resp.Diagnostics)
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

func TestPartitionDataSource_DefaultTimeout(t *testing.T) {
	if partitionDSDefaultTimeout != 15*time.Minute {
		t.Errorf("partitionDSDefaultTimeout = %v, want 15m (same as the resource default)", partitionDSDefaultTimeout)
	}
}

// ---------------------------------------------------------------------------
// Issue #641: observed type projection (DS twin)
// ---------------------------------------------------------------------------
//
// The data source shares the resource's observed-projection helpers
// (partitionGptTypeFromObserved / partitionMbrTypeFromObserved): raw host
// spellings (braced/lowercase GUID, decimal MBR byte) must land in
// computed state in canonical form, and an empty observed type (wrong
// disk style) must project null. Expected values come from the exported
// winclient canonicalisers (via the partition641Canon* helpers in
// resource_windows_partition_test.go, same package).

func TestPartitionDataSource_Read_Issue641_ObservedTypeProjection(t *testing.T) {
	readDS := func(t *testing.T, info *winclient.PartitionInfo, overrides map[string]tftypes.Value) windowsPartitionDataSourceModel {
		t.Helper()
		fake := &fakePartitionClient{readOut: info}
		ds := &windowsPartitionDataSource{partitions: fake}
		req := datasource.ReadRequest{Config: dsPartitionConfig(t, overrides)}
		resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsPartitionSchema()}}
		ds.Read(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected diags: %v", resp.Diagnostics)
		}
		var m windowsPartitionDataSourceModel
		if d := resp.State.Get(context.Background(), &m); d.HasError() {
			t.Fatalf("State.Get: %v", d)
		}
		return m
	}

	t.Run("gpt braced lowercase observed canonicalises", func(t *testing.T) {
		info := okPartitionInfo()
		info.GptType = "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}"
		info.MbrType = ""
		m := readDS(t, info, map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, info.DiskUniqueID),
			"guid":           tftypes.NewValue(tftypes.String, info.GUID),
		})
		want := partition641CanonGPT(t, info.GptType)
		if want != winclient.GPTBasicDataPartitionGUID {
			t.Fatalf("canonicaliser sanity: CanonicalizeGPTType(%q) = %q, want well-known %q", info.GptType, want, winclient.GPTBasicDataPartitionGUID)
		}
		if !m.GptType.Equal(types.StringValue(want)) {
			t.Errorf("gpt_type = %v, want canonical observed %q", m.GptType, want)
		}
		if !m.MbrType.IsNull() {
			t.Errorf("mbr_type must be null on GPT, got %v", m.MbrType)
		}
	})

	t.Run("mbr decimal observed canonicalises", func(t *testing.T) {
		info := mbrPartitionInfo()
		info.MbrType = "7"
		info.GptType = ""
		m := readDS(t, info, map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, info.DiskUniqueID),
			"offset_bytes":   tftypes.NewValue(tftypes.Number, info.OffsetBytes),
		})
		want := partition641CanonMBR(t, "7")
		if want != "0x07" {
			t.Fatalf("canonicaliser sanity: CanonicalizeMBRType(%q) = %q, want 0x07", "7", want)
		}
		if !m.MbrType.Equal(types.StringValue(want)) {
			t.Errorf("mbr_type = %v, want canonical observed %q", m.MbrType, want)
		}
		if !m.GptType.IsNull() {
			t.Errorf("gpt_type must be null on MBR, got %v", m.GptType)
		}
	})

	t.Run("empty observed types project null", func(t *testing.T) {
		info := okPartitionInfo()
		info.GptType = ""
		info.MbrType = ""
		m := readDS(t, info, map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, info.DiskUniqueID),
			"guid":           tftypes.NewValue(tftypes.String, info.GUID),
		})
		if !m.GptType.IsNull() {
			t.Errorf("gpt_type must be null for empty observed, got %v", m.GptType)
		}
		if !m.MbrType.IsNull() {
			t.Errorf("mbr_type must be null for empty observed, got %v", m.MbrType)
		}
	})

	// R1 (#641 review): zero observed values (all-zero GUID / canonical
	// 0x00) are the no-type sentinel and project null in the data source
	// too, exactly like empty observed.
	t.Run("zero GUID observed projects null", func(t *testing.T) {
		info := okPartitionInfo()
		info.GptType = "{00000000-0000-0000-0000-000000000000}"
		info.MbrType = ""
		m := readDS(t, info, map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, info.DiskUniqueID),
			"guid":           tftypes.NewValue(tftypes.String, info.GUID),
		})
		if !m.GptType.IsNull() {
			t.Errorf("gpt_type must be null for zero-GUID observed, got %v", m.GptType)
		}
		if !m.MbrType.IsNull() {
			t.Errorf("mbr_type must be null (unaffected by the zero GPT observed), got %v", m.MbrType)
		}
	})

	t.Run("zero MBR byte observed projects null", func(t *testing.T) {
		info := mbrPartitionInfo()
		info.MbrType = "0x00"
		info.GptType = ""
		m := readDS(t, info, map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, info.DiskUniqueID),
			"offset_bytes":   tftypes.NewValue(tftypes.Number, info.OffsetBytes),
		})
		if !m.MbrType.IsNull() {
			t.Errorf("mbr_type must be null for 0x00 observed, got %v", m.MbrType)
		}
		if !m.GptType.IsNull() {
			t.Errorf("gpt_type must be null on MBR, got %v", m.GptType)
		}
	})
}

// ---------------------------------------------------------------------------
// Small test-only helpers (namespaced to avoid collisions)
// ---------------------------------------------------------------------------

func partitionDSDiagTexts(resp *datasource.ReadResponse) []string {
	out := make([]string, 0, len(resp.Diagnostics))
	for _, d := range resp.Diagnostics {
		out = append(out, d.Summary()+"\n"+d.Detail())
	}
	return out
}
