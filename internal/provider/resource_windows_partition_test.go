// Package provider — unit tests for windows_partition.
//
// These tests exercise schema, CRUD handlers, ImportState, helpers and
// addPartitionDiag without touching SSH. CRUD handlers are driven via a
// fakePartitionClient injected into windowsPartitionResource.partitions.
package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// Fake WindowsPartitionClient
// ---------------------------------------------------------------------------

type fakePartitionClient struct {
	readOut *winclient.PartitionInfo
	readErr error
	readID  string
	readKey string

	createOut  *winclient.PartitionInfo
	createErr  error
	createOpts winclient.PartitionCreateOptions

	growOut  *winclient.PartitionInfo
	growErr  error
	growID   string
	growKey  string
	growSize int64

	letterOut    *winclient.PartitionInfo
	letterErr    error
	letterID     string
	letterKey    string
	letterLetter string

	flagsOut    *winclient.PartitionInfo
	flagsErr    error
	flagsID     string
	flagsKey    string
	flagsHidden *bool
	flagsActive *bool

	deleteErr   error
	deleteID    string
	deleteKey   string
	deleteCalls int

	calls []string
}

func (f *fakePartitionClient) Create(_ context.Context, opts winclient.PartitionCreateOptions) (*winclient.PartitionInfo, error) {
	f.calls = append(f.calls, "create")
	f.createOpts = opts
	if f.createErr != nil {
		return nil, f.createErr
	}
	return f.createOut, nil
}

func (f *fakePartitionClient) Read(_ context.Context, diskUniqueID, key string) (*winclient.PartitionInfo, error) {
	f.calls = append(f.calls, "read")
	f.readID, f.readKey = diskUniqueID, key
	return f.readOut, f.readErr
}

func (f *fakePartitionClient) Grow(_ context.Context, diskUniqueID, key string, sizeBytes int64) (*winclient.PartitionInfo, error) {
	f.calls = append(f.calls, "grow")
	f.growID, f.growKey, f.growSize = diskUniqueID, key, sizeBytes
	if f.growErr != nil {
		return nil, f.growErr
	}
	return f.growOut, nil
}

func (f *fakePartitionClient) SetDriveLetter(_ context.Context, diskUniqueID, key, letter string) (*winclient.PartitionInfo, error) {
	f.calls = append(f.calls, "set_letter")
	f.letterID, f.letterKey, f.letterLetter = diskUniqueID, key, letter
	if f.letterErr != nil {
		return nil, f.letterErr
	}
	return f.letterOut, nil
}

func (f *fakePartitionClient) SetFlags(_ context.Context, diskUniqueID, key string, hidden, active *bool) (*winclient.PartitionInfo, error) {
	f.calls = append(f.calls, "set_flags")
	f.flagsID, f.flagsKey, f.flagsHidden, f.flagsActive = diskUniqueID, key, hidden, active
	if f.flagsErr != nil {
		return nil, f.flagsErr
	}
	return f.flagsOut, nil
}

func (f *fakePartitionClient) Delete(_ context.Context, diskUniqueID, key string) error {
	f.calls = append(f.calls, "delete")
	f.deleteID, f.deleteKey = diskUniqueID, key
	f.deleteCalls++
	return f.deleteErr
}

func okPartitionInfo() *winclient.PartitionInfo {
	return &winclient.PartitionInfo{
		DiskUniqueID:      "SCSI\\DISK&VEN_MSFT&PROD_VIRTUAL_DISK",
		PartitionNumber:   3,
		GUID:              "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
		OffsetBytes:       1048576,
		SizeBytes:         16777216,
		DriveLetter:       "E",
		GptType:           "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
		MbrType:           "",
		IsHidden:          false,
		IsActive:          false,
		IsBoot:            false,
		IsSystem:          false,
		OperationalStatus: "Online",
		AccessPaths:       []string{`E:\`},
	}
}

func okPartitionID() string {
	id, err := winclient.BuildPartitionID(okPartitionInfo().DiskUniqueID,
		winclient.PartitionResourceKey(okPartitionInfo()))
	if err != nil {
		panic(err)
	}
	return id
}

// ---------------------------------------------------------------------------
// Schema-shaped tftypes object helpers
// ---------------------------------------------------------------------------

func partitionObjectType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                 tftypes.String,
		"disk_unique_id":     tftypes.String,
		"size_bytes":         tftypes.Number,
		"use_maximum_size":   tftypes.Bool,
		"offset_bytes":       tftypes.Number,
		"drive_letter":       tftypes.String,
		"gpt_type":           tftypes.String,
		"mbr_type":           tftypes.String,
		"is_hidden":          tftypes.Bool,
		"is_active":          tftypes.Bool,
		"partition_number":   tftypes.Number,
		"guid":               tftypes.String,
		"access_paths":       tftypes.List{ElementType: tftypes.String},
		"is_boot":            tftypes.Bool,
		"is_system":          tftypes.Bool,
		"operational_status": tftypes.String,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

func partitionNullTimeoutsValue() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

func partitionObj(overrides map[string]tftypes.Value) tftypes.Value {
	emptyList := tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil)
	base := map[string]tftypes.Value{
		"id":                 tftypes.NewValue(tftypes.String, nil),
		"disk_unique_id":     tftypes.NewValue(tftypes.String, nil),
		"size_bytes":         tftypes.NewValue(tftypes.Number, nil),
		"use_maximum_size":   tftypes.NewValue(tftypes.Bool, nil),
		"offset_bytes":       tftypes.NewValue(tftypes.Number, nil),
		"drive_letter":       tftypes.NewValue(tftypes.String, nil),
		"gpt_type":           tftypes.NewValue(tftypes.String, nil),
		"mbr_type":           tftypes.NewValue(tftypes.String, nil),
		"is_hidden":          tftypes.NewValue(tftypes.Bool, nil),
		"is_active":          tftypes.NewValue(tftypes.Bool, nil),
		"partition_number":   tftypes.NewValue(tftypes.Number, nil),
		"guid":               tftypes.NewValue(tftypes.String, nil),
		"access_paths":       emptyList,
		"is_boot":            tftypes.NewValue(tftypes.Bool, nil),
		"is_system":          tftypes.NewValue(tftypes.Bool, nil),
		"operational_status": tftypes.NewValue(tftypes.String, nil),
		"timeouts":           partitionNullTimeoutsValue(),
	}
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(partitionObjectType(), base)
}

// ---------------------------------------------------------------------------
// Metadata + Schema
// ---------------------------------------------------------------------------

func TestPartitionMetadata(t *testing.T) {
	r := &windowsPartitionResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_partition" {
		t.Errorf("TypeName = %q, want windows_partition", resp.TypeName)
	}
}

func TestPartitionSchema_HasRequiredAttributes(t *testing.T) {
	s := windowsPartitionSchemaDefinition(context.Background())
	want := []string{
		"id", "disk_unique_id", "size_bytes", "use_maximum_size",
		"offset_bytes", "drive_letter", "gpt_type", "mbr_type",
		"is_hidden", "is_active", "partition_number", "guid",
		"access_paths", "is_boot", "is_system", "operational_status",
		"timeouts",
	}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
}

// disk_unique_id, offset_bytes and the partition types must force
// replacement; the mutable knobs must update in place.
func TestPartitionSchema_ForceNewAttributes(t *testing.T) {
	s := windowsPartitionSchemaDefinition(context.Background())

	matchesReplace := func(desc string) bool {
		l := strings.ToLower(desc)
		return strings.Contains(l, "replace") || strings.Contains(l, "recreate")
	}

	for _, name := range []string{"disk_unique_id", "gpt_type", "mbr_type"} {
		attr, ok := s.Attributes[name].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T", name, s.Attributes[name])
		}
		found := false
		for _, m := range attr.PlanModifiers {
			if matchesReplace(m.Description(context.Background())) ||
				matchesReplace(m.MarkdownDescription(context.Background())) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s must have RequiresReplace plan modifier", name)
		}
	}

	// Every Optional+Computed attribute must carry UseStateForUnknown:
	// with null config the framework plans unknown, which forces perpetual
	// replacement through RequiresReplace (offset_bytes, gpt_type,
	// mbr_type) or perpetual no-op updates elsewhere. Prior state is the
	// only stable planned value for unconfigured settings.
	usfuPresent := func(descs []string) bool {
		for _, d := range descs {
			if strings.Contains(d, "Once set, the value of this attribute in state will not change") {
				return true
			}
		}
		return false
	}
	for _, name := range []string{"size_bytes", "offset_bytes"} {
		attr, ok := s.Attributes[name].(rschema.Int64Attribute)
		if !ok {
			t.Fatalf("%s attr type = %T", name, s.Attributes[name])
		}
		var descs []string
		for _, m := range attr.PlanModifiers {
			descs = append(descs, m.Description(context.Background()), m.MarkdownDescription(context.Background()))
		}
		if !usfuPresent(descs) {
			t.Errorf("%s must carry UseStateForUnknown: unset config must plan prior state, not unknown", name)
		}
	}
	for _, name := range []string{"is_hidden", "is_active"} {
		attr, ok := s.Attributes[name].(rschema.BoolAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T", name, s.Attributes[name])
		}
		var descs []string
		for _, m := range attr.PlanModifiers {
			descs = append(descs, m.Description(context.Background()), m.MarkdownDescription(context.Background()))
		}
		if !usfuPresent(descs) {
			t.Errorf("%s must carry UseStateForUnknown: unset config must plan prior state, not unknown", name)
		}
	}
	for _, name := range []string{"drive_letter", "gpt_type", "mbr_type"} {
		attr, ok := s.Attributes[name].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T", name, s.Attributes[name])
		}
		if !attr.Computed {
			t.Errorf("%s must be Computed: its plan modifier rewrites aliases to canonical form", name)
		}
		if !attr.Optional {
			t.Errorf("%s must stay Optional", name)
		}
		// Unset config on update must plan prior state, not unknown:
		// an unknown plan would force perpetual replacement through
		// RequiresReplace.
		foundUSFU := false
		for _, m := range attr.PlanModifiers {
			d := m.Description(context.Background()) + m.MarkdownDescription(context.Background())
			if strings.Contains(d, "UseStateForUnknown") || strings.Contains(strings.ToLower(d), "prior state") || strings.Contains(d, "Once set, the value of this attribute in state will not change") {
				foundUSFU = true
			}
		}
		if !foundUSFU {
			t.Errorf("%s must carry UseStateForUnknown: unset config must plan prior state, not unknown", name)
		}
	}

	numAttr, ok := s.Attributes["offset_bytes"].(rschema.Int64Attribute)
	if !ok {
		t.Fatalf("offset_bytes attr type = %T", s.Attributes["offset_bytes"])
	}
	foundNum := false
	for _, m := range numAttr.PlanModifiers {
		if matchesReplace(m.Description(context.Background())) ||
			matchesReplace(m.MarkdownDescription(context.Background())) {
			foundNum = true
		}
	}
	if !foundNum {
		t.Error("offset_bytes must have RequiresReplace plan modifier")
	}

	// use_maximum_size is create-only: edits must force replacement, never a
	// silent no-op.
	maxAttr, ok := s.Attributes["use_maximum_size"].(rschema.BoolAttribute)
	if !ok {
		t.Fatalf("use_maximum_size attr type = %T", s.Attributes["use_maximum_size"])
	}
	foundMax := false
	for _, m := range maxAttr.PlanModifiers {
		if matchesReplace(m.Description(context.Background())) ||
			matchesReplace(m.MarkdownDescription(context.Background())) {
			foundMax = true
		}
	}
	if !foundMax {
		t.Error("use_maximum_size must have RequiresReplace plan modifier (create-only)")
	}

	for _, name := range []string{"size_bytes", "drive_letter", "is_hidden", "is_active"} {
		a := s.Attributes[name]
		switch v := a.(type) {
		case rschema.StringAttribute:
			for _, m := range v.PlanModifiers {
				if matchesReplace(m.Description(context.Background())) ||
					matchesReplace(m.MarkdownDescription(context.Background())) {
					t.Errorf("%s must NOT force replacement (in-place knob)", name)
				}
			}
		case rschema.Int64Attribute:
			for _, m := range v.PlanModifiers {
				if matchesReplace(m.Description(context.Background())) ||
					matchesReplace(m.MarkdownDescription(context.Background())) {
					t.Errorf("%s must NOT force replacement (in-place knob)", name)
				}
			}
		case rschema.BoolAttribute:
			for _, m := range v.PlanModifiers {
				if matchesReplace(m.Description(context.Background())) ||
					matchesReplace(m.MarkdownDescription(context.Background())) {
					t.Errorf("%s must NOT force replacement (in-place knob)", name)
				}
			}
		}
	}
}

func TestPartitionConfigValidators_Conflicts(t *testing.T) {
	r := &windowsPartitionResource{}
	validators := r.ConfigValidators(context.Background())
	if len(validators) != 3 {
		t.Fatalf("want exactly 3 ConfigValidators (two Conflicting pairs + hidden/letter), got %d", len(validators))
	}
	desc := validators[0].Description(context.Background()) + "\n" + validators[1].Description(context.Background()) + "\n" + validators[2].Description(context.Background())
	for _, want := range []string{"size_bytes", "use_maximum_size", "gpt_type", "mbr_type", "is_hidden", "drive_letter"} {
		if !strings.Contains(desc, want) {
			t.Errorf("Conflicting description should mention %q, got: %q", want, desc)
		}
	}
}

// F11: size_bytes must be refused at plan time unless it is a multiple of
// 1 MiB (the host rounds sub-MiB extents up, aborting the apply with
// "inconsistent result after apply").
func TestPartitionSizeValidator(t *testing.T) {
	s := windowsPartitionSchemaDefinition(context.Background())
	sizeAttr, ok := s.Attributes["size_bytes"].(rschema.Int64Attribute)
	if !ok {
		t.Fatalf("expected rschema.Int64Attribute, got %T", s.Attributes["size_bytes"])
	}
	ctx := context.Background()
	var align validator.Int64
	for _, v := range sizeAttr.Validators {
		if _, ok := v.(partitionSizeValidator); ok {
			align = v
		}
	}
	if align == nil {
		t.Fatal("size_bytes must carry the 1 MiB alignment validator (partitionSizeValidator)")
	}
	for _, tc := range []struct {
		val     types.Int64
		wantErr bool
	}{
		{types.Int64Value(1048576), false},
		{types.Int64Value(16777216), false},
		{types.Int64Value(33554432), false},
		{types.Int64Value(1048575), true},
		{types.Int64Value(1048577), true},
		{types.Int64Value(1000000), true},
		{types.Int64Null(), false},
		{types.Int64Unknown(), false},
	} {
		resp := &validator.Int64Response{}
		align.ValidateInt64(ctx, validator.Int64Request{
			Path: path.Root("size_bytes"), ConfigValue: tc.val,
		}, resp)
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("size %v: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
	if len(sizeAttr.Validators) != 2 {
		t.Errorf("size_bytes must carry AtLeast(1) + the 1 MiB alignment validator, got %d", len(sizeAttr.Validators))
	}
}

// #548: protected partition types (msr/recovery/EFI GUID, MBR 0x27) must
// be rejected at plan time: creating one bricks the resource because
// Read/Update/Delete refuse protected partitions.
func TestPartitionProtectedTypeValidators(t *testing.T) {
	s := windowsPartitionSchemaDefinition(context.Background())
	ctx := context.Background()

	findStringValidator := func(attrName string, match func(validator.String) bool) validator.String {
		attr, ok := s.Attributes[attrName].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("expected rschema.StringAttribute, got %T", s.Attributes[attrName])
		}
		for _, v := range attr.Validators {
			if match(v) {
				return v
			}
		}
		return nil
	}
	gptV := findStringValidator("gpt_type", func(v validator.String) bool {
		_, ok := v.(partitionProtectedGPTTypeValidator)
		return ok
	})
	if gptV == nil {
		t.Fatal("gpt_type must carry partitionProtectedGPTTypeValidator")
	}
	mbrV := findStringValidator("mbr_type", func(v validator.String) bool {
		_, ok := v.(partitionProtectedMBRTypeValidator)
		return ok
	})
	if mbrV == nil {
		t.Fatal("mbr_type must carry partitionProtectedMBRTypeValidator")
	}

	for _, tc := range []struct {
		val     string
		wantErr bool
	}{
		{"msr", true},
		{"recovery", true},
		{winclient.GPTEFIPartitionGUID, true},
		{strings.ToLower(winclient.GPTMicrosoftReservedGUID), true},
		{"basic_data", false},
		{winclient.GPTBasicDataPartitionGUID, false},
		{"not-a-guid", false},
	} {
		resp := &validator.StringResponse{}
		gptV.ValidateString(ctx, validator.StringRequest{
			Path: path.Root("gpt_type"), ConfigValue: types.StringValue(tc.val),
		}, resp)
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("gpt_type %q: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
	for _, tc := range []struct {
		val     string
		wantErr bool
	}{
		{"0x27", true},
		{"39", true},
		{"0x07", false},
		{"IFS", false},
		{"bogus", false},
	} {
		resp := &validator.StringResponse{}
		mbrV.ValidateString(ctx, validator.StringRequest{
			Path: path.Root("mbr_type"), ConfigValue: types.StringValue(tc.val),
		}, resp)
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("mbr_type %q: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
	// Null/unknown stay untouched on both validators.
	for _, v := range []validator.String{gptV, mbrV} {
		for _, val := range []types.String{types.StringNull(), types.StringUnknown()} {
			resp := &validator.StringResponse{}
			v.ValidateString(ctx, validator.StringRequest{Path: path.Root("gpt_type"), ConfigValue: val}, resp)
			if resp.Diagnostics.HasError() {
				t.Errorf("null/unknown must not be rejected, got %v", resp.Diagnostics)
			}
		}
	}
}

func partitionTestConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	s := windowsPartitionSchemaDefinition(context.Background())
	return tfsdk.Config{Raw: partitionObj(overrides), Schema: s}
}

// F12: is_hidden = true combined with a drive_letter never converges on the
// host (hiding drops the letter), so the combination is refused at plan
// time. Every other combination (visible + letter, hidden letterless,
// unmanaged sides, unknown sides) stays plannable.
func TestPartitionHiddenLetterValidator(t *testing.T) {
	v := partitionHiddenLetterValidator{}
	run := func(hidden tftypes.Value, letter tftypes.Value) diag.Diagnostics {
		req := resource.ValidateConfigRequest{Config: partitionTestConfig(t, map[string]tftypes.Value{
			"is_hidden":    hidden,
			"drive_letter": letter,
		})}
		resp := &resource.ValidateConfigResponse{}
		v.ValidateResource(context.Background(), req, resp)
		return resp.Diagnostics
	}
	strVal := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	nullStr := tftypes.NewValue(tftypes.String, nil)
	boolVal := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	nullBool := tftypes.NewValue(tftypes.Bool, nil)
	unknownStr := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	unknownBool := tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)

	if d := run(boolVal(true), strVal("G")); !d.HasError() {
		t.Error("is_hidden=true + drive_letter=G must fail at plan time")
	} else if joined := strings.Join(diagDetails(d), "\n"); !strings.Contains(joined, "never converges") {
		t.Errorf("refusal must explain the non-convergence, got:\n%s", joined)
	}
	for name, tc := range map[string]struct {
		hidden tftypes.Value
		letter tftypes.Value
	}{
		"visible with letter": {boolVal(false), strVal("G")},
		"hidden letterless":   {boolVal(true), nullStr},
		"unmanaged hidden":    {nullBool, strVal("G")},
		"both unmanaged":      {nullBool, nullStr},
		"unknown hidden":      {unknownBool, strVal("G")},
		"unknown letter":      {boolVal(true), unknownStr},
		"visible letterless":  {boolVal(false), nullStr},
		"hidden blank letter": {boolVal(true), strVal("  ")},
	} {
		if d := run(tc.hidden, tc.letter); d.HasError() {
			t.Errorf("%s must pass, got %v", name, diagDetails(d))
		}
	}
}

func TestPartitionSchema_TimeoutsDefaults(t *testing.T) {
	if partitionDefaultTimeout != 15*time.Minute {
		t.Errorf("partitionDefaultTimeout = %v, want 15m", partitionDefaultTimeout)
	}
	if !partitionTimeoutsOpts.Create || !partitionTimeoutsOpts.Read || !partitionTimeoutsOpts.Update || !partitionTimeoutsOpts.Delete {
		t.Error("all four timeouts operations must be exposed")
	}
}

// ---------------------------------------------------------------------------
// partitionCreateOptionsFromPlan
// ---------------------------------------------------------------------------

func TestPartitionCreateOptionsFromPlan_Table(t *testing.T) {
	str := func(s string) types.String {
		if s == "" {
			return types.StringNull()
		}
		return types.StringValue(s)
	}
	num := func(n int64, set bool) types.Int64 {
		if !set {
			return types.Int64Null()
		}
		return types.Int64Value(n)
	}
	boolean := func(b, set bool) types.Bool {
		if !set {
			return types.BoolNull()
		}
		return types.BoolValue(b)
	}
	cases := []struct {
		name       string
		size       int64
		setSize    bool
		useMax     bool
		setUseMax  bool
		letter     string
		gpt        string
		mbr        string
		wantSize   int64
		wantMax    bool
		wantLetter string
		wantGpt    string
		wantMbr    string
		wantErr    bool
	}{
		{"explicit size", 16777216, true, false, false, "", "", "", 16777216, false, "", "", "", false},
		{"use max", 0, false, true, true, "", "", "", 0, true, "", "", "", false},
		{"letter lowercased", 16777216, true, false, false, "e", "", "", 16777216, false, "E", "", "", false},
		{"gpt alias", 16777216, true, false, false, "", "basic_data", "", 16777216, false, "", "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", "", false},
		{"mbr alias", 16777216, true, false, false, "", "", "ifs", 16777216, false, "", "", "0x07", false},
		{"missing size", 0, false, false, false, "", "", "", 0, false, "", "", "", true},
		{"both types", 16777216, true, false, false, "", "basic_data", "ifs", 0, false, "", "", "", true},
		{"reserved letter", 16777216, true, false, false, "C", "", "", 0, false, "", "", "", true},
		{"sub-mib size refused", 1048575, true, false, false, "", "", "", 0, false, "", "", "", true},
		{"bad gpt", 16777216, true, false, false, "", "nope", "", 0, false, "", "", "", true},
		{"bad mbr", 16777216, true, false, false, "", "", "nope", 0, false, "", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := windowsPartitionModel{
				DiskUniqueID:   str(okPartitionInfo().DiskUniqueID),
				SizeBytes:      num(tc.size, tc.setSize),
				UseMaximumSize: boolean(tc.useMax, tc.setUseMax),
				DriveLetter:    str(tc.letter),
				GptType:        str(tc.gpt),
				MbrType:        str(tc.mbr),
			}
			opts, err := partitionCreateOptionsFromPlan(plan)
			if tc.wantErr {
				if err == nil {
					t.Errorf("expected error, got opts %+v", opts)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if opts.SizeBytes != tc.wantSize || opts.UseMaximumSize != tc.wantMax ||
				opts.DriveLetter != tc.wantLetter || opts.GptType != tc.wantGpt || opts.MbrType != tc.wantMbr {
				t.Errorf("opts = %+v, want size=%d max=%v letter=%q gpt=%q mbr=%q",
					opts, tc.wantSize, tc.wantMax, tc.wantLetter, tc.wantGpt, tc.wantMbr)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// addPartitionDiag
// ---------------------------------------------------------------------------

func TestAddPartitionDiag_StructuredError(t *testing.T) {
	diags := &diag.Diagnostics{}
	pe := winclient.NewPartitionError(winclient.PartitionErrorProtected,
		"Refusing to manage a protected partition: the partition is the boot partition.", nil,
		map[string]string{"key": "K1"})
	addPartitionDiag(diags, "Read failed", pe)
	if !diags.HasError() {
		t.Fatal("expected error diag")
	}
	detail := (*diags)[0].Detail()
	for _, want := range []string{"protected_storage", "boot partition", "K1"} {
		if !strings.Contains(detail, want) {
			t.Errorf("missing %q in detail: %s", want, detail)
		}
	}
}

func TestAddPartitionDiag_PlainError(t *testing.T) {
	diags := &diag.Diagnostics{}
	addPartitionDiag(diags, "Generic", errors.New("boom"))
	if !diags.HasError() {
		t.Fatal("expected error diag")
	}
	if !strings.Contains((*diags)[0].Detail(), "boom") {
		t.Errorf("missing underlying text: %s", (*diags)[0].Detail())
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestPartitionConfigure_NilProviderData(t *testing.T) {
	r := &windowsPartitionResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should be a no-op, got %v", resp.Diagnostics)
	}
}

func TestPartitionConfigure_WrongType(t *testing.T) {
	r := &windowsPartitionResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong-type ProviderData should error")
	}
}

func TestPartitionConfigure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: winclient.BoolPtr(true)})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	r := &windowsPartitionResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if r.partitions == nil {
		t.Error("Configure must populate partitions")
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestPartitionCreate_Handler_HappyPath(t *testing.T) {
	fake := &fakePartitionClient{createOut: okPartitionInfo()}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, okPartitionInfo().DiskUniqueID),
			"size_bytes":     tftypes.NewValue(tftypes.Number, 16777216),
			"drive_letter":   tftypes.NewValue(tftypes.String, "e"),
			"gpt_type":       tftypes.NewValue(tftypes.String, "basic_data"),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: partitionObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if len(fake.calls) != 1 || fake.calls[0] != "create" {
		t.Errorf("expected single create call, calls=%v", fake.calls)
	}
	if fake.createOpts.DriveLetter != "E" {
		t.Errorf("letter must be normalized to upper-case, got %q", fake.createOpts.DriveLetter)
	}
	if fake.createOpts.GptType != "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" {
		t.Errorf("gpt alias must resolve, got %q", fake.createOpts.GptType)
	}
	var m windowsPartitionModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ID.ValueString() != okPartitionID() {
		t.Errorf("id = %q, want %q", m.ID.ValueString(), okPartitionID())
	}
	if m.SizeBytes.ValueInt64() != 16777216 {
		t.Errorf("size_bytes not projected: %v", m.SizeBytes)
	}
	if m.DriveLetter.ValueString() != "E" {
		t.Errorf("state letter = %q, want normalized E", m.DriveLetter.ValueString())
	}
	if m.GptType.ValueString() != "basic_data" {
		t.Errorf("state gpt_type = %q, want planned spelling %q (canonical lands via Read)", m.GptType.ValueString(), "basic_data")
	}
}

// Reserved letters and missing sizes never reach the host.
func TestPartitionCreate_Handler_InvalidPlan_NoRemoteCall(t *testing.T) {
	for _, override := range []map[string]tftypes.Value{
		{
			"disk_unique_id": tftypes.NewValue(tftypes.String, okPartitionInfo().DiskUniqueID),
			"size_bytes":     tftypes.NewValue(tftypes.Number, 16777216),
			"drive_letter":   tftypes.NewValue(tftypes.String, "C"),
		},
		{
			"disk_unique_id": tftypes.NewValue(tftypes.String, okPartitionInfo().DiskUniqueID),
			"drive_letter":   tftypes.NewValue(tftypes.String, "E"),
		},
	} {
		fake := &fakePartitionClient{createOut: okPartitionInfo()}
		r := &windowsPartitionResource{partitions: fake}
		schemaDef := windowsPartitionSchemaDefinition(context.Background())
		plan := tfsdk.Plan{Schema: schemaDef, Raw: partitionObj(override)}
		resp := &resource.CreateResponse{
			State: tfsdk.State{Schema: schemaDef, Raw: partitionObj(nil)},
		}
		r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("expected error diag for %v", override)
		}
		if len(fake.calls) != 0 {
			t.Errorf("invalid plan must not reach the host, calls=%v", fake.calls)
		}
	}
}

// Configured hidden/active flags must be applied post-create via SetFlags:
// New-Partition carries no flag switches.
func TestPartitionCreate_Handler_AppliesConfiguredFlags(t *testing.T) {
	hiddenOut := okPartitionInfo()
	hiddenOut.IsHidden = true
	fake := &fakePartitionClient{createOut: okPartitionInfo(), flagsOut: hiddenOut}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, okPartitionInfo().DiskUniqueID),
			"size_bytes":     tftypes.NewValue(tftypes.Number, 16777216),
			"is_hidden":      tftypes.NewValue(tftypes.Bool, true),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: partitionObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if len(fake.calls) != 2 || fake.calls[0] != "create" || fake.calls[1] != "set_flags" {
		t.Fatalf("expected create + set_flags, calls=%v", fake.calls)
	}
	if fake.flagsHidden == nil || !*fake.flagsHidden {
		t.Errorf("set_flags must carry hidden=true, got %v", fake.flagsHidden)
	}
	if fake.flagsActive != nil {
		t.Errorf("unset is_active must stay nil, got %v", *fake.flagsActive)
	}
	if fake.flagsKey != okPartitionInfo().GUID {
		t.Errorf("set_flags key = %q, want the partition GUID", fake.flagsKey)
	}
	var m windowsPartitionModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !m.IsHidden.ValueBool() {
		t.Error("state must reflect the applied hidden flag")
	}
}

func TestPartitionCreate_Handler_Protected(t *testing.T) {
	fake := &fakePartitionClient{
		createErr: winclient.NewPartitionError(winclient.PartitionErrorProtected,
			"Refusing to manage protected storage: the disk is the boot disk.", nil, nil),
	}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, okPartitionInfo().DiskUniqueID),
			"size_bytes":     tftypes.NewValue(tftypes.Number, 16777216),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: partitionObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected protected_storage error")
	}
	if !strings.Contains(strings.Join(diagDetails(resp.Diagnostics), "\n"), "protected_storage") {
		t.Errorf("expected protected_storage kind, got: %v", diagDetails(resp.Diagnostics))
	}
}

// ---------------------------------------------------------------------------
// Read / Update / Delete
// ---------------------------------------------------------------------------

func TestPartitionRead_Handler_HappyPath(t *testing.T) {
	fake := &fakePartitionClient{readOut: okPartitionInfo()}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id": tftypes.NewValue(tftypes.String, okPartitionID()),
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
	// Read resolves by the (disk, key) ID.
	if fake.readID != okPartitionInfo().DiskUniqueID || fake.readKey != okPartitionInfo().GUID {
		t.Errorf("Read should resolve by id pair, got (%q, %q)", fake.readID, fake.readKey)
	}
}

func TestPartitionRead_Handler_DriftRemoved(t *testing.T) {
	fake := &fakePartitionClient{readOut: nil, readErr: nil}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id": tftypes.NewValue(tftypes.String, okPartitionID()),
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
		t.Error("state should be removed when the partition is gone")
	}
}

func TestPartitionUpdate_Handler_Grow(t *testing.T) {
	grown := okPartitionInfo()
	grown.SizeBytes = 33554432
	fake := &fakePartitionClient{readOut: okPartitionInfo(), growOut: grown}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, okPartitionID()),
			"size_bytes":   tftypes.NewValue(tftypes.Number, 16777216),
			"drive_letter": tftypes.NewValue(tftypes.String, "E"),
		}),
	}
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, okPartitionID()),
			"size_bytes":   tftypes.NewValue(tftypes.Number, 33554432),
			"drive_letter": tftypes.NewValue(tftypes.String, "E"),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if len(fake.calls) != 2 || fake.calls[0] != "read" || fake.calls[1] != "grow" {
		t.Errorf("expected read + grow, calls=%v", fake.calls)
	}
	if fake.growSize != 33554432 {
		t.Errorf("grow size = %d, want 33554432", fake.growSize)
	}
}

func TestPartitionUpdate_Handler_ShrinkRefused(t *testing.T) {
	grown := okPartitionInfo()
	grown.SizeBytes = 33554432
	fake := &fakePartitionClient{readOut: grown}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id":         tftypes.NewValue(tftypes.String, okPartitionID()),
			"size_bytes": tftypes.NewValue(tftypes.Number, 33554432),
		}),
	}
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id":         tftypes.NewValue(tftypes.String, okPartitionID()),
			"size_bytes": tftypes.NewValue(tftypes.Number, 16777216),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("shrink must fail")
	}
	if !strings.Contains(strings.Join(diagDetails(resp.Diagnostics), "\n"), "shrink_not_supported") {
		t.Errorf("expected shrink_not_supported kind, got: %v", diagDetails(resp.Diagnostics))
	}
	if len(fake.calls) != 1 {
		t.Errorf("shrink must not reach the host beyond the read, calls=%v", fake.calls)
	}
}

func TestPartitionUpdate_Handler_LetterChange(t *testing.T) {
	moved := okPartitionInfo()
	moved.DriveLetter = "F"
	fake := &fakePartitionClient{readOut: okPartitionInfo(), letterOut: moved}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, okPartitionID()),
			"drive_letter": tftypes.NewValue(tftypes.String, "E"),
		}),
	}
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, okPartitionID()),
			"drive_letter": tftypes.NewValue(tftypes.String, "f"),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if len(fake.calls) != 2 || fake.calls[1] != "set_letter" || fake.letterLetter != "F" {
		t.Errorf("expected read + set_letter(F), calls=%v letter=%q", fake.calls, fake.letterLetter)
	}
}

// F13: a null drive_letter plan is unmanaged — the provider keeps the
// observed letter and never calls SetDriveLetter (letter removal is not
// supported in v1). The pre-fix behavior removed the letter via
// set_letter("") even though the plan could never carry a removal diff
// (UseStateForUnknown preserves the prior state when the config is null).
func TestPartitionUpdate_Handler_NullLetterLeavesUnmanaged(t *testing.T) {
	fake := &fakePartitionClient{readOut: okPartitionInfo(), letterOut: okPartitionInfo()}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, okPartitionID()),
			"drive_letter": tftypes.NewValue(tftypes.String, "E"),
		}),
	}
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id": tftypes.NewValue(tftypes.String, okPartitionID()),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if len(fake.calls) != 1 || fake.calls[0] != "read" {
		t.Errorf("null letter must be unmanaged (read only, no set_letter), calls=%v", fake.calls)
	}
	var m windowsPartitionModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.DriveLetter.ValueString() != "E" {
		t.Errorf("unmanaged letter must keep the observed %q, got %v", "E", m.DriveLetter)
	}
}

func TestPartitionDelete_Handler_Removes(t *testing.T) {
	fake := &fakePartitionClient{}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id": tftypes.NewValue(tftypes.String, okPartitionID()),
		}),
	}
	resp := &resource.DeleteResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete must not error, got %v", resp.Diagnostics)
	}
	if len(fake.calls) != 1 || fake.calls[0] != "delete" {
		t.Errorf("Delete must call the client once, calls=%v", fake.calls)
	}
}

// deadlinePartitionClient captures the ctx deadline seen by Read.
type deadlinePartitionClient struct {
	fakePartitionClient
	deadline time.Time
	ok       bool
}

func (f *deadlinePartitionClient) Read(ctx context.Context, _, _ string) (*winclient.PartitionInfo, error) {
	f.deadline, f.ok = ctx.Deadline()
	return okPartitionInfo(), nil
}

func TestPartitionRead_BoundedByTimeouts(t *testing.T) {
	fake := &deadlinePartitionClient{}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id": tftypes.NewValue(tftypes.String, okPartitionID()),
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
		t.Fatal("Read ran without a context deadline; timeouts.read is not bound")
	}
	if remaining := time.Until(fake.deadline); remaining <= 0 || remaining > partitionDefaultTimeout {
		t.Errorf("Read deadline in %v, want (0, %v]", remaining, partitionDefaultTimeout)
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

func TestPartitionImportState_Handler(t *testing.T) {
	fake := &fakePartitionClient{readOut: okPartitionInfo()}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: partitionObj(nil)},
	}
	r.ImportState(context.Background(),
		resource.ImportStateRequest{ID: okPartitionID()}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	var m windowsPartitionModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ID.ValueString() != okPartitionID() || m.DiskUniqueID.ValueString() != okPartitionInfo().DiskUniqueID {
		t.Errorf("import state id/disk = %q/%q", m.ID.ValueString(), m.DiskUniqueID.ValueString())
	}
	if m.SizeBytes.ValueInt64() != 16777216 {
		t.Errorf("import should record the observed size, got %v", m.SizeBytes)
	}
	if m.DriveLetter.ValueString() != "E" {
		t.Errorf("import should record the observed letter, got %v", m.DriveLetter)
	}
	if fake.readID != okPartitionInfo().DiskUniqueID || fake.readKey != okPartitionInfo().GUID {
		t.Errorf("import should read by id pair, got (%q, %q)", fake.readID, fake.readKey)
	}
}

// Import cannot recover the create-only use_maximum_size flag: it stays
// null, and a true config forces a replacement by design (aggressive CLI
// campaign, 2026-11-16 — verified live against disk 1). The converging
// config spells size_bytes with the observed exact size instead.
func TestPartitionImportState_UseMaximumSizeStaysNull(t *testing.T) {
	fake := &fakePartitionClient{readOut: okPartitionInfo()}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: partitionObj(nil)},
	}
	r.ImportState(context.Background(),
		resource.ImportStateRequest{ID: okPartitionID()}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	var m windowsPartitionModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !m.UseMaximumSize.IsNull() {
		t.Errorf("import use_maximum_size must stay null (create-only origin unknowable), got %v", m.UseMaximumSize)
	}
}

// Import must populate the style-matching partition type in canonical form
// so the RequiresReplace pair does not force a destructive cycle; the other
// style stays null.
func TestPartitionImportState_PopulatesStyleType(t *testing.T) {
	newImportResp := func() *resource.ImportStateResponse {
		schemaDef := windowsPartitionSchemaDefinition(context.Background())
		return &resource.ImportStateResponse{
			State: tfsdk.State{Schema: schemaDef, Raw: partitionObj(nil)},
		}
	}

	// GPT: observed GptType populates gpt_type, mbr_type stays null.
	fake := &fakePartitionClient{readOut: okPartitionInfo()}
	r := &windowsPartitionResource{partitions: fake}
	resp := newImportResp()
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: okPartitionID()}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	var m windowsPartitionModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.GptType.ValueString() != winclient.GPTBasicDataPartitionGUID {
		t.Errorf("import gpt_type = %q, want canonical %q", m.GptType.ValueString(), winclient.GPTBasicDataPartitionGUID)
	}
	if !m.MbrType.IsNull() {
		t.Errorf("import mbr_type must stay null on GPT, got %v", m.MbrType)
	}

	// MBR: offset-keyed info populates mbr_type in canonical form,
	// gpt_type stays null.
	mbrInfo := okPartitionInfo()
	mbrInfo.GUID = ""
	mbrInfo.GptType = ""
	mbrInfo.MbrType = "7"
	mbrID, err := winclient.BuildPartitionID(mbrInfo.DiskUniqueID, winclient.PartitionResourceKey(mbrInfo))
	if err != nil {
		t.Fatalf("BuildPartitionID: %v", err)
	}
	fake = &fakePartitionClient{readOut: mbrInfo}
	r = &windowsPartitionResource{partitions: fake}
	resp = newImportResp()
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: mbrID}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.MbrType.ValueString() != "0x07" {
		t.Errorf("import mbr_type = %q, want canonical 0x07", m.MbrType.ValueString())
	}
	if !m.GptType.IsNull() {
		t.Errorf("import gpt_type must stay null on MBR, got %v", m.GptType)
	}
}

// Plan-time canonicalization converges alias spellings to the canonical
// form stored in state, but only when the canonical value matches the prior
// state: Terraform rejects a plan that disagrees with a non-null
// configuration unless it exactly matches prior state, so rewriting an
// alias on create (no prior state) is an "invalid plan" error.
func TestPartitionTypeCanonicalizeModifiers(t *testing.T) {
	ctx := context.Background()

	guid := winclient.GPTBasicDataPartitionGUID
	gptCases := []struct {
		name  string
		in    string
		prior types.String
		want  string
	}{
		{"alias lower, no prior", "basic_data", types.StringNull(), "basic_data"},
		{"alias upper, no prior", "BASIC_DATA", types.StringNull(), "BASIC_DATA"},
		{"alias, matching prior", "basic_data", types.StringValue(guid), guid},
		{"braced guid, matching prior", "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}", types.StringValue(guid), guid},
		{"lower guid, matching prior", "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", types.StringValue(guid), guid},
		{"alias, different prior", "basic_data", types.StringValue("00000000-0000-0000-0000-000000000000"), "basic_data"},
	}
	for _, tc := range gptCases {
		t.Run("gpt/"+tc.name, func(t *testing.T) {
			m := partitionGPTTypeCanonicalizeModifier{}
			// The framework seeds the response with the proposed value;
			// a no-op modifier must leave it exactly as-is.
			resp := &planmodifier.StringResponse{PlanValue: types.StringValue(tc.in)}
			m.PlanModifyString(ctx, planmodifier.StringRequest{PlanValue: types.StringValue(tc.in), StateValue: tc.prior}, resp)
			if resp.PlanValue.ValueString() != tc.want {
				t.Errorf("gpt plan = %q, want %q", resp.PlanValue.ValueString(), tc.want)
			}
		})
	}

	mbrCases := []struct {
		name  string
		in    string
		prior types.String
		want  string
	}{
		{"alias lower, no prior", "ifs", types.StringNull(), "ifs"},
		{"alias upper, no prior", "IFS", types.StringNull(), "IFS"},
		{"decimal, no prior", "7", types.StringNull(), "7"},
		{"alias, matching prior", "ifs", types.StringValue("0x07"), "0x07"},
		{"decimal, matching prior", "7", types.StringValue("0x07"), "0x07"},
		{"short hex, matching prior", "0x7", types.StringValue("0x07"), "0x07"},
		{"lower hex, matching prior", "0xb", types.StringValue("0x0B"), "0x0B"},
		{"alias, different prior", "ifs", types.StringValue("0x0B"), "ifs"},
	}
	for _, tc := range mbrCases {
		t.Run("mbr/"+tc.name, func(t *testing.T) {
			m := partitionMBRTypeCanonicalizeModifier{}
			resp := &planmodifier.StringResponse{PlanValue: types.StringValue(tc.in)}
			m.PlanModifyString(ctx, planmodifier.StringRequest{PlanValue: types.StringValue(tc.in), StateValue: tc.prior}, resp)
			if resp.PlanValue.ValueString() != tc.want {
				t.Errorf("mbr plan = %q, want %q", resp.PlanValue.ValueString(), tc.want)
			}
		})
	}

	// Null and invalid values pass through for validators to handle.
	m := partitionGPTTypeCanonicalizeModifier{}
	resp := &planmodifier.StringResponse{}
	m.PlanModifyString(ctx, planmodifier.StringRequest{PlanValue: types.StringNull()}, resp)
	if resp.PlanValue != (types.StringNull()) && !resp.PlanValue.IsNull() {
		t.Errorf("null gpt plan must pass through, got %v", resp.PlanValue)
	}
	resp = &planmodifier.StringResponse{}
	m.PlanModifyString(ctx, planmodifier.StringRequest{PlanValue: types.StringValue("nope")}, resp)
	if resp.PlanValue.ValueString() == winclient.GPTBasicDataPartitionGUID {
		t.Errorf("invalid gpt plan must not canonicalize, got %q", resp.PlanValue.ValueString())
	}
}

// Unknown preserved values must not leak into state: the state has to be
// fully known after apply, and an unset type has no observed spelling to
// project (the host value lands in state on refresh).
func TestCanonicalPartitionState_UnknownBecomesNull(t *testing.T) {
	if got := canonicalPartitionGptState(types.StringUnknown()); !got.IsNull() {
		t.Errorf("unknown gpt_type must become null, got %v", got)
	}
	if got := canonicalPartitionMbrState(types.StringUnknown()); !got.IsNull() {
		t.Errorf("unknown mbr_type must become null, got %v", got)
	}
	if got := canonicalPartitionGptState(types.StringValue("basic_data")); got.ValueString() != winclient.GPTBasicDataPartitionGUID {
		t.Errorf("alias must canonicalize, got %q", got.ValueString())
	}
}

func TestPartitionImportState_NotFound(t *testing.T) {
	fake := &fakePartitionClient{readOut: nil, readErr: nil}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: partitionObj(nil)},
	}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: okPartitionID()}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("import of a missing partition must error")
	}
}

func TestPartitionImportState_EmptyID(t *testing.T) {
	fake := &fakePartitionClient{}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: partitionObj(nil)},
	}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "  "}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("empty import ID must error")
	}
	if len(fake.calls) != 0 {
		t.Errorf("invalid import ID must not reach the host, calls=%v", fake.calls)
	}
}

func TestPartitionImportState_MalformedID(t *testing.T) {
	fake := &fakePartitionClient{}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: partitionObj(nil)},
	}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "no-separator-here"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("malformed import ID must error")
	}
	if len(fake.calls) != 0 {
		t.Errorf("malformed import ID must not reach the host, calls=%v", fake.calls)
	}
}

// ---------------------------------------------------------------------------
// ModifyPlan: access_paths unknown on letter/hidden change (F05)
// ---------------------------------------------------------------------------

func partitionStringList(vals ...string) tftypes.Value {
	vs := make([]tftypes.Value, len(vals))
	for i, s := range vals {
		vs[i] = tftypes.NewValue(tftypes.String, s)
	}
	return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, vs)
}

// F05: the plan reassigns the letter (state has no letter after the drift,
// plan wants L back). access_paths is Computed + UseStateForUnknown, so the
// raw plan carries the pre-update single-element value; ModifyPlan must
// mark it unknown or apply aborts with "inconsistent result" when Update
// persists the post-reassignment two-element observation.
func TestPartitionModifyPlan_LetterChangeMarksAccessPathsUnknown(t *testing.T) {
	r := &windowsPartitionResource{}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	ctx := context.Background()
	prior := partitionStringList(`\\?\Volume{f4012646-357e-49cf-aed8-5d99ca36d1ae}\`)
	stateRaw := partitionObj(map[string]tftypes.Value{
		"id":           tftypes.NewValue(tftypes.String, okPartitionID()),
		"drive_letter": tftypes.NewValue(tftypes.String, nil),
		"is_hidden":    tftypes.NewValue(tftypes.Bool, false),
		"access_paths": prior,
	})
	planRaw := partitionObj(map[string]tftypes.Value{
		"id":           tftypes.NewValue(tftypes.String, okPartitionID()),
		"drive_letter": tftypes.NewValue(tftypes.String, "L"),
		"is_hidden":    tftypes.NewValue(tftypes.Bool, false),
		"access_paths": prior,
	})
	resp := &resource.ModifyPlanResponse{
		Plan: tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()},
	}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:  tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()},
		State: tfsdk.State{Schema: schemaDef, Raw: stateRaw.Copy()},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan diagnostics: %v", resp.Diagnostics)
	}
	var got windowsPartitionModel
	if d := resp.Plan.Get(ctx, &got); d.HasError() {
		t.Fatalf("plan Get: %v", d)
	}
	if !got.AccessPaths.IsUnknown() {
		t.Errorf("letter change must plan access_paths unknown, got %v", got.AccessPaths)
	}
	if !got.DriveLetter.Equal(types.StringValue("L")) {
		t.Errorf("ModifyPlan must not touch drive_letter, got %v", got.DriveLetter)
	}
}

// A hidden-flag correction also reshapes the paths (a hidden partition
// exposes no usable path): same letter, hidden true -> false must plan
// access_paths unknown as well.
func TestPartitionModifyPlan_HiddenChangeMarksAccessPathsUnknown(t *testing.T) {
	r := &windowsPartitionResource{}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	ctx := context.Background()
	paths := partitionStringList(`\\?\Volume{d0873a6b-7b7b-4a2a-8d6e-040e4a0d15b7}\`)
	mk := func(hidden bool) tftypes.Value {
		return partitionObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, okPartitionID()),
			"drive_letter": tftypes.NewValue(tftypes.String, nil),
			"is_hidden":    tftypes.NewValue(tftypes.Bool, hidden),
			"access_paths": paths,
		})
	}
	stateRaw, planRaw := mk(true), mk(false)
	resp := &resource.ModifyPlanResponse{
		Plan: tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()},
	}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:  tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()},
		State: tfsdk.State{Schema: schemaDef, Raw: stateRaw.Copy()},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan diagnostics: %v", resp.Diagnostics)
	}
	var got windowsPartitionModel
	if d := resp.Plan.Get(ctx, &got); d.HasError() {
		t.Fatalf("plan Get: %v", d)
	}
	if !got.AccessPaths.IsUnknown() {
		t.Errorf("hidden change must plan access_paths unknown, got %v", got.AccessPaths)
	}
}

// No letter/hidden change: the plan keeps the carried-over paths so
// no-op plans stay empty (exit 0).
func TestPartitionModifyPlan_NoChangeKeepsAccessPaths(t *testing.T) {
	r := &windowsPartitionResource{}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	ctx := context.Background()
	paths := partitionStringList(`E:\`, `\\?\Volume{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}\`)
	mk := func() tftypes.Value {
		return partitionObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, okPartitionID()),
			"drive_letter": tftypes.NewValue(tftypes.String, "E"),
			"is_hidden":    tftypes.NewValue(tftypes.Bool, false),
			"access_paths": paths,
		})
	}
	stateRaw, planRaw := mk(), mk()
	resp := &resource.ModifyPlanResponse{
		Plan: tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()},
	}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:  tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()},
		State: tfsdk.State{Schema: schemaDef, Raw: stateRaw.Copy()},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan diagnostics: %v", resp.Diagnostics)
	}
	var got windowsPartitionModel
	if d := resp.Plan.Get(ctx, &got); d.HasError() {
		t.Fatalf("plan Get: %v", d)
	}
	if got.AccessPaths.IsUnknown() {
		t.Error("stable letter/hidden must keep access_paths as planned, not unknown")
	}
	if !got.AccessPaths.Equal(types.ListValueMust(types.StringType,
		[]attr.Value{types.StringValue(`E:\`), types.StringValue(`\\?\Volume{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}\`)})) {
		t.Errorf("access_paths must be preserved, got %v", got.AccessPaths)
	}
}

// Destroy plans (null plan) and creates (null state) pass through.
func TestPartitionModifyPlan_NullPlanOrStateNoop(t *testing.T) {
	r := &windowsPartitionResource{}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	ctx := context.Background()
	full := partitionObj(map[string]tftypes.Value{
		"id": tftypes.NewValue(tftypes.String, okPartitionID()),
	})
	nullPlan := tfsdk.Plan{Schema: schemaDef}
	nullPlan.Raw = tftypes.NewValue(partitionObjectType(), nil)
	nullState := tfsdk.State{Schema: schemaDef}
	nullState.Raw = tftypes.NewValue(partitionObjectType(), nil)
	for _, tc := range []struct {
		name  string
		plan  tfsdk.Plan
		state tfsdk.State
	}{
		{"destroy", nullPlan, tfsdk.State{Schema: schemaDef, Raw: full.Copy()}},
		{"create", tfsdk.Plan{Schema: schemaDef, Raw: full.Copy()}, nullState},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &resource.ModifyPlanResponse{Plan: tc.plan}
			r.ModifyPlan(ctx, resource.ModifyPlanRequest{Plan: tc.plan, State: tc.state}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("ModifyPlan diagnostics: %v", resp.Diagnostics)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// F07: NUL drive letter projects null (defence in depth)
// ---------------------------------------------------------------------------

// F07 (run 2612092208): even if a "\x00" DriveLetter ever reaches the model
// layer (parsePartitionInfo already normalises), the model must project
// null — never persist "\x00" into state.
func TestPartitionModelFromInfo_NulDriveLetterIsNull(t *testing.T) {
	ctx := context.Background()
	for _, raw := range []string{"\x00", " \x00 "} {
		info := okPartitionInfo()
		info.DriveLetter = raw
		m, diags := partitionModelFromInfo(ctx, info, windowsPartitionModel{}, timeouts.Value{})
		if diags.HasError() {
			t.Fatalf("modelFromInfo(%q) diagnostics: %v", raw, diags)
		}
		if !m.DriveLetter.IsNull() {
			t.Errorf("modelFromInfo(%q) drive_letter = %q, want null", raw, m.DriveLetter.ValueString())
		}
	}
}

// ---------------------------------------------------------------------------
// Update: flags-before-letter order + convergence check (F06)
// ---------------------------------------------------------------------------

// F06: drift moved the letter to J and hid the partition (refresh shows no
// letter, hidden true). The correction (unhide + reassign I) must apply
// flags BEFORE the letter: assigning a letter to a hidden partition
// silently does not take effect. Order asserted on the fake call sequence,
// convergence on the final state.
func TestPartitionUpdate_Handler_FlagsBeforeLetter(t *testing.T) {
	drifted := okPartitionInfo()
	drifted.DriveLetter = ""
	drifted.IsHidden = true
	drifted.AccessPaths = []string{}
	unhidden := okPartitionInfo()
	unhidden.DriveLetter = ""
	unhidden.IsHidden = false
	unhidden.AccessPaths = []string{}
	fixed := okPartitionInfo()
	fixed.DriveLetter = "I"
	fixed.IsHidden = false
	fixed.AccessPaths = []string{`I:\`, `\\?\Volume{d0873a6b-7b7b-4a2a-8d6e-040e4a0d15b7}\`}
	fake := &fakePartitionClient{readOut: drifted, flagsOut: unhidden, letterOut: fixed}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, okPartitionID()),
			"size_bytes":   tftypes.NewValue(tftypes.Number, 16777216),
			"drive_letter": tftypes.NewValue(tftypes.String, nil),
			"is_hidden":    tftypes.NewValue(tftypes.Bool, true),
		}),
	}
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, okPartitionID()),
			"size_bytes":   tftypes.NewValue(tftypes.Number, 16777216),
			"drive_letter": tftypes.NewValue(tftypes.String, "I"),
			"is_hidden":    tftypes.NewValue(tftypes.Bool, false),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	want := []string{"read", "set_flags", "set_letter"}
	if len(fake.calls) != len(want) {
		t.Fatalf("expected %v, calls=%v", want, fake.calls)
	}
	for i := range want {
		if fake.calls[i] != want[i] {
			t.Fatalf("expected order %v, calls=%v", want, fake.calls)
		}
	}
	if fake.flagsHidden == nil || *fake.flagsHidden {
		t.Errorf("flags must unhide first, got %v", fake.flagsHidden)
	}
	if fake.letterLetter != "I" {
		t.Errorf("letter must be assigned after the unhide, got %q", fake.letterLetter)
	}
	var m windowsPartitionModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.DriveLetter.ValueString() != "I" || m.IsHidden.ValueBool() {
		t.Errorf("state must converge to (I, visible), got (%v, %v)", m.DriveLetter, m.IsHidden)
	}
}

// A letter write that silently does not take effect must fail honestly
// instead of persisting a state that disagrees with the plan (which used
// to surface as a triple "inconsistent result" plus a perpetual diff).
func TestPartitionUpdate_Handler_LetterNonConvergenceErrors(t *testing.T) {
	drifted := okPartitionInfo()
	drifted.DriveLetter = ""
	drifted.IsHidden = true
	drifted.AccessPaths = []string{}
	stillJ := okPartitionInfo()
	stillJ.DriveLetter = "J"
	stillJ.IsHidden = false
	stillJ.AccessPaths = []string{`J:\`}
	fake := &fakePartitionClient{readOut: drifted, flagsOut: stillJ, letterOut: stillJ}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, okPartitionID()),
			"size_bytes":   tftypes.NewValue(tftypes.Number, 16777216),
			"drive_letter": tftypes.NewValue(tftypes.String, nil),
			"is_hidden":    tftypes.NewValue(tftypes.Bool, true),
		}),
	}
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, okPartitionID()),
			"size_bytes":   tftypes.NewValue(tftypes.Number, 16777216),
			"drive_letter": tftypes.NewValue(tftypes.String, "I"),
			"is_hidden":    tftypes.NewValue(tftypes.Bool, false),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("non-converged letter must error, not persist J against plan I")
	}
	if !strings.Contains(strings.Join(diagDetails(resp.Diagnostics), "\n"), "did not converge") {
		t.Errorf("expected convergence diagnostic, got: %v", diagDetails(resp.Diagnostics))
	}
}

// ---------------------------------------------------------------------------
// #619: Create rollback when a post-Create step fails
// ---------------------------------------------------------------------------
//
// After client Create succeeds a real partition exists on the host but no
// Terraform state has been persisted yet. Any failure before State.Set
// (SetFlags, model building) must therefore roll the partition back via
// Delete instead of returning a bare diagnostic and orphaning it; if the
// rollback also fails the diagnostic must name both errors and the orphaned
// partition identity. These are behavioural fake-client assertions on
// calls, arguments, diagnostics and state — never script-text pins. C3
// (no partition left on a real host, immediate retry) is a lab criterion
// and is deliberately not claimed here.

func partition619Info() *winclient.PartitionInfo {
	info := okPartitionInfo()
	info.DiskUniqueID = "disk-619"
	info.DriveLetter = "E"
	info.IsHidden = false
	info.IsActive = false
	return info
}

func partition619Overrides(extra map[string]tftypes.Value) map[string]tftypes.Value {
	m := map[string]tftypes.Value{
		"disk_unique_id": tftypes.NewValue(tftypes.String, "disk-619"),
		"size_bytes":     tftypes.NewValue(tftypes.Number, 16777216),
		"drive_letter":   tftypes.NewValue(tftypes.String, "E"),
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func partition619Create(t *testing.T, fake *fakePartitionClient, overrides map[string]tftypes.Value) *resource.CreateResponse {
	t.Helper()
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	plan := tfsdk.Plan{Schema: schemaDef, Raw: partitionObj(overrides)}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: partitionObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	return resp
}

func partition619DiagText(resp *resource.CreateResponse) string {
	return strings.Join(diagDetails(resp.Diagnostics), "\n")
}

func partition619CountCalls(calls []string, name string) int {
	n := 0
	for _, c := range calls {
		if c == name {
			n++
		}
	}
	return n
}

// partition619AssertNoState proves Create did not persist a partition: the
// response state still carries the all-null initial object (id and
// disk_unique_id null), as opposed to a State.Set projected model.
func partition619AssertNoState(t *testing.T, resp *resource.CreateResponse) {
	t.Helper()
	var m windowsPartitionModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !m.ID.IsNull() || !m.DiskUniqueID.IsNull() {
		t.Errorf("state must not be set on failed Create, got id=%v disk_unique_id=%v", m.ID, m.DiskUniqueID)
	}
}

func partition619AssertIdentity(t *testing.T, text, diskID, key string) {
	t.Helper()
	for _, want := range []string{diskID, key, `"E"`, "1048576", "16777216"} {
		if !strings.Contains(text, want) {
			t.Errorf("diagnostic must name partition identity fragment %q, got:\n%s", want, text)
		}
	}
}

// C1: SetFlags fails after a successful Create -> diagnostic carries the
// SetFlags error, the rollback notice and the created identity, and Delete
// is called exactly once with the created partition identity.
func TestPartitionCreate_Handler_SetFlagsFailureRollsBack_619(t *testing.T) {
	created := partition619Info() // IsHidden=false, letter E, offset/size known
	expectedKey := winclient.PartitionResourceKey(created)
	fake := &fakePartitionClient{
		createOut: created,
		flagsErr:  errors.New("setflags boom 619"),
	}
	resp := partition619Create(t, fake, partition619Overrides(map[string]tftypes.Value{
		"is_hidden": tftypes.NewValue(tftypes.Bool, true),
	}))
	if !resp.Diagnostics.HasError() {
		t.Fatal("SetFlags failure after Create must return an error diagnostic")
	}
	text := partition619DiagText(resp)
	for _, want := range []string{"setflags boom 619", "rolled back"} {
		if !strings.Contains(text, want) {
			t.Errorf("diagnostic must contain %q, got:\n%s", want, text)
		}
	}
	partition619AssertIdentity(t, text, "disk-619", expectedKey)
	if fake.deleteCalls != 1 {
		t.Errorf("rollback Delete must be called exactly once, got %d (calls=%v)", fake.deleteCalls, fake.calls)
	}
	if fake.deleteID != "disk-619" || fake.deleteKey != expectedKey {
		t.Errorf("rollback Delete identity = (%q, %q), want (%q, %q)", fake.deleteID, fake.deleteKey, "disk-619", expectedKey)
	}
	if got := strings.Join(fake.calls, ","); got != "create,set_flags,delete" {
		t.Errorf("call sequence = %q, want create,set_flags,delete", got)
	}
	partition619AssertNoState(t, resp)
}

// C2: SetFlags fails and the rollback Delete also fails -> diagnostics
// collectively mention both errors and the orphaned partition identity,
// with manual-removal / re-import guidance.
func TestPartitionCreate_Handler_SetFlagsAndRollbackFailure_619(t *testing.T) {
	created := partition619Info()
	expectedKey := winclient.PartitionResourceKey(created)
	fake := &fakePartitionClient{
		createOut: created,
		flagsErr:  errors.New("setflags boom 619"),
		deleteErr: errors.New("delete boom 619"),
	}
	resp := partition619Create(t, fake, partition619Overrides(map[string]tftypes.Value{
		"is_hidden": tftypes.NewValue(tftypes.Bool, true),
	}))
	if !resp.Diagnostics.HasError() {
		t.Fatal("double failure must return an error diagnostic")
	}
	text := partition619DiagText(resp)
	for _, want := range []string{
		"setflags boom 619",
		"delete boom 619",
		"rollback delete failed",
		"remove it manually or re-import",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("diagnostic must contain %q, got:\n%s", want, text)
		}
	}
	partition619AssertIdentity(t, text, "disk-619", expectedKey)
	if fake.deleteCalls != 1 {
		t.Errorf("rollback Delete must be attempted exactly once, got %d (calls=%v)", fake.deleteCalls, fake.calls)
	}
	if fake.deleteID != "disk-619" || fake.deleteKey != expectedKey {
		t.Errorf("rollback Delete identity = (%q, %q), want (%q, %q)", fake.deleteID, fake.deleteKey, "disk-619", expectedKey)
	}
	partition619AssertNoState(t, resp)
}

// C4 (flags differ, SetFlags succeeds): no rollback, state converges with
// the planned letter/type spellings (normalized letter, planned type).
func TestPartitionCreate_Handler_SetFlagsSucceedsNoRollback_619(t *testing.T) {
	created := partition619Info()
	expectedKey := winclient.PartitionResourceKey(created)
	hiddenOut := partition619Info()
	hiddenOut.IsHidden = true
	fake := &fakePartitionClient{createOut: created, flagsOut: hiddenOut}
	resp := partition619Create(t, fake, partition619Overrides(map[string]tftypes.Value{
		"drive_letter": tftypes.NewValue(tftypes.String, "e"),
		"gpt_type":     tftypes.NewValue(tftypes.String, "basic_data"),
		"is_hidden":    tftypes.NewValue(tftypes.Bool, true),
	}))
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", resp.Diagnostics)
	}
	if fake.deleteCalls != 0 || partition619CountCalls(fake.calls, "delete") != 0 {
		t.Errorf("successful Create must never roll back, calls=%v deleteCalls=%d", fake.calls, fake.deleteCalls)
	}
	if partition619CountCalls(fake.calls, "set_flags") != 1 {
		t.Fatalf("differing flags must call SetFlags exactly once, calls=%v", fake.calls)
	}
	if fake.flagsID != "disk-619" || fake.flagsKey != expectedKey {
		t.Errorf("SetFlags identity = (%q, %q), want (%q, %q)", fake.flagsID, fake.flagsKey, "disk-619", expectedKey)
	}
	if fake.flagsHidden == nil || !*fake.flagsHidden {
		t.Errorf("SetFlags must carry hidden=true, got %v", fake.flagsHidden)
	}
	var m windowsPartitionModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	wantID, err := winclient.BuildPartitionID("disk-619", expectedKey)
	if err != nil {
		t.Fatalf("BuildPartitionID: %v", err)
	}
	if m.ID.ValueString() != wantID {
		t.Errorf("id = %q, want %q", m.ID.ValueString(), wantID)
	}
	if m.DiskUniqueID.ValueString() != "disk-619" || m.DriveLetter.ValueString() != "E" {
		t.Errorf("state disk/letter = %q/%q, want disk-619/E (plan letter normalized)", m.DiskUniqueID.ValueString(), m.DriveLetter.ValueString())
	}
	if m.GptType.ValueString() != "basic_data" {
		t.Errorf("state gpt_type = %q, want planned spelling basic_data", m.GptType.ValueString())
	}
	if !m.IsHidden.ValueBool() {
		t.Error("state must reflect the applied hidden flag")
	}
}

// C4 (flags already match / unmanaged): SetFlags must not be called at all
// and no rollback happens; state is set from the observed info.
func TestPartitionCreate_Handler_FlagsAlreadyMatchNoSetFlags_619(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra map[string]tftypes.Value
	}{
		{"explicit false matches observed false", map[string]tftypes.Value{
			"is_hidden": tftypes.NewValue(tftypes.Bool, false),
		}},
		{"null flags unmanaged", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			created := partition619Info()
			expectedKey := winclient.PartitionResourceKey(created)
			fake := &fakePartitionClient{createOut: created, flagsOut: partition619Info()}
			resp := partition619Create(t, fake, partition619Overrides(tc.extra))
			if resp.Diagnostics.HasError() {
				t.Fatalf("diags: %v", resp.Diagnostics)
			}
			if partition619CountCalls(fake.calls, "set_flags") != 0 {
				t.Errorf("matching/unmanaged flags must never call SetFlags, calls=%v", fake.calls)
			}
			if fake.deleteCalls != 0 {
				t.Errorf("happy path must never roll back, deleteCalls=%d calls=%v", fake.deleteCalls, fake.calls)
			}
			if got := strings.Join(fake.calls, ","); got != "create" {
				t.Errorf("call sequence = %q, want create only", got)
			}
			var m windowsPartitionModel
			if d := resp.State.Get(context.Background(), &m); d.HasError() {
				t.Fatalf("State.Get: %v", d)
			}
			wantID, err := winclient.BuildPartitionID("disk-619", expectedKey)
			if err != nil {
				t.Fatalf("BuildPartitionID: %v", err)
			}
			if m.ID.ValueString() != wantID {
				t.Errorf("id = %q, want %q", m.ID.ValueString(), wantID)
			}
		})
	}
}

// Post-Create model-build failure: partitionModelFromInfo rejects an info
// whose DiskUniqueID is empty (BuildPartitionID error) — reachable through
// the fake without production hooks. Create must roll back exactly once
// and the diagnostics must keep the original model error alongside the
// rolled-back notice. No flags are configured, so SetFlags stays out.
func TestPartitionCreate_Handler_ModelBuildFailureRollsBack_619(t *testing.T) {
	created := partition619Info()
	created.DiskUniqueID = "" // malformed host identity -> BuildPartitionID fails in partitionModelFromInfo
	expectedKey := winclient.PartitionResourceKey(created)
	fake := &fakePartitionClient{createOut: created}
	resp := partition619Create(t, fake, partition619Overrides(nil))
	if !resp.Diagnostics.HasError() {
		t.Fatal("model-build failure after Create must return an error diagnostic")
	}
	text := partition619DiagText(resp)
	for _, want := range []string{
		"cannot build a partition ID from an empty disk UniqueId or partition key",
		"rolled back",
		expectedKey,
		`"E"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("diagnostic must contain %q, got:\n%s", want, text)
		}
	}
	if fake.deleteCalls != 1 {
		t.Errorf("model failure must roll back exactly once, got %d (calls=%v)", fake.deleteCalls, fake.calls)
	}
	if fake.deleteID != "" || fake.deleteKey != expectedKey {
		t.Errorf("rollback Delete identity = (%q, %q), want (%q, %q)", fake.deleteID, fake.deleteKey, "", expectedKey)
	}
	if got := strings.Join(fake.calls, ","); got != "create,delete" {
		t.Errorf("call sequence = %q, want create,delete (no set_flags)", got)
	}
	partition619AssertNoState(t, resp)
}

// Client Create itself fails: no partition exists, so rollback must never
// fire and the diagnostic is the bare Create error.
func TestPartitionCreate_Handler_CreateFailureNoRollback_619(t *testing.T) {
	fake := &fakePartitionClient{createErr: errors.New("create boom 619")}
	resp := partition619Create(t, fake, partition619Overrides(map[string]tftypes.Value{
		"is_hidden": tftypes.NewValue(tftypes.Bool, true),
	}))
	if !resp.Diagnostics.HasError() {
		t.Fatal("client Create failure must return an error diagnostic")
	}
	text := partition619DiagText(resp)
	if !strings.Contains(text, "create boom 619") {
		t.Errorf("diagnostic must contain the Create error, got:\n%s", text)
	}
	if strings.Contains(text, "rolled back") || strings.Contains(text, "rollback") {
		t.Errorf("no partition was created, so no rollback may be reported, got:\n%s", text)
	}
	if len(resp.Diagnostics) != 1 {
		t.Errorf("diagnostic must be the single Create error, got %d diags: %s", len(resp.Diagnostics), text)
	}
	if fake.deleteCalls != 0 || partition619CountCalls(fake.calls, "set_flags") != 0 {
		t.Errorf("failed Create must not call SetFlags/Delete, calls=%v deleteCalls=%d", fake.calls, fake.deleteCalls)
	}
	if got := strings.Join(fake.calls, ","); got != "create" {
		t.Errorf("call sequence = %q, want create only", got)
	}
	partition619AssertNoState(t, resp)
}

// SetFlags returns (nil, nil) — a client-contract violation the real
// PartitionClient cannot produce (parsePartitionInfo fails on empty
// payloads), but Create must not panic dereferencing the nil info: the
// identity captured before SetFlags drives a rollback exactly once.
func TestPartitionCreate_Handler_SetFlagsReturnsNilInfoRollsBack_619(t *testing.T) {
	created := partition619Info()
	expectedKey := winclient.PartitionResourceKey(created)
	fake := &fakePartitionClient{createOut: created} // flagsOut nil, flagsErr nil -> SetFlags (nil, nil)
	resp := partition619Create(t, fake, partition619Overrides(map[string]tftypes.Value{
		"is_hidden": tftypes.NewValue(tftypes.Bool, true),
	}))
	if !resp.Diagnostics.HasError() {
		t.Fatal("nil SetFlags info after Create must return an error diagnostic")
	}
	text := partition619DiagText(resp)
	for _, want := range []string{"no partition information", "rolled back"} {
		if !strings.Contains(text, want) {
			t.Errorf("diagnostic must contain %q, got:\n%s", want, text)
		}
	}
	partition619AssertIdentity(t, text, "disk-619", expectedKey)
	if fake.deleteCalls != 1 {
		t.Errorf("nil info must roll back exactly once, got %d (calls=%v)", fake.deleteCalls, fake.calls)
	}
	if fake.deleteID != "disk-619" || fake.deleteKey != expectedKey {
		t.Errorf("rollback Delete identity = (%q, %q), want (%q, %q)", fake.deleteID, fake.deleteKey, "disk-619", expectedKey)
	}
	if got := strings.Join(fake.calls, ","); got != "create,set_flags,delete" {
		t.Errorf("call sequence = %q, want create,set_flags,delete", got)
	}
	partition619AssertNoState(t, resp)
}

// Client Create returns (nil, nil): no identity exists to roll back, so
// Create must error cleanly without SetFlags/Delete and without panicking.
func TestPartitionCreate_Handler_CreateReturnsNilInfo_619(t *testing.T) {
	fake := &fakePartitionClient{} // createOut nil, createErr nil -> Create (nil, nil)
	resp := partition619Create(t, fake, partition619Overrides(map[string]tftypes.Value{
		"is_hidden": tftypes.NewValue(tftypes.Bool, true),
	}))
	if !resp.Diagnostics.HasError() {
		t.Fatal("nil Create info must return an error diagnostic")
	}
	text := partition619DiagText(resp)
	if !strings.Contains(text, "no partition information") {
		t.Errorf("diagnostic must contain the nil-info message, got:\n%s", text)
	}
	if fake.deleteCalls != 0 || partition619CountCalls(fake.calls, "set_flags") != 0 {
		t.Errorf("nil Create info must not call SetFlags/Delete, calls=%v deleteCalls=%d", fake.calls, fake.deleteCalls)
	}
	if got := strings.Join(fake.calls, ","); got != "create" {
		t.Errorf("call sequence = %q, want create only", got)
	}
	partition619AssertNoState(t, resp)
}

// ---------------------------------------------------------------------------
// Issue #641: observed gpt_type/mbr_type projection
// ---------------------------------------------------------------------------
//
// partitionModelFromInfo must project the host-observed partition type
// (canonicalised) whenever the host reports one, regardless of the
// preserved keep value, so imported/unset types land in state and an
// out-of-band type change surfaces as drift at the next plan. Expected
// canonical forms are computed through winclient.CanonicalizeGPTType /
// CanonicalizeMBRType (the contract canonicalisers) rather than copied
// literals; a few assertions additionally cross-check the exported
// well-known constants. Criterion C3 (live import + empty plan) cannot
// be proven by these unit tests and is recorded as a proof gap in
// test_report.yaml.

func partition641CanonGPT(t *testing.T, raw string) string {
	t.Helper()
	canon, err := winclient.CanonicalizeGPTType(raw)
	if err != nil {
		t.Fatalf("fixture %q must canonicalise as a GPT type: %v", raw, err)
	}
	if canon == "" {
		t.Fatalf("fixture %q canonicalised to empty", raw)
	}
	return canon
}

func partition641CanonMBR(t *testing.T, raw string) string {
	t.Helper()
	canon, err := winclient.CanonicalizeMBRType(raw)
	if err != nil {
		t.Fatalf("fixture %q must canonicalise as an MBR type: %v", raw, err)
	}
	if canon == "" {
		t.Fatalf("fixture %q canonicalised to empty", raw)
	}
	return canon
}

func partition641Model(t *testing.T, info *winclient.PartitionInfo, keep windowsPartitionModel) windowsPartitionModel {
	t.Helper()
	m, diags := partitionModelFromInfo(context.Background(), info, keep, timeouts.Value{})
	if diags.HasError() {
		t.Fatalf("partitionModelFromInfo diagnostics: %v", diags)
	}
	return m
}

func partition641GPTInfo(observedGPT string) *winclient.PartitionInfo {
	info := okPartitionInfo()
	info.GptType = observedGPT
	info.MbrType = ""
	return info
}

func partition641MBRInfo(observedMBR string) *winclient.PartitionInfo {
	info := okPartitionInfo()
	info.GUID = ""
	info.GptType = ""
	info.MbrType = observedMBR
	return info
}

// C1: keep null (imported/unset type) projects the observed host type in
// canonical form; an empty observed type for the inapplicable disk style
// stays null.
func TestPartitionModelFromInfo_Issue641_C1_NullKeepProjectsObserved(t *testing.T) {
	keepNull := windowsPartitionModel{GptType: types.StringNull(), MbrType: types.StringNull()}

	t.Run("gpt braced lowercase observed", func(t *testing.T) {
		raw := "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}"
		m := partition641Model(t, partition641GPTInfo(raw), keepNull)
		want := partition641CanonGPT(t, raw)
		if want != winclient.GPTBasicDataPartitionGUID {
			t.Fatalf("canonicaliser sanity: CanonicalizeGPTType(%q) = %q, want well-known %q", raw, want, winclient.GPTBasicDataPartitionGUID)
		}
		if !m.GptType.Equal(types.StringValue(want)) {
			t.Errorf("gpt_type = %v, want canonical observed %q", m.GptType, want)
		}
		// Wrong-style mix on a GPT disk: MbrType observed empty stays null.
		if !m.MbrType.IsNull() {
			t.Errorf("mbr_type must stay null on a GPT disk, got %v", m.MbrType)
		}
	})

	t.Run("mbr decimal observed", func(t *testing.T) {
		m := partition641Model(t, partition641MBRInfo("7"), keepNull)
		want := partition641CanonMBR(t, "7")
		if want != "0x07" {
			t.Fatalf("canonicaliser sanity: CanonicalizeMBRType(%q) = %q, want 0x07", "7", want)
		}
		if !m.MbrType.Equal(types.StringValue(want)) {
			t.Errorf("mbr_type = %v, want canonical observed %q", m.MbrType, want)
		}
		if !m.GptType.IsNull() {
			t.Errorf("gpt_type must stay null on an MBR disk, got %v", m.GptType)
		}
	})

	t.Run("mbr hex observed", func(t *testing.T) {
		m := partition641Model(t, partition641MBRInfo("0xb"), keepNull)
		want := partition641CanonMBR(t, "0xb")
		if !m.MbrType.Equal(types.StringValue(want)) {
			t.Errorf("mbr_type = %v, want canonical observed %q", m.MbrType, want)
		}
		if !m.GptType.IsNull() {
			t.Errorf("gpt_type must stay null on an MBR disk, got %v", m.GptType)
		}
	})

	t.Run("empty observed both styles stays null", func(t *testing.T) {
		m := partition641Model(t, partition641GPTInfo(""), keepNull)
		if !m.GptType.IsNull() {
			t.Errorf("gpt_type with empty observed and null keep must stay null, got %v", m.GptType)
		}
		if !m.MbrType.IsNull() {
			t.Errorf("mbr_type with empty observed and null keep must stay null, got %v", m.MbrType)
		}
		// MBR-shaped info (no GUID, empty GptType/MbrType): the primary
		// mbr_type field is empty observed too, so both stay null. The
		// GPT-shaped cell above only proves the cross-field nulls.
		mbrM := partition641Model(t, partition641MBRInfo(""), keepNull)
		if !mbrM.MbrType.IsNull() {
			t.Errorf("mbr_type with empty observed and null keep must stay null, got %v", mbrM.MbrType)
		}
		if !mbrM.GptType.IsNull() {
			t.Errorf("gpt_type must stay null on an MBR-shaped read with empty observed, got %v", mbrM.GptType)
		}
	})
}

// C2: an alias keep spelling of the same type converges to exactly the
// keep-null output (no diff), while a genuinely divergent observed type
// wins over keep (PROJECT-OBSERVED drift contract: state carries the
// observed canonical type so the next plan surfaces the ForceNew drift).
func TestPartitionModelFromInfo_Issue641_C2_AliasConvergesAndDriftWins(t *testing.T) {
	t.Run("gpt alias converges identical to keep-null", func(t *testing.T) {
		raw := "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}"
		withNull := partition641Model(t, partition641GPTInfo(raw),
			windowsPartitionModel{GptType: types.StringNull(), MbrType: types.StringNull()})
		withAlias := partition641Model(t, partition641GPTInfo(raw),
			windowsPartitionModel{GptType: types.StringValue("basic_data"), MbrType: types.StringNull()})
		want := partition641CanonGPT(t, "basic_data")
		if !withAlias.GptType.Equal(types.StringValue(want)) {
			t.Errorf("gpt_type = %v, want canonical alias %q", withAlias.GptType, want)
		}
		if !withAlias.GptType.Equal(withNull.GptType) {
			t.Errorf("alias keep must converge to the keep-null output %v, got %v", withNull.GptType, withAlias.GptType)
		}
	})

	t.Run("mbr alias converges identical to keep-null", func(t *testing.T) {
		withNull := partition641Model(t, partition641MBRInfo("7"),
			windowsPartitionModel{GptType: types.StringNull(), MbrType: types.StringNull()})
		withAlias := partition641Model(t, partition641MBRInfo("7"),
			windowsPartitionModel{GptType: types.StringNull(), MbrType: types.StringValue("IFS")})
		want := partition641CanonMBR(t, "IFS")
		if !withAlias.MbrType.Equal(types.StringValue(want)) {
			t.Errorf("mbr_type = %v, want canonical alias %q", withAlias.MbrType, want)
		}
		if !withAlias.MbrType.Equal(withNull.MbrType) {
			t.Errorf("alias keep must converge to the keep-null output %v, got %v", withNull.MbrType, withAlias.MbrType)
		}
	})

	t.Run("gpt drift observed wins over configured keep", func(t *testing.T) {
		keepGUID := "11111111-2222-3333-4444-555555555555"
		observedRaw := "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"
		wantKeep := partition641CanonGPT(t, keepGUID)
		wantObserved := partition641CanonGPT(t, observedRaw)
		if wantKeep == wantObserved {
			t.Fatalf("fixture sanity: keep and observed must differ, both %q", wantKeep)
		}
		m := partition641Model(t, partition641GPTInfo(observedRaw),
			windowsPartitionModel{GptType: types.StringValue(keepGUID), MbrType: types.StringNull()})
		if !m.GptType.Equal(types.StringValue(wantObserved)) {
			t.Errorf("gpt_type drift: got %v, want observed %q (configured %q must not be preserved)", m.GptType, wantObserved, wantKeep)
		}
	})

	t.Run("mbr drift observed wins over configured keep", func(t *testing.T) {
		wantKeep := partition641CanonMBR(t, "0x0B")
		wantObserved := partition641CanonMBR(t, "15")
		if wantKeep == wantObserved {
			t.Fatalf("fixture sanity: keep and observed must differ, both %q", wantKeep)
		}
		m := partition641Model(t, partition641MBRInfo("15"),
			windowsPartitionModel{GptType: types.StringNull(), MbrType: types.StringValue("0x0B")})
		if !m.MbrType.Equal(types.StringValue(wantObserved)) {
			t.Errorf("mbr_type drift: got %v, want observed %q (configured %q must not be preserved)", m.MbrType, wantObserved, wantKeep)
		}
	})
}

// Edge cases of the #641 contract: an empty observed value preserves the
// canonicalised keep value (no evidence a type vanished), and an unknown
// keep behaves as null, i.e. the observed value is projected.
func TestPartitionModelFromInfo_Issue641_EmptyObservedPreservesKeep_UnknownProjectsObserved(t *testing.T) {
	t.Run("gpt empty observed preserves canonicalised keep alias", func(t *testing.T) {
		m := partition641Model(t, partition641GPTInfo(""),
			windowsPartitionModel{GptType: types.StringValue("basic_data"), MbrType: types.StringNull()})
		want := partition641CanonGPT(t, "basic_data")
		if !m.GptType.Equal(types.StringValue(want)) {
			t.Errorf("gpt_type = %v, want canonicalised keep %q", m.GptType, want)
		}
	})

	t.Run("mbr empty observed preserves canonicalised keep alias", func(t *testing.T) {
		m := partition641Model(t, partition641MBRInfo(""),
			windowsPartitionModel{GptType: types.StringNull(), MbrType: types.StringValue("IFS")})
		want := partition641CanonMBR(t, "IFS")
		if !m.MbrType.Equal(types.StringValue(want)) {
			t.Errorf("mbr_type = %v, want canonicalised keep %q", m.MbrType, want)
		}
	})

	t.Run("gpt unknown keep projects observed", func(t *testing.T) {
		raw := "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}"
		m := partition641Model(t, partition641GPTInfo(raw),
			windowsPartitionModel{GptType: types.StringUnknown(), MbrType: types.StringNull()})
		want := partition641CanonGPT(t, raw)
		if !m.GptType.Equal(types.StringValue(want)) {
			t.Errorf("gpt_type = %v, want canonical observed %q", m.GptType, want)
		}
	})

	t.Run("mbr unknown keep projects observed", func(t *testing.T) {
		m := partition641Model(t, partition641MBRInfo("7"),
			windowsPartitionModel{GptType: types.StringNull(), MbrType: types.StringUnknown()})
		want := partition641CanonMBR(t, "7")
		if !m.MbrType.Equal(types.StringValue(want)) {
			t.Errorf("mbr_type = %v, want canonical observed %q", m.MbrType, want)
		}
	})

	// Unknown keep with no usable observed type (empty, or the zero
	// sentinel treated as empty) must fall through to the canonicalised
	// keep fallback and project null: state must be fully known after
	// apply, never an unknown leak. The direct canonicalPartition*State
	// unknown arm is pinned by TestCanonicalPartitionState_UnknownBecomesNull;
	// these cells pin the routing through partitionModelFromInfo itself.
	t.Run("gpt unknown keep with empty observed projects null", func(t *testing.T) {
		m := partition641Model(t, partition641GPTInfo(""),
			windowsPartitionModel{GptType: types.StringUnknown(), MbrType: types.StringUnknown()})
		if !m.GptType.IsNull() {
			t.Errorf("gpt_type = %v, want null (unknown keep + empty observed must not leak unknown or seed a type)", m.GptType)
		}
	})

	t.Run("mbr unknown keep with empty observed projects null", func(t *testing.T) {
		m := partition641Model(t, partition641MBRInfo(""),
			windowsPartitionModel{GptType: types.StringNull(), MbrType: types.StringUnknown()})
		if !m.MbrType.IsNull() {
			t.Errorf("mbr_type = %v, want null (unknown keep + empty observed must not leak unknown or seed a type)", m.MbrType)
		}
	})

	t.Run("gpt unknown keep with zero GUID observed projects null", func(t *testing.T) {
		m := partition641Model(t, partition641GPTInfo("{00000000-0000-0000-0000-000000000000}"),
			windowsPartitionModel{GptType: types.StringUnknown(), MbrType: types.StringNull()})
		if !m.GptType.IsNull() {
			t.Errorf("gpt_type = %v, want null (unknown keep + zero observed must not leak unknown or seed the zero sentinel)", m.GptType)
		}
	})

	t.Run("mbr unknown keep with zero byte observed projects null", func(t *testing.T) {
		m := partition641Model(t, partition641MBRInfo("0x00"),
			windowsPartitionModel{GptType: types.StringNull(), MbrType: types.StringUnknown()})
		if !m.MbrType.IsNull() {
			t.Errorf("mbr_type = %v, want null (unknown keep + zero observed must not leak unknown or seed 0x00)", m.MbrType)
		}
	})
}

// A non-empty observed type the canonicalisers demonstrably reject must
// still be projected (raw trimmed), never null: nulling it would re-hide
// exactly the exotic host types this projection exists to surface. The
// fixture sanity assertions pin that the chosen spellings are rejected,
// so the raw fallback (not a canonicalisation) is what is exercised.
func TestPartitionModelFromInfo_Issue641_MalformedObservedRawFallback(t *testing.T) {
	const badGPT = "not-a-guid"
	const badMBR = "garbage-type"
	if _, err := winclient.CanonicalizeGPTType(badGPT); err == nil {
		t.Fatalf("fixture sanity: CanonicalizeGPTType(%q) must reject the malformed spelling", badGPT)
	}
	if _, err := winclient.CanonicalizeMBRType(badMBR); err == nil {
		t.Fatalf("fixture sanity: CanonicalizeMBRType(%q) must reject the malformed spelling", badMBR)
	}

	t.Run("gpt malformed observed projects raw trimmed", func(t *testing.T) {
		m := partition641Model(t, partition641GPTInfo("  "+badGPT+"  "),
			windowsPartitionModel{GptType: types.StringNull(), MbrType: types.StringNull()})
		if m.GptType.IsNull() {
			t.Fatalf("malformed observed gpt_type must not project null")
		}
		if m.GptType.ValueString() != badGPT {
			t.Errorf("gpt_type = %q, want raw trimmed observed %q", m.GptType.ValueString(), badGPT)
		}
	})

	t.Run("mbr malformed observed projects raw trimmed", func(t *testing.T) {
		m := partition641Model(t, partition641MBRInfo("  "+badMBR+"  "),
			windowsPartitionModel{GptType: types.StringNull(), MbrType: types.StringNull()})
		if m.MbrType.IsNull() {
			t.Fatalf("malformed observed mbr_type must not project null")
		}
		if m.MbrType.ValueString() != badMBR {
			t.Errorf("mbr_type = %q, want raw trimmed observed %q", m.MbrType.ValueString(), badMBR)
		}
	})

	t.Run("gpt malformed observed wins over keep", func(t *testing.T) {
		m := partition641Model(t, partition641GPTInfo(badGPT),
			windowsPartitionModel{GptType: types.StringValue("basic_data"), MbrType: types.StringNull()})
		if m.GptType.IsNull() || m.GptType.ValueString() != badGPT {
			t.Errorf("gpt_type = %v, want raw observed %q over canonicalised keep", m.GptType, badGPT)
		}
	})
}

// Direct pins on the observed-projection helpers shared with the data
// source: empty projects null, recognised spellings canonicalise, and
// unrecognised spellings fall back to the raw trimmed host string.
func TestPartitionObservedTypeHelpers_Issue641(t *testing.T) {
	if got := partitionGptTypeFromObserved(""); !got.IsNull() {
		t.Errorf("partitionGptTypeFromObserved(\"\") = %v, want null", got)
	}
	if got := partitionGptTypeFromObserved("   "); !got.IsNull() {
		t.Errorf("partitionGptTypeFromObserved(blank) = %v, want null", got)
	}
	rawGPT := "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}"
	if got, want := partitionGptTypeFromObserved(rawGPT), types.StringValue(partition641CanonGPT(t, rawGPT)); !got.Equal(want) {
		t.Errorf("partitionGptTypeFromObserved(%q) = %v, want %v", rawGPT, got, want)
	}
	if got := partitionGptTypeFromObserved("  not-a-guid  "); got.IsNull() || got.ValueString() != "not-a-guid" {
		t.Errorf("malformed GPT observed = %v, want raw trimmed not-a-guid", got)
	}
	// R1 (#641 review): a well-formed all-zero GUID observed value is the
	// host's no-type sentinel for the inapplicable style, in braced or bare
	// spelling, and must project null just like empty observed.
	for _, zeroGPT := range []string{
		"{00000000-0000-0000-0000-000000000000}",
		"00000000-0000-0000-0000-000000000000",
	} {
		if got := partitionGptTypeFromObserved(zeroGPT); !got.IsNull() {
			t.Errorf("partitionGptTypeFromObserved(%q) = %v, want null (zero GUID is no-type)", zeroGPT, got)
		}
	}

	if got := partitionMbrTypeFromObserved(""); !got.IsNull() {
		t.Errorf("partitionMbrTypeFromObserved(\"\") = %v, want null", got)
	}
	if got := partitionMbrTypeFromObserved("   "); !got.IsNull() {
		t.Errorf("partitionMbrTypeFromObserved(blank) = %v, want null", got)
	}
	if got, want := partitionMbrTypeFromObserved("7"), types.StringValue(partition641CanonMBR(t, "7")); !got.Equal(want) {
		t.Errorf("partitionMbrTypeFromObserved(%q) = %v, want %v", "7", got, want)
	}
	if got := partitionMbrTypeFromObserved("  garbage-type  "); got.IsNull() || got.ValueString() != "garbage-type" {
		t.Errorf("malformed MBR observed = %v, want raw trimmed garbage-type", got)
	}
	// R1 (#641 review): canonical 0x00 is the MBR no-type sentinel by
	// symmetry with the zero GUID. Both the hex spelling and the decimal
	// spelling "0" (which CanonicalizeMBRType demonstrably maps to 0x00,
	// pinned by the sanity check below) must project null.
	if got := partition641CanonMBR(t, "0"); got != "0x00" {
		t.Fatalf("canonicaliser sanity: CanonicalizeMBRType(%q) = %q, want 0x00", "0", got)
	}
	for _, zeroMBR := range []string{"0x00", "0"} {
		if got := partitionMbrTypeFromObserved(zeroMBR); !got.IsNull() {
			t.Errorf("partitionMbrTypeFromObserved(%q) = %v, want null (zero byte is no-type)", zeroMBR, got)
		}
	}
}

// R1 (#641 review): a zero observed type (all-zero GUID / canonical 0x00)
// is treated as empty in partitionModelFromInfo. With a null keep it
// projects null and never seeds the zero sentinel into state; with a set
// keep it falls through to the canonicalised-keep fallback (the same
// semantics as an empty observed value), preserving the configured type
// instead of overwriting it with zero.
func TestPartitionModelFromInfo_Issue641_ZeroObservedTreatedAsEmpty(t *testing.T) {
	const zeroGPTBraced = "{00000000-0000-0000-0000-000000000000}"
	const zeroGPTBare = "00000000-0000-0000-0000-000000000000"
	keepNull := windowsPartitionModel{GptType: types.StringNull(), MbrType: types.StringNull()}

	t.Run("gpt zero GUID braced keep null projects null", func(t *testing.T) {
		m := partition641Model(t, partition641GPTInfo(zeroGPTBraced), keepNull)
		if !m.GptType.IsNull() {
			t.Errorf("gpt_type with zero-GUID observed and null keep must project null, got %v", m.GptType)
		}
		if !m.MbrType.IsNull() {
			t.Errorf("mbr_type must stay null (unaffected by the zero GPT observed), got %v", m.MbrType)
		}
	})

	t.Run("gpt zero GUID bare keep null projects null", func(t *testing.T) {
		m := partition641Model(t, partition641GPTInfo(zeroGPTBare), keepNull)
		if !m.GptType.IsNull() {
			t.Errorf("gpt_type with bare zero-GUID observed and null keep must project null, got %v", m.GptType)
		}
		if !m.MbrType.IsNull() {
			t.Errorf("mbr_type must stay null (unaffected by the zero GPT observed), got %v", m.MbrType)
		}
	})

	t.Run("gpt zero GUID preserves canonicalised keep", func(t *testing.T) {
		const basicDataGUID = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
		if basicDataGUID != winclient.GPTBasicDataPartitionGUID {
			t.Fatalf("fixture sanity: literal %q must be the well-known basic-data GUID %q", basicDataGUID, winclient.GPTBasicDataPartitionGUID)
		}
		m := partition641Model(t, partition641GPTInfo(zeroGPTBraced),
			windowsPartitionModel{GptType: types.StringValue(basicDataGUID), MbrType: types.StringNull()})
		if !m.GptType.Equal(types.StringValue(basicDataGUID)) {
			t.Errorf("gpt_type = %v, want preserved canonicalised keep %q over zero observed", m.GptType, basicDataGUID)
		}
	})

	t.Run("mbr 0x00 keep null projects null", func(t *testing.T) {
		m := partition641Model(t, partition641MBRInfo("0x00"), keepNull)
		if !m.MbrType.IsNull() {
			t.Errorf("mbr_type with 0x00 observed and null keep must project null, got %v", m.MbrType)
		}
		if !m.GptType.IsNull() {
			t.Errorf("gpt_type must stay null on an MBR disk, got %v", m.GptType)
		}
	})

	t.Run("mbr decimal 0 keep null projects null", func(t *testing.T) {
		// CanonicalizeMBRType demonstrably accepts the decimal spelling
		// and maps it to 0x00; pin that before relying on it as a fixture.
		if got := partition641CanonMBR(t, "0"); got != "0x00" {
			t.Fatalf("canonicaliser sanity: CanonicalizeMBRType(%q) = %q, want 0x00", "0", got)
		}
		m := partition641Model(t, partition641MBRInfo("0"), keepNull)
		if !m.MbrType.IsNull() {
			t.Errorf("mbr_type with decimal-zero observed and null keep must project null, got %v", m.MbrType)
		}
		if !m.GptType.IsNull() {
			t.Errorf("gpt_type must stay null on an MBR disk, got %v", m.GptType)
		}
	})

	t.Run("mbr 0x00 preserves canonicalised keep", func(t *testing.T) {
		m := partition641Model(t, partition641MBRInfo("0x00"),
			windowsPartitionModel{GptType: types.StringNull(), MbrType: types.StringValue("0xb")})
		if !m.MbrType.Equal(types.StringValue("0x0B")) {
			t.Errorf("mbr_type = %v, want preserved canonicalised keep %q over zero observed", m.MbrType, "0x0B")
		}
	})

	// Style-mismatch cell (R3, optional): the R1 hypothetical host shape —
	// an MBR partition whose inapplicable GPT type comes back as the zero
	// GUID while its real MBR type is reported. The two styles project
	// independently: the zero GPT observed follows the
	// canonicalised-keep fallback while the real observed MBR type wins.
	t.Run("mbr info with zero gpt observed projects mbr independently", func(t *testing.T) {
		info := partition641MBRInfo("7")
		info.GptType = zeroGPTBraced
		m := partition641Model(t, info, windowsPartitionModel{
			GptType: types.StringValue(winclient.GPTBasicDataPartitionGUID),
			MbrType: types.StringNull(),
		})
		if !m.GptType.Equal(types.StringValue(winclient.GPTBasicDataPartitionGUID)) {
			t.Errorf("gpt_type = %v, want preserved canonicalised keep %q (zero observed is empty)", m.GptType, winclient.GPTBasicDataPartitionGUID)
		}
		if want := partition641CanonMBR(t, "7"); !m.MbrType.Equal(types.StringValue(want)) {
			t.Errorf("mbr_type = %v, want observed canonical %q (independent of the zero GPT observed)", m.MbrType, want)
		}
	})
}

// R3 (#641 review): literal exotic-GUID expectation, independent of the
// canonicaliser under test. The expected value below is a hand-written
// string literal (upper-case, brace-free), NOT computed via
// CanonicalizeGPTType, so this cell pins the provider layer's
// upper-casing of a well-formed GUID that is none of the well-known
// constants or aliases.
func TestPartitionModelFromInfo_Issue641_ExoticGUIDLiteralCanonicalForm(t *testing.T) {
	const exoticObserved = "{12345678-9abc-def0-1122-334455667788}"
	const exoticWant = "12345678-9ABC-DEF0-1122-334455667788"

	for name, known := range map[string]string{
		"GPTBasicDataPartitionGUID":     winclient.GPTBasicDataPartitionGUID,
		"GPTEFIPartitionGUID":           winclient.GPTEFIPartitionGUID,
		"GPTMicrosoftReservedGUID":      winclient.GPTMicrosoftReservedGUID,
		"GPTRecoveryPartitionGUID":      winclient.GPTRecoveryPartitionGUID,
		"GPTStorageSpacesPartitionGUID": winclient.GPTStorageSpacesPartitionGUID,
	} {
		if exoticWant == known {
			t.Fatalf("fixture sanity: exotic GUID %q must not be the well-known %s", exoticWant, name)
		}
	}
	for alias, guid := range winclient.PartitionGPTAliases {
		if exoticWant == guid {
			t.Fatalf("fixture sanity: exotic GUID %q must not be the %q alias target", exoticWant, alias)
		}
	}

	m := partition641Model(t, partition641GPTInfo(exoticObserved),
		windowsPartitionModel{GptType: types.StringNull(), MbrType: types.StringNull()})
	if m.GptType.IsNull() || m.GptType.ValueString() != exoticWant {
		t.Errorf("gpt_type = %v, want literal canonical exotic GUID %q", m.GptType, exoticWant)
	}
	if !m.MbrType.IsNull() {
		t.Errorf("mbr_type must stay null on a GPT disk, got %v", m.MbrType)
	}
}

// Create-path convergence guard (#641): a configured alias is applied to
// the host in canonical form, Create state carries the planned spelling
// (state equals plan — Terraform forbids disagreeing with non-null
// config on create), and the following refresh projects the observed
// canonical type, which is the same canonical value. The plan-time
// canonicalize modifier then folds the alias onto that prior state
// (pinned by TestPartitionTypeCanonicalizeModifiers), so no immediate
// ForceNew replacement is planned.
func TestPartitionCreateThenRead_Issue641_AliasConvergesOnCanonicalState(t *testing.T) {
	observed := okPartitionInfo()
	observed.GptType = "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}"
	fake := &fakePartitionClient{createOut: observed, readOut: observed}
	r := &windowsPartitionResource{partitions: fake}
	schemaDef := windowsPartitionSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"disk_unique_id": tftypes.NewValue(tftypes.String, observed.DiskUniqueID),
			"size_bytes":     tftypes.NewValue(tftypes.Number, 16777216),
			"gpt_type":       tftypes.NewValue(tftypes.String, "basic_data"),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: partitionObj(nil)},
	}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %v", resp.Diagnostics)
	}
	wantCanon := partition641CanonGPT(t, "basic_data")
	if fake.createOpts.GptType != wantCanon {
		t.Errorf("configured alias must be applied canonically, createOpts.GptType = %q, want %q", fake.createOpts.GptType, wantCanon)
	}
	var created windowsPartitionModel
	if d := resp.State.Get(context.Background(), &created); d.HasError() {
		t.Fatalf("Create State.Get: %v", d)
	}
	if created.GptType.ValueString() != "basic_data" {
		t.Fatalf("Create state gpt_type = %q, want planned spelling basic_data (state equals plan)", created.GptType.ValueString())
	}

	// Refresh: prior state carries the planned alias spelling; the host
	// read-back (braced/lowercase spelling) must project the canonical
	// form of exactly the planned value.
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: partitionObj(map[string]tftypes.Value{
			"id":       tftypes.NewValue(tftypes.String, okPartitionID()),
			"gpt_type": tftypes.NewValue(tftypes.String, "basic_data"),
		}),
	}
	readResp := &resource.ReadResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, readResp)
	if readResp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %v", readResp.Diagnostics)
	}
	var refreshed windowsPartitionModel
	if d := readResp.State.Get(context.Background(), &refreshed); d.HasError() {
		t.Fatalf("Read State.Get: %v", d)
	}
	if want := partition641CanonGPT(t, observed.GptType); !refreshed.GptType.Equal(types.StringValue(want)) || want != wantCanon {
		t.Errorf("refresh gpt_type = %v, want canonical %q (identical for planned alias and observed spelling)", refreshed.GptType, wantCanon)
	}
}
