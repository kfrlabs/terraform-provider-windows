// Package provider — unit tests for the windows_registry_value data source.
//
// Tests cover: Metadata, Schema, Configure, Read happy path (REG_SZ,
// REG_MULTI_SZ, REG_BINARY), not-found, nil result, generic error,
// and applyRVStateDS field mapping.
package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// Fake client
// ---------------------------------------------------------------------------

type fakeRegistryValueClientDS struct {
	readOut *winclient.RegistryValueState
	readErr error

	deadline   time.Time
	ok         bool
	lastHive   string
	lastPath   string
	lastName   string
	lastExpand bool
}

func (f *fakeRegistryValueClientDS) Set(_ context.Context, _ winclient.RegistryValueInput) (*winclient.RegistryValueState, error) {
	panic("Set not used in data source")
}
func (f *fakeRegistryValueClientDS) Read(ctx context.Context, hive, path, name string, expand bool) (*winclient.RegistryValueState, error) {
	f.deadline, f.ok = ctx.Deadline()
	f.lastHive = hive
	f.lastPath = path
	f.lastName = name
	f.lastExpand = expand
	return f.readOut, f.readErr
}
func (f *fakeRegistryValueClientDS) Delete(_ context.Context, _, _, _ string) error {
	panic("Delete not used in data source")
}

// ---------------------------------------------------------------------------
// tftypes helpers
// ---------------------------------------------------------------------------

func regValueDSObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                           tftypes.String,
		"hive":                         tftypes.String,
		"path":                         tftypes.String,
		"name":                         tftypes.String,
		"expand_environment_variables": tftypes.Bool,
		"type":                         tftypes.String,
		"value_string":                 tftypes.String,
		"value_strings":                tftypes.List{ElementType: tftypes.String},
		"value_binary":                 tftypes.String,
		"timeouts":                     dsTimeoutsObjType(),
	}}
}

func regValueDSConfig(path, name string) tfsdk.Config {
	d := &windowsRegistryValueDataSource{}
	sr := datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, &sr)
	return tfsdk.Config{
		Schema: sr.Schema,
		Raw: tftypes.NewValue(regValueDSObjType(), map[string]tftypes.Value{
			"id":                           tftypes.NewValue(tftypes.String, nil),
			"hive":                         tftypes.NewValue(tftypes.String, "HKLM"),
			"path":                         tftypes.NewValue(tftypes.String, path),
			"name":                         tftypes.NewValue(tftypes.String, name),
			"expand_environment_variables": tftypes.NewValue(tftypes.Bool, nil),
			"type":                         tftypes.NewValue(tftypes.String, nil),
			"value_string":                 tftypes.NewValue(tftypes.String, nil),
			"value_strings":                tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil),
			"value_binary":                 tftypes.NewValue(tftypes.String, nil),
			"timeouts":                     dsNullTimeoutsValue(),
		}),
	}
}

// regValueDSConfigExpand is regValueDSConfig with an explicit
// expand_environment_variables value (for the #560 expanded-selection tests).
func regValueDSConfigExpand(path, name string, expand bool) tfsdk.Config {
	d := &windowsRegistryValueDataSource{}
	sr := datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, &sr)
	return tfsdk.Config{
		Schema: sr.Schema,
		Raw: tftypes.NewValue(regValueDSObjType(), map[string]tftypes.Value{
			"id":                           tftypes.NewValue(tftypes.String, nil),
			"hive":                         tftypes.NewValue(tftypes.String, "HKLM"),
			"path":                         tftypes.NewValue(tftypes.String, path),
			"name":                         tftypes.NewValue(tftypes.String, name),
			"expand_environment_variables": tftypes.NewValue(tftypes.Bool, expand),
			"type":                         tftypes.NewValue(tftypes.String, nil),
			"value_string":                 tftypes.NewValue(tftypes.String, nil),
			"value_strings":                tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil),
			"value_binary":                 tftypes.NewValue(tftypes.String, nil),
			"timeouts":                     dsNullTimeoutsValue(),
		}),
	}
}

// ---------------------------------------------------------------------------
// Metadata
// ---------------------------------------------------------------------------

func TestRegistryValueDSMetadata(t *testing.T) {
	d := &windowsRegistryValueDataSource{}
	resp := &datasource.MetadataResponse{}
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_registry_value" {
		t.Errorf("TypeName = %q, want windows_registry_value", resp.TypeName)
	}
}

func TestNewWindowsRegistryValueDataSource_NotNil(t *testing.T) {
	if NewWindowsRegistryValueDataSource() == nil {
		t.Fatal("constructor must not return nil")
	}
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

func TestRegistryValueDSSchema_AllAttributes(t *testing.T) {
	d := &windowsRegistryValueDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	want := []string{
		"id", "hive", "path", "name",
		"expand_environment_variables",
		"type", "value_string", "value_strings", "value_binary",
		"timeouts",
	}
	for _, k := range want {
		if _, ok := resp.Schema.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
}

func TestRegistryValueDSSchema_RequiredLookupKeys(t *testing.T) {
	d := &windowsRegistryValueDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	type requiredChecker interface{ IsRequired() bool }
	for _, k := range []string{"hive", "path", "name"} {
		attr := resp.Schema.Attributes[k]
		rc, ok := attr.(requiredChecker)
		if !ok || !rc.IsRequired() {
			t.Errorf("attribute %q must be Required", k)
		}
	}
}

func TestRegistryValueDSSchema_ComputedValueFields(t *testing.T) {
	d := &windowsRegistryValueDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	type computedChecker interface{ IsComputed() bool }
	for _, k := range []string{"id", "type", "value_string", "value_strings", "value_binary"} {
		attr := resp.Schema.Attributes[k]
		cc, ok := attr.(computedChecker)
		if !ok || !cc.IsComputed() {
			t.Errorf("attribute %q must be Computed", k)
		}
	}
}

func TestRegistryValueDSSchema_ExpandEnvVarsOptional(t *testing.T) {
	d := &windowsRegistryValueDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	type optionalChecker interface{ IsOptional() bool }
	attr := resp.Schema.Attributes["expand_environment_variables"]
	oc, ok := attr.(optionalChecker)
	if !ok || !oc.IsOptional() {
		t.Error("expand_environment_variables must be Optional")
	}
}

// #560: the three value attributes are Sensitive, mirroring the resource —
// registry values may carry secrets and must be masked in displays.
func TestRegistryValueDSSchema_ValueAttrsSensitive(t *testing.T) {
	d := &windowsRegistryValueDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema diagnostics: %v", resp.Diagnostics)
	}
	for _, name := range []string{"value_string", "value_binary"} {
		strAttr, ok := resp.Schema.Attributes[name].(dsschema.StringAttribute)
		if !ok {
			t.Fatalf("attribute %q must be a StringAttribute, got %T", name, resp.Schema.Attributes[name])
		}
		if !strAttr.Sensitive {
			t.Errorf("attribute %q must be Sensitive (#560)", name)
		}
	}
	listAttr, ok := resp.Schema.Attributes["value_strings"].(dsschema.ListAttribute)
	if !ok {
		t.Fatalf("value_strings must be a ListAttribute, got %T", resp.Schema.Attributes["value_strings"])
	}
	if !listAttr.Sensitive {
		t.Error("value_strings must be Sensitive (#560)")
	}
}

// #634 review (Low2): the DS value descriptions must carry the
// Sensitive-persists-in-state warning (the DS returns the plain value into
// state, unlike the resource's write-only mode).
func TestRegistryValueDSSchema_ValueDescriptionsWarnPersistInState(t *testing.T) {
	d := &windowsRegistryValueDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema diagnostics: %v", resp.Diagnostics)
	}
	for _, name := range []string{"value_string", "value_strings", "value_binary"} {
		var desc string
		switch a := resp.Schema.Attributes[name].(type) {
		case dsschema.StringAttribute:
			desc = a.GetDescription()
		case dsschema.ListAttribute:
			desc = a.GetDescription()
		default:
			t.Fatalf("attribute %q has unexpected type %T", name, resp.Schema.Attributes[name])
		}
		if !strings.Contains(desc, "only masks display") || !strings.Contains(desc, "persists in state") {
			t.Errorf("data source %q description must warn Sensitive only masks display and the value persists in state (#634), got: %q", name, desc)
		}
	}
}

// #560: name="" (the Default value) is accepted — the old LengthAtLeast(1)
// validator wrongly rejected it. The mirrored resource NUL regex still
// rejects names containing NUL bytes, and name stays Required.
func TestRegistryValueDSSchema_NameValidatorAllowsEmptyDefault(t *testing.T) {
	d := &windowsRegistryValueDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	nameAttr, ok := resp.Schema.Attributes["name"].(dsschema.StringAttribute)
	if !ok {
		t.Fatalf("name must be a StringAttribute, got %T", resp.Schema.Attributes["name"])
	}
	if !nameAttr.Required {
		t.Error("name must stay Required (#560)")
	}
	for _, val := range []string{"", "Version", "Path Value"} {
		for _, v := range nameAttr.Validators {
			r := &validator.StringResponse{}
			v.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("name"), ConfigValue: types.StringValue(val)}, r)
			if r.Diagnostics.HasError() {
				t.Errorf("name %q should pass validation (#560 Default value), got: %v", val, r.Diagnostics)
			}
		}
	}
	for _, v := range nameAttr.Validators {
		r := &validator.StringResponse{}
		v.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("name"), ConfigValue: types.StringValue("bad\x00name")}, r)
		if !r.Diagnostics.HasError() {
			t.Error("name containing NUL must be rejected by the mirrored regex validator (#560)")
		}
	}
}

// #637 C2: the data source path attribute now carries the shared
// registryPathValidator (replacing the old LengthAtLeast(1)), so paths
// the resource config validator rejects are also rejected here.
func TestRegistryValueDSSchema_PathValidator_637(t *testing.T) {
	d := &windowsRegistryValueDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema diagnostics: %v", resp.Diagnostics)
	}
	pathAttr, ok := resp.Schema.Attributes["path"].(dsschema.StringAttribute)
	if !ok {
		t.Fatalf("path must be a StringAttribute, got %T", resp.Schema.Attributes["path"])
	}
	if len(pathAttr.Validators) == 0 {
		t.Fatal("path must carry validators (#637)")
	}

	pathDiags := func(val string) (diagErr bool, details string) {
		for _, v := range pathAttr.Validators {
			r := &validator.StringResponse{}
			v.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("path"), ConfigValue: types.StringValue(val)}, r)
			if r.Diagnostics.HasError() {
				diagErr = true
				for _, diag := range r.Diagnostics {
					details += diag.Summary() + ": " + diag.Detail() + "\n"
				}
			}
		}
		return diagErr, details
	}

	rejected := []struct {
		path string
		want string // substring that must appear in a diagnostic
	}{
		{`\SOFTWARE`, "no leading/trailing backslash"},
		{`SOFTWARE\`, "no leading/trailing backslash"},
		{`HKLM\SOFTWARE`, "must not include the hive prefix (EC-6b)"},
		{"   ", "must not be empty or whitespace-only (EC-6c/d/e)"},
	}
	for _, tc := range rejected {
		isErr, details := pathDiags(tc.path)
		if !isErr {
			t.Errorf("data source path %q should be rejected (#637 C2)", tc.path)
			continue
		}
		if !strings.Contains(details, tc.want) {
			t.Errorf("data source path %q: expected diagnostic to contain %q, got: %s", tc.path, tc.want, details)
		}
	}

	if isErr, details := pathDiags(`SOFTWARE\MyApp`); isErr {
		t.Errorf("data source path %q should be accepted (#637 C2), got: %s", `SOFTWARE\MyApp`, details)
	}
}

// #637 C3 (data source leg): the data source hive uses the same
// hiveEnumValidator as the resource config, so a lowercase or mixed-case
// hive is rejected with the EC-6a diagnostic.
func TestRegistryValueDSSchema_HiveValidatorLowercase_637(t *testing.T) {
	d := &windowsRegistryValueDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema diagnostics: %v", resp.Diagnostics)
	}
	hiveAttr, ok := resp.Schema.Attributes["hive"].(dsschema.StringAttribute)
	if !ok {
		t.Fatalf("hive must be a StringAttribute, got %T", resp.Schema.Attributes["hive"])
	}
	if len(hiveAttr.Validators) == 0 {
		t.Fatal("hive must carry validators (#637)")
	}

	hiveDiags := func(val string) (diagErr bool, details string) {
		for _, v := range hiveAttr.Validators {
			r := &validator.StringResponse{}
			v.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("hive"), ConfigValue: types.StringValue(val)}, r)
			if r.Diagnostics.HasError() {
				diagErr = true
				for _, diag := range r.Diagnostics {
					details += diag.Summary() + ": " + diag.Detail() + "\n"
				}
			}
		}
		return diagErr, details
	}

	for _, hive := range []string{"hklm", "HkLm"} {
		isErr, details := hiveDiags(hive)
		if !isErr {
			t.Errorf("data source hive %q should be rejected (#637 C3)", hive)
			continue
		}
		for _, want := range []string{"hive must be uppercase", "(EC-6a)", `got "` + hive + `"`} {
			if !strings.Contains(details, want) {
				t.Errorf("data source hive %q: expected diagnostic to contain %q, got: %s", hive, want, details)
			}
		}
	}
	if isErr, details := hiveDiags("HKLM"); isErr {
		t.Errorf("data source hive \"HKLM\" should be accepted, got: %s", details)
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestRegistryValueDSConfigure_Nil(t *testing.T) {
	d := &windowsRegistryValueDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil must not error: %v", resp.Diagnostics)
	}
}

func TestRegistryValueDSConfigure_WrongType(t *testing.T) {
	d := &windowsRegistryValueDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: true}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong type must produce error")
	}
	if !strings.Contains(resp.Diagnostics[0].Detail(), "winclient.Client") {
		t.Errorf("error detail: %s", resp.Diagnostics[0].Detail())
	}
}

func TestRegistryValueDSConfigure_OK(t *testing.T) {
	d := &windowsRegistryValueDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: &winclient.Client{}}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("unexpected error: %v", resp.Diagnostics)
	}
}

// ---------------------------------------------------------------------------
// Read — happy path REG_SZ
// ---------------------------------------------------------------------------

func TestRegistryValueDSRead_REGSZ(t *testing.T) {
	val := "C:\\Windows"
	d := &windowsRegistryValueDataSource{
		client: &fakeRegistryValueClientDS{
			readOut: &winclient.RegistryValueState{
				Hive:        "HKLM",
				Path:        "SOFTWARE\\MyApp",
				Name:        "InstallDir",
				Kind:        winclient.RegistryValueKindString,
				ValueString: &val,
			},
		},
	}
	cfg := regValueDSConfig("SOFTWARE\\MyApp", "InstallDir")
	req := datasource.ReadRequest{Config: cfg}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	var state windowsRegistryValueDataSourceModel
	resp.State.Get(context.Background(), &state)
	if state.Type.ValueString() != "REG_SZ" {
		t.Errorf("Type = %q, want REG_SZ", state.Type.ValueString())
	}
	if state.ValueString.ValueString() != "C:\\Windows" {
		t.Errorf("ValueString = %q", state.ValueString.ValueString())
	}
	if !state.ValueStrings.IsNull() {
		t.Error("ValueStrings should be null for REG_SZ")
	}
}

// ---------------------------------------------------------------------------
// Read — REG_MULTI_SZ
// ---------------------------------------------------------------------------

func TestRegistryValueDSRead_REGMULTISZ(t *testing.T) {
	d := &windowsRegistryValueDataSource{
		client: &fakeRegistryValueClientDS{
			readOut: &winclient.RegistryValueState{
				Hive:         "HKLM",
				Path:         "SOFTWARE\\MyApp",
				Name:         "MultiVal",
				Kind:         winclient.RegistryValueKindMultiString,
				ValueStrings: []string{"alpha", "beta"},
			},
		},
	}
	cfg := regValueDSConfig("SOFTWARE\\MyApp", "MultiVal")
	req := datasource.ReadRequest{Config: cfg}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	var state windowsRegistryValueDataSourceModel
	resp.State.Get(context.Background(), &state)
	if state.Type.ValueString() != "REG_MULTI_SZ" {
		t.Errorf("Type = %q", state.Type.ValueString())
	}
	if state.ValueStrings.IsNull() || state.ValueStrings.IsUnknown() {
		t.Error("ValueStrings should be populated")
	}
}

// ---------------------------------------------------------------------------
// Read — REG_BINARY
// ---------------------------------------------------------------------------

func TestRegistryValueDSRead_REGBINARY(t *testing.T) {
	hex := "deadbeef"
	d := &windowsRegistryValueDataSource{
		client: &fakeRegistryValueClientDS{
			readOut: &winclient.RegistryValueState{
				Hive:        "HKLM",
				Path:        "SOFTWARE\\MyApp",
				Name:        "BinVal",
				Kind:        winclient.RegistryValueKindBinary,
				ValueBinary: &hex,
			},
		},
	}
	cfg := regValueDSConfig("SOFTWARE\\MyApp", "BinVal")
	req := datasource.ReadRequest{Config: cfg}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), req, resp)

	var state windowsRegistryValueDataSourceModel
	resp.State.Get(context.Background(), &state)
	if state.ValueBinary.ValueString() != "deadbeef" {
		t.Errorf("ValueBinary = %q", state.ValueBinary.ValueString())
	}
}

// ---------------------------------------------------------------------------
// Read — not found
// ---------------------------------------------------------------------------

func TestRegistryValueDSRead_NotFound(t *testing.T) {
	d := &windowsRegistryValueDataSource{
		client: &fakeRegistryValueClientDS{
			readErr: winclient.NewRegistryValueError(winclient.RegistryValueErrorNotFound, "not found", nil, nil),
		},
	}
	cfg := regValueDSConfig("SOFTWARE\\Missing", "Val")
	req := datasource.ReadRequest{Config: cfg}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error for not-found registry value")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "not found") {
		t.Errorf("unexpected summary: %s", resp.Diagnostics[0].Summary())
	}
}

func TestRegistryValueDSRead_NilResult(t *testing.T) {
	d := &windowsRegistryValueDataSource{
		client: &fakeRegistryValueClientDS{readOut: nil, readErr: nil},
	}
	cfg := regValueDSConfig("SOFTWARE\\Ghost", "Val")
	req := datasource.ReadRequest{Config: cfg}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("nil result must produce error")
	}
}

// ---------------------------------------------------------------------------
// Read — generic error
// ---------------------------------------------------------------------------

func TestRegistryValueDSRead_GenericError(t *testing.T) {
	d := &windowsRegistryValueDataSource{
		client: &fakeRegistryValueClientDS{readErr: errors.New("transport error")},
	}
	cfg := regValueDSConfig("SOFTWARE\\MyApp", "Val")
	req := datasource.ReadRequest{Config: cfg}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error")
	}
}

// ---------------------------------------------------------------------------
// Read — Default value name="" (#560)
// ---------------------------------------------------------------------------

func TestRegistryValueDSRead_DefaultValueEmptyName(t *testing.T) {
	val := "DefaultContent"
	fake := &fakeRegistryValueClientDS{
		readOut: &winclient.RegistryValueState{
			Hive:        "HKLM",
			Path:        "SOFTWARE\\MyApp",
			Name:        "",
			Kind:        winclient.RegistryValueKindString,
			ValueString: &val,
		},
	}
	d := &windowsRegistryValueDataSource{client: fake}
	cfg := regValueDSConfig("SOFTWARE\\MyApp", "")
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	if fake.lastName != "" {
		t.Errorf("client Read name = %q, want \"\" for the Default value (#560)", fake.lastName)
	}
	var state windowsRegistryValueDataSourceModel
	resp.State.Get(context.Background(), &state)
	if state.Name.ValueString() != "" {
		t.Errorf("state Name = %q, want \"\"", state.Name.ValueString())
	}
	if state.ValueString.ValueString() != "DefaultContent" {
		t.Errorf("ValueString = %q, want the Default value content", state.ValueString.ValueString())
	}
	if want := "HKLM\\SOFTWARE\\MyApp\\"; state.ID.ValueString() != want {
		t.Errorf("ID = %q, want trailing-backslash Default ID %q", state.ID.ValueString(), want)
	}
}

// ---------------------------------------------------------------------------
// Read — expand flag selects the expanded form (#560)
// ---------------------------------------------------------------------------

func TestRegistryValueDSRead_ExpandTrue_SelectsExpanded(t *testing.T) {
	raw := `%SystemRoot%\tfacc`
	expanded := `C:\Windows\tfacc`
	fake := &fakeRegistryValueClientDS{
		readOut: &winclient.RegistryValueState{
			Hive:                "HKLM",
			Path:                "SOFTWARE\\MyApp",
			Name:                "Env",
			Kind:                winclient.RegistryValueKindExpandString,
			ValueString:         &raw,
			ExpandedValueString: &expanded,
		},
	}
	d := &windowsRegistryValueDataSource{client: fake}
	cfg := regValueDSConfigExpand("SOFTWARE\\MyApp", "Env", true)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	if !fake.lastExpand {
		t.Error("client Read must receive expand=true (#560)")
	}
	var state windowsRegistryValueDataSourceModel
	resp.State.Get(context.Background(), &state)
	if state.ValueString.ValueString() != expanded {
		t.Errorf("ValueString = %q, want expanded %q (DS preserves expanded semantics, #560)", state.ValueString.ValueString(), expanded)
	}
}

func TestRegistryValueDSRead_ExpandFalse_SelectsRaw(t *testing.T) {
	raw := `%SystemRoot%\tfacc`
	expanded := `C:\Windows\tfacc`
	fake := &fakeRegistryValueClientDS{
		readOut: &winclient.RegistryValueState{
			Hive:                "HKLM",
			Path:                "SOFTWARE\\MyApp",
			Name:                "Env",
			Kind:                winclient.RegistryValueKindExpandString,
			ValueString:         &raw,
			ExpandedValueString: &expanded,
		},
	}
	d := &windowsRegistryValueDataSource{client: fake}
	cfg := regValueDSConfigExpand("SOFTWARE\\MyApp", "Env", false)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	if fake.lastExpand {
		t.Error("client Read must receive expand=false")
	}
	var state windowsRegistryValueDataSourceModel
	resp.State.Get(context.Background(), &state)
	if state.ValueString.ValueString() != raw {
		t.Errorf("ValueString = %q, want raw %q when flag off", state.ValueString.ValueString(), raw)
	}
}

// #560 review nit: the expanded selection is kind-gated like the resource —
// a DWORD with the flag on and a preset ExpandedValueString (fake artefact)
// must still surface the raw decimal in value_string.
func TestRegistryValueDSRead_ExpandTrue_DWORDIgnoresExpanded(t *testing.T) {
	raw := "42"
	bogus := "expanded-must-be-ignored"
	fake := &fakeRegistryValueClientDS{
		readOut: &winclient.RegistryValueState{
			Hive:                "HKLM",
			Path:                "SOFTWARE\\MyApp",
			Name:                "Count",
			Kind:                winclient.RegistryValueKindDWord,
			ValueString:         &raw,
			ExpandedValueString: &bogus,
		},
	}
	d := &windowsRegistryValueDataSource{client: fake}
	cfg := regValueDSConfigExpand("SOFTWARE\\MyApp", "Count", true)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	var state windowsRegistryValueDataSourceModel
	resp.State.Get(context.Background(), &state)
	if state.Type.ValueString() != "REG_DWORD" {
		t.Errorf("Type = %q, want REG_DWORD", state.Type.ValueString())
	}
	if state.ValueString.ValueString() != "42" {
		t.Errorf("ValueString = %q, want raw decimal %q (expanded ignored for DWORD, #560)", state.ValueString.ValueString(), "42")
	}
}

// ---------------------------------------------------------------------------
// Read — bounded by timeouts.read (issue #197)
// ---------------------------------------------------------------------------

// TestRegistryValueDSRead_BoundedByTimeouts verifies the data source Read runs
// under a deadline derived from `timeouts.read` (issue #197):
// registryValueDSDefaultTimeout when the block is absent, the configured value
// when set.
func TestRegistryValueDSRead_BoundedByTimeouts(t *testing.T) {
	ctx := context.Background()
	val := "C:\\Windows"

	cases := []struct {
		name       string
		customRead string // empty = absent timeouts block (default)
		want       time.Duration
	}{
		{"default", "", registryValueDSDefaultTimeout},
		{"custom", "8s", 8 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeRegistryValueClientDS{
				readOut: &winclient.RegistryValueState{
					Hive:        "HKLM",
					Path:        "SOFTWARE\\MyApp",
					Name:        "InstallDir",
					Kind:        winclient.RegistryValueKindString,
					ValueString: &val,
				},
			}
			d := &windowsRegistryValueDataSource{client: fake}
			cfg := regValueDSConfig("SOFTWARE\\MyApp", "InstallDir")
			if tc.customRead != "" {
				cfg = dsConfigWithReadTimeout(t, cfg, tc.customRead)
			}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
			d.Read(ctx, datasource.ReadRequest{Config: cfg}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Read diags: %v", resp.Diagnostics)
			}
			if !fake.ok {
				t.Fatal("Read ran without a context deadline; timeouts.read is not bound (issue #197)")
			}
			if remaining := time.Until(fake.deadline); remaining <= 0 || remaining > tc.want {
				t.Errorf("Read deadline in %v, want (0, %v]", remaining, tc.want)
			}
		})
	}
}
