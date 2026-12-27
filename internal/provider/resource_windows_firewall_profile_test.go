// Package provider — unit tests for the windows_firewall_profile resource.
//
// These tests exercise the schema, validators, settings projection and
// CRUD handlers without SSH. A fakeFirewallProfileClient is injected into
// windowsFirewallProfileResource.fp.
//
// Edge cases covered (issue #223):
//
//	Metadata                 — returns "windows_firewall_profile"
//	Schema                   — name Required/ForceNew/OneOf, all others
//	                           Optional+Computed, restore_on_destroy default,
//	                           timeouts block
//	Name validator           — OneOf Domain/Private/Public at plan time
//	Log path validator       — absolute, UNC, %systemroot% (+case), reject
//	                           relative, null/unknown skip
//	Enabled validator        — false warns, true/null clean
//	Settings projection      — only configured attrs sent, empty-vs-null
//	                           alias set, unknown defers, alias dedup
//	Create (happy)           — snapshot captured when restore_on_destroy,
//	                           skipped otherwise; Apply only configured
//	Create (would_lock_out)  — diagnostic, nothing half-written
//	Read (happy)             — tri-state NotConfigured -> null, unmanaged
//	                           aliases stay null, restore/timeouts kept
//	Read (missing)           — error, never RemoveResource
//	Update (happy)           — forwards delta, keeps snapshot intent
//	Delete (default)         — no remote change
//	Delete (restore)         — re-applies snapshot; missing snapshot warns
//	ImportState (happy)      — snapshot captured, aliases start unmanaged
//	ImportState (invalid)    — diagnostic error
package provider

import (
	"context"
	"encoding/json"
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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// fakeFirewallProfileClient
// ---------------------------------------------------------------------------

type fakeFirewallProfileClient struct {
	readOut   *winclient.FirewallProfileState
	readErr   error
	readName  string
	readCalls int

	applyIn    winclient.FirewallProfileSettings
	applyName  string
	applyOut   *winclient.FirewallProfileState
	applyErr   error
	applyCalls int

	restoreIn     winclient.FirewallProfileState
	restoreUnsafe bool
	restoreOut    *winclient.FirewallProfileState
	restoreErr    error
}

func (f *fakeFirewallProfileClient) Read(_ context.Context, name string) (*winclient.FirewallProfileState, error) {
	f.readName = name
	f.readCalls++
	return f.readOut, f.readErr
}

func (f *fakeFirewallProfileClient) Apply(_ context.Context, name string, s winclient.FirewallProfileSettings) (*winclient.FirewallProfileState, error) {
	f.applyName = name
	f.applyCalls++
	f.applyIn = s
	return f.applyOut, f.applyErr
}

func (f *fakeFirewallProfileClient) Restore(_ context.Context, snap winclient.FirewallProfileState, unsafeSkip bool) (*winclient.FirewallProfileState, error) {
	f.restoreIn = snap
	f.restoreUnsafe = unsafeSkip
	return f.restoreOut, f.restoreErr
}

func (f *fakeFirewallProfileClient) SSHProfile(_ context.Context) (string, error) {
	panic("SSHProfile not used in resource unit tests")
}

func okFirewallProfileState(name string) *winclient.FirewallProfileState {
	return &winclient.FirewallProfileState{
		Name:                            name,
		Enabled:                         true,
		DefaultInboundAction:            "Allow",
		DefaultOutboundAction:           "Allow",
		AllowInboundRules:               "True",
		AllowLocalFirewallRules:         "NotConfigured",
		AllowLocalIPsecRules:            "NotConfigured",
		AllowUnicastResponseToMulticast: "NotConfigured",
		NotifyOnListen:                  false,
		LogFileName:                     `%systemroot%\system32\LogFiles\Firewall\pfirewall.log`,
		LogMaxSizeKilobytes:             4096,
		LogAllowed:                      "False",
		LogBlocked:                      "False",
		LogIgnored:                      "False",
		DisabledInterfaceAliases:        []string{},
	}
}

// ---------------------------------------------------------------------------
// tftypes helpers for the windows_firewall_profile schema
// ---------------------------------------------------------------------------

func fpSetType() tftypes.Set { return tftypes.Set{ElementType: tftypes.String} }

func fpObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                                  tftypes.String,
		"name":                                tftypes.String,
		"enabled":                             tftypes.Bool,
		"default_inbound_action":              tftypes.String,
		"default_outbound_action":             tftypes.String,
		"allow_inbound_rules":                 tftypes.Bool,
		"allow_local_firewall_rules":          tftypes.Bool,
		"allow_local_ipsec_rules":             tftypes.Bool,
		"allow_unicast_response_to_multicast": tftypes.Bool,
		"notify_on_listen":                    tftypes.Bool,
		"log_file_name":                       tftypes.String,
		"log_max_size_kilobytes":              tftypes.Number,
		"log_allowed":                         tftypes.Bool,
		"log_blocked":                         tftypes.Bool,
		"log_ignored":                         tftypes.Bool,
		"disabled_interface_aliases":          fpSetType(),
		"restore_on_destroy":                  tftypes.Bool,
		"restore_snapshot_captured":           tftypes.Bool,
		"unsafe_skip_management_check":        tftypes.Bool,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

func fpNullStr() tftypes.Value  { return tftypes.NewValue(tftypes.String, nil) }
func fpNullBool() tftypes.Value { return tftypes.NewValue(tftypes.Bool, nil) }
func fpNullNum() tftypes.Value  { return tftypes.NewValue(tftypes.Number, nil) }
func fpNullSet() tftypes.Value  { return tftypes.NewValue(fpSetType(), nil) }

func fpNullTimeouts() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

func fpObjBase() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"id":                                  tftypes.NewValue(tftypes.String, "Public"),
		"name":                                tftypes.NewValue(tftypes.String, "Public"),
		"enabled":                             fpNullBool(),
		"default_inbound_action":              fpNullStr(),
		"default_outbound_action":             fpNullStr(),
		"allow_inbound_rules":                 fpNullBool(),
		"allow_local_firewall_rules":          fpNullBool(),
		"allow_local_ipsec_rules":             fpNullBool(),
		"allow_unicast_response_to_multicast": fpNullBool(),
		"notify_on_listen":                    fpNullBool(),
		"log_file_name":                       fpNullStr(),
		"log_max_size_kilobytes":              fpNullNum(),
		"log_allowed":                         fpNullBool(),
		"log_blocked":                         fpNullBool(),
		"log_ignored":                         fpNullBool(),
		"disabled_interface_aliases":          fpNullSet(),
		"restore_on_destroy":                  tftypes.NewValue(tftypes.Bool, false),
		"restore_snapshot_captured":           tftypes.NewValue(tftypes.Bool, false),
		"unsafe_skip_management_check":        tftypes.NewValue(tftypes.Bool, false),
		"timeouts":                            fpNullTimeouts(),
	}
}

func fpObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := fpObjBase()
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(fpObjType(), base)
}

func fpState(t *testing.T, overrides map[string]tftypes.Value) tfsdk.State {
	t.Helper()
	s := windowsFirewallProfileSchemaDefinition(context.Background())
	return tfsdk.State{Raw: fpObj(overrides), Schema: s}
}

func fpPlan(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Plan {
	t.Helper()
	s := windowsFirewallProfileSchemaDefinition(context.Background())
	return tfsdk.Plan{Raw: fpObj(overrides), Schema: s}
}

func fpConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	s := windowsFirewallProfileSchemaDefinition(context.Background())
	return tfsdk.Config{Raw: fpObj(overrides), Schema: s}
}

func fpDiagSummaries(d diag.Diagnostics) []string {
	out := make([]string, 0, len(d))
	for _, x := range d {
		out = append(out, x.Summary()+": "+x.Detail())
	}
	return out
}

// allocPrivate allocates the framework private-state value on a response or
// request so handler tests can capture snapshots without the framework
// server. The *privatestate.ProviderData type lives in an internal framework
// package and cannot be named here; reflection allocates the zero value,
// which SetKey lazily initializes (mirroring EmptyProviderData). Method
// calls on the allocated value compile without naming the type.
func allocPrivate(t *testing.T, holder any) {
	t.Helper()
	v := reflect.ValueOf(holder).Elem().FieldByName("Private")
	if !v.IsValid() || v.Type().Kind() != reflect.Pointer || !v.CanSet() {
		t.Fatalf("holder %T has no settable Private pointer field", holder)
	}
	v.Set(reflect.New(v.Type().Elem()))
}

// ---------------------------------------------------------------------------
// Metadata / Schema
// ---------------------------------------------------------------------------

func TestWindowsFirewallProfileResource_Metadata(t *testing.T) {
	r := &windowsFirewallProfileResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_firewall_profile" {
		t.Errorf("TypeName = %q, want windows_firewall_profile", resp.TypeName)
	}
}

func TestWindowsFirewallProfileResource_Schema(t *testing.T) {
	s := windowsFirewallProfileSchemaDefinition(context.Background())
	for _, name := range []string{
		"id", "name", "enabled", "default_inbound_action", "default_outbound_action",
		"allow_inbound_rules", "allow_local_firewall_rules", "allow_local_ipsec_rules",
		"allow_unicast_response_to_multicast", "notify_on_listen",
		"log_file_name", "log_max_size_kilobytes", "log_allowed", "log_blocked", "log_ignored",
		"disabled_interface_aliases", "restore_on_destroy", "unsafe_skip_management_check", "timeouts",
	} {
		if _, ok := s.Attributes[name]; !ok {
			t.Errorf("schema missing attribute %q", name)
		}
	}
	// name is Required + ForceNew.
	nameAttr, ok := s.Attributes["name"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", nameAttr)
	}
	if !nameAttr.Required {
		t.Error("name must be Required")
	}
	if len(nameAttr.PlanModifiers) == 0 {
		t.Error("name must be ForceNew (RequiresReplace)")
	}
	// Every setting is Optional+Computed: only configured attrs are sent.
	for _, n := range []string{"enabled", "default_inbound_action", "default_outbound_action",
		"allow_inbound_rules", "allow_local_firewall_rules", "allow_local_ipsec_rules",
		"allow_unicast_response_to_multicast", "notify_on_listen",
		"log_file_name", "log_max_size_kilobytes", "log_allowed", "log_blocked", "log_ignored"} {
		a := s.Attributes[n]
		if !isOptionalComputedAttr(a) {
			t.Errorf("%s must be Optional+Computed (partial management)", n)
		}
	}
	setAttr, ok := s.Attributes["disabled_interface_aliases"].(schema.SetAttribute)
	if !ok {
		t.Fatalf("expected schema.SetAttribute, got %T", setAttr)
	}
	if !setAttr.Optional || !setAttr.Computed {
		t.Error("disabled_interface_aliases must be Optional+Computed")
	}
	restoreAttr, ok := s.Attributes["restore_on_destroy"].(schema.BoolAttribute)
	if !ok {
		t.Fatalf("expected schema.BoolAttribute, got %T", restoreAttr)
	}
	if !restoreAttr.Optional || !restoreAttr.Computed {
		t.Error("restore_on_destroy must be Optional+Computed (default false)")
	}
	idAttr, ok := s.Attributes["id"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", idAttr)
	}
	if !idAttr.Computed || idAttr.Optional || idAttr.Required {
		t.Error("id must be computed only")
	}
}

func isOptionalComputedAttr(a any) bool {
	type optionalChecker interface{ IsOptional() bool }
	type computedChecker interface{ IsComputed() bool }
	oc, ok1 := a.(optionalChecker)
	cc, ok2 := a.(computedChecker)
	return ok1 && ok2 && oc.IsOptional() && cc.IsComputed()
}

// TestFirewallProfileResource_SettingsUseStateForUnknown (issue #322):
// every Optional+Computed profile setting is observed from the host
// (Get-NetFirewallProfile, tri-states project to null) and must carry
// UseStateForUnknown so an unconfigured attribute keeps its prior state
// instead of planning an unknown value that fails with
// "inconsistent result after apply". The bespoke Read keeps the
// disabled_interface_aliases null-when-unmanaged projection; the plan
// modifier only affects unknown values, never null.
func TestFirewallProfileResource_SettingsUseStateForUnknown(t *testing.T) {
	s := windowsFirewallProfileSchemaDefinition(context.Background())
	for _, n := range []string{
		"enabled", "allow_inbound_rules", "allow_local_firewall_rules",
		"allow_local_ipsec_rules", "allow_unicast_response_to_multicast",
		"notify_on_listen", "log_allowed", "log_blocked", "log_ignored",
	} {
		a, ok := s.Attributes[n].(schema.BoolAttribute)
		if !ok {
			t.Fatalf("%s: expected schema.BoolAttribute, got %T", n, s.Attributes[n])
		}
		if len(a.PlanModifiers) != 1 || !reflect.DeepEqual(a.PlanModifiers[0], boolplanmodifier.UseStateForUnknown()) {
			t.Errorf("%s must carry exactly UseStateForUnknown, got %v", n, a.PlanModifiers)
		}
	}
	for _, n := range []string{
		"default_inbound_action", "default_outbound_action", "log_file_name",
	} {
		a, ok := s.Attributes[n].(schema.StringAttribute)
		if !ok {
			t.Fatalf("%s: expected schema.StringAttribute, got %T", n, s.Attributes[n])
		}
		if len(a.PlanModifiers) != 1 || !reflect.DeepEqual(a.PlanModifiers[0], stringplanmodifier.UseStateForUnknown()) {
			t.Errorf("%s must carry exactly UseStateForUnknown, got %v", n, a.PlanModifiers)
		}
	}
	intAttr, ok := s.Attributes["log_max_size_kilobytes"].(schema.Int64Attribute)
	if !ok {
		t.Fatalf("log_max_size_kilobytes: expected schema.Int64Attribute, got %T", s.Attributes["log_max_size_kilobytes"])
	}
	if len(intAttr.PlanModifiers) != 1 || !reflect.DeepEqual(intAttr.PlanModifiers[0], int64planmodifier.UseStateForUnknown()) {
		t.Errorf("log_max_size_kilobytes must carry exactly UseStateForUnknown, got %v", intAttr.PlanModifiers)
	}
	setAttr, ok := s.Attributes["disabled_interface_aliases"].(schema.SetAttribute)
	if !ok {
		t.Fatalf("disabled_interface_aliases: expected schema.SetAttribute, got %T", s.Attributes["disabled_interface_aliases"])
	}
	if len(setAttr.PlanModifiers) != 1 || !reflect.DeepEqual(setAttr.PlanModifiers[0], setplanmodifier.UseStateForUnknown()) {
		t.Errorf("disabled_interface_aliases must carry exactly UseStateForUnknown, got %v", setAttr.PlanModifiers)
	}
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

func TestFirewallProfileNameValidator(t *testing.T) {
	s := windowsFirewallProfileSchemaDefinition(context.Background())
	nameAttr, ok := s.Attributes["name"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", nameAttr)
	}
	if len(nameAttr.Validators) == 0 {
		t.Fatal("name must carry a OneOf validator")
	}
	for _, tc := range []struct {
		val     types.String
		wantErr bool
	}{
		{types.StringValue("Domain"), false},
		{types.StringValue("Private"), false},
		{types.StringValue("Public"), false},
		{types.StringValue("Any"), true},
		{types.StringValue("domain"), true},
		{types.StringNull(), false},
		{types.StringUnknown(), false},
	} {
		resp := &validator.StringResponse{}
		nameAttr.Validators[0].ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("name"), ConfigValue: tc.val,
		}, resp)
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("name %v: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
}

func TestFirewallProfileActionValidators(t *testing.T) {
	s := windowsFirewallProfileSchemaDefinition(context.Background())
	for _, n := range []string{"default_inbound_action", "default_outbound_action"} {
		a, ok := s.Attributes[n].(schema.StringAttribute)
		if !ok {
			t.Fatalf("expected schema.StringAttribute, got %T", a)
		}
		if len(a.Validators) == 0 {
			t.Fatalf("%s must carry a OneOf validator", n)
		}
		for _, tc := range []struct {
			val     types.String
			wantErr bool
		}{
			{types.StringValue("Allow"), false},
			{types.StringValue("Block"), false},
			{types.StringValue("NotConfigured"), true},
			{types.StringValue("allow"), true},
			{types.StringNull(), false},
		} {
			resp := &validator.StringResponse{}
			a.Validators[0].ValidateString(context.Background(), validator.StringRequest{
				Path: path.Root(n), ConfigValue: tc.val,
			}, resp)
			if resp.Diagnostics.HasError() != tc.wantErr {
				t.Errorf("%s %v: wantErr=%v, got %v", n, tc.val, tc.wantErr, resp.Diagnostics)
			}
		}
	}
}

func TestFirewallProfileLogSizeValidator(t *testing.T) {
	s := windowsFirewallProfileSchemaDefinition(context.Background())
	sizeAttr, ok := s.Attributes["log_max_size_kilobytes"].(schema.Int64Attribute)
	if !ok {
		t.Fatalf("expected schema.Int64Attribute, got %T", sizeAttr)
	}
	if len(sizeAttr.Validators) == 0 {
		t.Fatal("log_max_size_kilobytes must carry a range validator")
	}
	// Between(1,32767) is expressed through the framework int64 validator.
	ctx := context.Background()
	for _, tc := range []struct {
		val     types.Int64
		wantErr bool
	}{
		{types.Int64Value(1), false},
		{types.Int64Value(4096), false},
		{types.Int64Value(32767), false},
		{types.Int64Value(0), true},
		{types.Int64Value(-1), true},
		{types.Int64Value(32768), true},
		{types.Int64Null(), false},
		{types.Int64Unknown(), false},
	} {
		resp := &validator.Int64Response{}
		sizeAttr.Validators[0].ValidateInt64(ctx, validator.Int64Request{
			Path: path.Root("log_max_size_kilobytes"), ConfigValue: tc.val,
		}, resp)
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("log size %v: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
}

func TestFirewallProfileLogPathValidator(t *testing.T) {
	v := firewallProfileLogPathValidator{}
	valid := []string{
		`C:\Logs\pfirewall.log`,
		`\\server\share\pfirewall.log`,
		`%systemroot%\system32\LogFiles\Firewall\pfirewall.log`,
		`%SystemRoot%\system32\LogFiles\Firewall\pfirewall.log`,
		`%SYSTEMROOT%\a.log`,
	}
	for _, p := range valid {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("log_file_name"), ConfigValue: types.StringValue(p),
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("log path %q should pass, got %v", p, resp.Diagnostics)
		}
	}
	invalid := []string{
		`Logs\pfirewall.log`,
		`C:Logs\pfirewall.log`,
		`/var/log/fw.log`,
		`%windir%\a.log`,
		``,
		// F02: Set-NetFirewallProfile requires backslashes — any forward
		// slash is rejected at plan time, whatever the prefix.
		`D:/Logs/pfirewall.log`,
		`C:/Logs/pfirewall.log`,
		`C://Logs/pfirewall.log`,
		`C:\Logs/pfirewall.log`,
		`%systemroot%/system32/LogFiles/Firewall/pfirewall.log`,
		`%SYSTEMROOT%/a.log`,
		`\\server/share/pfirewall.log`,
	}
	for _, p := range invalid {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("log_file_name"), ConfigValue: types.StringValue(p),
		}, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("log path %q should be rejected", p)
		}
	}
	for _, cv := range []types.String{types.StringNull(), types.StringUnknown()} {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("log_file_name"), ConfigValue: cv,
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("null/unknown should skip validation, got %v", resp.Diagnostics)
		}
	}
}

func TestFirewallProfileEnabledValidator(t *testing.T) {
	r, ok := NewWindowsFirewallProfileResource().(*windowsFirewallProfileResource)
	if !ok {
		t.Fatalf("expected *windowsFirewallProfileResource, got %T", r)
	}
	var v firewallProfileEnabledValidator
	for _, cv := range r.ConfigValidators(context.Background()) {
		if ev, ok := cv.(firewallProfileEnabledValidator); ok {
			v = ev
		}
	}
	cases := []struct {
		name      string
		overrides map[string]tftypes.Value
		wantWarn  bool
	}{
		{"disabled warns", map[string]tftypes.Value{"enabled": tftypes.NewValue(tftypes.Bool, false)}, true},
		{"enabled clean", map[string]tftypes.Value{"enabled": tftypes.NewValue(tftypes.Bool, true)}, false},
		{"unset clean", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := &resource.ValidateConfigResponse{}
			v.ValidateResource(context.Background(), resource.ValidateConfigRequest{
				Config: fpConfig(t, tc.overrides),
			}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("validator must warn, never error: %v", resp.Diagnostics)
			}
			gotWarn := false
			for _, d := range resp.Diagnostics {
				if d.Severity() == diag.SeverityWarning {
					gotWarn = true
				}
			}
			if gotWarn != tc.wantWarn {
				t.Errorf("wantWarn=%v, diagnostics: %v", tc.wantWarn, fpDiagSummaries(resp.Diagnostics))
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Settings projection: only configured attrs sent
// ---------------------------------------------------------------------------

func TestModelToFirewallProfileSettings_OnlyConfigured(t *testing.T) {
	ctx := context.Background()
	var m windowsFirewallProfileModel
	if diags := fpPlan(t, nil).Get(ctx, &m); diags.HasError() {
		t.Fatalf("plan.Get: %v", diags)
	}
	s, diags := modelToFirewallProfileSettings(ctx, m)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(diags))
	}
	if s.FirewallProfileConfigured() {
		t.Errorf("all-null plan must produce no configured settings: %+v", s)
	}
	if s.DisabledInterfaceAliasesSet {
		t.Error("null alias set must stay unmanaged")
	}
}

func TestModelToFirewallProfileSettings_ConfiguredAndAliases(t *testing.T) {
	ctx := context.Background()
	empty, d := types.SetValue(types.StringType, []attr.Value{})
	if d.HasError() {
		t.Fatalf("SetValue: %v", d)
	}
	m := windowsFirewallProfileModel{
		Enabled:                         types.BoolValue(false),
		DisabledInterfaceAliases:        empty,
		LogMaxSizeKilobytes:             types.Int64Value(8192),
		DefaultInboundAction:            types.StringValue("Block"),
		AllowInboundRules:               types.BoolValue(false),
		LogFileName:                     types.StringNull(),
		AllowLocalFirewallRules:         types.BoolNull(),
		AllowLocalIPsecRules:            types.BoolNull(),
		AllowUnicastResponseToMulticast: types.BoolNull(),
		NotifyOnListen:                  types.BoolNull(),
		LogAllowed:                      types.BoolNull(),
		LogBlocked:                      types.BoolNull(),
		LogIgnored:                      types.BoolNull(),
		DefaultOutboundAction:           types.StringNull(),
	}
	s, diags := modelToFirewallProfileSettings(ctx, m)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(diags))
	}
	if s.Enabled == nil || *s.Enabled {
		t.Error("enabled=false must be forwarded (with plan warning, never dropped)")
	}
	if s.DefaultInboundAction == nil || *s.DefaultInboundAction != "Block" {
		t.Error("default_inbound_action must be forwarded")
	}
	if s.LogMaxSizeKilobytes == nil || *s.LogMaxSizeKilobytes != 8192 {
		t.Error("log_max_size_kilobytes must be forwarded")
	}
	if !s.DisabledInterfaceAliasesSet || s.DisabledInterfaceAliases == nil || len(s.DisabledInterfaceAliases) != 0 {
		t.Errorf("configured empty alias set must be authoritative-empty, got %+v", s.DisabledInterfaceAliases)
	}
	if s.LogFileName != nil || s.NotifyOnListen != nil {
		t.Error("null attributes must stay nil (never sent)")
	}
}

func TestModelToFirewallProfileSettings_UnknownSkipped(t *testing.T) {
	ctx := context.Background()
	m := windowsFirewallProfileModel{
		Enabled:                         types.BoolUnknown(),
		DisabledInterfaceAliases:        types.SetNull(types.StringType),
		AllowInboundRules:               types.BoolNull(),
		AllowLocalFirewallRules:         types.BoolNull(),
		AllowLocalIPsecRules:            types.BoolNull(),
		AllowUnicastResponseToMulticast: types.BoolNull(),
		NotifyOnListen:                  types.BoolNull(),
		LogAllowed:                      types.BoolNull(),
		LogBlocked:                      types.BoolValue(true),
		LogIgnored:                      types.BoolNull(),
		DefaultInboundAction:            types.StringNull(),
		DefaultOutboundAction:           types.StringNull(),
		LogFileName:                     types.StringNull(),
		LogMaxSizeKilobytes:             types.Int64Unknown(),
	}
	// On create, Terraform plans unknown for every unset Optional+Computed
	// setting: unknowns must be skipped (never sent), not abort the run.
	// Otherwise a partial config like the lab pack's (or the acc test's)
	// could never converge.
	s, diags := modelToFirewallProfileSettings(ctx, m)
	if diags.HasError() {
		t.Fatalf("unknown attributes must be skipped, got diags: %v", diags)
	}
	if s.Enabled != nil {
		t.Error("unknown Enabled must stay nil (never sent)")
	}
	if s.LogMaxSizeKilobytes != nil {
		t.Error("unknown LogMaxSizeKilobytes must stay nil (never sent)")
	}
	if s.LogBlocked == nil || !*s.LogBlocked {
		t.Error("configured LogBlocked must be forwarded")
	}
	// Unknown alias set is skipped too.
	m2 := m
	m2.Enabled = types.BoolNull()
	m2.DisabledInterfaceAliases = types.SetUnknown(types.StringType)
	s2, diags := modelToFirewallProfileSettings(ctx, m2)
	if diags.HasError() {
		t.Fatalf("unknown alias set must be skipped, got diags: %v", diags)
	}
	if s2.DisabledInterfaceAliasesSet {
		t.Error("unknown alias set must not be marked authoritative")
	}
}

func TestDedupeFirewallAliases(t *testing.T) {
	got := dedupeFirewallAliases([]string{"Ethernet 2", "ETHERNET 2", "Wi-Fi", "Ethernet 2"})
	if len(got) != 2 || got[0] != "Ethernet 2" || got[1] != "Wi-Fi" {
		t.Errorf("dedupe = %v, want [Ethernet 2 Wi-Fi] (first spelling wins)", got)
	}
	if got := dedupeFirewallAliases(nil); len(got) != 0 {
		t.Errorf("dedupe(nil) = %v, want empty", got)
	}
	// Whitespace variants collapse to the trimmed first-wins spelling.
	got = dedupeFirewallAliases([]string{"  Ethernet 2  ", "ethernet 2", " Wi-Fi "})
	if len(got) != 2 || got[0] != "Ethernet 2" || got[1] != "Wi-Fi" {
		t.Errorf("dedupe whitespace = %q, want trimmed [Ethernet 2 Wi-Fi]", got)
	}
}

// ---------------------------------------------------------------------------
// State projection: tri-states, aliases, id
// ---------------------------------------------------------------------------

func TestFirewallProfileStateToModel_TriStates(t *testing.T) {
	ctx := context.Background()
	m, diags := firewallProfileStateToModel(ctx, types.SetNull(types.StringType), okFirewallProfileState("Public"))
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(diags))
	}
	if m.ID.ValueString() != "Public" || m.Name.ValueString() != "Public" {
		t.Errorf("id/name = %q/%q, want Public/Public", m.ID.ValueString(), m.Name.ValueString())
	}
	// Host NotConfigured tri-states (lab evidence) surface as null, never exposed.
	for _, b := range []types.Bool{m.AllowLocalFirewallRules, m.AllowLocalIPsecRules,
		m.AllowUnicastResponseToMulticast, m.LogIgnored} {
		_ = b
	}
	if !m.AllowLocalFirewallRules.IsNull() || !m.AllowLocalIPsecRules.IsNull() ||
		!m.AllowUnicastResponseToMulticast.IsNull() {
		t.Error("NotConfigured inbound/local rules must project to null")
	}
	if m.AllowInboundRules.ValueBool() != true {
		t.Error("AllowInboundRules True must project to true")
	}
	// GPO-managed NotConfigured actions (lab: observed on ActiveStore) are
	// observed as unset (null), consistent with the bool tri-states and the
	// schema OneOf Allow/Block.
	stNotConfigured := okFirewallProfileState("Public")
	stNotConfigured.DefaultInboundAction = "NotConfigured"
	stNotConfigured.DefaultOutboundAction = "NotConfigured"
	mNC, diags := firewallProfileStateToModel(ctx, types.SetNull(types.StringType), stNotConfigured)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(diags))
	}
	if !mNC.DefaultInboundAction.IsNull() || !mNC.DefaultOutboundAction.IsNull() {
		t.Errorf("NotConfigured actions must project to null, got %v/%v",
			mNC.DefaultInboundAction, mNC.DefaultOutboundAction)
	}
	if m.LogAllowed.ValueBool() != false {
		t.Error("LogAllowed False must project to false")
	}
	if !m.DisabledInterfaceAliases.IsNull() {
		t.Error("null declared aliases must stay null (unmanaged, never diffed)")
	}

	// Declared aliases reconcile verbatim.
	declared, d := types.SetValue(types.StringType, []attr.Value{types.StringValue("Ethernet 2")})
	if d.HasError() {
		t.Fatalf("SetValue: %v", d)
	}
	st := okFirewallProfileState("Public")
	st.DisabledInterfaceAliases = []string{"Ethernet 2", "Wi-Fi"}
	m2, diags := firewallProfileStateToModel(ctx, declared, st)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(diags))
	}
	var got []string
	if d := m2.DisabledInterfaceAliases.ElementsAs(ctx, &got, false); d.HasError() {
		t.Fatalf("ElementsAs: %v", d)
	}
	if len(got) != 2 {
		t.Errorf("declared aliases must reconcile observed drift, got %v", got)
	}
}

// ---------------------------------------------------------------------------
// F01: canonical alias equivalence projects the declared value verbatim
// (state-side projection only — no plan-side normalization; the plan always
// stays == config). The send path dedupes case/whitespace-only duplicates
// (dedupeFirewallAliases), so when the observed list is canonically
// equivalent to the declared value the declared spelling is kept: every
// planned element then correlates with the state and Terraform core no
// longer reports "inconsistent result after apply". Genuine drift (different
// canonical keys) still surfaces the observed list verbatim.
// ---------------------------------------------------------------------------

func TestFirewallAliasKeysEqual(t *testing.T) {
	for _, tc := range []struct {
		name     string
		declared []string
		observed []string
		want     bool
	}{
		{"exact", []string{"TEST"}, []string{"TEST"}, true},
		{"cycle2 variant", []string{"TEST", "test", " TEST "}, []string{"TEST"}, true},
		{"cycle5 variant", []string{"TEST ", "TeSt", " test"}, []string{"TEST"}, true},
		{"empty both", []string{}, []string{}, true},
		{"nil both", nil, nil, true},
		{"added alias", []string{"Ethernet0"}, []string{"Ethernet0", "Wi-Fi"}, false},
		{"removed alias", []string{"Ethernet0", "Wi-Fi"}, []string{"Ethernet0"}, false},
		{"cleared list", []string{"TEST"}, []string{}, false},
		{"other interface", []string{"TEST"}, []string{"OTHER"}, false},
		{"different case count", []string{"A", "B"}, []string{"A"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := firewallAliasKeysEqual(tc.declared, tc.observed); got != tc.want {
				t.Errorf("firewallAliasKeysEqual(%q, %q) = %v, want %v", tc.declared, tc.observed, got, tc.want)
			}
		})
	}
}

func TestFirewallProfileStateToModel_CanonicalAliasEquivalence(t *testing.T) {
	ctx := context.Background()
	// Cycle-2 and cycle-5 repro variants: duplicates differing only by
	// case/whitespace. The send path collapses them to ["TEST"], so the
	// observed list is canonically equivalent and the state must keep the
	// declared spelling verbatim — every planned element correlates.
	for _, tc := range []struct {
		name     string
		declared []string
	}{
		{"cycle2", []string{"TEST", "test", " TEST "}},
		{"cycle5", []string{"TEST ", "TeSt", " test"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			declared, d := types.SetValueFrom(ctx, types.StringType, tc.declared)
			if d.HasError() {
				t.Fatalf("SetValueFrom: %v", d)
			}
			// A Terraform set collapses exact duplicates (as the framework
			// does for the real plan), so the cycle-5 vector uses distinct
			// spellings only — still a different Upper(TrimSpace) variant
			// from cycle 2 (trailing vs leading spaces, different order).
			st := okFirewallProfileState("Public")
			st.DisabledInterfaceAliases = []string{"TEST"}
			m, diags := firewallProfileStateToModel(ctx, declared, st)
			if diags.HasError() {
				t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(diags))
			}
			if !m.DisabledInterfaceAliases.Equal(declared) {
				t.Errorf("canonically equivalent aliases must project declared verbatim, got %v want %v",
					m.DisabledInterfaceAliases, declared)
			}
		})
	}
}

func TestFirewallProfileStateToModel_AliasDriftSurfaces(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		declared []string
		observed []string
	}{
		{"added alias", []string{"Ethernet0"}, []string{"Ethernet0", "Wi-Fi"}},
		{"removed alias", []string{"Ethernet0", "Wi-Fi"}, []string{"Ethernet0"}},
		{"cleared list", []string{"TEST"}, []string{}},
		{"other interface", []string{"TEST"}, []string{"OTHER"}},
		{"unmanaged-takeover", []string{}, []string{"Wi-Fi"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			declared, d := types.SetValueFrom(ctx, types.StringType, tc.declared)
			if d.HasError() {
				t.Fatalf("SetValueFrom declared: %v", d)
			}
			st := okFirewallProfileState("Public")
			st.DisabledInterfaceAliases = tc.observed
			m, diags := firewallProfileStateToModel(ctx, declared, st)
			if diags.HasError() {
				t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(diags))
			}
			want, d := types.SetValueFrom(ctx, types.StringType, tc.observed)
			if d.HasError() {
				t.Fatalf("SetValueFrom observed: %v", d)
			}
			if !m.DisabledInterfaceAliases.Equal(want) {
				t.Errorf("genuine drift must surface observed verbatim, got %v want %v",
					m.DisabledInterfaceAliases, want)
			}
		})
	}
}

func TestFirewallProfileStateToModel_AliasNullUnknownPassthrough(t *testing.T) {
	ctx := context.Background()
	st := okFirewallProfileState("Public")
	st.DisabledInterfaceAliases = []string{"TEST"}
	for _, tc := range []struct {
		name     string
		declared types.Set
	}{
		{"null stays null", types.SetNull(types.StringType)},
		{"unknown stays null", types.SetUnknown(types.StringType)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, diags := firewallProfileStateToModel(ctx, tc.declared, st)
			if diags.HasError() {
				t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(diags))
			}
			if !m.DisabledInterfaceAliases.IsNull() {
				t.Errorf("unmanaged (null/unknown) aliases must stay null, got %v", m.DisabledInterfaceAliases)
			}
		})
	}
}

// TestFirewallProfileAliases_EndToEnd_PlanToState replays the F01 apply path
// without SSH: plan variants -> send-path dedup -> observed state -> state
// projection. The projected state must equal the plan so the apply is
// consistent and the next plan is empty.
func TestFirewallProfileAliases_EndToEnd_PlanToState(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		plan []string
	}{
		{"cycle2", []string{"TEST", "test", " TEST "}},
		{"cycle5", []string{"TEST ", "TeSt", " test"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			declared, d := types.SetValueFrom(ctx, types.StringType, tc.plan)
			if d.HasError() {
				t.Fatalf("SetValueFrom: %v", d)
			}
			m := windowsFirewallProfileModel{DisabledInterfaceAliases: declared}
			settings, diags := modelToFirewallProfileSettings(ctx, m)
			if diags.HasError() {
				t.Fatalf("settings: %v", fpDiagSummaries(diags))
			}
			if !settings.DisabledInterfaceAliasesSet {
				t.Fatal("alias set must be marked authoritative")
			}
			if len(settings.DisabledInterfaceAliases) != 1 || settings.DisabledInterfaceAliases[0] != "TEST" {
				t.Fatalf("send path must dedupe to [TEST], got %q", settings.DisabledInterfaceAliases)
			}
			// The host now reports exactly what was sent.
			st := okFirewallProfileState("Public")
			st.DisabledInterfaceAliases = settings.DisabledInterfaceAliases
			projected, diags := firewallProfileStateToModel(ctx, declared, st)
			if diags.HasError() {
				t.Fatalf("projection: %v", fpDiagSummaries(diags))
			}
			if !projected.DisabledInterfaceAliases.Equal(declared) {
				t.Errorf("projected state %v must equal plan %v (no inconsistent result, empty next plan)",
					projected.DisabledInterfaceAliases, declared)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestWindowsFirewallProfileResource_Create_HappyPath(t *testing.T) {
	fc := &fakeFirewallProfileClient{
		readOut:  okFirewallProfileState("Public"),
		applyOut: okFirewallProfileState("Public"),
	}
	r := &windowsFirewallProfileResource{fp: fc}

	req := resource.CreateRequest{Plan: fpPlan(t, nil)}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(context.Background())}}
	r.Create(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.applyName != "Public" {
		t.Errorf("apply name = %q, want Public", fc.applyName)
	}
	if fc.applyIn.FirewallProfileConfigured() {
		t.Errorf("all-null plan must Apply no settings, got %+v", fc.applyIn)
	}
	var model windowsFirewallProfileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.ID.ValueString() != "Public" {
		t.Errorf("id = %q, want Public", model.ID.ValueString())
	}
}

func TestWindowsFirewallProfileResource_Create_SnapshotOnlyWhenRestore(t *testing.T) {
	// restore_on_destroy = true: pre-existing values are captured.
	fc := &fakeFirewallProfileClient{
		readOut:  okFirewallProfileState("Public"),
		applyOut: okFirewallProfileState("Public"),
	}
	r := &windowsFirewallProfileResource{fp: fc}
	req := resource.CreateRequest{Plan: fpPlan(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(context.Background())}}
	allocPrivate(t, resp)
	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.readName != "Public" {
		t.Errorf("expected a pre-existing Read for the snapshot, got readName=%q", fc.readName)
	}
	raw, diags := resp.Private.GetKey(context.Background(), firewallProfilePrivateKey)
	if diags.HasError() {
		t.Fatalf("GetKey: %v", diags)
	}
	if len(raw) == 0 {
		t.Fatal("expected a snapshot in private state")
	}
	var snap winclient.FirewallProfileState
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("snapshot is not valid JSON: %v", err)
	}
	if snap.Name != "Public" || snap.LogMaxSizeKilobytes != 4096 {
		t.Errorf("snapshot content wrong: %+v", snap)
	}

	// Default (false): no pre-read, no snapshot.
	fc2 := &fakeFirewallProfileClient{applyOut: okFirewallProfileState("Public")}
	r2 := &windowsFirewallProfileResource{fp: fc2}
	resp2 := &resource.CreateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(context.Background())}}
	r2.Create(context.Background(), resource.CreateRequest{Plan: fpPlan(t, nil)}, resp2)
	if resp2.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(resp2.Diagnostics))
	}
	if fc2.readName != "" {
		t.Errorf("restore disabled: no pre-read expected, got %q", fc2.readName)
	}
	if raw, _ := resp2.Private.GetKey(context.Background(), firewallProfilePrivateKey); len(raw) != 0 {
		t.Error("restore disabled: no snapshot expected in private state")
	}
}

func TestWindowsFirewallProfileResource_Create_WouldLockOut(t *testing.T) {
	fc := &fakeFirewallProfileClient{
		readOut: okFirewallProfileState("Public"),
		applyErr: winclient.NewFirewallProfileError(
			winclient.FirewallProfileErrorWouldLockOut,
			"Refusing to tighten firewall profile Public: no enabled inbound Allow TCP rule for port 22 covers that profile. Add one with windows_firewall_rule first, then re-apply. Nothing was applied.",
			nil, nil),
	}
	r := &windowsFirewallProfileResource{fp: fc}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(context.Background())}}
	r.Create(context.Background(), resource.CreateRequest{Plan: fpPlan(t, map[string]tftypes.Value{
		"default_inbound_action": tftypes.NewValue(tftypes.String, "Block"),
		"allow_inbound_rules":    tftypes.NewValue(tftypes.Bool, false),
	})}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected a would_lock_out diagnostic")
	}
	joined := strings.Join(fpDiagSummaries(resp.Diagnostics), "\n")
	if !strings.Contains(joined, "would_lock_out") || !strings.Contains(joined, "windows_firewall_rule") {
		t.Errorf("lockout diagnostic must name the kind and point at windows_firewall_rule, got:\n%s", joined)
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestWindowsFirewallProfileResource_Read_HappyPath(t *testing.T) {
	fc := &fakeFirewallProfileClient{readOut: okFirewallProfileState("Public")}
	r := &windowsFirewallProfileResource{fp: fc}

	req := resource.ReadRequest{State: fpState(t, nil)}
	resp := &resource.ReadResponse{State: fpState(t, nil)}
	r.Read(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(resp.Diagnostics))
	}
	var model windowsFirewallProfileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.ID.ValueString() != "Public" || !model.Enabled.ValueBool() {
		t.Errorf("unexpected state: id=%q enabled=%v", model.ID.ValueString(), model.Enabled.ValueBool())
	}
}

func TestWindowsFirewallProfileResource_Read_MissingIsError(t *testing.T) {
	fc := &fakeFirewallProfileClient{readOut: nil}
	r := &windowsFirewallProfileResource{fp: fc}

	req := resource.ReadRequest{State: fpState(t, nil)}
	resp := &resource.ReadResponse{State: fpState(t, nil)}
	r.Read(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("a missing profile must error, never silently drop from state")
	}
	if !resp.State.Raw.IsNull() {
		// State untouched: profiles always exist, so absence is a host defect.
		t.Log("state preserved alongside the error diagnostic")
	}
}

// ---------------------------------------------------------------------------
// Update / Delete
// ---------------------------------------------------------------------------

func TestWindowsFirewallProfileResource_Update_HappyPath(t *testing.T) {
	st := okFirewallProfileState("Public")
	st.DefaultInboundAction = "Block"
	fc := &fakeFirewallProfileClient{applyOut: st}
	r := &windowsFirewallProfileResource{fp: fc}

	req := resource.UpdateRequest{
		Plan:  fpPlan(t, map[string]tftypes.Value{"default_inbound_action": tftypes.NewValue(tftypes.String, "Block")}),
		State: fpState(t, nil),
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(context.Background())}}
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.applyIn.DefaultInboundAction == nil || *fc.applyIn.DefaultInboundAction != "Block" {
		t.Errorf("update must forward the delta, got %+v", fc.applyIn)
	}
	var model windowsFirewallProfileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.DefaultInboundAction.ValueString() != "Block" {
		t.Errorf("state action = %q, want Block", model.DefaultInboundAction.ValueString())
	}
}

func TestWindowsFirewallProfileResource_Update_CapturesSnapshotWhenRestoreEnabledWithoutOne(t *testing.T) {
	// restore_on_destroy flipped false -> true on Update: no snapshot was
	// captured at Create, so the live pre-update state must be captured
	// before Apply (otherwise a later destroy would have nothing to restore).
	pre := okFirewallProfileState("Public")
	pre.DefaultOutboundAction = "Block"
	pre.LogMaxSizeKilobytes = 8192
	fc := &fakeFirewallProfileClient{readOut: pre, applyOut: okFirewallProfileState("Public")}
	r := &windowsFirewallProfileResource{fp: fc}

	req := resource.UpdateRequest{
		Plan: fpPlan(t, map[string]tftypes.Value{
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: fpState(t, nil),
	}
	allocPrivate(t, &req)
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(context.Background())}}
	allocPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.readCalls != 1 {
		t.Errorf("snapshot capture must read the live pre-update state once, reads=%d", fc.readCalls)
	}
	if fc.applyCalls != 1 {
		t.Fatalf("Apply calls = %d, want 1", fc.applyCalls)
	}
	snap, ok := getFirewallProfileSnapshot(context.Background(), resp.Private.GetKey)
	if !ok || snap == nil {
		t.Fatal("expected a captured snapshot in private state")
	}
	if snap.DefaultOutboundAction != "Block" || snap.LogMaxSizeKilobytes != 8192 {
		t.Errorf("captured snapshot = %+v, want the pre-update live state (Block/8192)", snap)
	}
}

func TestWindowsFirewallProfileResource_Update_NeverOverwritesExistingSnapshot(t *testing.T) {
	// A snapshot captured at Create must survive Update verbatim: Update
	// must not re-read/replace it with the pre-update state.
	existing := okFirewallProfileState("Public")
	existing.Enabled = false
	existing.LogMaxSizeKilobytes = 8192
	fc := &fakeFirewallProfileClient{readOut: okFirewallProfileState("Public"), applyOut: okFirewallProfileState("Public")}
	r := &windowsFirewallProfileResource{fp: fc}

	req := resource.UpdateRequest{
		Plan: fpPlan(t, map[string]tftypes.Value{
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: fpState(t, nil),
	}
	allocPrivate(t, &req)
	snapRaw, _ := json.Marshal(existing)
	if diags := req.Private.SetKey(context.Background(), firewallProfilePrivateKey, snapRaw); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(context.Background())}}
	allocPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.readCalls != 0 {
		t.Errorf("existing snapshot must not trigger a pre-update read, reads=%d", fc.readCalls)
	}
	if fc.applyCalls != 1 {
		t.Errorf("Apply calls = %d, want 1", fc.applyCalls)
	}
	snap, ok := getFirewallProfileSnapshot(context.Background(), resp.Private.GetKey)
	if !ok || snap == nil {
		t.Fatal("expected the existing snapshot carried forward")
	}
	if snap.Enabled || snap.LogMaxSizeKilobytes != 8192 {
		t.Errorf("snapshot after Update = %+v, want the original Create-time snapshot verbatim", snap)
	}
}

func TestWindowsFirewallProfileResource_Update_SnapshotCaptureFailureAbortsBeforeApply(t *testing.T) {
	fc := &fakeFirewallProfileClient{
		readErr:  winclient.NewFirewallProfileError(winclient.FirewallProfileErrorAccessDenied, "denied", nil, nil),
		applyOut: okFirewallProfileState("Public"),
	}
	r := &windowsFirewallProfileResource{fp: fc}

	req := resource.UpdateRequest{
		Plan: fpPlan(t, map[string]tftypes.Value{
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: fpState(t, nil),
	}
	allocPrivate(t, &req)
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(context.Background())}}
	allocPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("snapshot capture read failure must error")
	}
	if fc.applyCalls != 0 {
		t.Error("host must not be changed when the restore snapshot cannot be captured")
	}
}

func TestWindowsFirewallProfileResource_Update_NilPreStateAbortsBeforeApply(t *testing.T) {
	// A nil pre-update read (profile gone) must abort like Create does.
	fc := &fakeFirewallProfileClient{applyOut: okFirewallProfileState("Public")}
	r := &windowsFirewallProfileResource{fp: fc}

	req := resource.UpdateRequest{
		Plan: fpPlan(t, map[string]tftypes.Value{
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: fpState(t, nil),
	}
	allocPrivate(t, &req)
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(context.Background())}}
	allocPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("nil pre-update state must error")
	}
	if fc.applyCalls != 0 {
		t.Error("host must not be changed when the restore snapshot cannot be captured")
	}
}

func TestWindowsFirewallProfileResource_Update_RestoreDisabledDropsSnapshot(t *testing.T) {
	// restore_on_destroy flipped true -> false: the snapshot captured
	// earlier is not carried forward and no pre-update read happens, so
	// a later destroy is a plain state removal.
	fc := &fakeFirewallProfileClient{readOut: okFirewallProfileState("Public"), applyOut: okFirewallProfileState("Public")}
	r := &windowsFirewallProfileResource{fp: fc}

	req := resource.UpdateRequest{
		Plan:  fpPlan(t, nil), // restore_on_destroy defaults to false
		State: fpState(t, nil),
	}
	allocPrivate(t, &req)
	snapRaw, _ := json.Marshal(okFirewallProfileState("Public"))
	if diags := req.Private.SetKey(context.Background(), firewallProfilePrivateKey, snapRaw); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(context.Background())}}
	allocPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.readCalls != 0 || fc.applyCalls != 1 {
		t.Errorf("restore disabled: reads=%d applies=%d, want 0/1", fc.readCalls, fc.applyCalls)
	}
	if raw, _ := resp.Private.GetKey(context.Background(), firewallProfilePrivateKey); len(raw) != 0 {
		t.Error("restore_on_destroy=false must drop the snapshot from private state")
	}
}

func TestWindowsFirewallProfileResource_Delete_DefaultNoRemoteChange(t *testing.T) {
	fc := &fakeFirewallProfileClient{restoreOut: okFirewallProfileState("Public")}
	r := &windowsFirewallProfileResource{fp: fc}

	req := resource.DeleteRequest{State: fpState(t, nil)}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.restoreIn.Name != "" {
		t.Errorf("default delete must make no remote change, got restore of %+v", fc.restoreIn)
	}
}

func TestWindowsFirewallProfileResource_Delete_Restore(t *testing.T) {
	fc := &fakeFirewallProfileClient{restoreOut: okFirewallProfileState("Public")}
	r := &windowsFirewallProfileResource{fp: fc}

	want := okFirewallProfileState("Public")
	want.Enabled = false // snapshot differs from live state: restore must win
	want.LogMaxSizeKilobytes = 8192
	snap, _ := json.Marshal(want)

	state := fpState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.DeleteRequest{State: state}
	allocPrivate(t, &req)
	if diags := req.Private.SetKey(context.Background(), firewallProfilePrivateKey, snap); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.restoreIn.Name != "Public" || fc.restoreIn.Enabled != false || fc.restoreIn.LogMaxSizeKilobytes != 8192 {
		t.Errorf("restore must re-apply the captured snapshot verbatim, got %+v", fc.restoreIn)
	}
}

func TestFirewallProfileSchema_UnsafeSkipDefaults(t *testing.T) {
	a, ok := windowsFirewallProfileSchemaDefinition(context.Background()).Attributes["unsafe_skip_management_check"].(schema.BoolAttribute)
	if !ok {
		t.Fatalf("unsafe_skip_management_check must be a schema.BoolAttribute")
	}
	if !a.Optional || !a.Computed || a.Default == nil {
		t.Error("unsafe_skip_management_check must be Optional+Computed with a default")
	}
}

func TestWindowsFirewallProfileResource_Create_UnsafeSkipThreaded(t *testing.T) {
	fc := &fakeFirewallProfileClient{applyOut: okFirewallProfileState("Public")}
	r := &windowsFirewallProfileResource{fp: fc}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(context.Background())}}
	r.Create(context.Background(), resource.CreateRequest{Plan: fpPlan(t, map[string]tftypes.Value{
		"unsafe_skip_management_check": tftypes.NewValue(tftypes.Bool, true),
	})}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if !fc.applyIn.UnsafeSkipManagementCheck {
		t.Error("plan unsafe_skip_management_check must flow to the client Apply settings")
	}
	var model windowsFirewallProfileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if !model.UnsafeSkipManagementCheck.ValueBool() {
		t.Error("unsafe_skip_management_check must be preserved in state")
	}
}

func TestWindowsFirewallProfileResource_Update_UnsafeSkipThreaded(t *testing.T) {
	fc := &fakeFirewallProfileClient{applyOut: okFirewallProfileState("Public")}
	r := &windowsFirewallProfileResource{fp: fc}
	overrides := map[string]tftypes.Value{
		"unsafe_skip_management_check": tftypes.NewValue(tftypes.Bool, true),
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(context.Background())}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan:  fpPlan(t, overrides),
		State: fpState(t, nil),
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if !fc.applyIn.UnsafeSkipManagementCheck {
		t.Error("plan unsafe_skip_management_check must flow to the client Apply settings on update")
	}
	var model windowsFirewallProfileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if !model.UnsafeSkipManagementCheck.ValueBool() {
		t.Error("unsafe_skip_management_check must be preserved in state on update")
	}
}

func TestWindowsFirewallProfileResource_Delete_UnsafeSkipThreaded(t *testing.T) {
	fc := &fakeFirewallProfileClient{restoreOut: okFirewallProfileState("Public")}
	r := &windowsFirewallProfileResource{fp: fc}
	snap, _ := json.Marshal(okFirewallProfileState("Public"))
	state := fpState(t, map[string]tftypes.Value{
		"restore_on_destroy":           tftypes.NewValue(tftypes.Bool, true),
		"unsafe_skip_management_check": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.DeleteRequest{State: state}
	allocPrivate(t, &req)
	if diags := req.Private.SetKey(context.Background(), firewallProfilePrivateKey, snap); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if !fc.restoreUnsafe {
		t.Error("state unsafe_skip_management_check must flow to the client Restore call")
	}
}

func TestWindowsFirewallProfileResource_Delete_RestoreRefusalErrors(t *testing.T) {
	// A restore the guard refuses (would_lock_out) surfaces as an error
	// diagnostic: Delete fails and the resource stays in state so the
	// strike can be inspected/reconciled instead of silently dropping.
	fc := &fakeFirewallProfileClient{
		restoreOut: okFirewallProfileState("Public"),
		restoreErr: winclient.NewFirewallProfileError(
			winclient.FirewallProfileErrorWouldLockOut,
			"Refusing to tighten firewall profile Public: no enabled inbound Allow TCP rule for port 22 covers that profile. Nothing was applied.",
			nil, nil),
	}
	r := &windowsFirewallProfileResource{fp: fc}
	snap, _ := json.Marshal(okFirewallProfileState("Public"))
	state := fpState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.DeleteRequest{State: state}
	allocPrivate(t, &req)
	if diags := req.Private.SetKey(context.Background(), firewallProfilePrivateKey, snap); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("a refused restore must error the delete (state retained), not silently succeed")
	}
	joined := strings.Join(fpDiagSummaries(resp.Diagnostics), "\n")
	if !strings.Contains(joined, "would_lock_out") {
		t.Errorf("restore refusal diagnostic must name would_lock_out, got:\n%s", joined)
	}
	if fc.restoreUnsafe {
		t.Error("restore without the opt-out must reach the client as skip=false")
	}
}

func TestWindowsFirewallProfileResource_Delete_RestoreMissingSnapshotWarns(t *testing.T) {
	fc := &fakeFirewallProfileClient{restoreOut: okFirewallProfileState("Public")}
	r := &windowsFirewallProfileResource{fp: fc}

	state := fpState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	// No snapshot seeded on this DeleteRequest (Private is nil, which
	// GetKey tolerates as "no snapshot"): warn, don't error or restore.
	req := resource.DeleteRequest{State: state}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("missing snapshot must warn, not error: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.restoreIn.Name != "" {
		t.Errorf("without a snapshot nothing may be re-applied, got %+v", fc.restoreIn)
	}
	foundWarn := false
	for _, d := range resp.Diagnostics {
		if d.Severity() == diag.SeverityWarning {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Error("missing snapshot with restore_on_destroy must warn")
	}
}

func TestWindowsFirewallProfileResource_Delete_CorruptSnapshotWarns(t *testing.T) {
	fc := &fakeFirewallProfileClient{restoreOut: okFirewallProfileState("Public")}
	r := &windowsFirewallProfileResource{fp: fc}

	state := fpState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.DeleteRequest{State: state}
	allocPrivate(t, &req)
	// Unreadable snapshot: valid JSON that cannot unmarshal into
	// FirewallProfileState reports !ok via getFirewallProfileSnapshot —
	// Delete must warn (same as the missing-snapshot path) and leave the
	// host untouched. (A bare "{corrupt" cannot be seeded here: the
	// framework's Private.SetKey validates JSON and rejects it with
	// diagnostics before Delete ever runs.)
	if diags := req.Private.SetKey(context.Background(), firewallProfilePrivateKey, []byte(`"corrupt"`)); diags.HasError() {
		t.Fatalf("seed corrupt snapshot: %v", diags)
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("corrupt snapshot must warn, not error: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.restoreIn.Name != "" {
		t.Errorf("with an unreadable snapshot nothing may be re-applied, got %+v", fc.restoreIn)
	}
	foundWarn := false
	for _, d := range resp.Diagnostics {
		if d.Severity() == diag.SeverityWarning {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Error("corrupt snapshot with restore_on_destroy must warn")
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

func TestWindowsFirewallProfileResource_ImportState_HappyPath(t *testing.T) {
	fc := &fakeFirewallProfileClient{readOut: okFirewallProfileState("Private")}
	r := &windowsFirewallProfileResource{fp: fc}

	req := resource.ImportStateRequest{ID: "Private"}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(context.Background())}}
	allocPrivate(t, resp)
	r.ImportState(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fpDiagSummaries(resp.Diagnostics))
	}
	var model windowsFirewallProfileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.Name.ValueString() != "Private" || model.ID.ValueString() != "Private" {
		t.Errorf("unexpected imported state: name=%q id=%q", model.Name.ValueString(), model.ID.ValueString())
	}
	// Import starts with the alias list unmanaged (null).
	if !model.DisabledInterfaceAliases.IsNull() {
		t.Error("imported alias set must start null (unmanaged)")
	}
	if model.RestoreOnDestroy.ValueBool() {
		t.Error("imported restore_on_destroy must default to false")
	}
	// The observed values become the restore snapshot.
	raw, diags := resp.Private.GetKey(context.Background(), firewallProfilePrivateKey)
	if diags.HasError() || len(raw) == 0 {
		t.Fatalf("import must capture the restore snapshot: %v", diags)
	}
}

func TestWindowsFirewallProfileResource_ImportState_InvalidID(t *testing.T) {
	for _, id := range []string{"", "Any", "Domainx", " Private "} {
		// Note: " Private " trims to a valid name and is accepted.
		r := &windowsFirewallProfileResource{fp: &fakeFirewallProfileClient{readOut: okFirewallProfileState("Private")}}
		req := resource.ImportStateRequest{ID: id}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(context.Background())}}
		allocPrivate(t, resp)
		r.ImportState(context.Background(), req, resp)
		if id == " Private " {
			if resp.Diagnostics.HasError() {
				t.Errorf("import ID %q trims to a valid name and should be accepted: %v", id, fpDiagSummaries(resp.Diagnostics))
			}
			continue
		}
		if !resp.Diagnostics.HasError() {
			t.Errorf("expected diagnostic error for import ID %q", id)
		}
	}
}

// ---------------------------------------------------------------------------
// Timeouts: a stalled remote command must surface a bounded diagnostic
// ---------------------------------------------------------------------------

func TestWindowsFirewallProfileSchema_HasTimeoutsBlock(t *testing.T) {
	s := windowsFirewallProfileSchemaDefinition(context.Background())
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Fatal("schema missing timeouts block: CRUD must be time-bounded")
	}
}

// hangFirewallProfileClient simulates a stalled transport: Apply blocks until
// the passed context is done, then returns the context error.
type hangFirewallProfileClient struct {
	fakeFirewallProfileClient
}

func (f *hangFirewallProfileClient) Apply(ctx context.Context, _ string, _ winclient.FirewallProfileSettings) (*winclient.FirewallProfileState, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// fpTimeoutsRaw builds the raw tftypes value for a timeouts block carrying
// the given per-operation durations.
func fpTimeoutsRaw(durations map[string]string) tftypes.Value {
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

func TestWindowsFirewallProfileResource_Create_StalledTransportIsBounded(t *testing.T) {
	r := &windowsFirewallProfileResource{fp: &hangFirewallProfileClient{}}

	req := resource.CreateRequest{Plan: fpPlan(t, map[string]tftypes.Value{
		"timeouts": fpTimeoutsRaw(map[string]string{"create": "200ms"}),
	})}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(context.Background())}}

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

func TestWindowsFirewallProfileModel_PreservesTimeouts(t *testing.T) {
	ctx := context.Background()
	prior := windowsFirewallProfileModel{
		Timeouts: mustFPTimeouts(t, map[string]string{"create": "5m"}),
	}
	m := prior
	st := okFirewallProfileState("Public")
	projected, diags := firewallProfileStateToModel(ctx, types.SetNull(types.StringType), st)
	if diags.HasError() {
		t.Fatalf("projection: %v", diags)
	}
	projected.Timeouts = m.Timeouts
	got, diags := projected.Timeouts.Create(ctx, firewallProfileDefaultTimeout)
	if diags.HasError() {
		t.Fatalf("Timeouts.Create: %v", diags)
	}
	if got != 5*time.Minute {
		t.Errorf("Timeouts not preserved through projection: create = %v, want 5m", got)
	}
}

// mustFPTimeouts decodes fpTimeoutsRaw through the resource schema, the same
// path the framework takes for real plans.
func mustFPTimeouts(t *testing.T, durations map[string]string) timeouts.Value {
	t.Helper()
	ctx := context.Background()
	plan := tfsdk.Plan{
		Schema: windowsFirewallProfileSchemaDefinition(ctx),
		Raw: fpObj(map[string]tftypes.Value{
			"timeouts": fpTimeoutsRaw(durations),
		}),
	}
	var m windowsFirewallProfileModel
	if diags := plan.Get(ctx, &m); diags.HasError() {
		t.Fatalf("plan.Get timeouts: %v", diags)
	}
	return m.Timeouts
}

func TestFirewallProfileErrorDiag_WouldLockOut(t *testing.T) {
	var diags diag.Diagnostics
	addFirewallProfileDiag(&diags, "Error creating Windows Firewall profile",
		winclient.NewFirewallProfileError(winclient.FirewallProfileErrorWouldLockOut, "Refusing: add one with windows_firewall_rule.", nil, nil))
	if !diags.HasError() {
		t.Fatal("expected an error diagnostic")
	}
	joined := strings.Join(fpDiagSummaries(diags), "\n")
	if !strings.Contains(joined, "would_lock_out") || !strings.Contains(joined, "windows_firewall_rule") {
		t.Errorf("lockout diag must keep kind + guidance, got:\n%s", joined)
	}
}

func TestFirewallProfileSnapshot_RoundTrip(t *testing.T) {
	ctx := context.Background()
	// setFirewallProfileSnapshot/getFirewallProfileSnapshot round-trip through
	// injectable closures so the JSON private-state format is pinned.
	store := map[string][]byte{}
	setKey := func(_ context.Context, k string, v []byte) diag.Diagnostics {
		store[k] = v
		return nil
	}
	getKey := func(_ context.Context, k string) ([]byte, diag.Diagnostics) {
		return store[k], nil
	}
	want := okFirewallProfileState("Domain")
	want.DisabledInterfaceAliases = []string{"Ethernet 2"}
	if err := setFirewallProfileSnapshot(ctx, setKey, want); err != nil {
		t.Fatalf("set: %v", err)
	}
	got, ok := getFirewallProfileSnapshot(ctx, getKey)
	if !ok || got == nil {
		t.Fatal("expected a snapshot back")
	}
	if got.Name != "Domain" || len(got.DisabledInterfaceAliases) != 1 || got.DisabledInterfaceAliases[0] != "Ethernet 2" {
		t.Errorf("snapshot round-trip lost data: %+v", got)
	}
	// Empty store: no snapshot, still ok.
	got, ok = getFirewallProfileSnapshot(ctx, func(_ context.Context, _ string) ([]byte, diag.Diagnostics) {
		return nil, nil
	})
	if !ok || got != nil {
		t.Errorf("empty store must be (nil, true), got (%+v, %v)", got, ok)
	}
	// Corrupt JSON: not ok.
	got, ok = getFirewallProfileSnapshot(ctx, func(_ context.Context, _ string) ([]byte, diag.Diagnostics) {
		return []byte("{nope"), nil
	})
	if ok {
		t.Errorf("corrupt snapshot must not be ok, got %+v", got)
	}
}

func TestWindowsFirewallProfileResource_Configure(t *testing.T) {
	r := &windowsFirewallProfileResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData must not produce error: %v", resp.Diagnostics)
	}

	resp = &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "wrong"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("wrong ProviderData type must produce error")
	}

	resp = &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: &winclient.Client{}}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("unexpected error: %v", resp.Diagnostics)
	}
}

// ---------------------------------------------------------------------------
// Restore snapshot (#658)
// ---------------------------------------------------------------------------

func TestWindowsFirewallProfileRestoreSnapshot658(t *testing.T) {
	ctx := context.Background()
	trueVal := map[string]tftypes.Value{"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true)}
	diagJoined := func(d diag.Diagnostics) string { return strings.Join(fpDiagSummaries(d), "\n") }
	snapRaw, _ := json.Marshal(okFirewallProfileState("Public"))

	runModifyPlan := func(t *testing.T, planOver, stateOver map[string]tftypes.Value, seed []byte) (windowsFirewallProfileModel, diag.Diagnostics) {
		t.Helper()
		r := &windowsFirewallProfileResource{}
		plan := fpPlan(t, planOver)
		req := resource.ModifyPlanRequest{
			Config: fpConfig(t, planOver),
			Plan:   plan,
			State:  fpState(t, stateOver),
		}
		allocPrivate(t, &req)
		if seed != nil {
			if diags := req.Private.SetKey(ctx, firewallProfilePrivateKey, seed); diags.HasError() {
				t.Fatalf("seed snapshot: %v", diags)
			}
		}
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: plan.Schema, Raw: plan.Raw.Copy()}}
		r.ModifyPlan(ctx, req, resp)
		var m windowsFirewallProfileModel
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return m, resp.Diagnostics
	}

	t.Run("ModifyPlan matrix", func(t *testing.T) {
		m, diags := runModifyPlan(t, trueVal, trueVal, nil)
		if !m.RestoreSnapshotCaptured.IsUnknown() || !strings.Contains(diagJoined(diags), "Destroy will not restore") {
			t.Errorf("true+absent: captured=%v diags=%q", m.RestoreSnapshotCaptured, diagJoined(diags))
		}
		m, diags = runModifyPlan(t, trueVal, trueVal, snapRaw)
		if !m.RestoreSnapshotCaptured.ValueBool() || strings.Contains(diagJoined(diags), "Destroy will not restore") {
			t.Errorf("true+present: captured=%v diags=%q", m.RestoreSnapshotCaptured.ValueBool(), diagJoined(diags))
		}
		m, diags = runModifyPlan(t, nil, nil, nil)
		if m.RestoreSnapshotCaptured.IsUnknown() || m.RestoreSnapshotCaptured.ValueBool() || len(diags) != 0 {
			t.Errorf("false: captured=%v diags=%v", m.RestoreSnapshotCaptured, diags)
		}
		r := &windowsFirewallProfileResource{}
		s := windowsFirewallProfileSchemaDefinition(ctx)
		fullPlan := fpPlan(t, trueVal)
		nullState := tfsdk.State{Schema: s, Raw: tftypes.NewValue(fpObjType(), nil)}
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: fullPlan.Raw.Copy()}}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{Config: fpConfig(t, trueVal), Plan: fullPlan, State: nullState}, resp)
		if resp.Diagnostics.HasError() || !resp.Plan.Raw.Equal(fullPlan.Raw) {
			t.Error("null-state ModifyPlan must be a no-op")
		}
	})
	t.Run("Read missing/present/legacy", func(t *testing.T) {
		fc := &fakeFirewallProfileClient{readOut: okFirewallProfileState("Public")}
		r := &windowsFirewallProfileResource{fp: fc}
		req := resource.ReadRequest{State: fpState(t, trueVal)}
		allocPrivate(t, &req)
		resp := &resource.ReadResponse{State: fpState(t, nil)}
		r.Read(ctx, req, resp)
		var m windowsFirewallProfileModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if m.RestoreSnapshotCaptured.ValueBool() || !strings.Contains(diagJoined(resp.Diagnostics), "Destroy will not restore") {
			t.Errorf("absent: captured=%v diags=%q", m.RestoreSnapshotCaptured.ValueBool(), diagJoined(resp.Diagnostics))
		}
		legacyOver := map[string]tftypes.Value{
			"restore_on_destroy":        tftypes.NewValue(tftypes.Bool, true),
			"restore_snapshot_captured": tftypes.NewValue(tftypes.Bool, nil),
		}
		fc2 := &fakeFirewallProfileClient{readOut: okFirewallProfileState("Public")}
		r2 := &windowsFirewallProfileResource{fp: fc2}
		req2 := resource.ReadRequest{State: fpState(t, legacyOver)}
		allocPrivate(t, &req2)
		_ = req2.Private.SetKey(ctx, firewallProfilePrivateKey, snapRaw)
		resp2 := &resource.ReadResponse{State: fpState(t, nil)}
		r2.Read(ctx, req2, resp2)
		var m2 windowsFirewallProfileModel
		resp2.Diagnostics.Append(resp2.State.Get(ctx, &m2)...)
		if !m2.RestoreSnapshotCaptured.ValueBool() || strings.Contains(diagJoined(resp2.Diagnostics), "Destroy will not restore") {
			t.Errorf("present/legacy: captured=%v diags=%q", m2.RestoreSnapshotCaptured.ValueBool(), diagJoined(resp2.Diagnostics))
		}
	})
	t.Run("Update re-baseline/late-enable/capture-failure", func(t *testing.T) {
		fc := &fakeFirewallProfileClient{readOut: okFirewallProfileState("Public"), applyOut: okFirewallProfileState("Public")}
		r := &windowsFirewallProfileResource{fp: fc}
		req := resource.UpdateRequest{Plan: fpPlan(t, trueVal), State: fpState(t, trueVal)}
		allocPrivate(t, &req)
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(ctx)}}
		allocPrivate(t, resp)
		r.Update(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("re-baseline diags: %v", fpDiagSummaries(resp.Diagnostics))
		}
		var m windowsFirewallProfileModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if !m.RestoreSnapshotCaptured.ValueBool() || !strings.Contains(diagJoined(resp.Diagnostics), "pre-Terraform values were never captured") {
			t.Errorf("re-baseline: captured=%v diags=%q", m.RestoreSnapshotCaptured.ValueBool(), diagJoined(resp.Diagnostics))
		}
		if meta := getRestoreSnapshotMeta(ctx, resp.Private.GetKey); meta.Origin != restoreOriginRebaseline {
			t.Errorf("meta=%q want rebaseline", meta.Origin)
		}
		fc2 := &fakeFirewallProfileClient{readOut: okFirewallProfileState("Public"), applyOut: okFirewallProfileState("Public")}
		r2 := &windowsFirewallProfileResource{fp: fc2}
		req2 := resource.UpdateRequest{Plan: fpPlan(t, trueVal), State: fpState(t, nil)}
		allocPrivate(t, &req2)
		resp2 := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(ctx)}}
		allocPrivate(t, resp2)
		r2.Update(ctx, req2, resp2)
		if strings.Contains(diagJoined(resp2.Diagnostics), "re-baselined") || getRestoreSnapshotMeta(ctx, resp2.Private.GetKey).Origin != restoreOriginLateEnable {
			t.Errorf("late-enable: diags=%q meta=%q", diagJoined(resp2.Diagnostics), getRestoreSnapshotMeta(ctx, resp2.Private.GetKey).Origin)
		}
		fc3 := &fakeFirewallProfileClient{
			readErr:  winclient.NewFirewallProfileError(winclient.FirewallProfileErrorAccessDenied, "denied", nil, nil),
			applyOut: okFirewallProfileState("Public"),
		}
		r3 := &windowsFirewallProfileResource{fp: fc3}
		req3 := resource.UpdateRequest{Plan: fpPlan(t, trueVal), State: fpState(t, trueVal)}
		allocPrivate(t, &req3)
		resp3 := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(ctx)}}
		allocPrivate(t, resp3)
		r3.Update(ctx, req3, resp3)
		if !resp3.Diagnostics.HasError() || fc3.applyCalls != 0 {
			t.Errorf("capture failure: hasError=%v applyCalls=%d, want error + 0", resp3.Diagnostics.HasError(), fc3.applyCalls)
		}
	})
	t.Run("Create captured follows flag with meta create", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			plan map[string]tftypes.Value
			want bool
		}{{"false", nil, false}, {"true", trueVal, true}} {
			fc := &fakeFirewallProfileClient{readOut: okFirewallProfileState("Public"), applyOut: okFirewallProfileState("Public")}
			r := &windowsFirewallProfileResource{fp: fc}
			resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(ctx)}}
			allocPrivate(t, resp)
			r.Create(ctx, resource.CreateRequest{Plan: fpPlan(t, tc.plan)}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("%s Create diags: %v", tc.name, fpDiagSummaries(resp.Diagnostics))
			}
			var m windowsFirewallProfileModel
			resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
			if m.RestoreSnapshotCaptured.ValueBool() != tc.want || (tc.want && getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin != restoreOriginCreate) {
				t.Errorf("%s captured=%v want %v meta=%q", tc.name, m.RestoreSnapshotCaptured.ValueBool(), tc.want, getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin)
			}
		}
	})
	t.Run("Import captured false + meta import", func(t *testing.T) {
		fc := &fakeFirewallProfileClient{readOut: okFirewallProfileState("Public")}
		r := &windowsFirewallProfileResource{fp: fc}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsFirewallProfileSchemaDefinition(ctx)}}
		allocPrivate(t, resp)
		r.ImportState(ctx, resource.ImportStateRequest{ID: "Public"}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Import diags: %v", fpDiagSummaries(resp.Diagnostics))
		}
		var m windowsFirewallProfileModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if m.RestoreSnapshotCaptured.ValueBool() || getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin != restoreOriginImport {
			t.Errorf("import captured=%v meta=%q", m.RestoreSnapshotCaptured.ValueBool(), getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin)
		}
	})
	t.Run("Delete origin rebaseline and legacy", func(t *testing.T) {
		metaRaw, _ := encodeRestoreSnapshotMeta(restoreSnapshotMeta{Origin: restoreOriginRebaseline, CapturedAt: "2026-12-27T01:02:03Z"})
		fc := &fakeFirewallProfileClient{restoreOut: okFirewallProfileState("Public")}
		r := &windowsFirewallProfileResource{fp: fc}
		req := resource.DeleteRequest{State: fpState(t, trueVal)}
		allocPrivate(t, &req)
		_ = req.Private.SetKey(ctx, firewallProfilePrivateKey, snapRaw)
		_ = req.Private.SetKey(ctx, restoreSnapshotMetaPrivateKey, metaRaw)
		resp := &resource.DeleteResponse{}
		r.Delete(ctx, req, resp)
		if !strings.Contains(diagJoined(resp.Diagnostics), "re-baselined at 2026-12-27T01:02:03Z") {
			t.Errorf("Delete origin missing: %q", diagJoined(resp.Diagnostics))
		}
		fc2 := &fakeFirewallProfileClient{restoreOut: okFirewallProfileState("Public")}
		r2 := &windowsFirewallProfileResource{fp: fc2}
		req2 := resource.DeleteRequest{State: fpState(t, trueVal)}
		allocPrivate(t, &req2)
		_ = req2.Private.SetKey(ctx, firewallProfilePrivateKey, snapRaw)
		resp2 := &resource.DeleteResponse{}
		r2.Delete(ctx, req2, resp2)
		// Legacy restore still runs (restoreOut consumed, no error) with no origin line.
		if resp2.Diagnostics.HasError() || strings.Contains(diagJoined(resp2.Diagnostics), "Restoring values") {
			t.Errorf("legacy Delete: diags=%q, want no origin line no error", diagJoined(resp2.Diagnostics))
		}
	})
}
