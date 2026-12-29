// Package provider — unit tests for resource_windows_firewall_rule.go
//
// These tests do NOT require a real Windows host or TF_ACC. They exercise:
//
//   - Metadata: TypeName correctly set to "windows_firewall_rule"
//   - Schema: all 19 attributes present (id + 18 user-facing)
//   - firewallProtocolValidator: keywords, numeric 0-255, invalid, null/unknown skip
//   - firewallRuleProfileValidator (CV-1): Any alone OK, Any mixed → error, null → skip
//   - firewallRulePortProtocolValidator (CV-2): TCP+ports OK, non-TCP+ports → error
//   - listFromStrings / stringsFromList: nil/empty/non-empty/null/unknown
//   - firewallStateToModel: all fields projected correctly
//   - modelToFirewallInput: all fields extracted correctly
//   - addFirewallDiag: *FirewallRuleError path and plain-error path
//   - Configure: nil ProviderData, wrong type, happy path
//   - ConfigValidators: returns exactly 2 validators
package provider

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	schemavalidator "github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// Metadata
// ---------------------------------------------------------------------------

func TestFirewallRuleResource_Metadata(t *testing.T) {
	r := &windowsFirewallRuleResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_firewall_rule" {
		t.Errorf("TypeName = %q, want %q", resp.TypeName, "windows_firewall_rule")
	}
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

func TestFirewallRuleResource_Schema_AllAttributes(t *testing.T) {
	s := windowsFirewallRuleSchemaDefinition(context.Background())
	wantAttrs := []string{
		"id", "name", "display_name", "description",
		"enabled", "direction", "action",
		"profile", "edge_traversal_policy", "group", "policy_store",
		"protocol", "local_port", "remote_port",
		"local_address", "remote_address",
		"program", "service", "interface_type", "unsafe_skip_management_check",
		"timeouts",
	}
	for _, k := range wantAttrs {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != 21 {
		t.Errorf("expected 21 attributes (id + 19 user-facing + timeouts), got %d", len(s.Attributes))
	}
}

func TestFirewallRuleResource_Schema_ResourceLevelCall(t *testing.T) {
	r := &windowsFirewallRuleResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if len(resp.Schema.Attributes) == 0 {
		t.Error("Schema() produced empty schema")
	}
}

func TestFirewallRuleResource_GroupUsesPriorStateBeforeRequiresReplace(t *testing.T) {
	group, ok := windowsFirewallRuleSchemaDefinition(context.Background()).Attributes["group"].(schema.StringAttribute)
	if !ok {
		t.Fatal("group schema attribute is not a string attribute")
	}
	if len(group.PlanModifiers) != 2 {
		t.Fatalf("group has %d plan modifiers, want UseStateForUnknown and RequiresReplace", len(group.PlanModifiers))
	}
	if !reflect.DeepEqual(group.PlanModifiers[0], stringplanmodifier.UseStateForUnknown()) {
		t.Errorf("first group plan modifier = %T, want UseStateForUnknown", group.PlanModifiers[0])
	}
	if !strings.Contains(fmt.Sprintf("%T", group.PlanModifiers[1]), "requiresReplaceIfModifier") {
		t.Errorf("second group plan modifier = %T, want RequiresReplace", group.PlanModifiers[1])
	}
}

// TestFirewallRuleResource_ObservedAttrsUseStateForUnknown (issue #322):
// every Optional+Computed firewall setting is observed from Windows
// (Get-NetFirewall*Filter) and must carry UseStateForUnknown so an
// unconfigured attribute keeps its prior state instead of planning an
// unknown value that fails with "inconsistent result after apply".
func TestFirewallRuleResource_ObservedAttrsUseStateForUnknown(t *testing.T) {
	s := windowsFirewallRuleSchemaDefinition(context.Background())
	for _, n := range []string{
		"edge_traversal_policy", "program", "service", "interface_type",
	} {
		a, ok := s.Attributes[n].(schema.StringAttribute)
		if !ok {
			t.Fatalf("%s: expected schema.StringAttribute, got %T", n, s.Attributes[n])
		}
		if !a.Optional || !a.Computed {
			t.Errorf("%s must be Optional+Computed", n)
		}
		if len(a.PlanModifiers) != 1 || !reflect.DeepEqual(a.PlanModifiers[0], stringplanmodifier.UseStateForUnknown()) {
			t.Errorf("%s must carry exactly UseStateForUnknown, got %v", n, a.PlanModifiers)
		}
	}
	for _, n := range []string{
		"profile", "local_port", "remote_port", "local_address", "remote_address",
	} {
		a, ok := s.Attributes[n].(schema.ListAttribute)
		if !ok {
			t.Fatalf("%s: expected schema.ListAttribute, got %T", n, s.Attributes[n])
		}
		if !a.Optional || !a.Computed {
			t.Errorf("%s must be Optional+Computed", n)
		}
		if len(a.PlanModifiers) < 1 || !reflect.DeepEqual(a.PlanModifiers[0], listplanmodifier.UseStateForUnknown()) {
			t.Errorf("%s must carry UseStateForUnknown as its first plan modifier, got %v", n, a.PlanModifiers)
		}
	}
	// Filter lists and protocol additionally carry a semantic-equality custom
	// type (F01/F02/F03) so a raw configured value compares equal to the
	// canonicalised post-apply state without any plan rewriting: the plan
	// stays identical to the configuration (no "Provider produced invalid
	// plan") and no "inconsistent result after apply" fires on the canonical
	// state. Only UseStateForUnknown may appear as a plan modifier.
	for _, n := range []string{
		"local_port", "remote_port", "local_address", "remote_address",
	} {
		a, ok := s.Attributes[n].(schema.ListAttribute)
		if !ok {
			t.Fatalf("%s: expected schema.ListAttribute, got %T", n, s.Attributes[n])
		}
		if len(a.PlanModifiers) != 1 {
			t.Errorf("%s must carry exactly UseStateForUnknown and no rewriting modifier, got %v", n, a.PlanModifiers)
		}
		if a.CustomType == nil {
			t.Errorf("%s must carry a semantic-equality CustomType, got nil", n)
		}
	}
	protoAttr, ok := s.Attributes["protocol"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("protocol: expected schema.StringAttribute, got %T", s.Attributes["protocol"])
	}
	if len(protoAttr.PlanModifiers) != 1 {
		t.Errorf("protocol must carry exactly UseStateForUnknown and no rewriting modifier, got %v", protoAttr.PlanModifiers)
	}
	if protoAttr.CustomType == nil {
		t.Error("protocol must carry a semantic-equality CustomType, got nil")
	}
}

// ---------------------------------------------------------------------------
// firewallProtocolValidator — direct ValidateString calls
// ---------------------------------------------------------------------------

func TestFirewallProtocolValidator_Description(t *testing.T) {
	v := firewallProtocolValidator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description must be non-empty")
	}
	if v.MarkdownDescription(context.Background()) == "" {
		t.Error("MarkdownDescription must be non-empty")
	}
}

func TestFirewallProtocolValidator_ValidKeywords(t *testing.T) {
	v := firewallProtocolValidator{}
	for _, kw := range []string{"TCP", "UDP", "ICMPv4", "ICMPv6", "IGMP", "Any",
		"tcp", "udp", "icmpv4", "icmpv6", "igmp", "any"} {
		req := schemavalidator.StringRequest{ConfigValue: types.StringValue(kw)}
		resp := &schemavalidator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("keyword %q should be valid, got error: %v", kw, resp.Diagnostics)
		}
	}
}

func TestFirewallProtocolValidator_ValidNumeric(t *testing.T) {
	v := firewallProtocolValidator{}
	for _, n := range []string{"0", "1", "47", "255"} {
		req := schemavalidator.StringRequest{ConfigValue: types.StringValue(n)}
		resp := &schemavalidator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("numeric %q should be valid, got error", n)
		}
	}
}

func TestFirewallProtocolValidator_InvalidValues(t *testing.T) {
	v := firewallProtocolValidator{}
	for _, bad := range []string{"256", "-1", "999", "TCP2", "INVALID", "NOTAPROTOCOL"} {
		req := schemavalidator.StringRequest{ConfigValue: types.StringValue(bad)}
		resp := &schemavalidator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("value %q should be invalid but was accepted", bad)
		}
	}
}

func TestFirewallProtocolValidator_NullSkipped(t *testing.T) {
	v := firewallProtocolValidator{}
	req := schemavalidator.StringRequest{ConfigValue: types.StringNull()}
	resp := &schemavalidator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("null value should be skipped without error")
	}
}

func TestFirewallProtocolValidator_UnknownSkipped(t *testing.T) {
	v := firewallProtocolValidator{}
	req := schemavalidator.StringRequest{ConfigValue: types.StringUnknown()}
	resp := &schemavalidator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("unknown value should be skipped without error")
	}
}

// fwSchemaObjectType returns the tftypes.Object type matching the firewall rule schema.
func fwSchemaObjectType() tftypes.Object {
	listStr := tftypes.List{ElementType: tftypes.String}
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                    tftypes.String,
		"name":                  tftypes.String,
		"display_name":          tftypes.String,
		"description":           tftypes.String,
		"enabled":               tftypes.Bool,
		"direction":             tftypes.String,
		"action":                tftypes.String,
		"profile":               listStr,
		"edge_traversal_policy": tftypes.String,
		"group":                 tftypes.String,
		"policy_store":          tftypes.String,
		"protocol":              tftypes.String,
		"local_port":            listStr,
		"remote_port":           listStr,
		"local_address":         listStr,
		"remote_address":        listStr,
		"program":               tftypes.String,
		"service":               tftypes.String,
		"interface_type":        tftypes.String,
	}}
}

// buildFWConfig creates a tfsdk.Config for the firewall rule resource.
// Only the provided map values override defaults; everything else is null.
func buildFWConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	s := windowsFirewallRuleSchemaDefinition(context.Background())
	listStr := tftypes.List{ElementType: tftypes.String}
	nullList := tftypes.NewValue(listStr, nil)

	defaults := map[string]tftypes.Value{
		"id":                    tftypes.NewValue(tftypes.String, nil),
		"name":                  tftypes.NewValue(tftypes.String, "TEST-RULE"),
		"display_name":          tftypes.NewValue(tftypes.String, "Test Rule"),
		"description":           tftypes.NewValue(tftypes.String, nil),
		"enabled":               tftypes.NewValue(tftypes.Bool, nil),
		"direction":             tftypes.NewValue(tftypes.String, "Inbound"),
		"action":                tftypes.NewValue(tftypes.String, "Allow"),
		"profile":               nullList,
		"edge_traversal_policy": tftypes.NewValue(tftypes.String, nil),
		"group":                 tftypes.NewValue(tftypes.String, nil),
		"policy_store":          tftypes.NewValue(tftypes.String, nil),
		"protocol":              tftypes.NewValue(tftypes.String, nil),
		"local_port":            nullList,
		"remote_port":           nullList,
		"local_address":         nullList,
		"remote_address":        nullList,
		"program":               tftypes.NewValue(tftypes.String, nil),
		"service":               tftypes.NewValue(tftypes.String, nil),
		"interface_type":        tftypes.NewValue(tftypes.String, nil),
	}
	for k, v := range overrides {
		defaults[k] = v
	}
	return tfsdk.Config{
		Raw:    tftypes.NewValue(fwSchemaObjectType(), defaults),
		Schema: s,
	}
}

// ---------------------------------------------------------------------------
// firewallRuleProfileValidator (CV-1)
// ---------------------------------------------------------------------------

func TestFirewallProfileValidator_Description(t *testing.T) {
	v := firewallRuleProfileValidator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description must be non-empty")
	}
	if v.MarkdownDescription(context.Background()) == "" {
		t.Error("MarkdownDescription must be non-empty")
	}
}

func TestFirewallProfileValidator_Valid_NoAny(t *testing.T) {
	v := firewallRuleProfileValidator{}
	listStr := tftypes.List{ElementType: tftypes.String}
	profiles := tftypes.NewValue(listStr, []tftypes.Value{
		tftypes.NewValue(tftypes.String, "Domain"),
		tftypes.NewValue(tftypes.String, "Private"),
	})
	cfg := buildFWConfig(t, map[string]tftypes.Value{"profile": profiles})
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("Domain+Private should be valid: %v", resp.Diagnostics)
	}
}

func TestFirewallProfileValidator_Valid_AnyAlone(t *testing.T) {
	v := firewallRuleProfileValidator{}
	listStr := tftypes.List{ElementType: tftypes.String}
	profiles := tftypes.NewValue(listStr, []tftypes.Value{
		tftypes.NewValue(tftypes.String, "Any"),
	})
	cfg := buildFWConfig(t, map[string]tftypes.Value{"profile": profiles})
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("Any alone should be valid: %v", resp.Diagnostics)
	}
}

func TestFirewallProfileValidator_Invalid_AnyMixed(t *testing.T) {
	v := firewallRuleProfileValidator{}
	listStr := tftypes.List{ElementType: tftypes.String}
	profiles := tftypes.NewValue(listStr, []tftypes.Value{
		tftypes.NewValue(tftypes.String, "Any"),
		tftypes.NewValue(tftypes.String, "Domain"),
	})
	cfg := buildFWConfig(t, map[string]tftypes.Value{"profile": profiles})
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("Any mixed with Domain should produce an error (CV-1)")
	}
}

func TestFirewallProfileValidator_Null_Skipped(t *testing.T) {
	v := firewallRuleProfileValidator{}
	// profile is null (default in buildFWConfig)
	cfg := buildFWConfig(t, nil)
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("null profile should be skipped: %v", resp.Diagnostics)
	}
}

// ---------------------------------------------------------------------------
// firewallRulePortProtocolValidator (CV-2)
// ---------------------------------------------------------------------------

func TestFirewallPortProtocolValidator_Description(t *testing.T) {
	v := firewallRulePortProtocolValidator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description must be non-empty")
	}
}

func TestFirewallPortProtocolValidator_TCPWithPorts_OK(t *testing.T) {
	v := firewallRulePortProtocolValidator{}
	listStr := tftypes.List{ElementType: tftypes.String}
	ports := tftypes.NewValue(listStr, []tftypes.Value{
		tftypes.NewValue(tftypes.String, "443"),
	})
	cfg := buildFWConfig(t, map[string]tftypes.Value{
		"protocol":   tftypes.NewValue(tftypes.String, "TCP"),
		"local_port": ports,
	})
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("TCP + local_port should be valid: %v", resp.Diagnostics)
	}
}

func TestFirewallPortProtocolValidator_UDPWithPorts_OK(t *testing.T) {
	v := firewallRulePortProtocolValidator{}
	listStr := tftypes.List{ElementType: tftypes.String}
	ports := tftypes.NewValue(listStr, []tftypes.Value{
		tftypes.NewValue(tftypes.String, "53"),
	})
	cfg := buildFWConfig(t, map[string]tftypes.Value{
		"protocol":    tftypes.NewValue(tftypes.String, "UDP"),
		"remote_port": ports,
	})
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("UDP + remote_port should be valid: %v", resp.Diagnostics)
	}
}

func TestFirewallPortProtocolValidator_NullProtocol_OK(t *testing.T) {
	v := firewallRulePortProtocolValidator{}
	listStr := tftypes.List{ElementType: tftypes.String}
	ports := tftypes.NewValue(listStr, []tftypes.Value{
		tftypes.NewValue(tftypes.String, "443"),
	})
	// protocol is null (computed): skip validation
	cfg := buildFWConfig(t, map[string]tftypes.Value{
		"local_port": ports,
	})
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("null protocol should skip CV-2 validation: %v", resp.Diagnostics)
	}
}

func TestFirewallPortProtocolValidator_ICMPWithLocalPort_Error(t *testing.T) {
	v := firewallRulePortProtocolValidator{}
	listStr := tftypes.List{ElementType: tftypes.String}
	ports := tftypes.NewValue(listStr, []tftypes.Value{
		tftypes.NewValue(tftypes.String, "443"),
	})
	cfg := buildFWConfig(t, map[string]tftypes.Value{
		"protocol":   tftypes.NewValue(tftypes.String, "ICMPv4"),
		"local_port": ports,
	})
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("ICMPv4 + local_port should produce an error (CV-2)")
	}
}

func TestFirewallPortProtocolValidator_ICMPWithRemotePort_Error(t *testing.T) {
	v := firewallRulePortProtocolValidator{}
	listStr := tftypes.List{ElementType: tftypes.String}
	ports := tftypes.NewValue(listStr, []tftypes.Value{
		tftypes.NewValue(tftypes.String, "80"),
	})
	cfg := buildFWConfig(t, map[string]tftypes.Value{
		"protocol":    tftypes.NewValue(tftypes.String, "ICMPv6"),
		"remote_port": ports,
	})
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("ICMPv6 + remote_port should produce an error (CV-2)")
	}
}

func TestFirewallPortProtocolValidator_AnyWithPorts_Error(t *testing.T) {
	v := firewallRulePortProtocolValidator{}
	listStr := tftypes.List{ElementType: tftypes.String}
	ports := tftypes.NewValue(listStr, []tftypes.Value{
		tftypes.NewValue(tftypes.String, "8080"),
	})
	cfg := buildFWConfig(t, map[string]tftypes.Value{
		"protocol":   tftypes.NewValue(tftypes.String, "Any"),
		"local_port": ports,
	})
	req := resource.ValidateConfigRequest{Config: cfg}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("Any protocol + local_port should produce an error (CV-2)")
	}
}

// ---------------------------------------------------------------------------
// listFromStrings / stringsFromList
// ---------------------------------------------------------------------------

func TestListFromStrings_Nil(t *testing.T) {
	l := listFromStrings(nil)
	if len(l.Elements()) != 0 {
		t.Errorf("nil → %d elements, want 0", len(l.Elements()))
	}
	if l.IsNull() || l.IsUnknown() {
		t.Error("listFromStrings(nil) should return empty list, not null/unknown")
	}
}

func TestListFromStrings_Empty(t *testing.T) {
	l := listFromStrings([]string{})
	if len(l.Elements()) != 0 {
		t.Errorf("empty → %d elements, want 0", len(l.Elements()))
	}
}

func TestListFromStrings_NonEmpty(t *testing.T) {
	l := listFromStrings([]string{"a", "b", "c"})
	elems := l.Elements()
	if len(elems) != 3 {
		t.Fatalf("expected 3 elements, got %d", len(elems))
	}
	for i, want := range []string{"a", "b", "c"} {
		got, ok := elems[i].(types.String)
		if !ok {
			t.Fatalf("element %d not types.String", i)
		}
		if got.ValueString() != want {
			t.Errorf("element %d = %q, want %q", i, got.ValueString(), want)
		}
	}
}

func TestStringsFromList_Null(t *testing.T) {
	l := types.ListNull(types.StringType)
	got, diags := stringsFromList(context.Background(), l)
	if diags.HasError() {
		t.Fatalf("unexpected error: %v", diags)
	}
	if got != nil {
		t.Errorf("null list → %v, want nil", got)
	}
}

func TestStringsFromList_NonNull(t *testing.T) {
	vals := []attr.Value{
		types.StringValue("x"),
		types.StringValue("y"),
	}
	l := types.ListValueMust(types.StringType, vals)
	got, diags := stringsFromList(context.Background(), l)
	if diags.HasError() {
		t.Fatalf("unexpected error: %v", diags)
	}
	if len(got) != 2 || got[0] != "x" || got[1] != "y" {
		t.Errorf("got = %v, want [x y]", got)
	}
}

func TestStringsFromList_Unknown(t *testing.T) {
	l := types.ListUnknown(types.StringType)
	got, diags := stringsFromList(context.Background(), l)
	if diags.HasError() {
		t.Fatalf("unexpected error: %v", diags)
	}
	if got != nil {
		t.Errorf("unknown list → %v, want nil", got)
	}
}

// ---------------------------------------------------------------------------
// firewallStateToModel
// ---------------------------------------------------------------------------

func TestFirewallStateToModel_Full(t *testing.T) {
	enabled := true
	s := &winclient.FirewallRuleState{
		Name:                "MY-RULE",
		DisplayName:         "My Firewall Rule",
		Description:         "Some description",
		Enabled:             enabled,
		Direction:           "Outbound",
		Action:              "Block",
		Profile:             []string{"Domain", "Private"},
		EdgeTraversalPolicy: "Allow",
		Group:               "MyGroup",
		PolicyStore:         "PersistentStore",
		Protocol:            "TCP",
		LocalPort:           []string{"80", "443"},
		RemotePort:          []string{"Any"},
		LocalAddress:        []string{"192.168.0.0/16"},
		RemoteAddress:       []string{"Any"},
		Program:             `C:\App\app.exe`,
		Service:             "MySvc",
		InterfaceType:       "Wired",
	}

	m := firewallStateToModel(s)

	if m.ID.ValueString() != "MY-RULE" {
		t.Errorf("ID = %q", m.ID.ValueString())
	}
	if m.Name.ValueString() != "MY-RULE" {
		t.Errorf("Name = %q", m.Name.ValueString())
	}
	if m.DisplayName.ValueString() != "My Firewall Rule" {
		t.Errorf("DisplayName = %q", m.DisplayName.ValueString())
	}
	if m.Description.ValueString() != "Some description" {
		t.Errorf("Description = %q", m.Description.ValueString())
	}
	if !m.Enabled.ValueBool() {
		t.Error("Enabled should be true")
	}
	if m.Direction.ValueString() != "Outbound" {
		t.Errorf("Direction = %q", m.Direction.ValueString())
	}
	if m.Action.ValueString() != "Block" {
		t.Errorf("Action = %q", m.Action.ValueString())
	}
	if len(m.Profile.Elements()) != 2 {
		t.Errorf("Profile elements = %d, want 2", len(m.Profile.Elements()))
	}
	if m.EdgeTraversalPolicy.ValueString() != "Allow" {
		t.Errorf("EdgeTraversalPolicy = %q", m.EdgeTraversalPolicy.ValueString())
	}
	if m.Group.ValueString() != "MyGroup" {
		t.Errorf("Group = %q", m.Group.ValueString())
	}
	if m.PolicyStore.ValueString() != "PersistentStore" {
		t.Errorf("PolicyStore = %q", m.PolicyStore.ValueString())
	}
	if m.Protocol.ValueString() != "TCP" {
		t.Errorf("Protocol = %q", m.Protocol.ValueString())
	}
	if len(m.LocalPort.Elements()) != 2 {
		t.Errorf("LocalPort elements = %d, want 2", len(m.LocalPort.Elements()))
	}
	if m.Program.ValueString() != `C:\App\app.exe` {
		t.Errorf("Program = %q", m.Program.ValueString())
	}
	if m.Service.ValueString() != "MySvc" {
		t.Errorf("Service = %q", m.Service.ValueString())
	}
	if m.InterfaceType.ValueString() != "Wired" {
		t.Errorf("InterfaceType = %q", m.InterfaceType.ValueString())
	}
}

func TestFirewallStateToModel_EmptyListsNormalised(t *testing.T) {
	// Client normalises empty → ["Any"]; model should preserve it.
	s := &winclient.FirewallRuleState{
		Name:          "R",
		DisplayName:   "R",
		Direction:     "Inbound",
		Action:        "Allow",
		Profile:       []string{"Any"},
		LocalPort:     []string{"Any"},
		RemotePort:    []string{"Any"},
		LocalAddress:  []string{"Any"},
		RemoteAddress: []string{"Any"},
		Program:       "Any",
		Service:       "Any",
		InterfaceType: "Any",
	}
	m := firewallStateToModel(s)
	if len(m.Profile.Elements()) != 1 {
		t.Errorf("Profile elements = %d, want 1 ([Any])", len(m.Profile.Elements()))
	}
	if len(m.LocalPort.Elements()) != 1 {
		t.Errorf("LocalPort elements = %d, want 1 ([Any])", len(m.LocalPort.Elements()))
	}
}

// ---------------------------------------------------------------------------
// modelToFirewallInput
// ---------------------------------------------------------------------------

func TestModelToFirewallInput_Full(t *testing.T) {
	profile := listFromStrings([]string{"Domain", "Private"})
	localPort := firewallCanonicalListFromStrings(firewallListKindPort, []string{"80", "443"})
	remotePort := firewallCanonicalListFromStrings(firewallListKindPort, []string{"Any"})
	localAddr := firewallCanonicalListFromStrings(firewallListKindAddress, []string{"192.168.0.0/24"})
	remoteAddr := firewallCanonicalListFromStrings(firewallListKindAddress, []string{"Any"})

	m := windowsFirewallRuleModel{
		ID:                  types.StringValue("RULE-01"),
		Name:                types.StringValue("RULE-01"),
		DisplayName:         types.StringValue("My Rule"),
		Description:         types.StringValue("Desc"),
		Enabled:             types.BoolValue(true),
		Direction:           types.StringValue("Inbound"),
		Action:              types.StringValue("Allow"),
		Profile:             profile,
		EdgeTraversalPolicy: types.StringValue("Block"),
		Group:               types.StringValue("GrpA"),
		PolicyStore:         types.StringValue("PersistentStore"),
		Protocol:            firewallProtocolValueOf("TCP"),
		LocalPort:           localPort,
		RemotePort:          remotePort,
		LocalAddress:        localAddr,
		RemoteAddress:       remoteAddr,
		Program:             types.StringValue(`C:\App\app.exe`),
		Service:             types.StringValue("MySvc"),
		InterfaceType:       types.StringValue("Wired"),
	}

	input, diags := modelToFirewallInput(context.Background(), m)
	if diags.HasError() {
		t.Fatalf("unexpected diags: %v", diags)
	}

	if input.Name != "RULE-01" {
		t.Errorf("Name = %q", input.Name)
	}
	if input.DisplayName != "My Rule" {
		t.Errorf("DisplayName = %q", input.DisplayName)
	}
	if input.Description != "Desc" {
		t.Errorf("Description = %q", input.Description)
	}
	if input.Enabled == nil || !*input.Enabled {
		t.Error("Enabled should be true")
	}
	if input.Direction != "Inbound" {
		t.Errorf("Direction = %q", input.Direction)
	}
	if input.Action != "Allow" {
		t.Errorf("Action = %q", input.Action)
	}
	if len(input.Profile) != 2 {
		t.Errorf("Profile = %v", input.Profile)
	}
	if input.EdgeTraversalPolicy != "Block" {
		t.Errorf("EdgeTraversalPolicy = %q", input.EdgeTraversalPolicy)
	}
	if input.Group != "GrpA" {
		t.Errorf("Group = %q", input.Group)
	}
	if input.PolicyStore != "PersistentStore" {
		t.Errorf("PolicyStore = %q", input.PolicyStore)
	}
	if input.Protocol != "TCP" {
		t.Errorf("Protocol = %q", input.Protocol)
	}
	if len(input.LocalPort) != 2 {
		t.Errorf("LocalPort = %v", input.LocalPort)
	}
	if input.Program != `C:\App\app.exe` {
		t.Errorf("Program = %q", input.Program)
	}
	if input.Service != "MySvc" {
		t.Errorf("Service = %q", input.Service)
	}
	if input.InterfaceType != "Wired" {
		t.Errorf("InterfaceType = %q", input.InterfaceType)
	}
}

func TestModelToFirewallInput_NullLists(t *testing.T) {
	m := windowsFirewallRuleModel{
		Name:          types.StringValue("R"),
		DisplayName:   types.StringValue("R"),
		Direction:     types.StringValue("Inbound"),
		Action:        types.StringValue("Allow"),
		Enabled:       types.BoolValue(true),
		PolicyStore:   types.StringValue("PersistentStore"),
		Profile:       types.ListNull(types.StringType),
		Protocol:      firewallProtocolValue{StringValue: types.StringNull()},
		LocalPort:     firewallCanonicalListNull(firewallListKindPort),
		RemotePort:    firewallCanonicalListNull(firewallListKindPort),
		LocalAddress:  firewallCanonicalListNull(firewallListKindAddress),
		RemoteAddress: firewallCanonicalListNull(firewallListKindAddress),
	}
	input, diags := modelToFirewallInput(context.Background(), m)
	if diags.HasError() {
		t.Fatalf("unexpected diags: %v", diags)
	}
	if input.Profile != nil {
		t.Errorf("null Profile should be nil, got %v", input.Profile)
	}
	if input.LocalPort != nil {
		t.Errorf("null LocalPort should be nil, got %v", input.LocalPort)
	}
}

// ---------------------------------------------------------------------------
// addFirewallDiag
// ---------------------------------------------------------------------------

func TestAddFirewallDiag_FirewallRuleError(t *testing.T) {
	var d diag.Diagnostics
	fe := winclient.NewFirewallRuleError(
		winclient.FirewallRuleErrorPermission,
		"access denied to firewall API",
		nil,
		map[string]string{"host": "WIN01", "operation": "Create"},
	)
	addFirewallDiag(&d, "Error creating Windows Firewall rule", fe)
	if !d.HasError() {
		t.Fatal("expected error diag")
	}
	summary := d[0].Summary()
	detail := d[0].Detail()
	if !strings.Contains(summary, "permission_denied") {
		t.Errorf("summary should contain kind: %s", summary)
	}
	if !strings.Contains(detail, "access denied") {
		t.Errorf("detail should contain message: %s", detail)
	}
	if !strings.Contains(detail, "WIN01") {
		t.Errorf("detail should contain context: %s", detail)
	}
}

func TestAddFirewallDiag_FirewallRuleError_WithCause(t *testing.T) {
	var d diag.Diagnostics
	cause := errors.New("SSH connection lost")
	fe := winclient.NewFirewallRuleError(
		winclient.FirewallRuleErrorUnknown,
		"transport failure",
		cause,
		nil,
	)
	addFirewallDiag(&d, "Read failed", fe)
	if !d.HasError() {
		t.Fatal("expected error diag")
	}
	detail := d[0].Detail()
	if !strings.Contains(detail, "SSH connection lost") {
		t.Errorf("detail should contain cause: %s", detail)
	}
}

func TestAddFirewallDiag_PlainError(t *testing.T) {
	var d diag.Diagnostics
	addFirewallDiag(&d, "Unexpected failure", errors.New("boom"))
	if !d.HasError() {
		t.Fatal("expected error diag")
	}
	if !strings.Contains(d[0].Detail(), "boom") {
		t.Errorf("detail missing error text: %s", d[0].Detail())
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestFirewallRuleResource_Configure_Nil(t *testing.T) {
	r := &windowsFirewallRuleResource{}
	req := resource.ConfigureRequest{ProviderData: nil}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should be a no-op: %v", resp.Diagnostics)
	}
	if r.fw != nil {
		t.Error("fw should remain nil when ProviderData is nil")
	}
}

func TestFirewallRuleResource_Configure_WrongType(t *testing.T) {
	r := &windowsFirewallRuleResource{}
	req := resource.ConfigureRequest{ProviderData: "wrong-type"}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong ProviderData type should produce error diag")
	}
}

func TestFirewallRuleResource_Configure_HappyPath(t *testing.T) {
	r := &windowsFirewallRuleResource{}
	c, err := winclient.New(winclient.Config{
		Host:                  "10.0.0.1",
		Username:              "admin",
		Password:              "secret",
		InsecureIgnoreHostKey: winclient.BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	req := resource.ConfigureRequest{ProviderData: c}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if r.fw == nil {
		t.Error("fw should be set after Configure")
	}
}

// ---------------------------------------------------------------------------
// ConfigValidators
// ---------------------------------------------------------------------------

func TestFirewallRuleResource_ConfigValidators(t *testing.T) {
	r := &windowsFirewallRuleResource{}
	validators := r.ConfigValidators(context.Background())
	if len(validators) != 3 {
		t.Errorf("expected 3 ConfigValidators (CV-1 + CV-2 + CV-3), got %d", len(validators))
	}
}

// ---------------------------------------------------------------------------
// Timeouts (issue #122): a stalled or severed remote command must surface a
// bounded diagnostic instead of blocking Terraform indefinitely. A firewall
// change can sever the very SSH connection Terraform uses, so the bound is
// load-bearing for this resource in particular.
// ---------------------------------------------------------------------------

func TestFirewallRuleResource_Schema_HasTimeoutsBlock(t *testing.T) {
	s := windowsFirewallRuleSchemaDefinition(context.Background())
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Fatal("schema missing timeouts block (issue #122: CRUD must be time-bounded)")
	}
}

// fwTimeoutsObjectType is the tftypes shape of the `timeouts {}` block.
func fwTimeoutsObjectType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}
}

// fwNullTimeoutsValue is the absent value for the `timeouts {}` block.
func fwNullTimeoutsValue() tftypes.Value {
	return tftypes.NewValue(fwTimeoutsObjectType(), nil)
}

// fwTimeoutsWithCreate builds a `timeouts {}` value carrying a create duration.
func fwTimeoutsWithCreate(d string) tftypes.Value {
	vals := map[string]tftypes.Value{
		"create": tftypes.NewValue(tftypes.String, d),
		"read":   tftypes.NewValue(tftypes.String, nil),
		"update": tftypes.NewValue(tftypes.String, nil),
		"delete": tftypes.NewValue(tftypes.String, nil),
	}
	return tftypes.NewValue(fwTimeoutsObjectType(), vals)
}

// fwObj builds a tftypes.Value for the firewall rule model, with nil entries
// represented as null.
func fwObj(overrides map[string]tftypes.Value) tftypes.Value {
	// strList builds a null string list (all list attributes default to null;
	// callers override entries via overrides when they need values).
	strList := func() tftypes.Value {
		return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil)
	}
	base := map[string]tftypes.Value{
		"id":                           tftypes.NewValue(tftypes.String, nil),
		"name":                         tftypes.NewValue(tftypes.String, nil),
		"display_name":                 tftypes.NewValue(tftypes.String, nil),
		"description":                  tftypes.NewValue(tftypes.String, nil),
		"enabled":                      tftypes.NewValue(tftypes.Bool, nil),
		"direction":                    tftypes.NewValue(tftypes.String, nil),
		"action":                       tftypes.NewValue(tftypes.String, nil),
		"profile":                      strList(),
		"edge_traversal_policy":        tftypes.NewValue(tftypes.String, nil),
		"group":                        tftypes.NewValue(tftypes.String, nil),
		"policy_store":                 tftypes.NewValue(tftypes.String, nil),
		"protocol":                     tftypes.NewValue(tftypes.String, nil),
		"local_port":                   strList(),
		"remote_port":                  strList(),
		"local_address":                strList(),
		"remote_address":               strList(),
		"program":                      tftypes.NewValue(tftypes.String, nil),
		"service":                      tftypes.NewValue(tftypes.String, nil),
		"interface_type":               tftypes.NewValue(tftypes.String, nil),
		"unsafe_skip_management_check": tftypes.NewValue(tftypes.Bool, nil),
		"timeouts":                     fwNullTimeoutsValue(),
	}
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(fwObjectType(), base)
}

// fwObjectType is the full tftypes shape of the firewall rule model.
func fwObjectType() tftypes.Object {
	strList := func() tftypes.Type { return tftypes.List{ElementType: tftypes.String} }
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                           tftypes.String,
		"name":                         tftypes.String,
		"display_name":                 tftypes.String,
		"description":                  tftypes.String,
		"enabled":                      tftypes.Bool,
		"direction":                    tftypes.String,
		"action":                       tftypes.String,
		"profile":                      strList(),
		"edge_traversal_policy":        tftypes.String,
		"group":                        tftypes.String,
		"policy_store":                 tftypes.String,
		"protocol":                     tftypes.String,
		"local_port":                   strList(),
		"remote_port":                  strList(),
		"local_address":                strList(),
		"remote_address":               strList(),
		"program":                      tftypes.String,
		"service":                      tftypes.String,
		"interface_type":               tftypes.String,
		"unsafe_skip_management_check": tftypes.Bool,
		"timeouts":                     fwTimeoutsObjectType(),
	}}
}

// fakeFwClient is a stub WindowsFirewallRuleClient for handler tests.
type fakeFwClient struct {
	createOut *winclient.FirewallRuleState
	createErr error
	readOut   *winclient.FirewallRuleState
	readErr   error
	readCalls int
	updateOut *winclient.FirewallRuleState
	updateErr error
	deleteErr error

	createIn     winclient.FirewallRuleInput
	updateIn     winclient.FirewallRuleInput
	deleteUnsafe bool
}

func (f *fakeFwClient) Create(_ context.Context, in winclient.FirewallRuleInput) (*winclient.FirewallRuleState, error) {
	f.createIn = in
	return f.createOut, f.createErr
}

func (f *fakeFwClient) Read(_ context.Context, _, _ string) (*winclient.FirewallRuleState, error) {
	f.readCalls++
	return f.readOut, f.readErr
}

func (f *fakeFwClient) Update(_ context.Context, _, _ string, in winclient.FirewallRuleInput) (*winclient.FirewallRuleState, error) {
	f.updateIn = in
	return f.updateOut, f.updateErr
}

func (f *fakeFwClient) Delete(_ context.Context, _, _ string, unsafe bool) error {
	f.deleteUnsafe = unsafe
	return f.deleteErr
}

// hangFwClient simulates the stalled/severed transport from issue #122:
// Create blocks until the passed context is done, then returns the context
// error — mirroring a firewall change that killed the SSH session.
type hangFwClient struct {
	fakeFwClient
}

func (f *hangFwClient) Create(ctx context.Context, _ winclient.FirewallRuleInput) (*winclient.FirewallRuleState, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestFirewallRuleCreate_PreservesTimeouts(t *testing.T) {
	fake := &fakeFwClient{createOut: &winclient.FirewallRuleState{
		Name: "fw-acc", DisplayName: "FW Acc", Enabled: true,
		Direction: "Inbound", Action: "Allow", PolicyStore: "PersistentStore",
	}}
	r := &windowsFirewallRuleResource{fw: fake}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: fwObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "fw-acc"),
			"display_name": tftypes.NewValue(tftypes.String, "FW Acc"),
			"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
			"action":       tftypes.NewValue(tftypes.String, "Allow"),
			"timeouts":     fwTimeoutsWithCreate("5m"),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: fwObj(nil)},
	}

	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create: unexpected diags: %v", resp.Diagnostics)
	}
	var m windowsFirewallRuleModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	got, diags := m.Timeouts.Create(context.Background(), firewallRuleDefaultTimeout)
	if diags.HasError() {
		t.Fatalf("Timeouts.Create: %v", diags)
	}
	if got != 5*time.Minute {
		t.Errorf("Timeouts not preserved through Create state projection: create = %v, want 5m", got)
	}
}

func TestFirewallRuleCreate_StalledTransportIsBounded(t *testing.T) {
	r := &windowsFirewallRuleResource{fw: &hangFwClient{}}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: fwObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "fw-acc"),
			"display_name": tftypes.NewValue(tftypes.String, "FW Acc"),
			"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
			"action":       tftypes.NewValue(tftypes.String, "Allow"),
			"timeouts":     fwTimeoutsWithCreate("200ms"),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: fwObj(nil)},
	}

	start := time.Now()
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	elapsed := time.Since(start)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag when the transport stalls past the create timeout")
	}
	if elapsed > 30*time.Second {
		t.Errorf("Create blocked for %v with a 200ms timeout; the stalled-transport hang from issue #122 is back", elapsed)
	}
}

func TestFirewallRuleCreate_PartialStateOnError(t *testing.T) {
	fake := &fakeFwClient{
		createOut: &winclient.FirewallRuleState{
			Name: "fw-acc", DisplayName: "FW Acc", Enabled: true,
			Direction: "Inbound", Action: "Allow", PolicyStore: "PersistentStore",
		},
		createErr: winclient.NewFirewallRuleError(winclient.FirewallRuleErrorUnknown, "reconcile failed", nil, nil),
	}
	r := &windowsFirewallRuleResource{fw: fake}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: fwObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "fw-acc"),
			"display_name": tftypes.NewValue(tftypes.String, "FW Acc"),
			"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
			"action":       tftypes.NewValue(tftypes.String, "Allow"),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: fwObj(nil)},
	}

	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from reconcile failure")
	}
	var m windowsFirewallRuleModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ID.ValueString() != "fw-acc" {
		t.Errorf("partial state must be persisted (tainted), got id=%q", m.ID.ValueString())
	}
}

func TestFirewallRuleCreate_NilStateOnError_StaysStateless(t *testing.T) {
	fake := &fakeFwClient{
		createErr: winclient.NewFirewallRuleError(winclient.FirewallRuleErrorAlreadyExists, "rule exists", nil, nil),
	}
	r := &windowsFirewallRuleResource{fw: fake}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: fwObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "fw-acc"),
			"display_name": tftypes.NewValue(tftypes.String, "FW Acc"),
			"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
			"action":       tftypes.NewValue(tftypes.String, "Allow"),
		}),
	}
	resp := &resource.CreateResponse{State: tfsdk.State{
		Schema: schemaDef,
		Raw:    tftypes.NewValue(fwObjectType(), nil),
	}}

	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from already_exists")
	}
	// The handler never touches state on a nil-state error: the raw value
	// is still the null object it was seeded with (State.Get cannot decode
	// a null object into the model struct, so assert on Raw directly).
	if !resp.State.Raw.IsNull() {
		t.Errorf("nil-state error must stay stateless, got raw=%v", resp.State.Raw)
	}
}

func TestFirewallRuleUpdate_PartialStateOnError(t *testing.T) {
	fake := &fakeFwClient{
		updateOut: &winclient.FirewallRuleState{
			Name: "fw-acc", DisplayName: "FW Acc Updated", Enabled: true,
			Direction: "Inbound", Action: "Allow", PolicyStore: "PersistentStore",
		},
		updateErr: winclient.NewFirewallRuleError(winclient.FirewallRuleErrorUnknown, "reconcile failed", nil, nil),
	}
	r := &windowsFirewallRuleResource{fw: fake}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: fwObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "fw-acc"),
			"display_name": tftypes.NewValue(tftypes.String, "FW Acc"),
			"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
			"action":       tftypes.NewValue(tftypes.String, "Allow"),
			"policy_store": tftypes.NewValue(tftypes.String, "PersistentStore"),
		}),
	}
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: fwObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "fw-acc"),
			"display_name": tftypes.NewValue(tftypes.String, "FW Acc Updated"),
			"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
			"action":       tftypes.NewValue(tftypes.String, "Allow"),
			"policy_store": tftypes.NewValue(tftypes.String, "PersistentStore"),
		}),
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw}}

	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from reconcile failure")
	}
	var m windowsFirewallRuleModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ID.ValueString() != "fw-acc" {
		t.Errorf("partial state must be persisted on update failure, got id=%q", m.ID.ValueString())
	}
	if m.DisplayName.ValueString() != "FW Acc Updated" {
		t.Errorf("partial state must carry the observed display_name, got %q", m.DisplayName.ValueString())
	}
}

// syntheticFwState mirrors the winclient synthetic projection (#633):
// a complete state with host-default values for every unset field, as
// returned alongside the read-back error after a successful create script.
func syntheticFwState() *winclient.FirewallRuleState {
	return &winclient.FirewallRuleState{
		Name:                "fw-acc",
		DisplayName:         "FW Acc",
		Description:         "created, then read-back fails",
		Enabled:             true,
		Direction:           "Inbound",
		Action:              "Allow",
		Profile:             []string{"Any"},
		EdgeTraversalPolicy: "Block",
		Group:               "",
		PolicyStore:         "PersistentStore",
		Protocol:            "TCP",
		LocalPort:           []string{"8443"},
		RemotePort:          []string{"Any"},
		LocalAddress:        []string{"Any"},
		RemoteAddress:       []string{"Any"},
		Program:             "Any",
		Service:             "Any",
		InterfaceType:       "Any",
	}
}

func TestFirewallRuleCreate_ReadBackFailure_PersistsSyntheticState(t *testing.T) {
	// C1 (provider half, #633): winclient returns (synthetic state,
	// read-back error) after the create script succeeded — the partial
	// state must be persisted (tainted) as a VALID model, not dropped.
	readBackErr := winclient.NewFirewallRuleError(
		winclient.FirewallRuleErrorPermission,
		`firewall rule "fw-acc" was created in policy store "PersistentStore" but could not be read back`,
		errors.New("access denied on read-back"),
		map[string]string{"name": "fw-acc", "policy_store": "PersistentStore"})
	fake := &fakeFwClient{createOut: syntheticFwState(), createErr: readBackErr}
	r := &windowsFirewallRuleResource{fw: fake}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: fwObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "fw-acc"),
			"display_name": tftypes.NewValue(tftypes.String, "FW Acc"),
			"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
			"action":       tftypes.NewValue(tftypes.String, "Allow"),
			"policy_store": tftypes.NewValue(tftypes.String, "PersistentStore"),
			"protocol":     tftypes.NewValue(tftypes.String, "TCP"),
			"local_port":   tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "8443")}),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: fwObj(nil)},
	}

	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from the read-back failure")
	}
	if !strings.Contains(resp.Diagnostics[0].Detail(), "could not be read back") {
		t.Errorf("diag must carry the created-but-not-read-back message, got: %s", resp.Diagnostics[0].Detail())
	}
	var m windowsFirewallRuleModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("persisted synthetic state must decode into a valid model: %v", d)
	}
	// Tainted and valid: required fields are real values, never null/"".
	if m.ID.ValueString() != "fw-acc" || m.Name.ValueString() != "fw-acc" {
		t.Errorf("persisted (tainted) identity = id=%q name=%q", m.ID.ValueString(), m.Name.ValueString())
	}
	for field, v := range map[string]types.String{
		"display_name": m.DisplayName, "direction": m.Direction, "action": m.Action, "policy_store": m.PolicyStore,
	} {
		if v.IsNull() || v.IsUnknown() || v.ValueString() == "" {
			t.Errorf("persisted %s must be a known non-empty value, got null=%v unknown=%v %q", field, v.IsNull(), v.IsUnknown(), v.ValueString())
		}
	}
	if m.Protocol.IsNull() || m.Protocol.ValueString() != "TCP" {
		t.Errorf("persisted protocol = %q (null=%v)", m.Protocol.ValueString(), m.Protocol.IsNull())
	}
	if m.EdgeTraversalPolicy.ValueString() != "Block" || m.Program.ValueString() != "Any" ||
		m.Service.ValueString() != "Any" || m.InterfaceType.ValueString() != "Any" {
		t.Errorf("persisted computed defaults = etp=%q program=%q service=%q interface_type=%q",
			m.EdgeTraversalPolicy.ValueString(), m.Program.ValueString(), m.Service.ValueString(), m.InterfaceType.ValueString())
	}
	if len(m.LocalPort.Elements()) != 1 || len(m.RemotePort.Elements()) != 1 || len(m.Profile.Elements()) != 1 {
		t.Errorf("persisted lists must be populated ([8443]/[Any]/[Any]), got local_port=%d remote_port=%d profile=%d elements",
			len(m.LocalPort.Elements()), len(m.RemotePort.Elements()), len(m.Profile.Elements()))
	}
	if !m.Enabled.ValueBool() {
		t.Error("persisted enabled must be true")
	}
}

func TestFirewallRuleCreate_NilNilClientResult_ErrorsWithoutPanic(t *testing.T) {
	// C2 (provider half, #633): a (nil, nil) client result must produce an
	// error diagnostic — never a nil dereference in firewallStateToModel —
	// and persist nothing.
	fake := &fakeFwClient{} // Create returns (nil, nil)
	r := &windowsFirewallRuleResource{fw: fake}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: fwObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "fw-acc"),
			"display_name": tftypes.NewValue(tftypes.String, "FW Acc"),
			"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
			"action":       tftypes.NewValue(tftypes.String, "Allow"),
		}),
	}
	resp := &resource.CreateResponse{State: tfsdk.State{
		Schema: schemaDef,
		Raw:    tftypes.NewValue(fwObjectType(), nil),
	}}

	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag for a (nil, nil) client result")
	}
	if !strings.Contains(resp.Diagnostics[0].Detail(), "no state and no error") {
		t.Errorf("diag must explain the defensive guard, got: %s", resp.Diagnostics[0].Detail())
	}
	if !resp.State.Raw.IsNull() {
		t.Errorf("(nil, nil) result must persist nothing, got raw=%v", resp.State.Raw)
	}
}

func TestFirewallRuleUpdate_ReadBackFailure_PersistsSyntheticState(t *testing.T) {
	// #633 consistency on Update: (synthetic state, read-back error)
	// persists the partial state with the updated values.
	synth := syntheticFwState()
	synth.DisplayName = "FW Acc Updated"
	synth.Protocol = "UDP"
	synth.LocalPort = []string{"5353"}
	fake := &fakeFwClient{
		updateOut: synth,
		updateErr: winclient.NewFirewallRuleError(
			winclient.FirewallRuleErrorNotFound,
			`firewall rule "fw-acc" was updated in policy store "PersistentStore" but could not be read back`,
			nil, map[string]string{"name": "fw-acc"}),
	}
	r := &windowsFirewallRuleResource{fw: fake}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: fwObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "fw-acc"),
			"display_name": tftypes.NewValue(tftypes.String, "FW Acc"),
			"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
			"action":       tftypes.NewValue(tftypes.String, "Allow"),
			"policy_store": tftypes.NewValue(tftypes.String, "PersistentStore"),
		}),
	}
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: fwObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "fw-acc"),
			"display_name": tftypes.NewValue(tftypes.String, "FW Acc Updated"),
			"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
			"action":       tftypes.NewValue(tftypes.String, "Allow"),
			"policy_store": tftypes.NewValue(tftypes.String, "PersistentStore"),
		}),
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw}}

	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from the read-back failure")
	}
	var m windowsFirewallRuleModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("persisted synthetic state must decode into a valid model: %v", d)
	}
	if m.ID.ValueString() != "fw-acc" || m.DisplayName.ValueString() != "FW Acc Updated" {
		t.Errorf("persisted partial identity = id=%q display_name=%q", m.ID.ValueString(), m.DisplayName.ValueString())
	}
	if m.Protocol.ValueString() != "UDP" {
		t.Errorf("persisted protocol = %q, want UDP (synthetic projection)", m.Protocol.ValueString())
	}
}

// TestFirewallRuleUpdate_ReadBackFailure_OmittedAttrsCarryPriorValuesToSynthetic
// pins the Update synthetic precondition (#633 review, Low 2) at the
// provider seam: for attributes omitted from the configuration, the
// framework's UseStateForUnknown plan modifiers deliver a plan carrying
// the prior state values, so the input built from that plan — and hence
// the winclient synthetic projection built from the input — carries the
// prior values rather than the create defaults. The plan below is
// constructed exactly as the framework would deliver it (only
// display_name changed; every Optional+Computed attribute carries its
// prior value), and the fake returns the synthetic state the winclient
// projection would build from that input.
func TestFirewallRuleUpdate_ReadBackFailure_OmittedAttrsCarryPriorValuesToSynthetic(t *testing.T) {
	strListVal := func(vals ...string) tftypes.Value {
		elems := make([]tftypes.Value, len(vals))
		for i, v := range vals {
			elems[i] = tftypes.NewValue(tftypes.String, v)
		}
		return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, elems)
	}
	// Prior values, all deliberately non-default so a create-default
	// projection (Any/Block) would stand out.
	priorVals := map[string]tftypes.Value{
		"name":                  tftypes.NewValue(tftypes.String, "fw-acc"),
		"display_name":          tftypes.NewValue(tftypes.String, "FW Acc"),
		"description":           tftypes.NewValue(tftypes.String, "prior description"),
		"enabled":               tftypes.NewValue(tftypes.Bool, true),
		"direction":             tftypes.NewValue(tftypes.String, "Inbound"),
		"action":                tftypes.NewValue(tftypes.String, "Allow"),
		"profile":               strListVal("Domain", "Private"),
		"edge_traversal_policy": tftypes.NewValue(tftypes.String, "DeferToUser"),
		"group":                 tftypes.NewValue(tftypes.String, "prior-group"),
		"policy_store":          tftypes.NewValue(tftypes.String, "PersistentStore"),
		"protocol":              tftypes.NewValue(tftypes.String, "UDP"),
		"local_port":            strListVal("5353"),
		"remote_port":           strListVal("53"),
		"local_address":         strListVal("10.0.0.1"),
		"remote_address":        strListVal("192.0.2.1"),
		"program":               tftypes.NewValue(tftypes.String, `C:\apps\prior.exe`),
		"service":               tftypes.NewValue(tftypes.String, "PriorSvc"),
		"interface_type":        tftypes.NewValue(tftypes.String, "Wireless"),
	}
	planVals := make(map[string]tftypes.Value, len(priorVals))
	for k, v := range priorVals {
		planVals[k] = v
	}
	planVals["display_name"] = tftypes.NewValue(tftypes.String, "FW Acc Updated")

	synth := syntheticFwState()
	synth.DisplayName = "FW Acc Updated"
	synth.Description = "prior description"
	synth.Profile = []string{"Domain", "Private"}
	synth.EdgeTraversalPolicy = "DeferToUser"
	synth.Group = "prior-group"
	synth.Protocol = "UDP"
	synth.LocalPort = []string{"5353"}
	synth.RemotePort = []string{"53"}
	synth.LocalAddress = []string{"10.0.0.1"}
	synth.RemoteAddress = []string{"192.0.2.1"}
	synth.Program = `C:\apps\prior.exe`
	synth.Service = "PriorSvc"
	synth.InterfaceType = "Wireless"
	fake := &fakeFwClient{
		updateOut: synth,
		updateErr: winclient.NewFirewallRuleError(
			winclient.FirewallRuleErrorPermission,
			`firewall rule "fw-acc" was updated in policy store "PersistentStore" but could not be read back`,
			errors.New("access denied on read-back"),
			map[string]string{"name": "fw-acc", "policy_store": "PersistentStore"}),
	}
	r := &windowsFirewallRuleResource{fw: fake}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	prior := tfsdk.State{Schema: schemaDef, Raw: fwObj(priorVals)}
	plan := tfsdk.Plan{Schema: schemaDef, Raw: fwObj(planVals)}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw}}

	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from the read-back failure")
	}
	// The input handed to the winclient must carry the prior values for
	// the omitted attributes (the precondition the synthetic projection
	// relies on), with only display_name changed.
	in := fake.updateIn
	if in.DisplayName != "FW Acc Updated" {
		t.Errorf("input display_name = %q, want the changed value", in.DisplayName)
	}
	for _, tc := range []struct{ field, got, want string }{
		{"description", in.Description, "prior description"},
		{"edge_traversal_policy", in.EdgeTraversalPolicy, "DeferToUser"},
		{"group", in.Group, "prior-group"},
		{"protocol", in.Protocol, "UDP"},
		{"program", in.Program, `C:\apps\prior.exe`},
		{"service", in.Service, "PriorSvc"},
		{"interface_type", in.InterfaceType, "Wireless"},
	} {
		if tc.got != tc.want {
			t.Errorf("input %s = %q, want prior value %q", tc.field, tc.got, tc.want)
		}
	}
	for _, tc := range []struct {
		field string
		got   []string
		want  []string
	}{
		{"profile", in.Profile, []string{"Domain", "Private"}},
		{"local_port", in.LocalPort, []string{"5353"}},
		{"remote_port", in.RemotePort, []string{"53"}},
		{"local_address", in.LocalAddress, []string{"10.0.0.1"}},
		{"remote_address", in.RemoteAddress, []string{"192.0.2.1"}},
	} {
		if !reflect.DeepEqual(tc.got, tc.want) {
			t.Errorf("input %s = %v, want prior value %v", tc.field, tc.got, tc.want)
		}
	}

	// The persisted synthetic state must carry those prior values, not
	// the create defaults.
	var m windowsFirewallRuleModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("persisted synthetic state must decode into a valid model: %v", d)
	}
	if m.DisplayName.ValueString() != "FW Acc Updated" {
		t.Errorf("persisted display_name = %q, want the changed value", m.DisplayName.ValueString())
	}
	for _, tc := range []struct{ field, got, want string }{
		{"description", m.Description.ValueString(), "prior description"},
		{"edge_traversal_policy", m.EdgeTraversalPolicy.ValueString(), "DeferToUser"},
		{"group", m.Group.ValueString(), "prior-group"},
		{"protocol", m.Protocol.ValueString(), "UDP"},
		{"program", m.Program.ValueString(), `C:\apps\prior.exe`},
		{"service", m.Service.ValueString(), "PriorSvc"},
		{"interface_type", m.InterfaceType.ValueString(), "Wireless"},
	} {
		if tc.got != tc.want {
			t.Errorf("persisted %s = %q, want prior value %q", tc.field, tc.got, tc.want)
		}
	}
	listStrings := func(elems []attr.Value) []string {
		out := make([]string, len(elems))
		for i, el := range elems {
			s, ok := el.(types.String)
			if !ok {
				t.Fatalf("persisted list element %d has type %T, want types.String", i, el)
			}
			out[i] = s.ValueString()
		}
		return out
	}
	for _, tc := range []struct {
		field string
		got   []attr.Value
		want  []string
	}{
		{"profile", m.Profile.Elements(), []string{"Domain", "Private"}},
		{"local_port", m.LocalPort.Elements(), []string{"5353"}},
		{"remote_port", m.RemotePort.Elements(), []string{"53"}},
		{"local_address", m.LocalAddress.Elements(), []string{"10.0.0.1"}},
		{"remote_address", m.RemoteAddress.Elements(), []string{"192.0.2.1"}},
	} {
		if got := listStrings(tc.got); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("persisted %s = %v, want prior value %v", tc.field, got, tc.want)
		}
	}
}

func TestFirewallRuleUpdate_NilNilClientResult_ErrorsWithoutPanic(t *testing.T) {
	// C2 on Update (#633): (nil, nil) from the client errors instead of
	// panicking, and the prior state is left untouched.
	fake := &fakeFwClient{} // Update returns (nil, nil)
	r := &windowsFirewallRuleResource{fw: fake}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	prior := tfsdk.State{
		Schema: schemaDef,
		Raw: fwObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "fw-acc"),
			"display_name": tftypes.NewValue(tftypes.String, "FW Acc"),
			"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
			"action":       tftypes.NewValue(tftypes.String, "Allow"),
			"policy_store": tftypes.NewValue(tftypes.String, "PersistentStore"),
		}),
	}
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: fwObj(map[string]tftypes.Value{
			"name":         tftypes.NewValue(tftypes.String, "fw-acc"),
			"display_name": tftypes.NewValue(tftypes.String, "FW Acc Updated"),
			"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
			"action":       tftypes.NewValue(tftypes.String, "Allow"),
			"policy_store": tftypes.NewValue(tftypes.String, "PersistentStore"),
		}),
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaDef, Raw: prior.Raw}}

	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag for a (nil, nil) client result")
	}
	if !strings.Contains(resp.Diagnostics[0].Detail(), "no state and no error") {
		t.Errorf("diag must explain the defensive guard, got: %s", resp.Diagnostics[0].Detail())
	}
	var m windowsFirewallRuleModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("prior state must remain decodable: %v", d)
	}
	if m.DisplayName.ValueString() != "FW Acc" {
		t.Errorf("(nil, nil) update must keep prior state untouched, display_name = %q", m.DisplayName.ValueString())
	}
}

// TestFirewallRuleCreate_ReadBackFailure_ExoticSyntheticState_PersistsValidModel
// probes the provider half of the synthetic projection (#633) with exotic but
// provider-reachable values: explicit non-default edge_traversal_policy, a
// multi-valued profile, exotic remote-address tokens (masked CIDR, bare host
// route, IPv6 range, restricted keyword), a parenthesised program path and
// the empty group/description shapes. The persisted model must decode into a
// valid model with no null/blank required-or-computed fields; the only null
// allowed is description (Optional-only, strOrNull of the empty synthetic
// description, exactly as for an observed rule with no description).
func TestFirewallRuleCreate_ReadBackFailure_ExoticSyntheticState_PersistsValidModel(t *testing.T) {
	fake := &fakeFwClient{
		createOut: &winclient.FirewallRuleState{
			Name:                "fw-acc",
			DisplayName:         "FW Acc",
			Description:         "", // observed-empty: provider maps to null
			Enabled:             false,
			Direction:           "Inbound",
			Action:              "Allow",
			Profile:             []string{"Domain", "Private"},
			EdgeTraversalPolicy: "DeferToUser",
			Group:               "", // observed-empty: known "" (no-group shape)
			PolicyStore:         "PersistentStore",
			Protocol:            "UDP",
			LocalPort:           []string{"5353"},
			RemotePort:          []string{"53"},
			LocalAddress:        []string{"Any"},
			RemoteAddress:       []string{"10.0.0.0/8", "192.0.2.1", "198.51.100.0/24", "2001:db8::1-2001:db8::5", "LocalSubnet6"},
			Program:             `C:\Program Files (x86)\app.exe`,
			Service:             "MSSQL$INSTANCE",
			InterfaceType:       "Wireless",
		},
		createErr: winclient.NewFirewallRuleError(
			winclient.FirewallRuleErrorUnknown,
			`firewall rule "fw-acc" was created in policy store "PersistentStore" but could not be read back`,
			errors.New("connection lost on read-back"),
			map[string]string{"name": "fw-acc", "policy_store": "PersistentStore"}),
	}
	r := &windowsFirewallRuleResource{fw: fake}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	strListVal := func(vals ...string) tftypes.Value {
		elems := make([]tftypes.Value, len(vals))
		for i, v := range vals {
			elems[i] = tftypes.NewValue(tftypes.String, v)
		}
		return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, elems)
	}
	plan := tfsdk.Plan{
		Schema: schemaDef,
		Raw: fwObj(map[string]tftypes.Value{
			"name":                  tftypes.NewValue(tftypes.String, "fw-acc"),
			"display_name":          tftypes.NewValue(tftypes.String, "FW Acc"),
			"enabled":               tftypes.NewValue(tftypes.Bool, false),
			"direction":             tftypes.NewValue(tftypes.String, "Inbound"),
			"action":                tftypes.NewValue(tftypes.String, "Allow"),
			"profile":               strListVal("Domain", "Private"),
			"edge_traversal_policy": tftypes.NewValue(tftypes.String, "DeferToUser"),
			"policy_store":          tftypes.NewValue(tftypes.String, "PersistentStore"),
			"protocol":              tftypes.NewValue(tftypes.String, "UDP"),
			"local_port":            strListVal("5353"),
			"remote_port":           strListVal("53"),
			"remote_address":        strListVal("10.0.0.1/8", "192.0.2.1/32", "198.51.100.0/255.255.255.0", "2001:db8::1-2001:db8::5", "LocalSubnet6"),
			"program":               tftypes.NewValue(tftypes.String, `C:\Program Files (x86)\app.exe`),
			"service":               tftypes.NewValue(tftypes.String, "MSSQL$INSTANCE"),
			"interface_type":        tftypes.NewValue(tftypes.String, "Wireless"),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: fwObj(nil)},
	}

	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from the read-back failure")
	}
	if !strings.Contains(resp.Diagnostics[0].Detail(), "could not be read back") {
		t.Errorf("diag must carry the created-but-not-read-back message, got: %s", resp.Diagnostics[0].Detail())
	}
	var m windowsFirewallRuleModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("persisted exotic synthetic state must decode into a valid model: %v", d)
	}
	if m.ID.ValueString() != "fw-acc" || m.Name.ValueString() != "fw-acc" {
		t.Errorf("persisted (tainted) identity = id=%q name=%q", m.ID.ValueString(), m.Name.ValueString())
	}
	for field, v := range map[string]types.String{
		"display_name":          m.DisplayName,
		"direction":             m.Direction,
		"action":                m.Action,
		"policy_store":          m.PolicyStore,
		"edge_traversal_policy": m.EdgeTraversalPolicy,
		"program":               m.Program,
		"service":               m.Service,
		"interface_type":        m.InterfaceType,
	} {
		if v.IsNull() || v.IsUnknown() || v.ValueString() == "" {
			t.Errorf("persisted %s must be a known non-empty value, got null=%v unknown=%v %q", field, v.IsNull(), v.IsUnknown(), v.ValueString())
		}
	}
	if m.Protocol.IsNull() || m.Protocol.ValueString() != "UDP" {
		t.Errorf("persisted protocol = %q (null=%v), want UDP", m.Protocol.ValueString(), m.Protocol.IsNull())
	}
	if m.EdgeTraversalPolicy.ValueString() != "DeferToUser" {
		t.Errorf("persisted edge_traversal_policy = %q, want explicit DeferToUser preserved", m.EdgeTraversalPolicy.ValueString())
	}
	if m.Enabled.IsNull() || m.Enabled.ValueBool() {
		t.Errorf("persisted enabled must be known false, got null=%v value=%v", m.Enabled.IsNull(), m.Enabled.ValueBool())
	}
	// Empty synthetic description/group are the observed shapes for a rule
	// without them: description is Optional-only so null is valid; group is
	// Optional+Computed and persists as a known "" (never null).
	if !m.Description.IsNull() {
		t.Errorf("persisted description must be null for the empty synthetic description, got %q", m.Description.ValueString())
	}
	if m.Group.IsNull() || m.Group.ValueString() != "" {
		t.Errorf("persisted group must be a known empty string, got null=%v %q", m.Group.IsNull(), m.Group.ValueString())
	}

	listStrings := func(field string, elems []attr.Value) []string {
		out := make([]string, len(elems))
		for i, el := range elems {
			s, ok := el.(types.String)
			if !ok {
				t.Fatalf("persisted %s element %d has type %T, want types.String", field, i, el)
			}
			out[i] = s.ValueString()
		}
		return out
	}
	for field, tc := range map[string]struct {
		got  []attr.Value
		want []string
	}{
		"profile":        {m.Profile.Elements(), []string{"Domain", "Private"}},
		"local_port":     {m.LocalPort.Elements(), []string{"5353"}},
		"remote_port":    {m.RemotePort.Elements(), []string{"53"}},
		"local_address":  {m.LocalAddress.Elements(), []string{"Any"}},
		"remote_address": {m.RemoteAddress.Elements(), []string{"10.0.0.0/8", "192.0.2.1", "198.51.100.0/24", "2001:db8::1-2001:db8::5", "LocalSubnet6"}},
	} {
		if strings.Join(listStrings(field, tc.got), "|") != strings.Join(tc.want, "|") {
			t.Errorf("persisted %s = %v, want %v", field, listStrings(field, tc.got), tc.want)
		}
		for _, el := range listStrings(field, tc.got) {
			if strings.TrimSpace(el) == "" {
				t.Errorf("persisted %s contains a blank element %q (invalid model)", field, el)
			}
		}
	}
	if m.Profile.IsNull() || m.Profile.IsUnknown() || len(m.Profile.Elements()) == 0 {
		t.Errorf("persisted profile must be a known non-empty list, got null=%v unknown=%v len=%d", m.Profile.IsNull(), m.Profile.IsUnknown(), len(m.Profile.Elements()))
	}
	if m.LocalPort.IsNull() || m.RemotePort.IsNull() {
		t.Error("persisted local_port/remote_port must not be null")
	}
}

func TestFirewallRuleImportState_SetsTypedNullTimeouts(t *testing.T) {
	// ImportState full-Sets a model with no prior timeouts. The zero
	// timeouts.Value carries no attribute types and is rejected by the
	// framework on Set (the scheduled_task import failure mode); this
	// exercises the real handler so fwNullTimeouts() must carry the
	// schema's types or the test fails with error diagnostics.
	fake := &fakeFwClient{readOut: &winclient.FirewallRuleState{
		Name: "fw-acc", DisplayName: "FW Acc", Enabled: true,
		Direction: "Inbound", Action: "Allow", PolicyStore: "PersistentStore",
	}}
	r := &windowsFirewallRuleResource{fw: fake}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: fwObj(nil)},
	}

	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "fw-acc"}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState: unexpected diags: %v", resp.Diagnostics)
	}
	var m windowsFirewallRuleModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if m.ID.ValueString() != "fw-acc" || m.Name.ValueString() != "fw-acc" {
		t.Errorf("import state = id=%q name=%q", m.ID.ValueString(), m.Name.ValueString())
	}
	if !m.Timeouts.IsNull() {
		t.Errorf("imported timeouts should be null, got %v", m.Timeouts.Object)
	}
}

func TestFirewallRuleImportState_NotFound(t *testing.T) {
	// A missing rule must fail the import with a NotFound diagnostic,
	// not seed state for a rule that does not exist.
	fake := &fakeFwClient{readOut: nil}
	r := &windowsFirewallRuleResource{fw: fake}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: fwObj(nil)},
	}

	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "gone-rule"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("import of a missing firewall rule must fail")
	}
}

func TestFirewallRuleImportState_WildcardID_RejectedBeforeRead(t *testing.T) {
	// #543: an import ID whose name contains PowerShell wildcard
	// characters must fail with "Invalid import ID" before any remote
	// Read, in both the bare-name and <policy_store>/<name> forms. The
	// fake would happily return a rule if Read were called, so a zero
	// readCalls proves the rejection happened first.
	for _, id := range []string{
		"ZZZ*", "a?b", "[abc]", "a`b",
		"PersistentStore/ZZZ*", "PersistentStore/a?b", "PersistentStore/[abc]", "PersistentStore/a`b",
	} {
		t.Run(id, func(t *testing.T) {
			fake := &fakeFwClient{readOut: &winclient.FirewallRuleState{
				Name: "fw-acc", DisplayName: "FW Acc", Enabled: true,
				Direction: "Inbound", Action: "Allow", PolicyStore: "PersistentStore",
			}}
			r := &windowsFirewallRuleResource{fw: fake}

			schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
			resp := &resource.ImportStateResponse{
				State: tfsdk.State{Schema: schemaDef, Raw: fwObj(nil)},
			}

			r.ImportState(context.Background(), resource.ImportStateRequest{ID: id}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("import ID %q must fail", id)
			}
			if !strings.Contains(resp.Diagnostics[0].Summary(), "Invalid import ID") {
				t.Errorf("import ID %q summary = %q, want Invalid import ID", id, resp.Diagnostics[0].Summary())
			}
			if fake.readCalls != 0 {
				t.Errorf("import ID %q: Read called %d times, want 0 (rejection must precede the remote read)", id, fake.readCalls)
			}
		})
	}
}

// deadlineFwReadClient captures the ctx deadline seen by the import Read.
type deadlineFwReadClient struct {
	fakeFwClient
	deadline time.Time
	ok       bool
}

func (f *deadlineFwReadClient) Read(ctx context.Context, _, _ string) (*winclient.FirewallRuleState, error) {
	f.deadline, f.ok = ctx.Deadline()
	return f.readOut, f.readErr
}

func TestFirewallRuleImportState_BoundedByDefaultTimeout(t *testing.T) {
	// The import verify Read runs under a deadline derived from the
	// resource default (no prior state exists to carry timeouts.read).
	fake := &deadlineFwReadClient{fakeFwClient: fakeFwClient{readOut: &winclient.FirewallRuleState{
		Name: "fw-acc", DisplayName: "FW Acc", Enabled: true,
		Direction: "Inbound", Action: "Allow", PolicyStore: "PersistentStore",
	}}}
	r := &windowsFirewallRuleResource{fw: fake}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: schemaDef, Raw: fwObj(nil)},
	}

	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "fw-acc"}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState: unexpected diags: %v", resp.Diagnostics)
	}
	if !fake.ok {
		t.Fatal("ImportState ran without a context deadline; the verify Read is not timeout-bound")
	}
	if remaining := time.Until(fake.deadline); remaining <= 0 || remaining > firewallRuleDefaultTimeout {
		t.Errorf("ImportState deadline in %v, want (0, %v]", remaining, firewallRuleDefaultTimeout)
	}
}

func TestFirewallRuleDelete_NotFound_Idempotent(t *testing.T) {
	fake := &fakeFwClient{deleteErr: winclient.NewFirewallRuleError(
		winclient.FirewallRuleErrorNotFound, "rule not found", nil, nil)}
	r := &windowsFirewallRuleResource{fw: fake}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	state := tfsdk.State{Schema: schemaDef, Raw: fwObj(map[string]tftypes.Value{
		"name":         tftypes.NewValue(tftypes.String, "gone-rule"),
		"policy_store": tftypes.NewValue(tftypes.String, "PersistentStore"),
	})}
	resp := &resource.DeleteResponse{}

	r.Delete(context.Background(), resource.DeleteRequest{State: state}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete of a missing rule should be a no-op, got: %v", resp.Diagnostics)
	}
}

func TestFirewallRuleDelete_PermissionDenied(t *testing.T) {
	fake := &fakeFwClient{deleteErr: winclient.NewFirewallRuleError(
		winclient.FirewallRuleErrorPermission, "access denied", nil, nil)}
	r := &windowsFirewallRuleResource{fw: fake}

	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	state := tfsdk.State{Schema: schemaDef, Raw: fwObj(map[string]tftypes.Value{
		"name":         tftypes.NewValue(tftypes.String, "fw-acc"),
		"policy_store": tftypes.NewValue(tftypes.String, "PersistentStore"),
	})}
	resp := &resource.DeleteResponse{}

	r.Delete(context.Background(), resource.DeleteRequest{State: state}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for delete failure")
	}
}

// TestFirewallPortSyntaxValidator pins the #324 plan-time port grammar on
// local_port/remote_port: `Any` (any case), a single numeric port, or a
// numeric range. Anything else (addresses, service names, malformed ranges)
// must fail at plan time; protocol scoping stays in CV-2.
func TestFirewallPortSyntaxValidator(t *testing.T) {
	s := windowsFirewallRuleSchemaDefinition(context.Background())
	for _, key := range []string{"local_port", "remote_port"} {
		a, ok := s.Attributes[key].(schema.ListAttribute)
		if !ok {
			t.Fatalf("%s: expected schema.ListAttribute, got %T", key, s.Attributes[key])
		}
		if len(a.Validators) == 0 {
			t.Fatalf("%s must carry a port-syntax validator (#324)", key)
		}
		run := func(vals ...string) diag.Diagnostics {
			elems := make([]attr.Value, len(vals))
			for i, v := range vals {
				elems[i] = types.StringValue(v)
			}
			req := schemavalidator.ListRequest{
				Path:        path.Root(key),
				ConfigValue: types.ListValueMust(types.StringType, elems),
			}
			resp := &schemavalidator.ListResponse{}
			for _, v := range a.Validators {
				v.ValidateList(context.Background(), req, resp)
			}
			return resp.Diagnostics
		}
		for _, good := range []string{"Any", "any", "ANY", "80", "443", "0", "65535", "8000-8100"} {
			if d := run(good); d.HasError() {
				t.Errorf("%s %q should pass, got %v", key, good, d)
			}
		}
		if d := run("80", "443", "Any"); d.HasError() {
			t.Errorf("%s mixed valid ports should pass, got %v", key, d)
		}
		for _, bad := range []string{"", "http", "80-", "-80", "80-abc", "1.2.3.4/24", "80,443", "Dynamic"} {
			if d := run(bad); !d.HasError() {
				t.Errorf("%s %q should be rejected", key, bad)
			}
		}
	}
}

// TestFirewallRuleNameSchemaValidator_Wildcards pins the #543 plan-time
// rejection on the name attribute itself: wildcards in any of the schema
// validators (not just the dedicated one) must fail, literal names pass.
func TestFirewallRuleNameSchemaValidator_Wildcards(t *testing.T) {
	s := windowsFirewallRuleSchemaDefinition(context.Background())
	a, ok := s.Attributes["name"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("name: expected schema.StringAttribute, got %T", s.Attributes["name"])
	}
	if len(a.Validators) == 0 {
		t.Fatal("name must carry validators")
	}
	run := func(val string) diag.Diagnostics {
		req := schemavalidator.StringRequest{
			Path:        path.Root("name"),
			ConfigValue: types.StringValue(val),
		}
		resp := &schemavalidator.StringResponse{}
		for _, v := range a.Validators {
			v.ValidateString(context.Background(), req, resp)
		}
		return resp.Diagnostics
	}
	for _, good := range []string{
		"tf-acc-fw-allow-8080",
		"TEST-RULE-01",
		"{8B2C4D6E-1234-4ABC-9DEF-0123456789AB}",
	} {
		if d := run(good); d.HasError() {
			t.Errorf("name %q should pass, got %v", good, d)
		}
	}
	for _, bad := range []string{"ZZZ*", "a?b", "[abc]", "a[b", "a]b", "a`b", "`id`"} {
		if d := run(bad); !d.HasError() {
			t.Errorf("name %q should be rejected", bad)
		}
	}
}

// ---------------------------------------------------------------------------
// ModifyPlan — fold semantically-equal spellings toward prior state (F08)
// ---------------------------------------------------------------------------

// fwStrList builds a tftypes string-list value for fwObj overrides.
func fwStrList(vals ...string) tftypes.Value {
	elems := make([]tftypes.Value, len(vals))
	for i, v := range vals {
		elems[i] = tftypes.NewValue(tftypes.String, v)
	}
	return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, elems)
}

// fwModifyPlan runs ModifyPlan with the given plan/state raw values and
// returns the resulting plan model.
func fwModifyPlan(t *testing.T, planRaw, stateRaw tftypes.Value) windowsFirewallRuleModel {
	t.Helper()
	r := &windowsFirewallRuleResource{}
	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	ctx := context.Background()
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
	var got windowsFirewallRuleModel
	if d := resp.Plan.Get(ctx, &got); d.HasError() {
		t.Fatalf("plan Get: %v", d)
	}
	return got
}

// fwListStrings extracts raw strings from a firewallCanonicalListValue.
func fwListStrings(t *testing.T, v firewallCanonicalListValue) []string {
	t.Helper()
	var elems []types.String
	if d := v.ElementsAs(context.Background(), &elems, false); d.HasError() {
		t.Fatalf("ElementsAs: %v", d)
	}
	out := make([]string, len(elems))
	for i, el := range elems {
		out[i] = el.ValueString()
	}
	return out
}

// Post-import shape (F08): verbatim config spellings in the plan vs the
// canonical Windows spelling in the prior state must fold to the prior so
// the next plan is empty.
func TestFirewallRuleModifyPlan_SemanticallyEqualFoldsToPrior(t *testing.T) {
	planRaw := fwObj(map[string]tftypes.Value{
		"name":           tftypes.NewValue(tftypes.String, "fw-f08"),
		"display_name":   tftypes.NewValue(tftypes.String, "FW F08"),
		"direction":      tftypes.NewValue(tftypes.String, "Inbound"),
		"action":         tftypes.NewValue(tftypes.String, "Allow"),
		"protocol":       tftypes.NewValue(tftypes.String, "udp"),
		"local_port":     fwStrList("55302", "55301"),
		"remote_address": fwStrList("any"),
	})
	stateRaw := fwObj(map[string]tftypes.Value{
		"name":           tftypes.NewValue(tftypes.String, "fw-f08"),
		"display_name":   tftypes.NewValue(tftypes.String, "FW F08"),
		"direction":      tftypes.NewValue(tftypes.String, "Inbound"),
		"action":         tftypes.NewValue(tftypes.String, "Allow"),
		"protocol":       tftypes.NewValue(tftypes.String, "UDP"),
		"local_port":     fwStrList("55301", "55302"),
		"remote_address": fwStrList("Any"),
	})

	got := fwModifyPlan(t, planRaw, stateRaw)

	if got.Protocol.ValueString() != "UDP" {
		t.Errorf("protocol not folded to prior: got %q want %q", got.Protocol.ValueString(), "UDP")
	}
	if gotLocal := fwListStrings(t, got.LocalPort); !reflect.DeepEqual(gotLocal, []string{"55301", "55302"}) {
		t.Errorf("local_port not folded to prior order: got %v", gotLocal)
	}
	if gotRemote := fwListStrings(t, got.RemoteAddress); !reflect.DeepEqual(gotRemote, []string{"Any"}) {
		t.Errorf("remote_address not folded to prior: got %v", gotRemote)
	}
}

// #559: keyword casing folds to prior state so an imported system
// rule (LocalSubnet4 / RPCEPMap host spellings) converges with
// any-casing configuration at the provider level, not only in the
// winclient canonicaliser.
func TestFirewallRuleModifyPlan_KeywordCasingFoldsToPrior(t *testing.T) {
	planRaw := fwObj(map[string]tftypes.Value{
		"name":           tftypes.NewValue(tftypes.String, "fw-kw"),
		"display_name":   tftypes.NewValue(tftypes.String, "FW KW"),
		"direction":      tftypes.NewValue(tftypes.String, "Inbound"),
		"action":         tftypes.NewValue(tftypes.String, "Allow"),
		"protocol":       tftypes.NewValue(tftypes.String, "TCP"),
		"local_port":     fwStrList("rpc-epmap"),
		"remote_address": fwStrList("localsubnet4"),
	})
	stateRaw := fwObj(map[string]tftypes.Value{
		"name":           tftypes.NewValue(tftypes.String, "fw-kw"),
		"display_name":   tftypes.NewValue(tftypes.String, "FW KW"),
		"direction":      tftypes.NewValue(tftypes.String, "Inbound"),
		"action":         tftypes.NewValue(tftypes.String, "Allow"),
		"protocol":       tftypes.NewValue(tftypes.String, "TCP"),
		"local_port":     fwStrList("RPCEPMap"),
		"remote_address": fwStrList("LocalSubnet4"),
	})

	got := fwModifyPlan(t, planRaw, stateRaw)

	if gotLocal := fwListStrings(t, got.LocalPort); !reflect.DeepEqual(gotLocal, []string{"RPCEPMap"}) {
		t.Errorf("local_port keyword casing not folded to prior: got %v", gotLocal)
	}
	if gotRemote := fwListStrings(t, got.RemoteAddress); !reflect.DeepEqual(gotRemote, []string{"LocalSubnet4"}) {
		t.Errorf("remote_address keyword casing not folded to prior: got %v", gotRemote)
	}
}

// Genuinely different values must flow through untouched — folding must never
// hide a real change.
func TestFirewallRuleModifyPlan_GenuineChangeUntouched(t *testing.T) {
	planRaw := fwObj(map[string]tftypes.Value{
		"name":         tftypes.NewValue(tftypes.String, "fw-f08"),
		"display_name": tftypes.NewValue(tftypes.String, "FW F08"),
		"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
		"action":       tftypes.NewValue(tftypes.String, "Allow"),
		"protocol":     tftypes.NewValue(tftypes.String, "TCP"),
		"local_port":   fwStrList("80"),
	})
	stateRaw := fwObj(map[string]tftypes.Value{
		"name":         tftypes.NewValue(tftypes.String, "fw-f08"),
		"display_name": tftypes.NewValue(tftypes.String, "FW F08"),
		"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
		"action":       tftypes.NewValue(tftypes.String, "Allow"),
		"protocol":     tftypes.NewValue(tftypes.String, "UDP"),
		"local_port":   fwStrList("55301", "55302"),
	})

	got := fwModifyPlan(t, planRaw, stateRaw)

	if got.Protocol.ValueString() != "TCP" {
		t.Errorf("protocol change must not fold: got %q want %q", got.Protocol.ValueString(), "TCP")
	}
	if gotLocal := fwListStrings(t, got.LocalPort); !reflect.DeepEqual(gotLocal, []string{"80"}) {
		t.Errorf("local_port change must not fold: got %v", gotLocal)
	}
}

// Create (null prior) and destroy (null plan) must be no-ops without
// diagnostics.
func TestFirewallRuleModifyPlan_NullPlanOrStateSkipped(t *testing.T) {
	r := &windowsFirewallRuleResource{}
	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	ctx := context.Background()

	empty := fwObj(map[string]tftypes.Value{
		"name": tftypes.NewValue(tftypes.String, "fw-f08"),
	})
	nullRaw := tftypes.NewValue(fwObjectType(), nil)

	for _, tc := range []struct {
		name  string
		plan  tftypes.Value
		state tftypes.Value
	}{
		{"create", empty.Copy(), nullRaw.Copy()},
		{"destroy", nullRaw.Copy(), empty.Copy()},
	} {
		resp := &resource.ModifyPlanResponse{
			Plan: tfsdk.Plan{Schema: schemaDef, Raw: tc.plan.Copy()},
		}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			Plan:  tfsdk.Plan{Schema: schemaDef, Raw: tc.plan.Copy()},
			State: tfsdk.State{Schema: schemaDef, Raw: tc.state.Copy()},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("%s: ModifyPlan diagnostics: %v", tc.name, resp.Diagnostics)
		}
	}
}

// A Null/Unknown element must never fold: foldFirewallListValue aligns with
// ListSemanticEquals.toRaw and returns (planned,false) so the plan stays
// untouched.
func TestFirewallRuleModifyPlan_UnknownElementUnchanged(t *testing.T) {
	unknownElem := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	planLocal := tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{
		tftypes.NewValue(tftypes.String, "80"),
		unknownElem,
	})
	planRaw := fwObj(map[string]tftypes.Value{
		"name":         tftypes.NewValue(tftypes.String, "fw-f08"),
		"display_name": tftypes.NewValue(tftypes.String, "FW F08"),
		"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
		"action":       tftypes.NewValue(tftypes.String, "Allow"),
		"protocol":     tftypes.NewValue(tftypes.String, "TCP"),
		"local_port":   planLocal,
	})
	stateRaw := fwObj(map[string]tftypes.Value{
		"name":         tftypes.NewValue(tftypes.String, "fw-f08"),
		"display_name": tftypes.NewValue(tftypes.String, "FW F08"),
		"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
		"action":       tftypes.NewValue(tftypes.String, "Allow"),
		"protocol":     tftypes.NewValue(tftypes.String, "TCP"),
		"local_port":   fwStrList("80"),
	})

	got := fwModifyPlan(t, planRaw, stateRaw)

	elems := got.LocalPort.Elements()
	if len(elems) != 2 {
		t.Fatalf("local_port with unknown element must not fold: got %d elements, want 2", len(elems))
	}
	foundUnknown := false
	for _, e := range elems {
		s, ok := e.(types.String)
		if !ok {
			t.Fatalf("local_port element %T, want types.String", e)
		}
		if s.IsUnknown() {
			foundUnknown = true
		}
	}
	if !foundUnknown {
		t.Error("local_port unknown element must survive ModifyPlan untouched")
	}
}

// Numeric protocol spellings fold toward prior state ("6" vs "TCP").
func TestFirewallRuleModifyPlan_ProtocolNumericFoldsToPrior(t *testing.T) {
	planRaw := fwObj(map[string]tftypes.Value{
		"name":         tftypes.NewValue(tftypes.String, "fw-f08"),
		"display_name": tftypes.NewValue(tftypes.String, "FW F08"),
		"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
		"action":       tftypes.NewValue(tftypes.String, "Allow"),
		"protocol":     tftypes.NewValue(tftypes.String, "6"),
	})
	stateRaw := fwObj(map[string]tftypes.Value{
		"name":         tftypes.NewValue(tftypes.String, "fw-f08"),
		"display_name": tftypes.NewValue(tftypes.String, "FW F08"),
		"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
		"action":       tftypes.NewValue(tftypes.String, "Allow"),
		"protocol":     tftypes.NewValue(tftypes.String, "TCP"),
	})

	got := fwModifyPlan(t, planRaw, stateRaw)

	if got.Protocol.ValueString() != "TCP" {
		t.Errorf("protocol %q must fold to prior %q, got %q", "6", "TCP", got.Protocol.ValueString())
	}
}

// Degenerate ranges collapse and duplicates vanish before comparison, so the
// plan folds to the prior canonical order.
func TestFirewallRuleModifyPlan_DegenerateRangeDedupFoldsToPrior(t *testing.T) {
	planRaw := fwObj(map[string]tftypes.Value{
		"name":         tftypes.NewValue(tftypes.String, "fw-f08"),
		"display_name": tftypes.NewValue(tftypes.String, "FW F08"),
		"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
		"action":       tftypes.NewValue(tftypes.String, "Allow"),
		"protocol":     tftypes.NewValue(tftypes.String, "TCP"),
		"local_port":   fwStrList("55014-55014", "80", "80"),
	})
	stateRaw := fwObj(map[string]tftypes.Value{
		"name":         tftypes.NewValue(tftypes.String, "fw-f08"),
		"display_name": tftypes.NewValue(tftypes.String, "FW F08"),
		"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
		"action":       tftypes.NewValue(tftypes.String, "Allow"),
		"protocol":     tftypes.NewValue(tftypes.String, "TCP"),
		"local_port":   fwStrList("80", "55014"),
	})

	got := fwModifyPlan(t, planRaw, stateRaw)

	if gotLocal := fwListStrings(t, got.LocalPort); !reflect.DeepEqual(gotLocal, []string{"80", "55014"}) {
		t.Errorf("degenerate/dedup local_port must fold to prior order: got %v", gotLocal)
	}
}

// #655: non-canonical address spellings in config (expanded/uppercase
// IPv6, unmasked CIDR, expanded IPv4-mapped range endpoints) fold to
// the prior canonical state, so the post-import plan stays empty.
func TestFirewallRuleModifyPlan_NonCanonicalAddressSpellingsFoldToPrior(t *testing.T) {
	planRaw := fwObj(map[string]tftypes.Value{
		"name":           tftypes.NewValue(tftypes.String, "fw-655"),
		"display_name":   tftypes.NewValue(tftypes.String, "FW 655"),
		"direction":      tftypes.NewValue(tftypes.String, "Inbound"),
		"action":         tftypes.NewValue(tftypes.String, "Allow"),
		"protocol":       tftypes.NewValue(tftypes.String, "TCP"),
		"remote_address": fwStrList("2001:0DB8::1", "10.0.0.1/8", "::ffff:c000:201-::ffff:c000:210"),
	})
	stateRaw := fwObj(map[string]tftypes.Value{
		"name":           tftypes.NewValue(tftypes.String, "fw-655"),
		"display_name":   tftypes.NewValue(tftypes.String, "FW 655"),
		"direction":      tftypes.NewValue(tftypes.String, "Inbound"),
		"action":         tftypes.NewValue(tftypes.String, "Allow"),
		"protocol":       tftypes.NewValue(tftypes.String, "TCP"),
		"remote_address": fwStrList("::ffff:192.0.2.1-::ffff:192.0.2.16", "10.0.0.0/8", "2001:db8::1"),
	})

	got := fwModifyPlan(t, planRaw, stateRaw)

	want := []string{"::ffff:192.0.2.1-::ffff:192.0.2.16", "10.0.0.0/8", "2001:db8::1"}
	if gotRemote := fwListStrings(t, got.RemoteAddress); !reflect.DeepEqual(gotRemote, want) {
		t.Errorf("non-canonical remote_address spellings must fold to prior: got %v, want %v", gotRemote, want)
	}
}

// ---------------------------------------------------------------------------
// Management-path guard (#544)
// ---------------------------------------------------------------------------

func fwDiagText(diags diag.Diagnostics) string {
	var sb strings.Builder
	for _, d := range diags {
		sb.WriteString(d.Summary())
		sb.WriteString("\n")
		sb.WriteString(d.Detail())
		sb.WriteString("\n")
	}
	return sb.String()
}

func TestFirewallRuleSchema_UnsafeSkipDefaults(t *testing.T) {
	a, ok := windowsFirewallRuleSchemaDefinition(context.Background()).Attributes["unsafe_skip_management_check"].(schema.BoolAttribute)
	if !ok {
		t.Fatalf("unsafe_skip_management_check must be a schema.BoolAttribute")
	}
	if !a.Optional || !a.Computed || a.Default == nil {
		t.Error("unsafe_skip_management_check must be Optional+Computed with a default")
	}
}

func TestFirewallRuleCreate_GuardRefusals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kind  winclient.FirewallRuleErrorKind
		check string
	}{
		{"at risk", winclient.FirewallRuleErrorMgmtAtRisk, "management_path_at_risk"},
		{"unknown", winclient.FirewallRuleErrorMgmtUnknown, "management_path_unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeFwClient{createErr: winclient.NewFirewallRuleError(tc.kind,
				"refusing create of firewall rule \"LOCKOUT\". Set unsafe_skip_management_check = true to proceed anyway.", nil, nil)}
			r := &windowsFirewallRuleResource{fw: fake}
			schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
			plan := tfsdk.Plan{Schema: schemaDef, Raw: fwObj(map[string]tftypes.Value{
				"name":         tftypes.NewValue(tftypes.String, "LOCKOUT"),
				"display_name": tftypes.NewValue(tftypes.String, "Lockout"),
				"direction":    tftypes.NewValue(tftypes.String, "Inbound"),
				"action":       tftypes.NewValue(tftypes.String, "Block"),
			})}
			resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaDef, Raw: fwObj(nil)}}

			r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatal("expected a guard diagnostic")
			}
			joined := fwDiagText(resp.Diagnostics)
			if !strings.Contains(joined, tc.check) || !strings.Contains(joined, "unsafe_skip_management_check") {
				t.Errorf("refusal diagnostic must name %q and the escape hatch, got:\n%s", tc.check, joined)
			}
			if fake.createIn.UnsafeSkipManagementCheck {
				t.Error("plan unsafe_skip_management_check=false must reach the client as false")
			}
		})
	}
}

func TestFirewallRuleCreate_UnsafeSkipThreaded(t *testing.T) {
	fake := &fakeFwClient{createOut: &winclient.FirewallRuleState{
		Name: "fw-acc", DisplayName: "FW Acc", Enabled: true,
		Direction: "Inbound", Action: "Block", PolicyStore: "PersistentStore",
	}}
	r := &windowsFirewallRuleResource{fw: fake}
	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	plan := tfsdk.Plan{Schema: schemaDef, Raw: fwObj(map[string]tftypes.Value{
		"name":                         tftypes.NewValue(tftypes.String, "fw-acc"),
		"display_name":                 tftypes.NewValue(tftypes.String, "FW Acc"),
		"direction":                    tftypes.NewValue(tftypes.String, "Inbound"),
		"action":                       tftypes.NewValue(tftypes.String, "Block"),
		"unsafe_skip_management_check": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaDef, Raw: fwObj(nil)}}

	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create: %v", resp.Diagnostics)
	}
	if !fake.createIn.UnsafeSkipManagementCheck {
		t.Error("plan unsafe_skip_management_check must flow to the client Create input")
	}
	var m windowsFirewallRuleModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !m.UnsafeSkipManagementCheck.ValueBool() {
		t.Error("unsafe_skip_management_check must be preserved in state")
	}
}

func TestFirewallRuleUpdate_UnsafeSkipThreaded(t *testing.T) {
	fake := &fakeFwClient{updateOut: &winclient.FirewallRuleState{
		Name: "fw-acc", DisplayName: "FW Acc", Enabled: true,
		Direction: "Inbound", Action: "Allow", PolicyStore: "PersistentStore",
	}}
	r := &windowsFirewallRuleResource{fw: fake}
	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	raw := fwObj(map[string]tftypes.Value{
		"name":                         tftypes.NewValue(tftypes.String, "fw-acc"),
		"display_name":                 tftypes.NewValue(tftypes.String, "FW Acc"),
		"direction":                    tftypes.NewValue(tftypes.String, "Inbound"),
		"action":                       tftypes.NewValue(tftypes.String, "Allow"),
		"policy_store":                 tftypes.NewValue(tftypes.String, "PersistentStore"),
		"unsafe_skip_management_check": tftypes.NewValue(tftypes.Bool, true),
	})
	prior := tfsdk.State{Schema: schemaDef, Raw: raw}
	plan := tfsdk.Plan{Schema: schemaDef, Raw: raw}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaDef, Raw: raw}}

	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update: %v", resp.Diagnostics)
	}
	if !fake.updateIn.UnsafeSkipManagementCheck {
		t.Error("plan unsafe_skip_management_check must flow to the client Update input")
	}
	var m windowsFirewallRuleModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !m.UnsafeSkipManagementCheck.ValueBool() {
		t.Error("unsafe_skip_management_check must be preserved in state")
	}
}

func TestFirewallRuleDelete_UnsafeSkipThreaded(t *testing.T) {
	fake := &fakeFwClient{}
	r := &windowsFirewallRuleResource{fw: fake}
	schemaDef := windowsFirewallRuleSchemaDefinition(context.Background())
	state := tfsdk.State{Schema: schemaDef, Raw: fwObj(map[string]tftypes.Value{
		"name":                         tftypes.NewValue(tftypes.String, "fw-acc"),
		"policy_store":                 tftypes.NewValue(tftypes.String, "PersistentStore"),
		"unsafe_skip_management_check": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp := &resource.DeleteResponse{}

	r.Delete(context.Background(), resource.DeleteRequest{State: state}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete: %v", resp.Diagnostics)
	}
	if !fake.deleteUnsafe {
		t.Error("state unsafe_skip_management_check must flow to the client Delete call")
	}
}
