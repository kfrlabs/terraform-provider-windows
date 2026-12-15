// Package provider — unit tests for windows_language_pack data source.
//
// These tests exercise the data source Metadata, Schema, Configure, and Read
// handlers without SSH. The fakeLanguagePackClient, okLanguagePackState, and
// langPackDiagSummaries helpers are defined in resource_windows_language_pack_test.go
// (same package) and reused here.
//
// Edge cases covered:
//
//	Metadata     — returns "windows_language_pack"
//	Schema       — 23 attributes present, language Required, id Computed
//	Configure    — nil (no-op) / wrong type (error)
//	Read (happy) — State -> TF mapping incl id=language, lists, computed flags
//	Read (nil lists) — nil UserUILanguages/InputMethods become empty lists
//	Read (not found) — (nil, nil) and ErrLanguagePackNotFound both surface a
//	                   not_found diagnostic (never state-clear like the resource)
//	Read (error) — unknown/timeout and invalid tag produce diagnostics
package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// dsLP tftypes helpers — mirror the windows_language_pack data source schema
// (no remove_unused_languages, no timeouts block).
// ---------------------------------------------------------------------------

func dsLangPackObjectType() tftypes.Object {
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
		"installed":                 tftypes.Bool,
		"capability_name":           tftypes.String,
		"system_ui_language":        tftypes.String,
		"user_ui_languages":         langPackListType,
		"input_methods":             langPackListType,
		"speech_installed":          tftypes.Bool,
		"handwriting_installed":     tftypes.Bool,
		"ocr_installed":             tftypes.Bool,
		"reboot_required":           tftypes.Bool,
	}}
}

func dsLangPackObjBase() map[string]tftypes.Value {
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
		"installed":                 tftypes.NewValue(tftypes.Bool, nil),
		"capability_name":           tftypes.NewValue(tftypes.String, nil),
		"system_ui_language":        tftypes.NewValue(tftypes.String, nil),
		"user_ui_languages":         langPackNullList(),
		"input_methods":             langPackNullList(),
		"speech_installed":          tftypes.NewValue(tftypes.Bool, nil),
		"handwriting_installed":     tftypes.NewValue(tftypes.Bool, nil),
		"ocr_installed":             tftypes.NewValue(tftypes.Bool, nil),
		"reboot_required":           tftypes.NewValue(tftypes.Bool, nil),
	}
}

func dsLangPackObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := dsLangPackObjBase()
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(dsLangPackObjectType(), base)
}

func dsLangPackSchema() datasourceschema.Schema {
	ds := &windowsLanguagePackDataSource{}
	resp := &datasource.SchemaResponse{}
	ds.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	return resp.Schema
}

func dsLangPackConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{
		Schema: dsLangPackSchema(),
		Raw:    dsLangPackObj(overrides),
	}
}

func dsLangPackRead(t *testing.T, fake *fakeLanguagePackClient, overrides map[string]tftypes.Value) datasource.ReadResponse {
	t.Helper()
	ds := &windowsLanguagePackDataSource{client: fake}
	req := datasource.ReadRequest{Config: dsLangPackConfig(t, overrides)}
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsLangPackSchema()}}
	ds.Read(context.Background(), req, resp)
	return *resp
}

// ---------------------------------------------------------------------------
// Metadata + Schema
// ---------------------------------------------------------------------------

func TestLanguagePackDataSource_Metadata(t *testing.T) {
	ds := &windowsLanguagePackDataSource{}
	req := datasource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &datasource.MetadataResponse{}
	ds.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_language_pack" {
		t.Errorf("TypeName = %q, want windows_language_pack", resp.TypeName)
	}
}

func TestLanguagePackDataSource_Schema_HasAttributes(t *testing.T) {
	s := dsLangPackSchema()
	want := []string{
		"id", "language", "type", "source", "install_via_capability",
		"set_as_system_ui_language", "set_as_user_ui_language", "user",
		"input_method", "add_input_method", "regional_format", "install_speech",
		"install_handwriting", "install_ocr", "installed", "capability_name",
		"system_ui_language", "user_ui_languages", "input_methods",
		"speech_installed", "handwriting_installed", "ocr_installed",
		"reboot_required",
	}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("datasource schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != len(want) {
		t.Errorf("datasource schema has %d attributes, want %d", len(s.Attributes), len(want))
	}
	if _, ok := s.Attributes["remove_unused_languages"]; ok {
		t.Error("datasource schema must not carry write-only remove_unused_languages")
	}
}

func TestLanguagePackDataSource_Schema_LanguageRequired(t *testing.T) {
	s := dsLangPackSchema()
	attr, ok := s.Attributes["language"]
	if !ok {
		t.Fatal("missing language attribute")
	}
	type requiredAttr interface{ IsRequired() bool }
	if ra, ok := attr.(requiredAttr); ok {
		if !ra.IsRequired() {
			t.Error("language attribute should be Required")
		}
	} else {
		t.Error("language attribute does not expose IsRequired")
	}
}

func TestLanguagePackDataSource_Schema_IDComputed(t *testing.T) {
	s := dsLangPackSchema()
	attr, ok := s.Attributes["id"]
	if !ok {
		t.Fatal("missing id attribute")
	}
	type computedAttr interface{ IsComputed() bool }
	if ca, ok := attr.(computedAttr); ok {
		if !ca.IsComputed() {
			t.Error("id attribute should be Computed")
		}
	} else {
		t.Error("id attribute does not expose IsComputed")
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestLanguagePackDataSource_Configure_Nil(t *testing.T) {
	ds := &windowsLanguagePackDataSource{}
	req := datasource.ConfigureRequest{ProviderData: nil}
	resp := &datasource.ConfigureResponse{}
	ds.Configure(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should not produce error: %v", resp.Diagnostics)
	}
}

func TestLanguagePackDataSource_Configure_WrongType(t *testing.T) {
	ds := &windowsLanguagePackDataSource{}
	req := datasource.ConfigureRequest{ProviderData: "not-a-client"}
	resp := &datasource.ConfigureResponse{}
	ds.Configure(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error for wrong ProviderData type")
	}
}

// ---------------------------------------------------------------------------
// Read — happy path: State -> TF mapping incl id=language
// ---------------------------------------------------------------------------

func TestLanguagePackDataSource_Read_HappyPath(t *testing.T) {
	fake := &fakeLanguagePackClient{readOut: okLanguagePackState()}
	// Explicit lookup-key override exercises the overrides plumbing; the
	// value matches the default config so the assertions below are unchanged.
	resp := dsLangPackRead(t, fake, map[string]tftypes.Value{
		"language": tftypes.NewValue(tftypes.String, "fr-FR"),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", langPackDiagSummaries(resp.Diagnostics))
	}
	if fake.lastRead != "fr-FR" {
		t.Errorf("Read language = %q, want fr-FR", fake.lastRead)
	}

	var m windowsLanguagePackDataSourceModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state failed: %v", diags)
	}
	if m.ID.ValueString() != "fr-FR" {
		t.Errorf("state ID = %q, want fr-FR (id equals language tag)", m.ID.ValueString())
	}
	if m.Language.ValueString() != "fr-FR" {
		t.Errorf("state language = %q, want fr-FR", m.Language.ValueString())
	}
	if m.Type.ValueString() != "LanguagePack" {
		t.Errorf("state type = %q, want LanguagePack", m.Type.ValueString())
	}
	if !m.InstallViaCapability.ValueBool() {
		t.Error("state install_via_capability should be true")
	}
	if !m.Installed.ValueBool() {
		t.Error("state installed should be true")
	}
	if m.CapabilityName.ValueString() != "Language.Basic~~~fr-FR~0.0.1.0" {
		t.Errorf("state capability_name = %q", m.CapabilityName.ValueString())
	}
	if m.SystemUILanguage.ValueString() != "en-US" {
		t.Errorf("state system_ui_language = %q, want en-US", m.SystemUILanguage.ValueString())
	}
	if m.RegionalFormat.ValueString() != "fr-FR" {
		t.Errorf("state regional_format = %q, want fr-FR", m.RegionalFormat.ValueString())
	}
	if len(m.UserUILanguages.Elements()) != 2 {
		t.Errorf("state user_ui_languages has %d elements, want 2", len(m.UserUILanguages.Elements()))
	}
	if len(m.InputMethods.Elements()) != 1 {
		t.Errorf("state input_methods has %d elements, want 1", len(m.InputMethods.Elements()))
	}
	if m.SpeechInstalled.ValueBool() || m.HandwritingInstalled.ValueBool() || m.OCRInstalled.ValueBool() {
		t.Error("optional FoD flags should be false")
	}
	if m.RebootRequired.ValueBool() {
		t.Error("state reboot_required should be false")
	}
}

// ---------------------------------------------------------------------------
// Read — nil live slices become empty (non-null) lists
// ---------------------------------------------------------------------------

func TestLanguagePackDataSource_Read_NilListsBecomeEmpty(t *testing.T) {
	st := okLanguagePackState()
	st.UserUILanguages = nil
	st.InputMethods = nil
	fake := &fakeLanguagePackClient{readOut: st}
	resp := dsLangPackRead(t, fake, nil)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", langPackDiagSummaries(resp.Diagnostics))
	}
	var m windowsLanguagePackDataSourceModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state failed: %v", diags)
	}
	if m.UserUILanguages.IsNull() || len(m.UserUILanguages.Elements()) != 0 {
		t.Errorf("user_ui_languages should be empty non-null, got null=%v len=%d",
			m.UserUILanguages.IsNull(), len(m.UserUILanguages.Elements()))
	}
	if m.InputMethods.IsNull() || len(m.InputMethods.Elements()) != 0 {
		t.Errorf("input_methods should be empty non-null, got null=%v len=%d",
			m.InputMethods.IsNull(), len(m.InputMethods.Elements()))
	}
}

// ---------------------------------------------------------------------------
// Read — not found: (nil, nil) and ErrLanguagePackNotFound both surface a
// not_found diagnostic (a data source must never state-clear like the
// resource drift path).
// ---------------------------------------------------------------------------

func TestLanguagePackDataSource_Read_NotFound_NilNil(t *testing.T) {
	fake := &fakeLanguagePackClient{readOut: nil, readErr: nil}
	resp := dsLangPackRead(t, fake, nil)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error when pack is missing (nil, nil) in data source")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "not found") {
		t.Errorf("unexpected summary: %s", resp.Diagnostics[0].Summary())
	}
}

func TestLanguagePackDataSource_Read_NotFound_Sentinel(t *testing.T) {
	fake := &fakeLanguagePackClient{readOut: nil, readErr: winclient.ErrLanguagePackNotFound}
	resp := dsLangPackRead(t, fake, nil)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected not_found error for ErrLanguagePackNotFound")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "not found") {
		t.Errorf("unexpected summary: %s", resp.Diagnostics[0].Summary())
	}
}

func TestLanguagePackDataSource_Read_NotFound_TypedKind(t *testing.T) {
	fake := &fakeLanguagePackClient{
		readErr: winclient.NewLanguagePackError(winclient.LanguagePackErrorNotFound, "pack gone", nil, nil),
	}
	resp := dsLangPackRead(t, fake, nil)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected not_found error for typed not_found kind")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "not found") {
		t.Errorf("unexpected summary: %s", resp.Diagnostics[0].Summary())
	}
}

// ---------------------------------------------------------------------------
// Read — other errors (timeout/parsing) produce diagnostics
// ---------------------------------------------------------------------------

func TestLanguagePackDataSource_Read_UnknownError(t *testing.T) {
	fake := &fakeLanguagePackClient{
		readErr: winclient.NewLanguagePackError(winclient.LanguagePackErrorUnknown, "SSH timeout", nil, nil),
	}
	resp := dsLangPackRead(t, fake, nil)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic from unknown (timeout/transport) error")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "data source Read") {
		t.Errorf("unexpected summary: %s", resp.Diagnostics[0].Summary())
	}
}

func TestLanguagePackDataSource_Read_PlainError(t *testing.T) {
	fake := &fakeLanguagePackClient{readErr: context.DeadlineExceeded}
	resp := dsLangPackRead(t, fake, nil)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic from plain (non-typed) error")
	}
}

func TestLanguagePackDataSource_Read_InvalidTagError(t *testing.T) {
	fake := &fakeLanguagePackClient{
		readErr: winclient.NewLanguagePackError(winclient.LanguagePackErrorInvalidLanguageTag, "bad tag", nil, nil),
	}
	resp := dsLangPackRead(t, fake, nil)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic from invalid_language_tag error")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "Invalid language tag") {
		t.Errorf("unexpected summary: %s", resp.Diagnostics[0].Summary())
	}
}
