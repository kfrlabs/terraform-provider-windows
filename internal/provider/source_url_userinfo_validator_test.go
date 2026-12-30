// Package provider — #617 C1 tests for sourceURLNoUserinfoValidator.
//
// The validator is exercised through each resource's live schema
// (source_url attribute validators), proving both the behaviour and the
// wiring: windows_file points at source_url_headers, windows_legacy_package
// (which has no headers attribute) requires mere removal. Diagnostics must
// never echo the configured URL or its credentials.
package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	schemavalidator "github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// sourceURL617Validator extracts the sourceURLNoUserinfoValidator wired
// into the given resource's source_url schema attribute.
func sourceURL617Validator(t *testing.T, attrs map[string]schema.Attribute) validatorString617 {
	t.Helper()
	attr, ok := attrs["source_url"]
	if !ok {
		t.Fatal("schema is missing source_url")
	}
	sa, ok := attr.(schema.StringAttribute)
	if !ok {
		t.Fatalf("source_url is not a StringAttribute, got %T", attr)
	}
	for _, v := range sa.Validators {
		if _, ok := v.(sourceURLNoUserinfoValidator); ok {
			return v
		}
	}
	t.Fatal("source_url has no sourceURLNoUserinfoValidator wired")
	return nil
}

// validatorString617 is the ValidateString subset of validator.String.
type validatorString617 interface {
	ValidateString(context.Context, schemavalidator.StringRequest, *schemavalidator.StringResponse)
}

func runSourceURL617Validator(t *testing.T, v validatorString617, val types.String) diag.Diagnostics {
	t.Helper()
	resp := &schemavalidator.StringResponse{}
	v.ValidateString(context.Background(), schemavalidator.StringRequest{
		Path:        path.Root("source_url"),
		ConfigValue: val,
	}, resp)
	return resp.Diagnostics
}

func diag617Text(diags diag.Diagnostics) string {
	var sb strings.Builder
	for _, d := range diags {
		sb.WriteString(d.Summary())
		sb.WriteString("\n")
		sb.WriteString(d.Detail())
		sb.WriteString("\n")
	}
	return sb.String()
}

func windowsFileSourceURLAttrs617(t *testing.T) map[string]schema.Attribute {
	t.Helper()
	// fileSchema is the existing windows_file schema helper in
	// resource_windows_file_test.go (same package).
	return fileSchema(t).Attributes
}

func legacyPackageSourceURLAttrs617(t *testing.T) map[string]schema.Attribute {
	t.Helper()
	resp := &resource.SchemaResponse{}
	r := &windowsLegacyPackageResource{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("windows_legacy_package schema diagnostics: %v", resp.Diagnostics)
	}
	return resp.Schema.Attributes
}

func TestSourceURLNoUserinfoValidator617_WindowsFileRejectsUserinfo(t *testing.T) {
	v := sourceURL617Validator(t, windowsFileSourceURLAttrs617(t))
	for _, bad := range []string{
		"https://user:s3cret617@host.example/x.bin",
		"https://token617@host.example/x.bin",
		"http://user:pass617@host.example/x.bin?sig=zzz617",
		"https://user:s3cret617@host.example:8443/x.bin#frag617",
	} {
		diags := runSourceURL617Validator(t, v, types.StringValue(bad))
		if !diags.HasError() {
			t.Errorf("%q: expected validation error, got none", bad)
			continue
		}
		text := diag617Text(diags)
		if !strings.Contains(text, "source_url_headers") {
			t.Errorf("%q: error must point at source_url_headers, got: %s", bad, text)
		}
		for _, secret := range []string{"s3cret617", "token617", "pass617", "zzz617", "frag617", bad} {
			if strings.Contains(text, secret) {
				t.Errorf("%q: diagnostic leaks %q: %s", bad, secret, text)
			}
		}
	}
}

func TestSourceURLNoUserinfoValidator617_WindowsFileAcceptsOrdinaryURLs(t *testing.T) {
	v := sourceURL617Validator(t, windowsFileSourceURLAttrs617(t))
	for _, okURL := range []string{
		"https://host.example/x.bin",
		"http://host.example/x.bin",
		"https://host.example:8443/x.bin?sig=zzz617",
		"https://host.example/x.bin?sig=zzz617&exp=1",
		// Query-only "userinfo-shaped" text is the documented pass case:
		// no '@' userinfo component, so the validator must not fire.
		"https://host.example/x.bin?user=someone&sig=zzz617",
	} {
		if diags := runSourceURL617Validator(t, v, types.StringValue(okURL)); diags.HasError() {
			t.Errorf("%q: expected pass, got: %s", okURL, diag617Text(diags))
		}
	}
	// Null and unknown are skipped (left to sibling validators / plan).
	for _, val := range []types.String{types.StringNull(), types.StringUnknown()} {
		if diags := runSourceURL617Validator(t, v, val); diags.HasError() {
			t.Errorf("null/unknown must skip, got: %s", diag617Text(diags))
		}
	}
}

func TestSourceURLNoUserinfoValidator617_LegacyPackageRejectsUserinfo(t *testing.T) {
	v := sourceURL617Validator(t, legacyPackageSourceURLAttrs617(t))
	for _, bad := range []string{
		"https://user:s3cret617@host.example/installer.msi",
		"https://token617@host.example/installer.msi",
	} {
		diags := runSourceURL617Validator(t, v, types.StringValue(bad))
		if !diags.HasError() {
			t.Errorf("%q: expected validation error, got none", bad)
			continue
		}
		text := diag617Text(diags)
		for _, secret := range []string{"s3cret617", "token617", bad} {
			if strings.Contains(text, secret) {
				t.Errorf("%q: diagnostic leaks %q: %s", bad, secret, text)
			}
		}
		// Legacy package has no headers attribute: the guidance must not
		// point at a non-existent source_url_headers.
		if strings.Contains(text, "source_url_headers") {
			t.Errorf("%q: legacy_package error must not mention source_url_headers: %s", bad, text)
		}
	}
}

func TestSourceURLNoUserinfoValidator617_LegacyPackageAcceptsOrdinaryURLs(t *testing.T) {
	v := sourceURL617Validator(t, legacyPackageSourceURLAttrs617(t))
	for _, okURL := range []string{
		"https://host.example/installer.msi",
		"http://host.example/installer.msi?sig=zzz617",
	} {
		if diags := runSourceURL617Validator(t, v, types.StringValue(okURL)); diags.HasError() {
			t.Errorf("%q: expected pass, got: %s", okURL, diag617Text(diags))
		}
	}
}
