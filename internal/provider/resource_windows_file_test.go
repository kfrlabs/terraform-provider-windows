// Package provider — unit tests for the windows_file resource.
//
// Focus: schema shape (including the write-only contract), content encoding
// (EC-9, EC-10), path validation (CV-7, EC-11) and diagnostic mapping.
// End-to-end CRUD against a real host lives in resource_windows_file_acc_test.go.
package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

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

func fileSchema(t *testing.T) schema.Schema {
	t.Helper()
	resp := &resource.SchemaResponse{}
	fileRes, ok := NewWindowsFileResource().(*windowsFileResource)
	if !ok {
		t.Fatalf("expected *windowsFileResource, got %T", fileRes)
	}
	fileRes.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("schema diagnostics: %v", resp.Diagnostics)
	}
	return resp.Schema
}

func TestWindowsFileResource_Metadata(t *testing.T) {
	resp := &resource.MetadataResponse{}
	NewWindowsFileResource().Metadata(context.Background(),
		resource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_file" {
		t.Errorf("TypeName = %q, want windows_file", resp.TypeName)
	}
}

func TestWindowsFileResource_SchemaShape(t *testing.T) {
	s := fileSchema(t)
	for _, k := range []string{
		"id", "path", "content", "content_base64", "content_wo", "content_base64_wo",
		"content_wo_version", "source", "source_url", "source_url_sha256",
		"source_url_headers", "source_url_insecure_skip_verify", "download_on",
		"encoding", "overwrite", "create_parents", "attributes",
		"content_sha256", "size_bytes", "last_write_time", "timeouts",
	} {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema is missing attribute %q", k)
		}
	}

	// The write-only contract: sensitive, write-only, never computed.
	for _, k := range []string{"content_wo", "content_base64_wo"} {
		a, ok := s.Attributes[k].(schema.StringAttribute)
		if !ok {
			t.Fatalf("%s is not a StringAttribute", k)
		}
		if !a.WriteOnly {
			t.Errorf("%s must be WriteOnly", k)
		}
		if !a.Sensitive {
			t.Errorf("%s must be Sensitive", k)
		}
		if a.Computed {
			t.Errorf("%s must not be Computed", k)
		}
	}

	// #634: plain content attributes are Sensitive (masked in plan output)
	// but still persist in state; descriptions steer secrets to content_wo.
	for k, woName := range map[string]string{"content": "content_wo", "content_base64": "content_base64_wo"} {
		a, ok := s.Attributes[k].(schema.StringAttribute)
		if !ok {
			t.Fatalf("%s is not a StringAttribute", k)
		}
		if !a.Sensitive {
			t.Errorf("%s must be Sensitive (#634: plan output must mask file content)", k)
		}
		if a.WriteOnly {
			t.Errorf("%s must not be WriteOnly (plain variant persists in state by design)", k)
		}
		if !a.Optional {
			t.Errorf("%s must stay Optional", k)
		}
		desc := a.GetDescription()
		if !strings.Contains(desc, "persists in state") && !strings.Contains(desc, "Stored in state") {
			t.Errorf("%s description must state the value persists in state, got: %q", k, desc)
		}
		if !strings.Contains(desc, woName) {
			t.Errorf("%s description must point secrets to %s (#634 C5), got: %q", k, woName, desc)
		}
	}

	// Ownership/ACL are out of scope: they belong to windows_file_acl.
	for _, k := range []string{"owner", "permissions", "acl", "access_rule"} {
		if _, ok := s.Attributes[k]; ok {
			t.Errorf("attribute %q must not exist on windows_file; ACLs belong to windows_file_acl", k)
		}
	}

	// path is ForceNew.
	p, ok := s.Attributes["path"].(schema.StringAttribute)
	if !ok || !p.Required || len(p.PlanModifiers) == 0 {
		t.Error("path must be Required with a RequiresReplace plan modifier")
	}
}

func TestWindowsFileResource_ConfigValidatorsPresent(t *testing.T) {
	r, ok := NewWindowsFileResource().(*windowsFileResource)
	if !ok {
		t.Fatalf("expected *windowsFileResource, got %T", r)
	}
	// CV-1, the four encoding conflicts and the cross-field validator live at
	// resource level; CV-2 and CV-5 are attribute-level AlsoRequires.
	if got := len(r.ConfigValidators(context.Background())); got < 6 {
		t.Errorf("got %d resource-level config validators, want at least 6", got)
	}

	// CV-2 must be one-directional: a write-only content requires the version
	// token, but the version token must not force both write-only variants.
	s := fileSchema(t)
	for _, k := range []string{"content_wo", "content_base64_wo"} {
		a, ok := s.Attributes[k].(schema.StringAttribute)
		if !ok {
			t.Fatalf("expected schema.StringAttribute, got %T", a)
		}
		if len(a.Validators) == 0 {
			t.Errorf("%s must require content_wo_version", k)
		}
	}
}

// CV-7 / EC-11: path shape.
func TestWindowsFilePathRegex(t *testing.T) {
	valid := []string{
		`C:\inetpub\wwwroot\web.config`,
		`D:\data\file with spaces.txt`,
		`\\srv01\share\app.ini`,
		`C:\tmp\it's.txt`,
	}
	invalid := []string{
		`relative\path.txt`,
		`/etc/passwd`,
		`C:file.txt`,
		``,
	}
	for _, v := range valid {
		if !windowsFilePathRegex.MatchString(v) {
			t.Errorf("%q should be accepted", v)
		}
	}
	for _, v := range invalid {
		if windowsFilePathRegex.MatchString(v) {
			t.Errorf("%q should be rejected", v)
		}
	}
}

// EC-9 / EC-10: encodings are byte-exact and never rewrite line endings.
func TestEncodeFileContent(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		enc     string
		want    []byte
		wantErr bool
	}{
		{"utf8 default", "abc", "", []byte("abc"), false},
		{"utf8", "caf\u00e9", fileEncodingUTF8, []byte{'c', 'a', 'f', 0xC3, 0xA9}, false},
		{"utf8 bom", "a", fileEncodingUTF8BOM, []byte{0xEF, 0xBB, 0xBF, 'a'}, false},
		{"utf16le", "ab", fileEncodingUTF16LE, []byte{'a', 0, 'b', 0}, false},
		{"utf16le bom", "a", fileEncodingUTF16LEBOM, []byte{0xFF, 0xFE, 'a', 0}, false},
		{"latin1", "caf\u00e9", fileEncodingLatin1, []byte{'c', 'a', 'f', 0xE9}, false},
		{"ascii rejects non-ascii", "caf\u00e9", fileEncodingASCII, nil, true},
		{"latin1 rejects cjk", "\u6f22", fileEncodingLatin1, nil, true},
		{"unknown encoding", "a", "ebcdic", nil, true},
		{"crlf preserved verbatim", "a\r\nb", fileEncodingUTF8, []byte("a\r\nb"), false},
		{"lf preserved verbatim", "a\nb", fileEncodingUTF8, []byte("a\nb"), false},
		{"empty content is a 0-byte file (EC-8)", "", fileEncodingUTF8, []byte{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := encodeFileContent(tc.in, tc.enc)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if string(got) != string(tc.want) {
				t.Errorf("got % x, want % x", got, tc.want)
			}
		})
	}
}

func TestSha256HexAndBase64RoundTrip(t *testing.T) {
	// Well-known digest of the empty input.
	if got := sha256Hex(nil); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("sha256Hex(nil) = %s", got)
	}
	b, err := decodeBase64(encodeBase64([]byte("hello")))
	if err != nil || string(b) != "hello" {
		t.Errorf("round trip failed: %q, %v", b, err)
	}
	if _, err := decodeBase64("!!!"); err == nil {
		t.Error("expected an error for malformed base64")
	}
}

func TestAddFileDiag_ActionableMessages(t *testing.T) {
	cases := []struct {
		kind     winclient.FileErrorKind
		wantHint string
	}{
		{winclient.FileErrorAlreadyExists, "overwrite = true"},
		{winclient.FileErrorPathNotFound, "create_parents = true"},
		{winclient.FileErrorTypeConflict, "files only"},
		{winclient.FileErrorPermission, "elevated account"},
		{winclient.FileErrorLocked, "retried three times"},
		{winclient.FileErrorDiskFull, "left untouched"},
		{winclient.FileErrorChecksumMismatch, "source_url_sha256"},
	}
	for _, tc := range cases {
		t.Run(string(tc.kind), func(t *testing.T) {
			var diags diag.Diagnostics
			addFileDiag(&diags, "Create", winclient.NewFileError(tc.kind, "boom", nil, nil))
			if !diags.HasError() {
				t.Fatal("expected an error diagnostic")
			}
			if !strings.Contains(diags.Errors()[0].Detail(), tc.wantHint) {
				t.Errorf("detail %q should guide the user with %q", diags.Errors()[0].Detail(), tc.wantHint)
			}
		})
	}
}

func TestNullifyWriteOnly(t *testing.T) {
	m := &windowsFileModel{}
	m.ContentWO = typesStringValue("secret")
	m.ContentBase64WO = typesStringValue("c2VjcmV0")
	nullifyWriteOnly(m)
	if !m.ContentWO.IsNull() || !m.ContentBase64WO.IsNull() {
		t.Error("write-only values must never reach the state")
	}
}

func typesStringValue(s string) types.String { return types.StringValue(s) }

// ---------------------------------------------------------------------------
// fileCrossFieldValidator: source_url integrity coherence (issue #204,
// mirrors legacyPackageSourceValidator posture from issue #175)
// ---------------------------------------------------------------------------

// fileStringState is a tri-state for validator test configs: null, a known
// value (possibly ""), or unknown. The zero value is null; see
// fileStringFromLegacy for the historical "" -> null mapping.
type fileStringStateKind int

const (
	fileStringNullKind fileStringStateKind = iota
	fileStringKnownKind
	fileStringUnknownKind
)

type fileStringState struct {
	kind  fileStringStateKind
	value string // known value only; may be ""
}

func fileStringNull() fileStringState { return fileStringState{kind: fileStringNullKind} }

func fileStringKnown(v string) fileStringState {
	return fileStringState{kind: fileStringKnownKind, value: v}
}

func fileStringUnknown() fileStringState {
	return fileStringState{kind: fileStringUnknownKind}
}

func (s fileStringState) tftypesValue() tftypes.Value {
	switch s.kind {
	case fileStringUnknownKind:
		return tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	case fileStringKnownKind:
		return tftypes.NewValue(tftypes.String, s.value)
	default:
		return tftypes.NewValue(tftypes.String, nil)
	}
}

// fileStringFromLegacy preserves the historical string mapping used by
// fileSourceValidatorDiags: "" means null, any other string is a known value.
func fileStringFromLegacy(s string) fileStringState {
	if s == "" {
		return fileStringNull()
	}
	return fileStringKnown(s)
}

// fileSourceTestConfigStates builds a tfsdk.Config driving the cross-field
// validator. Empty sourceURL means null; insecure is always set explicitly
// since the attribute defaults to false. sha256/downloadOn are tri-state so
// known-empty and unknown are distinguishable from null.
func fileSourceTestConfigStates(t *testing.T, schemaResp *resource.SchemaResponse, sourceURL string, sha256, downloadOn fileStringState, insecure bool) tfsdk.Config {
	t.Helper()
	str := tftypes.String
	b := tftypes.Bool
	num := tftypes.Number
	strOrNull := func(s string) tftypes.Value {
		if s == "" {
			return tftypes.NewValue(str, nil)
		}
		return tftypes.NewValue(str, s)
	}
	raw := tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                              str,
		"path":                            str,
		"content":                         str,
		"content_base64":                  str,
		"content_wo":                      str,
		"content_base64_wo":               str,
		"content_wo_version":              str,
		"source":                          str,
		"source_url":                      str,
		"source_url_sha256":               str,
		"source_url_headers":              tftypes.Map{ElementType: str},
		"source_url_insecure_skip_verify": b,
		"download_on":                     str,
		"encoding":                        str,
		"overwrite":                       b,
		"create_parents":                  b,
		"attributes":                      tftypes.Set{ElementType: str},
		"content_sha256":                  str,
		"size_bytes":                      num,
		"last_write_time":                 str,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": str,
			"read":   str,
			"update": str,
			"delete": str,
		}},
	}}, map[string]tftypes.Value{
		"id":                              tftypes.NewValue(str, nil),
		"path":                            tftypes.NewValue(str, `C:\Temp\file.bin`),
		"content":                         tftypes.NewValue(str, nil),
		"content_base64":                  tftypes.NewValue(str, nil),
		"content_wo":                      tftypes.NewValue(str, nil),
		"content_base64_wo":               tftypes.NewValue(str, nil),
		"content_wo_version":              tftypes.NewValue(str, nil),
		"source":                          tftypes.NewValue(str, nil),
		"source_url":                      strOrNull(sourceURL),
		"source_url_sha256":               sha256.tftypesValue(),
		"source_url_headers":              tftypes.NewValue(tftypes.Map{ElementType: str}, nil),
		"source_url_insecure_skip_verify": tftypes.NewValue(b, insecure),
		"download_on":                     downloadOn.tftypesValue(),
		"encoding":                        tftypes.NewValue(str, nil),
		"overwrite":                       tftypes.NewValue(b, nil),
		"create_parents":                  tftypes.NewValue(b, nil),
		"attributes":                      tftypes.NewValue(tftypes.Set{ElementType: str}, nil),
		"content_sha256":                  tftypes.NewValue(str, nil),
		"size_bytes":                      tftypes.NewValue(num, nil),
		"last_write_time":                 tftypes.NewValue(str, nil),
		"timeouts": tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": str,
			"read":   str,
			"update": str,
			"delete": str,
		}}, nil),
	})
	return tfsdk.Config{Schema: schemaResp.Schema, Raw: raw}
}

func fileSourceValidatorDiags(t *testing.T, sourceURL, sha256, downloadOn string, insecure bool) diag.Diagnostics {
	t.Helper()
	return fileSourceValidatorDiagsWithStates(t, sourceURL,
		fileStringFromLegacy(sha256), fileStringFromLegacy(downloadOn), insecure)
}

func fileSourceValidatorDiagsWithStates(t *testing.T, sourceURL string, sha256, downloadOn fileStringState, insecure bool) diag.Diagnostics {
	t.Helper()
	r, ok := NewWindowsFileResource().(*windowsFileResource)
	if !ok {
		t.Fatalf("expected *windowsFileResource, got %T", r)
	}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	var validator fileCrossFieldValidator
	for _, v := range r.ConfigValidators(context.Background()) {
		if fv, ok := v.(fileCrossFieldValidator); ok {
			validator = fv
		}
	}
	resp := &resource.ValidateConfigResponse{}
	validator.ValidateResource(context.Background(), resource.ValidateConfigRequest{
		Config: fileSourceTestConfigStates(t, schemaResp, sourceURL, sha256, downloadOn, insecure),
	}, resp)
	return resp.Diagnostics
}

func fileDiagCounts(diags diag.Diagnostics) (errors, warnings int) {
	for _, d := range diags {
		switch d.Severity() {
		case diag.SeverityError:
			errors++
		case diag.SeverityWarning:
			warnings++
		}
	}
	return errors, warnings
}

func TestFileSourceValidator(t *testing.T) {
	const digest = "9f2b1c1f0a7e4d3b8c6a5e4f3d2c1b0a9f8e7d6c5b4a39281706f5e4d3c2b1a0"
	cases := []struct {
		name       string
		sourceURL  string
		sha256     string
		downloadOn string
		insecure   bool
		wantErrors int
		wantWarns  int
		wantSubstr string // expected in an error/warning summary or detail
	}{
		{"http without digest fails", "http://mirror.internal/file.bin", "", "", false, 1, 0, "Source_url_sha256 is required for http://"},
		{"HTTP uppercase scheme without digest fails", "HTTP://mirror.internal/file.bin", "", "", false, 1, 0, "Source_url_sha256 is required for http://"},
		{"http without digest fails regardless of download_on", "http://mirror.internal/file.bin", "", "target", false, 2, 0, "Source_url_sha256 is required for http://"},
		{"http with digest is clean", "http://mirror.internal/file.bin", digest, "", false, 0, 0, ""},
		{"https without digest warns", "https://mirror.internal/file.bin", "", "", false, 0, 1, "Unpinned source_url"},
		{"https without digest warns integrity-first", "https://mirror.internal/file.bin", "", "", false, 0, 1, "compromised mirror"},
		{"https with digest is clean", "https://mirror.internal/file.bin", digest, "", false, 0, 0, ""},
		{"target without digest still fails as CV-4", "https://mirror.internal/file.bin", "", "target", false, 1, 0, "requires source_url_sha256"},
		{"target with digest is clean", "https://mirror.internal/file.bin", digest, "target", false, 0, 0, ""},
		{"no source_url is clean", "", "", "", false, 0, 0, ""},
		{"insecure skip verify warns", "https://mirror.internal/file.bin", digest, "", true, 0, 1, "TLS verification disabled"},
		{"insecure skip verify without digest voids origin check", "https://mirror.internal/file.bin", "", "", true, 0, 2, "only remaining origin check"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diags := fileSourceValidatorDiags(t, tc.sourceURL, tc.sha256, tc.downloadOn, tc.insecure)
			gotErr, gotWarn := fileDiagCounts(diags)
			if gotErr != tc.wantErrors || gotWarn != tc.wantWarns {
				t.Errorf("errors=%d warnings=%d, want errors=%d warnings=%d (diags: %v)",
					gotErr, gotWarn, tc.wantErrors, tc.wantWarns, diags)
			}
			if tc.wantSubstr != "" {
				found := false
				for _, d := range diags {
					if strings.Contains(d.Summary(), tc.wantSubstr) || strings.Contains(d.Detail(), tc.wantSubstr) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("expected a diagnostic containing %q, got: %v", tc.wantSubstr, diags)
				}
			}
		})
	}
}

// The source_url schema regex is case-insensitive so that an uppercase
// HTTP:// URL passes schema validation and reaches the case-insensitive
// integrity gate (which the blessed HTTP:// validator case relies on).
func TestFileSourceURLSchemaAcceptsUppercaseScheme(t *testing.T) {
	s := fileSchema(t)
	attr, ok := s.Attributes["source_url"].(schema.StringAttribute)
	if !ok {
		t.Fatal("source_url is not a StringAttribute")
	}
	for _, raw := range []string{"http://mirror.internal/file.bin", "HTTP://mirror.internal/file.bin", "HTTPS://mirror.internal/file.bin"} {
		for _, sv := range attr.Validators {
			req := validator.StringRequest{
				Path:        path.Root("source_url"),
				ConfigValue: types.StringValue(raw),
			}
			resp := &validator.StringResponse{}
			sv.ValidateString(context.Background(), req, resp)
			if resp.Diagnostics.HasError() {
				t.Errorf("source_url %q should pass schema validation, got: %v", raw, resp.Diagnostics)
			}
		}
	}
}

// An unknown (or absent) source_url must not produce spurious unpinned-URL
// warnings, and the insecure_skip_verify detail extension must stay gated on
// a known URL, mirroring legacy_package's early return on null/unknown.
func TestFileSourceValidator_UnknownSourceURL(t *testing.T) {
	t.Run("unknown source_url is quiet", func(t *testing.T) {
		diags := fileSourceValidatorDiagsUnknownURL(t, "", false)
		if gotErr, gotWarn := fileDiagCounts(diags); gotErr != 0 || gotWarn != 0 {
			t.Errorf("errors=%d warnings=%d, want 0/0 (diags: %v)", gotErr, gotWarn, diags)
		}
	})
	t.Run("unknown source_url with insecure warns once without origin-check extension", func(t *testing.T) {
		diags := fileSourceValidatorDiagsUnknownURL(t, "", true)
		gotErr, gotWarn := fileDiagCounts(diags)
		if gotErr != 0 || gotWarn != 1 {
			t.Fatalf("errors=%d warnings=%d, want 0/1 (diags: %v)", gotErr, gotWarn, diags)
		}
		for _, d := range diags {
			if strings.Contains(d.Detail(), "only remaining origin check") {
				t.Errorf("unknown source_url must not extend the insecure warning with the origin-check detail, got: %v", diags)
			}
		}
	})
}

// fileSourceValidatorDiagsUnknownURL drives fileCrossFieldValidator with an
// unknown source_url (sha256 null unless given, download_on null).
func fileSourceValidatorDiagsUnknownURL(t *testing.T, sha256 string, insecure bool) diag.Diagnostics {
	t.Helper()
	r, ok := NewWindowsFileResource().(*windowsFileResource)
	if !ok {
		t.Fatalf("expected *windowsFileResource, got %T", r)
	}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	var v fileCrossFieldValidator
	for _, cv := range r.ConfigValidators(context.Background()) {
		if fv, ok := cv.(fileCrossFieldValidator); ok {
			v = fv
		}
	}
	str := tftypes.String
	b := tftypes.Bool
	num := tftypes.Number
	shaVal := tftypes.NewValue(str, nil)
	if sha256 != "" {
		shaVal = tftypes.NewValue(str, sha256)
	}
	raw := tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                              str,
		"path":                            str,
		"content":                         str,
		"content_base64":                  str,
		"content_wo":                      str,
		"content_base64_wo":               str,
		"content_wo_version":              str,
		"source":                          str,
		"source_url":                      str,
		"source_url_sha256":               str,
		"source_url_headers":              tftypes.Map{ElementType: str},
		"source_url_insecure_skip_verify": b,
		"download_on":                     str,
		"encoding":                        str,
		"overwrite":                       b,
		"create_parents":                  b,
		"attributes":                      tftypes.Set{ElementType: str},
		"content_sha256":                  str,
		"size_bytes":                      num,
		"last_write_time":                 str,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": str,
			"read":   str,
			"update": str,
			"delete": str,
		}},
	}}, map[string]tftypes.Value{
		"id":                              tftypes.NewValue(str, nil),
		"path":                            tftypes.NewValue(str, `C:\Temp\file.bin`),
		"content":                         tftypes.NewValue(str, nil),
		"content_base64":                  tftypes.NewValue(str, nil),
		"content_wo":                      tftypes.NewValue(str, nil),
		"content_base64_wo":               tftypes.NewValue(str, nil),
		"content_wo_version":              tftypes.NewValue(str, nil),
		"source":                          tftypes.NewValue(str, nil),
		"source_url":                      tftypes.NewValue(str, tftypes.UnknownValue),
		"source_url_sha256":               shaVal,
		"source_url_headers":              tftypes.NewValue(tftypes.Map{ElementType: str}, nil),
		"source_url_insecure_skip_verify": tftypes.NewValue(b, insecure),
		"download_on":                     tftypes.NewValue(str, nil),
		"encoding":                        tftypes.NewValue(str, nil),
		"overwrite":                       tftypes.NewValue(b, nil),
		"create_parents":                  tftypes.NewValue(b, nil),
		"attributes":                      tftypes.NewValue(tftypes.Set{ElementType: str}, nil),
		"content_sha256":                  tftypes.NewValue(str, nil),
		"size_bytes":                      tftypes.NewValue(num, nil),
		"last_write_time":                 tftypes.NewValue(str, nil),
		"timeouts": tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": str,
			"read":   str,
			"update": str,
			"delete": str,
		}}, nil),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), resource.ValidateConfigRequest{
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: raw},
	}, resp)
	return resp.Diagnostics
}

// TestPlanContentSHA256_NoNetworkIO pins issue #325: plan-time hash
// resolution must never fetch. The URL below targets a closed port on
// loopback, so any download attempt would surface as a diagnostic; success
// with zero diagnostics proves ModifyPlan performs no network I/O.
func TestPlanContentSHA256_NoNetworkIO(t *testing.T) {
	const unreachable = "http://127.0.0.1:1/unreachable.bin"
	const digest = "9F2B1C1F0A7E4D3B8C6A5E4F3D2C1B0A9F8E7D6C5B4A39281706F5E4D3C2B1A0"

	t.Run("unpinned terraform download leaves hash unknown with no diagnostics", func(t *testing.T) {
		m := &windowsFileModel{
			SourceURL:       types.StringValue(unreachable),
			SourceURLSHA256: types.StringNull(),
			DownloadOn:      types.StringValue(fileDownloadOnTerraform),
		}
		var diags diag.Diagnostics
		sha, ok := planContentSHA256(m, &diags)
		if ok {
			t.Errorf("ok = true, want false (hash is unknowable without fetching)")
		}
		if sha != "" {
			t.Errorf("sha = %q, want empty", sha)
		}
		if len(diags) != 0 {
			t.Errorf("got %d diagnostics, want none (a fetch would warn): %v", len(diags), diags)
		}
	})

	t.Run("unpinned target download leaves hash unknown with no diagnostics", func(t *testing.T) {
		m := &windowsFileModel{
			SourceURL:       types.StringValue(unreachable),
			SourceURLSHA256: types.StringNull(),
			DownloadOn:      types.StringValue(fileDownloadOnTarget),
		}
		var diags diag.Diagnostics
		if sha, ok := planContentSHA256(m, &diags); ok || sha != "" {
			t.Errorf("sha = %q, ok = %v; want empty/false", sha, ok)
		}
		if len(diags) != 0 {
			t.Errorf("got %d diagnostics, want none: %v", len(diags), diags)
		}
	})

	t.Run("unknown source_url leaves hash unknown with no diagnostics", func(t *testing.T) {
		m := &windowsFileModel{
			SourceURL:       types.StringUnknown(),
			SourceURLSHA256: types.StringNull(),
			DownloadOn:      types.StringValue(fileDownloadOnTerraform),
		}
		var diags diag.Diagnostics
		if sha, ok := planContentSHA256(m, &diags); ok || sha != "" {
			t.Errorf("sha = %q, ok = %v; want empty/false", sha, ok)
		}
		if len(diags) != 0 {
			t.Errorf("got %d diagnostics, want none: %v", len(diags), diags)
		}
	})

	t.Run("pinned digest is used as-is without touching the network", func(t *testing.T) {
		m := &windowsFileModel{
			SourceURL:       types.StringValue(unreachable),
			SourceURLSHA256: types.StringValue(digest),
			DownloadOn:      types.StringValue(fileDownloadOnTerraform),
		}
		var diags diag.Diagnostics
		sha, ok := planContentSHA256(m, &diags)
		if !ok {
			t.Fatal("ok = false, want true for a pinned digest")
		}
		if sha != strings.ToLower(digest) {
			t.Errorf("sha = %q, want %q", sha, strings.ToLower(digest))
		}
		if len(diags) != 0 {
			t.Errorf("got %d diagnostics, want none: %v", len(diags), diags)
		}
	})
}

// TestWindowsFileAttributesSchemaEnum pins the #324 plan-time enum on the
// attributes set: exactly the NormaliseFileAttributes keywords (lowercase).
// The system/temporary mutual exclusion stays in the cross-field validator.
func TestWindowsFileAttributesSchemaEnum(t *testing.T) {
	s := fileSchema(t)
	a, ok := s.Attributes["attributes"].(schema.SetAttribute)
	if !ok {
		t.Fatalf("attributes: expected schema.SetAttribute, got %T", s.Attributes["attributes"])
	}
	if len(a.Validators) == 0 {
		t.Fatal("attributes must carry an enum validator (#324)")
	}
	run := func(vals ...string) diag.Diagnostics {
		elems := make([]attr.Value, len(vals))
		for i, v := range vals {
			elems[i] = types.StringValue(v)
		}
		// Empty config (no attributes declared) is valid: the attribute is
		// Optional+Computed.
		set := types.SetValueMust(types.StringType, elems)
		if len(vals) == 0 {
			set = types.SetNull(types.StringType)
		}
		req := validator.SetRequest{
			Path:        path.Root("attributes"),
			ConfigValue: set,
		}
		resp := &validator.SetResponse{}
		for _, v := range a.Validators {
			v.ValidateSet(context.Background(), req, resp)
		}
		return resp.Diagnostics
	}
	for _, good := range []string{"hidden", "readonly", "archive", "system", "temporary"} {
		if d := run(good); d.HasError() {
			t.Errorf("attributes %q should pass, got %v", good, d)
		}
	}
	if d := run("hidden", "readonly"); d.HasError() {
		t.Errorf("attributes [hidden readonly] should pass, got %v", d)
	}
	if d := run(); d.HasError() {
		t.Errorf("null attributes should pass, got %v", d)
	}
	for _, bad := range []string{"compressed", "HIDDEN", "ReadOnly", "", "normal"} {
		if d := run(bad); !d.HasError() {
			t.Errorf("attributes %q should be rejected", bad)
		}
	}
}

// ---------------------------------------------------------------------------
// State upgrade (issue #324: attributes List -> Set)
// ---------------------------------------------------------------------------

// assertAttrKeys pins an exact attribute key set so schema drift fails fast.
func assertAttrKeys(t *testing.T, attrs map[string]schema.Attribute, want []string) {
	t.Helper()
	if len(attrs) != len(want) {
		t.Errorf("attribute count = %d, want %d (got %v, want %v)", len(attrs), len(want), attrKeyList(attrs), want)
		return
	}
	for _, k := range want {
		if _, ok := attrs[k]; !ok {
			t.Errorf("attribute %q missing (got %v, want %v)", k, attrKeyList(attrs), want)
		}
	}
}

func attrKeyList(attrs map[string]schema.Attribute) []string {
	out := make([]string, 0, len(attrs))
	for k := range attrs {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestWindowsFileResource_UpgradeState_V0ToV1(t *testing.T) {
	ctx := context.Background()
	r, ok := NewWindowsFileResource().(*windowsFileResource)
	if !ok {
		t.Fatalf("expected *windowsFileResource, got %T", r)
	}

	upgraders := r.UpgradeState(ctx)
	upgrader, ok := upgraders[0]
	if !ok {
		t.Fatal("expected state upgrader for prior version 0")
	}
	if upgrader.PriorSchema == nil {
		t.Fatal("expected prior schema for version 0")
	}
	if _, ok := upgrader.PriorSchema.Attributes["attributes"].(schema.ListAttribute); !ok {
		t.Fatalf("prior attributes must be schema.ListAttribute, got %T", upgrader.PriorSchema.Attributes["attributes"])
	}

	currentSchema := windowsFileSchemaDefinition(ctx)
	if currentSchema.Version != 1 {
		t.Errorf("current schema Version = %d, want 1", currentSchema.Version)
	}
	if _, ok := currentSchema.Attributes["attributes"].(schema.SetAttribute); !ok {
		t.Fatalf("current attributes must be schema.SetAttribute, got %T", currentSchema.Attributes["attributes"])
	}

	str, b, num := tftypes.String, tftypes.Bool, tftypes.Number
	timeoutsType := tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": str, "read": str, "update": str, "delete": str,
	}}
	objType := tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id": str, "path": str, "content": str, "content_base64": str,
		"content_wo": str, "content_base64_wo": str, "content_wo_version": str,
		"source": str, "source_url": str, "source_url_sha256": str,
		"source_url_headers":              tftypes.Map{ElementType: str},
		"source_url_insecure_skip_verify": b,
		"download_on":                     str,
		"encoding":                        str,
		"overwrite":                       b,
		"create_parents":                  b,
		"attributes":                      tftypes.List{ElementType: str},
		"content_sha256":                  str,
		"size_bytes":                      num,
		"last_write_time":                 str,
		"timeouts":                        timeoutsType,
	}}
	mkRaw := func(attrs []string) tftypes.Value {
		var attrsVal tftypes.Value
		if attrs == nil {
			attrsVal = tftypes.NewValue(tftypes.List{ElementType: str}, nil)
		} else {
			elems := make([]tftypes.Value, len(attrs))
			for i, a := range attrs {
				elems[i] = tftypes.NewValue(str, a)
			}
			attrsVal = tftypes.NewValue(tftypes.List{ElementType: str}, elems)
		}
		vals := map[string]tftypes.Value{
			"id":                              tftypes.NewValue(str, `C:\Temp\file.bin`),
			"path":                            tftypes.NewValue(str, `C:\Temp\file.bin`),
			"content":                         tftypes.NewValue(str, "hello"),
			"content_base64":                  tftypes.NewValue(str, nil),
			"content_wo":                      tftypes.NewValue(str, nil),
			"content_base64_wo":               tftypes.NewValue(str, nil),
			"content_wo_version":              tftypes.NewValue(str, nil),
			"source":                          tftypes.NewValue(str, nil),
			"source_url":                      tftypes.NewValue(str, nil),
			"source_url_sha256":               tftypes.NewValue(str, nil),
			"source_url_headers":              tftypes.NewValue(tftypes.Map{ElementType: str}, nil),
			"source_url_insecure_skip_verify": tftypes.NewValue(b, false),
			"download_on":                     tftypes.NewValue(str, fileDownloadOnTerraform),
			"encoding":                        tftypes.NewValue(str, fileEncodingUTF8),
			"overwrite":                       tftypes.NewValue(b, true),
			"create_parents":                  tftypes.NewValue(b, true),
			"attributes":                      attrsVal,
			"content_sha256":                  tftypes.NewValue(str, "abc"),
			"size_bytes":                      tftypes.NewValue(num, 5),
			"last_write_time":                 tftypes.NewValue(str, "2026-11-02T15:04:05Z"),
			"timeouts":                        tftypes.NewValue(timeoutsType, nil),
		}
		return tftypes.NewValue(objType, vals)
	}
	upgrade := func(attrs []string) windowsFileModel {
		t.Helper()
		req := resource.UpgradeStateRequest{State: &tfsdk.State{Schema: *upgrader.PriorSchema, Raw: mkRaw(attrs)}}
		upResp := &resource.UpgradeStateResponse{State: tfsdk.State{Schema: currentSchema}}
		upgrader.StateUpgrader(ctx, req, upResp)
		if upResp.Diagnostics.HasError() {
			t.Fatalf("unexpected diagnostics: %v", upResp.Diagnostics)
		}
		var upgraded windowsFileModel
		upResp.Diagnostics.Append(upResp.State.Get(ctx, &upgraded)...)
		if upResp.Diagnostics.HasError() {
			t.Fatalf("upgraded state Get: %v", upResp.Diagnostics)
		}
		return upgraded
	}

	first := upgrade([]string{"readonly", "hidden"})
	// Reordered v0 list must upgrade to an equal v1 set (reorder-only = clean).
	second := upgrade([]string{"hidden", "readonly"})
	if !first.Attributes.Equal(second.Attributes) {
		t.Error("reordered v0 attributes must upgrade to equal v1 attribute sets")
	}

	var names []string
	if d := first.Attributes.ElementsAs(ctx, &names, false); d.HasError() {
		t.Fatalf("Attributes ElementsAs: %v", d)
	}
	got := map[string]bool{}
	for _, n := range names {
		got[n] = true
	}
	if len(got) != 2 || !got["hidden"] || !got["readonly"] {
		t.Errorf("upgraded attributes = %v, want {hidden readonly}", names)
	}
	if first.Path.ValueString() != `C:\Temp\file.bin` {
		t.Errorf("path = %q, want %q", first.Path.ValueString(), `C:\Temp\file.bin`)
	}
	if first.Content.ValueString() != "hello" {
		t.Errorf("content = %q, want %q", first.Content.ValueString(), "hello")
	}
	if first.ContentSHA256.ValueString() != "abc" {
		t.Errorf("content_sha256 = %q, want %q", first.ContentSHA256.ValueString(), "abc")
	}

	// Null stays null (not an empty set).
	nullUpgraded := upgrade(nil)
	if !nullUpgraded.Attributes.IsNull() {
		t.Errorf("null attributes must upgrade to SetNull, got %v", nullUpgraded.Attributes)
	}

	// Empty list upgrades to an empty non-null set, equal to a fresh build.
	emptyUpgraded := upgrade([]string{})
	if emptyUpgraded.Attributes.IsNull() {
		t.Error("empty attributes must upgrade to an empty set, not null")
	}
	if !emptyUpgraded.Attributes.Equal(types.SetValueMust(types.StringType, []attr.Value{})) {
		t.Errorf("empty attributes must equal a fresh empty set, got %v", emptyUpgraded.Attributes)
	}

	// Pin the exact v0 attribute key sets so a future attribute addition
	// fails fast instead of silently bypassing the hand-written V0 models.
	assertAttrKeys(t, upgrader.PriorSchema.Attributes, []string{
		"id", "path", "content", "content_base64", "content_wo", "content_base64_wo",
		"content_wo_version", "source", "source_url", "source_url_sha256",
		"source_url_headers", "source_url_insecure_skip_verify", "download_on",
		"encoding", "overwrite", "create_parents", "attributes",
		"content_sha256", "size_bytes", "last_write_time", "timeouts",
	})
	assertAttrKeys(t, currentSchema.Attributes, []string{
		"id", "path", "content", "content_base64", "content_wo", "content_base64_wo",
		"content_wo_version", "source", "source_url", "source_url_sha256",
		"source_url_headers", "source_url_insecure_skip_verify", "download_on",
		"encoding", "overwrite", "create_parents", "attributes",
		"content_sha256", "size_bytes", "last_write_time", "timeouts",
	})
}

// TestWindowsFileSetSemantics_ReorderIsClean pins the property the #324
// migration relies on: two sets holding the same elements in a different
// order compare equal, so a reorder alone produces no diff.
func TestWindowsFileSetSemantics_ReorderIsClean(t *testing.T) {
	ctx := context.Background()
	a, d := types.SetValueFrom(ctx, types.StringType, []string{"hidden", "readonly"})
	if d.HasError() {
		t.Fatalf("SetValueFrom: %v", d)
	}
	b, d := types.SetValueFrom(ctx, types.StringType, []string{"readonly", "hidden"})
	if d.HasError() {
		t.Fatalf("SetValueFrom: %v", d)
	}
	if !a.Equal(b) {
		t.Error("attribute sets with the same elements in a different order must be equal")
	}
}

// TestWindowsFileAttributesUseStateForUnknown (F03): a null `attributes`
// config must plan the refreshed host attributes instead of unknown, so an
// adopted file's attributes (e.g. the archive bit Windows sets on write)
// are never reset to Normal by an unannounced first write.
//
// The plan modifier is asserted behaviorally: an unknown plan with a null
// config keeps the prior state, while a configured value is left alone.
func TestWindowsFileAttributesUseStateForUnknown(t *testing.T) {
	ctx := context.Background()
	s := fileSchema(t)
	a, ok := s.Attributes["attributes"].(schema.SetAttribute)
	if !ok {
		t.Fatalf("attributes: expected schema.SetAttribute, got %T", s.Attributes["attributes"])
	}
	if len(a.PlanModifiers) != 1 {
		t.Fatalf("attributes must carry exactly one plan modifier, got %v", a.PlanModifiers)
	}
	mod := a.PlanModifiers[0]

	state, d := types.SetValueFrom(ctx, types.StringType, []string{"archive"})
	if d.HasError() {
		t.Fatalf("SetValueFrom: %v", d)
	}

	t.Run("unknown plan with null config keeps state", func(t *testing.T) {
		stateRaw := tftypes.NewValue(fileUpdateObjType(), fileUpdateObjBase(sha256Hex([]byte("regress-f03-adopt"))))
		req := planmodifier.SetRequest{
			Path:        path.Root("attributes"),
			PlanValue:   types.SetUnknown(types.StringType),
			ConfigValue: types.SetNull(types.StringType),
			State:       tfsdk.State{Schema: s, Raw: stateRaw},
			StateValue:  state,
		}
		resp := &planmodifier.SetResponse{PlanValue: req.PlanValue}
		mod.PlanModifySet(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
		}
		if !resp.PlanValue.Equal(state) {
			t.Errorf("plan = %v, want prior state %v", resp.PlanValue, state)
		}
	})

	t.Run("configured value is left alone", func(t *testing.T) {
		configured, d := types.SetValueFrom(ctx, types.StringType, []string{"hidden"})
		if d.HasError() {
			t.Fatalf("SetValueFrom: %v", d)
		}
		req := planmodifier.SetRequest{
			Path:        path.Root("attributes"),
			PlanValue:   configured,
			ConfigValue: configured,
			StateValue:  state,
		}
		resp := &planmodifier.SetResponse{PlanValue: req.PlanValue}
		mod.PlanModifySet(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
		}
		if !resp.PlanValue.Equal(configured) {
			t.Errorf("plan = %v, want configured value %v", resp.PlanValue, configured)
		}
	})
}

// ---------------------------------------------------------------------------
// F03: Update short-circuit on identical bytes + identical attributes
// ---------------------------------------------------------------------------

// fakeFileResourceClient records Set/Read calls so the F03 Update tests can
// prove that an identical-bytes update refreshes via Read instead of
// rewriting through Set.
type fakeFileResourceClient struct {
	setCalls  int
	readCalls int
	readPath  string
	setOut    *winclient.FileState
	setErr    error
	readOut   *winclient.FileState
	readErr   error
}

func (f *fakeFileResourceClient) Set(_ context.Context, _ winclient.FileInput) (*winclient.FileState, error) {
	f.setCalls++
	return f.setOut, f.setErr
}

func (f *fakeFileResourceClient) Read(_ context.Context, path string) (*winclient.FileState, error) {
	f.readCalls++
	f.readPath = path
	return f.readOut, f.readErr
}

func (f *fakeFileResourceClient) ReadContent(_ context.Context, _ string, _ int64) (*winclient.FileContent, error) {
	panic("ReadContent not used in Update")
}

func (f *fakeFileResourceClient) Delete(_ context.Context, _ string) error { return nil }

// fakeFileImportClient overrides ReadContent (the embedded fake panics on
// it) so ImportState tests can drive the content-seeding path (#634 review).
type fakeFileImportClient struct {
	fakeFileResourceClient
	content    *winclient.FileContent
	contentErr error
}

func (f *fakeFileImportClient) ReadContent(_ context.Context, _ string, _ int64) (*winclient.FileContent, error) {
	return f.content, f.contentErr
}

// #634 review (Low5): a non-truncated import seeds the plain
// content/content_base64 state attribute and must warn that the imported
// content persists in state until a content_wo apply clears it.
func TestWindowsFileImportState_ContentSeedingWarnsStatePersistence(t *testing.T) {
	raw := []byte("hello import")
	fake := &fakeFileImportClient{content: &winclient.FileContent{
		ContentBase64: pspUnitB64For(raw),
		SizeBytes:     int64(len(raw)),
	}}
	r := &windowsFileResource{client: fake}
	s := fileSchema(t)
	typ := s.Type().TerraformType(context.Background())
	objTyp, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("schema terraform type = %T, want tftypes.Object", typ)
	}
	vals := make(map[string]tftypes.Value, len(objTyp.AttributeTypes))
	for name, at := range objTyp.AttributeTypes {
		vals[name] = tftypes.NewValue(at, nil)
	}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(objTyp, vals)}}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: `C:\acc\adopt.txt`}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("import diags: %v", resp.Diagnostics)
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
	var content types.String
	resp.Diagnostics.Append(resp.State.GetAttribute(context.Background(), path.Root("content"), &content)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("GetAttribute content: %v", resp.Diagnostics)
	}
	if content.ValueString() != "hello import" {
		t.Errorf("imported content must still be seeded into state, got %q", content.ValueString())
	}
}

// fileUpdateObjType mirrors the windows_file resource schema for the F03
// Update tests.
func fileUpdateObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                              tftypes.String,
		"path":                            tftypes.String,
		"content":                         tftypes.String,
		"content_base64":                  tftypes.String,
		"content_wo":                      tftypes.String,
		"content_base64_wo":               tftypes.String,
		"content_wo_version":              tftypes.String,
		"source":                          tftypes.String,
		"source_url":                      tftypes.String,
		"source_url_sha256":               tftypes.String,
		"source_url_headers":              tftypes.Map{ElementType: tftypes.String},
		"source_url_insecure_skip_verify": tftypes.Bool,
		"download_on":                     tftypes.String,
		"encoding":                        tftypes.String,
		"overwrite":                       tftypes.Bool,
		"create_parents":                  tftypes.Bool,
		"attributes":                      tftypes.Set{ElementType: tftypes.String},
		"content_sha256":                  tftypes.String,
		"size_bytes":                      tftypes.Number,
		"last_write_time":                 tftypes.String,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

// fileUpdateObjBase is the shared base of the F03 plan/state fixtures: 17
// ASCII bytes ("regress-f03-adopt") carrying the archive bit, as Windows
// leaves an adopted file.
func fileUpdateObjBase(sha string) map[string]tftypes.Value {
	nullStr := tftypes.NewValue(tftypes.String, nil)
	nullTimeouts := tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
	attrs := tftypes.NewValue(tftypes.Set{ElementType: tftypes.String},
		[]tftypes.Value{tftypes.NewValue(tftypes.String, "archive")})
	return map[string]tftypes.Value{
		"id":                              tftypes.NewValue(tftypes.String, `C:\acc\adopt.txt`),
		"path":                            tftypes.NewValue(tftypes.String, `C:\acc\adopt.txt`),
		"content":                         nullStr,
		"content_base64":                  nullStr,
		"content_wo":                      nullStr,
		"content_base64_wo":               nullStr,
		"content_wo_version":              nullStr,
		"source":                          nullStr,
		"source_url":                      nullStr,
		"source_url_sha256":               nullStr,
		"source_url_headers":              tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, nil),
		"source_url_insecure_skip_verify": tftypes.NewValue(tftypes.Bool, false),
		"download_on":                     tftypes.NewValue(tftypes.String, fileDownloadOnTerraform),
		"encoding":                        tftypes.NewValue(tftypes.String, fileEncodingUTF8),
		"overwrite":                       tftypes.NewValue(tftypes.Bool, true),
		"create_parents":                  tftypes.NewValue(tftypes.Bool, true),
		"attributes":                      attrs,
		"content_sha256":                  tftypes.NewValue(tftypes.String, sha),
		"size_bytes":                      tftypes.NewValue(tftypes.Number, 17),
		"last_write_time":                 tftypes.NewValue(tftypes.String, "2026-08-10T00:00:00Z"),
		"timeouts":                        nullTimeouts,
	}
}

// fileUpdateReq builds the Update request for the F03 fixtures. The plan
// carries the content_base64 representation while the state carries the
// content representation of the same bytes — the F03 import-adoption shape.
func fileUpdateReq(t *testing.T, planSHA, stateSHA string, planAttrs map[string]tftypes.Value) (resource.UpdateRequest, *resource.UpdateResponse) {
	t.Helper()
	return fileUpdateReqVals(t,
		tftypes.NewValue(tftypes.String, planSHA),
		tftypes.NewValue(tftypes.String, stateSHA),
		planAttrs)
}

// fileUpdateReqVals is fileUpdateReq with caller-supplied SHA values, so
// tests can inject unknown SHAs on the fail-closed paths.
func fileUpdateReqVals(t *testing.T, planSHA, stateSHA tftypes.Value, planAttrs map[string]tftypes.Value) (resource.UpdateRequest, *resource.UpdateResponse) {
	t.Helper()
	s := fileSchema(t)
	planBase := fileUpdateObjBase("")
	planBase["content"] = tftypes.NewValue(tftypes.String, nil)
	planBase["content_base64"] = tftypes.NewValue(tftypes.String, "cmVncmVzcy1mMDMtYWRvcHQ=")
	planBase["content_sha256"] = planSHA
	for k, v := range planAttrs {
		planBase[k] = v
	}
	stateBase := fileUpdateObjBase("")
	stateBase["content"] = tftypes.NewValue(tftypes.String, "regress-f03-adopt")
	stateBase["content_base64"] = tftypes.NewValue(tftypes.String, nil)
	stateBase["content_sha256"] = stateSHA
	req := resource.UpdateRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: tftypes.NewValue(fileUpdateObjType(), planBase)},
		State:  tfsdk.State{Schema: s, Raw: tftypes.NewValue(fileUpdateObjType(), stateBase)},
		Config: tfsdk.Config{Schema: s, Raw: tftypes.NewValue(fileUpdateObjType(), planBase)},
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: s},
	}
	return req, resp
}

func fileUpdateDiagStrings(diags diag.Diagnostics) []string {
	out := make([]string, 0, len(diags))
	for _, d := range diags {
		out = append(out, d.Summary()+": "+d.Detail())
	}
	return out
}

// TestWindowsFileUpdate_IdenticalBytesRefreshes (F03): same SHA-256 and same
// attributes must refresh via Read without a Set rewrite, so the adopted
// archive bit and last_write_time survive the first apply.
func TestWindowsFileUpdate_IdenticalBytesRefreshes(t *testing.T) {
	sha := sha256Hex([]byte("regress-f03-adopt"))
	observed := &winclient.FileState{
		Path:          `C:\acc\adopt.txt`,
		SHA256:        sha,
		SizeBytes:     17,
		LastWriteTime: "2026-08-10T00:00:00Z",
		Attributes:    []string{"archive"},
	}
	fc := &fakeFileResourceClient{readOut: observed}
	req, resp := fileUpdateReq(t, sha, sha, nil)
	r := &windowsFileResource{client: fc}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fileUpdateDiagStrings(resp.Diagnostics))
	}
	if fc.setCalls != 0 {
		t.Errorf("identical bytes + identical attributes must not call Set (setCalls=%d)", fc.setCalls)
	}
	if fc.readCalls != 1 || fc.readPath != `C:\acc\adopt.txt` {
		t.Errorf("identical bytes must refresh via Read once, got readCalls=%d path=%q", fc.readCalls, fc.readPath)
	}
	var model windowsFileModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("state read: %v", fileUpdateDiagStrings(resp.Diagnostics))
	}
	if model.ContentSHA256.ValueString() != sha {
		t.Errorf("state sha = %q, want %q", model.ContentSHA256.ValueString(), sha)
	}
	var attrs []string
	if d := model.Attributes.ElementsAs(context.Background(), &attrs, false); d.HasError() {
		t.Fatalf("attributes read: %v", d)
	}
	if len(attrs) != 1 || attrs[0] != "archive" {
		t.Errorf("state attributes = %v, want [archive]", attrs)
	}
}

// TestWindowsFileUpdate_ChangedBytesWrites: a different SHA-256 must still
// go through Set.
func TestWindowsFileUpdate_ChangedBytesWrites(t *testing.T) {
	sha := sha256Hex([]byte("regress-f03-adopt"))
	other := sha256Hex([]byte("regress-f03-changed!!"))
	observed := &winclient.FileState{
		Path:          `C:\acc\adopt.txt`,
		SHA256:        other,
		SizeBytes:     21,
		LastWriteTime: "2026-08-11T00:00:00Z",
		Attributes:    []string{"archive"},
	}
	fc := &fakeFileResourceClient{setOut: observed}
	req, resp := fileUpdateReq(t, other, sha, nil)
	r := &windowsFileResource{client: fc}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fileUpdateDiagStrings(resp.Diagnostics))
	}
	if fc.setCalls != 1 {
		t.Errorf("changed bytes must call Set once, got setCalls=%d", fc.setCalls)
	}
	if fc.readCalls != 0 {
		t.Errorf("changed bytes must not refresh via Read, got readCalls=%d", fc.readCalls)
	}
}

// TestWindowsFileUpdate_ChangedAttributesWrites: identical bytes but
// different attributes must still go through Set so the change is enforced.
func TestWindowsFileUpdate_ChangedAttributesWrites(t *testing.T) {
	sha := sha256Hex([]byte("regress-f03-adopt"))
	observed := &winclient.FileState{
		Path:          `C:\acc\adopt.txt`,
		SHA256:        sha,
		SizeBytes:     17,
		LastWriteTime: "2026-08-11T00:00:00Z",
		Attributes:    []string{"archive", "hidden"},
	}
	fc := &fakeFileResourceClient{setOut: observed}
	planAttrs := map[string]tftypes.Value{
		"attributes": tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, []tftypes.Value{
			tftypes.NewValue(tftypes.String, "archive"),
			tftypes.NewValue(tftypes.String, "hidden"),
		}),
	}
	req, resp := fileUpdateReq(t, sha, sha, planAttrs)
	r := &windowsFileResource{client: fc}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fileUpdateDiagStrings(resp.Diagnostics))
	}
	if fc.setCalls != 1 {
		t.Errorf("changed attributes must call Set once, got setCalls=%d", fc.setCalls)
	}
}

// TestWindowsFileUpdate_UnknownSHAWrites (F03, fail-closed): an unknown plan
// SHA-256 is never a no-op — the write must still run so Terraform can
// validate the result.
func TestWindowsFileUpdate_UnknownSHAWrites(t *testing.T) {
	sha := sha256Hex([]byte("regress-f03-adopt"))
	observed := &winclient.FileState{
		Path:          `C:\acc\adopt.txt`,
		SHA256:        sha,
		SizeBytes:     17,
		LastWriteTime: "2026-08-11T00:00:00Z",
		Attributes:    []string{"archive"},
	}
	fc := &fakeFileResourceClient{setOut: observed}
	req, resp := fileUpdateReqVals(t,
		tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		tftypes.NewValue(tftypes.String, sha),
		nil)
	r := &windowsFileResource{client: fc}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fileUpdateDiagStrings(resp.Diagnostics))
	}
	if fc.setCalls != 1 {
		t.Errorf("unknown plan SHA-256 must call Set once, got setCalls=%d", fc.setCalls)
	}
	if fc.readCalls != 0 {
		t.Errorf("unknown plan SHA-256 must not refresh via Read, got readCalls=%d", fc.readCalls)
	}
}

// TestWindowsFileUpdate_UnknownAttributesWrites (F03, fail-closed): unknown
// attributes are never a no-op — the write must still run so the enforced
// attributes are validated.
func TestWindowsFileUpdate_UnknownAttributesWrites(t *testing.T) {
	sha := sha256Hex([]byte("regress-f03-adopt"))
	observed := &winclient.FileState{
		Path:          `C:\acc\adopt.txt`,
		SHA256:        sha,
		SizeBytes:     17,
		LastWriteTime: "2026-08-11T00:00:00Z",
		Attributes:    []string{"archive"},
	}
	fc := &fakeFileResourceClient{setOut: observed}
	planAttrs := map[string]tftypes.Value{
		"attributes": tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, tftypes.UnknownValue),
	}
	req, resp := fileUpdateReq(t, sha, sha, planAttrs)
	r := &windowsFileResource{client: fc}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", fileUpdateDiagStrings(resp.Diagnostics))
	}
	if fc.setCalls != 1 {
		t.Errorf("unknown attributes must call Set once, got setCalls=%d", fc.setCalls)
	}
	if fc.readCalls != 0 {
		t.Errorf("unknown attributes must not refresh via Read, got readCalls=%d", fc.readCalls)
	}
}

// TestWindowsFileUpdate_NoopRefreshFileGone (F03, fail-closed): when the
// no-op refresh finds no file, Update surfaces an error diagnostic and never
// calls Set.
func TestWindowsFileUpdate_NoopRefreshFileGone(t *testing.T) {
	sha := sha256Hex([]byte("regress-f03-adopt"))
	fc := &fakeFileResourceClient{readOut: nil, readErr: nil}
	req, resp := fileUpdateReq(t, sha, sha, nil)
	r := &windowsFileResource{client: fc}
	r.Update(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected an error diagnostic when the file vanished, got none")
	}
	found := false
	for _, d := range resp.Diagnostics {
		if strings.Contains(d.Summary(), "file not found") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected a 'file not found' diagnostic, got: %v", fileUpdateDiagStrings(resp.Diagnostics))
	}
	if fc.setCalls != 0 {
		t.Errorf("vanished file must not call Set, got setCalls=%d", fc.setCalls)
	}
	if fc.readCalls != 1 {
		t.Errorf("vanished file must refresh via Read once, got readCalls=%d", fc.readCalls)
	}
}

// ---------------------------------------------------------------------------
// #518 apply-time HTTP backstop (reviewer finding 1)
// ---------------------------------------------------------------------------

// TestWindowsFileSetFile_HTTPDigestBackstop exercises setFile directly — the
// seam both Create and Update funnel plan+config into — with the fake client
// above and a loopback httptest server. A digest unknown through plan
// (known-after-apply) resolving empty must be refused before any fetch over
// plaintext HTTP; a config-known digest must be the one verified against.
func TestWindowsFileSetFile_HTTPDigestBackstop(t *testing.T) {
	payload := []byte("payload-518")
	digest := sha256Hex(payload)
	wrongDigest := sha256Hex([]byte("other-payload"))
	const httpSummary = "Source_url_sha256 is required for http:// source_url"

	cases := []struct {
		name           string
		planSHA        types.String
		configSHA      types.String
		tls            bool
		insecure       bool
		wantErrSub     string // substring expected in some error summary, if set
		wantHTTPPath   bool   // an error must be on source_url_sha256
		wantCalls      int32
		wantSet        int
		wantPlanDigest string // if set, plan.SourceURLSHA256 must be known and equal this after setFile
	}{
		{"plan unknown + config known-empty blocks http before download", types.StringUnknown(), types.StringValue(""), false, false, httpSummary, true, 0, 0, ""},
		{"config known-empty overrides valid plan digest blocks http before download", types.StringValue(digest), types.StringValue(""), false, false, httpSummary, true, 0, 0, ""},
		{"plan unknown + config valid digest verifies and proceeds", types.StringUnknown(), types.StringValue(digest), false, false, "", false, 1, 1, digest},
		{"plan unknown + config wrong digest fails checksum before Set", types.StringUnknown(), types.StringValue(wrongDigest), false, false, "checksum mismatch", false, 1, 0, ""},
		{"config null falls back to valid plan digest", types.StringValue(digest), types.StringNull(), false, false, "", false, 1, 1, digest},
		{"https with empty effective digest still proceeds", types.StringUnknown(), types.StringValue(""), true, true, "", false, 1, 1, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				_, _ = w.Write(payload)
			})
			var srv *httptest.Server
			if tc.tls {
				srv = httptest.NewTLSServer(handler)
			} else {
				srv = httptest.NewServer(handler)
			}
			t.Cleanup(srv.Close)

			mk := func(sha types.String) windowsFileModel {
				return windowsFileModel{
					Path:                        types.StringValue(`C:\Temp\file.bin`),
					SourceURL:                   types.StringValue(srv.URL),
					SourceURLSHA256:             sha,
					SourceURLHeaders:            types.MapNull(types.StringType),
					SourceURLInsecureSkipVerify: types.BoolValue(tc.insecure),
					DownloadOn:                  types.StringValue(fileDownloadOnTerraform),
					Encoding:                    types.StringValue(fileEncodingUTF8),
					Overwrite:                   types.BoolValue(true),
					CreateParents:               types.BoolValue(true),
					Attributes:                  types.SetNull(types.StringType),
				}
			}
			plan, config := mk(tc.planSHA), mk(tc.configSHA)
			fc := &fakeFileResourceClient{setOut: &winclient.FileState{
				Path:          `C:\Temp\file.bin`,
				SHA256:        digest,
				SizeBytes:     int64(len(payload)),
				LastWriteTime: "2026-12-19T00:00:00Z",
			}}
			r := &windowsFileResource{client: fc}
			var diags diag.Diagnostics
			r.setFile(context.Background(), &plan, &config, "Create", &diags)

			if got := diags.HasError(); got != (tc.wantErrSub != "") {
				t.Errorf("HasError()=%v, want error=%v (diags: %v)", got, tc.wantErrSub != "", fileUpdateDiagStrings(diags))
			}
			if got := calls.Load(); got != tc.wantCalls {
				t.Errorf("server requests=%d, want %d (blocked case must not fetch)", got, tc.wantCalls)
			}
			if fc.setCalls != tc.wantSet {
				t.Errorf("Set calls=%d, want %d", fc.setCalls, tc.wantSet)
			}
			if tc.wantPlanDigest != "" {
				if plan.SourceURLSHA256.IsUnknown() || plan.SourceURLSHA256.IsNull() {
					t.Errorf("plan.SourceURLSHA256 must be known after setFile (unknown=%v, null=%v), want verified digest %q",
						plan.SourceURLSHA256.IsUnknown(), plan.SourceURLSHA256.IsNull(), tc.wantPlanDigest)
				} else if got := plan.SourceURLSHA256.ValueString(); got != tc.wantPlanDigest {
					t.Errorf("plan.SourceURLSHA256=%q, want verified digest %q", got, tc.wantPlanDigest)
				}
			}
			if tc.wantErrSub != "" {
				foundSub, foundPath := false, false
				for _, d := range diags {
					if strings.Contains(d.Summary(), tc.wantErrSub) {
						foundSub = true
					}
					if dp, ok := d.(diag.DiagnosticWithPath); ok && dp.Path().Equal(path.Root("source_url_sha256")) {
						foundPath = true
					}
				}
				if !foundSub {
					t.Errorf("expected an error containing %q, got: %v", tc.wantErrSub, fileUpdateDiagStrings(diags))
				}
				if tc.wantHTTPPath && !foundPath {
					t.Errorf("expected an error on source_url_sha256, got: %v", fileUpdateDiagStrings(diags))
				}
			}
		})
	}
}
