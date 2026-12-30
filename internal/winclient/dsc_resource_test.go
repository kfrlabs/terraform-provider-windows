// Package winclient — unit tests for the generic DSC gateway (issue #293).
//
// Every test runs against an in-memory fake transport (runDSCPowerShell is
// overridden); no Windows host is required.
package winclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// testDSCSchema returns a representative Environment-like schema used across
// the coercion, ID and redaction tests.
func testDSCSchema() *DSCResourceSchema {
	return &DSCResourceSchema{
		ModuleName:    "PSDesiredStateConfiguration",
		ModuleVersion: "1.1",
		ResourceName:  "Environment",
		Properties: []DSCPropertySchema{
			{Name: "Name", PropertyType: "string", Mandatory: true, IsKey: true},
			{Name: "Value", PropertyType: "string"},
			{Name: "Ensure", PropertyType: "string", Values: []string{"Present", "Absent"}},
			{Name: "Path", PropertyType: "bool"},
			{Name: "Target", PropertyType: "string", Values: []string{"Process", "Machine"}},
			{Name: "Port", PropertyType: "uint32"},
			{Name: "Credential", PropertyType: "pscredential", Mandatory: true},
			{Name: "ApiKey", PropertyType: "string"},
			{Name: "PasswordNeverExpires", PropertyType: "bool"},
			{Name: "TokenExpiryHours", PropertyType: "uint32"},
			{Name: "DependsOn", PropertyType: "string[]"},
		},
	}
}

// ---------------------------------------------------------------------------
// Error kinds and sentinels
// ---------------------------------------------------------------------------

func TestDSCErrorKinds_MatchByKind(t *testing.T) {
	cases := []struct {
		kind     DSCResourceErrorKind
		sentinel *DSCResourceError
	}{
		{DSCResourceErrorModuleNotFound, ErrDSCResourceModuleNotFound},
		{DSCResourceErrorResourceNotFound, ErrDSCResourceResourceNotFound},
		{DSCResourceErrorInvalidProperty, ErrDSCResourceInvalidProperty},
		{DSCResourceErrorMissingProperty, ErrDSCResourceMissingProperty},
		{DSCResourceErrorInvalidValue, ErrDSCResourceInvalidValue},
		{DSCResourceErrorLCMConflict, ErrDSCResourceLCMConflict},
		{DSCResourceErrorNotConverged, ErrDSCResourceNotConverged},
		{DSCResourceErrorSetFailed, ErrDSCResourceSetFailed},
		{DSCResourceErrorEngineBusy, ErrDSCResourceEngineBusy},
		{DSCResourceErrorAccessDenied, ErrDSCResourceAccessDenied},
		{DSCResourceErrorUnsupported, ErrDSCResourceUnsupported},
		{DSCResourceErrorUnknown, ErrDSCResourceUnknown},
	}
	for _, tc := range cases {
		err := NewDSCResourceError(tc.kind, "msg", nil, nil)
		if !errors.Is(err, tc.sentinel) {
			t.Errorf("kind %q does not match its sentinel", tc.kind)
		}
		if !IsDSCResourceError(err, tc.kind) {
			t.Errorf("IsDSCResourceError(%q) = false", tc.kind)
		}
		if IsDSCResourceError(err, DSCResourceErrorKind("other")) {
			t.Errorf("IsDSCResourceError(%q, other) = true", tc.kind)
		}
	}
}

func TestMapDSCKind(t *testing.T) {
	if got := mapDSCKind("lcm_conflict"); got != DSCResourceErrorLCMConflict {
		t.Errorf("mapDSCKind(lcm_conflict) = %q", got)
	}
	if got := mapDSCKind("set_failed"); got != DSCResourceErrorSetFailed {
		t.Errorf("mapDSCKind(set_failed) = %q", got)
	}
	if got := mapDSCKind("engine_busy"); got != DSCResourceErrorEngineBusy {
		t.Errorf("mapDSCKind(engine_busy) = %q, want engine_busy", got)
	}
	if got := mapDSCKind("bogus"); got != DSCResourceErrorUnknown {
		t.Errorf("mapDSCKind(bogus) = %q, want unknown", got)
	}
}

// ---------------------------------------------------------------------------
// LCM gate fixtures
// ---------------------------------------------------------------------------

func TestGateDSCLCM(t *testing.T) {
	cases := []struct {
		name        string
		refreshMode string
		lcmState    string
		wantErrKind DSCResourceErrorKind
	}{
		{"push idle passes", "PUSH", "Idle", ""},
		{"push lowercase passes", "push", "idle", ""},
		{"disabled idle passes", "Disabled", "Idle", ""},
		{"disabled empty state passes", "Disabled", "", ""},
		{"pull idle conflicts", "Pull", "Idle", DSCResourceErrorLCMConflict},
		{"pull casing conflicts", "pull", "IDLE", DSCResourceErrorLCMConflict},
		{"push busy conflicts", "PUSH", "Busy", DSCResourceErrorLCMConflict},
		{"push pending reboot conflicts", "PUSH", "PendingReboot", DSCResourceErrorLCMConflict},
		{"push pending configuration conflicts", "Push", "PendingConfiguration", DSCResourceErrorLCMConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := gateDSCLCM(tc.refreshMode, tc.lcmState, "M", "R")
			if tc.wantErrKind == "" {
				if err != nil {
					t.Fatalf("gateDSCLCM() = %v, want nil", err)
				}
				return
			}
			if !IsDSCResourceError(err, tc.wantErrKind) {
				t.Fatalf("gateDSCLCM() = %v, want kind %q", err, tc.wantErrKind)
			}
			// The remediation text must state that LCM settings are never
			// changed by the gateway.
			if !strings.Contains(err.Error(), "never changes LCM settings") {
				t.Errorf("lcm_conflict message lacks the never-changes-LCM remediation: %q", err.Error())
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Coercion table
// ---------------------------------------------------------------------------

func TestCoerceDSCProperties(t *testing.T) {
	creds := map[string]DSCredential{"Credential": {Username: "u", Password: "p"}}
	cases := []struct {
		name    string
		props   map[string]any
		creds   map[string]DSCredential
		wo      map[string]string
		woLists map[string][]string
		wantErr DSCResourceErrorKind
		wantMsg string
		check   func(t *testing.T, out map[string]any)
	}{
		{
			name:  "valid full document canonicalises keys",
			props: map[string]any{"name": "X", "value": "1", "ensure": "Present", "path": true, "target": "machine", "port": int64(80)},
			creds: creds,
			check: func(t *testing.T, out map[string]any) {
				if out["Name"] != "X" {
					t.Errorf("canonical key casing not applied: %v", out)
				}
				if out["Port"] != int64(80) {
					t.Errorf("Port = %v (%T), want int64(80)", out["Port"], out["Port"])
				}
				// ValueMap match is case-insensitive but canonicalises to the schema entry.
				if out["Target"] != "Machine" {
					t.Errorf("Target = %v, want Machine (schema canonical)", out["Target"])
				}
			},
		},
		{
			name:    "unknown property",
			props:   map[string]any{"Name": "X", "Bogus": "1"},
			creds:   creds,
			wantErr: DSCResourceErrorInvalidProperty,
		},
		{
			name:    "credential passed inline",
			props:   map[string]any{"Name": "X", "Credential": "u"},
			creds:   map[string]DSCredential{},
			wantErr: DSCResourceErrorInvalidProperty,
		},
		{
			name:    "missing mandatory string",
			props:   map[string]any{"Value": "1"},
			creds:   creds,
			wantErr: DSCResourceErrorMissingProperty,
			// Per-type guidance (issue #660 review): string properties
			// name the properties_wo alternative.
			wantMsg: `set properties["Name"], or properties_wo["Name"] with properties_wo_version for secret values`,
		},
		{
			name:    "missing mandatory credential",
			props:   map[string]any{"Name": "X"},
			creds:   map[string]DSCredential{},
			wantErr: DSCResourceErrorMissingProperty,
		},
		{
			name:    "null mandatory is missing",
			props:   map[string]any{"Name": nil},
			creds:   creds,
			wantErr: DSCResourceErrorMissingProperty,
		},
		{
			name:    "string type mismatch",
			props:   map[string]any{"Name": "X", "Value": int64(1)},
			creds:   creds,
			wantErr: DSCResourceErrorInvalidValue,
		},
		{
			name:    "bool type mismatch",
			props:   map[string]any{"Name": "X", "Path": "true"},
			creds:   creds,
			wantErr: DSCResourceErrorInvalidValue,
		},
		{
			name:    "integer out of range",
			props:   map[string]any{"Name": "X", "Port": int64(1 << 40)},
			creds:   creds,
			wantErr: DSCResourceErrorInvalidValue,
		},
		{
			name:    "fractional float rejected",
			props:   map[string]any{"Name": "X", "Port": 1.5},
			creds:   creds,
			wantErr: DSCResourceErrorInvalidValue,
		},
		{
			name:  "integral float accepted",
			props: map[string]any{"Name": "X", "Port": 80.0},
			creds: creds,
			check: func(t *testing.T, out map[string]any) {
				if out["Port"] != int64(80) {
					t.Errorf("Port = %v", out["Port"])
				}
			},
		},
		{
			name:    "valuemap violation",
			props:   map[string]any{"Name": "X", "Ensure": "Sometimes"},
			creds:   creds,
			wantErr: DSCResourceErrorInvalidValue,
		},
		{
			name:    "array element type mismatch",
			props:   map[string]any{"Name": "X", "DependsOn": []any{"[x]", int64(1)}},
			creds:   creds,
			wantErr: DSCResourceErrorInvalidValue,
		},
		{
			name:    "non-array for array type",
			props:   map[string]any{"Name": "X", "DependsOn": "[x]"},
			creds:   creds,
			wantErr: DSCResourceErrorInvalidValue,
		},
		{
			name:  "null optional dropped",
			props: map[string]any{"Name": "X", "Value": nil},
			creds: creds,
			check: func(t *testing.T, out map[string]any) {
				if _, ok := out["Value"]; ok {
					t.Errorf("null optional must be dropped: %v", out)
				}
			},
		},
		{
			name:    "credential for non-credential property",
			props:   map[string]any{"Name": "X"},
			creds:   map[string]DSCredential{"Value": {Username: "u", Password: "p"}},
			wantErr: DSCResourceErrorInvalidProperty,
		},
		{
			name:    "credential for unknown property",
			props:   map[string]any{"Name": "X"},
			creds:   map[string]DSCredential{"Bogus": {Username: "u", Password: "p"}},
			wantErr: DSCResourceErrorInvalidProperty,
		},
		{
			name:  "write-only string secret accepted",
			props: map[string]any{"Name": "X"},
			creds: creds,
			wo:    map[string]string{"ApiKey": "s3cret-value"},
			check: func(t *testing.T, out map[string]any) {
				if out["ApiKey"] != "s3cret-value" {
					t.Errorf("ApiKey = %v, want the write-only value merged into the coerced doc", out["ApiKey"])
				}
			},
		},
		{
			name:  "write-only string satisfies mandatory string",
			props: map[string]any{},
			creds: creds,
			wo:    map[string]string{"Name": "via-wo"},
			check: func(t *testing.T, out map[string]any) {
				if out["Name"] != "via-wo" {
					t.Errorf("Name = %v, want the write-only mandatory value", out["Name"])
				}
			},
		},
		{
			name:    "write-only for PSCredential property rejected",
			props:   map[string]any{"Name": "X"},
			creds:   map[string]DSCredential{},
			wo:      map[string]string{"Credential": "not-a-credential-pair"},
			wantErr: DSCResourceErrorInvalidProperty,
		},
		{
			name:    "write-only for unknown property rejected",
			props:   map[string]any{"Name": "X"},
			creds:   creds,
			wo:      map[string]string{"Bogus": "v"},
			wantErr: DSCResourceErrorInvalidProperty,
		},
		{
			name:    "write-only also in plain properties rejected",
			props:   map[string]any{"Name": "X", "ApiKey": "plain"},
			creds:   creds,
			wo:      map[string]string{"apikey": "wo"},
			wantErr: DSCResourceErrorInvalidProperty,
		},
		{
			name:    "write-only for integer property rejected",
			props:   map[string]any{"Name": "X"},
			creds:   creds,
			wo:      map[string]string{"Port": "80"},
			wantErr: DSCResourceErrorInvalidProperty,
		},
		{
			name:    "write-only for bool property rejected",
			props:   map[string]any{"Name": "X"},
			creds:   creds,
			wo:      map[string]string{"Path": "true"},
			wantErr: DSCResourceErrorInvalidProperty,
		},
		{
			name:    "write-only for string array property rejected",
			props:   map[string]any{"Name": "X"},
			creds:   creds,
			wo:      map[string]string{"DependsOn": "[x]"},
			wantErr: DSCResourceErrorInvalidProperty,
		},
		{
			name:    "write-only list accepted for string array property",
			props:   map[string]any{"Name": "X"},
			creds:   creds,
			woLists: map[string][]string{"DependsOn": {"[a]", "[b]"}},
			check: func(t *testing.T, out map[string]any) {
				got, ok := out["DependsOn"].([]any)
				if !ok || len(got) != 2 || got[0] != "[a]" || got[1] != "[b]" {
					t.Errorf("DependsOn = %v, want the write-only list merged into the coerced doc", out["DependsOn"])
				}
			},
		},
		{
			name:    "write-only list for scalar string property rejected",
			props:   map[string]any{"Name": "X"},
			creds:   creds,
			woLists: map[string][]string{"ApiKey": {"s3cret-value"}},
			wantErr: DSCResourceErrorInvalidProperty,
		},
		{
			name:    "write-only list for PSCredential property rejected",
			props:   map[string]any{"Name": "X"},
			creds:   map[string]DSCredential{},
			woLists: map[string][]string{"Credential": {"u", "p"}},
			wantErr: DSCResourceErrorInvalidProperty,
		},
		{
			name:    "write-only list for unknown property rejected",
			props:   map[string]any{"Name": "X"},
			creds:   creds,
			woLists: map[string][]string{"Bogus": {"v"}},
			wantErr: DSCResourceErrorInvalidProperty,
		},
		{
			name:    "write-only list also in plain properties rejected",
			props:   map[string]any{"Name": "X", "DependsOn": []any{"[a]"}},
			creds:   creds,
			woLists: map[string][]string{"dependson": {"[b]"}},
			wantErr: DSCResourceErrorInvalidProperty,
		},
		{
			name:    "write-only list also in scalar write-only rejected",
			props:   map[string]any{"Name": "X"},
			creds:   creds,
			wo:      map[string]string{"DependsOn": "[a]"},
			woLists: map[string][]string{"DependsOn": {"[a]"}},
			wantErr: DSCResourceErrorInvalidProperty,
			// Pin the cross-channel pre-check diagnostic (issue #660
			// review): kind alone would also pass via the scalar
			// type check, so the exact both-channels phrase is asserted.
			wantMsg: "is supplied in both properties_wo and properties_wo_list: supply it through exactly one write-only channel",
		},
		{
			name:    "write-only list for non-string array target rejected",
			props:   map[string]any{"Name": "X"},
			creds:   creds,
			woLists: map[string][]string{"TokenExpiryHours": {"24"}},
			wantErr: DSCResourceErrorInvalidProperty,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := CoerceDSCProperties(testDSCSchema(), tc.props, tc.creds, tc.wo, tc.woLists)
			if tc.wantErr != "" {
				if !IsDSCResourceError(err, tc.wantErr) {
					t.Fatalf("CoerceDSCProperties() = %v, want kind %q", err, tc.wantErr)
				}
				if tc.wantMsg != "" && !strings.Contains(err.Error(), tc.wantMsg) {
					t.Fatalf("CoerceDSCProperties() error = %q, want message containing %q", err.Error(), tc.wantMsg)
				}
				return
			}
			if err != nil {
				t.Fatalf("CoerceDSCProperties() = %v, want nil", err)
			}
			if tc.check != nil {
				tc.check(t, out)
			}
		})
	}
}

func TestCoerceDSCProperties_EmbeddedOneLevel(t *testing.T) {
	schema := &DSCResourceSchema{
		ModuleName: "M", ResourceName: "R",
		Properties: []DSCPropertySchema{
			{Name: "Filter", PropertyType: "msft_keyvaluepair"},
		},
	}
	// One nesting level passes.
	out, err := CoerceDSCProperties(schema,
		map[string]any{"Filter": map[string]any{"Key": "k", "Value": "v", "N": int64(1)}},
		nil, nil, nil)
	if err != nil {
		t.Fatalf("one-level embedded = %v, want nil", err)
	}
	embedded, ok := out["Filter"].(map[string]any)
	if !ok || embedded["Key"] != "k" {
		t.Errorf("embedded content lost: %v", out)
	}
	// Two nesting levels fail. Plain path (issue #689 F02): the
	// structural guidance reaches the caller verbatim, naming the
	// nested KEY only — the value under it is never echoed.
	_, err = CoerceDSCProperties(schema,
		map[string]any{"Filter": map[string]any{"Sub": map[string]any{"K": "plain-marker-value"}}},
		nil, nil, nil)
	if !IsDSCResourceError(err, DSCResourceErrorInvalidValue) {
		t.Errorf("two-level embedded = %v, want invalid_value", err)
	}
	if err != nil && !strings.Contains(err.Error(), `supports one nesting level: nested object "Sub" must hold only scalar or array values`) {
		t.Errorf("two-level embedded error = %q, want the one-nesting-level guidance", err.Error())
	}
	if err != nil && strings.Contains(err.Error(), "plain-marker-value") {
		t.Errorf("two-level embedded error echoes the plain value: %q", err.Error())
	}
	// A non-map for an embedded type fails, with the fixed type word
	// only (never the offending scalar) on the plain path too.
	_, err = CoerceDSCProperties(schema, map[string]any{"Filter": "plain-scalar-marker"}, nil, nil, nil)
	if !IsDSCResourceError(err, DSCResourceErrorInvalidValue) {
		t.Errorf("scalar embedded = %v, want invalid_value", err)
	}
	if err != nil && !strings.Contains(err.Error(), "takes an embedded instance (object with scalar values): got string") {
		t.Errorf("scalar embedded error = %q, want the embedded-instance guidance", err.Error())
	}
	if err != nil && strings.Contains(err.Error(), "plain-scalar-marker") {
		t.Errorf("scalar embedded error echoes the plain value: %q", err.Error())
	}
}

// TestCoerceDSCProperties_WOListMandatoryAndNoEcho covers the typed list
// channel (issue #660): a mandatory string[] property is satisfied by
// properties_wo_list alone, and a ValueMap violation on a list element
// fails without echoing the secret element (the shared scalar ValueMap
// branch would otherwise print it).
func TestCoerceDSCProperties_WOListMandatoryAndNoEcho(t *testing.T) {
	schema := &DSCResourceSchema{
		ModuleName: "M", ResourceName: "R",
		Properties: []DSCPropertySchema{
			{Name: "Name", PropertyType: "string", Mandatory: true, IsKey: true},
			{Name: "Secrets", PropertyType: "string[]", Mandatory: true, Values: []string{"alpha", "beta"}},
		},
	}
	out, err := CoerceDSCProperties(schema,
		map[string]any{"Name": "X"},
		nil, nil,
		map[string][]string{"Secrets": {"alpha", "beta"}})
	if err != nil {
		t.Fatalf("mandatory string[] via properties_wo_list = %v, want nil", err)
	}
	if got, ok := out["Secrets"].([]any); !ok || len(got) != 2 {
		t.Errorf("Secrets = %v, want the coerced write-only list", out["Secrets"])
	}

	// Without the list the mandatory property is missing, and the
	// guidance names the properties_wo_list alternative (issue #660
	// review, string[] wording).
	_, err = CoerceDSCProperties(schema, map[string]any{"Name": "X"}, nil, nil, nil)
	if !IsDSCResourceError(err, DSCResourceErrorMissingProperty) {
		t.Errorf("mandatory string[] without any value = %v, want missing_property", err)
	}
	if err == nil || !strings.Contains(err.Error(), `set properties["Secrets"], or properties_wo_list["Secrets"] with properties_wo_version for secret values`) {
		t.Errorf("mandatory string[] guidance = %q, want properties_wo_list alternative", err)
	}
	// The error context carries the schema type (provider Delete
	// branching reads it).
	var mde *DSCResourceError
	if errors.As(err, &mde) && mde.Context["property_type"] != "string[]" {
		t.Errorf("missing_property context property_type = %q, want string[]", mde.Context["property_type"])
	}

	// A ValueMap violation must not echo the offending secret element.
	_, err = CoerceDSCProperties(schema,
		map[string]any{"Name": "X"},
		nil, nil,
		map[string][]string{"Secrets": {"alpha", "s3cret-element"}})
	if !IsDSCResourceError(err, DSCResourceErrorInvalidValue) {
		t.Fatalf("ValueMap violation on list element = %v, want invalid_value", err)
	}
	if strings.Contains(err.Error(), "s3cret-element") {
		t.Errorf("error echoes a properties_wo_list element: %q", err.Error())
	}
	var de *DSCResourceError
	if errors.As(err, &de) {
		for k, v := range de.Context {
			if strings.Contains(v, "s3cret-element") {
				t.Errorf("error context %s echoes a list element: %q", k, v)
			}
		}
	}
}

// TestDSCSecretLikeName pins the shared secret-name matcher (issues
// #567/#660): case-insensitive, underscore-insensitive substring match
// over the widened list, with benign names unmatched.
func TestDSCSecretLikeName(t *testing.T) {
	for _, name := range []string{
		"Password", "UserPassword", "ApiKey", "api_key", "API_KEY", "Api_Key",
		"PrivateKey", "private_key", "PRIVATEKEY", "Passphrase", "ConnectionString",
		"AccessKeyId", "SharedKey", "EncryptionKey", "SigningKey", "AuthKey",
		"Secret", "Token", "Credential", "ClientSecretValue",
	} {
		if !DSCSecretLikeName(name) {
			t.Errorf("DSCSecretLikeName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"Hostname", "Description", "Name", "Value", "Path"} {
		if DSCSecretLikeName(name) {
			t.Errorf("DSCSecretLikeName(%q) = true, want false", name)
		}
	}
}

// ---------------------------------------------------------------------------
// ID hash
// ---------------------------------------------------------------------------

func TestBuildDSCResourceID(t *testing.T) {
	schema := testDSCSchema()
	// Key-marked properties feed the ID: only Name here.
	id1 := BuildDSCResourceID("M", "R", DSCKeyProperties(schema, map[string]any{"Name": "X", "Value": "1"}, nil))
	id2 := BuildDSCResourceID("M", "R", DSCKeyProperties(schema, map[string]any{"Name": "X", "Value": "2"}, nil))
	if id1 != id2 {
		t.Errorf("non-key property change altered the ID: %q vs %q", id1, id2)
	}
	id3 := BuildDSCResourceID("M", "R", DSCKeyProperties(schema, map[string]any{"Name": "Y", "Value": "1"}, nil))
	if id1 == id3 {
		t.Errorf("key property change did not alter the ID: %q", id1)
	}
	if !strings.HasPrefix(id1, "M|R|") {
		t.Errorf("ID %q lacks the module|resource| prefix", id1)
	}
	hexPart := strings.TrimPrefix(id1, "M|R|")
	if len(hexPart) != 64 {
		t.Errorf("ID hash %q is not 64 hex chars", hexPart)
	}
	// The hash is the SHA-256 of the canonical JSON of the key properties.
	canon, _ := json.Marshal(map[string]any{"Name": "X"})
	sum := sha256.Sum256(canon)
	if want := "M|R|" + hex.EncodeToString(sum[:]); id1 != want {
		t.Errorf("ID = %q, want %q", id1, want)
	}
	// Case-insensitive key matching with canonical output keys.
	keys := DSCKeyProperties(schema, map[string]any{"name": "X"}, nil)
	if keys["Name"] != "X" {
		t.Errorf("key props = %v, want canonical Name key", keys)
	}
	// No Key marks: mandatory properties feed the ID.
	noKey := &DSCResourceSchema{ModuleName: "M", ResourceName: "R", Properties: []DSCPropertySchema{
		{Name: "A", PropertyType: "string", Mandatory: true},
		{Name: "B", PropertyType: "string"},
	}}
	idA := BuildDSCResourceID("M", "R", DSCKeyProperties(noKey, map[string]any{"A": "1", "B": "x"}, nil))
	idB := BuildDSCResourceID("M", "R", DSCKeyProperties(noKey, map[string]any{"A": "1", "B": "y"}, nil))
	if idA != idB {
		t.Errorf("non-mandatory change altered the mandatory-keyed ID")
	}
	// No Key or mandatory marks: every supplied property feeds the ID.
	plain := &DSCResourceSchema{ModuleName: "M", ResourceName: "R", Properties: []DSCPropertySchema{
		{Name: "B", PropertyType: "string"},
		{Name: "A", PropertyType: "string"},
	}}
	idC := BuildDSCResourceID("M", "R", DSCKeyProperties(plain, map[string]any{"B": "2", "A": "1"}, nil))
	idD := BuildDSCResourceID("M", "R", DSCKeyProperties(plain, map[string]any{"A": "1", "B": "2"}, nil))
	if idC != idD {
		t.Errorf("map order altered the sorted-all ID: %q vs %q", idC, idD)
	}
	// Write-only string secrets never feed the ID (issue #567): a mandatory
	// ApiKey supplied only via properties_wo is excluded from key selection
	// exactly like a PSCredential, so rotating it keeps the ID stable.
	woSchema := &DSCResourceSchema{ModuleName: "M", ResourceName: "R", Properties: []DSCPropertySchema{
		{Name: "A", PropertyType: "string", Mandatory: true},
		{Name: "ApiKey", PropertyType: "string", Mandatory: true},
	}}
	kp := DSCKeyProperties(woSchema, map[string]any{"A": "1", "ApiKey": "s3cret"}, []string{"apikey"})
	if _, ok := kp["ApiKey"]; ok {
		t.Errorf("write-only property fed the ID key selection: %v", kp)
	}
	idW1 := BuildDSCResourceID("M", "R", DSCKeyProperties(woSchema, map[string]any{"A": "1", "ApiKey": "one"}, []string{"ApiKey"}))
	idW2 := BuildDSCResourceID("M", "R", DSCKeyProperties(woSchema, map[string]any{"A": "1", "ApiKey": "two"}, []string{"ApiKey"}))
	if idW1 != idW2 {
		t.Errorf("write-only value change altered the ID: %q vs %q", idW1, idW2)
	}
	// Without the write-only names the same mandatory property does feed the ID.
	idNoWO := BuildDSCResourceID("M", "R", DSCKeyProperties(woSchema, map[string]any{"A": "1", "ApiKey": "one"}, nil))
	if idNoWO == idW1 {
		t.Errorf("mandatory ApiKey unexpectedly excluded without woNames: %q", idNoWO)
	}
}

// ---------------------------------------------------------------------------
// Stdin composition
// ---------------------------------------------------------------------------

func TestComposeDSCStdin(t *testing.T) {
	stdin, err := ComposeDSCStdin(`{"Name":"X"}`, map[string]DSCredential{
		"Credential": {Username: "DOMAIN\\u", Password: "s3cret"},
	})
	if err != nil {
		t.Fatalf("ComposeDSCStdin() = %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(stdin, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("stdin has %d lines, want 2 (properties + credentials)", len(lines))
	}
	if lines[0] != `{"Name":"X"}` {
		t.Errorf("first line = %q, want the properties JSON document", lines[0])
	}
	var credDoc map[string]map[string]string
	if jerr := json.Unmarshal([]byte(lines[1]), &credDoc); jerr != nil {
		t.Fatalf("second line is not JSON: %v", jerr)
	}
	if credDoc["Credential"]["username"] != "DOMAIN\\u" || credDoc["Credential"]["password"] != "s3cret" {
		t.Errorf("credential line = %v", credDoc)
	}
	// Empty documents and nil credentials are legal.
	stdin, err = ComposeDSCStdin("", nil)
	if err != nil {
		t.Fatalf("ComposeDSCStdin(empty) = %v", err)
	}
	if stdin != "{}\n{}\n" {
		t.Errorf("empty ComposeDSCStdin() = %q, want %q", stdin, "{}\n{}\n")
	}
	// Newlines in secrets fail closed: ReadLine would truncate them.
	for _, tc := range []struct {
		name string
		cred DSCredential
	}{
		{"newline password", DSCredential{Username: "u", Password: "a\nb"}},
		{"cr password", DSCredential{Username: "u", Password: "a\rb"}},
		{"newline username", DSCredential{Username: "a\nb", Password: "p"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ComposeDSCStdin("{}", map[string]DSCredential{"Credential": tc.cred})
			if !IsDSCResourceError(err, DSCResourceErrorInvalidValue) {
				t.Errorf("ComposeDSCStdin() = %v, want invalid_value", err)
			}
		})
	}
	if _, err := ComposeDSCStdin("{}", map[string]DSCredential{"Credential": {Username: "", Password: "p"}}); !IsDSCResourceError(err, DSCResourceErrorInvalidValue) {
		t.Errorf("empty username = %v, want invalid_value", err)
	}
}

// ---------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------

// dscRedactedPlaceholderForTest recomputes the issue #638 placeholder for a
// value: "<redacted:sha256:<hex>>" over the value's canonical JSON encoding
// (encoding/json sorts map keys). Test values always marshal, so the
// fallback never matches production output on the first try.
func dscRedactedPlaceholderForTest(v any) string {
	canon, err := json.Marshal(v)
	if err != nil {
		return "<redacted:sha256:unmarshalable>"
	}
	sum := sha256.Sum256(canon)
	return "<redacted:sha256:" + hex.EncodeToString(sum[:]) + ">"
}

func TestRedactDSCState(t *testing.T) {
	schema := testDSCSchema()
	raw := map[string]any{
		"Name":  "X",
		"Value": "1",
		"Nulls": nil,
		"Credential": map[string]any{
			"UserName": "u",
			"Password": "System.Security.SecureString",
		},
		"DependsOn": map[string]any{
			"Key":        "k",
			"NullNested": nil,
			"Cred":       map[string]any{"username": "u", "password": "p"},
		},
		// Host envelope metadata is not schema-declared and must be
		// dropped so current_state_json carries no volatile noise.
		"CimSystemProperties": map[string]any{"ServerName": "localhost"},
		"ConfigurationName":   "localhost",
	}
	redacted := RedactDSCState(schema, raw, nil)
	if _, ok := redacted["Credential"]; ok {
		t.Errorf("credential value survived redaction: %v", redacted)
	}
	if _, ok := redacted["Nulls"]; ok {
		t.Errorf("null value survived redaction: %v", redacted)
	}
	if _, ok := redacted["CimSystemProperties"]; ok {
		t.Errorf("undeclared host metadata survived redaction: %v", redacted)
	}
	if _, ok := redacted["ConfigurationName"]; ok {
		t.Errorf("undeclared host metadata survived redaction: %v", redacted)
	}
	nested, ok := redacted["DependsOn"].(map[string]any)
	if !ok {
		t.Fatalf("nested object lost its shape: %v", redacted)
	}
	if _, ok := nested["Cred"]; ok {
		t.Errorf("nested credential survived redaction: %v", nested)
	}
	if _, ok := nested["NullNested"]; ok {
		t.Errorf("nested null survived redaction: %v", nested)
	}
	if redacted["Name"] != "X" || nested["Key"] != "k" {
		t.Errorf("plain values lost: %v", redacted)
	}
	// Serialised output carries no secret.
	out, _ := json.Marshal(redacted)
	if strings.Contains(string(out), "SecureString") || strings.Contains(string(out), `"password"`) {
		t.Errorf("serialised redacted state leaks secrets: %s", out)
	}
}

func TestRedactDSCState_WOStringSecrets(t *testing.T) {
	schema := testDSCSchema()
	raw := map[string]any{
		"Name":   "X",
		"ApiKey": "s3cret-value",
		"Value":  "plain",
		"DependsOn": map[string]any{
			"ApiKey": "nested-secret",
			"Key":    "k",
		},
	}
	// Case-insensitive exact-name drop, top level and nested (issue #567).
	redacted := RedactDSCState(schema, raw, []string{"apikey"})
	if _, ok := redacted["ApiKey"]; ok {
		t.Errorf("write-only string secret survived redaction: %v", redacted)
	}
	nested, ok := redacted["DependsOn"].(map[string]any)
	if !ok {
		t.Fatalf("nested object lost its shape: %v", redacted)
	}
	if _, ok := nested["ApiKey"]; ok {
		t.Errorf("nested write-only secret survived redaction: %v", nested)
	}
	if redacted["Name"] != "X" || redacted["Value"] != "plain" || nested["Key"] != "k" {
		t.Errorf("non-secret values lost: %v", redacted)
	}
	out, _ := json.Marshal(redacted)
	if strings.Contains(string(out), "s3cret-value") || strings.Contains(string(out), "nested-secret") {
		t.Errorf("serialised redacted state leaks write-only secrets: %s", out)
	}
	// True-secret contract (issue #638): a write-only-declared property is
	// fully dropped — no key and no placeholder/hash anywhere in the output.
	if strings.Contains(string(out), "<redacted") {
		t.Errorf("serialised redacted state carries a placeholder for a write-only secret (true secrets must be fully dropped): %s", out)
	}
	// Without woNames the always-on heuristic placeholder-redacts ApiKey
	// instead of deleting it (issue #638): the key stays with a
	// deterministic <redacted:sha256:...> placeholder over the host value,
	// so a changed host value still changes current_state_json (drift
	// signal) without leaking the value.
	kept := RedactDSCState(schema, raw, nil)
	if got, want := kept["ApiKey"], dscRedactedPlaceholderForTest("s3cret-value"); got != want {
		t.Errorf("ApiKey without woNames = %v, want placeholder %v (heuristic must placeholder-redact, issue #638)", got, want)
	}
	keptNested, ok := kept["DependsOn"].(map[string]any)
	if !ok {
		t.Fatalf("nested object lost its shape without woNames: %v", kept)
	}
	if got, want := keptNested["ApiKey"], dscRedactedPlaceholderForTest("nested-secret"); got != want {
		t.Errorf("nested ApiKey without woNames = %v, want placeholder %v: %v", got, want, keptNested)
	}
	if kept["Value"] != "plain" {
		t.Errorf("non-suspicious string lost without woNames: %v", kept)
	}
	keptOut, _ := json.Marshal(kept)
	for _, leak := range []string{"s3cret-value", "nested-secret"} {
		if strings.Contains(string(keptOut), leak) {
			t.Errorf("serialised heuristic-redacted state leaks %q: %s", leak, keptOut)
		}
	}
}

func TestRedactDSCState_HeuristicAlwaysOn(t *testing.T) {
	schema := testDSCSchema()
	raw := map[string]any{
		"Name":                 "X",
		"ApiKey":               "plain-configured-secret",
		"PasswordNeverExpires": true,
		"TokenExpiryHours":     float64(24),
		"Value":                "plain",
		"DependsOn": map[string]any{
			"Token": "nested-secret",
			"Key":   "k",
		},
	}
	// woNames names an unrelated property: the heuristic still
	// placeholder-redacts every secret-sounding string property
	// (data-source simulation: no names; issue #638).
	redacted := RedactDSCState(schema, raw, []string{"Unrelated"})
	if got, want := redacted["ApiKey"], dscRedactedPlaceholderForTest("plain-configured-secret"); got != want {
		t.Errorf("ApiKey = %v, want placeholder %v (heuristic must placeholder-redact top-level strings, issue #638)", got, want)
	}
	// Top-level non-string heuristic remains a full drop (issue #689,
	// kept by #638): bool/int secret-sounding names stay absent — the
	// former exact-string/string[] type gate that retained them was
	// removed, but #638 placeholder treatment covers only top-level
	// exact-string properties at this level.
	if _, ok := redacted["PasswordNeverExpires"]; ok {
		t.Errorf("bool PasswordNeverExpires retained (all-types heuristic): %v", redacted)
	}
	if _, ok := redacted["TokenExpiryHours"]; ok {
		t.Errorf("int TokenExpiryHours retained (all-types heuristic): %v", redacted)
	}
	if redacted["Name"] != "X" || redacted["Value"] != "plain" {
		t.Errorf("non-suspicious values lost: %v", redacted)
	}
	nested, ok := redacted["DependsOn"].(map[string]any)
	if !ok {
		t.Fatalf("nested object lost its shape: %v", redacted)
	}
	if got, want := nested["Token"], dscRedactedPlaceholderForTest("nested-secret"); got != want {
		t.Errorf("nested Token = %v, want placeholder %v (nested heuristic must placeholder-redact, issue #638): %v", got, want, nested)
	}
	if nested["Key"] != "k" {
		t.Errorf("nested plain entry lost: %v", nested)
	}
	out, _ := json.Marshal(redacted)
	if strings.Contains(string(out), "plain-configured-secret") || strings.Contains(string(out), "nested-secret") {
		t.Errorf("serialised redacted state leaks secrets: %s", out)
	}
	// Credential-typed drops are unchanged by the heuristic and remain
	// fully dropped with no placeholder (true-secret contract, #638).
	credRaw := map[string]any{"Name": "X", "Credential": map[string]any{"UserName": "u", "Password": "cred-secret"}}
	credOut := RedactDSCState(schema, credRaw, nil)
	if _, ok := credOut["Credential"]; ok {
		t.Errorf("credential survived heuristic-era redaction: %v", credOut)
	}
	credSerialised, _ := json.Marshal(credOut)
	if strings.Contains(string(credSerialised), "<redacted") || strings.Contains(string(credSerialised), "cred-secret") {
		t.Errorf("serialised credential redaction carries a placeholder or the value (true secrets fully dropped): %s", credSerialised)
	}
}

// TestRedactDSCState_WidenedHeuristic covers issue #660 as widened by
// #689 and amended by #638: the heuristic placeholder-redacts
// secret-sounding top-level string properties (PrivateKey) and nested
// entries, still fully drops secret-sounding top-level properties of
// every other schema type (string[], bool/int included, per #689), and
// exact-name woNames drops stay type-independent and fully dropped with
// no placeholder (true-secret contract, #638).
func TestRedactDSCState_WidenedHeuristic(t *testing.T) {
	schema := &DSCResourceSchema{
		ModuleName: "M", ResourceName: "R",
		Properties: []DSCPropertySchema{
			{Name: "Name", PropertyType: "string", Mandatory: true, IsKey: true},
			{Name: "PrivateKey", PropertyType: "string"},
			{Name: "ConnectionStrings", PropertyType: "string[]"},
			{Name: "AuthKeys", PropertyType: "string[]"},
			{Name: "Hostname", PropertyType: "string"},
			{Name: "PasswordNeverExpires", PropertyType: "bool"},
			{Name: "TokenExpiryHours", PropertyType: "uint32"},
			{Name: "DependsOn", PropertyType: "string[]"},
		},
	}
	raw := map[string]any{
		"Name":                 "X",
		"PrivateKey":           "pem-blob",
		"ConnectionStrings":    []any{"Server=.;Password=p"},
		"AuthKeys":             []any{"key-1", "key-2"},
		"Hostname":             "host1",
		"PasswordNeverExpires": true,
		"TokenExpiryHours":     float64(24),
		"DependsOn": map[string]any{
			"SigningKey": "nested-secret",
			"Key":        "k",
		},
	}
	redacted := RedactDSCState(schema, raw, nil)
	// Top-level exact-string heuristic hit: placeholder-redacted, present
	// (issue #638) — the host value itself must not appear anywhere.
	if got, want := redacted["PrivateKey"], dscRedactedPlaceholderForTest("pem-blob"); got != want {
		t.Errorf("PrivateKey = %v, want placeholder %v (top-level string heuristic must placeholder-redact, issue #638)", got, want)
	}
	for _, dropped := range []string{"ConnectionStrings", "AuthKeys"} {
		if _, ok := redacted[dropped]; ok {
			t.Errorf("widened-heuristic property %q retained: %v", dropped, redacted)
		}
	}
	// All-types heuristic (issue #689): bool/int secret-sounding
	// properties are dropped as well.
	for _, dropped := range []string{"PasswordNeverExpires", "TokenExpiryHours"} {
		if _, ok := redacted[dropped]; ok {
			t.Errorf("all-types-heuristic property %q retained: %v", dropped, redacted)
		}
	}
	if redacted["Hostname"] != "host1" || redacted["Name"] != "X" {
		t.Errorf("benign values lost: %v", redacted)
	}
	// Nested entries keep the name-only heuristic (no schema type there).
	nested, ok := redacted["DependsOn"].(map[string]any)
	if !ok {
		t.Fatalf("nested object lost its shape: %v", redacted)
	}
	if got, want := nested["SigningKey"], dscRedactedPlaceholderForTest("nested-secret"); got != want {
		t.Errorf("nested SigningKey = %v, want placeholder %v (nested heuristic must placeholder-redact, issue #638): %v", got, want, nested)
	}
	if nested["Key"] != "k" {
		t.Errorf("nested benign entry lost: %v", nested)
	}
	out, _ := json.Marshal(redacted)
	for _, leak := range []string{"pem-blob", "Server=.;Password=p", "key-1", "nested-secret"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("serialised redacted state leaks %q: %s", leak, out)
		}
	}

	// Exact-name woNames drops are type-independent: they drop even a
	// benign string and a bool/int property when named.
	byName := RedactDSCState(schema, raw, []string{"hostname", "TokenExpiryHours", "ConnectionStrings"})
	for _, dropped := range []string{"Hostname", "TokenExpiryHours", "ConnectionStrings"} {
		if _, ok := byName[dropped]; ok {
			t.Errorf("woNames property %q retained (exact-name drop must be type-independent): %v", dropped, byName)
		}
	}
}

// TestRedactDSCState_HeuristicPlaceholderDrift638 (issue #638, C1): a
// heuristic-only string property (TokenEndpoint: secret-sounding name,
// neither write-only nor PSCredential-typed) is placeholder-redacted —
// present, never the host value — and the placeholder is deterministic in
// the value alone, so two different endpoint values produce different
// current_state_json content while the same value reproduces identically.
func TestRedactDSCState_HeuristicPlaceholderDrift638(t *testing.T) {
	schema := &DSCResourceSchema{
		ModuleName: "M", ResourceName: "R",
		Properties: []DSCPropertySchema{
			{Name: "Name", PropertyType: "string", Mandatory: true, IsKey: true},
			{Name: "TokenEndpoint", PropertyType: "string"},
		},
	}
	render := func(endpoint string) (map[string]any, string) {
		out := RedactDSCState(schema, map[string]any{"Name": "X", "TokenEndpoint": endpoint}, nil)
		serialised, _ := json.Marshal(out)
		return out, string(serialised)
	}
	alpha, alphaJSON := render("https://alpha.example/token")
	beta, betaJSON := render("https://beta.example/token")
	alphaAgain, alphaAgainJSON := render("https://alpha.example/token")

	if got, want := alpha["TokenEndpoint"], dscRedactedPlaceholderForTest("https://alpha.example/token"); got != want {
		t.Errorf("TokenEndpoint = %v, want placeholder %v (C1: present as placeholder, not the value, not absent)", got, want)
	}
	if got, want := beta["TokenEndpoint"], dscRedactedPlaceholderForTest("https://beta.example/token"); got != want {
		t.Errorf("TokenEndpoint = %v, want placeholder %v", got, want)
	}
	if alpha["TokenEndpoint"] == beta["TokenEndpoint"] {
		t.Errorf("different endpoint values produced the same placeholder: %v", alpha["TokenEndpoint"])
	}
	if alphaJSON == betaJSON {
		t.Errorf("different endpoint values produced identical current_state_json (no drift signal): %s", alphaJSON)
	}
	if got, want := alphaAgain["TokenEndpoint"], alpha["TokenEndpoint"]; got != want {
		t.Errorf("same endpoint value reproduced a different placeholder: %v vs %v", got, want)
	}
	if alphaAgainJSON != alphaJSON {
		t.Errorf("same endpoint value reproduced different current_state_json: %s vs %s", alphaAgainJSON, alphaJSON)
	}
	for _, leak := range []string{"https://alpha.example/token", "https://beta.example/token"} {
		if strings.Contains(alphaJSON, leak) || strings.Contains(betaJSON, leak) {
			t.Errorf("serialised redacted state leaks host value %q: %s / %s", leak, alphaJSON, betaJSON)
		}
	}
	if alpha["Name"] != "X" {
		t.Errorf("benign Name lost: %v", alpha)
	}
}

// TestRedactDSCState_TrueSecretsFullyDropped638 (issue #638, C2): true
// secrets stay fully redacted exactly as after #567 — a write-only-declared
// string property and a PSCredential-typed property are ABSENT entirely
// (no key, and no <redacted...> placeholder/hash for them), and a
// write-only parent is dropped before recursion so everything nested under
// it, benign entries included, is fully gone.
func TestRedactDSCState_TrueSecretsFullyDropped638(t *testing.T) {
	schema := &DSCResourceSchema{
		ModuleName: "M", ResourceName: "R",
		Properties: []DSCPropertySchema{
			{Name: "Name", PropertyType: "string", Mandatory: true, IsKey: true},
			{Name: "ApiKey", PropertyType: "string"},
			{Name: "Credential", PropertyType: "pscredential"},
			{Name: "Vault", PropertyType: "msft_vaultvalue"},
		},
	}
	raw := map[string]any{
		"Name":   "X",
		"ApiKey": "wo-top-level-secret",
		"Credential": map[string]any{
			"UserName": "u",
			"Password": "cred-secret-value",
		},
		"Vault": map[string]any{
			"PrivateKey": "wo-nested-secret",
			"Endpoint":   "wo-benign-endpoint",
		},
	}
	redacted := RedactDSCState(schema, raw, []string{"ApiKey", "Vault"})
	for _, dropped := range []string{"ApiKey", "Credential", "Vault"} {
		if _, ok := redacted[dropped]; ok {
			t.Errorf("true-secret property %q retained (must be fully absent, no placeholder — issue #638 C2): %v", dropped, redacted)
		}
	}
	if redacted["Name"] != "X" {
		t.Errorf("benign Name lost: %v", redacted)
	}
	out, _ := json.Marshal(redacted)
	// No placeholder anywhere: every secret-sounding hit in this document
	// is a true secret (write-only or PSCredential), so none may surface
	// as a <redacted:sha256:...> hash either.
	for _, leak := range []string{"wo-top-level-secret", "cred-secret-value", "wo-nested-secret", "wo-benign-endpoint", "<redacted"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("serialised true-secret redaction leaks %q (fully dropped means no value and no placeholder): %s", leak, out)
		}
	}
}

// TestRedactDSCState_NestedNonStringPlaceholder638 (issue #638, C3):
// nested bool/integer entries with secret-sounding names under a benign
// parent are placeholder-redacted (any JSON type — nested entries carry
// no schema type), never silently deleted, and the placeholder varies
// with the value. A nested credential-like map under a secret-sounding
// key, by contrast, stays fully absent with no placeholder.
func TestRedactDSCState_NestedNonStringPlaceholder638(t *testing.T) {
	schema := &DSCResourceSchema{
		ModuleName: "M", ResourceName: "R",
		Properties: []DSCPropertySchema{
			{Name: "Name", PropertyType: "string", Mandatory: true, IsKey: true},
			{Name: "DependsOn", PropertyType: "string[]"},
		},
	}
	render := func(extra map[string]any) map[string]any {
		dep := map[string]any{"Key": "k"}
		for k, v := range extra {
			dep[k] = v
		}
		return RedactDSCState(schema, map[string]any{"Name": "X", "DependsOn": dep}, nil)
	}
	nestedOf := func(t *testing.T, out map[string]any) map[string]any {
		t.Helper()
		nested, ok := out["DependsOn"].(map[string]any)
		if !ok {
			t.Fatalf("nested object lost its shape: %v", out)
		}
		return nested
	}

	first := nestedOf(t, render(map[string]any{
		"TokenEnabled":     true,
		"TokenExpiryHours": float64(24),
		"TokenCredential":  map[string]any{"UserName": "u2", "Password": "nested-cred-secret"},
	}))
	if got, want := first["TokenEnabled"], dscRedactedPlaceholderForTest(true); got != want {
		t.Errorf("nested TokenEnabled = %v, want placeholder %v (present, not deleted — issue #638 C3): %v", got, want, first)
	}
	if got, want := first["TokenExpiryHours"], dscRedactedPlaceholderForTest(float64(24)); got != want {
		t.Errorf("nested TokenExpiryHours = %v, want placeholder %v (present, not deleted — issue #638 C3): %v", got, want, first)
	}
	if _, ok := first["TokenCredential"]; ok {
		t.Errorf("nested credential-like map under secret-sounding key retained (must be fully absent, no placeholder): %v", first)
	}
	if first["Key"] != "k" {
		t.Errorf("nested benign Key lost: %v", first)
	}
	firstSerialised, _ := json.Marshal(render(map[string]any{
		"TokenEnabled":     true,
		"TokenExpiryHours": float64(24),
		"TokenCredential":  map[string]any{"UserName": "u2", "Password": "nested-cred-secret"},
	}))
	for _, leak := range []string{`"TokenEnabled":true`, `"TokenExpiryHours":24`, "nested-cred-secret"} {
		if strings.Contains(string(firstSerialised), leak) {
			t.Errorf("serialised nested redaction leaks %q: %s", leak, firstSerialised)
		}
	}

	second := nestedOf(t, render(map[string]any{
		"TokenEnabled":     false,
		"TokenExpiryHours": float64(48),
	}))
	if second["TokenExpiryHours"] == first["TokenExpiryHours"] {
		t.Errorf("different nested int values produced the same placeholder (no drift signal): %v", second["TokenExpiryHours"])
	}
	if got, want := second["TokenExpiryHours"], dscRedactedPlaceholderForTest(float64(48)); got != want {
		t.Errorf("nested TokenExpiryHours(48) = %v, want placeholder %v", got, want)
	}
	if second["TokenEnabled"] == first["TokenEnabled"] {
		t.Errorf("different nested bool values produced the same placeholder (no drift signal): %v", second["TokenEnabled"])
	}

	again := nestedOf(t, render(map[string]any{
		"TokenEnabled":     true,
		"TokenExpiryHours": float64(24),
	}))
	if again["TokenExpiryHours"] != first["TokenExpiryHours"] || again["TokenEnabled"] != first["TokenEnabled"] {
		t.Errorf("same nested values reproduced different placeholders: %v vs %v", again, first)
	}
}

// ---------------------------------------------------------------------------
// Fake-transport converge tests
// ---------------------------------------------------------------------------

// newDSCTestClient builds a winclient.Client without touching the network
// (the transport hook is always stubbed in these tests).
func newDSCTestClient(t *testing.T) *Client {
	t.Helper()
	c, err := New(Config{
		Host:                  "localhost",
		Username:              "u",
		Password:              "p",
		Timeout:               30 * time.Second,
		InsecureIgnoreHostKey: BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return c
}

// dscFakePreflight is the canned Emit-OK payload for the preflight script.
const dscFakePreflight = `{"ok":true,"data":{"refresh_mode":"PUSH","lcm_state":"Idle","module_name":"PSDesiredStateConfiguration","module_version":"1.1","resource_name":"Environment","properties":[{"name":"Name","property_type":"[string]","values":[],"is_mandatory":true,"is_key":true},{"name":"Value","property_type":"[string]","values":[],"is_mandatory":false,"is_key":false},{"name":"Ensure","property_type":"[string]","values":["Present","Absent"],"is_mandatory":false,"is_key":false},{"name":"Credential","property_type":"[PSCredential]","values":[],"is_mandatory":false,"is_key":false},{"name":"ApiKey","property_type":"[string]","values":[],"is_mandatory":false,"is_key":false}]}}`

// dscFakeTransport returns a runDSCPowerShell fake serving canned responses.
// testDesired controls the Test outcome; setCalls counts Set invocations.
func dscFakeTransport(testDesired []bool, setCalls *int) func(ctx context.Context, c *Client, script, stdin string) (string, string, error) {
	testIdx := 0
	return func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		switch {
		case strings.Contains(script, "$modReqVer"):
			return dscFakePreflight + "\n", "", nil
		case strings.Contains(script, "$method = 'Test'"):
			desired := false
			if testIdx < len(testDesired) {
				desired = testDesired[testIdx]
			}
			testIdx++
			if desired {
				return "{\"ok\":true,\"data\":{\"in_desired_state\":true,\"reboot_required\":false}}\n", "", nil
			}
			return "{\"ok\":true,\"data\":{\"in_desired_state\":false,\"reboot_required\":false}}\n", "", nil
		case strings.Contains(script, "$method = 'Set'"):
			*setCalls++
			return "{\"ok\":true,\"data\":{\"reboot_required\":true}}\n", "", nil
		case strings.Contains(script, "$method = 'Get'"):
			return "{\"ok\":true,\"data\":{\"state\":{\"Name\":\"X\",\"Value\":\"1\",\"ApiKey\":\"host-echoed-secret\",\"Credential\":{\"UserName\":\"u\",\"Password\":\"System.Security.SecureString\"}}}}\n", "", nil
		default:
			return "{\"ok\":false,\"kind\":\"unknown\",\"message\":\"unexpected script\"}\n", "", nil
		}
	}
}

func withDSCFake(t *testing.T, fake func(ctx context.Context, c *Client, script, stdin string) (string, string, error)) {
	t.Helper()
	old := runDSCPowerShell
	runDSCPowerShell = fake
	t.Cleanup(func() { runDSCPowerShell = old })
}

func TestDSCEnsure_ConvergesOnDrift(t *testing.T) {
	var setCalls int
	withDSCFake(t, dscFakeTransport([]bool{false, true}, &setCalls))

	c := NewDSCResourceClient(newDSCTestClient(t))
	res, err := c.Ensure(context.Background(), DSCEnsureInput{
		ModuleName:   "PSDesiredStateConfiguration",
		ResourceName: "Environment",
		Properties:   map[string]any{"Name": "X", "Value": "1"},
	})
	if err != nil {
		t.Fatalf("Ensure() = %v", err)
	}
	if setCalls != 1 {
		t.Errorf("Set called %d times, want 1", setCalls)
	}
	if !res.InDesiredState {
		t.Errorf("InDesiredState = false after converge")
	}
	if !res.RebootRequired {
		t.Errorf("RebootRequired = false, want the Set reboot flag")
	}
	if res.ResolvedModuleVersion != "1.1" {
		t.Errorf("ResolvedModuleVersion = %q, want 1.1", res.ResolvedModuleVersion)
	}
	// The Get credential must be redacted before it leaves the client.
	if _, ok := res.CurrentState["Credential"]; ok {
		t.Errorf("CurrentState leaks the credential: %v", res.CurrentState)
	}
	if res.CurrentState["Name"] != "X" {
		t.Errorf("CurrentState = %v", res.CurrentState)
	}
}

func TestDSCEnsure_WOStringSecretTravelsOnStdinAndIsRedacted(t *testing.T) {
	var seenStdin, seenScript string
	withDSCFake(t, func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		if strings.Contains(script, "$method =") {
			seenStdin, seenScript = stdin, script
		}
		switch {
		case strings.Contains(script, "$modReqVer"):
			return dscFakePreflight + "\n", "", nil
		case strings.Contains(script, "$method = 'Test'"):
			return "{\"ok\":true,\"data\":{\"in_desired_state\":true,\"reboot_required\":false}}\n", "", nil
		case strings.Contains(script, "$method = 'Get'"):
			return "{\"ok\":true,\"data\":{\"state\":{\"Name\":\"X\",\"ApiKey\":\"host-echoed-secret\"}}}\n", "", nil
		case strings.Contains(script, "$method = 'Set'"):
			return "{\"ok\":true,\"data\":{\"reboot_required\":false}}\n", "", nil
		default:
			return "{\"ok\":false,\"kind\":\"unknown\",\"message\":\"unexpected script\"}\n", "", nil
		}
	})

	c := NewDSCResourceClient(newDSCTestClient(t))
	res, err := c.Ensure(context.Background(), DSCEnsureInput{
		ModuleName:   "PSDesiredStateConfiguration",
		ResourceName: "Environment",
		Properties:   map[string]any{"Name": "X"},
		PropertiesWO: map[string]string{"ApiKey": "s3cret-value"},
	})
	if err != nil {
		t.Fatalf("Ensure() = %v", err)
	}
	// The secret travels on the stdin properties line, never in a script body.
	lines := strings.Split(strings.TrimSuffix(seenStdin, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("stdin has %d lines, want 2 (properties + credentials)", len(lines))
	}
	var propsDoc map[string]any
	if jerr := json.Unmarshal([]byte(lines[0]), &propsDoc); jerr != nil {
		t.Fatalf("stdin properties line is not JSON: %v", jerr)
	}
	if propsDoc["ApiKey"] != "s3cret-value" {
		t.Errorf("write-only secret missing from stdin properties doc: %v", propsDoc)
	}
	if strings.Contains(seenScript, "s3cret-value") {
		t.Errorf("write-only secret leaked into the script body")
	}
	// The host echo of the secret in Get output is redacted (issue #567).
	if _, ok := res.CurrentState["ApiKey"]; ok {
		t.Errorf("CurrentState leaks the write-only secret: %v", res.CurrentState)
	}
	if res.CurrentState["Name"] != "X" {
		t.Errorf("CurrentState = %v", res.CurrentState)
	}
	// Rotating the write-only value keeps the ID stable.
	res2, err := c.Ensure(context.Background(), DSCEnsureInput{
		ModuleName:   "PSDesiredStateConfiguration",
		ResourceName: "Environment",
		Properties:   map[string]any{"Name": "X"},
		PropertiesWO: map[string]string{"ApiKey": "rotated-value"},
	})
	if err != nil {
		t.Fatalf("Ensure(rotated) = %v", err)
	}
	if res2.ID != res.ID {
		t.Errorf("write-only rotation changed the ID: %q vs %q", res.ID, res2.ID)
	}
}

// TestDSCEnsure_WOListSecretTravelsOnStdinAndIsRedacted covers the typed
// list channel end to end over the fake transport (issue #660): a
// mandatory string[] secret supplied only through PropertiesWOList
// reaches the host on the stdin properties line, is absent from
// CurrentState even though the host echoes it in Get output, and
// rotating it keeps the Terraform ID stable.
func TestDSCEnsure_WOListSecretTravelsOnStdinAndIsRedacted(t *testing.T) {
	var seenStdin, seenScript string
	preflight := `{"ok":true,"data":{"refresh_mode":"PUSH","lcm_state":"Idle","module_name":"PSDesiredStateConfiguration","module_version":"1.1","resource_name":"Environment","properties":[{"name":"Name","property_type":"[string]","values":[],"is_mandatory":true,"is_key":true},{"name":"Secrets","property_type":"[string[]]","values":[],"is_mandatory":true,"is_key":false}]}}`
	withDSCFake(t, func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		if strings.Contains(script, "$method =") {
			seenStdin, seenScript = stdin, script
		}
		switch {
		case strings.Contains(script, "$modReqVer"):
			return preflight + "\n", "", nil
		case strings.Contains(script, "$method = 'Test'"):
			return "{\"ok\":true,\"data\":{\"in_desired_state\":true,\"reboot_required\":false}}\n", "", nil
		case strings.Contains(script, "$method = 'Get'"):
			return "{\"ok\":true,\"data\":{\"state\":{\"Name\":\"X\",\"Secrets\":[\"host-echoed-1\",\"host-echoed-2\"]}}}\n", "", nil
		case strings.Contains(script, "$method = 'Set'"):
			return "{\"ok\":true,\"data\":{\"reboot_required\":false}}\n", "", nil
		default:
			return "{\"ok\":false,\"kind\":\"unknown\",\"message\":\"unexpected script\"}\n", "", nil
		}
	})

	c := NewDSCResourceClient(newDSCTestClient(t))
	res, err := c.Ensure(context.Background(), DSCEnsureInput{
		ModuleName:       "PSDesiredStateConfiguration",
		ResourceName:     "Environment",
		Properties:       map[string]any{"Name": "X"},
		PropertiesWOList: map[string][]string{"Secrets": {"s3cret-one", "s3cret-two"}},
	})
	if err != nil {
		t.Fatalf("Ensure() = %v", err)
	}
	// The list secret travels on the stdin properties line, never in a script body.
	lines := strings.Split(strings.TrimSuffix(seenStdin, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("stdin has %d lines, want 2 (properties + credentials)", len(lines))
	}
	var propsDoc map[string]any
	if jerr := json.Unmarshal([]byte(lines[0]), &propsDoc); jerr != nil {
		t.Fatalf("stdin properties line is not JSON: %v", jerr)
	}
	secrets, ok := propsDoc["Secrets"].([]any)
	if !ok || len(secrets) != 2 || secrets[0] != "s3cret-one" || secrets[1] != "s3cret-two" {
		t.Errorf("write-only list missing from stdin properties doc: %v", propsDoc)
	}
	if strings.Contains(seenScript, "s3cret-one") {
		t.Errorf("write-only list element leaked into the script body")
	}
	// The host echo of the list secret is redacted from state.
	if _, ok := res.CurrentState["Secrets"]; ok {
		t.Errorf("CurrentState leaks the write-only list secret: %v", res.CurrentState)
	}
	if res.CurrentState["Name"] != "X" {
		t.Errorf("CurrentState = %v", res.CurrentState)
	}
	// Rotating the list values keeps the ID stable (excluded from the hash).
	res2, err := c.Ensure(context.Background(), DSCEnsureInput{
		ModuleName:       "PSDesiredStateConfiguration",
		ResourceName:     "Environment",
		Properties:       map[string]any{"Name": "X"},
		PropertiesWOList: map[string][]string{"Secrets": {"rotated-one"}},
	})
	if err != nil {
		t.Fatalf("Ensure(rotated) = %v", err)
	}
	if res2.ID != res.ID {
		t.Errorf("write-only list rotation changed the ID: %q vs %q", res.ID, res2.ID)
	}
}

func TestDSCEnsure_SkipsSetWhenDesired(t *testing.T) {
	var setCalls int
	withDSCFake(t, dscFakeTransport([]bool{true}, &setCalls))

	c := NewDSCResourceClient(newDSCTestClient(t))
	res, err := c.Ensure(context.Background(), DSCEnsureInput{
		ModuleName:   "PSDesiredStateConfiguration",
		ResourceName: "Environment",
		Properties:   map[string]any{"Name": "X"},
	})
	if err != nil {
		t.Fatalf("Ensure() = %v", err)
	}
	if setCalls != 0 {
		t.Errorf("Set called %d times on an in-desired host, want 0", setCalls)
	}
	if !res.InDesiredState {
		t.Errorf("InDesiredState = false, want true")
	}
}

func TestDSCEnsure_NotConverged(t *testing.T) {
	var setCalls int
	withDSCFake(t, dscFakeTransport([]bool{false, false}, &setCalls))

	c := NewDSCResourceClient(newDSCTestClient(t))
	_, err := c.Ensure(context.Background(), DSCEnsureInput{
		ModuleName:   "PSDesiredStateConfiguration",
		ResourceName: "Environment",
		Properties:   map[string]any{"Name": "X"},
	})
	if !IsDSCResourceError(err, DSCResourceErrorNotConverged) {
		t.Fatalf("Ensure() = %v, want not_converged", err)
	}
}

func TestDSCEnsure_LCMConflictFromHost(t *testing.T) {
	withDSCFake(t, func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		return "{\"ok\":false,\"kind\":\"lcm_conflict\",\"message\":\"RefreshMode is Pull. windows_dsc_resource never changes LCM settings.\"}\n", "", nil
	})
	c := NewDSCResourceClient(newDSCTestClient(t))
	_, err := c.Ensure(context.Background(), DSCEnsureInput{
		ModuleName: "M", ResourceName: "R", Properties: map[string]any{},
	})
	if !IsDSCResourceError(err, DSCResourceErrorLCMConflict) {
		t.Fatalf("Ensure() = %v, want lcm_conflict", err)
	}
}

func TestDSCEnsure_ModuleNotFound(t *testing.T) {
	withDSCFake(t, func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		return "{\"ok\":false,\"kind\":\"module_not_found\",\"message\":\"DSC module 'Nope' is not installed on the target host.\"}\n", "", nil
	})
	c := NewDSCResourceClient(newDSCTestClient(t))
	_, err := c.Ensure(context.Background(), DSCEnsureInput{
		ModuleName: "Nope", ResourceName: "R", Properties: map[string]any{},
	})
	if !IsDSCResourceError(err, DSCResourceErrorModuleNotFound) {
		t.Fatalf("Ensure() = %v, want module_not_found", err)
	}
}

func TestDSCPreflight_UsesVersionedModuleSpecification(t *testing.T) {
	// Regression: passing a Get-Module result object to Get-DscResource
	// -Module fails when several versions are installed (the result is a
	// ModuleInfoGrouping, not convertible to ModuleSpecification). The
	// preflight must unwrap groups and address the module by
	// ModuleName+RequiredVersion instead of passing a module object.
	var got string
	withDSCFake(t, func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		if strings.Contains(script, "$modReqVer") {
			if got == "" {
				got = script
			}
			return dscFakePreflight + "\n", "", nil
		}
		return "{\"ok\":true,\"data\":{\"in_desired_state\":true,\"reboot_required\":false}}\n", "", nil
	})
	c := NewDSCResourceClient(newDSCTestClient(t))
	if _, err := c.Ensure(context.Background(), DSCEnsureInput{
		ModuleName: "PSDesiredStateConfiguration", ResourceName: "Environment",
		Properties: map[string]any{"Name": "X"},
	}); err != nil {
		t.Fatalf("Ensure() = %v", err)
	}
	for _, want := range []string{
		"ModuleInfoGrouping",
		"RequiredVersion",
		"Properties['Group']",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("preflight script missing %q, got:\n%s", want, got)
		}
	}
	if strings.Contains(got, "-Module $mod ") || strings.Contains(got, "-Module $mod\n") || strings.Contains(got, "-Module $mod\r") {
		t.Errorf("preflight must not pass a module object to -Module, got:\n%s", got)
	}
}

func TestDSCRead_MissingResourceReturnsTypedError(t *testing.T) {
	// F04: Read must propagate the typed gone-resource error instead of
	// (nil, nil) so the data source diagnostic keeps the kind string. The
	// managed-resource handler maps it to RemoveResource.
	for _, tc := range []struct {
		name string
		kind DSCResourceErrorKind
		body string
	}{
		{"module", DSCResourceErrorModuleNotFound, "{\"ok\":false,\"kind\":\"module_not_found\",\"message\":\"DSC module 'M' is not installed.\"}\n"},
		{"resource", DSCResourceErrorResourceNotFound, "{\"ok\":false,\"kind\":\"resource_not_found\",\"message\":\"DSC resource 'R' was not found.\"}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withDSCFake(t, func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
				return tc.body, "", nil
			})
			c := NewDSCResourceClient(newDSCTestClient(t))
			res, err := c.Read(context.Background(), DSCEnsureInput{
				ModuleName: "M", ResourceName: "R", Properties: map[string]any{},
			})
			if !IsDSCResourceError(err, tc.kind) {
				t.Fatalf("Read() = %v, want %s", err, tc.kind)
			}
			if res != nil {
				t.Errorf("Read() = %v, want nil result with a typed error", res)
			}
		})
	}
}

func TestDSCDelete_StateOnlyMakesNoCall(t *testing.T) {
	calls := 0
	withDSCFake(t, func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		calls++
		return "{}\n", "", nil
	})
	c := NewDSCResourceClient(newDSCTestClient(t))
	if err := c.Delete(context.Background(), DSCDeleteInput{
		ModuleName: "M", ResourceName: "R", HasDestroy: false,
	}); err != nil {
		t.Fatalf("Delete() = %v, want nil", err)
	}
	if calls != 0 {
		t.Errorf("state-only Delete made %d host calls, want 0", calls)
	}
}

func TestDSCStdin_ReachesHostIntact(t *testing.T) {
	// The DSC scripts run on Windows PowerShell 5.1 (one-shot transport),
	// where ConvertFrom-Json has no -AsHashtable switch: documents are
	// decoded via the Convert-DscJsonToHashtable helper instead.
	if strings.Contains(dscPsHeader+dscInvokeBody, "| ConvertFrom-Json -AsHashtable") {
		t.Error("DSC scripts must not use the AsHashtable switch (absent on PowerShell 5.1)")
	}
	if !strings.Contains(dscPsHeader, "function Convert-DscJsonToHashtable") {
		t.Error("DSC header must define Convert-DscJsonToHashtable for 5.1 JSON decoding")
	}
	var setCalls int
	var gotStdin string
	inner := dscFakeTransport([]bool{false, true}, &setCalls)
	old := runDSCPowerShell
	runDSCPowerShell = func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		if strings.Contains(script, "$method = 'Set'") {
			gotStdin = stdin
			return inner(context.Background(), nil, script, stdin)
		}
		return inner(context.Background(), nil, script, stdin)
	}
	t.Cleanup(func() { runDSCPowerShell = old })

	c := NewDSCResourceClient(newDSCTestClient(t))
	_, err := c.Ensure(context.Background(), DSCEnsureInput{
		ModuleName:   "PSDesiredStateConfiguration",
		ResourceName: "Environment",
		Properties:   map[string]any{"Name": "X"},
		Credentials:  map[string]DSCredential{"Credential": {Username: "u", Password: "p"}},
	})
	if err != nil {
		t.Fatalf("Ensure() = %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(gotStdin, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("Set stdin has %d lines, want 2", len(lines))
	}
	var props map[string]any
	if jerr := json.Unmarshal([]byte(lines[0]), &props); jerr != nil {
		t.Fatalf("first stdin line is not JSON: %v", jerr)
	}
	if props["Name"] != "X" {
		t.Errorf("properties line = %v", props)
	}
	// psQuote must only wrap module/resource names: property values travel
	// on stdin, never in the script body. The script must not contain the
	// property value as a quoted literal.
	if strings.Contains(gotStdin, "'") {
		t.Errorf("stdin should carry raw JSON, got quoting: %q", gotStdin)
	}
}

// ---------------------------------------------------------------------------
// F02: engine-busy serialisation and retry
// ---------------------------------------------------------------------------

// dscEngineBusyEnvelope is the Emit-Err payload for the DSC engine
// single-flight refusal observed live (F02).
const dscEngineBusyEnvelope = `{"ok":false,"kind":"engine_busy","message":"Cannot invoke the Invoke-DscResource cmdlet. The Invoke-DscResource cmdlet is in progress and must return before Invoke-DscResource can be invoked."}` + "\n"

func TestDSCClassifyEngineBusy_PatternPresent(t *testing.T) {
	// The PowerShell classifier must label the engine single-flight
	// refusal as engine_busy (previously it fell through to set_failed on
	// Set / unknown elsewhere, Kind: unknown in the F02 logs).
	if !strings.Contains(dscPsHeaderRemainder, "return 'engine_busy'") {
		t.Error("Classify-DscResource must return 'engine_busy'")
	}
	for _, want := range []string{"Invoke-DscResource.*is in progress", "cmdlet is in progress"} {
		if !strings.Contains(dscPsHeaderRemainder, want) {
			t.Errorf("Classify-DscResource lacks the engine-busy pattern %q", want)
		}
	}
}

func TestIsDSCEngineBusyMessage(t *testing.T) {
	busy := "Cannot invoke the Invoke-DscResource cmdlet. The Invoke-DscResource cmdlet is in progress and must return before Invoke-DscResource can be invoked."
	if !isDSCEngineBusyMessage(busy) {
		t.Errorf("isDSCEngineBusyMessage(%q) = false, want true", busy)
	}
	// Case-insensitive: the mechanism matters, not the capitalisation.
	if !isDSCEngineBusyMessage(strings.ToUpper(busy)) {
		t.Error("isDSCEngineBusyMessage must match case-insensitively")
	}
	for _, msg := range []string{
		"The DSC Local Configuration Manager reports LCMState 'Busy'.",
		"Another configuration is in progress.",
		"Invoke-DscResource -Method Set failed: access is denied.",
		"",
	} {
		if isDSCEngineBusyMessage(msg) {
			t.Errorf("isDSCEngineBusyMessage(%q) = true, want false", msg)
		}
	}
}

// withDSCBusyDelays shrinks the engine-busy backoff for the calling test.
func withDSCBusyDelays(t *testing.T) {
	t.Helper()
	old := dscEngineBusyDelays
	dscEngineBusyDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { dscEngineBusyDelays = old })
}

func TestDSCInvoke_RetriesEngineBusy(t *testing.T) {
	withDSCBusyDelays(t)
	calls := 0
	withDSCFake(t, func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		calls++
		if calls <= 2 {
			return dscEngineBusyEnvelope, "", nil
		}
		return "{\"ok\":true,\"data\":{\"in_desired_state\":true,\"reboot_required\":false}}\n", "", nil
	})
	c := NewDSCResourceClient(newDSCTestClient(t))
	desired, _, err := c.dscTest(context.Background(), "M", "1.1", "R", "{}\n{}\n")
	if err != nil {
		t.Fatalf("dscTest() = %v, want success after engine-busy retries", err)
	}
	if !desired {
		t.Error("dscTest() = false, want true")
	}
	if calls != 3 {
		t.Errorf("host calls = %d, want 3 (2 busy + 1 success)", calls)
	}
}

func TestDSCInvoke_EngineBusyExhaustsRetries(t *testing.T) {
	withDSCBusyDelays(t)
	calls := 0
	withDSCFake(t, func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		calls++
		return dscEngineBusyEnvelope, "", nil
	})
	c := NewDSCResourceClient(newDSCTestClient(t))
	_, _, err := c.dscTest(context.Background(), "M", "1.1", "R", "{}\n{}\n")
	if !IsDSCResourceError(err, DSCResourceErrorEngineBusy) {
		t.Fatalf("dscTest() = %v, want engine_busy after exhausted retries", err)
	}
	if want := 1 + len(dscEngineBusyDelays); calls != want {
		t.Errorf("host calls = %d, want %d (initial + bounded retries)", calls, want)
	}
}

func TestDSCInvoke_NonBusyErrorFailsFast(t *testing.T) {
	withDSCBusyDelays(t)
	calls := 0
	withDSCFake(t, func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		calls++
		return "{\"ok\":false,\"kind\":\"set_failed\",\"message\":\"boom\"}\n", "", nil
	})
	c := NewDSCResourceClient(newDSCTestClient(t))
	_, _, err := c.dscTest(context.Background(), "M", "1.1", "R", "{}\n{}\n")
	if !IsDSCResourceError(err, DSCResourceErrorSetFailed) {
		t.Fatalf("dscTest() = %v, want set_failed", err)
	}
	if calls != 1 {
		t.Errorf("host calls = %d, want 1 (no retry for non-busy errors)", calls)
	}
}

func TestDSCInvoke_SerializesConcurrentCalls(t *testing.T) {
	// Concurrent sibling operations (default Terraform parallelism) must
	// never overlap inside the single-flight DSC engine: the per-host
	// mutex serialises Invoke-DscResource executions (F02).
	var current, peak int64
	var mu sync.Mutex
	withDSCFake(t, func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		mu.Lock()
		current++
		if current > peak {
			peak = current
		}
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		current--
		mu.Unlock()
		return "{\"ok\":true,\"data\":{\"in_desired_state\":true,\"reboot_required\":false}}\n", "", nil
	})
	const callers = 8
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := NewDSCResourceClient(newDSCTestClient(t))
			_, _, errs[i] = c.dscTest(context.Background(), "M", "1.1", "R", "{}\n{}\n")
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("caller %d: dscTest() = %v, want nil", i, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if peak != 1 {
		t.Errorf("peak concurrent Invoke-DscResource executions = %d, want 1", peak)
	}
}

func TestDSCInvokeLock_CancelledContextFailsFast(t *testing.T) {
	// A Terraform operation cancelled while queued behind a sibling's
	// Invoke-DscResource must surface promptly instead of blocking past
	// its deadline (TryLock polling, iisBindingLockSite precedent).
	mu := dscInvokeMutex("localhost")
	mu.Lock()
	defer mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := NewDSCResourceClient(newDSCTestClient(t))
	_, _, err := c.dscTest(ctx, "M", "1.1", "R", "{}\n{}\n")
	if err == nil || !strings.Contains(err.Error(), "waiting for the Invoke-DscResource lock") {
		t.Fatalf("dscTest() with cancelled ctx = %v, want the lock-wait error", err)
	}
}

// -----------------------------------------------------------------------------
// Issue #689: write-only channels generalised by value shape
// -----------------------------------------------------------------------------

// testDSCWOSchema689 is the schema for the #689 channel tests: one property
// per secret shape (int scalar, int[], bool, bool[], embedded instance,
// embedded-array), plus a PSCredential target that every channel must refuse.
func testDSCWOSchema689() *DSCResourceSchema {
	return &DSCResourceSchema{
		ModuleName: "M", ResourceName: "R",
		Properties: []DSCPropertySchema{
			{Name: "Name", PropertyType: "string", Mandatory: true, IsKey: true},
			{Name: "ApiKey", PropertyType: "string"},
			{Name: "PinCode", PropertyType: "uint16", Mandatory: true},
			{Name: "TokenExpiryHours", PropertyType: "uint32"},
			{Name: "SecretPorts", PropertyType: "uint16[]", Mandatory: true},
			{Name: "TokenEnabled", PropertyType: "bool", Mandatory: true},
			{Name: "AuthFlags", PropertyType: "bool[]", Mandatory: true},
			{Name: "Vault", PropertyType: "msft_vaultvalue", Mandatory: true},
			{Name: "VaultEntries", PropertyType: "msft_vaultvalue[]"},
			{Name: "Credential", PropertyType: "pscredential", Mandatory: true},
		},
	}
}

// dsc689PlainProps returns a complete plain document satisfying every
// mandatory testDSCWOSchema689 property; channel tests remove one key and
// supply it write-only instead.
func dsc689PlainProps() map[string]any {
	return map[string]any{
		"Name":         "X",
		"PinCode":      int64(7),
		"SecretPorts":  []any{int64(1)},
		"TokenEnabled": false,
		"AuthFlags":    []any{true},
		"Vault":        map[string]any{"Endpoint": "https://example.invalid"},
	}
}

func dsc689Creds() map[string]DSCredential {
	return map[string]DSCredential{"Credential": {Username: "u", Password: "p"}}
}

func dsc689CloneProps(props map[string]any, drop string) map[string]any {
	out := make(map[string]any, len(props))
	for k, v := range props {
		if k != drop {
			out[k] = v
		}
	}
	return out
}

// TestCoerceDSCPropertiesWO_NewChannelsAccepted (issue #689, C1) proves each
// new write-only channel — int, int[], bool, bool[], embedded instance and
// embedded-array — merges a mandatory property's value into the coerced
// document, and that the missing-mandatory guidance names the channel
// matching the schema type.
func TestCoerceDSCPropertiesWO_NewChannelsAccepted(t *testing.T) {
	schema := testDSCWOSchema689()
	base := dsc689PlainProps()

	t.Run("int scalar channel satisfies mandatory property", func(t *testing.T) {
		out, err := CoerceDSCPropertiesWO(schema, dsc689CloneProps(base, "PinCode"), dsc689Creds(),
			DSCWOValues{Ints: map[string]int64{"PinCode": 4242}})
		if err != nil {
			t.Fatalf("coerce = %v, want nil", err)
		}
		if out["PinCode"] != int64(4242) {
			t.Errorf("PinCode = %v, want the write-only int merged into the coerced doc", out["PinCode"])
		}
	})

	t.Run("int list channel satisfies mandatory property", func(t *testing.T) {
		out, err := CoerceDSCPropertiesWO(schema, dsc689CloneProps(base, "SecretPorts"), dsc689Creds(),
			DSCWOValues{IntLists: map[string][]int64{"SecretPorts": {1111, 2222}}})
		if err != nil {
			t.Fatalf("coerce = %v, want nil", err)
		}
		got, ok := out["SecretPorts"].([]any)
		if !ok || len(got) != 2 || got[0] != int64(1111) || got[1] != int64(2222) {
			t.Errorf("SecretPorts = %v, want the write-only int list merged", out["SecretPorts"])
		}
	})

	t.Run("bool channel satisfies mandatory property", func(t *testing.T) {
		out, err := CoerceDSCPropertiesWO(schema, dsc689CloneProps(base, "TokenEnabled"), dsc689Creds(),
			DSCWOValues{Bools: map[string]bool{"TokenEnabled": true}})
		if err != nil {
			t.Fatalf("coerce = %v, want nil", err)
		}
		if out["TokenEnabled"] != true {
			t.Errorf("TokenEnabled = %v, want the write-only bool merged", out["TokenEnabled"])
		}
	})

	t.Run("bool list channel satisfies mandatory property", func(t *testing.T) {
		out, err := CoerceDSCPropertiesWO(schema, dsc689CloneProps(base, "AuthFlags"), dsc689Creds(),
			DSCWOValues{BoolLists: map[string][]bool{"AuthFlags": {true, false}}})
		if err != nil {
			t.Fatalf("coerce = %v, want nil", err)
		}
		got, ok := out["AuthFlags"].([]any)
		if !ok || len(got) != 2 || got[0] != true || got[1] != false {
			t.Errorf("AuthFlags = %v, want the write-only bool list merged", out["AuthFlags"])
		}
	})

	t.Run("embedded object channel satisfies mandatory property", func(t *testing.T) {
		out, err := CoerceDSCPropertiesWO(schema, dsc689CloneProps(base, "Vault"), dsc689Creds(),
			DSCWOValues{Objects: map[string]any{"Vault": map[string]any{
				"PrivateKey": "synthetic-marker-vault-key",
				"Retries":    int64(3),
			}}})
		if err != nil {
			t.Fatalf("coerce = %v, want nil", err)
		}
		vault, ok := out["Vault"].(map[string]any)
		if !ok || vault["PrivateKey"] != "synthetic-marker-vault-key" || vault["Retries"] != int64(3) {
			t.Errorf("Vault = %v, want the write-only embedded instance merged", out["Vault"])
		}
	})

	t.Run("embedded array channel accepted for embedded-array property", func(t *testing.T) {
		out, err := CoerceDSCPropertiesWO(schema, base, dsc689Creds(),
			DSCWOValues{Objects: map[string]any{"VaultEntries": []any{
				map[string]any{"Token": "synthetic-marker-entry-1"},
				map[string]any{"Token": "synthetic-marker-entry-2", "Endpoint": "https://example.invalid"},
			}}})
		if err != nil {
			t.Fatalf("coerce = %v, want nil", err)
		}
		entries, ok := out["VaultEntries"].([]any)
		if !ok || len(entries) != 2 {
			t.Fatalf("VaultEntries = %v, want the write-only embedded array merged", out["VaultEntries"])
		}
		first, ok := entries[0].(map[string]any)
		if !ok || first["Token"] != "synthetic-marker-entry-1" {
			t.Errorf("VaultEntries[0] = %v, want the write-only first entry", entries[0])
		}
	})

	// Without any value, the missing-mandatory guidance must name the
	// write-only channel matching the schema type (never a bare
	// properties[...] instruction for a secret-shaped property).
	for _, tc := range []struct {
		drop     string
		wantHint string
	}{
		{"PinCode", `properties_wo_int["PinCode"]`},
		{"SecretPorts", `properties_wo_int_list["SecretPorts"]`},
		{"TokenEnabled", `properties_wo_bool["TokenEnabled"]`},
		{"AuthFlags", `properties_wo_bool_list["AuthFlags"]`},
		{"Vault", `properties_wo_object["Vault"]`},
	} {
		t.Run("missing mandatory guidance for "+tc.drop, func(t *testing.T) {
			_, err := CoerceDSCPropertiesWO(schema, dsc689CloneProps(base, tc.drop), dsc689Creds(), DSCWOValues{})
			if !IsDSCResourceError(err, DSCResourceErrorMissingProperty) {
				t.Fatalf("coerce = %v, want missing_property", err)
			}
			if !strings.Contains(err.Error(), tc.wantHint) {
				t.Errorf("missing guidance = %q, want it to name %s", err.Error(), tc.wantHint)
			}
		})
	}
}

// TestCoerceDSCPropertiesWO_ExactTypeRejection (issue #689, C1) proves every
// new channel refuses a schema type that is not its exact shape, refuses
// PSCredential and unknown targets, and never echoes the rejected
// write-only value in the error.
func TestCoerceDSCPropertiesWO_ExactTypeRejection(t *testing.T) {
	schema := testDSCWOSchema689()
	base := dsc689PlainProps()
	cases := []struct {
		name    string
		props   map[string]any
		wo      DSCWOValues
		wantMsg string
		leak    string
	}{
		{
			name:    "int channel refuses string property",
			props:   base,
			wo:      DSCWOValues{Ints: map[string]int64{"ApiKey": 987654321}},
			wantMsg: "only integer-typed properties accept properties_wo_int",
			leak:    "987654321",
		},
		{
			name:    "int channel refuses int array property",
			props:   dsc689CloneProps(base, "SecretPorts"),
			wo:      DSCWOValues{Ints: map[string]int64{"SecretPorts": 5}},
			wantMsg: "properties_wo_int_list",
		},
		{
			name:    "int list channel refuses int scalar property",
			props:   dsc689CloneProps(base, "PinCode"),
			wo:      DSCWOValues{IntLists: map[string][]int64{"PinCode": {5}}},
			wantMsg: "only integer[]-typed properties accept properties_wo_int_list",
		},
		{
			name:    "int list channel refuses optional int scalar property",
			props:   base,
			wo:      DSCWOValues{IntLists: map[string][]int64{"TokenExpiryHours": {5}}},
			wantMsg: "only integer[]-typed properties accept properties_wo_int_list",
		},
		{
			name:    "bool channel refuses string property",
			props:   base,
			wo:      DSCWOValues{Bools: map[string]bool{"ApiKey": true}},
			wantMsg: "only bool-typed properties accept properties_wo_bool",
		},
		{
			name:    "bool channel refuses bool array property",
			props:   dsc689CloneProps(base, "AuthFlags"),
			wo:      DSCWOValues{Bools: map[string]bool{"AuthFlags": true}},
			wantMsg: "properties_wo_bool_list",
		},
		{
			name:    "bool list channel refuses bool scalar property",
			props:   dsc689CloneProps(base, "TokenEnabled"),
			wo:      DSCWOValues{BoolLists: map[string][]bool{"TokenEnabled": {true}}},
			wantMsg: "only bool[]-typed properties accept properties_wo_bool_list",
		},
		{
			name:    "object channel refuses string property without echoing the value",
			props:   base,
			wo:      DSCWOValues{Objects: map[string]any{"ApiKey": map[string]any{"PrivateKey": "synthetic-marker-object-value"}}},
			wantMsg: "only embedded-instance properties accept properties_wo_object",
			leak:    "synthetic-marker-object-value",
		},
		{
			name:    "object channel refuses int property",
			props:   base,
			wo:      DSCWOValues{Objects: map[string]any{"TokenExpiryHours": map[string]any{"K": "v"}}},
			wantMsg: "only embedded-instance properties accept properties_wo_object",
		},
		{
			name:    "object channel refuses scalar array property",
			props:   dsc689CloneProps(base, "SecretPorts"),
			wo:      DSCWOValues{Objects: map[string]any{"SecretPorts": []any{int64(1)}}},
			wantMsg: "only embedded-instance properties accept properties_wo_object",
		},
		{
			name:    "int channel refuses PSCredential target with credential guidance",
			props:   base,
			wo:      DSCWOValues{Ints: map[string]int64{"Credential": 5}},
			wantMsg: "credential_properties_wo",
		},
		{
			name:    "object channel refuses PSCredential target with credential guidance",
			props:   base,
			wo:      DSCWOValues{Objects: map[string]any{"Credential": map[string]any{"username": "u"}}},
			wantMsg: "credential_properties_wo",
		},
		{
			name:    "bool list channel refuses unknown property",
			props:   base,
			wo:      DSCWOValues{BoolLists: map[string][]bool{"Bogus": {true}}},
			wantMsg: "names no property",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CoerceDSCPropertiesWO(schema, tc.props, dsc689Creds(), tc.wo)
			if !IsDSCResourceError(err, DSCResourceErrorInvalidProperty) {
				t.Fatalf("coerce = %v, want invalid_property", err)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Errorf("error = %q, want it to contain %q", err.Error(), tc.wantMsg)
			}
			if tc.leak != "" && strings.Contains(err.Error(), tc.leak) {
				t.Errorf("error echoes the rejected write-only value: %q", err.Error())
			}
		})
	}
}

// TestCoerceDSCPropertiesWO_ExactlyOneSource (issue #689, C1) proves a
// property supplied both plainly and write-only, or through two write-only
// channels, is refused for the new shapes as well.
func TestCoerceDSCPropertiesWO_ExactlyOneSource(t *testing.T) {
	schema := testDSCWOSchema689()
	base := dsc689PlainProps()
	cases := []struct {
		name    string
		props   map[string]any
		wo      DSCWOValues
		wantMsg string
	}{
		{
			name:    "int also in plain properties",
			props:   base,
			wo:      DSCWOValues{Ints: map[string]int64{"PinCode": 9}},
			wantMsg: "supplied in both properties and properties_wo_int",
		},
		{
			name:    "int list also in plain properties",
			props:   base,
			wo:      DSCWOValues{IntLists: map[string][]int64{"SecretPorts": {9}}},
			wantMsg: "supplied in both properties and properties_wo_int_list",
		},
		{
			name:    "bool also in plain properties",
			props:   base,
			wo:      DSCWOValues{Bools: map[string]bool{"TokenEnabled": true}},
			wantMsg: "supplied in both properties and properties_wo_bool",
		},
		{
			name:    "bool list also in plain properties",
			props:   base,
			wo:      DSCWOValues{BoolLists: map[string][]bool{"AuthFlags": {false}}},
			wantMsg: "supplied in both properties and properties_wo_bool_list",
		},
		{
			name:    "embedded object also in plain properties",
			props:   base,
			wo:      DSCWOValues{Objects: map[string]any{"Vault": map[string]any{"K": "v"}}},
			wantMsg: "supplied in both properties and properties_wo_object",
		},
		{
			name:  "int and bool channels for the same property",
			props: dsc689CloneProps(base, "PinCode"),
			wo: DSCWOValues{
				Ints:  map[string]int64{"PinCode": 9},
				Bools: map[string]bool{"PinCode": true},
			},
			wantMsg: "supplied in both properties_wo_int and properties_wo_bool: supply it through exactly one write-only channel",
		},
		{
			name:  "string and int channels for the same property",
			props: base,
			wo: DSCWOValues{
				Strings: map[string]string{"TokenExpiryHours": "x"},
				Ints:    map[string]int64{"TokenExpiryHours": 9},
			},
			wantMsg: "supplied in both properties_wo and properties_wo_int: supply it through exactly one write-only channel",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CoerceDSCPropertiesWO(schema, tc.props, dsc689Creds(), tc.wo)
			if !IsDSCResourceError(err, DSCResourceErrorInvalidProperty) {
				t.Fatalf("coerce = %v, want invalid_property", err)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Errorf("error = %q, want it to contain %q", err.Error(), tc.wantMsg)
			}
		})
	}
}

// TestCoerceDSCPropertiesWO_ValueErrorsNeverEcho (issue #689, C1) proves a
// value-validation failure on a write-only value never echoes the secret:
// scalar int/int-list range failures and scalar string ValueMap failures
// keep the generic replacement, while embedded STRUCTURAL failures on
// properties_wo_object keep their value-free guidance (issue #689 F02 —
// property/key names and fixed type words only, marker VALUES — including
// the offending array element itself — still absent from message and
// context).
func TestCoerceDSCPropertiesWO_ValueErrorsNeverEcho(t *testing.T) {
	schema := testDSCWOSchema689()
	base := dsc689PlainProps()
	// valueMapSchema is the shared 689 schema plus a ValueMap allow-list
	// on ApiKey, for the scalar-string ValueMap case below.
	valueMapSchema := testDSCWOSchema689()
	for i := range valueMapSchema.Properties {
		if valueMapSchema.Properties[i].Name == "ApiKey" {
			valueMapSchema.Properties[i].Values = []string{"alpha", "beta"}
		}
	}
	cases := []struct {
		name    string
		schema  *DSCResourceSchema // nil selects the shared 689 schema
		props   map[string]any
		wo      DSCWOValues
		wantMsg string
		leaks   []string
	}{
		{
			name:    "int out of range for uint16",
			props:   dsc689CloneProps(base, "PinCode"),
			wo:      DSCWOValues{Ints: map[string]int64{"PinCode": 98765}},
			wantMsg: "supplied through properties_wo_int failed validation",
			leaks:   []string{"98765"},
		},
		{
			name:    "int list element out of range",
			props:   dsc689CloneProps(base, "SecretPorts"),
			wo:      DSCWOValues{IntLists: map[string][]int64{"SecretPorts": {1111, 98765}}},
			wantMsg: "supplied through properties_wo_int_list failed validation",
			leaks:   []string{"98765"},
		},
		{
			name:  "embedded object nested too deep",
			props: dsc689CloneProps(base, "Vault"),
			wo:    DSCWOValues{Objects: map[string]any{"Vault": map[string]any{"Inner": map[string]any{"PrivateKey": "synthetic-marker-deep"}}}},
			// F02: the value-free structural guidance (remedy + nested
			// key name) is preserved; the marker VALUE is not.
			wantMsg: `supports one nesting level: nested object "Inner" must hold only scalar or array values`,
			leaks:   []string{"synthetic-marker-deep"},
		},
		{
			name:  "embedded array with non-map element",
			props: base,
			wo:    DSCWOValues{Objects: map[string]any{"VaultEntries": []any{map[string]any{"Token": "synthetic-marker-arr"}, "not-an-object"}}},
			// F02: embedded shape errors are likewise value-free and
			// preserved (fixed type word "string", never the element).
			wantMsg: "takes an array of embedded instances (objects with scalar values): got string",
			// Both a neighbouring element's value and the offending
			// element itself must be absent (type word only).
			leaks: []string{"synthetic-marker-arr", "not-an-object"},
		},
		{
			name:  "embedded array element nested too deep",
			props: base,
			wo:    DSCWOValues{Objects: map[string]any{"VaultEntries": []any{map[string]any{"Inner": map[string]any{"Token": "synthetic-marker-arr-deep"}}}}},
			// F02 via the array-of-embedded loop: same value-free
			// structural guidance as the scalar embedded case.
			wantMsg: `supports one nesting level: nested object "Inner" must hold only scalar or array values`,
			leaks:   []string{"synthetic-marker-arr-deep"},
		},
		{
			name:   "string value-map violation",
			schema: valueMapSchema,
			props:  base,
			wo:     DSCWOValues{Strings: map[string]string{"ApiKey": "synthetic-marker-valuemap"}},
			// Scalar channels are never marked value-free: the
			// ValueMap branch would echo the value, so the generic
			// replacement must survive (no ValueMap list, no value).
			wantMsg: "supplied through properties_wo failed validation",
			leaks:   []string{"synthetic-marker-valuemap"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cs := schema
			if tc.schema != nil {
				cs = tc.schema
			}
			_, err := CoerceDSCPropertiesWO(cs, tc.props, dsc689Creds(), tc.wo)
			if !IsDSCResourceError(err, DSCResourceErrorInvalidValue) {
				t.Fatalf("coerce = %v, want invalid_value", err)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Errorf("error = %q, want it to contain %q", err.Error(), tc.wantMsg)
			}
			for _, leak := range tc.leaks {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error echoes the write-only value %q: %q", leak, err.Error())
				}
			}
			// The preserved structural context (property path) must be
			// value-free too, not just the message.
			var de *DSCResourceError
			if errors.As(err, &de) {
				for k, v := range de.Context {
					for _, leak := range tc.leaks {
						if strings.Contains(k, leak) || strings.Contains(v, leak) {
							t.Errorf("error context echoes the write-only value %q: %s = %s", leak, k, v)
						}
					}
				}
			}
		})
	}
}

// TestDSCSecretPathsInValue_Nested689 (issue #689, C2a helper) pins the
// shared dotted-path scan over decoded documents: any depth, arrays of
// embedded instances, int/bool leaves, null leaves skipped, values never
// returned.
func TestDSCSecretPathsInValue_Nested689(t *testing.T) {
	cases := []struct {
		name string
		v    any
		want []string
	}{
		{
			name: "depth three",
			v:    map[string]any{"A": map[string]any{"B": map[string]any{"PrivateKey": "synthetic-marker"}}},
			want: []string{"A.B.PrivateKey"},
		},
		{
			name: "array of embedded instances",
			v:    map[string]any{"Entries": []any{map[string]any{"Token": "synthetic-marker"}, map[string]any{"Name": "ok"}}},
			want: []string{"Entries.Token"},
		},
		{
			name: "int and bool leaves",
			v:    map[string]any{"TokenExpiryHours": int64(24), "PasswordNeverExpires": true, "Name": "X"},
			want: []string{"PasswordNeverExpires", "TokenExpiryHours"},
		},
		{
			name: "null secret leaf skipped",
			v:    map[string]any{"ApiKey": nil, "Name": "X"},
			want: nil,
		},
		{
			name: "benign nested document",
			v:    map[string]any{"Vault": map[string]any{"Endpoint": "https://example.invalid", "Retries": int64(3)}},
			want: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := DSCSecretPathsInValue(tc.v)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("DSCSecretPathsInValue() = %v, want %v", got, tc.want)
			}
			if strings.Contains(strings.Join(got, ","), "synthetic-marker") {
				t.Errorf("paths echo a value: %v", got)
			}
		})
	}
}

// dscFakePreflight689 is the canned preflight payload for the typed-channel
// fake transport: one property per secret shape plus a secret-sounding bool.
const dscFakePreflight689 = `{"ok":true,"data":{"refresh_mode":"PUSH","lcm_state":"Idle","module_name":"M","module_version":"1.1","resource_name":"R","properties":[{"name":"Name","property_type":"[string]","values":[],"is_mandatory":true,"is_key":true},{"name":"PinCode","property_type":"[uint32]","values":[],"is_mandatory":false,"is_key":false},{"name":"TokenExpiryHours","property_type":"[uint32]","values":[],"is_mandatory":false,"is_key":false},{"name":"PasswordNeverExpires","property_type":"[bool]","values":[],"is_mandatory":false,"is_key":false},{"name":"TokenEnabled","property_type":"[bool]","values":[],"is_mandatory":false,"is_key":false},{"name":"SecretPorts","property_type":"[uint16[]]","values":[],"is_mandatory":false,"is_key":false},{"name":"AuthFlags","property_type":"[bool[]]","values":[],"is_mandatory":false,"is_key":false},{"name":"Vault","property_type":"[msft_vaultvalue]","values":[],"is_mandatory":false,"is_key":false},{"name":"VaultEntries","property_type":"[msft_vaultvalue[]]","values":[],"is_mandatory":false,"is_key":false}]}}`

// dscTypedFake689 serves the #689 fake transport and records every invoke
// stdin/script pair so tests can prove where values travel.
func dscTypedFake689(getState string, stdins *[]string, scripts *[]string) func(ctx context.Context, c *Client, script, stdin string) (string, string, error) {
	return func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		if strings.Contains(script, "$method =") {
			*stdins = append(*stdins, stdin)
			*scripts = append(*scripts, script)
		}
		switch {
		case strings.Contains(script, "$modReqVer"):
			return dscFakePreflight689 + "\n", "", nil
		case strings.Contains(script, "$method = 'Test'"):
			return "{\"ok\":true,\"data\":{\"in_desired_state\":true,\"reboot_required\":false}}\n", "", nil
		case strings.Contains(script, "$method = 'Set'"):
			return "{\"ok\":true,\"data\":{\"reboot_required\":false}}\n", "", nil
		case strings.Contains(script, "$method = 'Get'"):
			return "{\"ok\":true,\"data\":{\"state\":" + getState + "}}\n", "", nil
		default:
			return "{\"ok\":false,\"kind\":\"unknown\",\"message\":\"unexpected script\"}\n", "", nil
		}
	}
}

const dscTypedGetState689 = `{"Name":"X","PinCode":999,"TokenExpiryHours":111,"PasswordNeverExpires":true,"TokenEnabled":false,"SecretPorts":[7,8],"AuthFlags":[false],"Vault":{"PrivateKey":"host-echo-vault","Endpoint":"https://example.invalid"},"VaultEntries":[{"Token":"host-echo-entry"}]}`

// TestDSCEnsure_WOTypedChannelsTravelOnStdinAndRedacted (issue #689, C1/C5)
// drives every new channel end to end over the fake transport: the values
// travel on the stdin properties line (never in a script body), the host
// echo of every write-only property — including innocuous-named PinCode and
// Vault, which the name heuristic alone would keep — is redacted from
// CurrentState, and rotating the values keeps the Terraform ID stable.
func TestDSCEnsure_WOTypedChannelsTravelOnStdinAndRedacted(t *testing.T) {
	var stdins, scripts []string
	withDSCFake(t, dscTypedFake689(dscTypedGetState689, &stdins, &scripts))

	c := NewDSCResourceClient(newDSCTestClient(t))
	res, err := c.Ensure(context.Background(), DSCEnsureInput{
		ModuleName:   "M",
		ResourceName: "R",
		Properties:   map[string]any{"Name": "X"},
		PropertiesWOInt: map[string]int64{
			"PinCode":          13579,
			"TokenExpiryHours": 987654321,
		},
		PropertiesWOIntList:  map[string][]int64{"SecretPorts": {1111, 2222}},
		PropertiesWOBool:     map[string]bool{"TokenEnabled": true},
		PropertiesWOBoolList: map[string][]bool{"AuthFlags": {true, false}},
		PropertiesWOObject: map[string]any{
			"Vault": map[string]any{
				"PrivateKey": "synthetic-marker-a",
				"Endpoint":   "https://example.invalid",
			},
			"VaultEntries": []any{map[string]any{"Token": "synthetic-marker-b"}},
		},
	})
	if err != nil {
		t.Fatalf("Ensure() = %v", err)
	}
	if len(stdins) == 0 {
		t.Fatal("fake transport captured no invoke stdin")
	}
	for i, stdin := range stdins {
		lines := strings.Split(strings.TrimSuffix(stdin, "\n"), "\n")
		if len(lines) != 2 {
			t.Fatalf("stdin[%d] has %d lines, want 2 (properties + credentials)", i, len(lines))
		}
		for _, want := range []string{
			`"PinCode":13579`, `"TokenExpiryHours":987654321`,
			`"SecretPorts":[1111,2222]`, `"TokenEnabled":true`, `"AuthFlags":[true,false]`,
			`"PrivateKey":"synthetic-marker-a"`, `"Token":"synthetic-marker-b"`,
		} {
			if !strings.Contains(lines[0], want) {
				t.Errorf("stdin[%d] properties line lacks %s: %s", i, want, lines[0])
			}
		}
	}
	for i, script := range scripts {
		for _, leak := range []string{"synthetic-marker-a", "synthetic-marker-b", "13579", "987654321"} {
			if strings.Contains(script, leak) {
				t.Errorf("script[%d] leaks a write-only value (%s)", i, leak)
			}
		}
	}
	for _, dropped := range []string{"PinCode", "TokenExpiryHours", "TokenEnabled", "SecretPorts", "AuthFlags", "Vault", "VaultEntries"} {
		if _, ok := res.CurrentState[dropped]; ok {
			t.Errorf("CurrentState leaks write-only property %q: %v", dropped, res.CurrentState)
		}
	}
	if res.CurrentState["Name"] != "X" {
		t.Errorf("CurrentState = %v, want Name kept", res.CurrentState)
	}
	serialised, _ := json.Marshal(res.CurrentState)
	for _, leak := range []string{"synthetic-marker-a", "synthetic-marker-b", "host-echo-vault", "host-echo-entry", "13579", "987654321"} {
		if strings.Contains(string(serialised), leak) {
			t.Errorf("serialised CurrentState leaks %q: %s", leak, serialised)
		}
	}

	// Rotating every write-only typed value keeps the ID stable.
	res2, err := c.Ensure(context.Background(), DSCEnsureInput{
		ModuleName:           "M",
		ResourceName:         "R",
		Properties:           map[string]any{"Name": "X"},
		PropertiesWOInt:      map[string]int64{"PinCode": 24680},
		PropertiesWOObject:   map[string]any{"Vault": map[string]any{"PrivateKey": "synthetic-marker-rotated"}},
		PropertiesWOIntList:  map[string][]int64{"SecretPorts": {3333}},
		PropertiesWOBoolList: map[string][]bool{"AuthFlags": {false}},
	})
	if err != nil {
		t.Fatalf("Ensure(rotated) = %v", err)
	}
	if res2.ID != res.ID {
		t.Errorf("typed write-only rotation changed the ID: %q vs %q", res.ID, res2.ID)
	}
}

// TestDSCRead_RedactsTypedSecrets689 (issue #689, C1/C5; amended by
// issue #638) proves the twin read path — shared verbatim by the
// windows_dsc_resource data source, which carries no write-only values or
// recorded names — placeholder-redacts secret-sounding top-level string
// properties and nested entries of any type from Get output by heuristic,
// still fully drops top-level secret-sounding properties of every other
// type (#689), and that the resource refresh path additionally drops
// innocuous-named properties recorded in SecretPropertyNames.
func TestDSCRead_RedactsTypedSecrets689(t *testing.T) {
	run := func(t *testing.T, names []string) map[string]any {
		t.Helper()
		var stdins, scripts []string
		withDSCFake(t, dscTypedFake689(dscTypedGetState689, &stdins, &scripts))
		c := NewDSCResourceClient(newDSCTestClient(t))
		res, err := c.Read(context.Background(), DSCEnsureInput{
			ModuleName:          "M",
			ResourceName:        "R",
			Properties:          map[string]any{"Name": "X"},
			SecretPropertyNames: names,
		})
		if err != nil {
			t.Fatalf("Read() = %v", err)
		}
		return res.CurrentState
	}

	t.Run("data source conditions: heuristic drops top-level non-strings, placeholder-redacts strings and nested entries", func(t *testing.T) {
		state := run(t, nil)
		// Top-level secret-sounding non-string types stay fully dropped
		// (#689, kept by #638).
		for _, dropped := range []string{"TokenExpiryHours", "PasswordNeverExpires", "TokenEnabled"} {
			if _, ok := state[dropped]; ok {
				t.Errorf("Read CurrentState retains secret-sounding %q (data source heuristic, top-level non-string must drop): %v", dropped, state)
			}
		}
		// Nested secret-sounding keys inside an innocuous embedded
		// property are placeholder-redacted by the same heuristic (#638):
		// present as <redacted:sha256:...>, never the host value.
		vault, ok := state["Vault"].(map[string]any)
		if !ok {
			t.Fatalf("Vault lost its shape: %v", state)
		}
		if got, want := vault["PrivateKey"], dscRedactedPlaceholderForTest("host-echo-vault"); got != want {
			t.Errorf("nested PrivateKey = %v, want placeholder %v (must be present as placeholder, host value absent — issue #638): %v", got, want, vault)
		}
		if vault["Endpoint"] != "https://example.invalid" {
			t.Errorf("benign nested Endpoint lost: %v", vault)
		}
		entries, ok := state["VaultEntries"].([]any)
		if !ok || len(entries) != 1 {
			t.Fatalf("VaultEntries lost its shape: %v", state)
		}
		entry, ok := entries[0].(map[string]any)
		if !ok {
			t.Fatalf("VaultEntries[0] lost its shape: %v", state)
		}
		if got, want := entry["Token"], dscRedactedPlaceholderForTest("host-echo-entry"); got != want {
			t.Errorf("nested VaultEntries Token = %v, want placeholder %v (must be present as placeholder, host value absent — issue #638): %v", got, want, entry)
		}
		serialised, _ := json.Marshal(state)
		for _, leak := range []string{"host-echo-vault", "host-echo-entry"} {
			if strings.Contains(string(serialised), leak) {
				t.Errorf("serialised Read state leaks %q: %s", leak, serialised)
			}
		}
		if state["Name"] != "X" {
			t.Errorf("CurrentState = %v, want Name kept", state)
		}
	})

	t.Run("resource refresh: recorded names drop innocuous properties too", func(t *testing.T) {
		state := run(t, []string{"PinCode", "Vault"})
		for _, dropped := range []string{"PinCode", "Vault"} {
			if _, ok := state[dropped]; ok {
				t.Errorf("refresh CurrentState retains recorded-name %q: %v", dropped, state)
			}
		}
	})
}

// TestDSCDelete_RefusesSecretSoundingDestroyProps (issue #689, C2b) proves
// the winclient Delete refuses secret-sounding destroy properties —
// top-level, nested, non-string and inside arrays of embedded instances —
// before any host call, naming only key paths; a benign destroy document
// still converges.
func TestDSCDelete_RefusesSecretSoundingDestroyProps(t *testing.T) {
	cases := []struct {
		name     string
		props    map[string]any
		wantPath string
		leak     string
	}{
		{"top-level string", map[string]any{"Token": "synthetic-marker"}, "Token", "synthetic-marker"},
		{"nested embedded", map[string]any{"Vault": map[string]any{"PrivateKey": "synthetic-marker"}}, "Vault.PrivateKey", "synthetic-marker"},
		{"depth three", map[string]any{"A": map[string]any{"B": map[string]any{"ApiKey": "synthetic-marker"}}}, "A.B.ApiKey", "synthetic-marker"},
		{"non-string int", map[string]any{"TokenExpiryHours": int64(987654321)}, "TokenExpiryHours", "987654321"},
		{"non-string bool", map[string]any{"PasswordNeverExpires": true}, "PasswordNeverExpires", ""},
		{"array of embedded", map[string]any{"Entries": []any{map[string]any{"Token": "synthetic-marker"}}}, "Entries.Token", "synthetic-marker"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			withDSCFake(t, func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
				calls++
				return dscFakePreflight689 + "\n", "", nil
			})
			c := NewDSCResourceClient(newDSCTestClient(t))
			err := c.Delete(context.Background(), DSCDeleteInput{
				ModuleName: "M", ResourceName: "R", HasDestroy: true, DestroyProperties: tc.props,
			})
			if !IsDSCResourceError(err, DSCResourceErrorInvalidProperty) {
				t.Fatalf("Delete() = %v, want invalid_property refusal", err)
			}
			if !strings.Contains(err.Error(), tc.wantPath) {
				t.Errorf("Delete error = %q, want it to name %q", err.Error(), tc.wantPath)
			}
			if tc.leak != "" && strings.Contains(err.Error(), tc.leak) {
				t.Errorf("Delete error echoes a destroy value: %q", err.Error())
			}
			if calls != 0 {
				t.Errorf("refused Delete made %d host calls, want 0 (refusal before preflight)", calls)
			}
		})
	}

	t.Run("benign destroy document still converges", func(t *testing.T) {
		preflight := `{"ok":true,"data":{"refresh_mode":"PUSH","lcm_state":"Idle","module_name":"M","module_version":"1.1","resource_name":"R","properties":[{"name":"Name","property_type":"[string]","values":[],"is_mandatory":true,"is_key":true},{"name":"Ensure","property_type":"[string]","values":["Present","Absent"],"is_mandatory":false,"is_key":false}]}}`
		testIdx, calls := 0, 0
		var sawSet bool
		withDSCFake(t, func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
			calls++
			switch {
			case strings.Contains(script, "$modReqVer"):
				return preflight + "\n", "", nil
			case strings.Contains(script, "$method = 'Test'"):
				desired := testIdx > 0
				testIdx++
				if desired {
					return "{\"ok\":true,\"data\":{\"in_desired_state\":true,\"reboot_required\":false}}\n", "", nil
				}
				return "{\"ok\":true,\"data\":{\"in_desired_state\":false,\"reboot_required\":false}}\n", "", nil
			case strings.Contains(script, "$method = 'Set'"):
				sawSet = true
				return "{\"ok\":true,\"data\":{\"reboot_required\":false}}\n", "", nil
			default:
				return "{\"ok\":false,\"kind\":\"unknown\",\"message\":\"unexpected script\"}\n", "", nil
			}
		})
		c := NewDSCResourceClient(newDSCTestClient(t))
		err := c.Delete(context.Background(), DSCDeleteInput{
			ModuleName: "M", ResourceName: "R", HasDestroy: true,
			DestroyProperties: map[string]any{"Ensure": "Absent", "Name": "X"},
		})
		if err != nil {
			t.Fatalf("benign Delete() = %v, want nil", err)
		}
		if calls == 0 || !sawSet {
			t.Errorf("benign Delete made %d calls (Set seen %v), want a converged Set", calls, sawSet)
		}
	})
}
