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
	// Two nesting levels fail.
	_, err = CoerceDSCProperties(schema,
		map[string]any{"Filter": map[string]any{"Sub": map[string]any{"K": "v"}}},
		nil, nil, nil)
	if !IsDSCResourceError(err, DSCResourceErrorInvalidValue) {
		t.Errorf("two-level embedded = %v, want invalid_value", err)
	}
	// A non-map for an embedded type fails.
	_, err = CoerceDSCProperties(schema, map[string]any{"Filter": "k=v"}, nil, nil, nil)
	if !IsDSCResourceError(err, DSCResourceErrorInvalidValue) {
		t.Errorf("scalar embedded = %v, want invalid_value", err)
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
	// Without names the always-on heuristic still drops ApiKey (issue #567
	// review): string-typed secret-sounding names redact unconditionally.
	kept := RedactDSCState(schema, raw, nil)
	if _, ok := kept["ApiKey"]; ok {
		t.Errorf("ApiKey retained without woNames (heuristic must drop): %v", kept)
	}
	if kept["Value"] != "plain" {
		t.Errorf("non-suspicious string lost without woNames: %v", kept)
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
	// woNames names an unrelated property: the heuristic still drops every
	// secret-sounding string property (data-source simulation: no names).
	redacted := RedactDSCState(schema, raw, []string{"Unrelated"})
	if _, ok := redacted["ApiKey"]; ok {
		t.Errorf("suspicious string prop retained: %v", redacted)
	}
	// All-types heuristic (issue #689): bool/int secret-sounding names
	// are dropped too — the former exact-string/string[] type gate that
	// retained them was removed.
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
	if _, ok := nested["Token"]; ok {
		t.Errorf("nested suspicious entry retained: %v", nested)
	}
	if nested["Key"] != "k" {
		t.Errorf("nested plain entry lost: %v", nested)
	}
	out, _ := json.Marshal(redacted)
	if strings.Contains(string(out), "plain-configured-secret") || strings.Contains(string(out), "nested-secret") {
		t.Errorf("serialised redacted state leaks secrets: %s", out)
	}
	// Credential-typed drops are unchanged by the heuristic.
	credRaw := map[string]any{"Name": "X", "Credential": map[string]any{"UserName": "u", "Password": "p"}}
	if _, ok := RedactDSCState(schema, credRaw, nil)["Credential"]; ok {
		t.Errorf("credential survived heuristic-era redaction")
	}
}

// TestRedactDSCState_WidenedHeuristic covers issue #660 as widened by
// #689: the heuristic drops secret-sounding string[] properties and the
// widened name substrings (privatekey, connectionstring, ...), and since
// #689 drops secret-sounding properties of EVERY type (bool/int
// included); exact-name woNames drops stay type-independent.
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
	for _, dropped := range []string{"PrivateKey", "ConnectionStrings", "AuthKeys"} {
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
	if _, ok := nested["SigningKey"]; ok {
		t.Errorf("nested widened-name secret retained: %v", nested)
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
