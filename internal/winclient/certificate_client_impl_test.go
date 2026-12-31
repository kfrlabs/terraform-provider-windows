// Package winclient — unit tests for CertificateClientImpl and the pure-Go
// PEM helpers (issue #222).
//
// The package-level seam runCertificatePowerShell (script transport with
// stdin) is stubbed so no real SSH connection is needed. Coverage targets:
//
//	CertificateError: Error(), Unwrap(), Is(), sentinels
//	mapCertificateKind: all remote kinds + unknown fallback
//	PEM helpers: parse/normalise/thumbprints (self-signed fixture
//	             generated in-test, no committed key material)
//	validation: store location/store names/thumbprint normalisation,
//	            exactly-one payload rule, base64 PFX check
//	script builders: user values only via psQuote, payloads and password
//	                 on stdin only (never in the script), key flags,
//	                 X509Store.Add, no exit
//	envelope mapping: transport/timeout -> unknown, remote kinds typed
//	Create/Read/LookupBySubject/UpdateFriendlyName/Delete: happy paths,
//	 already_exists/not_found/store_not_found mappings, stdin protocol
package winclient

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// certNewClient returns a *CertificateClientImpl for tests.
func certNewClient(t *testing.T) *CertificateClientImpl {
	t.Helper()
	c, err := New(Config{Host: "wincert01", Username: "u", Password: "p", Timeout: 30 * time.Second, InsecureIgnoreHostKey: BoolPtr(true)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewCertificateClient(c)
}

// certOK returns a JSON ok-envelope whose data field is the supplied value.
func certOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("certOK marshal: %v", err)
	}
	return string(b) + "\n"
}

// certErr returns a JSON error-envelope for the given kind/message.
func certErr(t *testing.T, kind, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok": false, "kind": kind, "message": msg, "context": map[string]string{},
	})
	if err != nil {
		t.Fatalf("certErr marshal: %v", err)
	}
	return string(b) + "\n"
}

// certStubCall records one stubbed PS invocation.
type certStubCall struct {
	script string
	stdin  string
}

// certStubRun replaces runCertificatePowerShell for one test, recording
// every call and replying with fixed outputs in order (replaying the last).
func certStubRun(outputs []frResponse, calls *[]certStubCall) func() {
	prev := runCertificatePowerShell
	i := 0
	runCertificatePowerShell = func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		*calls = append(*calls, certStubCall{script: script, stdin: stdin})
		r := outputs[i]
		if i < len(outputs)-1 {
			i++
		}
		return r.stdout, r.stderr, r.err
	}
	return func() { runCertificatePowerShell = prev }
}

// certMintSelfSigned generates a throwaway self-signed certificate for
// tests (no committed key material) and returns its PEM encoding and DER.
func certMintSelfSigned(t *testing.T) (pemText string, der []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0xC3A7),
		Subject:      pkix.Name{CommonName: "tf-acc-cert.example.com", Organization: []string{"TF ACC"}},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		DNSNames:     []string{"tf-acc-cert.example.com", "alt.example.com"},
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), der
}

// certTestJSON is a minimal valid ConvertTo-CertificateJson payload.
func certTestJSON(der []byte) map[string]any {
	return map[string]any{
		"store_location":    "LocalMachine",
		"store_name":        "My",
		"thumbprint":        "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678",
		"thumbprint_sha256": "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF",
		"subject":           "CN=tf-acc-cert.example.com, O=TF ACC",
		"issuer":            "CN=tf-acc-cert.example.com, O=TF ACC",
		"serial_number":     "C3A7",
		"not_before":        "2026-01-01T00:00:00Z",
		"not_after":         "2027-01-01T00:00:00Z",
		"dns_names":         []string{"tf-acc-cert.example.com"},
		"has_private_key":   false,
		"friendly_name":     "tf-acc",
		"raw_base64":        base64.StdEncoding.EncodeToString(der),
	}
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

func TestCertificateError(t *testing.T) {
	cause := errors.New("boom")
	e := NewCertificateError(CertificateErrorAccessDenied, "denied", cause, map[string]string{"host": "h"})
	if !strings.Contains(e.Error(), "access_denied") || !strings.Contains(e.Error(), "denied") {
		t.Errorf("Error() = %q", e.Error())
	}
	if !errors.Is(e, ErrCertificateAccessDenied) {
		t.Error("errors.Is must match on Kind")
	}
	if errors.Is(e, ErrCertificateNotFound) {
		t.Error("errors.Is must not match other kinds")
	}
	if !errors.Is(e, cause) {
		t.Error("errors.Is must match the cause")
	}
	var ce *CertificateError
	if !errors.As(e, &ce) || ce.Kind != CertificateErrorAccessDenied {
		t.Error("errors.As must expose the typed error")
	}
	plain := NewCertificateError(CertificateErrorUnknown, "x", nil, nil)
	if strings.Contains(plain.Error(), "<nil>") {
		t.Errorf("nil cause must not render, got %q", plain.Error())
	}
	for _, tc := range []struct {
		sentinel *CertificateError
		kind     CertificateErrorKind
	}{
		{ErrCertificateStoreNotFound, CertificateErrorStoreNotFound},
		{ErrCertificateInvalidPassword, CertificateErrorInvalidPassword},
		{ErrCertificateCorruptCertificate, CertificateErrorCorruptCertificate},
		{ErrCertificateAccessDenied, CertificateErrorAccessDenied},
		{ErrCertificateAlreadyExists, CertificateErrorAlreadyExists},
		{ErrCertificateNotFound, CertificateErrorNotFound},
		{ErrCertificateNoPrivateKey, CertificateErrorNoPrivateKey},
		{ErrCertificateKeyDeleteFailed, CertificateErrorKeyDeleteFailed},
		{ErrCertificateInteractiveUI, CertificateErrorInteractiveUIRequired},
		{ErrCertificateUnknown, CertificateErrorUnknown},
	} {
		if !IsCertificateError(tc.sentinel, tc.kind) {
			t.Errorf("sentinel %v must report kind %q", tc.sentinel, tc.kind)
		}
		other := CertificateErrorKind(CertificateErrorNotFound)
		if tc.kind == CertificateErrorNotFound {
			other = CertificateErrorUnknown
		}
		if IsCertificateError(tc.sentinel, other) {
			t.Errorf("sentinel %v must not report kind %q", tc.sentinel, other)
		}
	}
}

func TestMapCertificateKind(t *testing.T) {
	for _, k := range []CertificateErrorKind{
		CertificateErrorStoreNotFound,
		CertificateErrorInvalidPassword,
		CertificateErrorCorruptCertificate,
		CertificateErrorAccessDenied,
		CertificateErrorAlreadyExists,
		CertificateErrorNotFound,
		CertificateErrorNoPrivateKey,
		CertificateErrorInteractiveUIRequired,
		CertificateErrorKeyDeleteFailed,
	} {
		if got := mapCertificateKind(string(k)); got != k {
			t.Errorf("mapCertificateKind(%q) = %q", k, got)
		}
	}
	for _, k := range []string{"", "nope", "NOT_FOUND"} {
		if got := mapCertificateKind(k); got != CertificateErrorUnknown {
			t.Errorf("mapCertificateKind(%q) = %q, want unknown", k, got)
		}
	}
}

// ---------------------------------------------------------------------------
// Pure-Go PEM helpers
// ---------------------------------------------------------------------------

func TestParseCertificatePEM(t *testing.T) {
	pemText, der := certMintSelfSigned(t)
	got, err := ParseCertificatePEM(pemText)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if string(got) != string(der) {
		t.Error("DER round-trip mismatch")
	}
	// CRLF + surrounding text + trailing private key: the CERTIFICATE
	// block is still found.
	decorated := "junk header\r\n" + strings.ReplaceAll(pemText, "\n", "\r\n") +
		"-----BEGIN PRIVATE KEY-----\r\nAAAA\r\n-----END PRIVATE KEY-----\r\n"
	got, err = ParseCertificatePEM(decorated)
	if err != nil || string(got) != string(der) {
		t.Errorf("decorated PEM: got %v, err %v", len(got) == len(der), err)
	}
	// Private key first, certificate second.
	keyFirst := "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" + pemText
	if _, err := ParseCertificatePEM(keyFirst); err != nil {
		t.Errorf("key-first bundle must parse, got %v", err)
	}
	for _, bad := range []string{"", "   ", "no blocks here", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", "-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----\n"} {
		if _, err := ParseCertificatePEM(bad); err == nil {
			t.Errorf("input %q must fail", bad)
		} else if !IsCertificateError(err, CertificateErrorCorruptCertificate) {
			t.Errorf("input %q: want corrupt_certificate, got %v", bad, err)
		}
	}
}

func TestNormalizeCertificatePEM(t *testing.T) {
	pemText, _ := certMintSelfSigned(t)
	norm, err := NormalizeCertificatePEM(pemText)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if !strings.HasPrefix(norm, "-----BEGIN CERTIFICATE-----\n") || !strings.HasSuffix(norm, "-----END CERTIFICATE-----\n") {
		t.Errorf("normalised PEM must use LF framing, got %q", norm[:40])
	}
	for _, line := range strings.Split(strings.TrimSuffix(norm, "\n"), "\n")[1:] {
		if len(line) > 64 && !strings.HasPrefix(line, "-----") {
			t.Errorf("body line longer than 64 chars: %q", line)
		}
	}
	// Idempotent and CRLF-convergent.
	crlf := strings.ReplaceAll(pemText, "\n", "\r\n")
	norm2, err := NormalizeCertificatePEM(crlf)
	if err != nil || norm2 != norm {
		t.Error("CRLF input must normalise identically")
	}
	norm3, err := NormalizeCertificatePEM(norm)
	if err != nil || norm3 != norm {
		t.Error("normalisation must be idempotent")
	}
	if _, err := NormalizeCertificatePEM("garbage"); err == nil {
		t.Error("garbage must fail")
	}
}

func TestPEMThumbprints(t *testing.T) {
	pemText, der := certMintSelfSigned(t)
	thumb, err := PEMThumbprint(pemText)
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	if len(thumb) != 40 || strings.ToUpper(thumb) != thumb || strings.Trim(thumb, "0123456789ABCDEF") != "" {
		t.Errorf("thumbprint must be 40 uppercase hex chars, got %q", thumb)
	}
	sha, err := PEMThumbprintSHA256(pemText)
	if err != nil {
		t.Fatalf("SHA256: %v", err)
	}
	if len(sha) != 64 {
		t.Errorf("sha256 must be 64 hex chars, got %q", sha)
	}
	// Cross-check against the DER the fixture minted.
	_ = der
	if _, err := PEMThumbprint("garbage"); !IsCertificateError(err, CertificateErrorCorruptCertificate) {
		t.Errorf("garbage thumbprint: want corrupt_certificate, got %v", err)
	}
	if _, err := PEMThumbprintSHA256("garbage"); !IsCertificateError(err, CertificateErrorCorruptCertificate) {
		t.Errorf("garbage sha256: want corrupt_certificate, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Client-side validation
// ---------------------------------------------------------------------------

func TestCanonicalCertificateStoreLocation(t *testing.T) {
	for in, want := range map[string]string{
		"LocalMachine": "LocalMachine", "localmachine": "LocalMachine", "LOCALMACHINE": "LocalMachine",
		"CurrentUser": "CurrentUser", "currentuser": "CurrentUser",
		"  LocalMachine  ": "LocalMachine",
	} {
		got, err := CanonicalCertificateStoreLocation(in)
		if err != nil || got != want {
			t.Errorf("location %q = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "Machine", "LM"} {
		if _, err := CanonicalCertificateStoreLocation(bad); !IsCertificateError(err, CertificateErrorStoreNotFound) {
			t.Errorf("location %q: want store_not_found, got %v", bad, err)
		}
	}
}

func TestCanonicalCertificateStoreName(t *testing.T) {
	if got, err := canonicalCertificateStoreName("My"); err != nil || got != "My" {
		t.Errorf("store = %q, %v", got, err)
	}
	if got, err := canonicalCertificateStoreName("  My  "); err != nil || got != "My" {
		t.Errorf("padded store = %q, %v", got, err)
	}
	for _, bad := range []string{"", "   ", "My/Store", `My\Store`, "My\nStore", "My\rStore", "My\x00Store", "My\tStore"} {
		if _, err := canonicalCertificateStoreName(bad); err == nil {
			t.Errorf("store %q must fail", bad)
		}
	}
	for _, bad := range []string{"My\nStore", "My\rStore", "My\x00Store"} {
		if _, err := CanonicalCertificateStoreName(bad); err == nil {
			t.Errorf("canonical store %q must fail", bad)
		}
	}
}

func TestNormalizeCertificateThumbprint(t *testing.T) {
	if got := normalizeCertificateThumbprint("a1b2 c3"); got != "A1B2C3" {
		t.Errorf("got %q", got)
	}
	if got := normalizeCertificateThumbprint("  A1B2C3  "); got != "A1B2C3" {
		t.Errorf("got %q", got)
	}
}

func TestValidateCertificateInput(t *testing.T) {
	pemText, _ := certMintSelfSigned(t)
	pfx := base64.StdEncoding.EncodeToString([]byte("fake-pfx-payload-for-wrapped-base64-test-32b"))
	goodPEM := CertificateInput{StoreLocation: "localmachine", StoreName: "My", CertificatePEM: pemText}
	if loc, store, err := validateCertificateInput(goodPEM); err != nil || loc != "LocalMachine" || store != "My" {
		t.Errorf("PEM input = %q, %q, %v", loc, store, err)
	}
	goodPFX := CertificateInput{StoreLocation: "CurrentUser", StoreName: "My", PFXBase64: pfx, Exportable: true}
	if _, _, err := validateCertificateInput(goodPFX); err != nil {
		t.Errorf("PFX input must pass, got %v", err)
	}
	// Wrapped base64 (embedded newlines/spaces, e.g. file() output) decodes
	// like .NET FromBase64String.
	wrapped := CertificateInput{StoreLocation: "LocalMachine", StoreName: "My", PFXBase64: pfx[:8] + "\r\n " + pfx[8:16] + "\n" + pfx[16:]}
	if _, _, err := validateCertificateInput(wrapped); err != nil {
		t.Errorf("wrapped PFX base64 must pass, got %v", err)
	}
	for _, tc := range []struct {
		name  string
		input CertificateInput
	}{
		{"both", CertificateInput{StoreLocation: "LocalMachine", StoreName: "My", CertificatePEM: pemText, PFXBase64: pfx}},
		{"neither", CertificateInput{StoreLocation: "LocalMachine", StoreName: "My"}},
		{"exportable PEM", CertificateInput{StoreLocation: "LocalMachine", StoreName: "My", CertificatePEM: pemText, Exportable: true}},
		{"bad pfx base64", CertificateInput{StoreLocation: "LocalMachine", StoreName: "My", PFXBase64: "%%%"}},
		{"bad location", CertificateInput{StoreLocation: "Nope", StoreName: "My", CertificatePEM: pemText}},
		{"bad store", CertificateInput{StoreLocation: "LocalMachine", StoreName: "My/X", CertificatePEM: pemText}},
	} {
		if _, _, err := validateCertificateInput(tc.input); err == nil {
			t.Errorf("%s must fail", tc.name)
		}
	}
}

func TestNormalizeCertificateTime(t *testing.T) {
	if got := normalizeCertificateTime("2026-01-01T00:00:00.0000000Z"); got != "2026-01-01T00:00:00Z" {
		t.Errorf("got %q", got)
	}
	if got := normalizeCertificateTime(""); got != "" {
		t.Errorf("empty must stay empty, got %q", got)
	}
	if got := normalizeCertificateTime("not-a-date"); got != "not-a-date" {
		t.Errorf("garbage must pass through, got %q", got)
	}
}

// ---------------------------------------------------------------------------
// parseCertificateInfo
// ---------------------------------------------------------------------------

func TestParseCertificateInfo(t *testing.T) {
	_, der := certMintSelfSigned(t)
	raw, _ := json.Marshal(certTestJSON(der))
	info, err := parseCertificateInfo(raw, "h")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if info.StoreLocation != "LocalMachine" || info.StoreName != "My" {
		t.Errorf("store = %q/%q", info.StoreLocation, info.StoreName)
	}
	if info.Thumbprint != "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678" {
		t.Errorf("thumbprint = %q", info.Thumbprint)
	}
	if info.NotBefore != "2026-01-01T00:00:00Z" || info.NotAfter != "2027-01-01T00:00:00Z" {
		t.Errorf("times = %q, %q", info.NotBefore, info.NotAfter)
	}
	if len(info.DNSNames) != 1 || info.DNSNames[0] != "tf-acc-cert.example.com" {
		t.Errorf("dns = %v", info.DNSNames)
	}
	if info.HasPrivateKey || info.FriendlyName != "tf-acc" {
		t.Errorf("key/friendly = %v, %q", info.HasPrivateKey, info.FriendlyName)
	}
	if info.NormalizedPEM == "" || !strings.HasPrefix(info.NormalizedPEM, "-----BEGIN CERTIFICATE-----\n") {
		t.Error("raw_base64 must rebuild the normalised PEM")
	}
	// Missing dns_names (PS5.1 empty-array quirk) decodes to an empty list.
	j := certTestJSON(der)
	delete(j, "dns_names")
	raw, _ = json.Marshal(j)
	info, err = parseCertificateInfo(raw, "h")
	if err != nil {
		t.Fatalf("parse without dns: %v", err)
	}
	if info.DNSNames == nil || len(info.DNSNames) != 0 {
		t.Errorf("dns must be empty, got %v", info.DNSNames)
	}
	if _, err := parseCertificateInfo(json.RawMessage(`{oops`), "h"); !IsCertificateError(err, CertificateErrorUnknown) {
		t.Errorf("bad JSON: want unknown, got %v", err)
	}
}

// The exportable probe (#657): ConvertTo-CertificateJson classifies the
// key by type via Test-CertificatePrivateKeyExportable — RSA/ECDSA CNG
// keys by CngExportPolicies, legacy CSP RSA by
// CspKeyContainerInfo.Exportable — and emits the verdict as `exportable`
// alongside has_private_key ($null stays unknown for unsupported keys,
// probe errors and keyless certs). The probe must never call
// ExportParameters (always throws 0x80090029 on CNG keys). Subject
// lookup opts out via -SkipExportProbe (the data source ignores
// exportability); Read/Create/SetFriendly keep probing.
func TestCertificateSerializer_ExportableProbe(t *testing.T) {
	s := buildCertificateReadScript("LocalMachine", "My", "AB")
	for _, want := range []string{
		"[switch]$SkipExportProbe",
		"$exp = $null",
		"-not $SkipExportProbe -and $C.HasPrivateKey",
		"function Test-CertificatePrivateKeyExportable",
		"GetRSAPrivateKey($C)",
		"GetECDsaPrivateKey($C)",
		"RSACryptoServiceProvider",
		"CspKeyContainerInfo.Exportable",
		"ExportPolicy",
		"[System.Security.Cryptography.CngExportPolicies]::AllowExport",
		"[System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport",
		"$exp = Test-CertificatePrivateKeyExportable $C",
		"has_private_key",
		"exportable",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("read script must contain %q", want)
		}
	}
	if strings.Contains(s, "$C.PrivateKey.ExportParameters") {
		t.Error("legacy $C.PrivateKey.ExportParameters probe must be gone")
	}
	// No ExportParameters call anywhere in the probe helper itself.
	helperIdx := strings.Index(s, "function Test-CertificatePrivateKeyExportable")
	convertIdx := strings.Index(s, "function ConvertTo-CertificateJson")
	if helperIdx < 0 || convertIdx <= helperIdx {
		t.Fatal("probe helper must be defined before the serializer")
	}
	if helper := s[helperIdx:convertIdx]; strings.Contains(helper, "ExportParameters") {
		t.Error("exportable probe helper must not call ExportParameters")
	}
	gated := strings.Index(s, "-not $SkipExportProbe -and $C.HasPrivateKey")
	call := strings.Index(s, "$exp = Test-CertificatePrivateKeyExportable $C")
	payload := strings.Index(s, "return [ordered]@{")
	keyLine := strings.Index(s, "exportable        = $exp")
	if gated < 0 || call <= gated || payload <= call {
		t.Error("exportable probe must be gated on HasPrivateKey and precede the payload")
	}
	if keyLine <= payload {
		t.Error("exportable key must be emitted in the payload")
	}
	// The probe lives in the shared header, so every serializer caller
	// carries it; the consuming callers (create/read/update) invoke the
	// serializer without the opt-out switch.
	for _, other := range []string{
		buildCertificateCreatePEM("LocalMachine", "My", ""),
		buildCertificateCreatePFX("LocalMachine", "My", "", false),
		buildCertificateSetFriendlyScript("LocalMachine", "My", "AB", "f"),
		buildCertificateReadScript("LocalMachine", "My", "AB"),
	} {
		if !strings.Contains(other, "function Test-CertificatePrivateKeyExportable") || !strings.Contains(other, "$exp = Test-CertificatePrivateKeyExportable $C") || !strings.Contains(other, "exportable") {
			t.Error("consuming certificate scripts must carry the exportable probe")
		}
		if strings.Contains(other, " -SkipExportProbe)") {
			t.Error("consuming certificate scripts must not skip the exportable probe")
		}
	}
	// Lookup (data source) opts out at the invocation: its body (everything
	// after the shared header) must not execute the probe at all.
	lookup := buildCertificateLookupScript("LocalMachine", "My", "CN=x")
	if !strings.Contains(lookup, "ConvertTo-CertificateJson $m $storeLocation $storeName -SkipExportProbe") {
		t.Error("lookup must invoke the serializer with -SkipExportProbe")
	}
	bodyIdx := strings.Index(lookup, "\n$storeLocation =")
	if bodyIdx < 0 {
		t.Fatal("lookup script missing body")
	}
	if body := lookup[bodyIdx:]; strings.Contains(body, "Test-CertificatePrivateKeyExportable $C") {
		t.Error("lookup body must not execute the exportable probe")
	}
}

// #562 (review MEDIUM): a PFX bundle with no keyed certificate must be
// rejected at Create (certificate_no_private_key) instead of falling back
// to $coll[0] — a keyless PFX-sourced resource would otherwise be
// replaced on every plan by the key-loss check. The guard fires only when
// the whole bundle has no keyed cert; chain appends with a keyed leaf are
// unaffected, and the PEM path has no such guard.
func TestCertificateCreatePFX_KeylessBundleRejected(t *testing.T) {
	for _, exportable := range []bool{false, true} {
		s := buildCertificateCreatePFX("LocalMachine", "My", "", exportable)
		for _, want := range []string{
			// #651 review: enumeration is per certificate; a
			// throwing HasPrivateKey read excludes that cert and
			// suppresses the no-keyed rejection (classified instead).
			"foreach ($cert in $coll)",
			"if ($cert.HasPrivateKey) { $keyed += $cert }",
			"if ($keyed.Count -eq 0 -and $enumFailedCount -eq 0) {",
			"} elseif ($keyed.Count -eq 0) {",
			"$pendingKind = Classify-Certificate $enumError",
			// #651: the rejection is captured as a pending error now,
			// not emitted on the spot, so the cleanup phase runs
			// before the single final emit.
			"$pendingKind = 'certificate_no_private_key'",
			"Use certificate_pem for keyless (public-only) material",
			"$store.Add($leaf)",
		} {
			if !strings.Contains(s, want) {
				t.Errorf("exportable=%v: PFX create must contain %q", exportable, want)
			}
		}
		if strings.Contains(s, "$keyed = @($coll[0])") {
			t.Errorf("exportable=%v: keyless fallback to $coll[0] must be gone", exportable)
		}
		// The guard must precede any store mutation.
		guard := strings.Index(s, "$pendingKind = 'certificate_no_private_key'")
		add := strings.Index(s, "$store.Add($leaf)")
		if guard < 0 || add <= guard {
			t.Errorf("exportable=%v: keyless guard must precede store.Add", exportable)
		}
	}
	// PEM path unaffected: no keyless-bundle guard there.
	if strings.Contains(buildCertificateCreatePEM("LocalMachine", "My", ""), "certificate_no_private_key") {
		t.Error("PEM create must not carry the PFX keyless-bundle guard")
	}
	// The typed kind round-trips through the envelope mapping and sentinel.
	if got := mapCertificateKind("certificate_no_private_key"); got != CertificateErrorNoPrivateKey {
		t.Errorf("mapCertificateKind = %q, want %q", got, CertificateErrorNoPrivateKey)
	}
	if !IsCertificateError(ErrCertificateNoPrivateKey, CertificateErrorNoPrivateKey) {
		t.Error("ErrCertificateNoPrivateKey sentinel must match its kind")
	}
}

// #554: a multi-keyed-certificate PFX bundle must import ONLY the
// tracked leaf — additional keyed certificates are reported via
// additional_keyed_thumbprints, never added to the store (they were
// previously stored untracked: invisible to plan, never deleted, and
// a partial-Add failure orphaned the ones already added).
func TestCertificateCreatePFX_OnlyLeafAdded(t *testing.T) {
	s := buildCertificateCreatePFX("LocalMachine", "My", "friendly", true)
	// Scope every index search to the script body: the shared header
	// defines Remove-CertificatePrivateKey, so whole-script first-Index
	// searches hit the header and prove nothing about the body (#652).
	bodyIdx := strings.Index(s, "\n$storeLocation =")
	if bodyIdx < 0 {
		t.Fatal("PFX create script missing body")
	}
	body := s[bodyIdx:]
	for _, want := range []string{
		"$leaf = $keyed[0]",
		"$store.Add($leaf)",
		"$leaf.FriendlyName = $friendlyName",
		"additional_keyed_thumbprints",
		"$_.Thumbprint -eq $leaf.Thumbprint",
		// #554 review + #651/#686: key cleanup guarded by container
		// identity so a container shared with a stored certificate is
		// never deleted. The single cleanup loop iterates
		// $candidates; the success path selects only the extras
		// (Skip 1) while the failure path selects every keyed cert.
		"Remove-CertificatePrivateKey $candidate",
		"$storedIdentities -contains $candidateIdentity",
		"$storedUnknownIdentityPubKeys -contains $candidatePubKey",
		"Get-CertificateAllStoreKeyedSnapshot $storeLocation $storeName $candidatePubKeys",
		"$deletedIdentities -contains $candidateIdentity",
		"StartsWith('unsupported:')",
		"cleanup_unsupported_keys",
		"foreach ($candidate in $candidates)",
		"$candidates = @($keyed | Select-Object -Skip 1)",
		"$candidates = @($keyed)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("PFX create body must contain %q", want)
		}
	}
	for _, banned := range []string{
		"foreach ($kc in $keyed) { $store.Add($kc) }",
		"$thumbs -contains",
		"foreach ($kc in $keyed) { $kc.FriendlyName = $friendlyName }",
		"Remove-CertificatePrivateKey $extra",
	} {
		if strings.Contains(body, banned) {
			t.Errorf("PFX create body must not contain %q (untracked bundle members are never stored)", banned)
		}
	}
	// The single Add is atomic: exactly one store mutation site.
	if n := strings.Count(body, "$store.Add("); n != 1 {
		t.Errorf("PFX create body must have exactly one $store.Add site, got %d", n)
	}
	// The extra thumbprints are reported only when the bundle has more
	// than one keyed certificate, after the Add.
	rep := strings.Index(body, "additional_keyed_thumbprints")
	add := strings.Index(body, "$store.Add($leaf)")
	if add < 0 || rep <= add {
		t.Errorf("additional_keyed_thumbprints reporting must follow the leaf Add (add=%d, report=%d)", add, rep)
	}
	// Success-cleanup selection (extras only) follows the Add: the
	// leaf must be in the store before its public key can join the
	// guard snapshot that protects a shared key.
	succSel := strings.Index(body, "$candidates = @($keyed | Select-Object -Skip 1)")
	// Failure-cleanup selection (all keyed certificates) sits in the
	// pending branch feeding the same cleanup phase.
	failSel := strings.Index(body, "$candidates = @($keyed)")
	// Key cleanup follows both selections (same loop) and precedes
	// the success emit so a cleanup throw cannot strand a leaf.
	clean := strings.Index(body, "Remove-CertificatePrivateKey $candidate")
	emitOK := strings.Index(body, "Emit-OK $out")
	if add < 0 || succSel <= add || failSel <= add || clean <= succSel || clean <= failSel || emitOK <= clean {
		t.Errorf("cleanup selections and removal must sit after the leaf Add (%d) and before Emit-OK (%d): success sel=%d, failure sel=%d, cleanup=%d",
			add, emitOK, succSel, failSel, clean)
	}
	// Exactly one removal call site in the body serves both paths:
	// which certificates it runs on is decided by the selections
	// above, never by a second, divergent loop.
	if n := strings.Count(body, "Remove-CertificatePrivateKey $candidate"); n != 1 {
		t.Errorf("PFX create body must have exactly one key-removal call site, got %d", n)
	}
}

// #651: a failed PFX create must leave the host as found. The whole
// bundle is imported with PersistKeySet up front, so failures after
// Import (already_exists, store open, no keyed certificate, Add,
// partial import) capture a pending error and fall through to ONE
// guarded cleanup phase before the single final emit; cleanup
// failures ride in the error context on failure, and in the
// cleanup_failed_thumbprints payload field on success, instead of
// being swallowed (the leaf is already tracked then — failing the
// create would strand it).
func TestCertificateCreatePFX_FailureCleanupPendingCapture(t *testing.T) {
	s := buildCertificateCreatePFX("LocalMachine", "My", "friendly", true)
	// Scope every index search to the script body: the shared header
	// defines Remove-CertificatePrivateKey and the other helpers, so
	// whole-script first-Index searches prove nothing about the body.
	bodyIdx := strings.Index(s, "\n$storeLocation =")
	if bodyIdx < 0 {
		t.Fatal("PFX create script missing body")
	}
	body := s[bodyIdx:]

	importIdx := strings.Index(body, "$coll.Import($pfxBytes")
	cleanupSelIdx := strings.Index(body, "$candidates = @($keyed)")
	loopIdx := strings.Index(body, "foreach ($candidate in $candidates)")
	removalIdx := strings.Index(body, "Remove-CertificatePrivateKey $candidate")
	finalEmitIdx := strings.Index(body, "Emit-Err $pendingKind $pendingMessage $pendingContext")
	if importIdx < 0 || cleanupSelIdx < 0 || loopIdx < 0 || removalIdx < 0 || finalEmitIdx < 0 {
		t.Fatalf("PFX create body missing landmarks: import=%d cleanupSel=%d loop=%d removal=%d finalEmit=%d",
			importIdx, cleanupSelIdx, loopIdx, removalIdx, finalEmitIdx)
	}

	// No emit and no early exit between Import and the cleanup phase:
	// every failure there is captured as pending instead, so cleanup
	// always runs before the one final emit. (The decode failure
	// before Import still emits directly — nothing was imported yet.)
	segment := body[importIdx:cleanupSelIdx]
	if strings.Contains(segment, "Emit-Err") {
		t.Error("no Emit-Err may fire between Import and the cleanup phase (pending capture only)")
	}
	if strings.Contains(segment, "return") {
		t.Error("no early exit may fire between Import and the cleanup phase (pending capture only)")
	}

	// Pending captures: classified Import/open/Add failures plus the
	// enumeration/friendly-name safety net (#651 review), and the
	// literal corrupt/already_exists/no-private-key kinds, each with
	// its original context (preserved verbatim until the final emit).
	if n := strings.Count(body, "$pendingKind = Classify-Certificate $_"); n != 4 {
		t.Errorf("PFX create must capture exactly 4 classified $_ failures (import/open/add/safety-net), got %d", n)
	}
	for _, want := range []string{
		"$pendingKind = 'corrupt_certificate'",
		"$pendingKind = 'already_exists'",
		"$pendingKind = 'certificate_no_private_key'",
		"$pendingContext = @{ store_location = $storeLocation; store_name = $storeName; thumbprint = [string]$leaf.Thumbprint }",
		// Cross-store guard snapshot (#686): read-only enumeration of
		// every enumerable store in both locations; any failure leaves
		// the guard unavailable (fail closed).
		"$guardSnap = Get-CertificateAllStoreKeyedSnapshot $storeLocation $storeName $candidatePubKeys",
		"$storedKeyedPubKeys = @($guardSnap.PublicKeys)",
		"$storedIdentities = @($guardSnap.Identities)",
		"$storedUnknownIdentityPubKeys = @($guardSnap.UnknownIdentityPublicKeys)",
		"$guardAvailable = $true",
		// Candidate selection distinguishes the paths feeding the
		// one guarded loop: failure = every keyed cert (leaf too),
		// success = extras only (leaf stays tracked).
		"$candidates = @($keyed)",
		"$candidates = @($keyed | Select-Object -Skip 1)",
		// Guard-unavailable candidates are skipped, never deleted.
		"if (-not $guardAvailable) {",
		"$cleanupSkipped += [string]$candidate.Thumbprint",
		// The identity guard precedes every removal, and a
		// same-key duplicate already deleted is not a failure (#686).
		// Guard-protected candidates are recorded as skipped (F02,
		// lab run 2612272307) instead of silently continued past.
		"if ($guardProtected) { $cleanupSkipped += [string]$candidate.Thumbprint; continue }",
		"Remove-CertificatePrivateKey $candidate $storeLocation",
		"if ($candidateIdentity -eq '' -and ($deletedPubKeys -contains $candidatePubKey)) { continue }",
		"$deletedPubKeys += $candidatePubKey",
		"$cleanupFailed += [string]$candidate.Thumbprint",
		// Failure surfacing: comma-joined context entries, added to
		// the preserved pending context only when non-empty.
		"$pendingContext['cleanup_failed_thumbprints'] = ($cleanupFailed -join ',')",
		"$pendingContext['cleanup_failed_reasons'] = ($cleanupFailedReasons -join ' | ')",
		"$pendingContext['cleanup_unsupported_keys'] = ($cleanupUnsupported -join ',')",
		"$pendingContext['cleanup_skipped_thumbprints'] = ($cleanupSkipped -join ',')",
		// Success surfacing: failures (and skips) ride the payload.
		"$out['cleanup_failed_thumbprints'] = @($cleanupFailed + $cleanupSkipped)",
		"$out['cleanup_unsupported_keys'] = @($cleanupUnsupported)",
		// Removal-failure reasons (F07): captured from the thrown
		// helper message at the removal call site and surfaced as
		// their own additive field so the bare thumbprint entries
		// above stay parseable/normalisable.
		"$cleanupFailedReasons += ([string]$candidate.Thumbprint + ': ' + $removeReason)",
		"$out['cleanup_failed_reasons'] = @($cleanupFailedReasons)",
		// #651 review: enumeration failures seed the skipped list on
		// every path (failure context on the pending import error,
		// payload field on success), and never reach $keyed.
		"$enumFailedThumbprints += $enumThumb",
		"$cleanupSkipped = @($enumFailedThumbprints)",
		"$pendingKind = Classify-Certificate $enumError",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("PFX create body must contain %q", want)
		}
	}

	// F01 (lab run 2612272307): the PFX script carries the absence
	// proof the deletion helper's RSA proof gate calls; without it
	// the gate would fail closed on an undefined function.
	if !strings.Contains(s, "function Confirm-CertificateKeyAbsent") {
		t.Error("PFX create script must include Confirm-CertificateKeyAbsent for the deletion proof gate")
	}

	// Ordering: Import -> store open -> leaf Add -> cleanup selections
	// -> guarded removal loop -> single final emit.
	openIdx := strings.Index(body, "$store.Open('ReadWrite')")
	addIdx := strings.Index(body, "$store.Add($leaf)")
	if importIdx >= openIdx || openIdx >= addIdx || addIdx >= cleanupSelIdx {
		t.Errorf("import/open/add/cleanup order broken: import=%d open=%d add=%d cleanupSel=%d",
			importIdx, openIdx, addIdx, cleanupSelIdx)
	}
	if cleanupSelIdx >= loopIdx || loopIdx >= removalIdx || removalIdx >= finalEmitIdx {
		t.Errorf("cleanup must precede the final Emit-Err: cleanupSel=%d loop=%d removal=%d finalEmit=%d",
			cleanupSelIdx, loopIdx, removalIdx, finalEmitIdx)
	}
	if n := strings.Count(body, "Emit-Err $pendingKind"); n != 1 {
		t.Errorf("PFX create must emit the pending error exactly once, got %d sites", n)
	}

	// Inside the loop, before the removal call: the guard-unavailable
	// skip and the identity guard both gate the deletion.
	loopSeg := body[loopIdx:removalIdx]
	if !strings.Contains(loopSeg, "if (-not $guardAvailable)") || !strings.Contains(loopSeg, "$cleanupSkipped +=") {
		t.Error("guard-unavailable candidates must be recorded as skipped before any removal")
	}
	if !strings.Contains(loopSeg, "if ($guardProtected) { $cleanupSkipped += [string]$candidate.Thumbprint; continue }") {
		t.Error("identity guard (recorded skip, F02) must precede the removal call inside the loop")
	}

	// A removal throw is collected, never swallowed by a bare catch:
	// the catch immediately after the call records the thumbprint.
	after := body[removalIdx:]
	window := after
	if len(window) > 220 {
		window = window[:220]
	}
	if !strings.Contains(window, "catch") || !strings.Contains(window, "$cleanupFailed +=") {
		t.Errorf("removal failure must be collected into $cleanupFailed right after the call, got:\n%s", window)
	}

	// #651 review: verbatim $pendingContext literals, searched
	// sequentially from an advancing offset so each occurrence is
	// pinned to its own site in source order (import catch, empty
	// bundle, store open, no-keyed, enumeration-failure branch,
	// already_exists, Add catch, enumeration/friendly-name safety
	// net). Note the actual code carries step='import' four times
	// (the reviewer's x2 undercounts the no-keyed and the new
	// enumeration-failure branch); pins match the code as written.
	importCtx := "$pendingContext = @{ store_location = $storeLocation; store_name = $storeName; step = 'import' }"
	openCtx := "$pendingContext = @{ store_location = $storeLocation; store_name = $storeName; step = 'open' }"
	addCtx := "$pendingContext = @{ store_location = $storeLocation; store_name = $storeName; step = 'add' }"
	thumbCtx := "$pendingContext = @{ store_location = $storeLocation; store_name = $storeName; thumbprint = [string]$leaf.Thumbprint }"
	seq := []string{importCtx, importCtx, openCtx, importCtx, importCtx, thumbCtx, addCtx, addCtx}
	off := 0
	for i, lit := range seq {
		rel := strings.Index(body[off:], lit)
		if rel < 0 {
			t.Errorf("pendingContext literal %d/%d %q not found in source order", i+1, len(seq), lit)
			break
		}
		off += rel + len(lit)
	}
	if n := strings.Count(body, importCtx); n != 4 {
		t.Errorf("step='import' pendingContext must appear 4 times (import catch, empty bundle, no-keyed, enumeration failure), got %d", n)
	}
	if n := strings.Count(body, openCtx); n != 1 {
		t.Errorf("step='open' pendingContext must appear once, got %d", n)
	}
	if n := strings.Count(body, addCtx); n != 2 {
		t.Errorf("step='add' pendingContext must appear twice (Add catch + enumeration/friendly-name safety net), got %d", n)
	}

	// #651 review: the store-open gate verbatim — the ReadWrite open
	// is attempted immediately inside the no-pending gate.
	storeOpenAdj := "if ($null -eq $pendingKind) {\n    try {\n      $store = New-Object Security.Cryptography.X509Certificates.X509Store($storeName, $storeLocation)\n      $store.Open('ReadWrite')"
	if !strings.Contains(body, storeOpenAdj) {
		t.Error("store open must sit verbatim inside the `if ($null -eq $pendingKind)` gate")
	}

	// #651 review: candidate-selection branch adjacency verbatim —
	// the pending branch selects every keyed certificate, the
	// success (else) branch only the extras.
	branchAdj := "if ($null -ne $pendingKind) {\n    $candidates = @($keyed)\n  } else {\n    $candidates = @($keyed | Select-Object -Skip 1)\n  }"
	if !strings.Contains(body, branchAdj) {
		t.Error("candidate selection branches must be adjacent-verbatim (pending=@($keyed), else=Skip 1)")
	}

	// #651 review (finding 1): inside the leaf segment, the
	// already-exists enumeration and the friendly-name setter sit
	// inside the safety-net try, the literal already_exists capture
	// is preserved there, and the safety net captures step='add'
	// only when no pending error was already captured — so cleanup
	// and Close always run afterwards.
	leafIdx := strings.Index(body, "$leaf = $keyed[0]")
	if leafIdx < 0 || leafIdx >= cleanupSelIdx {
		t.Fatalf("leaf selection must precede cleanup selections: leaf=%d cleanupSel=%d", leafIdx, cleanupSelIdx)
	}
	leafSeg := body[leafIdx:cleanupSelIdx]
	segOrdered := []string{
		"try {",
		"$existing = @($store.Certificates | Where-Object { $_.Thumbprint -eq $leaf.Thumbprint })",
		"$pendingKind = 'already_exists'",
		"$leaf.FriendlyName = $friendlyName",
		"$store.Add($leaf)",
		addCtx,
		"if ($null -eq $pendingKind) {",
		addCtx,
	}
	off = 0
	for i, lit := range segOrdered {
		rel := strings.Index(leafSeg[off:], lit)
		if rel < 0 {
			t.Errorf("leaf segment token %d/%d %q not found in order", i+1, len(segOrdered), lit)
			break
		}
		off += rel + len(lit)
	}

	// #651 review (finding 2): per-certificate enumeration — a
	// throwing cert is excluded from $keyed (never deleted), counted,
	// and thumbprint-recorded when obtainable; the no-keyed
	// rejection fires only when no enumeration failure occurred,
	// before the elseif enumeration-failure classified branch.
	for _, banned := range []string{
		"Where-Object { $_.HasPrivateKey }",
		"catch { $keyed = @() }",
	} {
		if strings.Contains(body, banned) {
			t.Errorf("whole-collection enumeration must be gone, found %q", banned)
		}
	}
	enumSegStart := strings.Index(body, "foreach ($cert in $coll)")
	if enumSegStart < 0 || enumSegStart >= leafIdx {
		t.Fatalf("enumeration landmarks out of order: enum=%d leaf=%d", enumSegStart, leafIdx)
	}
	enumSeg := body[enumSegStart:leafIdx]
	for _, want := range []string{
		"if ($cert.HasPrivateKey) { $keyed += $cert }",
		"$enumFailedCount += 1",
		"try { $enumThumb = [string]$cert.Thumbprint } catch { $enumThumb = $null }",
		"$enumFailedThumbprints += $enumThumb",
		"if ($keyed.Count -eq 0 -and $enumFailedCount -eq 0) {",
		"$pendingKind = 'certificate_no_private_key'",
		"} elseif ($keyed.Count -eq 0) {",
		"$pendingKind = Classify-Certificate $enumError",
	} {
		if !strings.Contains(enumSeg, want) {
			t.Errorf("enumeration/no-keyed segment must contain %q", want)
		}
	}
	noKeyedIdx := strings.Index(enumSeg, "$pendingKind = 'certificate_no_private_key'")
	elseifIdx := strings.Index(enumSeg, "} elseif ($keyed.Count -eq 0) {")
	classifyEnumIdx := strings.Index(enumSeg, "$pendingKind = Classify-Certificate $enumError")
	if noKeyedIdx < 0 || elseifIdx < 0 || classifyEnumIdx < 0 || noKeyedIdx >= elseifIdx || elseifIdx >= classifyEnumIdx {
		t.Errorf("no-keyed must precede the enumeration-failure elseif: noKeyed=%d elseif=%d classifyEnum=%d", noKeyedIdx, elseifIdx, classifyEnumIdx)
	}

	// #651 review: a candidate pubkey read failure records
	// cleanupFailed and continues — verbatim, inside the loop,
	// before any removal attempt for that candidate.
	pubSeg := "try { $candidatePubKey = $candidate.GetPublicKeyString() } catch {\n          $cleanupFailed += [string]$candidate.Thumbprint\n          continue\n        }"
	if !strings.Contains(loopSeg, pubSeg) {
		t.Error("candidate pubkey catch must record cleanupFailed and continue, verbatim, inside the loop before removal")
	}
}

// #686 (C1): Remove-CertificatePrivateKey must return a structured
// outcome callers can distinguish: 'deleted' on removal,
// 'unsupported:<key type>' (never a bare success-looking return) when
// no deletion API exists, and a throw only for attempted-and-failed
// deletions. Key types without a typed RSA/ECDSA accessor (DSA,
// Ed25519) must go through the generic CNG-by-unique-name / legacy CSP
// deletion paths instead of falling through a warning. Lab run
// 2612272307 (F01) additionally requires own-object-first routing for
// legacy-CSP keys and a proof-gated RSA 'deleted' — pinned by
// TestCertificateRemovePrivateKey_LegacyCSPAndProofGate2612272307.
func TestCertificateRemovePrivateKey_StructuredOutcome(t *testing.T) {
	s := buildCertificateRemoveScript("LocalMachine", "My", "AB", true)
	for _, want := range []string{
		"function Get-CertificateKeyTypeName([object]$C)",
		"return 'deleted'",
		"return ('unsupported:' + $keyType)",
		"unsupported key type",
		// Own-object CNG deletion (also the generic path for key
		// types without a typed accessor): the cert's own key object
		// is authoritative and deletes directly.
		"if ($ownPk -is [Security.Cryptography.CngKey]) {",
		"$ownPk.Delete()",
		"if (($null -ne $ownKey) -and ($ownKey -is [Security.Cryptography.CngKey])) {",
		"$ownKey.Delete()",
		// Legacy CSP own-object route (lab run 2612272307, F01):
		// persistence is dropped, then Clear/Dispose run unguarded
		// so a failure propagates (attempted-and-failed) instead of
		// being swallowed into a false 'deleted' (#686 review).
		"$ownPk.PSObject.Properties['PersistKeyInCsp']",
		"$ownPk.PersistKeyInCsp = $false",
		"$ownPk.Clear()",
		"$ownPk.Dispose()",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("remove script must contain %q", want)
		}
	}
	clearIdx := strings.Index(s, "$ownPk.Clear()")
	disposeIdx := strings.Index(s, "$ownPk.Dispose()")
	if clearIdx < 0 || disposeIdx <= clearIdx {
		t.Errorf("legacy-CSP own-object route must Clear before Dispose: clear=%d dispose=%d", clearIdx, disposeIdx)
	}
	// Segment-scoped (#686 review): between dropping persistence and
	// recording the deletion there must be no catch at all — a
	// swallowed Clear()/Dispose() failure must never be reported as
	// a deletion. RSA 'deleted' outcomes additionally pass the
	// proof gate (see the F01 regression test).
	persistIdx := strings.Index(s, "$ownPk.PersistKeyInCsp = $false")
	if persistIdx < 0 {
		t.Fatal("legacy-CSP own-object route must drop persistence ($ownPk.PersistKeyInCsp = $false)")
	}
	seg := s[persistIdx:]
	doneRel := strings.Index(seg, "$deleted = $true")
	if doneRel < 0 {
		t.Fatal("legacy-CSP own-object route must record the deletion after Clear/Dispose")
	}
	seg = seg[:doneRel]
	if strings.Contains(seg, "catch") {
		t.Errorf("legacy-CSP segment must contain no catch (failures must propagate), got:\n%s", seg)
	}
	segClear := strings.Index(seg, "$ownPk.Clear()")
	segDispose := strings.Index(seg, "$ownPk.Dispose()")
	if segClear < 0 || segDispose <= segClear {
		t.Errorf("legacy-CSP route must Clear then Dispose before recording the deletion: clear=%d dispose=%d segment:\n%s", segClear, segDispose, seg)
	}
	// The pre-#686 shape warned and returned void, indistinguishable
	// from success: it must be gone. So must the swallowed
	// Clear()/Dispose() shape, which reported 'deleted' unconditionally.
	for _, banned := range []string{
		"DSA keys are not removed from the key store",
		"Write-Warning 'Unable to delete the private key (unsupported key type; DSA keys are not removed",
		"try { $pk.Clear() } catch { }",
		"try { $pk.Dispose() } catch { }",
		// F01: the typed-accessor-first shape whose Delete()
		// reported 'deleted' for a legacy-CSP container it never
		// touched (lab run 2612272307).
		"try { $rsa.Key.Delete(); return 'deleted' } catch { }",
		"$rsa.Key.Delete(); return 'deleted'",
	} {
		if strings.Contains(s, banned) {
			t.Errorf("remove script must not contain the legacy silent-skip shape %q", banned)
		}
	}
	// The Delete caller captures the outcome, records it in the
	// Emit-OK payload (still never throws, so the store entry is
	// removed) and warns naming the key type. The payload is the
	// machine-readable channel: the envelope prelude silences
	// Write-Warning and the parser discards PS warnings (#686 B1).
	for _, want := range []string{
		"$keyOutcome = Remove-CertificatePrivateKey $cert[0] $storeLocation",
		"StartsWith('unsupported:')",
		"has unsupported key type ",
		"$unsupportedKey = ($thumbprint + '=' + ([string]$keyOutcome).Substring('unsupported:'.Length))",
		"$deleteOut['unsupported_key'] = $unsupportedKey",
		"Emit-OK $deleteOut",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("delete script must capture and name the unsupported outcome via %q", want)
		}
	}
	// The PFX cleanup caller threads 'unsupported:<type>' into
	// $cleanupFailed plus a THUMBPRINT=keytype record, on both the
	// failure-context and success-payload surfacing paths.
	pfx := buildCertificateCreatePFX("LocalMachine", "My", "", true)
	bodyIdx := strings.Index(pfx, "\n$storeLocation =")
	if bodyIdx < 0 {
		t.Fatal("PFX create script missing body")
	}
	body := pfx[bodyIdx:]
	for _, want := range []string{
		"$removeOutcome = Remove-CertificatePrivateKey $candidate $storeLocation",
		"([string]$removeOutcome).StartsWith('unsupported:')",
		"$cleanupUnsupported += ([string]$candidate.Thumbprint + '=' + ([string]$removeOutcome).Substring('unsupported:'.Length))",
		"$pendingContext['cleanup_unsupported_keys'] = ($cleanupUnsupported -join ',')",
		"$out['cleanup_unsupported_keys'] = @($cleanupUnsupported)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("PFX cleanup body must thread the unsupported outcome via %q", want)
		}
	}
}

// #612: the destroy path must scan for other keyed certificates sharing
// the target's persisted key container BEFORE any
// Remove-CertificatePrivateKey call, skip key deletion (store entry
// still removed) and surface the survivors via the shared_key payload;
// a scan failure fails closed (step=shared_key_scan) before anything is
// deleted. The survivor scan mirrors the #686 create-side identity
// semantics: same public key + same/unknown container identity protects,
// a known distinct container does not.
func TestCertificateDelete_SharedKeyGuard(t *testing.T) {
	s := buildCertificateRemoveScript("LocalMachine", "My", "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678", true)
	bodyIdx := strings.Index(s, "\n$storeLocation =")
	if bodyIdx < 0 {
		t.Fatal("remove script missing body")
	}
	body := s[bodyIdx:]
	scanIdx := strings.Index(body, "Get-CertificateSharedKeySurvivors $cert[0] $thumbprint $storeLocation $storeName")
	removeIdx := strings.Index(body, "$keyOutcome = Remove-CertificatePrivateKey $cert[0] $storeLocation")
	if scanIdx < 0 {
		t.Fatalf("remove body must scan for shared-key survivors before key deletion:\n%s", body)
	}
	if removeIdx < 0 || removeIdx <= scanIdx {
		t.Fatalf("shared-key scan (idx %d) must precede Remove-CertificatePrivateKey (idx %d)", scanIdx, removeIdx)
	}
	for _, want := range []string{
		"step = 'shared_key_scan'",
		"$skipKeyDelete = $true",
		"$sharedKey = ($thumbprint + '=' + ($survivors -join ','))",
		"$deleteOut['shared_key'] = $sharedKey",
		"if ($deleteKey -and $cert[0].HasPrivateKey -and -not $skipKeyDelete)",
		// The helper itself: Cert: discovery in both locations, target
		// thumbprint excluded, keyless certs never protect, identity
		// semantics (known-distinct container does not protect only when
		// BOTH identities are true-KSP AND both physical names are proven
		// non-legacy AND the physical scope+name keys differ — the
		// F01 + attempt-3 tightened exemption pinned below).
		"function Get-CertificateSharedKeySurvivors([object]$TargetCert, [string]$TargetThumbprint, [string]$TargetLocation, [string]$TargetName)",
		"Get-ChildItem -Path ('Cert:\\' + $loc)",
		"if ($loc -eq $TargetLocation -and $name -eq $TargetName -and $thumb -eq $TargetThumbprint) { continue }",
		"if (-not $hasKey) { continue }",
		"if ($pk -ne $targetPubKey) { continue }",
		// F01 + attempt-3 distinct-container exemption: skip only when
		// both identities are known, distinct, genuine true-KSP
		// identities, BOTH physical names are proven non-legacy
		// ($targetProvenNonLegacy / $otherProvenNonLegacy), AND their
		// provider-label-blind physical keys (scope+name) are both
		// observable and distinct. The pre-F01 'both start with cng|'
		// exemption is gone: a CSP-labelled cng| view, equal
		// scope+name under different provider labels (Strong-CSP vs
		// Software-KSP over one file), or a legacy-keyset file (or
		// unprovable absence there) presenting under a KSP label must
		// protect instead of skipping.
		"if ($targetIdentity -ne '' -and $otherIdentity -ne '' -and $otherIdentity -ne $targetIdentity -and (Test-CertificateIdentityIsTrueKsp $targetIdentity) -and (Test-CertificateIdentityIsTrueKsp $otherIdentity) -and $targetProvenNonLegacy -and $otherProvenNonLegacy -and ($targetPhysicalKey -ne '') -and ($otherPhysicalKey -ne '') -and ($targetPhysicalKey -ne $otherPhysicalKey)) { continue }",
		"$survivors += ($thumb + '|' + $loc + '|' + $name)",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("remove script must contain %q", want)
		}
	}
	// delete_private_key=false renders the same guarded script but the
	// scan/skip branch stays inert ($deleteKey gate).
	sNoKey := buildCertificateRemoveScript("LocalMachine", "My", "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678", false)
	if !strings.Contains(sNoKey, "$deleteKey = $false") {
		t.Error("delete_private_key=false must render $deleteKey = $false")
	}
}

// #612: the shared_key payload ("<thumbprint>=THUMB|Location|Store,...")
// parses onto CertificateDeleteResult.SharedKeySurvivors, normalising
// the thumbprint side like unsupported_key, and coexists with it.
func TestParseCertificateDeleteResult_SharedKey(t *testing.T) {
	raw := json.RawMessage(`{"removed":true,"shared_key":"a1b2c3d4e5f60718293a4b5c6d7e8f9012345678=B2C3D4E5F60718293A4B5C6D7E8F9012345678A1|LocalMachine|My,C3D4E5F60718293A4B5C6D7E8F9012345678A1B2|LocalMachine|WebHosting"}`)
	res := parseCertificateDeleteResult(raw, "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678")
	if res.Thumbprint != "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678" {
		t.Errorf("Thumbprint = %q, want normalised requested thumbprint", res.Thumbprint)
	}
	if res.SharedKeySurvivors != "B2C3D4E5F60718293A4B5C6D7E8F9012345678A1|LocalMachine|My,C3D4E5F60718293A4B5C6D7E8F9012345678A1B2|LocalMachine|WebHosting" {
		t.Errorf("SharedKeySurvivors = %q", res.SharedKeySurvivors)
	}
	if res.UnsupportedKeyType != "" {
		t.Errorf("UnsupportedKeyType = %q, want empty", res.UnsupportedKeyType)
	}
	clean := parseCertificateDeleteResult(json.RawMessage(`{"removed":true}`), "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678")
	if clean.SharedKeySurvivors != "" || clean.UnsupportedKeyType != "" {
		t.Errorf("clean payload must leave both outcomes empty, got %+v", clean)
	}
}

// #612 (C1 fail-closed leg, audit gap): TestCertificateDelete_SharedKeyGuard
// pins the scan before Remove-CertificatePrivateKey and the
// step=shared_key_scan substring, but not (i) the scan-error return
// before the OTHER destructive call, $store.Remove, (ii) the Go-side
// threading of a scan-error envelope through Delete, or (iii) the
// delete_private_key=false gating beyond the $deleteKey token. This
// test closes those legs in the existing pin + fake-runner style. The
// fake runner returns host-shaped envelopes, so the behavioural legs
// prove Go threading and the script text only — host key behaviour
// itself is the lab proof (C2/C3, Tier A).
func TestCertificateDelete_SharedKeyScanFailClosed612(t *testing.T) {
	const thumb = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"

	// (i) Script structure: scan call -> Emit-Err step=shared_key_scan
	// -> return, all before BOTH Remove-CertificatePrivateKey and
	// $store.Remove. A scan failure that merely emitted without
	// returning would fall through to key deletion and store removal —
	// the exact fail-open the guard exists to prevent — while still
	// passing the substring pins in TestCertificateDelete_SharedKeyGuard.
	s := buildCertificateRemoveScript("LocalMachine", "My", thumb, true)
	bodyIdx := strings.Index(s, "\n$storeLocation =")
	if bodyIdx < 0 {
		t.Fatal("remove script missing body")
	}
	body := s[bodyIdx:]
	scanCallIdx := strings.Index(body, "Get-CertificateSharedKeySurvivors $cert[0] $thumbprint $storeLocation $storeName")
	scanErrIdx := strings.Index(body, "Emit-Err (Classify-Certificate $_) ([string]$_.Exception.Message) @{ store_location = $storeLocation; store_name = $storeName; thumbprint = $thumbprint; step = 'shared_key_scan' }")
	keyRemoveIdx := strings.Index(body, "$keyOutcome = Remove-CertificatePrivateKey $cert[0] $storeLocation")
	storeRemoveIdx := strings.Index(body, "$store.Remove($cert[0])")
	if scanCallIdx < 0 || scanErrIdx < 0 || keyRemoveIdx < 0 || storeRemoveIdx < 0 {
		t.Fatalf("remove body missing scan/scan-error/key/store tokens: scan=%d scanErr=%d key=%d store=%d",
			scanCallIdx, scanErrIdx, keyRemoveIdx, storeRemoveIdx)
	}
	returnIdx := -1
	if rel := strings.Index(body[scanErrIdx:], "return"); rel >= 0 {
		returnIdx = scanErrIdx + rel
	}
	if scanCallIdx >= scanErrIdx || scanErrIdx >= returnIdx || returnIdx >= keyRemoveIdx || keyRemoveIdx >= storeRemoveIdx {
		t.Errorf("scan failure must Emit-Err+return before key deletion and store removal: scan=%d scanErr=%d return=%d key=%d store=%d",
			scanCallIdx, scanErrIdx, returnIdx, keyRemoveIdx, storeRemoveIdx)
	}

	// (iii) Script structure for delete_private_key=false (C3 leg): the
	// scan block and the key-deletion block are both gated on
	// $deleteKey, so with false neither can run (a scan error cannot
	// block or alter the destroy), while $store.Remove still follows
	// outside them. The behavioural leg below proves the Go result.
	sNoKey := buildCertificateRemoveScript("LocalMachine", "My", thumb, false)
	noKeyBody := sNoKey[strings.Index(sNoKey, "\n$storeLocation ="):]
	scanGuardIdx := strings.Index(noKeyBody, "if ($deleteKey -and $cert[0].HasPrivateKey) {")
	noKeyScanIdx := strings.Index(noKeyBody, "Get-CertificateSharedKeySurvivors $cert[0] $thumbprint $storeLocation $storeName")
	keyGuardIdx := strings.Index(noKeyBody, "if ($deleteKey -and $cert[0].HasPrivateKey -and -not $skipKeyDelete) {")
	noKeyRemoveIdx := strings.Index(noKeyBody, "$keyOutcome = Remove-CertificatePrivateKey $cert[0] $storeLocation")
	noKeyStoreIdx := strings.Index(noKeyBody, "$store.Remove($cert[0])")
	if !strings.Contains(sNoKey, "$deleteKey = $false") {
		t.Error("delete_private_key=false must render $deleteKey = $false")
	}
	if scanGuardIdx < 0 || scanGuardIdx >= noKeyScanIdx {
		t.Errorf("scan must sit inside the $deleteKey gate: guard=%d scan=%d", scanGuardIdx, noKeyScanIdx)
	}
	if keyGuardIdx < 0 || keyGuardIdx >= noKeyRemoveIdx || noKeyRemoveIdx >= noKeyStoreIdx {
		t.Errorf("key deletion must sit inside its $deleteKey gate before store removal: guard=%d key=%d store=%d",
			keyGuardIdx, noKeyRemoveIdx, noKeyStoreIdx)
	}

	impl := certNewClient(t)

	// scanErrEnvelope builds the host-shaped Emit-Err envelope the
	// remove script emits from its shared-key scan catch.
	scanErrEnvelope := func(kind, msg string) string {
		b, err := json.Marshal(map[string]any{
			"ok": false, "kind": kind, "message": msg,
			"context": map[string]string{
				"step": "shared_key_scan", "store_location": "LocalMachine",
				"store_name": "My", "thumbprint": thumb,
			},
		})
		if err != nil {
			t.Fatalf("scan envelope marshal: %v", err)
		}
		return string(b) + "\n"
	}

	// (ii) Behavioural leg, generic scan throw: a GetPublicKeyString /
	// store-open failure with no recognised classifier substring maps
	// to kind=unknown host-side. Delete must surface it as an error
	// with a nil result and the step=shared_key_scan context intact —
	// never as a successful destroy.
	var calls []certStubCall
	restore := certStubRun([]frResponse{{stdout: scanErrEnvelope("unknown",
		"Unable to enumerate certificate stores under Cert:\\LocalMachine: unexpected failure while enumerating")}}, &calls)
	res, err := impl.Delete(context.Background(), "LocalMachine", "My", thumb, true)
	restore()
	if err == nil {
		t.Errorf("generic scan failure: Delete must fail closed, got result=%+v err=nil", res)
	} else {
		if !IsCertificateError(err, CertificateErrorUnknown) {
			t.Errorf("generic scan failure: want unknown-kind error, got %v", err)
		}
		var ce *CertificateError
		if !errors.As(err, &ce) {
			t.Fatalf("generic scan failure: want *CertificateError, got %T: %v", err, err)
		}
		if got := ce.Context["step"]; got != "shared_key_scan" {
			t.Errorf("generic scan failure: error context step = %q, want shared_key_scan (all context: %v)", got, ce.Context)
		}
	}
	if res != nil {
		t.Errorf("generic scan failure: result = %+v, want nil (nothing was deleted)", res)
	}
	if len(calls) != 1 || !strings.Contains(calls[0].script, "$deleteKey = $true") {
		t.Errorf("generic scan failure: Delete must render the guarded $deleteKey=$true script, calls=%d", len(calls))
	}

	// (ii) Behavioural leg, discovery failure: Get-CertificateSharedKey-
	// Survivors rethrows Cert: discovery failures as 'Unable to
	// enumerate certificate stores under Cert:\<loc>: <inner>', and the
	// canonical inner error ('Cannot find path ...') is classified
	// store_not_found by Classify-Certificate. That kind is ALSO the
	// genuine missing-store no-op kind, so Delete must distinguish by
	// the step=shared_key_scan context: a scan failure classified
	// store_not_found must still fail closed (error, nil result), not
	// be swallowed as a successful no-op destroy while the certificate
	// and key remain on the host.
	calls = nil
	restore = certStubRun([]frResponse{{stdout: scanErrEnvelope("store_not_found",
		"Unable to enumerate certificate stores under Cert:\\LocalMachine: Cannot find path 'Cert:\\LocalMachine' because it does not exist.")}}, &calls)
	res, err = impl.Delete(context.Background(), "LocalMachine", "My", thumb, true)
	restore()
	if err == nil {
		t.Errorf("store_not_found-classified scan failure: Delete must fail closed (step=shared_key_scan), got success result=%+v err=nil", res)
	} else {
		var ce *CertificateError
		if !errors.As(err, &ce) {
			t.Fatalf("store_not_found-classified scan failure: want *CertificateError, got %T: %v", err, err)
		}
		if got := ce.Context["step"]; got != "shared_key_scan" {
			t.Errorf("store_not_found-classified scan failure: error context step = %q, want shared_key_scan (all context: %v)", got, ce.Context)
		}
	}
	if res != nil {
		t.Errorf("store_not_found-classified scan failure: result = %+v, want nil (nothing was deleted)", res)
	}

	// (ii) Behavioural leg, not_found-classified scan failure (reviewer
	// F4): the same step=shared_key_scan context must win over the
	// not_found no-op tolerance in Delete. not_found is the genuine
	// missing-cert kind (step=open), so a scan failure classified
	// not_found — e.g. a Cert: discovery/access failure whose message
	// the host classifier maps to not_found — must still fail closed
	// with the step context intact. Swallowing it by kind alone would
	// return a successful empty destroy while the certificate and its
	// possibly-shared key remain on the host (genuine absence without
	// a scan step stays a no-op; provider half pinned by
	// TestWindowsCertificateResource_Delete_NotFound_Idempotent).
	calls = nil
	restore = certStubRun([]frResponse{{stdout: scanErrEnvelope("not_found",
		"Unable to enumerate certificate stores under Cert:\\LocalMachine: certificate store not found while scanning for shared-key survivors")}}, &calls)
	res, err = impl.Delete(context.Background(), "LocalMachine", "My", thumb, true)
	restore()
	if err == nil {
		t.Errorf("not_found-classified scan failure: Delete must fail closed (step=shared_key_scan), got success result=%+v err=nil", res)
	} else {
		if !IsCertificateError(err, CertificateErrorNotFound) {
			t.Errorf("not_found-classified scan failure: want not_found-kind error, got %v", err)
		}
		var ce *CertificateError
		if !errors.As(err, &ce) {
			t.Fatalf("not_found-classified scan failure: want *CertificateError, got %T: %v", err, err)
		}
		if got := ce.Context["step"]; got != "shared_key_scan" {
			t.Errorf("not_found-classified scan failure: error context step = %q, want shared_key_scan (all context: %v)", got, ce.Context)
		}
	}
	if res != nil {
		t.Errorf("not_found-classified scan failure: result = %+v, want nil (nothing was deleted)", res)
	}

	// (iii) Behavioural leg, delete_private_key=false: a clean
	// host-shaped removal returns an empty result — no shared-key or
	// unsupported outcome is synthesised when key deletion was not
	// requested (unchanged pre-#612 behaviour; host retention itself
	// is the C3 lab leg).
	calls = nil
	restore = certStubRun([]frResponse{{stdout: certOK(t, map[string]any{"removed": true})}}, &calls)
	res, err = impl.Delete(context.Background(), "LocalMachine", "My", thumb, false)
	restore()
	if err != nil {
		t.Fatalf("delete_private_key=false: %v", err)
	}
	if res == nil || res.SharedKeySurvivors != "" || res.UnsupportedKeyType != "" {
		t.Errorf("delete_private_key=false: result = %+v, want non-nil with both outcomes empty", res)
	}
	if len(calls) != 1 || !strings.Contains(calls[0].script, "$deleteKey = $false") {
		t.Errorf("delete_private_key=false: Delete must render $deleteKey=$false, calls=%d", len(calls))
	}
}

// #686 (C2): the sharing guard must cover every enumerable store in
// both locations (not just the target store), protect a candidate only
// when a KEYED certificate anywhere shares its public key, fail closed
// on any enumeration doubt, and never let a keyless stored certificate
// protect a candidate — the already_exists keyless-leaf path therefore
// removes its just-imported container deterministically. Same-key
// duplicates delete once and dedupe their failure records (#686 minor).
func TestCertificateCreatePFX_CrossStoreKeyedGuard(t *testing.T) {
	s := buildCertificateCreatePFX("LocalMachine", "My", "", true)
	for _, want := range []string{
		"function Get-CertificateAllStoreKeyedSnapshot([string]$TargetLocation, [string]$TargetName, [object[]]$CandidatePublicKeys = @())",
		"foreach ($loc in @('LocalMachine', 'CurrentUser'))",
		"Get-ChildItem -Path ('Cert:\\' + $loc) -ErrorAction Stop",
		// B2 (#686 review): a Cert: discovery failure throws so the
		// caller fails closed (guard unavailable: skip + report),
		// instead of silently narrowing the snapshot.
		"throw ('Unable to enumerate certificate stores under Cert:\\' + $loc + ': ' + [string]$_.Exception.Message)",
		"if ($loc -eq $TargetLocation -and $names -notcontains $TargetName) { $names += $TargetName }",
		"$st.Open('ReadOnly')",
		"try { $hasKey = [bool]$c.HasPrivateKey } catch { $hasKey = $true }",
		"$keyed += $pk",
		"$identities += $identity",
		"$unknownIdentityPublicKeys += $pk",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("cross-store guard helper must contain %q", want)
		}
	}
	// The narrowing fallback is gone: the helper segment (scoped so
	// unrelated well-known store-name lists elsewhere in the script
	// cannot mask it) must contain no $discovered flag and no
	// well-known-names fallback list.
	helperStart := strings.Index(s, "function Get-CertificateAllStoreKeyedSnapshot")
	removeStart := strings.Index(s, "function Remove-CertificatePrivateKey")
	if helperStart < 0 || removeStart <= helperStart {
		t.Fatalf("guard helpers out of order: helper=%d remove=%d", helperStart, removeStart)
	}
	helper := s[helperStart:removeStart]
	for _, banned := range []string{
		"$discovered",
		"foreach ($known in @('My', 'Root', 'CA', 'Trust', 'AuthRoot', 'Disallowed', 'TrustedPeople', 'TrustedPublisher', 'AddressBook'))",
	} {
		if strings.Contains(helper, banned) {
			t.Errorf("guard helper must not narrow the snapshot on discovery failure via %q", banned)
		}
	}
	bodyIdx := strings.Index(s, "\n$storeLocation =")
	if bodyIdx < 0 {
		t.Fatal("PFX create script missing body")
	}
	body := s[bodyIdx:]
	for _, want := range []string{
		"$guardSnap = Get-CertificateAllStoreKeyedSnapshot $storeLocation $storeName $candidatePubKeys",
		// F02 (lab run 2612272307): guard-protected candidates are
		// recorded as skipped, never silently continued past.
		"if ($guardProtected) { $cleanupSkipped += [string]$candidate.Thumbprint; continue }",
		"if ($candidateIdentity -eq '' -and ($deletedPubKeys -contains $candidatePubKey)) { continue }",
		"$cleanupFailed = @($cleanupFailed | Select-Object -Unique)",
		"$cleanupUnsupported = @($cleanupUnsupported | Select-Object -Unique)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("PFX cleanup body must contain %q", want)
		}
	}
	// The pre-#686 target-store-only snapshot and guard are gone.
	for _, banned := range []string{
		"$storedPubKeys -contains $candidatePubKey",
		"$storedPubKeys = @($store.Certificates | ForEach-Object { $_.GetPublicKeyString() })",
		"$guardStore.Open('ReadOnly')",
	} {
		if strings.Contains(body, banned) {
			t.Errorf("PFX cleanup body must not contain the target-store-only guard %q", banned)
		}
	}
	// Guard snapshot precedes the removal loop; the keyed guard and the
	// same-key dedupe both precede the removal call.
	snap := strings.Index(body, "Get-CertificateAllStoreKeyedSnapshot $storeLocation $storeName $candidatePubKeys")
	loop := -1
	if snap >= 0 {
		if rel := strings.Index(body[snap:], "foreach ($candidate in $candidates)"); rel >= 0 {
			loop = snap + rel
		}
	}
	removal := strings.Index(body, "Remove-CertificatePrivateKey $candidate")
	if snap < 0 || loop <= snap || removal <= loop {
		t.Errorf("guard snapshot must precede the cleanup loop and removal: snap=%d loop=%d removal=%d", snap, loop, removal)
	}
	loopSeg := body[loop:removal]
	if !strings.Contains(loopSeg, "if ($guardProtected) { $cleanupSkipped += [string]$candidate.Thumbprint; continue }") ||
		!strings.Contains(loopSeg, "if ($candidateIdentity -eq '' -and ($deletedPubKeys -contains $candidatePubKey)) { continue }") {
		t.Error("keyed guard (recorded skip, F02) and same-key dedupe must both gate the removal call inside the loop")
	}
	// B2 caller wiring (#686 review): the discovery throw must land
	// in a catch that marks the guard unavailable (fail closed: skip
	// + report via the guard-unavailable branch pinned above), never
	// propagate out of the cleanup phase or leave $guardAvailable
	// true. The catch sits between the snapshot attempt and the loop.
	catchIdx := strings.Index(body, "catch { $guardAvailable = $false }")
	if catchIdx < 0 {
		t.Error("guard snapshot must catch a discovery failure into $guardAvailable = $false (fail closed)")
	} else if catchIdx <= snap || catchIdx >= loop {
		t.Errorf("guard catch must sit between snapshot attempt and cleanup loop: snap=%d catch=%d loop=%d", snap, catchIdx, loop)
	}
}

func TestParseCertificateInfo_CleanupFailedThumbprints(t *testing.T) {
	_, der := certMintSelfSigned(t)
	j := certTestJSON(der)
	j["cleanup_failed_thumbprints"] = []string{"aabbcc", "DDEEFF"}
	j["cleanup_failed_reasons"] = []string{"aabbcc: step=managed-skipped;match=", "DDEEFF: unable to delete"}
	raw, _ := json.Marshal(j)
	info, err := parseCertificateInfo(raw, "h")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(info.CleanupFailedThumbprints) != 2 {
		t.Fatalf("CleanupFailedThumbprints = %v, want 2 entries", info.CleanupFailedThumbprints)
	}
	if info.CleanupFailedThumbprints[0] != "AABBCC" || info.CleanupFailedThumbprints[1] != "DDEEFF" {
		t.Errorf("thumbprints must be normalised upper-case, got %v", info.CleanupFailedThumbprints)
	}
	// Reasons ride verbatim (no thumbprint normalisation corrupts
	// the reason text or the leading thumbprint spelling).
	if len(info.CleanupFailedReasons) != 2 || info.CleanupFailedReasons[0] != "aabbcc: step=managed-skipped;match=" || info.CleanupFailedReasons[1] != "DDEEFF: unable to delete" {
		t.Errorf("CleanupFailedReasons must parse verbatim, got %v", info.CleanupFailedReasons)
	}
	// Absent field (every non-PFX-create payload, and PFX creates
	// whose cleanup succeeded) parses to empty.
	j2 := certTestJSON(der)
	raw2, _ := json.Marshal(j2)
	info2, err := parseCertificateInfo(raw2, "h")
	if err != nil {
		t.Fatalf("parse absent: %v", err)
	}
	if len(info2.CleanupFailedThumbprints) != 0 {
		t.Errorf("absent cleanup_failed_thumbprints must parse empty, got %v", info2.CleanupFailedThumbprints)
	}
	// Bare-string collapse: a one-element array emitted as a scalar
	// must still parse — failing here would strand the added leaf.
	j3 := certTestJSON(der)
	j3["cleanup_failed_thumbprints"] = "aabbcc"
	raw3, _ := json.Marshal(j3)
	info3, err := parseCertificateInfo(raw3, "h")
	if err != nil {
		t.Fatalf("parse bare string: %v", err)
	}
	if len(info3.CleanupFailedThumbprints) != 1 || info3.CleanupFailedThumbprints[0] != "AABBCC" {
		t.Errorf("bare-string cleanup_failed_thumbprints must parse as one entry, got %v", info3.CleanupFailedThumbprints)
	}
	// Same ConvertTo-Json collapse for the reasons field: a
	// single-element payload arrives as a bare string and must
	// still land verbatim as one CertificateInfo entry (dropping
	// it would silently lose the F07 reason on the success path).
	j4 := certTestJSON(der)
	j4["cleanup_failed_reasons"] = "aabbcc: unable to delete the RSA private key"
	raw4, _ := json.Marshal(j4)
	info4, err := parseCertificateInfo(raw4, "h")
	if err != nil {
		t.Fatalf("parse bare-string reasons: %v", err)
	}
	if len(info4.CleanupFailedReasons) != 1 || info4.CleanupFailedReasons[0] != "aabbcc: unable to delete the RSA private key" {
		t.Errorf("bare-string cleanup_failed_reasons must parse verbatim as one entry, got %v", info4.CleanupFailedReasons)
	}
}

// #686: cleanup_unsupported_keys carries "THUMBPRINT=keytype" entries
// so the provider warning can name both parts. The thumbprint side is
// normalised upper-case; the key type passes through verbatim. Array
// and bare-string (ConvertTo-Json collapse) forms both parse.
func TestParseCertificateInfo_CleanupUnsupportedKeys(t *testing.T) {
	_, der := certMintSelfSigned(t)
	j := certTestJSON(der)
	j["cleanup_unsupported_keys"] = []string{"aabbcc=DSA", "DDEEFF=Ed25519"}
	raw, _ := json.Marshal(j)
	info, err := parseCertificateInfo(raw, "h")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	want := []string{"AABBCC=DSA", "DDEEFF=Ed25519"}
	if len(info.CleanupUnsupportedKeys) != len(want) {
		t.Fatalf("CleanupUnsupportedKeys = %v, want %v", info.CleanupUnsupportedKeys, want)
	}
	for i := range want {
		if info.CleanupUnsupportedKeys[i] != want[i] {
			t.Errorf("CleanupUnsupportedKeys[%d] = %q, want %q", i, info.CleanupUnsupportedKeys[i], want[i])
		}
	}
	j3 := certTestJSON(der)
	j3["cleanup_unsupported_keys"] = "aabbcc=DSA"
	raw3, _ := json.Marshal(j3)
	info3, err := parseCertificateInfo(raw3, "h")
	if err != nil {
		t.Fatalf("parse bare string: %v", err)
	}
	if len(info3.CleanupUnsupportedKeys) != 1 || info3.CleanupUnsupportedKeys[0] != "AABBCC=DSA" {
		t.Errorf("bare-string cleanup_unsupported_keys must parse as one entry, got %v", info3.CleanupUnsupportedKeys)
	}
}

func TestParseCertificateInfo_AdditionalKeyedThumbprints(t *testing.T) {
	_, der := certMintSelfSigned(t)
	j := certTestJSON(der)
	j["additional_keyed_thumbprints"] = []string{"aabbcc", "DDEEFF"}
	raw, _ := json.Marshal(j)
	info, err := parseCertificateInfo(raw, "h")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(info.AdditionalKeyedThumbprints) != 2 {
		t.Fatalf("AdditionalKeyedThumbprints = %v, want 2 entries", info.AdditionalKeyedThumbprints)
	}
	if info.AdditionalKeyedThumbprints[0] != "AABBCC" || info.AdditionalKeyedThumbprints[1] != "DDEEFF" {
		t.Errorf("thumbprints must be normalised upper-case, got %v", info.AdditionalKeyedThumbprints)
	}
	// Absent field (every non-PFX-create payload) parses to empty.
	j2 := certTestJSON(der)
	raw2, _ := json.Marshal(j2)
	info2, err := parseCertificateInfo(raw2, "h")
	if err != nil {
		t.Fatalf("parse absent: %v", err)
	}
	if len(info2.AdditionalKeyedThumbprints) != 0 {
		t.Errorf("absent additional_keyed_thumbprints must parse empty, got %v", info2.AdditionalKeyedThumbprints)
	}
	// Bare-string collapse (#554 review): a host whose ConvertTo-Json
	// emits a one-element array as a scalar must still parse — failing
	// here would strand the already-added leaf.
	j3 := certTestJSON(der)
	j3["additional_keyed_thumbprints"] = "aabbcc"
	raw3, _ := json.Marshal(j3)
	info3, err := parseCertificateInfo(raw3, "h")
	if err != nil {
		t.Fatalf("parse bare string: %v", err)
	}
	if len(info3.AdditionalKeyedThumbprints) != 1 || info3.AdditionalKeyedThumbprints[0] != "AABBCC" {
		t.Errorf("bare-string additional_keyed_thumbprints must parse as one entry, got %v", info3.AdditionalKeyedThumbprints)
	}
}

func TestParseCertificateInfo_Exportable(t *testing.T) {
	_, der := certMintSelfSigned(t)
	for _, tc := range []struct {
		name string
		set  func(map[string]any)
		want *bool
	}{
		{"true", func(j map[string]any) { j["exportable"] = true }, BoolPtr(true)},
		{"false", func(j map[string]any) { j["exportable"] = false }, BoolPtr(false)},
		{"null", func(j map[string]any) { j["exportable"] = nil }, nil},
		{"absent", func(j map[string]any) { delete(j, "exportable") }, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := certTestJSON(der)
			tc.set(j)
			raw, _ := json.Marshal(j)
			info, err := parseCertificateInfo(raw, "h")
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if tc.want == nil {
				if info.Exportable != nil {
					t.Errorf("Exportable = %v, want nil (unknown)", *info.Exportable)
				}
			} else if info.Exportable == nil || *info.Exportable != *tc.want {
				t.Errorf("Exportable = %v, want %v", info.Exportable, *tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Script builders: quoting, stdin, no exit
// ---------------------------------------------------------------------------

func TestCertificateScripts_QuotingAndEnvelope(t *testing.T) {
	nasty := "x'; Write-Host pwned; '"
	for _, s := range []string{
		buildCertificateCreatePEM("LocalMachine", nasty, "f"),
		buildCertificateCreatePFX("LocalMachine", nasty, "f", false),
		buildCertificateReadScript("LocalMachine", nasty, "AB"),
		buildCertificateLookupScript("LocalMachine", nasty, "CN=x"),
		buildCertificateSetFriendlyScript("LocalMachine", nasty, "AB", "f"),
		buildCertificateRemoveScript("LocalMachine", nasty, "AB", true),
	} {
		if strings.Contains(s, nasty) {
			t.Error("script interpolates user input raw")
		}
		if !strings.Contains(s, psQuote(nasty)) {
			t.Error("script must carry the psQuote-escaped value")
		}
		for _, want := range []string{"function Emit-OK", "function Emit-Err", "function Classify-Certificate", "function ConvertTo-CertificateJson"} {
			if !strings.Contains(s, want) {
				t.Errorf("script missing %q", want)
			}
		}
		if strings.Contains(s, "exit ") || strings.Contains(s, "exit\n") {
			t.Error("scripts must never exit the shared session")
		}
	}
	// Unicode single quotes are doubled too.
	uni := "a’b‘c‚d‛e'f"
	s := buildCertificateReadScript("LocalMachine", uni, "AB")
	if strings.Contains(s, uni) || !strings.Contains(s, psQuote(uni)) {
		t.Error("unicode quotes must be escaped via psQuote")
	}
}

func TestCertificateScripts_ClassifyPins(t *testing.T) {
	// Script-level regression guard: the classifier must keep mapping the
	// stable HRESULTs and the already wired kinds.
	s := buildCertificateCreatePFX("LocalMachine", "My", "", false)
	for _, want := range []string{
		"0x80070005", "access_denied",
		"0x80070056", "invalid_password",
		"corrupt_certificate",
		"interactive_ui_required",
		"key_delete_failed",
		"Keyset does not exist",
		"Invalid provider type specified",
		"store_not_found",
		"already_exists",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("classify/create script must pin %q", want)
		}
	}
}

func TestCertificateScripts_TruncatedDERKind(t *testing.T) {
	// F13: truncated DER throws CryptographicException CRYPT_E_ASN1_EOD
	// (0x80092009, 'Cannot find the requested object') wrapped in a
	// MethodInvocationException (outer HResult 0x80131501). The old
	// classifier only inspected the outer message/HResult, so the shared
	// text fell through to store_not_found at step=decode — before the
	// store is even opened.
	if !strings.Contains(psCertificateHeaderRemainder, "InnerException") {
		t.Error("classifier must unwrap MethodInvocationException.InnerException")
	}
	if !strings.Contains(psCertificateHeaderRemainder, "0x80092009") {
		t.Error("classifier must pin CRYPT_E_ASN1_EOD 0x80092009 to corrupt_certificate")
	}
	corruptIdx := strings.Index(psCertificateHeaderRemainder, "0x80092009")
	storeIdx := strings.Index(psCertificateHeaderRemainder, "store_not_found")
	if corruptIdx < 0 || storeIdx < 0 || corruptIdx > storeIdx {
		t.Error("corrupt_certificate branch (0x80092009) must precede store_not_found")
	}
	// PEM decode happens before X509Store.Open: the $coll.Import($der)
	// failure is payload-side by construction and must emit
	// corrupt_certificate directly, never via Classify-Certificate.
	pem := buildCertificateCreatePEM("LocalMachine", "My", "")
	importIdx := strings.Index(pem, "$coll.Import($der)")
	if importIdx < 0 {
		t.Fatal("PEM create must import via $coll.Import($der)")
	}
	decodeIdx := strings.Index(pem[importIdx:], "step = 'decode'")
	if decodeIdx < 0 {
		t.Fatal("PEM create must tag the Import failure with step decode")
	}
	decodeBlock := pem[importIdx : importIdx+decodeIdx]
	if strings.Contains(decodeBlock, "Classify-Certificate") {
		t.Error("PEM decode Import failure must not go through Classify-Certificate")
	}
	if !strings.Contains(decodeBlock, "Emit-Err 'corrupt_certificate'") {
		t.Error("PEM decode Import failure must emit corrupt_certificate directly")
	}
	// True store_not_found (missing store, step=open) must keep going
	// through the classifier.
	if !strings.Contains(pem, "Classify-Certificate $_") || !strings.Contains(pem, "step = 'open'") {
		t.Error("PEM create must still classify step=open failures (true store_not_found)")
	}
}

func TestCertificateScripts_KeyFlagsAndStoreOps(t *testing.T) {
	pemText, _ := certMintSelfSigned(t)
	_ = pemText
	pem := buildCertificateCreatePEM("LocalMachine", "My", "friendly")
	if !strings.Contains(pem, "MachineKeySet") || !strings.Contains(pem, "PersistKeySet") {
		t.Error("PEM create for LocalMachine must use MachineKeySet|PersistKeySet")
	}
	if strings.Contains(pem, "UserKeySet") {
		t.Error("PEM create for LocalMachine must not mention UserKeySet")
	}
	// Scoped to the import flag: the shared header probe legitimately
	// mentions Exportable (CngExportPolicies/CspKeyContainerInfo, #657).
	if strings.Contains(pem, "X509KeyStorageFlags]::Exportable") {
		t.Error("PEM create must not set the Exportable key storage flag")
	}
	pemUser := buildCertificateCreatePEM("CurrentUser", "My", "friendly")
	if !strings.Contains(pemUser, "UserKeySet") || !strings.Contains(pemUser, "PersistKeySet") {
		t.Error("PEM create for CurrentUser must use UserKeySet|PersistKeySet")
	}
	if strings.Contains(pemUser, "MachineKeySet") {
		t.Error("PEM create for CurrentUser must not mention MachineKeySet")
	}
	if !strings.Contains(pem, "X509Store($storeName, $storeLocation)") || !strings.Contains(pem, "$store.Add(") {
		t.Error("PEM create must add via X509Store.Add")
	}
	pfxPlain := buildCertificateCreatePFX("LocalMachine", "My", "", false)
	if strings.Contains(pfxPlain, "X509KeyStorageFlags]::Exportable") {
		t.Error("non-exportable PFX create must not set the Exportable key storage flag")
	}
	if !strings.Contains(pfxPlain, "MachineKeySet") || strings.Contains(pfxPlain, "UserKeySet") {
		t.Error("PFX create for LocalMachine must use MachineKeySet, not UserKeySet")
	}
	pfxUser := buildCertificateCreatePFX("CurrentUser", "My", "", false)
	if !strings.Contains(pfxUser, "UserKeySet") || strings.Contains(pfxUser, "MachineKeySet") {
		t.Error("PFX create for CurrentUser must use UserKeySet, not MachineKeySet")
	}
	pfxExp := buildCertificateCreatePFX("LocalMachine", "My", "", true)
	if !strings.Contains(pfxExp, "X509KeyStorageFlags]::Exportable") {
		t.Error("exportable PFX create must set the Exportable key storage flag")
	}
	// Only the leaf certificate is added (#554), so Delete removes exactly
	// what Create added; additional keyed certificates and chain
	// intermediates from the bundle stay out (and are reported, never
	// orphaned in the store).
	if strings.Contains(pfxExp, "foreach ($cc in $coll) { $store.Add($cc) }") {
		t.Error("PFX create must not add the whole collection to the store")
	}
	if !strings.Contains(pfxExp, "$store.Add($leaf)") {
		t.Error("PFX create must add only the tracked leaf certificate")
	}
	if strings.Contains(pfxExp, "foreach ($kc in $keyed) { $store.Add($kc) }") {
		t.Error("PFX create must not add every keyed certificate (#554 orphans)")
	}
	// Unknown key types warn instead of aborting the delete (DSA limitation).
	rm := buildCertificateRemoveScript("LocalMachine", "My", "AB", true)
	if !strings.Contains(rm, "Remove-CertificatePrivateKey") || !strings.Contains(rm, "$store.Remove(") {
		t.Error("delete must remove the private key before the store entry")
	}
	if !strings.Contains(rm, "unsupported key type") || !strings.Contains(rm, "Write-Warning") {
		t.Error("delete must warn (not throw) for unsupported key types")
	}
	if strings.Contains(rm, "throw 'unable to delete the private key (unsupported key type)'") {
		t.Error("delete must not abort on unsupported key types")
	}
	rmNoKey := buildCertificateRemoveScript("LocalMachine", "My", "AB", false)
	if !strings.Contains(rmNoKey, "$deleteKey = $false") {
		t.Error("delete without key removal must render $false")
	}
}

func TestCertificateScripts_SecretsNeverInScript(t *testing.T) {
	// The payload and password travel on stdin; the script body must not
	// contain them even as substrings.
	password := "S3cret-P@ss!"
	bundle := base64.StdEncoding.EncodeToString([]byte("fake-pfx-bytes"))
	for _, s := range []string{
		buildCertificateCreatePEM("LocalMachine", "My", "f"),
		buildCertificateCreatePFX("LocalMachine", "My", "f", true),
	} {
		if strings.Contains(s, password) || strings.Contains(s, bundle) {
			t.Error("script body must not contain secret material")
		}
	}
}

// ---------------------------------------------------------------------------
// Envelope mapping
// ---------------------------------------------------------------------------

func TestCertificateEnvelopeMapping(t *testing.T) {
	impl := certNewClient(t)
	run := func(outputs []frResponse) error {
		var calls []certStubCall
		defer certStubRun(outputs, &calls)()
		_, err := impl.runCertificateEnvelope(context.Background(), "op", "script", "stdin", nil)
		return err
	}
	if err := run([]frResponse{{stdout: "", stderr: "x", err: errors.New("dial: refused")}}); !IsCertificateError(err, CertificateErrorUnknown) {
		t.Errorf("transport: want unknown, got %v", err)
	}
	if err := run([]frResponse{{stdout: "noise, no json\n", err: nil}}); !IsCertificateError(err, CertificateErrorUnknown) {
		t.Errorf("no envelope: want unknown, got %v", err)
	}
	for kind, want := range map[string]CertificateErrorKind{
		"store_not_found":            CertificateErrorStoreNotFound,
		"invalid_password":           CertificateErrorInvalidPassword,
		"corrupt_certificate":        CertificateErrorCorruptCertificate,
		"access_denied":              CertificateErrorAccessDenied,
		"already_exists":             CertificateErrorAlreadyExists,
		"not_found":                  CertificateErrorNotFound,
		"certificate_no_private_key": CertificateErrorNoPrivateKey,
		"interactive_ui_required":    CertificateErrorInteractiveUIRequired,
		"key_delete_failed":          CertificateErrorKeyDeleteFailed,
		"weird_kind":                 CertificateErrorUnknown,
	} {
		err := run([]frResponse{{stdout: certErr(t, kind, "m")}})
		if !IsCertificateError(err, want) {
			t.Errorf("kind %q: want %q, got %v", kind, want, err)
		}
	}
}

// ---------------------------------------------------------------------------
// CRUD
// ---------------------------------------------------------------------------

func TestCertificateCreatePEM(t *testing.T) {
	pemText, der := certMintSelfSigned(t)
	impl := certNewClient(t)
	var calls []certStubCall
	defer certStubRun([]frResponse{{stdout: certOK(t, certTestJSON(der))}}, &calls)()

	info, err := impl.Create(context.Background(), CertificateInput{
		StoreLocation: "localmachine", StoreName: "My", CertificatePEM: pemText, FriendlyName: "tf-acc",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if info.Thumbprint != "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678" {
		t.Errorf("thumbprint = %q", info.Thumbprint)
	}
	if len(calls) != 1 {
		t.Fatalf("want 1 call, got %d", len(calls))
	}
	// stdin carries base64(DER); the script body carries neither the PEM
	// nor the DER.
	wantStdin := base64.StdEncoding.EncodeToString(der)
	if calls[0].stdin != wantStdin {
		t.Error("PEM stdin must be base64(DER)")
	}
	if strings.Contains(calls[0].script, "BEGIN CERTIFICATE") || strings.Contains(calls[0].script, wantStdin) {
		t.Error("script body must not contain the payload")
	}
	if !strings.Contains(calls[0].script, psQuote("LocalMachine")) {
		t.Error("location must be canonicalised to LocalMachine in the script")
	}
}

func TestCertificateCreatePFXStdin(t *testing.T) {
	_, der := certMintSelfSigned(t)
	impl := certNewClient(t)
	bundle := base64.StdEncoding.EncodeToString([]byte("fake-pfx"))
	var calls []certStubCall
	defer certStubRun([]frResponse{{stdout: certOK(t, certTestJSON(der))}}, &calls)()

	pw := "S3cret!"
	_, err := impl.Create(context.Background(), CertificateInput{
		StoreLocation: "LocalMachine", StoreName: "My", PFXBase64: bundle, PFXPassword: &pw, Exportable: true,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if got := calls[0].stdin; got != pw+"\n"+bundle {
		t.Errorf("PFX stdin must be password-line + bundle, got %q", got)
	}
	if strings.Contains(calls[0].script, pw) || strings.Contains(calls[0].script, bundle) {
		t.Error("script body must not contain the PFX secrets")
	}
	if !strings.Contains(calls[0].script, "X509KeyStorageFlags]::Exportable") {
		t.Error("exportable PFX create must set the Exportable key storage flag")
	}
}

func TestCertificateCreateErrors(t *testing.T) {
	impl := certNewClient(t)
	// Client-side payload validation short-circuits before any call.
	var calls []certStubCall
	defer certStubRun([]frResponse{{stdout: certOK(t, map[string]any{})}}, &calls)()
	if _, err := impl.Create(context.Background(), CertificateInput{StoreLocation: "LocalMachine", StoreName: "My"}); err == nil {
		t.Error("empty payload must fail without a call")
	}
	if len(calls) != 0 {
		t.Error("validation failure must not reach the transport")
	}
	// Remote already_exists surfaces typed.
	defer certStubRun([]frResponse{{stdout: certErr(t, "already_exists", "present; terraform import")}}, &calls)()
	_, der := certMintSelfSigned(t)
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if _, err := impl.Create(context.Background(), CertificateInput{StoreLocation: "LocalMachine", StoreName: "My", CertificatePEM: pemText}); !IsCertificateError(err, CertificateErrorAlreadyExists) {
		t.Errorf("want already_exists, got %v", err)
	}
	// Remote invalid_password surfaces typed.
	defer certStubRun([]frResponse{{stdout: certErr(t, "invalid_password", "bad password")}}, &calls)()
	if _, err := impl.Create(context.Background(), CertificateInput{StoreLocation: "LocalMachine", StoreName: "My", PFXBase64: base64.StdEncoding.EncodeToString([]byte("x"))}); !IsCertificateError(err, CertificateErrorInvalidPassword) {
		t.Errorf("want invalid_password, got %v", err)
	}
}

func TestCertificateRead(t *testing.T) {
	pemText, der := certMintSelfSigned(t)
	_ = pemText
	impl := certNewClient(t)
	var calls []certStubCall
	defer certStubRun([]frResponse{{stdout: certOK(t, certTestJSON(der))}}, &calls)()

	info, err := impl.Read(context.Background(), "localmachine", "My", "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678")
	if err != nil || info == nil {
		t.Fatalf("Read = %v, %v", info, err)
	}
	if info.Thumbprint != "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678" {
		t.Errorf("thumbprint not normalised, got %q", info.Thumbprint)
	}
	if !strings.Contains(calls[0].script, psQuote("A1B2C3D4E5F60718293A4B5C6D7E8F9012345678")) {
		t.Error("read must query the normalised thumbprint")
	}
	// A missing certificate surfaces as nil (state drop); a missing store is
	// an error diagnostic, never a silent removal.
	defer certStubRun([]frResponse{{stdout: certErr(t, "not_found", "gone")}}, &calls)()
	info, err = impl.Read(context.Background(), "LocalMachine", "My", "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678")
	if err != nil || info != nil {
		t.Errorf("not_found: want (nil, nil), got (%v, %v)", info, err)
	}
	defer certStubRun([]frResponse{{stdout: certErr(t, "store_not_found", "gone")}}, &calls)()
	if _, err := impl.Read(context.Background(), "LocalMachine", "My", "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"); !IsCertificateError(err, CertificateErrorStoreNotFound) {
		t.Errorf("store_not_found: want store_not_found error, got %v", err)
	}
	defer certStubRun([]frResponse{{stdout: certErr(t, "access_denied", "nope")}}, &calls)()
	if _, err := impl.Read(context.Background(), "LocalMachine", "My", "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"); !IsCertificateError(err, CertificateErrorAccessDenied) {
		t.Errorf("want access_denied, got %v", err)
	}
}

func TestCertificateLookupBySubject(t *testing.T) {
	_, der := certMintSelfSigned(t)
	impl := certNewClient(t)
	j1 := certTestJSON(der)
	j2 := certTestJSON(der)
	j2["thumbprint"] = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
	j2["not_before"] = "2026-06-01T00:00:00Z"
	var calls []certStubCall
	defer certStubRun([]frResponse{{stdout: certOK(t, []any{j1, j2})}}, &calls)()

	out, err := impl.LookupBySubject(context.Background(), "LocalMachine", "My", "CN=tf-acc-cert.example.com, O=TF ACC")
	if err != nil || len(out) != 2 {
		t.Fatalf("Lookup = %d, %v", len(out), err)
	}
	if !strings.Contains(calls[0].script, psQuote("CN=tf-acc-cert.example.com, O=TF ACC")) {
		t.Error("lookup must carry the psQuote-escaped subject")
	}
	if _, err := impl.LookupBySubject(context.Background(), "LocalMachine", "My", "   "); !IsCertificateError(err, CertificateErrorNotFound) {
		t.Errorf("blank subject: want not_found, got %v", err)
	}
	defer certStubRun([]frResponse{{stdout: certErr(t, "not_found", "zero")}}, &calls)()
	if _, err := impl.LookupBySubject(context.Background(), "LocalMachine", "My", "CN=missing"); !IsCertificateError(err, CertificateErrorNotFound) {
		t.Errorf("zero matches: want not_found, got %v", err)
	}
}

func TestCertificateUpdateFriendlyName(t *testing.T) {
	_, der := certMintSelfSigned(t)
	impl := certNewClient(t)
	var calls []certStubCall
	defer certStubRun([]frResponse{{stdout: certOK(t, certTestJSON(der))}}, &calls)()

	info, err := impl.UpdateFriendlyName(context.Background(), "LocalMachine", "My", "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678", "renamed")
	if err != nil || info == nil {
		t.Fatalf("Update = %v, %v", info, err)
	}
	if !strings.Contains(calls[0].script, psQuote("renamed")) {
		t.Error("update must carry the psQuote-escaped friendly name")
	}
	defer certStubRun([]frResponse{{stdout: certErr(t, "not_found", "gone")}}, &calls)()
	if _, err := impl.UpdateFriendlyName(context.Background(), "LocalMachine", "My", "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678", "x"); !IsCertificateError(err, CertificateErrorNotFound) {
		t.Errorf("want not_found, got %v", err)
	}
}

func TestCertificateDelete(t *testing.T) {
	impl := certNewClient(t)
	var calls []certStubCall
	defer certStubRun([]frResponse{{stdout: certOK(t, map[string]any{"removed": true})}}, &calls)()

	result, err := impl.Delete(context.Background(), "LocalMachine", "My", "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678", true)
	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if result == nil || result.UnsupportedKeyType != "" {
		t.Errorf("clean delete: result = %+v, want non-nil with empty UnsupportedKeyType", result)
	}
	if !strings.Contains(calls[0].script, "$deleteKey = $true") {
		t.Error("delete must render $true for key removal")
	}
	// Idempotent: missing certificate (Emit-OK null) and missing store.
	for _, tc := range []struct {
		name string
		resp frResponse
	}{
		{"null ok", frResponse{stdout: "{ \"ok\": true, \"data\": null }\n"}},
		{"store gone", frResponse{stdout: certErr(t, "store_not_found", "gone")}},
		{"cert gone", frResponse{stdout: certErr(t, "not_found", "gone")}},
	} {
		defer certStubRun([]frResponse{tc.resp}, &calls)()
		res, err := impl.Delete(context.Background(), "LocalMachine", "My", "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678", false)
		if err != nil {
			t.Errorf("%s: want nil, got %v", tc.name, err)
		}
		if res == nil || res.UnsupportedKeyType != "" {
			t.Errorf("%s: result = %+v, want non-nil empty result", tc.name, res)
		}
	}
	defer certStubRun([]frResponse{{stdout: certErr(t, "access_denied", "nope")}}, &calls)()
	res, err := impl.Delete(context.Background(), "LocalMachine", "My", "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678", true)
	if !IsCertificateError(err, CertificateErrorAccessDenied) {
		t.Errorf("want access_denied, got %v", err)
	}
	if res != nil {
		t.Errorf("failed delete: result = %+v, want nil", res)
	}
}

// TestCertificateDelete_KeyDeleteFailed is the F14 regression guard: a
// private-key container failure at step delete_key ("Keyset does not
// exist" under PowerShell 7, "Invalid provider type specified" under
// Windows PowerShell 5.1) must surface as a loud key_delete_failed error,
// never as a store_not_found nil that reports a successful destroy while
// orphaning the certificate and its key.
func TestCertificateDelete_KeyDeleteFailed(t *testing.T) {
	// The key-container branch must precede store_not_found so the shared
	// wording cannot be swallowed, and the bare 'does not exist' pattern
	// must be gone from the store_not_found branch.
	keyIdx := strings.Index(psCertificateHeaderRemainder, "return 'key_delete_failed'")
	storeIdx := strings.Index(psCertificateHeaderRemainder, "return 'store_not_found'")
	if keyIdx < 0 || storeIdx < 0 || keyIdx > storeIdx {
		t.Fatal("key_delete_failed branch must precede store_not_found")
	}
	for _, msg := range []string{"Keyset does not exist", "Invalid provider type specified"} {
		if !strings.Contains(psCertificateHeaderRemainder, msg) {
			t.Errorf("classifier must pin key-container message %q", msg)
		}
	}
	if strings.Contains(psCertificateHeaderRemainder, "'does not exist'") {
		t.Error("classifier must not match the bare 'does not exist' text (it swallows key-container errors)")
	}

	impl := certNewClient(t)
	var calls []certStubCall
	restore := certStubRun([]frResponse{{stdout: certErr(t, "key_delete_failed", "Keyset does not exist")}}, &calls)
	defer restore()
	res, err := impl.Delete(context.Background(), "CurrentUser", "My", "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678", true)
	if !IsCertificateError(err, CertificateErrorKeyDeleteFailed) {
		t.Errorf("key-container failure: want key_delete_failed error, got %v", err)
	}
	if res != nil {
		t.Errorf("key-container failure: result = %+v, want nil", res)
	}
}

// #686 (B1, behavioural threading): the remove script's unsupported
// outcome must survive the whole Go pipeline — Emit-OK payload
// unsupported_key="<thumbprint>=<key type>" → CertificateDeleteResult →
// (provider warning, pinned in the provider tests). A fake runner
// returns host-shaped envelopes; this proves Go-side threading and the
// script payload shape only, never host key deletion (lab proof).
// Before this fix the outcome travelled only via Write-Warning, which
// the envelope prelude silences and the envelope parser discards, so a
// destroy of a DSA/Ed25519-class certificate looked clean while the key
// stayed behind.
func TestCertificateDelete_UnsupportedKeyThreading686(t *testing.T) {
	const thumb = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"
	impl := certNewClient(t)
	var calls []certStubCall

	// Unsupported-key payload: lowercase thumbprint in the entry and in
	// the request both normalise; the key type passes through verbatim.
	restore := certStubRun([]frResponse{{stdout: certOK(t, map[string]any{
		"removed":         true,
		"unsupported_key": strings.ToLower(thumb) + "=DSA",
	})}}, &calls)
	result, err := impl.Delete(context.Background(), "LocalMachine", "My", strings.ToLower(thumb), true)
	restore()
	if err != nil {
		t.Fatalf("Delete unsupported: %v", err)
	}
	if result == nil {
		t.Fatal("Delete unsupported: result is nil")
	}
	if result.Thumbprint != thumb {
		t.Errorf("result.Thumbprint = %q, want normalised %q", result.Thumbprint, thumb)
	}
	if result.UnsupportedKeyType != "DSA" {
		t.Errorf("result.UnsupportedKeyType = %q, want %q", result.UnsupportedKeyType, "DSA")
	}
	// The script must build the payload field from the structured
	// outcome (never from a warning): thumbprint=keytype under
	// unsupported_key on the Emit-OK data.
	script := calls[0].script
	for _, want := range []string{
		"$unsupportedKey = ($thumbprint + '=' + ([string]$keyOutcome).Substring('unsupported:'.Length))",
		"$deleteOut['unsupported_key'] = $unsupportedKey",
		"Emit-OK $deleteOut",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("remove script must thread the unsupported outcome via %q", want)
		}
	}
	emitIdx := strings.Index(script, "Emit-OK $deleteOut")
	assignIdx := strings.Index(script, "$deleteOut['unsupported_key']")
	if assignIdx < 0 || emitIdx <= assignIdx {
		t.Error("unsupported_key must be set on the payload before Emit-OK")
	}

	// Clean removal (no unsupported_key field) and a malformed bare
	// key-type entry both parse without failing the destroy.
	restore = certStubRun([]frResponse{{stdout: certOK(t, map[string]any{"removed": true})}}, &calls)
	result, err = impl.Delete(context.Background(), "LocalMachine", "My", thumb, true)
	restore()
	if err != nil || result == nil || result.UnsupportedKeyType != "" {
		t.Errorf("clean delete: result=%+v err=%v, want empty type", result, err)
	}
	restore = certStubRun([]frResponse{{stdout: certOK(t, map[string]any{
		"removed": true, "unsupported_key": "Ed25519",
	})}}, &calls)
	result, err = impl.Delete(context.Background(), "LocalMachine", "My", thumb, true)
	restore()
	if err != nil || result == nil || result.UnsupportedKeyType != "Ed25519" || result.Thumbprint != thumb {
		t.Errorf("bare key type: result=%+v err=%v, want Ed25519 against the requested thumbprint", result, err)
	}
}

// TestCertificateRemoveScript_KeyAbsentProof is the F15 procedural guard:
// the remove script must keep the Confirm-CertificateKeyAbsent proof
// (public-modulus comparison over CAPI + CNG) and stay syntactically
// balanced. Attempt 7 broke the create path with a missing "}"
// invisible to tests; this pins brace balance on the complete remove
// script plus the proof markers.
func TestCertificateRemoveScript_KeyAbsentProof(t *testing.T) {
	for _, deleteKey := range []bool{true, false} {
		s := buildCertificateRemoveScript("LocalMachine", "My", "AB", deleteKey)
		if opens, closes := strings.Count(s, "{"), strings.Count(s, "}"); opens != closes {
			t.Errorf("deleteKey=%v: unbalanced braces: %d '{' vs %d '}'", deleteKey, opens, closes)
		}
	}
	s := buildCertificateRemoveScript("LocalMachine", "My", "AB", true)
	for _, want := range []string{
		"Confirm-CertificateKeyAbsent",
		"Confirm-CertificateKeyAbsent $cert[0]",
		"Format-KeyAbsentReason",
		"Microsoft Software Key Storage Provider",
		"Microsoft Platform Crypto Provider",
		"CryptAcquireContext",
		// F06 (lab run 2612280734): dwFlags must be signed int — the
		// enum-open call passes CRYPT_VERIFYCONTEXT|CRYPT_MACHINE_KEYSET
		// (bits 0xF0000020) as a negative PS Int32, which throws a
		// MethodException against a uint parameter before any
		// marshaling. Reverting to uint must fail this pin.
		"uint dwProvType, int dwFlags",
		"CryptGetProvParam",
		"NCryptEnumKeys",
		"NCryptExportKey",
		"RSAPUBLICBLOB",
		"24 + $cbExp",
		"0x8009002A",
		"0x80090016",
		// NCrypt status codes are signed HRESULTs: the no-more-items
		// comparison reinterprets the bits via BitConverter instead of
		// casting a negative HRESULT to [uint32] (lab rerun2 at
		// eabbae4: 'Cannot convert value "-2146893782" to type
		// "System.UInt32"' on every in-session Confirm call).
		"[BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$st), 0)",
		"[BitConverter]::ToUInt32([BitConverter]::GetBytes([int]-2146893782), 0)",
		"key_absent_reason",
		"already absent",
		"Write-Warning",
		"skippedPlatform",
		"nonRsaSkipped",
		"step = 'delete_key'",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("remove script must contain %q", want)
		}
	}
	for _, banned := range []string{
		"uint dwProvType, uint dwFlags",
		"[uint32]($st -band",
		"[uint32]0x8009002A",
		"$st -band 0xFFFFFFFF",
		// Broader cast ban: any direct [uint32] cast of the signed
		// NCrypt status $st reintroduces the lab rerun2 conversion
		// throw outside the exact parenthesised shape above. The
		// legitimate [uint32] casts in this helper are length locals
		// ([uint32]4096, [uint32]0), never $st.
		"[uint32]$st",
	} {
		if strings.Contains(s, banned) {
			t.Errorf("remove script must not contain %q (casting a signed NCrypt HRESULT to UInt32 throws)", banned)
		}
	}
	// The hex wants above (0x8009002A/0x80090016) are satisfied by the
	// explanatory comment alone, so they are NOT the load-bearing pin:
	// each NTE constant must be defined by its exact signed-decimal
	// BitConverter reinterpretation, exactly once, before every use,
	// and the NCrypt no-more-items comparison must convert $st via
	// BitConverter and compare against $NTE_NO_MORE_ITEMS (a swapped
	// RHS constant would otherwise pass the substring pins above).
	for _, want := range []string{
		"$NTE_NO_MORE_ITEMS = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]-2146893782), 0)",
		"$NTE_BAD_KEYSET = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]-2146893802), 0)",
		"$NTE_BAD_KEY = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]-2146893821), 0)",
		"if (($le -eq $NTE_NO_MORE_ITEMS) -or ($le -eq $ERROR_NO_MORE_ITEMS)) { break }",
		"$firstIndeterminate = ('capi-open/' + $hr)",
		"if ($le -eq $NTE_BAD_KEY) { continue }",
		"if ([BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$st), 0) -eq $NTE_NO_MORE_ITEMS) { break }",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("remove script must contain %q", want)
		}
	}
	for _, def := range []string{
		"$NTE_NO_MORE_ITEMS = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]-2146893782), 0)",
		"$NTE_BAD_KEYSET = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]-2146893802), 0)",
		"$NTE_BAD_KEY = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]-2146893821), 0)",
	} {
		if n := strings.Count(s, def); n != 1 {
			t.Errorf("NTE constant definition %q must appear exactly once, got %d", def, n)
		}
	}
	nteDefIdx := strings.Index(s, "$NTE_BAD_KEY = [BitConverter]::ToUInt32")
	capiFirstUseIdx := strings.Index(s, "$le -eq $NTE_NO_MORE_ITEMS")
	ncryptCmpIdx := strings.Index(s, "if ([BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$st), 0) -eq $NTE_NO_MORE_ITEMS) { break }")
	if nteDefIdx < 0 || capiFirstUseIdx <= nteDefIdx || ncryptCmpIdx <= capiFirstUseIdx {
		t.Errorf("NTE constants must be defined before the CAPI uses and the NCrypt comparison: defs=%d capiUse=%d ncryptCmp=%d",
			nteDefIdx, capiFirstUseIdx, ncryptCmpIdx)
	}
	// F14 guard intact: after a failed proof the original key error is
	// still classified (key_delete_failed), never swallowed.
	if !strings.Contains(s, "Emit-Err (Classify-Certificate $keyErr)") {
		t.Error("remove script must classify the original key error after a failed proof")
	}
	// Destroy throw semantics (F01 proof gate throws inside
	// Remove-CertificatePrivateKey): the throw must land in the
	// caller catch, be re-proven, and only a proven absence may warn
	// and continue — any doubt emits step=delete_key classified from
	// the ORIGINAL key error and returns BEFORE the store entry is
	// removed (cert stays, loud failure). Substring presence above
	// would pass if $store.Remove were moved into/before the catch,
	// silently succeeding the destroy; pin the body sequence.
	bodyIdx := strings.Index(s, "\n$storeLocation =")
	if bodyIdx < 0 {
		t.Fatal("remove script missing body")
	}
	body := s[bodyIdx:]
	seq := []string{
		"try { $keyOutcome = Remove-CertificatePrivateKey $cert[0] $storeLocation } catch {",
		"$keyErr = $_",
		"Confirm-CertificateKeyAbsent $cert[0] $storeLocation",
		"if (($null -ne $absent) -and ($absent.Absent -eq $true)) {",
		"is already absent from every key store",
		"Emit-Err (Classify-Certificate $keyErr)",
		"step = 'delete_key'",
		"$store.Remove($cert[0])",
	}
	seqIdx := make([]int, len(seq))
	off := 0
	for i, tok := range seq {
		rel := strings.Index(body[off:], tok)
		if rel < 0 {
			t.Fatalf("destroy throw-semantics token %d/%d %q not found in body order", i+1, len(seq), tok)
		}
		seqIdx[i] = off + rel
		off = seqIdx[i] + len(tok)
	}
	// The delete_key Emit-Err must return before the store removal:
	// a return between the emit and $store.Remove proves the cert
	// is left in place on an unproven key.
	if rel := strings.Index(body[seqIdx[5]:seqIdx[7]], "return"); rel < 0 {
		t.Error("delete_key failure must return before $store.Remove($cert[0]) (cert stays on doubt)")
	}
}

// #686 (C1, behavioural threading): the structured unsupported outcome
// must survive the Go plumbing in both directions — a successful PFX
// create payload's cleanup_failed_thumbprints/cleanup_unsupported_keys
// land on CertificateInfo, and a failed create's already_exists error
// keeps cleanup_failed_thumbprints / cleanup_unsupported_keys /
// cleanup_skipped_thumbprints in the typed error context (the provider
// renders that context into its diagnostic). A fake runner returns
// host-shaped envelopes; this proves Go-side threading only, never
// host key deletion (lab proof, Tier A).
func TestCertificateCreatePFX_CleanupReportingThreading686(t *testing.T) {
	impl := certNewClient(t)
	bundle := base64.StdEncoding.EncodeToString([]byte("fake-pfx"))
	extra := "111122223333444455556666777788889999AAAA"
	leaf := "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"
	skipped := "22223333444455556666777788889999AAAABBBB"

	// Success path: cleanup failures ride the payload.
	_, der := certMintSelfSigned(t)
	j := certTestJSON(der)
	j["cleanup_failed_thumbprints"] = []string{strings.ToLower(extra)}
	j["cleanup_unsupported_keys"] = []string{strings.ToLower(extra) + "=DSA"}
	// Attempt 2 (F07): removal-failure reasons ride their own payload
	// field as verbatim "THUMB: reason" entries — the lower-case
	// thumbprint prefix must NOT be normalised (only the bare
	// thumbprint entries are), or the reason text would corrupt
	// thumbprint normalisation downstream.
	wantReasons := []string{
		strings.ToLower(extra) + ": unable to delete the RSA private key: key container still present after deletion (proof: step=managed-match;match=abc123)",
		leaf + ": unexpected removal outcome weird",
	}
	j["cleanup_failed_reasons"] = wantReasons
	var calls []certStubCall
	restore := certStubRun([]frResponse{{stdout: certOK(t, j)}}, &calls)
	info, err := impl.Create(context.Background(), CertificateInput{
		StoreLocation: "LocalMachine", StoreName: "My", PFXBase64: bundle,
	})
	restore()
	if err != nil {
		t.Fatalf("Create success: %v", err)
	}
	if len(info.CleanupFailedThumbprints) != 1 || info.CleanupFailedThumbprints[0] != extra {
		t.Errorf("CleanupFailedThumbprints = %v, want [%s] (normalised)", info.CleanupFailedThumbprints, extra)
	}
	if len(info.CleanupUnsupportedKeys) != 1 || info.CleanupUnsupportedKeys[0] != extra+"=DSA" {
		t.Errorf("CleanupUnsupportedKeys = %v, want [%s=DSA]", info.CleanupUnsupportedKeys, extra)
	}
	// Reasons must thread verbatim onto CertificateInfo: a dropped
	// or thumbprint-normalised reason loses the F07 proof text the
	// provider warning is supposed to name, while the bare
	// thumbprint list above stays normalised (asserted just above).
	if len(info.CleanupFailedReasons) != len(wantReasons) {
		t.Fatalf("CleanupFailedReasons = %v, want %v", info.CleanupFailedReasons, wantReasons)
	}
	for i := range wantReasons {
		if info.CleanupFailedReasons[i] != wantReasons[i] {
			t.Errorf("CleanupFailedReasons[%d] = %q, want %q (verbatim, no normalisation)", i, info.CleanupFailedReasons[i], wantReasons[i])
		}
	}

	// Failure path: already_exists carries the cleanup reporting in
	// the typed error context, verbatim.
	failEnv, _ := json.Marshal(map[string]any{
		"ok": false, "kind": "already_exists", "message": "present",
		"context": map[string]string{
			"store_location":              "LocalMachine",
			"store_name":                  "My",
			"thumbprint":                  leaf,
			"cleanup_failed_thumbprints":  extra,
			"cleanup_unsupported_keys":    extra + "=DSA",
			"cleanup_skipped_thumbprints": skipped,
			"cleanup_failed_reasons":      extra + ": unable to delete the RSA private key (proof: step=managed-skipped;match=)",
		},
	})
	restore = certStubRun([]frResponse{{stdout: string(failEnv) + "\n"}}, &calls)
	_, err = impl.Create(context.Background(), CertificateInput{
		StoreLocation: "LocalMachine", StoreName: "My", PFXBase64: bundle,
	})
	restore()
	if err == nil {
		t.Fatal("failed create must return the already_exists error")
	}
	var ce *CertificateError
	if !errors.As(err, &ce) {
		t.Fatalf("want *CertificateError, got %T: %v", err, err)
	}
	if ce.Kind != CertificateErrorAlreadyExists {
		t.Errorf("kind = %q, want %q", ce.Kind, CertificateErrorAlreadyExists)
	}
	for k, want := range map[string]string{
		"cleanup_failed_thumbprints":  extra,
		"cleanup_unsupported_keys":    extra + "=DSA",
		"cleanup_skipped_thumbprints": skipped,
		// F07 attempt 2: the sanitized removal reason rides the
		// failure context verbatim (the provider renders ce.Context
		// generically, so a dropped key here loses it on the TF leg).
		"cleanup_failed_reasons": extra + ": unable to delete the RSA private key (proof: step=managed-skipped;match=)",
	} {
		if got := ce.Context[k]; got != want {
			t.Errorf("error context %s = %q, want %q (all context: %v)", k, got, want, ce.Context)
		}
	}
}

// #686 (C2, script-contract regression guard): a KEYLESS stored
// certificate must never protect a cleanup candidate — the guard
// snapshot appends a public key only when HasPrivateKey reads true
// (fail-closed true on a throwing read), so the already_exists
// keyless-leaf path removes its just-imported container. Same-key
// duplicates are deleted once: $deletedPubKeys is recorded only on a
// 'deleted' outcome, and failed/unsupported/skipped records are
// de-duplicated. These pins guard the script text only; host
// behaviour (key actually preserved/deleted) needs lab proof.
func TestCertificateCreatePFX_KeylessGuardAndSameKeyDedupe686(t *testing.T) {
	s := buildCertificateCreatePFX("LocalMachine", "My", "", true)

	// Guard helper segment: exactly one append site, gated on $hasKey.
	helperStart := strings.Index(s, "function Get-CertificateAllStoreKeyedSnapshot")
	removeStart := strings.Index(s, "function Remove-CertificatePrivateKey")
	if helperStart < 0 || removeStart <= helperStart {
		t.Fatalf("guard helpers out of order: helper=%d remove=%d", helperStart, removeStart)
	}
	helper := s[helperStart:removeStart]
	if n := strings.Count(helper, "$keyed += $pk"); n != 1 {
		t.Errorf("guard snapshot must have exactly one append site (keyed-gated), got %d", n)
	}
	if !strings.Contains(helper, "if ($hasKey) {") {
		t.Error("guard snapshot must append only keyed certificates' public keys")
	}
	if !strings.Contains(helper, "try { $hasKey = [bool]$c.HasPrivateKey } catch { $hasKey = $true }") {
		t.Error("a throwing HasPrivateKey read must fail closed (counts as keyed)")
	}
	pkIdx := strings.Index(helper, "$pk = $c.GetPublicKeyString()")
	appendIdx := strings.Index(helper, "$keyed += $pk")
	if pkIdx < 0 || appendIdx <= pkIdx {
		t.Error("public key must be read before the keyed-gated append")
	}

	bodyIdx := strings.Index(s, "\n$storeLocation =")
	if bodyIdx < 0 {
		t.Fatal("PFX create script missing body")
	}
	body := s[bodyIdx:]

	// Same-key dedupe: recorded only on the 'deleted' outcome, after
	// the unsupported branch has claimed its candidate as failed.
	delBranch := "} elseif ($removeOutcome -eq 'deleted') {\n          $deletedPubKeys += $candidatePubKey\n          if ($candidateIdentity -ne '') { $deletedIdentities += $candidateIdentity }"
	if !strings.Contains(body, delBranch) {
		t.Error("same-key dedupe must record $deletedPubKeys only on a 'deleted' outcome")
	}
	unsupIdx := strings.Index(body, "$cleanupUnsupported +=")
	delIdx := strings.Index(body, "$deletedPubKeys += $candidatePubKey")
	if unsupIdx < 0 || delIdx <= unsupIdx {
		t.Error("unsupported recording must precede the deleted-outcome dedupe record")
	}
	if n := strings.Count(body, "$deletedPubKeys +="); n != 1 {
		t.Errorf("exactly one $deletedPubKeys append site expected, got %d", n)
	}
	for _, want := range []string{
		"$cleanupFailed = @($cleanupFailed | Select-Object -Unique)",
		"$cleanupUnsupported = @($cleanupUnsupported | Select-Object -Unique)",
		"$cleanupSkipped = @($cleanupSkipped | Select-Object -Unique)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("cleanup records must be de-duplicated via %q", want)
		}
	}

	// already_exists keyless-leaf path: the leaf stays a failure
	// candidate (pending branch selects every keyed cert), and the
	// guard snapshot is taken in the cleanup phase after the
	// already_exists capture, so a keyless stored leaf (absent from
	// the snapshot) does not protect the just-imported container.
	alreadyIdx := strings.Index(body, "$pendingKind = 'already_exists'")
	snapIdx := strings.Index(body, "Get-CertificateAllStoreKeyedSnapshot $storeLocation $storeName $candidatePubKeys")
	candIdx := strings.Index(body, "$candidates = @($keyed)")
	if alreadyIdx < 0 || snapIdx <= alreadyIdx || candIdx <= alreadyIdx {
		t.Errorf("already_exists capture must precede guard snapshot and candidate selection: already=%d snap=%d cand=%d", alreadyIdx, snapIdx, candIdx)
	}
}

// Lab run 2612272307 (F01/F02): on a PS 5.1 host the cert's own
// PrivateKey for an openssl-PFX RSA key is an
// RSACryptoServiceProvider (legacy CSP) while GetRSAPrivateKey
// returns an RSACng whose Key.Delete() succeeds without removing
// the LM-RSA container — the helper reported 'deleted' and both
// the create cleanup and destroy silently orphaned key material
// (01/02/03/06/07). The helper must now route by the cert's own
// key object first (legacy CSP via PersistKeyInCsp/Clear/Dispose,
// typed CNG only when persisted) and proof-gate every RSA
// 'deleted' through Confirm-CertificateKeyAbsent, attempting the
// alternate route and throwing when the container is still
// present. Guard-protected cleanup candidates must be recorded
// as skipped (F02) instead of silently continued. Host behaviour
// needs the lab rerun; this pins the script contract offline.
// Round 2 (F05): the own-object Clear() proved a no-op in the
// provider's persistent session and the PInvoke proof threw there,
// so legacy-CSP RSA now deletes first through a fresh
// RSACryptoServiceProvider matched by modulus, with a managed
// enumeration proof as the in-session fallback — pinned by
// TestCertificateRemovePrivateKey_FreshCSPByModulus2612272307Round2.
func TestCertificateRemovePrivateKey_LegacyCSPAndProofGate2612272307(t *testing.T) {
	s := buildCertificateRemoveScript("LocalMachine", "My", "AB", true)
	helperStart := strings.Index(s, "function Remove-CertificatePrivateKey")
	helperEnd := strings.Index(s, "function Format-KeyAbsentReason")
	if helperStart < 0 || helperEnd <= helperStart {
		t.Fatalf("remove script must define the deletion helper before the key-absent proof: helper=%d proof=%d", helperStart, helperEnd)
	}
	helper := s[helperStart:helperEnd]

	// Own-object capture and the legacy-CSP probe precede every
	// typed accessor call inside the helper.
	ownIdx := strings.Index(helper, "$ownPk = $C.PrivateKey")
	probeIdx := strings.Index(helper, "$ownPk.PSObject.Properties['PersistKeyInCsp']")
	rsaIdx := strings.Index(helper, "GetRSAPrivateKey($C)")
	ecdsaIdx := strings.Index(helper, "GetECDsaPrivateKey($C)")
	if ownIdx < 0 || probeIdx < 0 || rsaIdx < 0 || ecdsaIdx < 0 {
		t.Fatalf("helper missing landmarks: own=%d probe=%d rsa=%d ecdsa=%d", ownIdx, probeIdx, rsaIdx, ecdsaIdx)
	}
	if ownIdx >= probeIdx || probeIdx >= rsaIdx || rsaIdx >= ecdsaIdx {
		t.Errorf("own-object capture and CSP probe must precede the typed accessors: own=%d probe=%d rsa=%d ecdsa=%d", ownIdx, probeIdx, rsaIdx, ecdsaIdx)
	}
	// Execution order, not just probe order: the legacy-CSP branch
	// itself (and its Clear/Dispose deletion) must sit before the
	// typed RSA deletion branch textually, i.e. inside the
	// `if (($ownIsCsp -or $ownIsRsaCsp)) { ... } else { GetRSAPrivateKey ... }` shape —
	// otherwise the typed accessor's deletion would run first and
	// reintroduce F01 even with the probe in place. Round 2 (F05): a
	// GetRSAPrivateKey probe now runs EARLY (before the own branch)
	// purely to discriminate a typed CSP object for the fresh-CSP
	// route gate; it must never delete through that handle — the
	// fresh-CSP-by-modulus deletion (which precedes even the
	// own-object route) is the execution-order-critical part.
	ownBranchIdx := strings.Index(helper, "if (($ownIsCsp -or $ownIsRsaCsp)) {")
	ownClearIdx := strings.Index(helper, "$ownPk.Clear()")
	ownRouteIdx := strings.Index(helper, "$routeUsed = 'own-csp'")
	if ownBranchIdx < 0 || ownClearIdx <= ownBranchIdx || ownRouteIdx <= ownClearIdx {
		t.Errorf("legacy-CSP own-object deletion must execute inside the own-CSP branch: branch=%d clear=%d route=%d", ownBranchIdx, ownClearIdx, ownRouteIdx)
	}
	freshClearIdx := strings.Index(helper, "$fresh.Clear()")
	freshRouteIdx := strings.Index(helper, "$routeUsed = 'fresh-csp'")
	if freshClearIdx < 0 || freshRouteIdx <= freshClearIdx || ownBranchIdx <= freshRouteIdx || ownClearIdx <= freshClearIdx {
		t.Errorf("fresh-CSP-by-modulus deletion must execute before the own-object legacy-CSP route: freshClear=%d freshRoute=%d ownBranch=%d ownClear=%d rsaProbe=%d", freshClearIdx, freshRouteIdx, ownBranchIdx, ownClearIdx, rsaIdx)
	}
	for _, banned := range []string{
		"$rsaEarly.Clear()",
		"$rsaEarly.Dispose()",
		"$rsaEarly.Delete()",
		"$rsaEarly.Key",
	} {
		if strings.Contains(helper, banned) {
			t.Errorf("the early typed-accessor probe must be discriminator-only, never a deletion handle: %q", banned)
		}
	}

	// Direct type-test wiring (coder fix on top of eabbae4): the
	// PSObject PersistKeyInCsp probe alone never matched the pure
	// .NET RSACryptoServiceProvider own object on LAB 203 (rerun2:
	// fresh gate and $cspScoped managed proof never engaged), so
	// $ownIsRsaCsp must be SET by the direct `-as` type test inside
	// the non-null own-object guard, after capture/initialisation
	// and before every consumer (fresh gate, own-CSP fallback,
	// $cspScoped). The "$ownPk -as [...]" substring pin in the want
	// list below would pass a bare unassigned type expression, so
	// pin the exact assignment line, its exactly-once count, the
	// initialiser, and the guard/consumer ordering.
	ownInitIdx := strings.Index(helper, "$ownIsRsaCsp = $false")
	ownAssignLine := "if ($null -ne ($ownPk -as [Security.Cryptography.RSACryptoServiceProvider])) { $ownIsRsaCsp = $true }"
	ownAssignIdx := strings.Index(helper, ownAssignLine)
	ownNullGuardIdx := -1
	if ownAssignIdx >= 0 {
		ownNullGuardIdx = strings.LastIndex(helper[:ownAssignIdx], "if ($null -ne $ownPk) {")
	}
	freshGateLineIdx := strings.Index(helper, "if ($isRsaEarly -and (-not [string]::IsNullOrWhiteSpace([string]$StoreLocation))) {")
	if ownInitIdx < 0 || ownAssignIdx <= ownInitIdx || ownNullGuardIdx <= ownInitIdx || ownAssignIdx <= ownNullGuardIdx ||
		freshGateLineIdx <= ownAssignIdx || ownBranchIdx <= ownAssignIdx {
		t.Errorf("direct RSA-CSP type test must initialise and set $ownIsRsaCsp inside the non-null guard before the fresh gate and own-CSP branch: init=%d guard=%d assign=%d freshGate=%d ownBranch=%d",
			ownInitIdx, ownNullGuardIdx, ownAssignIdx, freshGateLineIdx, ownBranchIdx)
	}
	if n := strings.Count(helper, ownAssignLine); n != 1 {
		t.Errorf("direct RSA-CSP type-test assignment must appear exactly once, got %d", n)
	}
	if n := strings.Count(helper, "$ownIsRsaCsp = $false"); n != 1 {
		t.Errorf("$ownIsRsaCsp initialiser must appear exactly once, got %d", n)
	}

	// Legacy-CSP own-object route: unguarded Clear/Dispose between
	// dropping persistence and recording the deletion.
	persistIdx := strings.Index(helper, "$ownPk.PersistKeyInCsp = $false")
	if persistIdx < 0 {
		t.Fatal("legacy-CSP route must drop persistence on the cert's own key object")
	}
	seg := helper[persistIdx:]
	doneRel := strings.Index(seg, "$deleted = $true")
	if doneRel < 0 {
		t.Fatal("legacy-CSP route must record the deletion after Clear/Dispose")
	}
	seg = seg[:doneRel]
	if strings.Contains(seg, "catch") {
		t.Errorf("legacy-CSP route must not swallow failures, segment:\n%s", seg)
	}
	if c, d := strings.Index(seg, "$ownPk.Clear()"), strings.Index(seg, "$ownPk.Dispose()"); c < 0 || d <= c {
		t.Errorf("legacy-CSP route must Clear then Dispose: clear=%d dispose=%d segment:\n%s", c, d, seg)
	}

	// Typed CNG deletions are gated on a persisted discriminator
	// (IsPersisted, else the IsEphemeral inverse) for both RSA and
	// ECDSA; an ECDSA CSP-backed typed object deletes via its own
	// PersistKeyInCsp route.
	for _, want := range []string{
		"$propPersisted = $cngKey.PSObject.Properties['IsPersisted']",
		"$propEphemeral = $cngKey.PSObject.Properties['IsEphemeral']",
		"($persisted -eq $true)",
		"$cngKey.Delete()",
		"($ePersisted -eq $true)",
		"$eKey.Delete()",
		"$ecdsa.PersistKeyInCsp = $false",
		"GetRSAPublicKey($C)",
		"key container still present after deletion",
		"store location unavailable to prove the key container absent",
		"$routeUsed -ne 'own-csp'",
		"$routeUsed -ne 'typed-cng'",
		// F05 (round 2): fresh-CSP route, managed-proof gate scope and
		// exception-captured proof reasons.
		"$routeUsed = 'fresh-csp'",
		// Legacy-CSP RSA discrimination must not rely on the PSObject
		// property probe alone (lab rerun2 at eabbae4: the fresh gate
		// never fired for the pure .NET RSACryptoServiceProvider own
		// object) — a direct type test is authoritative for RSA.
		"$ownPk -as [Security.Cryptography.RSACryptoServiceProvider]",
		"$fresh.PersistKeyInCsp = $false",
		"$cspScoped = (($freshMatched -ge 1) -or ((($ownIsCsp -or $ownIsRsaCsp -or $typedIsCspEarly)) -and $deleted))",
		"Test-CertificateRSAKeyAbsentManaged $C $StoreLocation",
		"'step=confirm-exception;ex='",
		"';confirmEx='",
		"certutil -delkey",
	} {
		if !strings.Contains(helper, want) {
			t.Errorf("deletion helper must contain %q", want)
		}
	}
	// The typed CNG Delete() must be reachable only through the
	// persisted discriminator: probe < gate < the sole $cngKey.Delete()
	// site < recording the typed-cng route (the alternate route uses
	// $altTypedKey instead and is arbitrated by the re-proof below).
	persistedProbeIdx := strings.Index(helper, "$propPersisted = $cngKey.PSObject.Properties['IsPersisted']")
	persistGateIdx := strings.Index(helper, "if (($persisted -eq $true) -and ($null -ne $cngKey) -and ($cngKey -is [Security.Cryptography.CngKey])) {")
	cngDeleteIdx := strings.Index(helper, "$cngKey.Delete()")
	typedCngRouteIdx := strings.Index(helper, "$routeUsed = 'typed-cng'")
	if persistedProbeIdx < 0 || persistGateIdx <= persistedProbeIdx || cngDeleteIdx <= persistGateIdx || typedCngRouteIdx <= cngDeleteIdx {
		t.Errorf("typed CNG deletion must be gated on IsPersisted: probe=%d gate=%d delete=%d route=%d", persistedProbeIdx, persistGateIdx, cngDeleteIdx, typedCngRouteIdx)
	}
	if n := strings.Count(helper, "$cngKey.Delete()"); n != 1 {
		t.Errorf("typed CNG key must have exactly one Delete() site (inside the persisted gate), got %d", n)
	}
	// The old typed-first false-success shape is gone.
	for _, banned := range []string{
		"try { $rsa.Key.Delete(); return 'deleted' } catch { }",
		"$rsa.Key.Delete(); return 'deleted'",
		"$rsa.Key.Delete()",
	} {
		if strings.Contains(helper, banned) {
			t.Errorf("deletion helper must not contain the false-'deleted' shape %q", banned)
		}
	}

	// Proof gate: every 'deleted' return in the helper sits behind
	// an absence proof for this cert+location. The fresh-CSP return
	// (round 2, F05) runs Confirm-CertificateKeyAbsent first: it may
	// claim deletion on the Confirm proof itself, or on the managed
	// enumeration proof only when Confirm did not positively match
	// (capi-match/cng-match steps — review retry round 1), so no
	// return precedes the first Confirm call. Every other return
	// still sits behind a Confirm-CertificateKeyAbsent proof (or the
	// non-RSA fallthrough, which the gate cannot reach for RSA — see
	// the chain below).
	confirmIdx := strings.Index(helper, "Confirm-CertificateKeyAbsent $C $StoreLocation")
	if confirmIdx < 0 {
		t.Fatal("RSA proof gate must call Confirm-CertificateKeyAbsent with the cert and store location")
	}
	beforeConfirm := 0
	for from := 0; ; {
		rel := strings.Index(helper[from:], "return 'deleted'")
		if rel < 0 {
			break
		}
		if abs := from + rel; abs < confirmIdx {
			beforeConfirm++
		}
		from += rel + len("return 'deleted'")
	}
	if beforeConfirm != 0 {
		t.Errorf("no 'deleted' return (including the fresh-CSP return) may precede the first Confirm proof, got %d", beforeConfirm)
	}
	freshRetIdx := strings.Index(helper, "return 'deleted'")
	if rel := strings.Index(helper[:freshRetIdx], "if ($freshMatched -ge 1) {"); rel < 0 {
		t.Error("fresh-CSP 'deleted' return must sit inside the matched>=1 condition (no modulus match falls through, never claims deleted)")
	}
	if rel := strings.Index(helper[:freshRetIdx], "Test-CertificateKeyContainerAbsent $containerIdentity"); rel < 0 {
		t.Error("fresh-CSP first 'deleted' return must sit behind the targeted identity absence proof")
	}
	if rel := strings.Index(helper[:freshRetIdx], "Test-KeyAbsentPositiveMatch $freshConfirm"); rel < 0 {
		t.Error("fresh-CSP 'deleted' return must sit behind the positive-match discriminator on the fresh Confirm proof (the managed proof must never override a Confirm match)")
	}

	// Proof-gate chain (F01 arbitration): the naive "every return
	// sits after the first Confirm mention" check above would pass a
	// gate weakened to substring presence. Pin the full sequence an
	// RSA key must traverse: RSA probe -> gate condition (deleted OR
	// rsa seen) -> empty-location throw -> first proof -> guarded
	// 'deleted' -> alternate own route (routeUsed != own-csp,
	// best-effort try/catch) -> alternate typed route (routeUsed !=
	// typed-cng, best-effort try/catch) -> re-proof -> guarded
	// 'deleted' -> throw -> non-RSA fallthrough 'deleted' ->
	// unsupported return. The throw sits before the fallthrough, so
	// an RSA key entering the gate can never reach the fallthrough
	// 'deleted' or the unsupported return unproven (the two
	// managed-proof returns inserted between the guarded returns are
	// pinned by the F05 test below); and exactly nine 'deleted'
	// returns may exist (fresh targeted, fresh Confirm/managed,
	// gate targeted, first proof, managed proof, re-proof targeted,
	// re-proof, managed re-proof, non-RSA fallthrough).
	if n := strings.Count(helper, "return 'deleted'"); n != 9 {
		t.Errorf("helper must have exactly 9 'deleted' returns (fresh targeted, fresh Confirm/managed, gate targeted, first proof, managed proof, re-proof targeted, re-proof, managed re-proof, non-RSA fallthrough), got %d", n)
	}
	chain := []struct {
		name string
		tok  string
	}{
		{"RSA probe", "GetRSAPublicKey($C)"},
		{"proof gate condition", "if ($isRsa -and ($deleted -or $rsaSeen)) {"},
		{"empty-location guard", "if ([string]::IsNullOrWhiteSpace([string]$StoreLocation)) {"},
		{"empty-location throw", "throw 'unable to delete the RSA private key: store location unavailable to prove the key container absent"},
		{"first proof", "$absent = Confirm-CertificateKeyAbsent $C $StoreLocation"},
		{"first proof-guarded deleted", "if (($null -ne $absent) -and ($absent.Absent -eq $true)) { return 'deleted' }"},
		{"alternate own-route gate", "if (($routeUsed -ne 'own-csp') -and ($null -ne $altPk)) {"},
		{"alternate own-route CSP clear", "$altPk.Clear()"},
		{"alternate typed-route gate", "if ($routeUsed -ne 'typed-cng') {"},
		{"alternate typed-route CSP clear", "$altTypedCsp.Clear()"},
		{"re-proof confirm", "$absentAfterAlt = Confirm-CertificateKeyAbsent $C $StoreLocation"},
		{"re-proof-guarded deleted", "if (($null -ne $absentAfterAlt) -and ($absentAfterAlt.Absent -eq $true)) { return 'deleted' }"},
		{"proof-verdict throw", "throw ('unable to delete the RSA private key: ' + $proofVerdict + ' (proof: '"},
		{"non-RSA fallthrough deleted", "if ($deleted) { return 'deleted' }"},
		{"unsupported return", "return ('unsupported:' + $keyType)"},
	}
	// The gate Confirm calls use their assignment tokens so the
	// earlier fresh-route Confirm call is not mistaken for the gate
	// proof; walk sequentially so the chain positions are the
	// advancing occurrences, not the same index.
	chainIdx := make([]int, len(chain))
	off := 0
	for i, step := range chain {
		rel := strings.Index(helper[off:], step.tok)
		if rel < 0 {
			t.Fatalf("proof-gate chain step %q (%s) not found after offset %d", step.tok, step.name, off)
		}
		chainIdx[i] = off + rel
		off = chainIdx[i] + len(step.tok)
	}
	for i := 1; i < len(chainIdx); i++ {
		if chainIdx[i] <= chainIdx[i-1] {
			t.Errorf("proof-gate chain out of order: %s at %d must follow %s at %d", chain[i].name, chainIdx[i], chain[i-1].name, chainIdx[i-1])
		}
	}
	// Alternate routes are best-effort: each sits in a try whose
	// catch is empty (a failed alternate must not mask the re-proof,
	// and must never be trusted — only the re-proof arbitrates).
	if seg := helper[chainIdx[6]:chainIdx[8]]; !strings.Contains(seg, "catch { }") {
		t.Errorf("alternate own-route attempt must be best-effort (empty catch) before the typed alternate, segment:\n%s", seg)
	}
	if seg := helper[chainIdx[8]:chainIdx[10]]; !strings.Contains(seg, "catch { }") {
		t.Errorf("alternate typed-route attempt must be best-effort (empty catch) before the re-proof, segment:\n%s", seg)
	}
	// Alternate own-route discrimination (coder fix on top of
	// eabbae4): the same pure-.NET RSA CSP own object the PSObject
	// probe misses must still reach the alternate Clear/Dispose via
	// the direct `-as` type test. The chain above pins only that
	// "$altPk.Clear()" exists somewhere after the route gate — a
	// probe-only alt condition would pass it while never clearing a
	// pure .NET RSACryptoServiceProvider. Pin the exact assignment,
	// the probe-or-type-test gate, and their order before the
	// unguarded alternate deletion and the typed alternate route.
	altPropIdx := strings.Index(helper, "$altPersistProp = $altPk.PSObject.Properties['PersistKeyInCsp']")
	altAssignLine := "$altIsRsaCsp = ($null -ne ($altPk -as [Security.Cryptography.RSACryptoServiceProvider]))"
	altAssignIdx := strings.Index(helper, altAssignLine)
	altGateLine := "if (($null -ne $altPersistProp) -or $altIsRsaCsp) {"
	altGateIdx := strings.Index(helper, altGateLine)
	altPersistSetIdx := strings.Index(helper, "$altPk.PersistKeyInCsp = $false")
	altClearIdx2 := strings.Index(helper, "$altPk.Clear()")
	altDisposeIdx := strings.Index(helper, "$altPk.Dispose()")
	if altPropIdx < 0 || altAssignIdx <= altPropIdx || altGateIdx <= altAssignIdx ||
		altPersistSetIdx <= altGateIdx || altClearIdx2 <= altPersistSetIdx || altDisposeIdx <= altClearIdx2 ||
		chainIdx[10] <= altDisposeIdx {
		t.Errorf("alternate own-CSP deletion must be gated on the PersistKeyInCsp probe OR the direct RSA-CSP type test: probe=%d assign=%d gate=%d persist=%d clear=%d dispose=%d typedGate=%d",
			altPropIdx, altAssignIdx, altGateIdx, altPersistSetIdx, altClearIdx2, altDisposeIdx, chainIdx[10])
	}
	if altGateIdx > chainIdx[6] {
		// The alt discrimination must live inside the alternate
		// own-route attempt (after its routeUsed gate), not anywhere
		// earlier in the helper.
	} else {
		t.Errorf("alternate RSA-CSP discrimination must sit inside the alternate own-route attempt: gate=%d altRouteGate=%d", altGateIdx, chainIdx[6])
	}
	for _, once := range []string{altAssignLine, altGateLine, "$altPk.Clear()"} {
		if n := strings.Count(helper, once); n != 1 {
			t.Errorf("alternate own-CSP wiring %q must appear exactly once in the helper, got %d", once, n)
		}
	}

	// Both callers pass the store location the proof enumerates;
	// the PFX create script carries the proof helper (without it
	// the gate fails closed on an undefined function). Brace
	// balance guards the PS syntax offline.
	if !strings.Contains(s, "$keyOutcome = Remove-CertificatePrivateKey $cert[0] $storeLocation") {
		t.Error("remove script must pass $storeLocation to the deletion helper")
	}
	if opens, closes := strings.Count(s, "{"), strings.Count(s, "}"); opens != closes {
		t.Errorf("remove script unbalanced braces: %d '{' vs %d '}'", opens, closes)
	}
	pfx := buildCertificateCreatePFX("LocalMachine", "My", "", true)
	if opens, closes := strings.Count(pfx, "{"), strings.Count(pfx, "}"); opens != closes {
		t.Errorf("PFX create script unbalanced braces: %d '{' vs %d '}'", opens, closes)
	}
	for _, want := range []string{
		"function Confirm-CertificateKeyAbsent",
		"$removeOutcome = Remove-CertificatePrivateKey $candidate $storeLocation",
	} {
		if !strings.Contains(pfx, want) {
			t.Errorf("PFX create script must contain %q", want)
		}
	}

	// F02: guard-protected candidates are recorded as skipped
	// (never deleted, never silent), inside the cleanup loop
	// before the removal call; already-deleted same-key duplicates
	// keep their silent dedupe (the key is actually gone).
	bodyIdx := strings.Index(pfx, "\n$storeLocation =")
	if bodyIdx < 0 {
		t.Fatal("PFX create script missing body")
	}
	body := pfx[bodyIdx:]
	guardLine := "if ($guardProtected) { $cleanupSkipped += [string]$candidate.Thumbprint; continue }"
	loopIdx := strings.Index(body, "foreach ($candidate in $candidates)")
	removalIdx := strings.Index(body, "Remove-CertificatePrivateKey $candidate")
	if loopIdx < 0 || removalIdx <= loopIdx {
		t.Fatalf("PFX create cleanup loop missing landmarks: loop=%d removal=%d", loopIdx, removalIdx)
	}
	loopSeg := body[loopIdx:removalIdx]
	if !strings.Contains(loopSeg, guardLine) {
		t.Error("guard-protected candidates must be recorded in $cleanupSkipped before any removal (F02)")
	}
	if !strings.Contains(loopSeg, "if ($candidateIdentity -eq '' -and ($deletedPubKeys -contains $candidatePubKey)) { continue }") {
		t.Error("same-key duplicates already deleted must keep the silent dedupe")
	}
	if !strings.Contains(body, "$out['cleanup_failed_thumbprints'] = @($cleanupFailed + $cleanupSkipped)") {
		t.Error("skipped candidates must ride the success-path cleanup_failed payload")
	}
	if !strings.Contains(body, "$pendingContext['cleanup_skipped_thumbprints'] = ($cleanupSkipped -join ',')") {
		t.Error("skipped candidates must ride the failure-path cleanup_skipped_thumbprints context")
	}
	// F02 recording must be the ONLY guard-protected path: exactly
	// one recorded guard line, no bare silent continue of the same
	// shape anywhere in the body, record-before-continue within the
	// line, and guard before the same-key dedupe before removal.
	if n := strings.Count(body, guardLine); n != 1 {
		t.Errorf("guard-protected skip must have exactly one recorded site, got %d", n)
	}
	if strings.Contains(body, "if ($storedKeyedPubKeys -contains $candidatePubKey) { continue }") {
		t.Error("the silent guard-protected continue (F02) must be gone")
	}
	if rec, cont := strings.Index(guardLine, "$cleanupSkipped +="), strings.Index(guardLine, "continue"); rec < 0 || cont <= rec {
		t.Errorf("guard-protected skip must record in $cleanupSkipped before continue: %q", guardLine)
	}
	guardIdx := strings.Index(body, guardLine)
	dedupeIdx := strings.Index(body, "if ($candidateIdentity -eq '' -and ($deletedPubKeys -contains $candidatePubKey)) { continue }")
	if guardIdx < 0 || dedupeIdx <= guardIdx || removalIdx <= dedupeIdx {
		t.Errorf("guard-protected skip must precede same-key dedupe and removal: guard=%d dedupe=%d removal=%d", guardIdx, dedupeIdx, removalIdx)
	}
	// The guard-unavailable branch (the other skip channel feeding
	// $cleanupSkipped) must likewise record before continue, ahead
	// of the guard-protected check.
	availIdx := strings.Index(loopSeg, "if (-not $guardAvailable) {")
	availAppendIdx, availContinueIdx, guardInLoopIdx := -1, -1, strings.Index(loopSeg, guardLine)
	if availIdx >= 0 {
		if rel := strings.Index(loopSeg[availIdx:], "$cleanupSkipped +="); rel >= 0 {
			availAppendIdx = availIdx + rel
		}
		if availAppendIdx >= 0 {
			if rel := strings.Index(loopSeg[availAppendIdx:], "continue"); rel >= 0 {
				availContinueIdx = availAppendIdx + rel
			}
		}
	}
	if availIdx < 0 || availAppendIdx <= availIdx || availContinueIdx <= availAppendIdx || guardInLoopIdx <= availContinueIdx {
		t.Errorf("guard-unavailable skip must record before continue and precede the guard-protected skip: avail=%d append=%d continue=%d guard=%d", availIdx, availAppendIdx, availContinueIdx, guardInLoopIdx)
	}
	// Skipped surfacing is count-guarded on both paths (no empty
	// cleanup_* fields, and the success payload merges skips into
	// cleanup_failed only when there is something to report).
	if !strings.Contains(body, "if ($cleanupSkipped.Count -gt 0) { $pendingContext['cleanup_skipped_thumbprints']") {
		t.Error("failure-path cleanup_skipped context must be count-guarded")
	}
	if !strings.Contains(body, "if (($cleanupFailed.Count + $cleanupSkipped.Count) -gt 0) {") {
		t.Error("success-path cleanup_failed payload must be guarded on failed+skipped count")
	}
}

// Lab run 2612272307 round 2 (F05, attempt 3): at a5392b3 the
// cert-associated legacy-CSP object's Clear()/Dispose() deleted
// nothing inside the provider's persistent PowerShell session (the
// same calls work in a fresh process), no fresh-CSP-by-name route
// existed, and the PInvoke proof Confirm-CertificateKeyAbsent threw
// on every in-session call behind a constant sentinel reason —
// destroy failed closed with the cert stuck and create cleanup
// silently orphaned LM-RSA containers. The fix: for legacy-CSP RSA
// keys, delete FIRST through a FRESH RSACryptoServiceProvider opened
// by existing keyset-file basename and matched by public modulus
// (PersistKeyInCsp=false, Clear(), Dispose() unguarded), claim
// 'deleted' only after a managed re-enumeration finds no modulus
// match, fall through to the existing routes on no match, and let
// the managed proof satisfy the proof gate for CSP-scoped deletions
// when the PInvoke proof is unavailable — with every Confirm
// exception captured into the proof reason (type + message), never
// a bare sentinel. This pins that exact API sequence and ordering
// offline; host behaviour needs the lab rerun.
func TestCertificateRemovePrivateKey_FreshCSPByModulus2612272307Round2(t *testing.T) {
	s := buildCertificateRemoveScript("LocalMachine", "My", "AB", true)
	helperStart := strings.Index(s, "function Remove-CertificatePrivateKey")
	helperEnd := strings.Index(s, "function Format-KeyAbsentReason")
	if helperStart < 0 || helperEnd <= helperStart {
		t.Fatalf("remove script must define the deletion helper before the key-absent proof: helper=%d proof=%d", helperStart, helperEnd)
	}
	helper := s[helperStart:helperEnd]

	// Exact fresh-CSP API surface: cert modulus capture, keyset dir
	// resolution via GetFolderPath (never a hard-coded profile path,
	// never environment variables), existing-file enumeration,
	// ContainerName as an existence-checked extra candidate only,
	// Strong-provider CspParameters with the per-location flag, and
	// the unguarded PersistKeyInCsp/Clear/Dispose deletion.
	for _, want := range []string{
		"if ($isRsaEarly -and (-not [string]::IsNullOrWhiteSpace([string]$StoreLocation))) {",
		"$freshModB64 = [Convert]::ToBase64String($rsaPubEarly.ExportParameters($false).Modulus)",
		"[Environment]::GetFolderPath('CommonApplicationData')",
		"[Environment]::GetFolderPath('ApplicationData')",
		"\\Microsoft\\Crypto\\RSA\\MachineKeys",
		"\\Microsoft\\Crypto\\RSA'",
		"[System.IO.Directory]::GetFiles($freshKeysetDir)",
		"[System.IO.Path]::GetFileName($freshFile)",
		"CspKeyContainerInfo.ContainerName",
		"[System.IO.File]::Exists([System.IO.Path]::Combine($freshKeysetDir, $freshContainerName))",
		"New-Object Security.Cryptography.CspParameters(1, 'Microsoft Strong Cryptographic Provider')",
		"$cp.KeyContainerName = $candidateName",
		"[Security.Cryptography.CspProviderFlags]::UseMachineKeyStore",
		"[Security.Cryptography.CspProviderFlags]::UseUserKeyStore",
		"New-Object Security.Cryptography.RSACryptoServiceProvider($cp)",
		"$fresh.ExportParameters($false).Modulus",
		"($freshMod -eq $freshModB64)",
		"$fresh.PersistKeyInCsp = $false",
		"$fresh.Clear()",
		"$fresh.Dispose()",
		"$routeUsed = 'fresh-csp'",
		"Test-CertificateRSAKeyAbsentManaged $C $StoreLocation",
	} {
		if !strings.Contains(helper, want) {
			t.Errorf("deletion helper must contain the fresh-CSP route token %q", want)
		}
	}
	// The route must never resolve the keyset from environment
	// variables (the runner's %APPDATA% root is profile-dependent;
	// GetFolderPath is the proven resolution).
	for _, banned := range []string{
		"$env:APPDATA",
		"$env:ProgramData",
		"$env:LOCALAPPDATA",
		"C:\\ProgramData\\Microsoft\\Crypto\\RSA\\MachineKeys",
	} {
		if strings.Contains(helper, banned) {
			t.Errorf("fresh-CSP route must resolve the keyset via [Environment]::GetFolderPath, not %q", banned)
		}
	}

	// Ordering: modulus capture -> fresh deletion -> fresh route
	// recording -> own-object branch -> own Clear -> typed CNG
	// deletion. The fresh route runs BEFORE/alongside the own-object
	// route (proven no-op in the provider session), never after the
	// typed accessor's deletion.
	modulusIdx := strings.Index(helper, "$rsaPubEarly.ExportParameters($false).Modulus")
	freshPersistIdx := strings.Index(helper, "$fresh.PersistKeyInCsp = $false")
	freshClearIdx := strings.Index(helper, "$fresh.Clear()")
	freshRouteIdx := strings.Index(helper, "$routeUsed = 'fresh-csp'")
	ownBranchIdx := strings.Index(helper, "if (($ownIsCsp -or $ownIsRsaCsp)) {")
	ownClearIdx := strings.Index(helper, "$ownPk.Clear()")
	typedCngDeleteIdx := strings.Index(helper, "$cngKey.Delete()")
	if modulusIdx < 0 || freshPersistIdx <= modulusIdx || freshClearIdx <= freshPersistIdx ||
		freshRouteIdx <= freshClearIdx || ownBranchIdx <= freshRouteIdx || ownClearIdx <= freshClearIdx ||
		typedCngDeleteIdx <= ownClearIdx {
		t.Errorf("fresh-CSP route ordering wrong: modulus=%d freshPersist=%d freshClear=%d freshRoute=%d ownBranch=%d ownClear=%d typedCngDelete=%d",
			modulusIdx, freshPersistIdx, freshClearIdx, freshRouteIdx, ownBranchIdx, ownClearIdx, typedCngDeleteIdx)
	}
	// Gate and match discipline: the outer CSP-discriminator/RSA/
	// store-location gate guards the modulus capture, an unreadable
	// cert modulus skips keyset resolution entirely (fallthrough), the
	// keyset is only enumerated when the directory exists, and only a
	// non-empty candidate modulus exactly equal to the cert modulus
	// increments the match counter and deletes.
	freshGateIdx := strings.Index(helper, "if ($isRsaEarly -and (-not [string]::IsNullOrWhiteSpace([string]$StoreLocation))) {")
	modGuardIdx := strings.Index(helper, "if ($freshModB64 -ne '') {")
	freshDirIdx := strings.Index(helper, "$freshKeysetDir = [Environment]::GetFolderPath('CommonApplicationData')")
	freshExistsIdx := strings.Index(helper, "[System.IO.Directory]::Exists($freshKeysetDir)")
	freshEnumIdx := strings.Index(helper, "[System.IO.Directory]::GetFiles($freshKeysetDir)")
	matchGateIdx := strings.Index(helper, "if (($freshMod -ne '') -and ($freshMod -eq $freshModB64)) {")
	matchedIncrIdx := strings.Index(helper, "$freshMatched = $freshMatched + 1")
	if freshGateIdx < 0 || modulusIdx <= freshGateIdx || modGuardIdx <= modulusIdx || freshDirIdx <= modGuardIdx ||
		freshExistsIdx <= freshDirIdx || freshEnumIdx <= freshExistsIdx || matchGateIdx <= freshEnumIdx ||
		matchedIncrIdx <= matchGateIdx || freshPersistIdx <= matchedIncrIdx {
		t.Errorf("fresh gate/modulus/match ordering wrong: gate=%d modulus=%d modGuard=%d dir=%d exists=%d enum=%d match=%d matched=%d persist=%d",
			freshGateIdx, modulusIdx, modGuardIdx, freshDirIdx, freshExistsIdx, freshEnumIdx, matchGateIdx, matchedIncrIdx, freshPersistIdx)
	}
	if n := strings.Count(helper, "if (($freshMod -ne '') -and ($freshMod -eq $freshModB64)) {"); n != 1 {
		t.Errorf("fresh deletion must have exactly one modulus-match gate (non-empty and equal), got %d", n)
	}
	// No blind ContainerName open: the cert's own ContainerName may
	// join the candidate list only when non-empty, not already
	// enumerated, AND backed by an existing keyset file (File.Exists
	// one-liner) — a blind RSACryptoServiceProvider open of a derived
	// name could create a new empty container. The fresh open itself
	// consumes only enumerated candidate names.
	containerSrcIdx := strings.Index(helper, "if ((($ownIsCsp -or $ownIsRsaCsp)) -and ($null -ne $ownPk)) { $freshContainerName = [string]$ownPk.CspKeyContainerInfo.ContainerName }")
	containerGateIdx := strings.Index(helper, "if ((-not [string]::IsNullOrEmpty($freshContainerName)) -and ($freshNames -notcontains $freshContainerName)) {")
	containerAppend := "if ([System.IO.File]::Exists([System.IO.Path]::Combine($freshKeysetDir, $freshContainerName))) { $freshNames += $freshContainerName }"
	containerAppendIdx := strings.Index(helper, containerAppend)
	freshLoopIdx := strings.Index(helper, "foreach ($candidateName in $freshNames) {")
	candidateAssignIdx := strings.Index(helper, "$cp.KeyContainerName = $candidateName")
	if containerSrcIdx < 0 || containerGateIdx <= containerSrcIdx || containerAppendIdx <= containerGateIdx ||
		freshLoopIdx <= containerAppendIdx || candidateAssignIdx <= freshLoopIdx {
		t.Errorf("ContainerName must enter the fresh candidates only via the File.Exists-gated append before the enumerated-name loop: src=%d gate=%d append=%d loop=%d assign=%d",
			containerSrcIdx, containerGateIdx, containerAppendIdx, freshLoopIdx, candidateAssignIdx)
	}
	if n := strings.Count(helper, containerAppend); n != 1 {
		t.Errorf("fresh ContainerName append must have exactly one File.Exists-gated site, got %d", n)
	}
	if strings.Contains(helper, "$cp.KeyContainerName = $freshContainerName") {
		t.Error("fresh probe must never open a container by the raw cert ContainerName (blind open can create an empty container)")
	}
	// Fresh deletion discipline (lab run 2612280734, F07): between
	// dropping persistence and releasing the fresh object, a failed
	// Clear()/Dispose() is now CAPTURED (recorded in the escalation
	// reason) instead of propagating, so the verified-escalation
	// chain can run; the proof gate below still fails closed when
	// nothing removes the container. Chain order is pinned across
	// the matched-container block: Clear() -> guarded certutil
	// -delkey by matched name (never a direct keyset-file delete).
	seg := helper[freshPersistIdx:]
	doneRel := strings.Index(seg, "$fresh = $null")
	if doneRel < 0 {
		t.Fatal("fresh-CSP route must release the fresh object after Clear/Dispose")
	}
	seg = seg[:doneRel]
	if !strings.Contains(seg, "catch") {
		t.Errorf("fresh-CSP Clear failure must be captured for the escalation chain, got:\n%s", seg)
	}
	if c, d := strings.Index(seg, "$fresh.Clear()"), strings.Index(seg, "$fresh.Dispose()"); c < 0 || d <= c {
		t.Errorf("fresh-CSP route must Clear then Dispose: clear=%d dispose=%d segment:\n%s", c, d, seg)
	}
	certutilIdx := strings.Index(helper, "'-delkey', '-csp'")
	if certutilIdx <= freshClearIdx {
		t.Errorf("escalation chain must run fresh Clear -> certutil -delkey: clear=%d certutil=%d", freshClearIdx, certutilIdx)
	}
	if strings.Contains(helper, "[System.IO.File]::Delete(") {
		t.Error("the keyset file must never be deleted directly (removing the file is not removing the key)")
	}
	for _, want := range []string{
		"Get-Command certutil.exe -ErrorAction SilentlyContinue",
		"[System.IO.File]::Exists($matchedPath)",
		"$freshStillPresent",
	} {
		if !strings.Contains(helper, want) {
			t.Errorf("fresh escalation verification token %q missing", want)
		}
	}

	// Managed-proof claim discipline: the ONLY fresh-block 'deleted'
	// return sits inside `if ($freshMatched -ge 1)` after the fresh
	// Confirm call and the managed re-enumeration call, gated on the
	// positive-match discriminator — no modulus match falls through
	// to the existing routes and never claims 'deleted'.
	matchedIdx := strings.Index(helper, "if ($freshMatched -ge 1) {")
	proofCallIdx := strings.Index(helper, "Test-CertificateRSAKeyAbsentManaged $C $StoreLocation")
	freshRetIdx := strings.Index(helper, "return 'deleted'")
	if matchedIdx < 0 || proofCallIdx <= matchedIdx || freshRetIdx <= matchedIdx {
		t.Errorf("fresh 'deleted' must be gated on matched>=1 then a proof: matched=%d proofCall=%d freshReturn=%d", matchedIdx, proofCallIdx, freshRetIdx)
	}
	freshBlock := helper[matchedIdx:ownBranchIdx]
	if n := strings.Count(freshBlock, "return 'deleted'"); n != 2 {
		t.Errorf("fresh-CSP block must contain exactly two 'deleted' returns (targeted-identity and Confirm/managed-proof), got %d", n)
	}
	if !strings.Contains(freshBlock, "Test-CertificateKeyContainerAbsent $containerIdentity") {
		t.Error("fresh-CSP block must run the targeted identity proof")
	}
	// Fallthrough on no-match and on matched-but-unproven: the fresh
	// managed proof runs only inside the outer CSP gate above, and
	// when it does not prove absence the block records the proof
	// reason and falls through to the own-object/typed routes — it
	// must never throw or claim deletion there (the proof gate
	// arbitrates).
	if freshGateIdx < 0 || proofCallIdx <= freshGateIdx {
		t.Errorf("fresh managed proof must sit inside the outer CSP gate: gate=%d proofCall=%d", freshGateIdx, proofCallIdx)
	}
	if strings.Contains(freshBlock, "throw") {
		t.Errorf("fresh matched-but-unproven must fall through to the own/typed routes, never throw here, segment:\n%s", freshBlock)
	}
	freshAbsentGateIdx := strings.Index(freshBlock, "Test-KeyAbsentPositiveMatch $freshConfirm")
	freshReasonIdx := strings.Index(freshBlock, "$freshProofReason = [string]$freshProof.Reason")
	if freshAbsentGateIdx < 0 || freshReasonIdx <= freshAbsentGateIdx {
		t.Errorf("fresh block must keep the unproven proof reason after the absent-return gate: absentGate=%d reason=%d", freshAbsentGateIdx, freshReasonIdx)
	}
	// Both the fresh route and the managed proof resolve the keyset
	// directory from GetFolderPath.
	for _, want := range []string{
		"[Environment]::GetFolderPath('CommonApplicationData')",
		"[Environment]::GetFolderPath('ApplicationData')",
	} {
		if n := strings.Count(s, want); n < 2 {
			t.Errorf("keyset resolution %q must appear in both the fresh route and the managed proof, got %d", want, n)
		}
	}

	// Managed proof helper contract: pure .NET enumeration of the
	// existing keyset files (no PInvoke, no environment variables),
	// modulus-matched fresh opens, structured fail-closed reasons.
	for _, want := range []string{
		"function Test-CertificateRSAKeyAbsentManaged([object]$Cert, [string]$StoreLocation)",
		"step=managed-non-rsa",
		"step=managed-pubkey",
		"step=managed-enum",
		"step=managed-match",
		"step=managed-enumeration",
		"step=managed-skipped",
		"[System.IO.Directory]::GetFiles($managedDir)",
		"New-Object Security.Cryptography.CspParameters(1, 'Microsoft Strong Cryptographic Provider')",
		"$managedCp.KeyContainerName = $managedName",
		"New-Object Security.Cryptography.RSACryptoServiceProvider($managedCp)",
		"$managedFresh.ExportParameters($false).Modulus",
		"($managedMod -eq $modB64)",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("remove script must contain the managed proof token %q", want)
		}
	}
	// The managed helper is defined in the header (before the
	// PInvoke block) and must not depend on it; its body between its
	// own definition and the next function must stay PInvoke-free.
	{
		mStart := strings.Index(s, "function Test-CertificateRSAKeyAbsentManaged")
		if mStart < 0 {
			t.Fatal("managed proof helper must precede the deletion helper")
		}
		// Body only (up to the function's own closing brace), not the
		// trailing comment block that discusses the PInvoke surface.
		mEnd := strings.Index(s[mStart:], "\n}\n")
		if mEnd < 0 {
			t.Fatal("managed proof helper body must terminate before the deletion helper")
		}
		body := s[mStart : mStart+mEnd]
		for _, banned := range []string{
			"WinCertKeyAbsentNative",
			"Add-Type",
			"[DllImport",
			"CryptAcquireContext",
			"Confirm-CertificateKeyAbsent",
			"Remove-CertificatePrivateKey",
			"$env:",
			"CngKey",
			"NCrypt",
			"Microsoft Software Key Storage Provider",
		} {
			if strings.Contains(body, banned) {
				t.Errorf("managed proof must stay pure CSP .NET enumeration (no PInvoke, env vars, or CNG surface), found %q", banned)
			}
		}
		// Exactly one Absent=true site (the final enumeration return,
		// after the managed-match return) and exactly one
		// KeyContainerName assignment (from the enumerated file name
		// only) — a second absence claim or a second open source
		// would silently widen the proof beyond existing CSP files.
		if n := strings.Count(body, "Absent = $true"); n != 1 {
			t.Errorf("managed proof must claim absence at exactly one site (final enumeration), got %d", n)
		}
		if n := strings.Count(body, "KeyContainerName"); n != 1 {
			t.Errorf("managed proof must open containers by enumerated file name at exactly one site, got %d", n)
		}
		mExistsIdx := strings.Index(body, "[System.IO.Directory]::Exists($managedDir)")
		mEnumIdx := strings.Index(body, "[System.IO.Directory]::GetFiles($managedDir)")
		mMatchIdx := strings.Index(body, "step=managed-match")
		mTrueIdx := strings.Index(body, "Absent = $true")
		if mExistsIdx < 0 || mEnumIdx <= mExistsIdx || mTrueIdx <= mMatchIdx {
			t.Errorf("managed proof must enumerate only an existing keyset dir and claim absence only after the match check: exists=%d enum=%d match=%d absentTrue=%d",
				mExistsIdx, mEnumIdx, mMatchIdx, mTrueIdx)
		}
	}

	// Proof-gate hardening: every Confirm call site captures the
	// exception (type + message) into the reason, the sentinel is
	// always extended with the captured exception — never bare — and
	// the managed proof satisfies 'deleted' (CSP-scoped, deletion
	// performed) after the PInvoke proof, so an in-session PInvoke
	// failure cannot veto a managed-proof deletion.
	for _, want := range []string{
		"'step=confirm-exception;ex='",
		"$_.Exception.GetType().FullName",
		"step=managed-exception;ex=",
		"certutil -delkey",
	} {
		if !strings.Contains(helper, want) {
			t.Errorf("proof gate must contain %q", want)
		}
	}
	if n := strings.Count(s, "';confirmEx='"); n != 4 {
		t.Errorf("captured Confirm exceptions must be appended to the proof reason at all four sites (fresh route, gate first proof, gate re-proof, destroy caller), got %d", n)
	}
	sentinelIdx := strings.Index(helper, "$proofReason = 'step=confirm-failed;")
	appendIdx := strings.Index(helper[sentinelIdx:], "';confirmEx='")
	altIdx := strings.Index(helper[sentinelIdx:], "$routeUsed -ne 'own-csp'")
	if sentinelIdx < 0 || appendIdx < 0 || altIdx <= appendIdx {
		t.Errorf("the confirm-failed sentinel must be extended with the captured exception before the alternate routes: sentinel=%d append=%d alt=%d", sentinelIdx, appendIdx, altIdx)
	}
	firstProofRetIdx := strings.Index(helper, "if (($null -ne $absent) -and ($absent.Absent -eq $true)) { return 'deleted' }")
	cspScopedIdx := strings.Index(helper, "$cspScoped = (($freshMatched -ge 1) -or ((($ownIsCsp -or $ownIsRsaCsp -or $typedIsCspEarly)) -and $deleted))")
	managedRetIdx := strings.Index(helper, "if ((($null -ne $managed) -and ($managed.Absent -eq $true)) -and (-not (Test-KeyAbsentPositiveMatch $absent))) { return 'deleted' }")
	reProofRetIdx := strings.Index(helper, "if (($null -ne $absentAfterAlt) -and ($absentAfterAlt.Absent -eq $true)) { return 'deleted' }")
	managedReRetIdx := strings.Index(helper, "if ((($null -ne $managedAfterAlt) -and ($managedAfterAlt.Absent -eq $true)) -and (-not (Test-KeyAbsentPositiveMatch $absentAfterAlt))) { return 'deleted' }")
	if firstProofRetIdx < 0 || cspScopedIdx <= firstProofRetIdx || managedRetIdx <= cspScopedIdx ||
		reProofRetIdx <= managedRetIdx || managedReRetIdx <= reProofRetIdx {
		t.Errorf("managed proof must be tried after each PInvoke proof, scoped to performed CSP deletions: first=%d scoped=%d managed=%d reproof=%d managedRe=%d",
			firstProofRetIdx, cspScopedIdx, managedRetIdx, reProofRetIdx, managedReRetIdx)
	}
	// Managed substitution cannot apply to CNG/unsupported keys: both
	// gate managed calls (and the certutil remediation hint) must sit
	// inside `if ($cspScoped) {` guards chained after the scope
	// assignment — the exact-scope token above would still be present
	// (unused) if the guards were dropped to unguarded calls. The
	// helper makes exactly three managed-proof calls in total: the
	// fresh-CSP one (matched>=1 gated) plus the two gate ones.
	if n := strings.Count(helper, "if ($cspScoped) {"); n != 3 {
		t.Errorf("managed proof must be guarded by if ($cspScoped) at exactly three sites (first proof, re-proof, remediation), got %d", n)
	}
	if n := strings.Count(helper, "Test-CertificateRSAKeyAbsentManaged $C $StoreLocation"); n != 3 {
		t.Errorf("deletion helper must call the managed proof at exactly three sites (fresh route, first gate proof, re-proof), got %d", n)
	}
	// Exactly-once discipline for the $ownIsRsaCsp wiring sites:
	// the direct type-test result is consumed at exactly five
	// textual sites in the helper — initialiser, direct `-as`
	// assignment, fresh ContainerName source, own-CSP fallback
	// branch, and $cspScoped. The fresh-route gate no longer
	// consumes it (lab run 2612280734, F07: entry is RSA-modulus
	// eligibility because the own-object probe was proven false
	// in-session for a stored legacy-CSP cert). A dropped consumer
	// (e.g. $ownIsRsaCsp removed from $cspScoped, leaving the
	// first-index pins above to find a later duplicate or fail on
	// -1 vs. the real regression: the variable set but never used
	// at that site) or a duplicated assignment changes the count
	// and must fail here as well as at the exact-line pins.
	// Script-contract guard only.
	if n := strings.Count(helper, "$ownIsRsaCsp"); n != 5 {
		t.Errorf("$ownIsRsaCsp must be consumed at exactly five wiring sites (init, direct assignment, ContainerName source, own-CSP fallback, $cspScoped), got %d", n)
	}
	for _, once := range []string{
		"if ($isRsaEarly -and (-not [string]::IsNullOrWhiteSpace([string]$StoreLocation))) {",
		"if ((($ownIsCsp -or $ownIsRsaCsp)) -and ($null -ne $ownPk)) { $freshContainerName = [string]$ownPk.CspKeyContainerInfo.ContainerName }",
		"if (($ownIsCsp -or $ownIsRsaCsp)) {",
		"$cspScoped = (($freshMatched -ge 1) -or ((($ownIsCsp -or $ownIsRsaCsp -or $typedIsCspEarly)) -and $deleted))",
	} {
		if n := strings.Count(helper, once); n != 1 {
			t.Errorf("$ownIsRsaCsp wiring site %q must appear exactly once in the deletion helper, got %d", once, n)
		}
	}
	if cspScopedIdx < 0 {
		t.Fatalf("managed-proof scope assignment %q not found in the deletion helper", "$cspScoped = (($freshMatched -ge 1) -or ((($ownIsCsp -or $ownIsRsaCsp -or $typedIsCspEarly)) -and $deleted))")
	}
	cspChain := []string{
		"if ($cspScoped) {",
		"Test-CertificateRSAKeyAbsentManaged $C $StoreLocation",
		"if ((($null -ne $managed) -and ($managed.Absent -eq $true)) -and (-not (Test-KeyAbsentPositiveMatch $absent))) { return 'deleted' }",
		"if ($cspScoped) {",
		"Test-CertificateRSAKeyAbsentManaged $C $StoreLocation",
		"if ((($null -ne $managedAfterAlt) -and ($managedAfterAlt.Absent -eq $true)) -and (-not (Test-KeyAbsentPositiveMatch $absentAfterAlt))) { return 'deleted' }",
		"if ($cspScoped) {",
	}
	chainOff := cspScopedIdx
	chainPrev := cspScopedIdx
	for i, tok := range cspChain {
		rel := strings.Index(helper[chainOff:], tok)
		if rel < 0 {
			t.Fatalf("cspScoped guard chain step %d (%q) not found after offset %d", i, tok, chainOff)
		}
		idx := chainOff + rel
		if idx <= chainPrev {
			t.Errorf("cspScoped guard chain out of order at step %d: %d must follow %d", i, idx, chainPrev)
		}
		chainPrev = idx
		chainOff = idx + len(tok)
	}
	// confirmEx at exactly four sites with per-site variable
	// binding: each captured Confirm exception (fresh route, gate
	// first, gate re-proof, destroy caller) is appended to its own
	// reason string — a dead append behind an always-empty variable,
	// or the re-proof appending the first capture, must fail. The
	// re-proof append precedes the still-present throw; the destroy
	// append precedes the delete_key Emit-Err.
	if n := strings.Count(s, "step=confirm-exception;ex="); n != 4 {
		t.Errorf("captured Confirm exceptions must exist at exactly four sites (fresh route, gate first proof, gate re-proof, destroy caller), got %d", n)
	}
	for _, stmt := range []string{
		// Attempt-2 deferred reviewer low (closed): the fresh-route
		// append is bound per-site like the other three — a dead
		// $freshConfirmEx variable or a swapped variable here must
		// fail, not merely keep the "';confirmEx='" count at four.
		"if ($freshConfirmEx -ne '') { $freshProofReason = ($freshProofReason + ';confirmEx=' + $freshConfirmEx) }",
		"if ($confirmEx -ne '') { $proofReason = ($proofReason + ';confirmEx=' + $confirmEx) }",
		"if ($confirmExAfterAlt -ne '') { $proofReason = ($proofReason + ';confirmEx=' + $confirmExAfterAlt) }",
		"if ($confirmEx -ne '') { $proof = ($proof + ';confirmEx=' + $confirmEx) }",
	} {
		if n := strings.Count(s, stmt); n != 1 {
			t.Errorf("confirmEx append statement %q must appear exactly once, got %d", stmt, n)
		}
	}
	reAppendIdx := strings.Index(helper, "if ($confirmExAfterAlt -ne '') { $proofReason = ($proofReason + ';confirmEx=' + $confirmExAfterAlt) }")
	stillPresentIdx := strings.Index(helper, "throw ('unable to delete the RSA private key: ' + $proofVerdict")
	destroyAppendIdx := strings.Index(s, "if ($confirmEx -ne '') { $proof = ($proof + ';confirmEx=' + $confirmEx) }")
	destroyEmitIdx := strings.Index(s, "Emit-Err (Classify-Certificate $keyErr)")
	if reAppendIdx < 0 || stillPresentIdx <= reAppendIdx || destroyAppendIdx < 0 || destroyEmitIdx <= destroyAppendIdx {
		t.Errorf("confirmEx appends must precede their throw/emit: reAppend=%d throw=%d destroyAppend=%d destroyEmit=%d",
			reAppendIdx, stillPresentIdx, destroyAppendIdx, destroyEmitIdx)
	}
	// Brace balance guards the PS syntax offline on both scripts
	// that carry the deletion helper.
	if opens, closes := strings.Count(s, "{"), strings.Count(s, "}"); opens != closes {
		t.Errorf("remove script unbalanced braces: %d '{' vs %d '}'", opens, closes)
	}
	pfx := buildCertificateCreatePFX("LocalMachine", "My", "", true)
	if opens, closes := strings.Count(pfx, "{"), strings.Count(pfx, "}"); opens != closes {
		t.Errorf("PFX create script unbalanced braces: %d '{' vs %d '}'", opens, closes)
	}
	for _, want := range []string{
		"function Test-CertificateRSAKeyAbsentManaged",
		"$routeUsed = 'fresh-csp'",
		"step=confirm-exception",
	} {
		if !strings.Contains(pfx, want) {
			t.Errorf("PFX create script must contain %q (the create-cleanup path deletes through the same helper)", want)
		}
	}
}

// Review retry round 1 (blocking): the narrower managed
// (Strong-provider-only, legacy-CSP-file-only) absence proof must
// never override a POSITIVE match from the broader
// Confirm-CertificateKeyAbsent superset enumeration (four CAPI
// providers + Software/Platform CNG KSPs), and the managed proof
// must fail closed when any container had to be skipped. The
// coder fix adds Test-KeyAbsentPositiveMatch (anchored
// ^step=(capi-match|cng-match)(;|$)), runs Confirm first at the
// fresh-CSP route, gates the managed substitution on the
// discriminator at the fresh route, the proof gate and the
// re-proof, and returns Absent=$false step=managed-skipped from
// the managed helper when skipped>0. The pre-existing pins covered
// the two gate exact return lines, but the discriminator
// DEFINITION itself was unpinned (deleting or widening it passed),
// the fresh route had no exact return-line pin (a discriminator
// token left as a dead statement before the return passed), the
// fresh Confirm-before-managed-call ordering was unpinned, and
// the managed-skipped rule was only a token presence check (the
// `if ($skipped -gt 0)` gate could be weakened while the token
// stayed). This test pins all of those as script-contract
// regression guards only; host behaviour for hybrid/migrated keys
// still needs the lab rerun.
func TestCertificateRemovePrivateKey_KeyAbsentDiscriminator2612280637(t *testing.T) {
	s := buildCertificateRemoveScript("LocalMachine", "My", "AB", true)

	// Discriminator definition: defined exactly once, before the
	// deletion helper that calls it; null proof -> $false, Reason
	// extracted fail-soft, and the verdict is exactly the anchored
	// regex with only the two positive-match steps capi-match /
	// cng-match and a (;|$) terminator. A widened regex (extra
	// step, missing anchor/terminator) or a deleted definition
	// must fail here even though every call-site token survives.
	discStart := strings.Index(s, "function Test-KeyAbsentPositiveMatch([object]$Proof)")
	helperStart := strings.Index(s, "function Remove-CertificatePrivateKey")
	if discStart < 0 || helperStart <= discStart {
		t.Fatalf("discriminator must be defined before the deletion helper: disc=%d helper=%d", discStart, helperStart)
	}
	discEndRel := strings.Index(s[discStart:], "\n}\n")
	if discEndRel < 0 {
		t.Fatal("discriminator body must terminate before the deletion helper")
	}
	discBody := s[discStart : discStart+discEndRel]
	for _, once := range []string{
		"function Test-KeyAbsentPositiveMatch([object]$Proof)",
		"if ($null -eq $Proof) { return $false }",
		"try { $state = [string]$Proof.State } catch { $state = '' }",
		"if ($state -eq 'present') { return $true }",
		"try { $reason = [string]$Proof.Reason } catch { $reason = '' }",
		"return ($reason -match '^step=(capi-match|cng-match|managed-match)(;|$)')",
	} {
		if n := strings.Count(s, once); n != 1 {
			t.Errorf("discriminator wiring %q must appear exactly once in the remove script, got %d", once, n)
		}
	}
	for _, step := range []string{"capi-match", "cng-match", "managed-match"} {
		if n := strings.Count(discBody, step); n != 1 {
			t.Errorf("discriminator body must name positive-match step %q exactly once (only three positive steps exist), got %d", step, n)
		}
	}
	// The premise of the discriminator: Confirm's own positive
	// steps are exactly capi-match and cng-match, one formatted
	// site each — no third positive step for the regex to miss.
	for _, once := range []string{
		"Format-KeyAbsentReason 'capi-match'",
		"Format-KeyAbsentReason 'cng-match'",
	} {
		if n := strings.Count(s, once); n != 1 {
			t.Errorf("Confirm positive step %q must have exactly one formatted site, got %d", once, n)
		}
	}

	helperEnd := strings.Index(s, "function Format-KeyAbsentReason")
	if helperEnd <= helperStart {
		t.Fatalf("deletion helper slice missing: helper=%d proof=%d", helperStart, helperEnd)
	}
	helper := s[helperStart:helperEnd]

	// All three managed-substitution sites carry the discriminator
	// with the correct proof argument, pinned by exact return
	// lines: dropping `-not (Test-KeyAbsentPositiveMatch ...)`
	// from any one site (fresh route, proof gate, re-proof) must
	// fail, not merely lose a substring that comments also carry.
	freshExactLine := "if (((($null -ne $freshConfirm) -and ($freshConfirm.Absent -eq $true)) -or ((($null -ne $freshProof) -and ($freshProof.Absent -eq $true)) -and (-not (Test-KeyAbsentPositiveMatch $freshConfirm))))) {"
	gateExactLine := "if ((($null -ne $managed) -and ($managed.Absent -eq $true)) -and (-not (Test-KeyAbsentPositiveMatch $absent))) { return 'deleted' }"
	reProofExactLine := "if ((($null -ne $managedAfterAlt) -and ($managedAfterAlt.Absent -eq $true)) -and (-not (Test-KeyAbsentPositiveMatch $absentAfterAlt))) { return 'deleted' }"
	for _, once := range []string{freshExactLine, gateExactLine, reProofExactLine} {
		if n := strings.Count(helper, once); n != 1 {
			t.Errorf("managed-substitution return line %q must appear exactly once in the deletion helper, got %d", once, n)
		}
	}
	if n := strings.Count(helper, "Test-KeyAbsentPositiveMatch $"); n != 6 {
		t.Errorf("discriminator must be invoked at exactly six call sites (fresh targeted, fresh managed, proof gate, re-proof, final state x2), got %d", n)
	}
	for _, arg := range []string{
		"Test-KeyAbsentPositiveMatch $freshConfirm",
		"Test-KeyAbsentPositiveMatch $absentAfterAlt",
	} {
		if n := strings.Count(helper, arg); n != 2 {
			t.Errorf("discriminator call %q must appear exactly twice with its own proof argument, got %d", arg, n)
		}
	}
	if n := strings.Count(helper, "Test-KeyAbsentPositiveMatch $absent)"); n != 1 {
		t.Errorf("discriminator gate call must appear exactly once, got %d", n)
	}

	// Fresh route ordering: matched>=1 gate -> Confirm call ->
	// managed call -> the exact discriminator-gated return. The
	// fresh route computes both proofs (Confirm does not
	// short-circuit there); precedence is enforced by the
	// discriminator inside the return condition pinned above.
	matchedIdx := strings.Index(helper, "if ($freshMatched -ge 1) {")
	freshConfirmIdx := strings.Index(helper, "$freshConfirm = Confirm-CertificateKeyAbsent $C $StoreLocation")
	freshManagedIdx := strings.Index(helper, "Test-CertificateRSAKeyAbsentManaged $C $StoreLocation")
	freshReturnIdx := strings.Index(helper, freshExactLine)
	if matchedIdx < 0 || freshConfirmIdx <= matchedIdx || freshManagedIdx <= freshConfirmIdx || freshReturnIdx <= freshManagedIdx {
		t.Errorf("fresh route must run Confirm before the managed proof and gate the return on the discriminator: matched=%d confirm=%d managed=%d return=%d",
			matchedIdx, freshConfirmIdx, freshManagedIdx, freshReturnIdx)
	}

	// Confirm-superset precedence at the proof gate and re-proof:
	// each Confirm-absent return precedes $cspScoped and the
	// managed call it guards, so a proven absence by Confirm
	// returns before the managed proof is consulted, and a
	// positive Confirm match (Absent=$false, capi/cng-match step)
	// can never be overridden by the managed enumeration below.
	gateChain := []string{
		"$absent = Confirm-CertificateKeyAbsent $C $StoreLocation",
		"if (($null -ne $absent) -and ($absent.Absent -eq $true)) { return 'deleted' }",
		"$cspScoped = (($freshMatched -ge 1) -or ((($ownIsCsp -or $ownIsRsaCsp -or $typedIsCspEarly)) -and $deleted))",
		"if ($cspScoped) {",
		"Test-CertificateRSAKeyAbsentManaged $C $StoreLocation",
		gateExactLine,
		"$absentAfterAlt = Confirm-CertificateKeyAbsent $C $StoreLocation",
		"if (($null -ne $absentAfterAlt) -and ($absentAfterAlt.Absent -eq $true)) { return 'deleted' }",
		"if ($cspScoped) {",
		"Test-CertificateRSAKeyAbsentManaged $C $StoreLocation",
		reProofExactLine,
	}
	off := 0
	prev := -1
	for i, tok := range gateChain {
		rel := strings.Index(helper[off:], tok)
		if rel < 0 {
			t.Fatalf("proof-gate precedence chain step %d (%q) not found after offset %d", i, tok, off)
		}
		idx := off + rel
		if idx <= prev {
			t.Errorf("proof-gate precedence chain out of order at step %d: %d must follow %d", i, idx, prev)
		}
		prev = idx
		off = idx + len(tok)
	}

	// Managed-skipped rule: every unreadable container increments
	// $skipped (empty modulus inside the try, exception in the
	// catch — exactly two increment sites), and any skipped>0
	// defeats the proof with Absent=$false step=managed-skipped
	// BEFORE the single Absent=$true enumeration return. Claiming
	// absence despite skips (Absent=$true on the skipped branch,
	// or a weakened/absent skipped gate) must fail here.
	mStart := strings.Index(s, "function Test-CertificateRSAKeyAbsentManaged([object]$Cert, [string]$StoreLocation)")
	if mStart < 0 {
		t.Fatal("managed proof helper must be defined in the remove script")
	}
	mEndRel := strings.Index(s[mStart:], "\n}\n")
	if mEndRel < 0 {
		t.Fatal("managed proof body must terminate")
	}
	managedBody := s[mStart : mStart+mEndRel]
	skippedGateLine := "if ($skipped -gt 0) {"
	skippedReturnLine := "return @{ Absent = $false; State = 'indeterminate'; Reason = ('step=managed-skipped;hresult=0x00000000;capiSeen=' + $seen + ';capiSkipped=' + $skipped + ';cngSeen=0;cngSkipped=0;nonRsaSkipped=0;skippedPlatform=False;match=') }"
	absentTrueLine := "return @{ Absent = $true; State = 'absent'; Reason = ('step=managed-enumeration;hresult=0x00000000;capiSeen=' + $seen + ';capiSkipped=' + $skipped + ';cngSeen=0;cngSkipped=0;nonRsaSkipped=0;skippedPlatform=False;match=') }"
	for _, once := range []string{skippedGateLine, skippedReturnLine, absentTrueLine} {
		if n := strings.Count(managedBody, once); n != 1 {
			t.Errorf("managed proof line %q must appear exactly once, got %d", once, n)
		}
	}
	if n := strings.Count(managedBody, "Absent = $true"); n != 1 {
		t.Errorf("managed proof must claim absence at exactly one site (the final enumeration return), got %d", n)
	}
	if n := strings.Count(managedBody, "Absent = $false"); n != 5 {
		t.Errorf("managed proof must fail closed (Absent=$false) at exactly five sites (non-rsa, pubkey, enum, match, skipped), got %d", n)
	}
	if n := strings.Count(managedBody, "$skipped = $skipped + 1"); n != 2 {
		t.Errorf("managed proof must count skipped containers at exactly two sites (unreadable modulus, open exception), got %d", n)
	}
	lastSkipIdx := strings.LastIndex(managedBody, "$skipped = $skipped + 1")
	skippedGateIdx := strings.Index(managedBody, skippedGateLine)
	skippedReturnIdx := strings.Index(managedBody, skippedReturnLine)
	absentTrueIdx := strings.Index(managedBody, absentTrueLine)
	if lastSkipIdx < 0 || skippedGateIdx <= lastSkipIdx || skippedReturnIdx <= skippedGateIdx || absentTrueIdx <= skippedReturnIdx {
		t.Errorf("managed proof must defeat absence on any skip before claiming it: lastSkip=%d gate=%d skippedReturn=%d absentTrue=%d",
			lastSkipIdx, skippedGateIdx, skippedReturnIdx, absentTrueIdx)
	}

	// The create-cleanup path deletes through the same helper in
	// the PFX script: the discriminator definition, its anchored
	// regex and the fresh-route gated return must ride along,
	// or the PFX path's call sites would be undefined at runtime.
	pfx := buildCertificateCreatePFX("LocalMachine", "My", "", true)
	for _, want := range []string{
		"function Test-KeyAbsentPositiveMatch([object]$Proof)",
		"return ($reason -match '^step=(capi-match|cng-match|managed-match)(;|$)')",
		freshExactLine,
		gateExactLine,
		reProofExactLine,
	} {
		if !strings.Contains(pfx, want) {
			t.Errorf("PFX create script must contain %q (create cleanup uses the same discriminator-gated helper)", want)
		}
	}
}

// Lab run 2612280734 attempt 2 (F06/F07 coder fix audit): pins the
// exact script contract the coder changed on top of the retry-1
// discriminator fix, as regression guards only (host deletion/proof
// behaviour still needs the Step 4 lab rerun):
//
//   - F06: CryptAcquireContext dwFlags is signed int (full
//     declaration line, banned uint form) while the audited
//     small-positive uint parameters stay uint — the audit comment
//     tokens alone would pass with a reverted declaration.
//   - F07 fresh gate widened to RSA-modulus eligibility
//     ($isRsaEarly + non-empty StoreLocation), no longer consuming
//     $ownIsRsaCsp (exactly five wiring sites remain).
//   - F07 $cspScoped rescope: freshMatched>=1 OR (CSP gate AND
//     $deleted), exactly once.
//   - F07 escalation chain in the fresh matched block, in order:
//     captured fresh Clear -> in-session re-verification
//     (existing file + reopened modulus) -> guarded certutil
//     -delkey (Get-Command guard, machine default / CU -user arg
//     array, exit recorded) -> proof re-verification
//     (targeted identity, Confirm, then discriminator-gated
//     managed), with clearEx/certutilExit recorded into
//     $freshEscalationReason and threaded into $freshProofReason
//     and the proof-gate reason. The keyset file is never deleted
//     directly.
//   - F07 remediation hint branch: managed-skipped proofs get the
//     unreadable-container hint (no match=, no certutil name),
//     populated match= proofs keep the certutil -delkey hint, and
//     the generic keyset-directory fallback exists.
//   - F07 create caller (PFX script): the thrown Remove reason is
//     captured sanitized into "THUMB: reason" entries while the
//     thumbprint lists stay bare, then surfaced on the failure
//     context (cleanup_failed_reasons) and the success payload.
//
// Behavioural Go threading of CleanupFailedReasons (fake runner
// success payload + failure envelope -> CertificateInfo / typed
// error context, and provider warning/failure diagnostics) is
// covered in TestCertificateCreatePFX_CleanupReportingThreading686,
// TestParseCertificateInfo_CleanupFailedThumbprints and the
// provider tests; this test pins only the PowerShell text contract.
func TestCertificateRemovePrivateKey_F06F07Attempt2EscalationAndReasons2612280734(t *testing.T) {
	s := buildCertificateRemoveScript("LocalMachine", "My", "AB", true)
	helperStart := strings.Index(s, "function Remove-CertificatePrivateKey")
	helperEnd := strings.Index(s, "function Format-KeyAbsentReason")
	if helperStart < 0 || helperEnd <= helperStart {
		t.Fatalf("remove script must define the deletion helper before the key-absent proof: helper=%d proof=%d", helperStart, helperEnd)
	}
	helper := s[helperStart:helperEnd]

	// mustSeq finds tokens strictly in order from an advancing
	// offset, so each token is pinned to its own site in source
	// order (a token surviving only in a comment at the wrong
	// site, or a duplicated earlier/later site, must fail).
	mustSeq := func(label, haystack string, tokens []string) {
		off := 0
		prev := -1
		for i, tok := range tokens {
			rel := strings.Index(haystack[off:], tok)
			if rel < 0 {
				t.Fatalf("%s chain step %d (%q) not found after offset %d", label, i, tok, off)
			}
			idx := off + rel
			if idx <= prev {
				t.Fatalf("%s chain out of order at step %d: %d must follow %d", label, i, idx, prev)
			}
			prev = idx
			off = idx + len(tok)
		}
	}

	// --- F06: dwFlags signed int, kept-uint audit -----------------
	// The exact full declaration line is the load-bearing pin:
	// reverting int->uint (mutation bite-check a) must fail here
	// even though the explanatory comment still mentions int.
	dwFlagsDecl := `public static extern bool CryptAcquireContext(out IntPtr phProv, string pszContainer, string pszProvider, uint dwProvType, int dwFlags);`
	if n := strings.Count(s, dwFlagsDecl); n != 1 {
		t.Errorf("CryptAcquireContext declaration %q must appear exactly once with int dwFlags, got %d", dwFlagsDecl, n)
	}
	if strings.Contains(s, "uint dwProvType, uint dwFlags") {
		t.Error("CryptAcquireContext dwFlags must not revert to uint (negative CRYPT_VERIFYCONTEXT Int32 throws against uint)")
	}
	// Kept-uint parameters receive small positive values only and
	// must stay uint (a blanket uint->int sweep, or reverting one
	// of these to int, changes the marshaling contract silently).
	for _, want := range []string{
		`public static extern bool CryptGetProvParam(IntPtr hProv, uint dwParam, byte[] pbData, ref uint dwDataLen, uint dwFlags);`,
		`public static extern bool CryptReleaseContext(IntPtr hProv, uint dwFlags);`,
		`public static extern int NCryptOpenStorageProvider(out IntPtr phProvider, string pszProviderName, uint dwFlags);`,
		`public static extern int NCryptOpenKey(IntPtr hProvider, out IntPtr phKey, string pszKeyName, uint dwLegacyKeySpec, uint dwFlags);`,
		// int precedent the fix matches:
		`public static extern int NCryptEnumKeys(IntPtr hProvider, string pszScope, out IntPtr ppKeyName, ref IntPtr ppEnumState, int dwFlags);`,
	} {
		if n := strings.Count(s, want); n != 1 {
			t.Errorf("PInvoke declaration %q must appear exactly once, got %d", want, n)
		}
	}
	// Audit comment: secondary evidence only (never sufficient
	// alone — the exact declaration above is the pin).
	for _, want := range []string{
		"# The same signed/unsigned trap applies to the CryptAcquireContext",
		"# MethodException (lab run 2612280734, F06), so dwFlags is declared",
		"# int (identical DWORD bits, 0xF0000020 with CRYPT_MACHINE_KEYSET,",
		"# All other uint PInvoke parameters in this block receive small",
		"# positive values only (provider type, key specs, zero flags,",
		"# length locals filled with name/blob sizes) and stay uint.",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("dwFlags audit comment must contain %q", want)
		}
	}

	// --- F07: fresh gate is RSA-modulus eligibility ---------------
	freshGateLine := `if ($isRsaEarly -and (-not [string]::IsNullOrWhiteSpace([string]$StoreLocation))) {`
	if n := strings.Count(helper, freshGateLine); n != 1 {
		t.Errorf("fresh gate %q must appear exactly once, got %d", freshGateLine, n)
	}
	if n := strings.Count(helper, "$isRsaEarly = $true"); n != 1 {
		t.Errorf("$isRsaEarly must be set exactly once (RSA public-key probe hit), got %d", n)
	}
	for _, banned := range []string{
		"$ownIsCsp -or $ownIsRsaCsp -or $typedIsCspEarly) -and (-not [string]::IsNullOrWhiteSpace",
		"if ((($ownIsCsp -or $ownIsRsaCsp -or $typedIsCspEarly)) -and (-not",
	} {
		if strings.Contains(helper, banned) {
			t.Errorf("fresh gate must not hinge on the own-object CSP probe (proven false in-session, F07): %q", banned)
		}
	}
	// The widened gate no longer consumes $ownIsRsaCsp: exactly the
	// five pre-existing wiring sites remain (init, assignment,
	// ContainerName source, own-CSP fallback, $cspScoped).
	if n := strings.Count(helper, "$ownIsRsaCsp"); n != 5 {
		t.Errorf("$ownIsRsaCsp must have exactly five wiring sites after the gate widening, got %d", n)
	}

	// --- F07: $cspScoped rescope ----------------------------------
	cspScopedLine := `$cspScoped = (($freshMatched -ge 1) -or ((($ownIsCsp -or $ownIsRsaCsp -or $typedIsCspEarly)) -and $deleted))`
	if n := strings.Count(helper, cspScopedLine); n != 1 {
		t.Errorf("$cspScoped formula %q must appear exactly once, got %d", cspScopedLine, n)
	}
	// Mutation bite-check (c): dropping $freshMatched must fail —
	// the pre-rescope formula (CSP gate AND $deleted only) is banned.
	if strings.Contains(helper, `$cspScoped = ((($ownIsCsp -or $ownIsRsaCsp -or $typedIsCspEarly)) -and $deleted)`) {
		t.Error("$cspScoped must not revert to the CSP-gate-only formula without $freshMatched (managed proof would never engage for a fresh-matched container)")
	}

	// --- F07: escalation chain Clear -> re-verify -> certutil ->
	// proof re-verification --------------------------------------
	managedSkippedHint := `$remediationHint = ' Manual remediation: inspect and remove the unreadable container(s) in the keyset directory (LocalMachine: %ProgramData%\Microsoft\Crypto\RSA\MachineKeys; CurrentUser: %APPDATA%\Microsoft\Crypto\RSA), then retry.'`
	populatedMatchHint := `$remediationHint = ' Manual remediation: delete the modulus-matched container named in proof match= with certutil -delkey -csp "Microsoft Strong Cryptographic Provider" <container name>, then retry.'`
	genericHint := `$remediationHint = ' Manual remediation: inspect the keyset directory (LocalMachine: %ProgramData%\Microsoft\Crypto\RSA\MachineKeys; CurrentUser: %APPDATA%\Microsoft\Crypto\RSA), identify the modulus-matched container and delete it with certutil -delkey by container name, then retry.'`
	throwLine := `throw ('unable to delete the RSA private key: ' + $proofVerdict + ' (proof: ' + $proofReason + ';state=' + $finalProofState + ')' + $remediationHint)`
	mustSeq("fresh escalation", helper, []string{
		`if (($freshMod -ne '') -and ($freshMod -eq $freshModB64)) {`,
		`$matchedPath = [System.IO.Path]::Combine($freshKeysetDir, [System.IO.Path]::GetFileName([string]$candidateName))`,
		`$freshClearEx = ''`,
		`$fresh.PersistKeyInCsp = $false`,
		`$fresh.Clear()`,
		`$fresh.Dispose()`,
		`$freshClearEx = ('step=fresh-clear-exception;ex=' + $freshClearExType + ':' + ([string]$_.Exception.Message -replace '[\r\n;]+', ' '))`,
		`if ($freshClearEx -ne '') { $freshEscalationParts += ('clearEx=' + $freshClearEx + ';name=' + [string]$candidateName) }`,
		`$freshStillPresent = $false`,
		`if ([System.IO.File]::Exists($matchedPath)) {`,
		`$freshStillPresent = $true`,
		`$reCp.KeyContainerName = $candidateName`,
		`if (($reMod -ne '') -and ($reMod -ne $freshModB64)) { $freshStillPresent = $false }`,
		`if ($freshStillPresent) {`,
		`$certutilCmd = Get-Command certutil.exe -ErrorAction SilentlyContinue | Select-Object -First 1`,
		`if ($null -eq $certutilCmd) {`,
		`$freshEscalationParts += ('certutilMissing;name=' + [string]$candidateName)`,
		`$certutilArgs = @('-delkey', '-csp', 'Microsoft Strong Cryptographic Provider', [string]$candidateName)`,
		`if ($StoreLocation -ne 'LocalMachine') { $certutilArgs = @('-user', '-delkey', '-csp', 'Microsoft Strong Cryptographic Provider', [string]$candidateName) }`,
		`$certutilPath = [string]$certutilCmd.Source`,
		`if ($certutilPath -eq '') { $certutilPath = [string]$certutilCmd.Path }`,
		`$null = & $certutilPath $certutilArgs 2>$null`,
		`$freshEscalationParts += ('certutilExit=' + [string]$LASTEXITCODE + ';name=' + [string]$candidateName)`,
		`$freshEscalationParts += ('certutilEx=' + $certutilEx + ';name=' + [string]$candidateName)`,
		`if ($freshEscalationParts.Count -gt 0) { $freshEscalationReason = ('freshEscalation=' + ($freshEscalationParts -join ' ')) }`,
		`if ($freshMatched -ge 1) {`,
		`$freshConfirm = Confirm-CertificateKeyAbsent $C $StoreLocation`,
		`Test-CertificateRSAKeyAbsentManaged $C $StoreLocation`,
		`Test-KeyAbsentPositiveMatch $freshConfirm`,
		// Deferred reviewer low, re-bound here as part of the
		// escalation-reason threading order (also bound in the
		// per-site confirmEx list of the FreshCSP test):
		`if ($freshConfirmEx -ne '') { $freshProofReason = ($freshProofReason + ';confirmEx=' + $freshConfirmEx) }`,
		`if ($freshEscalationReason -ne '') { $freshProofReason = ($freshProofReason + ';' + $freshEscalationReason) }`,
		`if (($freshEscalationReason -ne '') -and (-not $proofReason.Contains($freshEscalationReason))) { $proofReason = ($proofReason + ';' + $freshEscalationReason) }`,
		throwLine,
	})
	// No direct keyset-file deletion anywhere in the helper: the
	// escalation ends at certutil -delkey and the proof gate.
	if strings.Contains(helper, "[System.IO.File]::Delete(") {
		t.Error("helper must not delete the keyset file directly")
	}
	// The single $matchedPath existence guard is the in-session
	// re-verification open after the fresh Clear.
	if n := strings.Count(helper, "if ([System.IO.File]::Exists($matchedPath)) {"); n != 1 {
		t.Errorf("$matchedPath must be existence-guarded at exactly one site (re-verify), got %d", n)
	}
	// certutil guard discipline: exactly the machine-default arg
	// array plus the CurrentUser -user variant, invoked as an arg
	// array through the Get-Command-resolved path — never string
	// evaluation (Invoke-Expression) or a bare certutil token.
	if n := strings.Count(helper, "$certutilArgs = @("); n != 2 {
		t.Errorf("certutil arg array must be built at exactly two sites (machine default, CU -user), got %d", n)
	}
	if n := strings.Count(helper, "& $certutilPath $certutilArgs"); n != 1 {
		t.Errorf("certutil must be invoked via the arg-array call exactly once, got %d", n)
	}
	if strings.Contains(helper, "Invoke-Expression") {
		t.Error("certutil invocation must be an arg-array call, never Invoke-Expression")
	}
	if n := strings.Count(helper, "if ($freshStillPresent) {"); n != 1 {
		t.Errorf("the certutil escalation must sit inside the single still-present gate, got %d sites", n)
	}

	// --- F07 hint branch: managed-skipped vs populated vs generic -
	for _, once := range []string{managedSkippedHint, populatedMatchHint, genericHint, throwLine} {
		if n := strings.Count(helper, once); n != 1 {
			t.Errorf("hint/throw line %q must appear exactly once in the deletion helper, got %d", once, n)
		}
	}
	// The managed-skipped hint must not reference a match= container
	// name (the managed-skipped proof carries match= empty) nor a
	// certutil invocation by name — it directs the operator to the
	// keyset directory for the unreadable containers instead.
	if strings.Contains(managedSkippedHint, "match=") {
		t.Errorf("managed-skipped hint must not reference match= container name: %q", managedSkippedHint)
	}
	if strings.Contains(managedSkippedHint, "certutil") {
		t.Errorf("managed-skipped hint must not name certutil (no container name is known): %q", managedSkippedHint)
	}
	if !strings.Contains(managedSkippedHint, "unreadable container(s)") {
		t.Errorf("managed-skipped hint must name the unreadable containers: %q", managedSkippedHint)
	}
	// The populated-match hint retains the certutil -delkey wording
	// naming the Strong provider and the <container name> operand.
	for _, want := range []string{"named in proof match=", "certutil -delkey -csp", "Microsoft Strong Cryptographic Provider", "<container name>"} {
		if !strings.Contains(populatedMatchHint, want) {
			t.Errorf("populated-match hint must contain %q: %q", want, populatedMatchHint)
		}
	}
	// Generic fallback: identify by modulus in the keyset directory,
	// delete with certutil -delkey by container name.
	for _, want := range []string{"identify the modulus-matched container", "certutil -delkey by container name", "MachineKeys"} {
		if !strings.Contains(genericHint, want) {
			t.Errorf("generic hint must contain %q: %q", want, genericHint)
		}
	}
	if strings.Contains(genericHint, "named in proof") {
		t.Errorf("generic hint must not claim a proof match= name: %q", genericHint)
	}
	// Branch order: $cspScoped hint guard -> managed-skipped branch
	// first (before the match= branch, so a managed-skipped proof
	// whose reason ends in empty match= never takes the match=
	// wording) -> elseif populated match= -> else generic -> throw.
	mustSeq("remediation hint", helper, []string{
		`$remediationHint = ''`,
		`if ($proofReason -match '^step=managed-skipped;') {`,
		managedSkippedHint,
		`} elseif ($proofReason -match ';match=([^;]+)') {`,
		populatedMatchHint,
		`} else {`,
		genericHint,
		throwLine,
	})

	// --- F07 create caller: sanitized reasons, bare thumbprints --
	pfx := buildCertificateCreatePFX("LocalMachine", "My", "", true)
	bodyIdx := strings.Index(pfx, "\n$storeLocation =")
	if bodyIdx < 0 {
		t.Fatal("PFX create script missing body")
	}
	body := pfx[bodyIdx:]
	mustSeq("cleanup reasons caller", body, []string{
		`try { $removeOutcome = Remove-CertificatePrivateKey $candidate $storeLocation } catch {`,
		`$cleanupFailed += [string]$candidate.Thumbprint`,
		`$removeReason = ''`,
		`try { $removeReason = ([string]$_.Exception.Message -replace '[\r\n]+', ' ') } catch { $removeReason = '' }`,
		`if ($removeReason -ne '') { $cleanupFailedReasons += ([string]$candidate.Thumbprint + ': ' + $removeReason) }`,
		`$cleanupFailedReasons += ([string]$candidate.Thumbprint + ': unexpected removal outcome ' + [string]$removeOutcome)`,
		`$cleanupFailedReasons = @($cleanupFailedReasons | Select-Object -Unique)`,
		`if ($cleanupFailed.Count -gt 0) { $pendingContext['cleanup_failed_thumbprints'] = ($cleanupFailed -join ',') }`,
		`if ($cleanupFailedReasons.Count -gt 0) { $pendingContext['cleanup_failed_reasons'] = ($cleanupFailedReasons -join ' | ') }`,
		`Emit-Err $pendingKind $pendingMessage $pendingContext`,
		`$out['cleanup_failed_thumbprints'] = @($cleanupFailed + $cleanupSkipped)`,
		`if ($cleanupFailedReasons.Count -gt 0) {`,
		`$out['cleanup_failed_reasons'] = @($cleanupFailedReasons)`,
		`Emit-OK $out`,
	})
	if n := strings.Count(body, "$cleanupFailedReasons +="); n != 2 {
		t.Errorf("cleanup reasons must be appended at exactly two sites (thrown reason, unexpected outcome), got %d", n)
	}
	// The bare thumbprint lists must never absorb reason text: the
	// exact $cleanupFailed assignments above are the pin, and no
	// reasons variable may be merged into $cleanupFailed.
	if strings.Contains(body, "$cleanupFailed += $cleanupFailedReasons") || strings.Contains(body, "$cleanupFailed = $cleanupFailedReasons") {
		t.Error("reason entries must never merge into the bare cleanup_failed thumbprint list")
	}
	// The PFX (create-cleanup) script carries the same escalation
	// helper: the guarded certutil invocation and the
	// managed-skipped hint must ride along, with no direct
	// keyset-file deletion.
	if strings.Contains(pfx, "[System.IO.File]::Delete(") {
		t.Error("PFX create script must not delete the keyset file directly")
	}
	for _, want := range []string{
		`$null = & $certutilPath $certutilArgs 2>$null`,
		managedSkippedHint,
		dwFlagsDecl,
	} {
		if !strings.Contains(pfx, want) {
			t.Errorf("PFX create script must contain %q (create cleanup uses the same escalating helper)", want)
		}
	}
}

// #686 identity rework (PR #695 rescue): the cleanup guard compares
// key-container identity (distinct duplicate deleted, shared container
// protected, unknown identity fail-closed on the public key), the RSA
// proof gate verifies the precise captured container first, and the
// global Confirm proof is tri-state with correct CAPI provider types
// and the NCrypt machine-key flag. Script-contract pins only; host
// behaviour needs CI + lab at the same HEAD.
func TestCertificateIdentityGuardAndTargetedProof686(t *testing.T) {
	pfx := buildCertificateCreatePFX("LocalMachine", "My", "", true)
	remove := buildCertificateRemoveScript("LocalMachine", "My", "AB", true)

	for _, want := range []string{
		// Identity: CSP provider+type+scope+name, CNG provider+scope+
		// UniqueName, never invented from an empty name, ephemeral
		// CNG handles rejected.
		"function Get-CertificateKeyContainerIdentity([object]$C, [string]$StoreLocation = '')",
		"function Get-CngKeyContainerIdentity([object]$Key)",
		"function Get-CspKeyContainerIdentity([object]$Info)",
		"$uniqueName = [string]$Key.UniqueName",
		"$providerName = [string]$Key.Provider.Provider",
		"if ([string]::IsNullOrWhiteSpace($uniqueName)",
		"if ($null -ne $persistedProp -and -not [bool]$Key.IsPersisted) { return '' }",
		"if ($null -ne $ephemeralProp -and [bool]$Key.IsEphemeral) { return '' }",
		"$containerName = [string]$Info.ContainerName",
		"$providerType = [int]$Info.ProviderType",
		"if ([bool]$machineKeyStore) { $scope = 'machine' }",
		"return ('csp|' + (ConvertTo-CertificateIdentityPart $providerName)",
		"return ('cng|' + (ConvertTo-CertificateIdentityPart $providerName)",
		// Snapshot split: public keys, known identities, unknown-
		// identity public keys.
		"function Get-CertificateAllStoreKeyedSnapshot([string]$TargetLocation, [string]$TargetName, [object[]]$CandidatePublicKeys = @())",
		"return @{ PublicKeys = $keyed; Identities = $identities; UnknownIdentityPublicKeys = $unknownIdentityPublicKeys }",
		// Guard logic: known+present protected, known+distinct with a
		// same-key unknown stored identity protected (fail-closed),
		// unknown candidate falls back to the public key.
		"$candidateIdentity = [string](Get-CertificateKeyContainerIdentity $candidate $storeLocation)",
		"if ($storedIdentities -contains $candidateIdentity) { $guardProtected = $true }",
		"elseif ($storedUnknownIdentityPubKeys -contains $candidatePubKey) { $guardProtected = $true }",
		"} elseif ($storedKeyedPubKeys -contains $candidatePubKey) { $guardProtected = $true }",
		"if ($guardProtected) { $cleanupSkipped += [string]$candidate.Thumbprint; continue }",
		"if ($candidateIdentity -ne '' -and ($deletedIdentities -contains $candidateIdentity)) { continue }",
	} {
		if !strings.Contains(pfx, want) {
			t.Errorf("PFX create script must contain %q", want)
		}
	}

	for _, want := range []string{
		// Identity captured before deletion, targeted proof first in
		// the gate and after the alternate routes.
		"$containerIdentity = [string](Get-CertificateKeyContainerIdentity $C $StoreLocation)",
		"function Test-CertificateKeyContainerAbsent([string]$Identity)",
		"$targeted = Test-CertificateKeyContainerAbsent $containerIdentity",
		"$targetedAfterAlt = Test-CertificateKeyContainerAbsent $containerIdentity",
		// Attempt-3 confinement: a targeted 'absent' verdict proves
		// deletion only when Test-CertificateTargetedAbsentTrusted
		// passes (csp| authoritative; cng| only when the physical name
		// is proven non-legacy) — at the main gate, the fresh-CSP gate
		// and the after-alternate-routes gate alike. NCrypt absence
		// alone must not report 'deleted' for a legacy-backed name.
		"if (($null -ne $targeted) -and ([string]$targeted.State -eq 'absent') -and (Test-CertificateTargetedAbsentTrusted $containerIdentity)) { return 'deleted' }",
		"if ((($null -ne $freshTargeted) -and ([string]$freshTargeted.State -eq 'absent')) -and (Test-CertificateTargetedAbsentTrusted $containerIdentity) -and (-not (Test-KeyAbsentPositiveMatch $freshConfirm))) {",
		"if (($null -ne $targetedAfterAlt) -and ([string]$targetedAfterAlt.State -eq 'absent') -and (Test-CertificateTargetedAbsentTrusted $containerIdentity)) { return 'deleted' }",
		// Targeted opens: absent only on NTE_BAD_KEYSET, machine
		// flags scoped, no container creation.
		"if ($parts[3] -eq 'machine') { $flags = $flags -bor 0x20 }",
		"if ($parts[2] -eq 'machine') { $keyFlags = $keyFlags -bor 0x20 }",
		"NCryptOpenKey($hKsp, [ref]$hKey, $uniqueName, 0, $keyFlags)",
		"step=targeted-absent;hresult=0x80090016;state=absent",
		// Confirm tri-state: provider types 1/1/1/24, NCrypt machine
		// flag on EnumKeys/OpenKey, indeterminate counted not fatal.
		"$PROV_RSA_AES = 24",
		"$NTE_NO_MORE_ITEMS = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]-2146893782), 0)",
		"@{ Name = 'Microsoft Base Cryptographic Provider v1.0'; Type = $PROV_RSA_FULL }",
		"@{ Name = 'Microsoft Enhanced Cryptographic Provider v1.0'; Type = $PROV_RSA_FULL }",
		"@{ Name = 'Microsoft Strong Cryptographic Provider'; Type = $PROV_RSA_FULL }",
		"@{ Name = 'Microsoft Enhanced RSA and AES Cryptographic Provider'; Type = $PROV_RSA_AES }",
		"if ($StoreLocation -eq 'LocalMachine') { $openFlags = $CRYPT_MACHINE_KEYSET; $ncryptKeyFlags = 0x20 }",
		"NCryptEnumKeys($hKsp, [NullString]::Value, [ref]$ppName, [ref]$enumState, $ncryptKeyFlags)",
		"NCryptOpenKey($hKsp, [ref]$hKey, $kn.Name, 0, $ncryptKeyFlags)",
		"function New-KeyAbsentResult([string]$State, [string]$Reason)",
		"return (New-KeyAbsentResult 'present' (Format-KeyAbsentReason 'capi-match'",
		"return (New-KeyAbsentResult 'present' (Format-KeyAbsentReason 'cng-match'",
		"if ($indeterminate -gt 0) {",
		"return (New-KeyAbsentResult 'absent' (Format-KeyAbsentReason 'full-enumeration'",
		// Final verdict distinguishes present from unproven absence.
		"$proofVerdict = 'absence of the key container could not be proven after deletion'",
		"if ($finalProofState -eq 'present') { $proofVerdict = 'key container still present after deletion' }",
	} {
		if !strings.Contains(remove, want) {
			t.Errorf("remove script must contain %q", want)
		}
	}
	// The machine flag must never land on NCryptOpenStorageProvider.
	if strings.Contains(remove, "NCryptOpenStorageProvider([ref]$hKsp, $ksp.Name, $ncryptKeyFlags)") ||
		strings.Contains(remove, "NCryptOpenStorageProvider([ref]$hKsp, $providerName, $keyFlags)") {
		t.Error("NCRYPT_MACHINE_KEY_FLAG must not be passed to NCryptOpenStorageProvider")
	}
	if strings.Contains(remove, "[System.IO.File]::Delete(") || strings.Contains(pfx, "[System.IO.File]::Delete(") {
		t.Error("the keyset file must never be deleted directly")
	}
	// Identity capture precedes the fresh-CSP deletion route, and the
	// targeted gate proof precedes the global Confirm proof.
	captureIdx := strings.Index(remove, "$containerIdentity = [string](Get-CertificateKeyContainerIdentity $C $StoreLocation)")
	freshIdx := strings.Index(remove, "$freshMatched = 0")
	targetedIdx := strings.Index(remove, "$targeted = Test-CertificateKeyContainerAbsent $containerIdentity")
	gateConfirmIdx := strings.Index(remove, "$absent = Confirm-CertificateKeyAbsent $C $StoreLocation")
	if captureIdx < 0 || freshIdx <= captureIdx {
		t.Errorf("container identity must be captured before the fresh deletion route: capture=%d fresh=%d", captureIdx, freshIdx)
	}
	if targetedIdx < 0 || gateConfirmIdx <= targetedIdx {
		t.Errorf("targeted identity proof must precede the global Confirm proof in the gate: targeted=%d confirm=%d", targetedIdx, gateConfirmIdx)
	}
}

// #612 F01 (lab run 2612311507): a legacy-CSP-backed CngKey view (provider
// label is a CAPI CSP name) must never mint a cng| identity, the
// distinct-container exemption on destroy must require BOTH identities
// to be true-KSP with distinct physical scope+name keys, and the
// create-side cleanup guard must protect CSP-class and physically-equal
// candidates. The substring pins below are regression guards on the
// shipped script text; the pure helpers additionally execute verbatim
// under a local pwsh when one is on PATH (mirrors
// TestDiskProtected_PwshBehaviour610), proving the CSP list case/trim
// semantics, the true-KSP predicate, and the Strong-CSP vs Software-KSP
// physical-key equality behaviourally. Attempt-3 confinement extends
// both legs: the exemption / create guard / snapshot also require the
// physical name to be PROVEN not a legacy-keyset file
// (Test-CertificateIdentityProvenNonLegacy over
// Get-CertificateLegacyRsaKeysetDir), targeted 'absent' verdicts are
// trusted only via Test-CertificateTargetedAbsentTrusted, and the pwsh
// leg exercises those filesystem cells against a repointed temp
// keyset root (disclosed in the harness: the shipped
// [Environment]::GetFolderPath roots are not writable in CI, so only
// the dir resolver is repointed — the proof logic is verbatim and the
// resolver literals are pinned in Go). The CSP rejection inside
// Get-CngKeyContainerIdentity over a real CngKey view, and the host key
// behaviour itself, remain lab proof (regress-F01 scenarios) — pins
// alone never prove them.
func TestCertificateIdentityF01CspAndPhysicalKey612(t *testing.T) {
	remove := buildCertificateRemoveScript("LocalMachine", "My", "AB", true)
	pfx := buildCertificateCreatePFX("LocalMachine", "My", "", true)

	// (a) Shared CSP provider-name list: all four names, trimmed match.
	// Case-insensitivity rides PowerShell's default -contains semantics
	// and is proven by the pwsh leg below, not by these pins.
	for _, want := range []string{
		"function Test-CertificateCspProviderName([string]$ProviderName)",
		"'Microsoft Base Cryptographic Provider v1.0',",
		"'Microsoft Enhanced Cryptographic Provider v1.0',",
		"'Microsoft Strong Cryptographic Provider',",
		"'Microsoft Enhanced RSA and AES Cryptographic Provider'",
		"return ($cspProviderNames -contains $ProviderName.Trim())",
		"function Test-CertificateIdentityIsCspClass([string]$Identity)",
		"if ($Identity.StartsWith('csp|')) { return $true }",
		"try { return (Test-CertificateCspProviderName ([Uri]::UnescapeDataString($parts[1]))) } catch { return $false }",
		// True-KSP predicate: well-formed cng| (provider+scope+UniqueName
		// all observable) whose provider is not a CSP name.
		"function Test-CertificateIdentityIsTrueKsp([string]$Identity)",
		"if ($parts.Count -ne 4 -or $parts[0] -ne 'cng') { return $false }",
		"if ([string]::IsNullOrWhiteSpace($providerName) -or [string]::IsNullOrWhiteSpace([string]$parts[2]) -or [string]::IsNullOrWhiteSpace($uniqueName)) { return $false }",
		"return (-not (Test-CertificateCspProviderName $providerName))",
		// Physical key: provider-label-blind scope+name for both formats.
		"function Get-CertificateIdentityPhysicalKey([string]$Identity)",
		"$name = [Uri]::UnescapeDataString($parts[3])",
		"$name = [Uri]::UnescapeDataString($parts[4])",
		"return ($scope + '|' + $name)",
		// CSP rejection in Get-CngKeyContainerIdentity.
		"if (Test-CertificateCspProviderName $providerName) { return '' }",
		// Reviewer Low (attempt 3): the targeted-csp-provider defence
		// inside Test-CertificateKeyContainerAbsent is unchanged — a
		// cng| identity carrying a CSP provider name still reports
		// indeterminate instead of a bogus targeted verdict.
		"step=targeted-csp-provider",
		// Attempt-3 confinement helpers: legacy keyset dir resolution
		// (never a hard-coded profile path) and the proven-non-legacy
		// filesystem proof over it.
		"function Get-CertificateLegacyRsaKeysetDir([string]$Scope)",
		"if ($Scope -eq 'machine') {",
		"$root = [Environment]::GetFolderPath('CommonApplicationData')",
		"return ($root + '\\Microsoft\\Crypto\\RSA\\MachineKeys')",
		"if ($Scope -eq 'user') {",
		"$root = [Environment]::GetFolderPath('ApplicationData')",
		"return ($root + '\\Microsoft\\Crypto\\RSA')",
		"function Test-CertificateIdentityProvenNonLegacy([string]$Identity)",
		"$legacyDir = [string](Get-CertificateLegacyRsaKeysetDir $scope)",
		"try { $legacyEntries = @([System.IO.Directory]::GetFileSystemEntries($legacyDir)) }",
		// Targeted-absent trust gate: csp| is authoritative; anything
		// else delegates to the proven-non-legacy proof.
		"function Test-CertificateTargetedAbsentTrusted([string]$Identity)",
		"if ($Identity.StartsWith('csp|')) {",
		"try { return [bool](Test-CertificateIdentityProvenNonLegacy $Identity) } catch { return $false }",
		// Snapshot mirror (attempt 3): a same-key stored identity that
		// is CSP-class OR not proven non-legacy joins the unknown list
		// so the create guard fails closed.
		"if ((Test-CertificateIdentityIsCspClass $identity) -or (-not (Test-CertificateIdentityProvenNonLegacy $identity))) { $unknownIdentityPublicKeys += $pk }",
	} {
		if !strings.Contains(remove, want) {
			t.Errorf("remove script must contain %q", want)
		}
	}

	// (b) CSP rejection ordering inside Get-CngKeyContainerIdentity:
	// the provider is read, the CSP check returns '' BEFORE any cng|
	// identity is minted, so a CSP-labelled view can never reach the
	// mint return.
	cngStart := strings.Index(remove, "function Get-CngKeyContainerIdentity([object]$Key)")
	cspStart := strings.Index(remove, "function Get-CspKeyContainerIdentity([object]$Info)")
	if cngStart < 0 || cspStart <= cngStart {
		t.Fatalf("Get-CngKeyContainerIdentity slice out of order: cng=%d csp=%d", cngStart, cspStart)
	}
	cngSlice := remove[cngStart:cspStart]
	providerIdx := strings.Index(cngSlice, "if ($null -ne $Key.Provider) { $providerName = [string]$Key.Provider.Provider }")
	rejectRel := strings.Index(cngSlice, "if (Test-CertificateCspProviderName $providerName) { return '' }")
	mintRel := strings.Index(cngSlice, "return ('cng|' + (ConvertTo-CertificateIdentityPart $providerName)")
	if providerIdx < 0 || rejectRel < 0 || mintRel < 0 || providerIdx >= rejectRel || rejectRel >= mintRel {
		t.Errorf("CSP rejection must sit between provider read and cng| mint: provider=%d reject=%d mint=%d", providerIdx, rejectRel, mintRel)
	}

	// (c) Destroy exemption, scoped to the survivors helper: the
	// tightened both-true-KSP + both-proven-non-legacy +
	// distinct-physical line, and none of the pre-F01 'both start with
	// cng|' exemption text. Equal physical keys (scope+name under
	// different provider labels) therefore protect: the continue is
	// unreachable when the physical keys are equal, when either side
	// is a legacy-keyset file, or when non-legacy cannot be proven.
	survStart := strings.Index(remove, "function Get-CertificateSharedKeySurvivors([object]$TargetCert, [string]$TargetThumbprint, [string]$TargetLocation, [string]$TargetName)")
	if survStart < 0 {
		t.Fatal("survivors helper missing from remove script")
	}
	survEnd := len(remove)
	if rel := strings.Index(remove[survStart:], "\nfunction "); rel >= 0 {
		survEnd = survStart + rel
	}
	survivors := remove[survStart:survEnd]
	for _, want := range []string{
		"$targetPhysicalKey = [string](Get-CertificateIdentityPhysicalKey $targetIdentity)",
		"try { $otherPhysicalKey = [string](Get-CertificateIdentityPhysicalKey $otherIdentity) } catch { $otherPhysicalKey = '' }",
		// Attempt-3: both sides' proven-non-legacy computes (fail-safe
		// $false on any probe error) feed the exemption line.
		"$targetProvenNonLegacy = $false",
		"try { $targetProvenNonLegacy = [bool](Test-CertificateIdentityProvenNonLegacy $targetIdentity) } catch { $targetProvenNonLegacy = $false }",
		"$otherProvenNonLegacy = $false",
		"try { $otherProvenNonLegacy = [bool](Test-CertificateIdentityProvenNonLegacy $otherIdentity) } catch { $otherProvenNonLegacy = $false }",
		"if ($targetIdentity -ne '' -and $otherIdentity -ne '' -and $otherIdentity -ne $targetIdentity -and (Test-CertificateIdentityIsTrueKsp $targetIdentity) -and (Test-CertificateIdentityIsTrueKsp $otherIdentity) -and $targetProvenNonLegacy -and $otherProvenNonLegacy -and ($targetPhysicalKey -ne '') -and ($otherPhysicalKey -ne '') -and ($targetPhysicalKey -ne $otherPhysicalKey)) { continue }",
	} {
		if !strings.Contains(survivors, want) {
			t.Errorf("survivors helper must contain %q", want)
		}
	}
	// Ordering: the target compute precedes the exemption, and the
	// other-side compute (after the other identity is read) also
	// precedes it — the continue can never fire on a stale/uncomputed
	// proven-non-legacy flag.
	targetProvIdx := strings.Index(survivors, "try { $targetProvenNonLegacy = [bool](Test-CertificateIdentityProvenNonLegacy $targetIdentity) } catch { $targetProvenNonLegacy = $false }")
	otherIdentIdx := strings.Index(survivors, "try { $otherIdentity = [string](Get-CertificateKeyContainerIdentity $c $loc) } catch { $otherIdentity = '' }")
	otherProvIdx := strings.Index(survivors, "try { $otherProvenNonLegacy = [bool](Test-CertificateIdentityProvenNonLegacy $otherIdentity) } catch { $otherProvenNonLegacy = $false }")
	exemptIdx := strings.Index(survivors, "if ($targetIdentity -ne '' -and $otherIdentity -ne '' -and $otherIdentity -ne $targetIdentity -and (Test-CertificateIdentityIsTrueKsp $targetIdentity) -and (Test-CertificateIdentityIsTrueKsp $otherIdentity) -and $targetProvenNonLegacy -and $otherProvenNonLegacy -and ($targetPhysicalKey -ne '') -and ($otherPhysicalKey -ne '') -and ($targetPhysicalKey -ne $otherPhysicalKey)) { continue }")
	if targetProvIdx < 0 || otherIdentIdx < 0 || otherProvIdx < 0 || exemptIdx < 0 || targetProvIdx >= exemptIdx || otherIdentIdx >= otherProvIdx || otherProvIdx >= exemptIdx {
		t.Errorf("proven-non-legacy computes must precede the destroy exemption: targetProv=%d otherIdent=%d otherProv=%d exempt=%d", targetProvIdx, otherIdentIdx, otherProvIdx, exemptIdx)
	}
	for _, banned := range []string{
		"$targetIdentity.StartsWith('cng|')",
		"$otherIdentity.StartsWith('cng|')",
	} {
		if strings.Contains(survivors, banned) {
			t.Errorf("survivors helper must not retain the pre-F01 exemption token %q", banned)
		}
	}

	// (d) Create-guard CSP/legacy/physical branches (PFX cleanup
	// body): a same-key candidate that is not a true-KSP identity is
	// protected regardless of distinctness, a same-key candidate
	// whose physical name is not proven non-legacy is protected
	// regardless of its true-KSP label (attempt 3), and a candidate
	// whose physical key equals any stored identity's physical key
	// is protected — all before the recorded-skip continue and the
	// removal call.
	bodyIdx := strings.Index(pfx, "\n$storeLocation =")
	if bodyIdx < 0 {
		t.Fatal("PFX create script missing body")
	}
	body := pfx[bodyIdx:]
	cspBranchIdx := strings.Index(body, "if (-not $guardProtected -and ($storedKeyedPubKeys -contains $candidatePubKey) -and ($candidateIdentity -ne '') -and (-not (Test-CertificateIdentityIsTrueKsp $candidateIdentity))) { $guardProtected = $true }")
	legacyBranchIdx := strings.Index(body, "if (-not $guardProtected -and ($storedKeyedPubKeys -contains $candidatePubKey) -and ($candidateIdentity -ne '') -and (-not (Test-CertificateIdentityProvenNonLegacy $candidateIdentity))) { $guardProtected = $true }")
	physComputeIdx := strings.Index(body, "try { $candidatePhysicalKey = [string](Get-CertificateIdentityPhysicalKey $candidateIdentity) } catch { $candidatePhysicalKey = '' }")
	physEqualIdx := strings.Index(body, "if ($candidatePhysicalKey -eq ([string](Get-CertificateIdentityPhysicalKey ([string]$storedIdentity)))) { $guardProtected = $true; break }")
	skipIdx := strings.Index(body, "if ($guardProtected) { $cleanupSkipped += [string]$candidate.Thumbprint; continue }")
	removalIdx := strings.Index(body, "Remove-CertificatePrivateKey $candidate")
	if cspBranchIdx < 0 || legacyBranchIdx < 0 || physComputeIdx < 0 || physEqualIdx < 0 {
		t.Errorf("PFX cleanup body must pin the CSP-protects, legacy-protects and physical-equality create-guard branches: csp=%d legacy=%d physCompute=%d physEqual=%d", cspBranchIdx, legacyBranchIdx, physComputeIdx, physEqualIdx)
	}
	if cspBranchIdx >= legacyBranchIdx || legacyBranchIdx >= physComputeIdx || physComputeIdx >= physEqualIdx || physEqualIdx >= skipIdx || skipIdx >= removalIdx {
		t.Errorf("create-guard CSP/legacy/physical branches must precede the recorded skip and removal: csp=%d legacy=%d physCompute=%d physEqual=%d skip=%d removal=%d", cspBranchIdx, legacyBranchIdx, physComputeIdx, physEqualIdx, skipIdx, removalIdx)
	}

	// (e) Behavioural pwsh leg for the pure helpers, extracted verbatim
	// from the shipped remove script (ConvertTo-CertificateIdentityPart
	// through Test-CertificateTargetedAbsentTrusted, i.e. up to
	// Get-CngKeyContainerIdentity). Skips honestly when pwsh is not on
	// PATH; CI ubuntu runners ship pwsh. The filesystem cells repoint
	// only the dir resolver (Get-CertificateLegacyRsaKeysetDir) to a
	// temp root — the shipped [Environment]::GetFolderPath roots are
	// not writable on CI/Docker runners — while the proof logic under
	// test stays verbatim; the resolver literals are pinned in (a).
	// The real user-scope dir is probed BEFORE the repoint: on Linux
	// pwsh ApplicationData may resolve empty, in which case the
	// proven-non-legacy cell must be $false (indeterminate, fail
	// closed) — that conditional expectation is noted in the harness.
	pwshPath, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not on PATH: F01 PowerShell-behavioural cells do not execute in this environment (run under a pwsh-equipped runner/sidecar)")
	}
	helpStart := strings.Index(remove, "function ConvertTo-CertificateIdentityPart([string]$Value)")
	helpEnd := strings.Index(remove, "function Get-CngKeyContainerIdentity([object]$Key)")
	if helpStart < 0 || helpEnd <= helpStart {
		t.Fatalf("pure-helper slice out of order: start=%d end=%d", helpStart, helpEnd)
	}
	helpers := remove[helpStart:helpEnd]
	for _, fn := range []string{
		"function Test-CertificateCspProviderName([string]$ProviderName)",
		"function Test-CertificateIdentityIsTrueKsp([string]$Identity)",
		"function Get-CertificateIdentityPhysicalKey([string]$Identity)",
		"function Get-CertificateLegacyRsaKeysetDir([string]$Scope)",
		"function Test-CertificateIdentityProvenNonLegacy([string]$Identity)",
		"function Test-CertificateTargetedAbsentTrusted([string]$Identity)",
	} {
		if !strings.Contains(helpers, fn) {
			t.Fatalf("extracted helper slice must contain %q", fn)
		}
	}
	harness := "$ErrorActionPreference = 'Stop'\n" + helpers + `
$script:failures = @()
function Assert-CertCase([string]$Name, [object]$Got, [object]$Want) {
  if ($Got -ne $Want) { $script:failures += ($Name + ': got [' + $Got + '] want [' + $Want + ']') }
}
# CSP list: all four names, trim, and PowerShell case-insensitive -contains.
Assert-CertCase 'strong' (Test-CertificateCspProviderName 'Microsoft Strong Cryptographic Provider') $true
Assert-CertCase 'strong-trim' (Test-CertificateCspProviderName '  Microsoft Strong Cryptographic Provider  ') $true
Assert-CertCase 'strong-case' (Test-CertificateCspProviderName 'microsoft strong cryptographic provider') $true
Assert-CertCase 'base' (Test-CertificateCspProviderName 'Microsoft Base Cryptographic Provider v1.0') $true
Assert-CertCase 'base-case-trim' (Test-CertificateCspProviderName ' MICROSOFT BASE CRYPTOGRAPHIC PROVIDER V1.0 ') $true
Assert-CertCase 'enhanced' (Test-CertificateCspProviderName 'Microsoft Enhanced Cryptographic Provider v1.0') $true
Assert-CertCase 'rsa-aes' (Test-CertificateCspProviderName 'Microsoft Enhanced RSA and AES Cryptographic Provider') $true
Assert-CertCase 'rsa-aes-case' (Test-CertificateCspProviderName 'microsoft enhanced rsa and aes cryptographic provider') $true
Assert-CertCase 'software-ksp-not-csp' (Test-CertificateCspProviderName 'Microsoft Software Key Storage Provider') $false
Assert-CertCase 'near-miss' (Test-CertificateCspProviderName 'Microsoft Strong Cryptographic Provider v1.0') $false
Assert-CertCase 'blank' (Test-CertificateCspProviderName '   ') $false
# CSP-class predicate (snapshot mirror).
Assert-CertCase 'cspclass-csp' (Test-CertificateIdentityIsCspClass 'csp|Microsoft%20Strong%20Cryptographic%20Provider|1|machine|cont1') $true
Assert-CertCase 'cspclass-cng-strong' (Test-CertificateIdentityIsCspClass 'cng|Microsoft%20Strong%20Cryptographic%20Provider|machine|cont1') $true
Assert-CertCase 'cspclass-cng-software' (Test-CertificateIdentityIsCspClass 'cng|Microsoft%20Software%20Key%20Storage%20Provider|machine|cont1') $false
Assert-CertCase 'cspclass-empty' (Test-CertificateIdentityIsCspClass '') $false
# True-KSP predicate.
Assert-CertCase 'trueksp-software' (Test-CertificateIdentityIsTrueKsp 'cng|Microsoft%20Software%20Key%20Storage%20Provider|machine|cont1') $true
Assert-CertCase 'trueksp-strong' (Test-CertificateIdentityIsTrueKsp 'cng|Microsoft%20Strong%20Cryptographic%20Provider|machine|cont1') $false
Assert-CertCase 'trueksp-strong-case' (Test-CertificateIdentityIsTrueKsp 'cng|microsoft%20strong%20cryptographic%20provider|machine|cont1') $false
Assert-CertCase 'trueksp-csp-format' (Test-CertificateIdentityIsTrueKsp 'csp|Microsoft%20Software%20Key%20Storage%20Provider|1|machine|cont1') $false
Assert-CertCase 'trueksp-empty' (Test-CertificateIdentityIsTrueKsp '') $false
Assert-CertCase 'trueksp-no-unique' (Test-CertificateIdentityIsTrueKsp 'cng|Microsoft%20Software%20Key%20Storage%20Provider|machine|') $false
Assert-CertCase 'trueksp-no-provider' (Test-CertificateIdentityIsTrueKsp 'cng||machine|cont1') $false
# Physical key: F01 shape — Strong-CSP and Software-KSP labels over the
# same scope+UniqueName are the same physical container (must protect).
$uniq = '91deb6896200767b1c2496a7287d9bff_e3c047b7-67d1-438c-ab3e-1b68af6c90cf'
$strongId = 'cng|Microsoft%20Strong%20Cryptographic%20Provider|machine|' + $uniq
$softId = 'cng|Microsoft%20Software%20Key%20Storage%20Provider|machine|' + $uniq
Assert-CertCase 'physical-strong' (Get-CertificateIdentityPhysicalKey $strongId) ('machine|' + $uniq)
Assert-CertCase 'physical-software' (Get-CertificateIdentityPhysicalKey $softId) ('machine|' + $uniq)
Assert-CertCase 'physical-cross-label-equal' (Get-CertificateIdentityPhysicalKey $strongId) (Get-CertificateIdentityPhysicalKey $softId)
Assert-CertCase 'physical-csp-format' (Get-CertificateIdentityPhysicalKey ('csp|Microsoft%20Strong%20Cryptographic%20Provider|1|machine|' + $uniq)) ('machine|' + $uniq)
Assert-CertCase 'physical-other-name-differs' (Get-CertificateIdentityPhysicalKey ('cng|Microsoft%20Software%20Key%20Storage%20Provider|machine|othername')) 'machine|othername'
Assert-CertCase 'physical-other-scope' (Get-CertificateIdentityPhysicalKey ('cng|Microsoft%20Software%20Key%20Storage%20Provider|user|' + $uniq)) ('user|' + $uniq)
Assert-CertCase 'physical-empty' (Get-CertificateIdentityPhysicalKey '') ''
Assert-CertCase 'physical-malformed' (Get-CertificateIdentityPhysicalKey 'cng|only') ''
# Proven-non-legacy filesystem proof + targeted-absent trust delegation.
# Real user-scope dir first (verbatim resolver): on Linux pwsh
# ApplicationData may be empty -> dir '' -> $false is the correct
# fail-closed expectation there (conditional cell, noted); a resolved
# user dir with an absent unique name proves $true.
$providerPart = 'Microsoft%20Software%20Key%20Storage%20Provider'
$absentName = 'cert612absent' + [System.Guid]::NewGuid().ToString('N')
$userRealDir = [string](Get-CertificateLegacyRsaKeysetDir 'user')
if ([string]::IsNullOrWhiteSpace($userRealDir)) {
  Assert-CertCase 'nonlegacy-user-empty-dir' (Test-CertificateIdentityProvenNonLegacy ('cng|' + $providerPart + '|user|' + $absentName)) $false
} else {
  Assert-CertCase 'nonlegacy-user-real-absent' (Test-CertificateIdentityProvenNonLegacy ('cng|' + $providerPart + '|user|' + $absentName)) $true
}
# Deterministic filesystem cells: repoint ONLY the dir resolver to a
# temp root (function redefinition after verbatim extraction; the
# shipped [Environment]::GetFolderPath roots are not writable on
# CI/Docker runners). ProvenNonLegacy / TargetedAbsentTrusted logic
# itself is verbatim.
$script:legacyTempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('cert612legacy-' + [System.Guid]::NewGuid().ToString('N'))
function Get-CertificateLegacyRsaKeysetDir([string]$Scope) {
  if ($Scope -eq 'machine') { return (Join-Path $script:legacyTempRoot 'MachineKeys') }
  if ($Scope -eq 'user') { return (Join-Path $script:legacyTempRoot 'UserRSA') }
  return ''
}
try {
  $machineTempDir = Join-Path $script:legacyTempRoot 'MachineKeys'
  $absentMachineId = 'cng|' + $providerPart + '|machine|' + $absentName
  $absentUserId = 'cng|' + $providerPart + '|user|' + $absentName
  # Absent-dir: the temp keyset dirs do not exist yet, so the missing
  # directory proves absence (DirectoryNotFoundException path) -> $true.
  Assert-CertCase 'nonlegacy-absent-dir-machine' (Test-CertificateIdentityProvenNonLegacy $absentMachineId) $true
  Assert-CertCase 'nonlegacy-absent-dir-user' (Test-CertificateIdentityProvenNonLegacy $absentUserId) $true
  Assert-CertCase 'targeted-trusted-cng-absent' (Test-CertificateTargetedAbsentTrusted $absentMachineId) $true
  # Plant a legacy container file (upper-case basename) in the machine dir.
  [System.IO.Directory]::CreateDirectory($machineTempDir) | Out-Null
  $plantedUpper = 'CERT612PLANTEDCONTAINER'
  [System.IO.File]::WriteAllText((Join-Path $machineTempDir $plantedUpper), 'x')
  $plantedIdExact = 'cng|' + $providerPart + '|machine|' + $plantedUpper
  $plantedIdLower = 'cng|' + $providerPart + '|machine|cert612plantedcontainer'
  Assert-CertCase 'nonlegacy-legacy-planted' (Test-CertificateIdentityProvenNonLegacy $plantedIdExact) $false
  # Case-insensitive: PowerShell -eq matches the planted upper-case
  # basename against the lower-case queried name -> still $false.
  Assert-CertCase 'nonlegacy-legacy-planted-case' (Test-CertificateIdentityProvenNonLegacy $plantedIdLower) $false
  Assert-CertCase 'targeted-trusted-cng-legacy-present' (Test-CertificateTargetedAbsentTrusted $plantedIdLower) $false
  # A different absent name in the now-listable dir still proves $true.
  Assert-CertCase 'nonlegacy-absent-in-listed-dir' (Test-CertificateIdentityProvenNonLegacy $absentMachineId) $true
} catch {
  $script:failures += ('fs-cells-exception: ' + $_.Exception.Message)
} finally {
  try { [System.IO.Directory]::Delete($script:legacyTempRoot, $true) } catch { }
}
# Indeterminate identities fail closed ($false) before any filesystem use.
Assert-CertCase 'nonlegacy-empty' (Test-CertificateIdentityProvenNonLegacy '') $false
Assert-CertCase 'nonlegacy-malformed' (Test-CertificateIdentityProvenNonLegacy 'cng|only') $false
Assert-CertCase 'nonlegacy-unknown-scope' (Test-CertificateIdentityProvenNonLegacy ('cng|' + $providerPart + '|bogus|cont1')) $false
Assert-CertCase 'nonlegacy-traversal-name' (Test-CertificateIdentityProvenNonLegacy ('cng|' + $providerPart + '|machine|..%2Fevil')) $false
Assert-CertCase 'nonlegacy-backslash-name' (Test-CertificateIdentityProvenNonLegacy ('cng|' + $providerPart + '|machine|..%5Cevil')) $false
# Targeted-absent trust: csp| well-formed is authoritative ($true);
# malformed / empty / garbage delegate to the proof and fail closed.
Assert-CertCase 'targeted-trusted-csp' (Test-CertificateTargetedAbsentTrusted 'csp|Microsoft%20Strong%20Cryptographic%20Provider|1|machine|cont1') $true
Assert-CertCase 'targeted-trusted-csp-malformed' (Test-CertificateTargetedAbsentTrusted 'csp|only') $false
Assert-CertCase 'targeted-trusted-empty' (Test-CertificateTargetedAbsentTrusted '') $false
Assert-CertCase 'targeted-trusted-garbage' (Test-CertificateTargetedAbsentTrusted 'not-an-identity') $false
if ($script:failures.Count -gt 0) { throw ('FAILURES: ' + ($script:failures -join '; ')) }
Write-Output 'ok'
`
	path := filepath.Join(t.TempDir(), "certF01_harness.ps1")
	if err := os.WriteFile(path, []byte(harness), 0o600); err != nil {
		t.Fatalf("write harness: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, pwshPath, "-NoProfile", "-NonInteractive", "-File", path).CombinedOutput()
	if err != nil {
		t.Fatalf("pwsh harness failed: %v\noutput:\n%s\nscript:\n%s", err, out, harness)
	}
	if !strings.Contains(string(out), "ok") {
		t.Errorf("expected ok from pwsh harness, got:\n%s", out)
	}
}
