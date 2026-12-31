// Package winclient - CertificateClientImpl is the concrete CertificateClient
// backed by PowerShell over SSH (issue #222).
//
// Security invariants:
//   - All user-supplied strings are interpolated via psQuote (single-quoted
//     PowerShell literal with embedded single-quotes doubled); no raw
//     concatenation of user input into PS scripts.
//   - The PEM / PFX payload and the PFX password travel to the host on
//     stdin via RunPowerShellWithInput ([Console]::In.ReadToEnd / first
//     line), never in the script body, the -EncodedCommand bootstrap or SSH
//     session logs. They are never written to CertificateError.Message or
//     Context either.
//
// Reused helpers from the same package:
//   - psQuote       - safe PS string literals (psquote.go)
//   - runEnvelope   - shared JSON envelope pipeline (envelope.go)
package winclient

import (
	"context"
	"crypto/sha1" //nolint:gosec // Windows thumbprints are SHA-1 by platform definition, not a security choice
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Compile-time assertion: CertificateClientImpl satisfies CertificateClient.
var _ CertificateClient = (*CertificateClientImpl)(nil)

// CertificateClientImpl is the PowerShell/SSH-backed CertificateClient.
type CertificateClientImpl struct {
	c *Client
}

// NewCertificateClient wraps the given SSH Client.
func NewCertificateClient(c *Client) *CertificateClientImpl {
	return &CertificateClientImpl{c: c}
}

// runCertificatePowerShell is the package-level indirection used by
// CertificateClientImpl. Tests may override it; production code must not.
// The stdin string carries the payload (base64 DER for PEM, password line +
// base64 PFX for PFX bundles); scripts that take no payload pass "".
var runCertificatePowerShell = func(ctx context.Context, c *Client, script, stdin string) (string, string, error) {
	return c.RunPowerShellWithInput(ctx, script, stdin)
}

// ---------------------------------------------------------------------------
// Pure-Go PEM helpers (no host round-trip)
// ---------------------------------------------------------------------------

// ParseCertificatePEM decodes the first CERTIFICATE block of pemText and
// returns its DER bytes. It rejects empty input, input without a
// CERTIFICATE block, and malformed base64 inside the block.
func ParseCertificatePEM(pemText string) ([]byte, error) {
	trimmed := strings.TrimSpace(pemText)
	// A leading UTF-8 BOM (EF BB BF, the Notepad default) is not
	// whitespace for TrimSpace and breaks pem.Decode's
	// "-----BEGIN " prefix match: strip it (repeatedly, then re-trim)
	// so a BOM-prefixed PEM parses like its clean spelling.
	for strings.HasPrefix(trimmed, "\uFEFF") {
		trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "\uFEFF"))
	}
	if trimmed == "" {
		return nil, NewCertificateError(CertificateErrorCorruptCertificate,
			"certificate_pem must contain a PEM-encoded certificate (missing CERTIFICATE block)", nil, nil)
	}
	rest := []byte(trimmed)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, NewCertificateError(CertificateErrorCorruptCertificate,
				"certificate_pem must contain a PEM-encoded certificate (missing CERTIFICATE block)", nil, nil)
		}
		if block.Type == "CERTIFICATE" {
			if len(block.Bytes) == 0 {
				return nil, NewCertificateError(CertificateErrorCorruptCertificate,
					"certificate_pem contains an empty CERTIFICATE block", nil, nil)
			}
			return block.Bytes, nil
		}
		if len(rest) == 0 {
			return nil, NewCertificateError(CertificateErrorCorruptCertificate,
				"certificate_pem must contain a PEM-encoded certificate (missing CERTIFICATE block)", nil, nil)
		}
	}
}

// NormalizeCertificatePEM re-encodes the first CERTIFICATE block of pemText
// canonically (LF line endings, 64-column base64, trailing newline), so
// semantically identical inputs (CRLF, wrapped differently, bundled with a
// chain or private key) converge to one state spelling.
func NormalizeCertificatePEM(pemText string) (string, error) {
	der, err := ParseCertificatePEM(pemText)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

// PEMThumbprint returns the Windows-style SHA-1 thumbprint (uppercase hex)
// of the first CERTIFICATE block in pemText.
func PEMThumbprint(pemText string) (string, error) {
	der, err := ParseCertificatePEM(pemText)
	if err != nil {
		return "", err
	}
	// Windows thumbprints are SHA-1 by platform definition (Cert:\ paths,
	// Get-ChildItem Thumbprint), not a security choice.
	sum := sha1.Sum(der) //nolint:gosec
	return strings.ToUpper(hex.EncodeToString(sum[:])), nil
}

// PEMThumbprintSHA256 returns the SHA-256 digest (uppercase hex) of the
// first CERTIFICATE block in pemText.
func PEMThumbprintSHA256(pemText string) (string, error) {
	der, err := ParseCertificatePEM(pemText)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return strings.ToUpper(hex.EncodeToString(sum[:])), nil
}

// ---------------------------------------------------------------------------
// Client-side input validation (defence in depth; the schema validates first)
// ---------------------------------------------------------------------------

// CanonicalCertificateStoreLocation normalises the store location
// case-insensitively to its canonical spelling.
func CanonicalCertificateStoreLocation(raw string) (string, error) {
	switch {
	case strings.EqualFold(strings.TrimSpace(raw), CertificateStoreLocalMachine):
		return CertificateStoreLocalMachine, nil
	case strings.EqualFold(strings.TrimSpace(raw), CertificateStoreCurrentUser):
		return CertificateStoreCurrentUser, nil
	default:
		return "", NewCertificateError(CertificateErrorStoreNotFound,
			fmt.Sprintf("unknown store location %q (want %q or %q)", raw, CertificateStoreLocalMachine, CertificateStoreCurrentUser),
			nil, map[string]string{"store_location": raw})
	}
}

// knownCertificateStoreNames holds the canonical spellings of the
// well-known Windows store names (physical Cert:\ names, case-insensitive
// on the host). Unknown values are custom stores and pass through verbatim.
var knownCertificateStoreNames = []string{
	"My",
	"Root",
	"CA",
	"Trust",
	"AuthRoot",
	"Disallowed",
	"TrustedPeople",
	"TrustedPublisher",
	"AddressBook",
}

// CanonicalCertificateStoreName validates the store name: non-empty and
// free of "/" (the resource ID separator). Backslashes are rejected too:
// they never occur in real store names and would corrupt Cert: paths.
// Control characters (including CR/LF, which would create a fragile
// multi-line store name and import ID) are rejected as well: the provider
// schema validates first, this is defence in depth. Well-known store names
// canonicalise case-insensitively to their canonical spelling (e.g. "my" ->
// "My"); unknown (custom) names pass through verbatim after trimming
// surrounding whitespace.
func CanonicalCertificateStoreName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", NewCertificateError(CertificateErrorStoreNotFound,
			"store name must not be empty", nil, nil)
	}
	if strings.ContainsAny(trimmed, "/\\") {
		return "", NewCertificateError(CertificateErrorStoreNotFound,
			fmt.Sprintf("store name %q must not contain '/' or '\\'", raw), nil,
			map[string]string{"store_name": raw})
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", NewCertificateError(CertificateErrorStoreNotFound,
				fmt.Sprintf("store name %q must not contain control characters (including carriage return or line feed)", raw), nil,
				map[string]string{"store_name": raw})
		}
	}
	for _, known := range knownCertificateStoreNames {
		if strings.EqualFold(trimmed, known) {
			return known, nil
		}
	}
	return trimmed, nil
}

// canonicalCertificateStoreName validates the store name: non-empty and
// free of "/" (the resource ID separator). Backslashes are rejected too:
// they never occur in real store names and would corrupt Cert: paths.
// Control characters (including CR/LF) are rejected as well (defence in
// depth alongside the plan-time validator). The spelling is preserved
// verbatim (after trimming): case canonicalisation of well-known names
// happens only at import time via CanonicalCertificateStoreName, so a
// configured lowercase spelling never diverges from state on the
// create/read path. Leading/trailing whitespace is trimmed here (the
// plan-time validator rejects it so it never reaches apply); interior
// control characters are rejected.
func canonicalCertificateStoreName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", NewCertificateError(CertificateErrorStoreNotFound,
			"store name must not be empty", nil, nil)
	}
	if strings.ContainsAny(trimmed, "/\\") {
		return "", NewCertificateError(CertificateErrorStoreNotFound,
			fmt.Sprintf("store name %q must not contain '/' or '\\'", raw), nil,
			map[string]string{"store_name": raw})
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", NewCertificateError(CertificateErrorStoreNotFound,
				fmt.Sprintf("store name %q must not contain control characters (including carriage return or line feed)", raw), nil,
				map[string]string{"store_name": raw})
		}
	}
	return trimmed, nil
}

// stripBase64Whitespace removes all whitespace (spaces, tabs, CR/LF) so
// wrapped base64 (e.g. file() output with newlines) decodes like .NET
// FromBase64String, which tolerates embedded whitespace.
func stripBase64Whitespace(s string) string {
	return strings.Join(strings.Fields(s), "")
}

// normalizeCertificateThumbprint uppercases the thumbprint and strips
// whitespace, so lowercase or spaced spellings still match the store's
// canonical uppercase form.
func normalizeCertificateThumbprint(raw string) string {
	return strings.ToUpper(strings.Join(strings.Fields(raw), ""))
}

// validateCertificateInput checks the store coordinates and the exactly-one
// payload rule, returning the canonical location and store name.
func validateCertificateInput(input CertificateInput) (location, store string, err error) {
	location, err = CanonicalCertificateStoreLocation(input.StoreLocation)
	if err != nil {
		return "", "", err
	}
	store, err = canonicalCertificateStoreName(input.StoreName)
	if err != nil {
		return "", "", err
	}
	pemSet := strings.TrimSpace(input.CertificatePEM) != ""
	pfxSet := strings.TrimSpace(input.PFXBase64) != ""
	switch {
	case pemSet && pfxSet:
		return "", "", NewCertificateError(CertificateErrorCorruptCertificate,
			"certificate_pem and pfx_base64_wo are mutually exclusive", nil, nil)
	case !pemSet && !pfxSet:
		return "", "", NewCertificateError(CertificateErrorCorruptCertificate,
			"either certificate_pem or pfx_base64_wo must be set", nil, nil)
	case pemSet && input.Exportable:
		return "", "", NewCertificateError(CertificateErrorCorruptCertificate,
			"exportable applies to PFX bundles only and must not be set with certificate_pem", nil, nil)
	}
	if pfxSet {
		if _, derr := base64.StdEncoding.DecodeString(stripBase64Whitespace(input.PFXBase64)); derr != nil {
			return "", "", NewCertificateError(CertificateErrorCorruptCertificate,
				"pfx_base64_wo is not valid base64", nil, nil)
		}
	}
	return location, store, nil
}

// ---------------------------------------------------------------------------
// PowerShell header
// ---------------------------------------------------------------------------

// psCertificateHeader is prepended to every certificate PS script. It pins
// the session culture to InvariantCulture and defines the shared Emit-OK /
// Emit-Err / Classify-Certificate / ConvertTo-CertificateJson helpers.
//
// Classify-Certificate prefers Win32 HResult codes over localized message
// substrings (hosts are not all English); substring matches remain as a
// backstop where no stable code exists.
const psCertificateHeader = psEnvelopePrelude + psCertificateHeaderRemainder

// psCertificateHeaderRemainder Classify + ConvertTo-CertificateJson stay here; envelope emitters come from the prelude. Emit depth 10->8: payloads are flat dicts and string lists.
const psCertificateHeaderRemainder = `
function Classify-Certificate([object]$Rec) {
  $ex = $Rec.Exception
  while ($null -ne $ex -and $ex -is [System.Management.Automation.MethodInvocationException] -and $null -ne $ex.InnerException) {
    $ex = $ex.InnerException
  }
  $msg = ''
  try { $msg = [string]$ex.Message } catch { $msg = [string]$Rec }
  $code = ''
  try { $code = ('0x{0:X8}' -f [int]$ex.HResult) } catch { }
  $full = ''
  try { $full = $Rec.Exception.ToString() } catch { $full = $msg }
  $text = "$code $msg $full"
  if ($code -eq '0x80070005' -or $text -match 'Access is denied' -or $text -match 'PermissionDenied' -or $text -match 'UnauthorizedAccess') { return 'access_denied' }
  if ($code -eq '0x80070056' -or $text -match 'network password is not correct' -or $text -match 'The specified network password') { return 'invalid_password' }
  # CRYPT_E_ASN1_EOD (0x80092009, e.g. truncated DER) shares the outer
  # 'Cannot find the requested object' text with CRYPT_E_NOT_FOUND
  # (0x8009200D): match the inner HResult first so a truncated payload
  # never falls through to store_not_found.
  if ($code -eq '0x80092009' -or $text -match 'ASN1' -or $text -match 'input data cannot be' -or $text -match 'Cannot decode' -or $text -match 'is not a valid Base-64' -or $text -match 'Invalid length for a Base-64' -or $text -match 'padding is invalid') { return 'corrupt_certificate' }
  if ($text -match 'requires user interaction' -or $text -match 'user interaction' -or $text -match 'A smart card' -or $text -match 'SmartCard') { return 'interactive_ui_required' }
  # Key-container failures at step delete_key (e.g. a CurrentUser PFX key
  # that GetRSAPrivateKey cannot open: 'Keyset does not exist' under
  # PowerShell 7, 'Invalid provider type specified' under Windows
  # PowerShell 5.1) must never fall through to store_not_found: the store
  # opened fine and the certificate entry still exists. Matched before
  # store_not_found so the shared "does not exist" wording cannot swallow
  # them into a silent delete no-op (F14).
  if ($text -match 'Keyset does not exist' -or $text -match 'Invalid provider type specified' -or $text -match 'key container') { return 'key_delete_failed' }
  if ($code -eq '0x8009200D' -or $text -match 'Cannot find the requested object' -or $text -match 'Cannot find path' -or $text -match 'Cannot find drive') { return 'store_not_found' }
  if ($code -eq '0x80070490' -or $code -eq '0x80041002' -or $text -match 'Cannot find the certificate') { return 'not_found' }
  return 'unknown'
}

# $SkipExportProbe skips the per-certificate exportability probe below:
# subject-lookup callers enumerate every match and their consumer (the
# data source) ignores exportability, so probing each key is wasted work
# (and can touch keys the caller never asked about). Read/Create/
# SetFriendly keep the probe: the resource consumes the observed value.
#
# Test-CertificatePrivateKeyExportable (#657): returns $true/$false only
# when the key type is observed, else $null (unknown). Lab-verified on
# Windows Server 2025 under PS 5.1/.NET Framework 4.8 and pwsh 7.4/.NET 8:
# the typed accessors return $null cross-type, CNG ExportPolicy is
# AllowExport for exportable keys and None otherwise (RSA and ECDSA), and
# ExportParameters($true) always throws 0x80090029 on CNG keys, so it is
# never used here. Legacy CSP RSA keys report via CspKeyContainerInfo.
# Any accessor throw, non-CNG ECDSA key, or unsupported type (DSA, smart
# card, TPM) yields $null so dispatch never fails the serializer and
# callers never persist a confident false for an unprobed key.
function Test-CertificatePrivateKeyExportable([object]$C) {
  $rsa = $null
  try { $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($C) } catch { $rsa = $null }
  if ($null -ne $rsa) {
    try {
      if ($rsa -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
        return [bool]$rsa.CspKeyContainerInfo.Exportable
      }
      $key = $rsa.Key
      if ($null -ne $key -and $key -is [System.Security.Cryptography.CngKey]) {
        $policy = $key.ExportPolicy
        return ((($policy -band [System.Security.Cryptography.CngExportPolicies]::AllowExport) -ne 0) -or (($policy -band [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport) -ne 0))
      }
    } catch { return $null }
    return $null
  }
  $ecdsa = $null
  try { $ecdsa = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($C) } catch { $ecdsa = $null }
  if ($null -ne $ecdsa) {
    try {
      $key = $ecdsa.Key
      if ($null -ne $key -and $key -is [System.Security.Cryptography.CngKey]) {
        $policy = $key.ExportPolicy
        return ((($policy -band [System.Security.Cryptography.CngExportPolicies]::AllowExport) -ne 0) -or (($policy -band [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport) -ne 0))
      }
    } catch { return $null }
    return $null
  }
  return $null
}

function ConvertTo-CertificateJson([object]$C, [string]$Loc, [string]$Name, [switch]$SkipExportProbe) {
  $dns = @()
  try {
    foreach ($ext in $C.Extensions) {
      if ($ext.Oid.Value -eq '2.5.29.17') {
        $asn = New-Object Security.Cryptography.AsnEncodedData($ext.Oid, $ext.RawData)
        foreach ($line in ($asn.Format($false) -split '[,\r\n]+')) {
          $t = $line.Trim()
          if ($t -match '^(?i)DNS Name=(.+)$') { $dns += $Matches[1].Trim() }
        }
      }
    }
  } catch { }
  if ($null -eq $dns) { $dns = @() }
  $sha256 = ''
  try { $sha256 = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($C.RawData))).Replace('-', '') } catch { }
  $rawB64 = ''
  try { $rawB64 = [Convert]::ToBase64String($C.RawData) } catch { }
  $nb = ''
  try { $nb = $C.NotBefore.ToUniversalTime().ToString('o') } catch { }
  $na = ''
  try { $na = $C.NotAfter.ToUniversalTime().ToString('o') } catch { }
  $friendly = ''
  try { if ($null -ne $C.FriendlyName) { $friendly = [string]$C.FriendlyName } } catch { }
  # Exportability probe (#657): typed/CNG-policy/CSP classification via
  # Test-CertificatePrivateKeyExportable; $null stays unknown.
  $exp = $null; if (-not $SkipExportProbe -and $C.HasPrivateKey) { try { $exp = Test-CertificatePrivateKeyExportable $C } catch { $exp = $null } }
  return [ordered]@{
    store_location    = $Loc
    store_name        = $Name
    thumbprint        = [string]$C.Thumbprint
    thumbprint_sha256 = $sha256
    subject           = [string]$C.Subject
    issuer            = [string]$C.Issuer
    serial_number     = [string]$C.SerialNumber
    not_before        = $nb
    not_after         = $na
    dns_names         = $dns
    has_private_key   = [bool]$C.HasPrivateKey
    exportable        = $exp
    friendly_name     = $friendly
    raw_base64        = $rawB64
  }
}

function Get-CertificateKeyTypeName([object]$C) {
  try {
    $oid = $C.PublicKey.Oid
    if ($null -ne $oid) {
      if (-not [string]::IsNullOrEmpty([string]$oid.FriendlyName)) { return [string]$oid.FriendlyName }
      if (-not [string]::IsNullOrEmpty([string]$oid.Value)) { return [string]$oid.Value }
    }
  } catch { }
  return 'unknown'
}

# Get-CertificateKeyContainerIdentity returns a stable identity for the
# persisted key container backing a certificate, or '' when that identity
# cannot be observed. It never invents one: an empty/inaccessible container
# or unique name, provider, type or scope yields ''. CSP identity is
# provider+type+scope+container name from CspKeyContainerInfo; CNG identity
# is KSP provider+scope+UniqueName from a persisted CngKey (own object
# first, then the typed RSA/ECDSA accessor). Components keep their
# original case (container/unique names are reopened verbatim by the
# targeted proof; PowerShell -contains identity comparison is
# case-insensitive) and are URI-escaped so the '|' separators are
# unambiguous and the identity can be
# parsed back by Test-CertificateKeyContainerAbsent. A CNG key explicitly
# reported non-persisted/ephemeral has no container identity: the typed RSA
# accessor can materialise such a handle for a legacy-CSP key (F01), and
# trusting its name would fabricate a distinct container. A CngKey view
# whose provider is a CAPI CSP name (Test-CertificateCspProviderName) is
# likewise no CNG identity at all (run 2612311507, F01): the typed accessor
# materialises such a view over a legacy-CSP container, and minting a
# cng| identity from its provider label fabricates a distinct container
# for the same physical keyset file the deletion routes reach modulus-
# globally. Those views yield '' (unknown), which every guard treats
# fail-closed on the public key.
function ConvertTo-CertificateIdentityPart([string]$Value) {
  return [Uri]::EscapeDataString($Value.Trim())
}
# Test-CertificateCspProviderName is the one shared CAPI CSP provider-name
# list for every identity decision: the four standard RSA providers
# (Base/Enhanced/Strong are PROV_RSA_FULL, Enhanced RSA and AES is
# PROV_RSA_AES — the same names Confirm-CertificateKeyAbsent enumerates,
# whose name/type pairs stay pinned there). A CngKey reporting one of
# these names is a legacy-CSP-backed view, never a KSP: NCrypt cannot
# open it as a storage provider and its label says nothing about which
# physical container backs the key.
function Test-CertificateCspProviderName([string]$ProviderName) {
  if ([string]::IsNullOrWhiteSpace($ProviderName)) { return $false }
  $cspProviderNames = @(
    'Microsoft Base Cryptographic Provider v1.0',
    'Microsoft Enhanced Cryptographic Provider v1.0',
    'Microsoft Strong Cryptographic Provider',
    'Microsoft Enhanced RSA and AES Cryptographic Provider'
  )
  return ($cspProviderNames -contains $ProviderName.Trim())
}
# Test-CertificateIdentityIsCspClass reports whether a minted identity is
# CSP-class: a csp| identity, or a cng| identity whose provider component
# is a CSP name (defence in depth — Get-CngKeyContainerIdentity no longer
# mints the latter, but a CSP-labelled view must never qualify for the
# distinct-container exemption wherever an identity string is parsed).
function Test-CertificateIdentityIsCspClass([string]$Identity) {
  if ([string]::IsNullOrWhiteSpace($Identity)) { return $false }
  if ($Identity.StartsWith('csp|')) { return $true }
  if ($Identity.StartsWith('cng|')) {
    $parts = $Identity -split '\|'
    if ($parts.Count -ne 4) { return $false }
    try { return (Test-CertificateCspProviderName ([Uri]::UnescapeDataString($parts[1]))) } catch { return $false }
  }
  return $false
}
# Test-CertificateIdentityIsTrueKsp reports whether a minted identity is a
# genuine KSP identity: a well-formed cng| identity (provider+scope+
# UniqueName all observable) whose provider is not a CSP name. Only
# true-KSP identities may use the distinct-container exemption, because
# only per-object CngKey deletion is confined to the target's own key —
# and even then only when Test-CertificateIdentityProvenNonLegacy also
# proves the physical name is not a legacy keyset file: a legacy file
# can present under a non-CSP KSP label, so the label alone never
# confines the modulus-global fresh-CSP deletion route.
function Test-CertificateIdentityIsTrueKsp([string]$Identity) {
  if ([string]::IsNullOrWhiteSpace($Identity)) { return $false }
  $parts = $Identity -split '\|'
  if ($parts.Count -ne 4 -or $parts[0] -ne 'cng') { return $false }
  try {
    $providerName = [Uri]::UnescapeDataString($parts[1])
    $uniqueName = [Uri]::UnescapeDataString($parts[3])
    if ([string]::IsNullOrWhiteSpace($providerName) -or [string]::IsNullOrWhiteSpace([string]$parts[2]) -or [string]::IsNullOrWhiteSpace($uniqueName)) { return $false }
    return (-not (Test-CertificateCspProviderName $providerName))
  } catch { return $false }
}
# Get-CertificateIdentityPhysicalKey returns the provider-label-blind
# physical key of a minted identity: keyset scope + container/unique name
# (the keyset directory plus file/container basename), or '' for an
# unknown/malformed identity. Provider labels are view-dependent for a
# legacy-CSP container (the same file presents as Strong-CSP and as
# Software-KSP through different accessors, F01), so equal scope+name
# under different labels is the same physical container and must protect
# exactly like an equal identity string.
function Get-CertificateIdentityPhysicalKey([string]$Identity) {
  if ([string]::IsNullOrWhiteSpace($Identity)) { return '' }
  $parts = $Identity -split '\|'
  try {
    if ($parts.Count -eq 4 -and $parts[0] -eq 'cng') {
      $scope = [string]$parts[2]
      $name = [Uri]::UnescapeDataString($parts[3])
      if ([string]::IsNullOrWhiteSpace($scope) -or [string]::IsNullOrWhiteSpace($name)) { return '' }
      return ($scope + '|' + $name)
    }
    if ($parts.Count -eq 5 -and $parts[0] -eq 'csp') {
      $scope = [string]$parts[3]
      $name = [Uri]::UnescapeDataString($parts[4])
      if ([string]::IsNullOrWhiteSpace($scope) -or [string]::IsNullOrWhiteSpace($name)) { return '' }
      return ($scope + '|' + $name)
    }
  } catch { return '' }
  return ''
}
# Get-CertificateLegacyRsaKeysetDir returns the legacy RSA keyset
# directory for a keyset scope ('machine'/'user'), or '' when the scope
# is unknown or the folder cannot be resolved: LocalMachine is
# [Environment]::GetFolderPath('CommonApplicationData') +
# '\Microsoft\Crypto\RSA\MachineKeys', CurrentUser is
# [Environment]::GetFolderPath('ApplicationData') +
# '\Microsoft\Crypto\RSA' — the same directories the fresh-CSP route in
# Remove-CertificatePrivateKey and Test-CertificateRSAKeyAbsentManaged
# enumerate, never a hard-coded profile path.
function Get-CertificateLegacyRsaKeysetDir([string]$Scope) {
  try {
    if ($Scope -eq 'machine') {
      $root = [Environment]::GetFolderPath('CommonApplicationData')
      if ([string]::IsNullOrWhiteSpace($root)) { return '' }
      return ($root + '\Microsoft\Crypto\RSA\MachineKeys')
    }
    if ($Scope -eq 'user') {
      $root = [Environment]::GetFolderPath('ApplicationData')
      if ([string]::IsNullOrWhiteSpace($root)) { return '' }
      return ($root + '\Microsoft\Crypto\RSA')
    }
  } catch { return '' }
  return ''
}
# Test-CertificateIdentityProvenNonLegacy reports whether a minted
# identity's physical container (keyset scope + container/unique name)
# is PROVEN not to be a file in the legacy RSA keyset directory for
# its scope. It returns $true only when the physical key parses to a
# machine/user scope and a plain file name, the legacy directory
# resolves and lists, and no entry in it has that file name. A
# directory that cannot be listed because it does not exist
# (DirectoryNotFoundException) holds no legacy file and proves
# absence; any other listing failure is indeterminate (Exists-style
# probes cannot distinguish missing from inaccessible, so they are
# not used here). Every other outcome — unknown or malformed
# identity, unresolvable directory, a name that is not a plain
# basename, a matching legacy file, or any other filesystem error —
# returns $false (present or existence indeterminate), so callers
# fail closed by treating the identity as CSP-class.
#
# Why a provider label is not enough (attempt-3 review residual of
# F01): a legacy keyset file can present under a non-CSP KSP label
# (Software KSP over a legacy file, fixture B) with a UniqueName
# DISTINCT from a genuine native-CNG container, so both-true-KSP +
# distinct physical scope+name can still describe a survivor whose
# key is a legacy file. Remove-CertificatePrivateKey's fresh-CSP
# route is entered by RSA modulus + store location alone and
# deletes EVERY modulus-matching file in the legacy directory, so
# the distinct-container exemption may fire only when NEITHER side's
# physical name is a legacy file — the label (cng| provider) plus
# this filesystem proof together confine the deletion route to the
# target's own CNG key object.
function Test-CertificateIdentityProvenNonLegacy([string]$Identity) {
  try {
    $physicalKey = [string](Get-CertificateIdentityPhysicalKey $Identity)
    if ($physicalKey -eq '') { return $false }
    $sepIdx = $physicalKey.IndexOf('|')
    if ($sepIdx -le 0) { return $false }
    $scope = $physicalKey.Substring(0, $sepIdx)
    $name = $physicalKey.Substring($sepIdx + 1)
    if (($scope -ne 'machine') -and ($scope -ne 'user')) { return $false }
    if ([string]::IsNullOrWhiteSpace($name)) { return $false }
    if ($name.Contains('/') -or $name.Contains('\') -or $name.Contains(':') -or ($name -eq '.') -or ($name -eq '..')) { return $false }
    try { if ($name -ne [System.IO.Path]::GetFileName($name)) { return $false } } catch { return $false }
    $legacyDir = [string](Get-CertificateLegacyRsaKeysetDir $scope)
    if ([string]::IsNullOrWhiteSpace($legacyDir)) { return $false }
    $legacyEntries = $null
    try { $legacyEntries = @([System.IO.Directory]::GetFileSystemEntries($legacyDir)) }
    catch {
      # Missing directory proves absence; anything else is
      # indeterminate. PowerShell wraps .NET method exceptions
      # (MethodInvocationException), so walk the chain instead of
      # relying on a typed catch matching the inner exception.
      $probeEx = $_.Exception
      while ($null -ne $probeEx) {
        try { if ([string]$probeEx.GetType().FullName -eq 'System.IO.DirectoryNotFoundException') { return $true } } catch { }
        try { $probeEx = $probeEx.InnerException } catch { $probeEx = $null }
      }
      return $false
    }
    foreach ($legacyEntry in $legacyEntries) {
      try { if ([System.IO.Path]::GetFileName([string]$legacyEntry) -eq $name) { return $false } } catch { return $false }
    }
    return $true
  } catch { return $false }
}
# Test-CertificateTargetedAbsentTrusted reports whether a
# Test-CertificateKeyContainerAbsent 'absent' verdict may be accepted
# as deletion proof at the Remove-CertificatePrivateKey gates. A csp|
# verdict opens the precise CSP container, so it is authoritative for
# that identity. A cng| verdict opens only the NCrypt view: when the
# physical name is (or may be) a legacy keyset file, NCrypt absence
# cannot prove the legacy container gone — a modulus-matched legacy
# file for a different identity may still be present (or may have
# been removed by the fresh route) — so the verdict is trusted only
# when the identity is proven non-legacy. Untrusted verdicts fall
# through to the global Confirm/managed proofs, which enumerate the
# legacy keyset; nothing is assumed absent. The targeted-csp-provider
# defence inside Test-CertificateKeyContainerAbsent is unchanged.
function Test-CertificateTargetedAbsentTrusted([string]$Identity) {
  if ([string]::IsNullOrWhiteSpace($Identity)) { return $false }
  if ($Identity.StartsWith('csp|')) {
    $parts = $Identity -split '\|'
    return ($parts.Count -eq 5)
  }
  try { return [bool](Test-CertificateIdentityProvenNonLegacy $Identity) } catch { return $false }
}
function Get-CngKeyContainerIdentity([object]$Key) {
  if ($null -eq $Key -or -not ($Key -is [Security.Cryptography.CngKey])) { return '' }
  try {
    $persistedProp = $Key.PSObject.Properties['IsPersisted']
    if ($null -ne $persistedProp -and -not [bool]$Key.IsPersisted) { return '' }
    $ephemeralProp = $Key.PSObject.Properties['IsEphemeral']
    if ($null -ne $ephemeralProp -and [bool]$Key.IsEphemeral) { return '' }
    $uniqueName = [string]$Key.UniqueName
    $providerName = ''
    if ($null -ne $Key.Provider) { $providerName = [string]$Key.Provider.Provider }
    if ([string]::IsNullOrWhiteSpace($uniqueName) -or [string]::IsNullOrWhiteSpace($providerName)) { return '' }
    # CSP-labelled CngKey view (F01): never mint a cng| identity. The
    # provider is a CAPI CSP, so this handle materialises a legacy-CSP
    # container whose physical identity the label cannot prove; ''
    # (unknown) fails closed in every guard and skips the NCrypt
    # targeted proof for a name NCrypt cannot open as a KSP.
    if (Test-CertificateCspProviderName $providerName) { return '' }
    $isMachineKey = $null
    try { $isMachineKey = $Key.IsMachineKey } catch { $isMachineKey = $null }
    if ($null -eq $isMachineKey) { return '' }
    $scope = 'user'
    if ([bool]$isMachineKey) { $scope = 'machine' }
    return ('cng|' + (ConvertTo-CertificateIdentityPart $providerName) + '|' + $scope + '|' + (ConvertTo-CertificateIdentityPart $uniqueName))
  } catch { return '' }
}
function Get-CspKeyContainerIdentity([object]$Info) {
  if ($null -eq $Info) { return '' }
  try {
    $containerName = [string]$Info.ContainerName
    $providerName = [string]$Info.ProviderName
    $providerType = [int]$Info.ProviderType
    if ([string]::IsNullOrWhiteSpace($containerName) -or [string]::IsNullOrWhiteSpace($providerName) -or $providerType -le 0) { return '' }
    $machineKeyStore = $null
    try { $machineKeyStore = $Info.MachineKeyStore } catch { $machineKeyStore = $null }
    if ($null -eq $machineKeyStore) { return '' }
    $scope = 'user'
    if ([bool]$machineKeyStore) { $scope = 'machine' }
    return ('csp|' + (ConvertTo-CertificateIdentityPart $providerName) + '|' + [string]$providerType + '|' + $scope + '|' + (ConvertTo-CertificateIdentityPart $containerName))
  } catch { return '' }
}
function Get-CertificateKeyContainerIdentity([object]$C, [string]$StoreLocation = '') {
  if ($null -eq $C) { return '' }
  $ownPk = $null
  try { $ownPk = $C.PrivateKey } catch { $ownPk = $null }
  if ($null -ne $ownPk) {
    $identity = Get-CngKeyContainerIdentity $ownPk
    if ($identity -ne '') { return $identity }
    $ownKey = $null
    try { $ownKey = $ownPk.Key } catch { $ownKey = $null }
    $identity = Get-CngKeyContainerIdentity $ownKey
    if ($identity -ne '') { return $identity }
    $ownInfo = $null
    try { $ownInfo = $ownPk.CspKeyContainerInfo } catch { $ownInfo = $null }
    $identity = Get-CspKeyContainerIdentity $ownInfo
    if ($identity -ne '') { return $identity }
  }
  $rsa = $null
  try { $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($C) } catch { $rsa = $null }
  if ($null -ne $rsa) {
    $rsaKey = $null
    try { $rsaKey = $rsa.Key } catch { $rsaKey = $null }
    $identity = Get-CngKeyContainerIdentity $rsaKey
    if ($identity -ne '') { return $identity }
    $rsaInfo = $null
    try { $rsaInfo = $rsa.CspKeyContainerInfo } catch { $rsaInfo = $null }
    $identity = Get-CspKeyContainerIdentity $rsaInfo
    if ($identity -ne '') { return $identity }
  }
  $ecdsa = $null
  try { $ecdsa = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($C) } catch { $ecdsa = $null }
  if ($null -ne $ecdsa) {
    $ecdsaKey = $null
    try { $ecdsaKey = $ecdsa.Key } catch { $ecdsaKey = $null }
    $identity = Get-CngKeyContainerIdentity $ecdsaKey
    if ($identity -ne '') { return $identity }
    $ecdsaInfo = $null
    try { $ecdsaInfo = $ecdsa.CspKeyContainerInfo } catch { $ecdsaInfo = $null }
    $identity = Get-CspKeyContainerIdentity $ecdsaInfo
    if ($identity -ne '') { return $identity }
  }
  return ''
}

# Get-CertificateAllStoreKeyedSnapshot enumerates every enumerable
# certificate store in both locations (Cert: provider discovery, so custom
# stores are included, and the target store is always included) and returns
# a hashtable snapshot of the certificates that carry a private key (#686
# cross-store widening of the #612 sharing guard): PublicKeys (every keyed
# public key), Identities (known key-container identities) and
# UnknownIdentityPublicKeys (public keys whose container identity could not
# be observed, plus public keys whose stored identity is CSP-class or not
# proven non-legacy: a CSP identity is known but its distinctness is
# untrustworthy because the legacy-CSP deletion route is modulus-global,
# and a true-KSP-labelled identity whose physical name is a legacy
# keyset file (or cannot be proven not to be one) carries the same
# risk, so for guard purposes it counts as unknown and protects a
# same-key candidate — the create-side mirror of the destroy rule that
# any CSP identity on either side protects, F01 + attempt-3 residual).
# The identity split is what lets the cleanup guard delete a
# distinct duplicate container carrying the same key as a stored certificate
# while still failing closed when a same-key stored certificate's container
# is unknown and might be the candidate's own.
# Any Cert: discovery failure, store-open or public-key read failure
# throws so the caller fails closed (skips every deletion and reports the
# candidates) instead of deleting a key that a certificate in an
# unenumerated store still needs — a failed discovery must never silently
# narrow the snapshot to a subset of store names. A certificate whose
# HasPrivateKey read throws counts as keyed (fail-closed protection); a
# genuinely keyless stored certificate never protects a candidate, which
# is what lets the already_exists keyless-leaf path remove its
# just-imported container deterministically.
function Get-CertificateAllStoreKeyedSnapshot([string]$TargetLocation, [string]$TargetName, [object[]]$CandidatePublicKeys = @()) {
  $keyed = @()
  $identities = @()
  $unknownIdentityPublicKeys = @()
  foreach ($loc in @('LocalMachine', 'CurrentUser')) {
    $names = @()
    # Discovery failure throws (fail closed, #686 review): narrowing to
    # well-known store names would miss a same-key certificate in a
    # custom store and let its shared key be deleted.
    try {
      foreach ($item in @(Get-ChildItem -Path ('Cert:\' + $loc) -ErrorAction Stop)) {
        $n = $null
        try { $n = [string]$item.PSChildName } catch { $n = $null }
        if ([string]::IsNullOrEmpty($n)) { try { $n = [string]$item.Name } catch { $n = $null } }
        if (-not [string]::IsNullOrEmpty($n) -and $names -notcontains $n) { $names += $n }
      }
    } catch {
      throw ('Unable to enumerate certificate stores under Cert:\' + $loc + ': ' + [string]$_.Exception.Message)
    }
    if ($loc -eq $TargetLocation -and $names -notcontains $TargetName) { $names += $TargetName }
    foreach ($name in $names) {
      $st = New-Object Security.Cryptography.X509Certificates.X509Store($name, $loc)
      try {
        $st.Open('ReadOnly')
        foreach ($c in $st.Certificates) {
          $pk = $c.GetPublicKeyString()
          $hasKey = $false
          try { $hasKey = [bool]$c.HasPrivateKey } catch { $hasKey = $true }
          if ($hasKey) {
            $keyed += $pk
            # Identity-probe only stored certificates sharing a
            # candidate public key: probing every private key in
            # every store could touch smart-card/TPM keys the cleanup
            # has no business opening, and only same-key containers
            # can protect a candidate.
            if ($CandidatePublicKeys -contains $pk) {
              $identity = ''
              try { $identity = [string](Get-CertificateKeyContainerIdentity $c $loc) } catch { $identity = '' }
              if ($identity -ne '') {
                $identities += $identity
                # CSP-class stored identity (F01): known, but distinctness
                # cannot be proven against it — the candidate's deletion
                # route reaches CSP containers modulus-globally, so the
                # public key joins the unknown list and the guard fails
                # closed for this candidate's public key. The same holds
                # for a stored identity not proven non-legacy (attempt-3
                # residual): a legacy file presenting under a KSP label
                # with a distinct name must protect symmetrically.
                if ((Test-CertificateIdentityIsCspClass $identity) -or (-not (Test-CertificateIdentityProvenNonLegacy $identity))) { $unknownIdentityPublicKeys += $pk }
              } else { $unknownIdentityPublicKeys += $pk }
            }
          }
        }
      } finally { try { $st.Close() } catch { } }
    }
  }
  return @{ PublicKeys = $keyed; Identities = $identities; UnknownIdentityPublicKeys = $unknownIdentityPublicKeys }
}

# Get-CertificateSharedKeySurvivors (#612) enumerates every enumerable
# store in both locations (Cert: provider discovery, so custom stores are
# included, and the target store is always included) and returns
# "THUMBPRINT|Location|Store" strings for OTHER keyed certificates whose
# private key is the same persisted container as the target's: same
# public key and same container identity, or either identity
# unobservable (the #686 create-side guard semantics). The destroy path
# uses it to skip private-key deletion instead of silently breaking a
# surviving certificate that shares the key pair. A same-public-key
# certificate with a known DISTINCT container identity does not protect
# the target only when BOTH identities are true-KSP CNG identities
# (cng|... with a non-CSP provider, Test-CertificateIdentityIsTrueKsp),
# BOTH physical names are proven not to be files in the legacy RSA
# keyset directory for their scope (Test-CertificateIdentityProvenNonLegacy;
# a legacy file presenting under a non-CSP KSP label with a distinct
# name is CSP-class for this purpose, attempt-3 residual), AND the
# physical containers differ (Get-CertificateIdentityPhysicalKey:
# keyset scope + container/unique name): true-KSP deletion routes delete
# the target's own key object, but the legacy-CSP fresh route inside
# Remove-CertificatePrivateKey is modulus-global within the keyset (it
# Clear()s / certutil -delkey's every container file whose modulus
# matches), so a distinct-name CSP container holding the same key would
# be deleted too — any CSP identity on either side therefore protects.
# Equal scope+name under different provider labels is the same physical
# container (labels are view-dependent for a legacy-CSP file, F01) and
# protects even when both identity strings differ and both read cng|;
# a CSP-labelled cng| identity likewise never qualifies for the
# exemption (defence in depth: Get-CngKeyContainerIdentity already
# yields '' for such views, which protects via the unknown rule). Any
# discovery, store-open or public-key read failure throws, so the caller
# fails closed BEFORE deleting anything rather than guessing; a
# HasPrivateKey read failure counts as keyed (fail-closed protection).
function Get-CertificateSharedKeySurvivors([object]$TargetCert, [string]$TargetThumbprint, [string]$TargetLocation, [string]$TargetName) {
  $targetPubKey = [string]$TargetCert.GetPublicKeyString()
  $targetIdentity = ''
  try { $targetIdentity = [string](Get-CertificateKeyContainerIdentity $TargetCert $TargetLocation) } catch { $targetIdentity = '' }
  $targetPhysicalKey = ''
  try { $targetPhysicalKey = [string](Get-CertificateIdentityPhysicalKey $targetIdentity) } catch { $targetPhysicalKey = '' }
  $targetProvenNonLegacy = $false
  try { $targetProvenNonLegacy = [bool](Test-CertificateIdentityProvenNonLegacy $targetIdentity) } catch { $targetProvenNonLegacy = $false }
  $survivors = @()
  foreach ($loc in @('LocalMachine', 'CurrentUser')) {
    $names = @()
    try {
      foreach ($item in @(Get-ChildItem -Path ('Cert:\' + $loc) -ErrorAction Stop)) {
        $n = $null
        try { $n = [string]$item.PSChildName } catch { $n = $null }
        if ([string]::IsNullOrEmpty($n)) { try { $n = [string]$item.Name } catch { $n = $null } }
        if (-not [string]::IsNullOrEmpty($n) -and $names -notcontains $n) { $names += $n }
      }
    } catch {
      throw ('Unable to enumerate certificate stores under Cert:\' + $loc + ': ' + [string]$_.Exception.Message)
    }
    if ($loc -eq $TargetLocation -and $names -notcontains $TargetName) { $names += $TargetName }
    foreach ($name in $names) {
      $st = New-Object Security.Cryptography.X509Certificates.X509Store($name, $loc)
      try {
        $st.Open('ReadOnly')
        foreach ($c in $st.Certificates) {
          $thumb = [string]$c.Thumbprint
          # Skip only the target ENTRY itself: the same certificate copied
          # into another store (same thumbprint, same container) is a
          # survivor whose key must be kept (#612), not the entry being
          # destroyed.
          if ($loc -eq $TargetLocation -and $name -eq $TargetName -and $thumb -eq $TargetThumbprint) { continue }
          $hasKey = $false
          try { $hasKey = [bool]$c.HasPrivateKey } catch { $hasKey = $true }
          if (-not $hasKey) { continue }
          $pk = [string]$c.GetPublicKeyString()
          if ($pk -ne $targetPubKey) { continue }
          $otherIdentity = ''
          try { $otherIdentity = [string](Get-CertificateKeyContainerIdentity $c $loc) } catch { $otherIdentity = '' }
          # Distinct-container exemption (F01): skip only a proven distinct
          # true-KSP container on BOTH sides. Equal physical keys
          # (scope+name under any provider labels), any CSP-class or
          # malformed identity, and any unknown identity protect. Either
          # side not proven non-legacy (physical name is a legacy keyset
          # file, or existence there cannot be determined) also protects:
          # the fresh-CSP route would modulus-delete that legacy file.
          $otherPhysicalKey = ''
          try { $otherPhysicalKey = [string](Get-CertificateIdentityPhysicalKey $otherIdentity) } catch { $otherPhysicalKey = '' }
          $otherProvenNonLegacy = $false
          try { $otherProvenNonLegacy = [bool](Test-CertificateIdentityProvenNonLegacy $otherIdentity) } catch { $otherProvenNonLegacy = $false }
          if ($targetIdentity -ne '' -and $otherIdentity -ne '' -and $otherIdentity -ne $targetIdentity -and (Test-CertificateIdentityIsTrueKsp $targetIdentity) -and (Test-CertificateIdentityIsTrueKsp $otherIdentity) -and $targetProvenNonLegacy -and $otherProvenNonLegacy -and ($targetPhysicalKey -ne '') -and ($otherPhysicalKey -ne '') -and ($targetPhysicalKey -ne $otherPhysicalKey)) { continue }
          $survivors += ($thumb + '|' + $loc + '|' + $name)
        }
      } finally { try { $st.Close() } catch { } }
    }
  }
  return $survivors
}

# Test-CertificateRSAKeyAbsentManaged is the pure-managed absence proof
# for legacy-CSP RSA keys (lab run 2612272307 round 2, F05): it resolves
# the store keyset directory ([Environment]::GetFolderPath(
# 'CommonApplicationData') + '\Microsoft\Crypto\RSA\MachineKeys' for
# LocalMachine, [Environment]::GetFolderPath('ApplicationData') +
# '\Microsoft\Crypto\RSA' for CurrentUser — never a hard-coded profile
# path and never environment variables), fresh-opens every EXISTING
# container file in it with a new RSACryptoServiceProvider backed by
# CspParameters(1, 'Microsoft Strong Cryptographic Provider') +
# KeyContainerName=<file basename> (+ UseMachineKeyStore /
# UseUserKeyStore per location), and reports Absent only when no opened
# container's public modulus equals the certificate's modulus. This is
# the same enumeration Confirm-CertificateKeyAbsent performs over the
# PInvoke surface minus the PInvoke: on the lab host the PInvoke proof
# throws on every call inside the provider's persistent PowerShell
# session, while fresh managed opens by existing-file basename are
# proven to read the modulus correctly. Unopenable containers are
# counted as skipped, and any skipped container (unopenable, or open
# but with no readable modulus) defeats the proof: Absent stays
# $false (step=managed-skipped) because an unread container might
# carry the modulus — under this provider or another one this helper
# cannot open. Unlike Confirm-CertificateKeyAbsent, which tolerates
# bad-keyset containers inside its wider enumeration, the managed
# proof claims absence only when every existing container was read;
# a caller may still prove absence through Confirm alone, whose
# superset enumeration is consulted before this proof. Any doubt
# about the certificate's own modulus or the directory listing
# itself likewise returns not-absent, never an assumed absence.
# Scoped to the legacy-CSP
# keyset only: it proves nothing about CNG keys, so callers may use it
# as a 'deleted' proof only after a modulus-matched Strong container
# was engaged or a CSP deletion was performed (see the proof gate in
# Remove-CertificatePrivateKey).
function Test-CertificateRSAKeyAbsentManaged([object]$Cert, [string]$StoreLocation) {
  $seen = 0
  $skipped = 0
  $rsaPub = $null
  try { $rsaPub = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert) } catch { $rsaPub = $null }
  if ($null -eq $rsaPub) {
    return @{ Absent = $false; State = 'indeterminate'; Reason = 'step=managed-non-rsa;hresult=0x00000000;capiSeen=0;capiSkipped=0;cngSeen=0;cngSkipped=0;nonRsaSkipped=0;skippedPlatform=False;match=' }
  }
  $modB64 = ''
  try { $modB64 = [Convert]::ToBase64String($rsaPub.ExportParameters($false).Modulus) } catch { $modB64 = '' }
  if ($modB64 -eq '') {
    return @{ Absent = $false; State = 'indeterminate'; Reason = 'step=managed-pubkey;hresult=0x00000000;capiSeen=0;capiSkipped=0;cngSeen=0;cngSkipped=0;nonRsaSkipped=0;skippedPlatform=False;match=' }
  }
  $managedDir = ''
  $managedFlags = [Security.Cryptography.CspProviderFlags]::UseUserKeyStore
  if ($StoreLocation -eq 'LocalMachine') {
    $managedDir = [Environment]::GetFolderPath('CommonApplicationData') + '\Microsoft\Crypto\RSA\MachineKeys'
    $managedFlags = [Security.Cryptography.CspProviderFlags]::UseMachineKeyStore
  } else {
    $managedDir = [Environment]::GetFolderPath('ApplicationData') + '\Microsoft\Crypto\RSA'
  }
  $managedNames = @()
  try {
    if ([System.IO.Directory]::Exists($managedDir)) {
      foreach ($managedFile in [System.IO.Directory]::GetFiles($managedDir)) {
        $managedNames += [System.IO.Path]::GetFileName($managedFile)
      }
    }
  } catch {
    $managedEnumEx = ''
    try { $managedEnumEx = ([string]$_.Exception.Message -replace '[\r\n;]+', ' ') } catch { $managedEnumEx = 'unreadable' }
    return @{ Absent = $false; State = 'indeterminate'; Reason = ('step=managed-enum;hresult=0xFFFFFFFF;capiSeen=' + $seen + ';capiSkipped=' + $skipped + ';cngSeen=0;cngSkipped=0;nonRsaSkipped=0;skippedPlatform=False;match=;ex=' + $managedEnumEx) }
  }
  foreach ($managedName in $managedNames) {
    $managedFresh = $null
    try {
      $managedCp = New-Object Security.Cryptography.CspParameters(1, 'Microsoft Strong Cryptographic Provider')
      $managedCp.KeyContainerName = $managedName
      $managedCp.Flags = $managedFlags
      $managedFresh = New-Object Security.Cryptography.RSACryptoServiceProvider($managedCp)
      $managedMod = ''
      try { $managedMod = [Convert]::ToBase64String($managedFresh.ExportParameters($false).Modulus) } catch { $managedMod = '' }
      if ($managedMod -eq '') {
        $skipped = $skipped + 1
      } else {
        $seen = $seen + 1
        if ($managedMod -eq $modB64) {
          return @{ Absent = $false; State = 'present'; Reason = ('step=managed-match;hresult=0x00000000;capiSeen=' + $seen + ';capiSkipped=' + $skipped + ';cngSeen=0;cngSkipped=0;nonRsaSkipped=0;skippedPlatform=False;match=' + $managedName) }
        }
      }
    } catch {
      $skipped = $skipped + 1
    } finally {
      if ($null -ne $managedFresh) { try { $managedFresh.Dispose() } catch { } }
    }
  }
  if ($skipped -gt 0) {
    # Not proven (see the header comment): an unopenable or unread
    # container might carry the modulus. Callers can still satisfy
    # the proof gate through the PInvoke superset proof alone,
    # which is consulted first.
    return @{ Absent = $false; State = 'indeterminate'; Reason = ('step=managed-skipped;hresult=0x00000000;capiSeen=' + $seen + ';capiSkipped=' + $skipped + ';cngSeen=0;cngSkipped=0;nonRsaSkipped=0;skippedPlatform=False;match=') }
  }
  return @{ Absent = $true; State = 'absent'; Reason = ('step=managed-enumeration;hresult=0x00000000;capiSeen=' + $seen + ';capiSkipped=' + $skipped + ';cngSeen=0;cngSkipped=0;nonRsaSkipped=0;skippedPlatform=False;match=') }
}

# Test-KeyAbsentPositiveMatch reports whether a
# Confirm-CertificateKeyAbsent result positively matched a container
# carrying the certificate modulus. Confirm exposes no structured
# match field — only Absent/State and a Reason string whose leading step
# field (formatted by Format-KeyAbsentReason) names the outcome: its
# only positive-match steps are capi-match (a container in one of
# the four standard CAPI RSA providers) and cng-match (a CNG key in
# the Software or Platform KSP), while a proven absence carries the
# full-enumeration step. A null proof (Confirm threw or returned
# nothing), a missing or unreadable Reason, and every other step are
# NOT a positive match. The narrower managed enumeration proof may
# substitute for Confirm only when this returns $false: it must
# never override a positive match from Confirm's superset
# enumeration (all four CAPI providers plus both CNG KSPs), because
# a hybrid or migrated key can live in a provider/KSP the managed
# Strong-provider-only enumeration cannot see.
function Test-KeyAbsentPositiveMatch([object]$Proof) {
  if ($null -eq $Proof) { return $false }
  $state = ''
  try { $state = [string]$Proof.State } catch { $state = '' }
  if ($state -eq 'present') { return $true }
  if ($state -eq 'absent' -or $state -eq 'indeterminate') { return $false }
  $reason = ''
  try { $reason = [string]$Proof.Reason } catch { $reason = '' }
  return ($reason -match '^step=(capi-match|cng-match|managed-match)(;|$)')
}

# Remove-CertificatePrivateKey returns a structured outcome (#686):
# 'deleted' when the key container was removed (for RSA keys, verified
# absent — see the proof gate below), 'unsupported:<key type>' when no
# deletion API exists for the key type (the caller must surface this:
# the key may still be on the host), and it throws when a deletion was
# attempted and failed, so callers can always distinguish success,
# unsupported skip and failure instead of mistaking a warning for
# success. $StoreLocation is the caller's store location; the RSA
# proof gate needs it to enumerate the right keyset and fails closed
# (throw) when it is omitted.
#
# Deletion routes by the certificate's OWN key object first (lab run
# 2612272307, F01): for an openssl-PFX RSA key the cert's PrivateKey is
# an RSACryptoServiceProvider (legacy CSP, LM-RSA container file) while
# GetRSAPrivateKey returns an RSACng wrapping a non-persisted handle —
# its Key.Delete() succeeds without touching the CSP container, so the
# old typed-accessor-first order reported 'deleted' while orphaning
# the container on both the create-cleanup and destroy paths. Round 2
# (F05) proved the cert-ASSOCIATED CSP object itself is also a no-op in
# the provider's persistent PowerShell session: its Clear()/Dispose()
# completes without deleting the container file, unlike the same calls
# in a fresh process or on an explicitly acquired fresh
# RSACryptoServiceProvider. RSA keys therefore delete FIRST through a
# fresh RSACryptoServiceProvider opened by container name (existing
# keyset file basenames, matched by public modulus; entry is
# RSA-modulus eligibility, not an own-object type probe — lab run
# 2612280734, F07), dropping persistence and Clear()/Dispose(); a
# modulus-matched container that survives that in-session is
# escalated through guarded certutil -delkey, each step recorded,
# before any
# 'deleted' claim is arbitrated by the proof gate below.
# Only when no existing container matches the modulus does deletion
# fall through to the pre-existing routes: a legacy CSP own object
# (any key type exposing PersistKeyInCsp) deletes via that object,
# still unguarded, and the typed RSA accessor is used only when it
# returns a CSP object or a persisted CNG key (IsPersisted — or the
# IsEphemeral inverse — where the host exposes either discriminator);
# when the discriminator is unavailable or reports a non-persisted key,
# deletion falls through to the cert's own key object rather than
# trusting the typed handle.
#
# Proof gate (RSA only): 'deleted' is returned only after an absence
# proof. The primary proof is targeted: the container identity
# captured before deletion (Get-CertificateKeyContainerIdentity) is
# verified absent by Test-CertificateKeyContainerAbsent, so an
# unreadable third-party container cannot veto a proven deletion and
# a distinct duplicate container is proven gone even while a stored
# certificate carrying the same key remains. A cng| targeted verdict
# is accepted only when Test-CertificateTargetedAbsentTrusted passes
# (proven non-legacy physical name): NCrypt absence alone cannot
# prove a legacy-file-backed container gone, and must not report
# 'deleted' while a modulus-matched legacy file may remain or was
# removed for a different identity by the fresh route — such
# verdicts fall through to the global proofs below. When the identity is
# unknown or the targeted proof is present/indeterminate, the gate
# falls back to the global proofs: Confirm-CertificateKeyAbsent
# (tri-state present/absent/indeterminate; absent only on a complete
# enumeration with no match and no indeterminate item) and the managed
# enumeration below. The global helpers are RSA-only by design —
# non-RSA keys are never proven absent — so the gate is scoped by the
# same GetRSAPublicKey probe they use. On the lab host the PInvoke
# enumeration throws on every call inside the provider's persistent
# session and the exception used to be discarded behind a constant
# sentinel reason (round 2, F05): the gate now captures the exception
# (type and message) into the proof reason — the sentinel is never the
# only evidence — and, when a modulus-matched Strong container was
# engaged by the fresh route or a CSP deletion was actually performed,
# the managed
# enumeration proof Test-CertificateRSAKeyAbsentManaged may satisfy
# 'deleted' only when it proves absence AND Confirm-CertificateKeyAbsent
# did not positively match (Test-KeyAbsentPositiveMatch: its
# capi-match/cng-match steps) — i.e. Confirm was unavailable (threw
# or returned nothing) or ended on a non-match step. The narrower
# Strong-provider-only enumeration must never override a positive
# match from Confirm's superset enumeration, and the managed proof
# itself proves absence only when no container had to be skipped.
# An in-session PInvoke failure therefore still cannot veto a
# managed-proof deletion, while a PInvoke proof that does run either
# proves absence itself or positively matches, in which case the
# managed proof is gated off and deletion falls through to the
# alternate routes below, failing closed if still present; absence
# is still proven by enumeration, never assumed, and the managed
# proof never substitutes for CNG keys it cannot enumerate. When
# every proof fails the
# alternate route is attempted best-effort (a fresh own-object
# deletion, or the typed persisted-CNG deletion, whichever the primary
# route did not use) and re-proven (targeted identity first, then the
# global proofs); only a proven absence returns 'deleted', otherwise
# the helper throws — distinguishing a proven-present container from
# an unproven absence — so callers record a
# cleanup/key-deletion failure instead of trusting a silent no-op
# Delete(). The gate lives here so both callers benefit: the PFX
# create cleanup and the remove script (whose own
# Confirm-CertificateKeyAbsent check on a throw then runs as a second
# barrier with the original throw semantics preserved). Callers must
# include psCertificateKeyAbsent in the script; when confirmation is
# unavailable and no managed proof applies the gate fails closed
# (throw), never a false 'deleted'.
#
# ECDSA mirrors the own-object-first routing and the IsPersisted gate
# on the typed accessor (a CSP-backed ECDsaCryptoServiceProvider-class
# own object reaches the PersistKeyInCsp route above only when the
# PSObject property probe observes the property — that probe is
# unreliable for pure-.NET CSP objects, as the RSA type-test note
# above records, so such an object may instead fall through to the
# typed/own routes; the behaviour stays fail-closed either way, as a
# failed ECDSA deletion throws), but it is
# not modulus-proof-gated: Confirm-CertificateKeyAbsent cannot prove
# EC keys absent, and the legacy-CSP ephemeral-handle trap that hits
# RSA has no EC counterpart on PS 5.1/.NET Framework — private EC
# keys are always CNG BCrypt objects, so a PersistKeySet import backs
# the typed accessor with the same persisted CngKey the cert's own
# ECDsaCng wraps, and a genuinely ephemeral EC key has no persisted
# container to orphan. A failed typed/own ECDSA deletion still throws.
function Remove-CertificatePrivateKey([object]$C, [string]$StoreLocation = '') {
  # Capture the persisted container identity before any deletion route
  # runs: the proof gate verifies this precise container afterwards
  # (Test-CertificateKeyContainerAbsent), so a third-party container the
  # global enumeration cannot read cannot veto a proven deletion, and a
  # distinct duplicate container can be proven gone even while a stored
  # certificate carrying the same key remains. '' means unknown and the
  # gate falls back to the global proofs.
  $containerIdentity = ''
  try { $containerIdentity = [string](Get-CertificateKeyContainerIdentity $C $StoreLocation) } catch { $containerIdentity = '' }
  # Capture the cert's own key object before any typed accessor runs:
  # the typed accessors may materialise a different (ephemeral) key
  # object than the one backing the cert (F01 above).
  $ownPk = $null
  try { $ownPk = $C.PrivateKey } catch { $ownPk = $null }
  $ownIsCsp = $false
  $ownIsRsaCsp = $false
  if ($null -ne $ownPk) {
    # Direct type test for the RSA legacy-CSP shape: the PSObject
    # property probe below alone never matched the pure .NET
    # RSACryptoServiceProvider instance on the lab host (rerun2 at
    # eabbae4: the fresh-CSP gate never fired and the CSP-scoped
    # managed proof/remediation hint never engaged, leaving the
    # LM-RSA containers in place), so the type test is authoritative
    # for RSA; the probe stays for non-RSA CSP own objects exposing
    # PersistKeyInCsp (DSA/ECDsaCryptoServiceProvider class).
    if ($null -ne ($ownPk -as [Security.Cryptography.RSACryptoServiceProvider])) { $ownIsRsaCsp = $true }
    $persistProp = $null
    try { $persistProp = $ownPk.PSObject.Properties['PersistKeyInCsp'] } catch { $persistProp = $null }
    if ($null -ne $persistProp) { $ownIsCsp = $true }
  }
  $deleted = $false
  $routeUsed = ''
  $rsaSeen = $false
  $ecdsaSeen = $false
  # F05 fresh-CSP-by-modulus route (round 2): the cert-associated
  # instance is proven to delete nothing in this persistent session,
  # so deletion runs FIRST through a fresh
  # RSACryptoServiceProvider opened by name — never through the
  # associated instance. Entry is RSA-modulus eligibility (an RSA
  # public-key probe hit plus a store location), NOT an own-object
  # type discriminator: at 8510267 the own-object type test and the
  # PSObject probe both reported non-CSP for a stored legacy-CSP cert
  # inside this session (proven by proof-reason elimination, lab run
  # 2612280734 F07) even though the same cert's key IS a legacy CSP
  # object in a fresh process, so entry must not hinge on probing
  # the cert-associated object. Identity is the certificate's public modulus
  # matched against the containers that already exist as files in the
  # store keyset directory (LocalMachine:
  # [Environment]::GetFolderPath('CommonApplicationData') +
  # '\Microsoft\Crypto\RSA\MachineKeys'; CurrentUser:
  # [Environment]::GetFolderPath('ApplicationData') +
  # '\Microsoft\Crypto\RSA'): the file basenames proven on the lab
  # host to equal the KeyContainerName, plus the cert's own
  # CspKeyContainerInfo.ContainerName when non-empty AND naming an
  # existing file (ContainerName alone is unreliable — empty in the
  # lab map probe — and a blind open of a derived name could CREATE a
  # new empty container, so only existing files are ever opened). A
  # modulus-matched fresh object drops persistence and
  # Clear()/Dispose() run; the matched container is then re-checked
  # in-session (existing file plus reopened modulus) because fresh
  # Clear() efficacy in this persistent session is unproven, and a
  # container that survives is escalated through guarded certutil
  # -delkey by the modulus-matched container name. The keyset file is
  # never deleted directly: removing the file is not removing the key
  # and can leave an invalid keyset registration behind. Every step
  # is recorded in the proof reason and never throws raw here. The
  # route claims 'deleted'
  # only when at least one container matched AND absence is then
  # proven by Confirm-CertificateKeyAbsent itself, or by the managed
  # re-enumeration when Confirm did not positively match (its
  # capi-match/cng-match steps — see Test-KeyAbsentPositiveMatch);
  # the fresh block therefore runs Confirm first, exactly like the
  # proof gate, instead of trusting the managed proof alone. No match
  # at all (CNG-native RSA, or a container under a different provider)
  # falls through to the existing routes below without claiming
  # anything, and a matched-but-unproven outcome (including a positive
  # Confirm match in another provider/KSP) likewise falls through to
  # be arbitrated by the proof gate.
  $isRsaEarly = $false
  $typedIsCspEarly = $false
  $freshMatched = 0
  $freshProofReason = ''
  $freshEscalationReason = ''
  $freshEscalationParts = @()
  $rsaPubEarly = $null
  try { $rsaPubEarly = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($C) } catch { $rsaPubEarly = $null }
  if ($null -ne $rsaPubEarly) {
    $isRsaEarly = $true
    $rsaEarly = $null
    try { $rsaEarly = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($C) } catch { $rsaEarly = $null }
    if ($null -ne $rsaEarly) {
      $typedIsCspEarly = ($null -ne ($rsaEarly -as [Security.Cryptography.RSACryptoServiceProvider]))
    }
  }
  if ($isRsaEarly -and (-not [string]::IsNullOrWhiteSpace([string]$StoreLocation))) {
    $freshModB64 = ''
    try { $freshModB64 = [Convert]::ToBase64String($rsaPubEarly.ExportParameters($false).Modulus) } catch { $freshModB64 = '' }
    if ($freshModB64 -ne '') {
      $freshKeysetDir = ''
      $freshFlags = [Security.Cryptography.CspProviderFlags]::UseUserKeyStore
      if ($StoreLocation -eq 'LocalMachine') {
        $freshKeysetDir = [Environment]::GetFolderPath('CommonApplicationData') + '\Microsoft\Crypto\RSA\MachineKeys'
        $freshFlags = [Security.Cryptography.CspProviderFlags]::UseMachineKeyStore
      } else {
        $freshKeysetDir = [Environment]::GetFolderPath('ApplicationData') + '\Microsoft\Crypto\RSA'
      }
      $freshNames = @()
      try {
        if ([System.IO.Directory]::Exists($freshKeysetDir)) {
          foreach ($freshFile in [System.IO.Directory]::GetFiles($freshKeysetDir)) {
            $freshNames += [System.IO.Path]::GetFileName($freshFile)
          }
        }
      } catch { $freshNames = @() }
      $freshContainerName = ''
      try {
        if ((($ownIsCsp -or $ownIsRsaCsp)) -and ($null -ne $ownPk)) { $freshContainerName = [string]$ownPk.CspKeyContainerInfo.ContainerName }
      } catch { $freshContainerName = '' }
      if ((-not [string]::IsNullOrEmpty($freshContainerName)) -and ($freshNames -notcontains $freshContainerName)) {
        try {
          if ([System.IO.File]::Exists([System.IO.Path]::Combine($freshKeysetDir, $freshContainerName))) { $freshNames += $freshContainerName }
        } catch { }
      }
      foreach ($candidateName in $freshNames) {
        $fresh = $null
        $freshMod = ''
        try {
          $cp = New-Object Security.Cryptography.CspParameters(1, 'Microsoft Strong Cryptographic Provider')
          $cp.KeyContainerName = $candidateName
          $cp.Flags = $freshFlags
          $fresh = New-Object Security.Cryptography.RSACryptoServiceProvider($cp)
          try { $freshMod = [Convert]::ToBase64String($fresh.ExportParameters($false).Modulus) } catch { $freshMod = '' }
        } catch {
          if ($null -ne $fresh) { try { $fresh.Dispose() } catch { } }
          $fresh = $null
          $freshMod = ''
        }
        if (($freshMod -ne '') -and ($freshMod -eq $freshModB64)) {
          $freshMatched = $freshMatched + 1
          $matchedPath = [System.IO.Path]::Combine($freshKeysetDir, [System.IO.Path]::GetFileName([string]$candidateName))
          $freshClearEx = ''
          try {
            $fresh.PersistKeyInCsp = $false
            $fresh.Clear()
            $fresh.Dispose()
          } catch {
            $freshClearExType = 'unknown'
            try { $freshClearExType = [string]$_.Exception.GetType().FullName } catch { }
            $freshClearEx = ('step=fresh-clear-exception;ex=' + $freshClearExType + ':' + ([string]$_.Exception.Message -replace '[\r\n;]+', ' '))
            if ($null -ne $fresh) { try { $fresh.Dispose() } catch { } }
          }
          $fresh = $null
          if ($freshClearEx -ne '') { $freshEscalationParts += ('clearEx=' + $freshClearEx + ';name=' + [string]$candidateName) }
          # In-session re-check (lab run 2612280734, F07): fresh
          # Clear() is proven in fresh processes but unproven in this
          # persistent session, where it completed without removing
          # the file. The matched container counts as still present
          # only when the file enumerated this call still exists AND
          # a reopen of that existing file still carries the modulus
          # (an unreadable reopen of the file proven modulus-matched
          # this call also counts as still present). A missing file
          # is never reopened: a blind open could create it.
          $freshStillPresent = $false
          try {
            if ([System.IO.File]::Exists($matchedPath)) {
              $freshStillPresent = $true
              $reopen = $null
              try {
                $reCp = New-Object Security.Cryptography.CspParameters(1, 'Microsoft Strong Cryptographic Provider')
                $reCp.KeyContainerName = $candidateName
                $reCp.Flags = $freshFlags
                $reopen = New-Object Security.Cryptography.RSACryptoServiceProvider($reCp)
                $reMod = ''
                try { $reMod = [Convert]::ToBase64String($reopen.ExportParameters($false).Modulus) } catch { $reMod = '' }
                if (($reMod -ne '') -and ($reMod -ne $freshModB64)) { $freshStillPresent = $false }
              } catch { $freshStillPresent = $true } finally {
                if ($null -ne $reopen) { try { $reopen.Dispose() } catch { } }
              }
            }
          } catch { $freshStillPresent = $true }
          if ($freshStillPresent) {
            # Escalation (a): guarded certutil removal by the
            # modulus-matched container name. Safe because the name
            # was proven modulus-matched this call, and the -csp
            # argument is the fixed Strong provider opened above,
            # never caller input. certutil -delkey defaults to the
            # machine keyset; -user selects the user keyset (the
            # Microsoft certutil reference lists -user and -csp
            # among the -delkey options). A missing tool, a launch
            # failure or a non-zero result code is recorded and never
            # thrown raw here: the proof gate
            # below still arbitrate.
            try {
              $certutilCmd = Get-Command certutil.exe -ErrorAction SilentlyContinue | Select-Object -First 1
              if ($null -eq $certutilCmd) {
                $freshEscalationParts += ('certutilMissing;name=' + [string]$candidateName)
              } else {
                $certutilArgs = @('-delkey', '-csp', 'Microsoft Strong Cryptographic Provider', [string]$candidateName)
                if ($StoreLocation -ne 'LocalMachine') { $certutilArgs = @('-user', '-delkey', '-csp', 'Microsoft Strong Cryptographic Provider', [string]$candidateName) }
                $certutilPath = [string]$certutilCmd.Source
                if ($certutilPath -eq '') { $certutilPath = [string]$certutilCmd.Path }
                $null = & $certutilPath $certutilArgs 2>$null
                $freshEscalationParts += ('certutilExit=' + [string]$LASTEXITCODE + ';name=' + [string]$candidateName)
              }
            } catch {
              $certutilEx = ''
              try { $certutilEx = ([string]$_.Exception.Message -replace '[\r\n;]+', ' ') } catch { $certutilEx = 'unreadable' }
              $freshEscalationParts += ('certutilEx=' + $certutilEx + ';name=' + [string]$candidateName)
            }
          }
        } elseif ($null -ne $fresh) {
          try { $fresh.Dispose() } catch { }
        }
      }
      if ($freshEscalationParts.Count -gt 0) { $freshEscalationReason = ('freshEscalation=' + ($freshEscalationParts -join ' ')) }
      if ($freshMatched -ge 1) {
        # Confirm runs first here too (review, #686 retry round 1):
        # the fresh route must not claim deletion on the managed
        # proof alone when Confirm positively matched a container in
        # its wider enumeration (its capi-match/cng-match steps).
        # The managed proof applies only when Confirm is unavailable
        # or match-free; a positive match falls through to the
        # routes below and the proof gate, which fail closed.
        $freshConfirm = $null
        $freshConfirmEx = ''
        try { $freshConfirm = Confirm-CertificateKeyAbsent $C $StoreLocation } catch {
          $freshConfirmExType = 'unknown'
          try { $freshConfirmExType = [string]$_.Exception.GetType().FullName } catch { }
          $freshConfirmEx = ('step=confirm-exception;ex=' + $freshConfirmExType + ':' + ([string]$_.Exception.Message -replace '[\r\n;]+', ' '))
        }
        $freshTargeted = $null
        if ($containerIdentity -ne '') {
          try { $freshTargeted = Test-CertificateKeyContainerAbsent $containerIdentity } catch { $freshTargeted = $null }
        }
        if ((($null -ne $freshTargeted) -and ([string]$freshTargeted.State -eq 'absent')) -and (Test-CertificateTargetedAbsentTrusted $containerIdentity) -and (-not (Test-KeyAbsentPositiveMatch $freshConfirm))) {
          $deleted = $true
          $routeUsed = 'fresh-csp'
          return 'deleted'
        }
        $freshProof = $null
        try { $freshProof = Test-CertificateRSAKeyAbsentManaged $C $StoreLocation } catch { $freshProof = $null }
        if (((($null -ne $freshConfirm) -and ($freshConfirm.Absent -eq $true)) -or ((($null -ne $freshProof) -and ($freshProof.Absent -eq $true)) -and (-not (Test-KeyAbsentPositiveMatch $freshConfirm))))) {
          $deleted = $true
          $routeUsed = 'fresh-csp'
          return 'deleted'
        }
        if (($null -ne $freshProof) -and ($null -ne $freshProof.Reason)) { $freshProofReason = [string]$freshProof.Reason }
        if (($null -ne $freshTargeted) -and ($null -ne $freshTargeted.Reason)) { $freshProofReason = ($freshProofReason + ';targeted=' + [string]$freshTargeted.Reason) }
        if ($freshConfirmEx -ne '') { $freshProofReason = ($freshProofReason + ';confirmEx=' + $freshConfirmEx) }
        if ($freshEscalationReason -ne '') { $freshProofReason = ($freshProofReason + ';' + $freshEscalationReason) }
      }
    }
  }
  if (($ownIsCsp -or $ownIsRsaCsp)) {
    # Legacy CSP via the cert's own object (F01): drop persistence,
    # then clear/dispose unguarded — a failure propagates so callers
    # record it instead of a false 'deleted' (#686 review).
    $ownPk.PersistKeyInCsp = $false
    $ownPk.Clear()
    $ownPk.Dispose()
    $deleted = $true
    $routeUsed = 'own-csp'
  } else {
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($C)
    if ($null -ne $rsa) {
      $rsaSeen = $true
      $typedCsp = $rsa -as [Security.Cryptography.RSACryptoServiceProvider]
      if ($null -ne $typedCsp) {
        $typedCsp.PersistKeyInCsp = $false
        $typedCsp.Clear()
        $typedCsp.Dispose()
        $deleted = $true
        $routeUsed = 'typed-csp'
      } else {
        $cngKey = $null
        try { $cngKey = $rsa.Key } catch { $cngKey = $null }
        $persisted = $null
        if (($null -ne $cngKey) -and ($cngKey -is [Security.Cryptography.CngKey])) {
          try {
            $propPersisted = $cngKey.PSObject.Properties['IsPersisted']
            if ($null -ne $propPersisted) {
              $persisted = [bool]$cngKey.IsPersisted
            } else {
              $propEphemeral = $cngKey.PSObject.Properties['IsEphemeral']
              if ($null -ne $propEphemeral) { $persisted = (-not [bool]$cngKey.IsEphemeral) }
            }
          } catch { $persisted = $null }
        }
        if (($persisted -eq $true) -and ($null -ne $cngKey) -and ($cngKey -is [Security.Cryptography.CngKey])) {
          $cngKey.Delete()
          $deleted = $true
          $routeUsed = 'typed-cng'
        }
        # Otherwise the typed handle is not trusted (non-persisted or
        # the host exposes no discriminator): fall through to the
        # cert's own key object below instead of deleting through it.
      }
    } else {
      $ecdsa = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($C)
      if ($null -ne $ecdsa) {
        $ecdsaSeen = $true
        $eKey = $null
        try { $eKey = $ecdsa.Key } catch { $eKey = $null }
        $ePersisted = $null
        if (($null -ne $eKey) -and ($eKey -is [Security.Cryptography.CngKey])) {
          try {
            $ePropPersisted = $eKey.PSObject.Properties['IsPersisted']
            if ($null -ne $ePropPersisted) {
              $ePersisted = [bool]$eKey.IsPersisted
            } else {
              $ePropEphemeral = $eKey.PSObject.Properties['IsEphemeral']
              if ($null -ne $ePropEphemeral) { $ePersisted = (-not [bool]$eKey.IsEphemeral) }
            }
          } catch { $ePersisted = $null }
        }
        if (($ePersisted -eq $true) -and ($null -ne $eKey) -and ($eKey -is [Security.Cryptography.CngKey])) {
          $eKey.Delete()
          $deleted = $true
          $routeUsed = 'typed-ecdsa-cng'
        } else {
          $typedPersistProp = $null
          try { $typedPersistProp = $ecdsa.PSObject.Properties['PersistKeyInCsp'] } catch { $typedPersistProp = $null }
          if ($null -ne $typedPersistProp) {
            $ecdsa.PersistKeyInCsp = $false
            $ecdsa.Clear()
            $ecdsa.Dispose()
            $deleted = $true
            $routeUsed = 'typed-ecdsa-csp'
          }
          # Otherwise fall through to the cert's own key object below.
        }
      }
    }
    if (-not $deleted) {
      # Own-object routes (also the generic path for key types without
      # a typed RSA/ECDSA accessor — DSA, Ed25519, ...): the cert's own
      # object is authoritative, so its CNG key deletes directly (a
      # failed CNG deletion throws — attempted-and-failed — and never
      # falls through to unsupported). An ephemeral own key has no
      # persisted container to remove; for RSA the proof gate below
      # arbitrates that case by absence.
      if ($ownPk -is [Security.Cryptography.CngKey]) {
        $ownPk.Delete()
        $deleted = $true
        $routeUsed = 'own-cngkey'
      } elseif ($null -ne $ownPk) {
        $ownKey = $null
        try { $ownKey = $ownPk.Key } catch { $ownKey = $null }
        if (($null -ne $ownKey) -and ($ownKey -is [Security.Cryptography.CngKey])) {
          $ownKey.Delete()
          $deleted = $true
          $routeUsed = 'own-key'
        }
      }
    }
  }
  # RSA proof gate: never report 'deleted' for an RSA key whose
  # container cannot be proven absent (F01). Scoped by the same
  # GetRSAPublicKey probe Confirm-CertificateKeyAbsent uses, so
  # non-RSA keys (which it can never prove absent) keep the routed
  # deletion/throw semantics above. For legacy-CSP keys the managed
  # enumeration proof (Test-CertificateRSAKeyAbsentManaged) may
  # substitute when the PInvoke proof is unavailable in this session
  # or match-free — never on a positive Confirm match (F05) — see
  # the detailed gate comment above.
  $isRsa = $false
  try { $isRsa = ($null -ne [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($C)) } catch { $isRsa = $false }
  if ($isRsa -and ($deleted -or $rsaSeen)) {
    if ([string]::IsNullOrWhiteSpace([string]$StoreLocation)) {
      throw 'unable to delete the RSA private key: store location unavailable to prove the key container absent (the key may remain in the host key store)'
    }
    # Targeted identity proof first: when the precise container captured
    # before deletion is proven absent (and the verdict is trusted —
    # csp| authoritative, cng| only when proven non-legacy; see
    # Test-CertificateTargetedAbsentTrusted), the deletion is proven — a
    # third-party container the global enumeration cannot read (State
    # indeterminate) must not fail this destroy/cleanup, and a stored
    # certificate carrying the same key in a distinct container is not a
    # positive match against this candidate. Present/indeterminate/
    # untrusted/unknown identity falls through to the global proofs and alternate
    # routes below.
    $targeted = $null
    if ($containerIdentity -ne '') {
      try { $targeted = Test-CertificateKeyContainerAbsent $containerIdentity } catch { $targeted = $null }
      if (($null -ne $targeted) -and ([string]$targeted.State -eq 'absent') -and (Test-CertificateTargetedAbsentTrusted $containerIdentity)) { return 'deleted' }
    }
    $absent = $null
    $confirmEx = ''
    try { $absent = Confirm-CertificateKeyAbsent $C $StoreLocation } catch {
      $confirmExType = 'unknown'
      try { $confirmExType = [string]$_.Exception.GetType().FullName } catch { }
      $confirmEx = ('step=confirm-exception;ex=' + $confirmExType + ':' + ([string]$_.Exception.Message -replace '[\r\n;]+', ' '))
    }
    if (($null -ne $absent) -and ($absent.Absent -eq $true)) { return 'deleted' }
    # Managed-enumeration proof (F05): when the PInvoke proof is
    # unavailable (threw or returned nothing) or ended on a non-match
    # step — never when it positively matched (its capi-match/cng-match
    # steps; see Test-KeyAbsentPositiveMatch) — a legacy-CSP key whose
    # deletion was actually performed (routed CSP deletion or the
    # fresh-CSP route) may still be proven absent by pure-managed
    # enumeration of the CSP keyset, so an in-session PInvoke failure
    # cannot veto a managed-proof deletion. A positive Confirm match
    # must never be overridden by the narrower managed enumeration:
    # deletion then falls through to the alternate routes below and
    # the gate fails closed if the key is still present. Scoped to
    # deletions that engaged a modulus-matched Strong container
    # (the fresh route matched at least one, or a CSP-gated route
    # actually deleted) — the managed proof enumerates no CNG
    # keyset and proves nothing for pure-CNG deletions. Own-object
    # type probing no longer scopes it: that probe was proven
    # false in-session for a stored legacy-CSP cert (F07).
    $cspScoped = (($freshMatched -ge 1) -or ((($ownIsCsp -or $ownIsRsaCsp -or $typedIsCspEarly)) -and $deleted))
    $managed = $null
    $managedEx = ''
    if ($cspScoped) {
      try { $managed = Test-CertificateRSAKeyAbsentManaged $C $StoreLocation } catch {
        $managedExType = 'unknown'
        try { $managedExType = [string]$_.Exception.GetType().FullName } catch { }
        $managedEx = ('step=managed-exception;ex=' + $managedExType + ':' + ([string]$_.Exception.Message -replace '[\r\n;]+', ' '))
      }
      if ((($null -ne $managed) -and ($managed.Absent -eq $true)) -and (-not (Test-KeyAbsentPositiveMatch $absent))) { return 'deleted' }
    }
    # The sentinel is only the fallback when Confirm returned nothing
    # and threw nothing: a captured exception is always appended, so
    # the bare sentinel is never the only evidence (F05).
    $proofReason = 'step=confirm-failed;hresult=0xFFFFFFFF;capiSeen=0;capiSkipped=0;cngSeen=0;cngSkipped=0;nonRsaSkipped=0;skippedPlatform=False;match='
    if (($null -ne $absent) -and ($null -ne $absent.Reason)) { $proofReason = [string]$absent.Reason }
    if (($null -ne $managed) -and ($null -ne $managed.Reason)) { $proofReason = [string]$managed.Reason }
    if ($freshProofReason -ne '') { $proofReason = $freshProofReason }
    if (($null -ne $targeted) -and ($null -ne $targeted.Reason)) { $proofReason = ($proofReason + ';targeted=' + [string]$targeted.Reason) }
    if ($confirmEx -ne '') { $proofReason = ($proofReason + ';confirmEx=' + $confirmEx) }
    if ($managedEx -ne '') { $proofReason = ($proofReason + ';managedEx=' + $managedEx) }
    # The primary route left a container behind (or absence is
    # unprovable): attempt the alternate route best-effort — a fresh
    # own-object deletion when the primary was not the own-CSP route,
    # and the typed deletion when the primary was not typed-CNG. The
    # re-proof below arbitrates; a speculative no-op Delete() can no
    # longer masquerade as success.
    try {
      $altPk = $null
      try { $altPk = $C.PrivateKey } catch { $altPk = $null }
      if (($routeUsed -ne 'own-csp') -and ($null -ne $altPk)) {
        $altPersistProp = $null
        try { $altPersistProp = $altPk.PSObject.Properties['PersistKeyInCsp'] } catch { $altPersistProp = $null }
        $altIsRsaCsp = ($null -ne ($altPk -as [Security.Cryptography.RSACryptoServiceProvider]))
        if (($null -ne $altPersistProp) -or $altIsRsaCsp) {
          $altPk.PersistKeyInCsp = $false
          $altPk.Clear()
          $altPk.Dispose()
        } elseif ($altPk -is [Security.Cryptography.CngKey]) {
          $altPk.Delete()
        } else {
          $altOwnKey = $null
          try { $altOwnKey = $altPk.Key } catch { $altOwnKey = $null }
          if (($null -ne $altOwnKey) -and ($altOwnKey -is [Security.Cryptography.CngKey])) { $altOwnKey.Delete() }
        }
      }
    } catch { }
    try {
      if ($routeUsed -ne 'typed-cng') {
        $altRsa = $null
        try { $altRsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($C) } catch { $altRsa = $null }
        if ($null -ne $altRsa) {
          $altTypedCsp = $altRsa -as [Security.Cryptography.RSACryptoServiceProvider]
          if ($null -ne $altTypedCsp) {
            $altTypedCsp.PersistKeyInCsp = $false
            $altTypedCsp.Clear()
            $altTypedCsp.Dispose()
          } else {
            $altTypedKey = $null
            try { $altTypedKey = $altRsa.Key } catch { $altTypedKey = $null }
            if (($null -ne $altTypedKey) -and ($altTypedKey -is [Security.Cryptography.CngKey])) { $altTypedKey.Delete() }
          }
        }
      }
    } catch { }
    $targetedAfterAlt = $null
    if ($containerIdentity -ne '') {
      try { $targetedAfterAlt = Test-CertificateKeyContainerAbsent $containerIdentity } catch { $targetedAfterAlt = $null }
      if (($null -ne $targetedAfterAlt) -and ([string]$targetedAfterAlt.State -eq 'absent') -and (Test-CertificateTargetedAbsentTrusted $containerIdentity)) { return 'deleted' }
    }
    $absentAfterAlt = $null
    $confirmExAfterAlt = ''
    $managedAfterAlt = $null
    try { $absentAfterAlt = Confirm-CertificateKeyAbsent $C $StoreLocation } catch {
      $confirmExAfterAltType = 'unknown'
      try { $confirmExAfterAltType = [string]$_.Exception.GetType().FullName } catch { }
      $confirmExAfterAlt = ('step=confirm-exception;ex=' + $confirmExAfterAltType + ':' + ([string]$_.Exception.Message -replace '[\r\n;]+', ' '))
    }
    if (($null -ne $absentAfterAlt) -and ($absentAfterAlt.Absent -eq $true)) { return 'deleted' }
    # Managed re-proof (F05), scoped exactly like the first managed
    # check: the alternate routes may have deleted the CSP container
    # even when the PInvoke re-proof is unavailable in this session,
    # and — like the first check — it applies only when that re-proof
    # did not positively match.
    if ($cspScoped) {
      $managedExAfterAlt = ''
      try { $managedAfterAlt = Test-CertificateRSAKeyAbsentManaged $C $StoreLocation } catch {
        $managedExAfterAltType = 'unknown'
        try { $managedExAfterAltType = [string]$_.Exception.GetType().FullName } catch { }
        $managedExAfterAlt = ('step=managed-exception;ex=' + $managedExAfterAltType + ':' + ([string]$_.Exception.Message -replace '[\r\n;]+', ' '))
      }
      if ((($null -ne $managedAfterAlt) -and ($managedAfterAlt.Absent -eq $true)) -and (-not (Test-KeyAbsentPositiveMatch $absentAfterAlt))) { return 'deleted' }
      if (($null -ne $managedAfterAlt) -and ($null -ne $managedAfterAlt.Reason)) { $proofReason = [string]$managedAfterAlt.Reason }
      if ($managedExAfterAlt -ne '') { $proofReason = ($proofReason + ';managedEx=' + $managedExAfterAlt) }
    }
    if (($null -ne $absentAfterAlt) -and ($null -ne $absentAfterAlt.Reason)) { $proofReason = [string]$absentAfterAlt.Reason }
    if ($confirmExAfterAlt -ne '') { $proofReason = ($proofReason + ';confirmEx=' + $confirmExAfterAlt) }
    if (($freshEscalationReason -ne '') -and (-not $proofReason.Contains($freshEscalationReason))) { $proofReason = ($proofReason + ';' + $freshEscalationReason) }
    $remediationHint = ''
    # Branch the hint on the final proof step: a managed-skipped
    # or otherwise matchless proof names no container in match=,
    # so the match=-based certutil wording is only emitted when a
    # non-empty match was actually extracted from the final proof.
    if ($cspScoped) {
      if ($proofReason -match '^step=managed-skipped;') {
        $remediationHint = ' Manual remediation: inspect and remove the unreadable container(s) in the keyset directory (LocalMachine: %ProgramData%\Microsoft\Crypto\RSA\MachineKeys; CurrentUser: %APPDATA%\Microsoft\Crypto\RSA), then retry.'
      } elseif ($proofReason -match ';match=([^;]+)') {
        $remediationHint = ' Manual remediation: delete the modulus-matched container named in proof match= with certutil -delkey -csp "Microsoft Strong Cryptographic Provider" <container name>, then retry.'
      } else {
        $remediationHint = ' Manual remediation: inspect the keyset directory (LocalMachine: %ProgramData%\Microsoft\Crypto\RSA\MachineKeys; CurrentUser: %APPDATA%\Microsoft\Crypto\RSA), identify the modulus-matched container and delete it with certutil -delkey by container name, then retry.'
      }
    }
    if (($null -ne $targetedAfterAlt) -and ($null -ne $targetedAfterAlt.Reason)) { $proofReason = ($proofReason + ';targeted=' + [string]$targetedAfterAlt.Reason) }
    # Distinguish a proven-present container from an unproven absence:
    # an indeterminate enumeration (unreadable third-party containers,
    # provider errors) must never be reported as 'still present'.
    $finalProofState = 'indeterminate'
    if ((Test-KeyAbsentPositiveMatch $absentAfterAlt) -or (Test-KeyAbsentPositiveMatch $managedAfterAlt) -or (($null -ne $targetedAfterAlt) -and ([string]$targetedAfterAlt.State -eq 'present'))) { $finalProofState = 'present' }
    $proofVerdict = 'absence of the key container could not be proven after deletion'
    if ($finalProofState -eq 'present') { $proofVerdict = 'key container still present after deletion' }
    throw ('unable to delete the RSA private key: ' + $proofVerdict + ' (proof: ' + $proofReason + ';state=' + $finalProofState + ')' + $remediationHint)
  }
  if ($deleted) { return 'deleted' }
  if ($ecdsaSeen) { throw 'unable to delete the ECDSA private key (unsupported provider)' }
  if ($rsaSeen) { throw 'unable to delete the RSA private key (unsupported provider)' }
  # No typed accessor and no deletable own key object (DSA, Ed25519,
  # smart-card-class keys): the outcome is unsupported, which callers
  # must surface — the key may still be on the host.
  $keyType = Get-CertificateKeyTypeName $C
  Write-Warning ('Unable to delete the private key (unsupported key type ' + $keyType + '; the key may remain in the host key store). Continuing with certificate removal.')
  return ('unsupported:' + $keyType)
}
`

// certificateKeyFlags renders the X509KeyStorageFlags expression for an
// import into location: MachineKeySet for LocalMachine, UserKeySet for
// CurrentUser (MachineKeySet under a non-elevated user context fails or
// lands in the wrong profile), always with PersistKeySet, plus Exportable
// for PFX bundles that request it.
func certificateKeyFlags(location string, exportable bool) string {
	keySet := "MachineKeySet"
	if strings.EqualFold(strings.TrimSpace(location), CertificateStoreCurrentUser) {
		keySet = "UserKeySet"
	}
	base := "([Security.Cryptography.X509Certificates.X509KeyStorageFlags]::" + keySet +
		" -bor [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet"
	if exportable {
		return base + " -bor [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable)"
	}
	return base + ")"
}

// psCertificateKeyAbsent defines Confirm-CertificateKeyAbsent, the F15
// proof that a private key is really gone (deleted out-of-band) before
// the remove script skips key deletion, plus the targeted
// Test-CertificateKeyContainerAbsent identity proof. Confirm compares
// the certificate public RSA modulus against every CAPI container of
// the four standard RSA providers plus every CNG key of the Software
// KSP (required) and the Platform KSP (optional, documented skip on
// hosts without TPM). The result is tri-state: State 'present' only on
// a positive modulus match, 'absent' (Absent = $true) only when the
// enumeration completed with no match and no indeterminate item, and
// 'indeterminate' otherwise (per-container/key errors are counted as
// skipped/indeterminate and enumeration continues instead of aborting
// on the first unreadable third-party container). Indeterminate is
// fail-closed for absence claims but must never be reported as proof
// the key is still present. Non-RSA keys are never proven absent.
// BCRYPT_RSAKEYBLOB layout: cbPublicExp at offset 8, modulus (big
// endian, like .NET Modulus) at 24 + cbExp. CAPI PUBLICKEYBLOB layout:
// bit length at offset 12, modulus (little endian) at offset 20,
// reversed before compare.
const psCertificateKeyAbsent = `
function Format-KeyAbsentReason([string]$Step, [string]$Hr, [int]$capiSeen, [int]$capiSkipped, [int]$cngSeen, [int]$cngSkipped, [int]$nonRsaSkipped, [bool]$skippedPlatform, [string]$Match) {
  return ('step=' + $Step + ';hresult=' + $Hr + ';capiSeen=' + $capiSeen + ';capiSkipped=' + $capiSkipped + ';cngSeen=' + $cngSeen + ';cngSkipped=' + $cngSkipped + ';nonRsaSkipped=' + $nonRsaSkipped + ';skippedPlatform=' + $skippedPlatform + ';match=' + $Match)
}

function New-KeyAbsentResult([string]$State, [string]$Reason) {
  return @{ Absent = ($State -eq 'absent'); State = $State; Reason = ($Reason + ';state=' + $State) }
}

# Initialize-CertificateKeyNative loads the PInvoke surface shared by
# Confirm-CertificateKeyAbsent and Test-CertificateKeyContainerAbsent
# exactly once per session; $false means the native proof is
# unavailable (callers report indeterminate, never absent).
function Initialize-CertificateKeyNative {
  try {
    $known = ([System.Management.Automation.PSTypeName]'WinCertKeyAbsentNative').Type
    if ($null -eq $known) {
  $nativeSrc = @"
using System;
using System.Runtime.InteropServices;
public class WinCertKeyAbsentKeyName {
  [MarshalAs(UnmanagedType.LPWStr)]
  public string Name;
  [MarshalAs(UnmanagedType.LPWStr)]
  public string Algo;
  public uint LegacyKeySpec;
  public uint Flags;
}
public static class WinCertKeyAbsentNative {
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
  public static extern bool CryptAcquireContext(out IntPtr phProv, string pszContainer, string pszProvider, uint dwProvType, int dwFlags);
  [DllImport("advapi32.dll", SetLastError = true)]
  public static extern bool CryptGetProvParam(IntPtr hProv, uint dwParam, byte[] pbData, ref uint dwDataLen, uint dwFlags);
  [DllImport("advapi32.dll", SetLastError = true)]
  public static extern bool CryptGetUserKey(IntPtr hProv, uint dwKeySpec, out IntPtr phUserKey);
  [DllImport("advapi32.dll", SetLastError = true)]
  public static extern bool CryptExportKey(IntPtr hKey, IntPtr hExpKey, uint dwBlobType, uint dwFlags, byte[] pbData, ref uint dwDataLen);
  [DllImport("advapi32.dll")]
  public static extern bool CryptDestroyKey(IntPtr hKey);
  [DllImport("advapi32.dll")]
  public static extern bool CryptReleaseContext(IntPtr hProv, uint dwFlags);
  [DllImport("kernel32.dll")]
  public static extern uint GetLastError();
  [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
  public static extern int NCryptOpenStorageProvider(out IntPtr phProvider, string pszProviderName, uint dwFlags);
  [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
  public static extern int NCryptEnumKeys(IntPtr hProvider, string pszScope, out IntPtr ppKeyName, ref IntPtr ppEnumState, int dwFlags);
  [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
  public static extern int NCryptOpenKey(IntPtr hProvider, out IntPtr phKey, string pszKeyName, uint dwLegacyKeySpec, uint dwFlags);
  [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
  public static extern int NCryptExportKey(IntPtr hKey, IntPtr hExportKey, string pszBlobType, IntPtr pParameterList, byte[] pbOutput, int cbOutput, out int pcbResult, int dwFlags);
  [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
  public static extern int NCryptGetProperty(IntPtr hObject, string pszProperty, byte[] pbOutput, int cbOutput, out int pcbResult, int dwFlags);
  [DllImport("ncrypt.dll")]
  public static extern int NCryptFreeObject(IntPtr hObject);
  [DllImport("ncrypt.dll")]
  public static extern int NCryptFreeBuffer(IntPtr pvInput);
}
"@
  Add-Type -TypeDefinition $nativeSrc -Language CSharp
    }
    return $true
  } catch { return $false }
}

function Confirm-CertificateKeyAbsent([object]$Cert, [string]$StoreLocation) {
  $capiSeen = 0
  $capiSkipped = 0
  $cngSeen = 0
  $cngSkipped = 0
  $nonRsaSkipped = 0
  $skippedPlatform = $false
  $indeterminate = 0
  $firstIndeterminate = ''
  $rsaPub = $null
  try { $rsaPub = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert) } catch { $rsaPub = $null }
  if ($null -eq $rsaPub) {
    return (New-KeyAbsentResult 'indeterminate' (Format-KeyAbsentReason 'non-rsa' '0x00000000' $capiSeen $capiSkipped $cngSeen $cngSkipped $nonRsaSkipped $skippedPlatform ''))
  }
  $pubB64 = ''
  try { $pubB64 = [Convert]::ToBase64String($rsaPub.ExportParameters($false).Modulus) } catch { $pubB64 = '' }
  if ($pubB64 -eq '') {
    return (New-KeyAbsentResult 'indeterminate' (Format-KeyAbsentReason 'pubkey' '0x00000000' $capiSeen $capiSkipped $cngSeen $cngSkipped $nonRsaSkipped $skippedPlatform ''))
  }
  if (-not (Initialize-CertificateKeyNative)) {
    return (New-KeyAbsentResult 'indeterminate' (Format-KeyAbsentReason 'native-load' '0xFFFFFFFF' $capiSeen $capiSkipped $cngSeen $cngSkipped $nonRsaSkipped $skippedPlatform ''))
  }
  $PROV_RSA_FULL = 1
  $PROV_RSA_AES = 24
  $CRYPT_VERIFYCONTEXT = 0xF0000000
  $CRYPT_MACHINE_KEYSET = 0x20
  $PP_ENUMCONTAINERS = 2
  $CRYPT_FIRST = 1
  $CRYPT_NEXT = 2
  $AT_KEYEXCHANGE = 1
  $AT_SIGNATURE = 2
  $PUBLICKEYBLOB = 6
  # NCrypt status codes are signed HRESULTs (int) while the CAPI
  # GetLastError comparisons below use unsigned values: reinterpret
  # the signed codes bit-wise instead of casting. Casting a negative
  # HRESULT to [uint32] throws 'Cannot convert value "-2146893782"
  # to type "System.UInt32"' and killed every in-session Confirm call
  # (lab rerun2 at eabbae4), so the PInvoke proof could never report
  # absence. Signed decimals: 0x8009002A (NTE_NO_MORE_ITEMS),
  # 0x80090016 (NTE_BAD_KEYSET), 0x80090003 (NTE_BAD_KEY).
  # The same signed/unsigned trap applies to the CryptAcquireContext
  # dwFlags parameter: CRYPT_VERIFYCONTEXT (0xF0000000) is a negative
  # PS Int32 and converting it to a uint parameter throws the same
  # MethodException (lab run 2612280734, F06), so dwFlags is declared
  # int (identical DWORD bits, 0xF0000020 with CRYPT_MACHINE_KEYSET,
  # matching the int dwFlags precedent on the NCrypt declarations).
  # All other uint PInvoke parameters in this block receive small
  # positive values only (provider type, key specs, zero flags,
  # length locals filled with name/blob sizes) and stay uint.
  $NTE_NO_MORE_ITEMS = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]-2146893782), 0)
  $NTE_BAD_KEYSET = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]-2146893802), 0)
  $NTE_BAD_KEY = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]-2146893821), 0)
  $ERROR_NO_MORE_ITEMS = 259
  # Provider name/type pairs: Base/Enhanced/Strong are PROV_RSA_FULL
  # (1); the Enhanced RSA and AES provider is PROV_RSA_AES (24). The
  # names mirror the shared Test-CertificateCspProviderName list.
  # Opening it as type 1 fails per-container on hosts where its
  # containers are registered under type 24.
  $capiProviders = @(
    @{ Name = 'Microsoft Base Cryptographic Provider v1.0'; Type = $PROV_RSA_FULL },
    @{ Name = 'Microsoft Enhanced Cryptographic Provider v1.0'; Type = $PROV_RSA_FULL },
    @{ Name = 'Microsoft Strong Cryptographic Provider'; Type = $PROV_RSA_FULL },
    @{ Name = 'Microsoft Enhanced RSA and AES Cryptographic Provider'; Type = $PROV_RSA_AES }
  )
  $openFlags = 0
  # NCRYPT_MACHINE_KEY_FLAG: without it NCryptEnumKeys/NCryptOpenKey
  # address CurrentUser keys even for a LocalMachine certificate. The
  # flag belongs on those two calls, never on
  # NCryptOpenStorageProvider. NCryptEnumKeys pszScope must be NULL:
  # PowerShell marshals $null to an empty string for a string
  # parameter, which the KSP rejects with NTE_INVALID_PARAMETER
  # (0x80090027, CI-verified), so pass [NullString]::Value.
  $ncryptKeyFlags = 0
  if ($StoreLocation -eq 'LocalMachine') { $openFlags = $CRYPT_MACHINE_KEYSET; $ncryptKeyFlags = 0x20 }
  foreach ($provEntry in $capiProviders) {
    $prov = [string]$provEntry.Name
    $provType = [int]$provEntry.Type
    $hEnum = [IntPtr]::Zero
    if (-not [WinCertKeyAbsentNative]::CryptAcquireContext([ref]$hEnum, $null, $prov, $provType, ($openFlags -bor $CRYPT_VERIFYCONTEXT))) {
      $hr = ('0x{0:X8}' -f [WinCertKeyAbsentNative]::GetLastError())
      $indeterminate++; $capiSkipped++
      if ($firstIndeterminate -eq '') { $firstIndeterminate = ('capi-enum-open/' + $hr) }
      continue
    }
    try {
      $iter = $CRYPT_FIRST
      while ($true) {
        $buf = New-Object byte[] 4096
        $len = [uint32]4096
        if (-not [WinCertKeyAbsentNative]::CryptGetProvParam($hEnum, $PP_ENUMCONTAINERS, $buf, [ref]$len, $iter)) {
          $le = [WinCertKeyAbsentNative]::GetLastError()
          if (($le -eq $NTE_NO_MORE_ITEMS) -or ($le -eq $ERROR_NO_MORE_ITEMS)) { break }
          $hr = ('0x{0:X8}' -f $le)
          $indeterminate++; $capiSkipped++
          if ($firstIndeterminate -eq '') { $firstIndeterminate = ('capi-enum/' + $hr) }
          break
        }
        $cname = [Text.Encoding]::ASCII.GetString($buf, 0, [int]$len).Trim([char]0)
        $iter = $CRYPT_NEXT
        # Per-container open uses $openFlags (the store keyset) WITHOUT
        # CRYPT_VERIFYCONTEXT so the handle keeps key access rights.
        $hProv = [IntPtr]::Zero
        if (-not [WinCertKeyAbsentNative]::CryptAcquireContext([ref]$hProv, $cname, $prov, $provType, $openFlags)) {
          $le = [WinCertKeyAbsentNative]::GetLastError()
          $hr = ('0x{0:X8}' -f $le)
          $indeterminate++; $capiSkipped++
          if ($firstIndeterminate -eq '') { $firstIndeterminate = ('capi-open/' + $hr) }
          continue
        }
        $capiSeen++
        try {
          foreach ($spec in @($AT_KEYEXCHANGE, $AT_SIGNATURE)) {
            $hKey = [IntPtr]::Zero
            if (-not [WinCertKeyAbsentNative]::CryptGetUserKey($hProv, $spec, [ref]$hKey)) {
              $le = [WinCertKeyAbsentNative]::GetLastError()
              if ($le -eq $NTE_BAD_KEY) { continue }
              $hr = ('0x{0:X8}' -f $le)
              $indeterminate++; $capiSkipped++
              if ($firstIndeterminate -eq '') { $firstIndeterminate = ('capi-key/' + $hr) }
              continue
            }
            try {
              $need = [uint32]0
              $qok = [WinCertKeyAbsentNative]::CryptExportKey($hKey, [IntPtr]::Zero, $PUBLICKEYBLOB, 0, $null, [ref]$need)
              if ((-not $qok) -or ($need -lt 21)) {
                $hr = ('0x{0:X8}' -f [WinCertKeyAbsentNative]::GetLastError())
                $indeterminate++; $capiSkipped++
                if ($firstIndeterminate -eq '') { $firstIndeterminate = ('capi-export/' + $hr) }
                continue
              }
              $blob = New-Object byte[] $need
              if (-not [WinCertKeyAbsentNative]::CryptExportKey($hKey, [IntPtr]::Zero, $PUBLICKEYBLOB, 0, $blob, [ref]$need)) {
                $hr = ('0x{0:X8}' -f [WinCertKeyAbsentNative]::GetLastError())
                $indeterminate++; $capiSkipped++
                if ($firstIndeterminate -eq '') { $firstIndeterminate = ('capi-export/' + $hr) }
                continue
              }
              # PUBLICKEYBLOB: BLOBHEADER(8) + RSAPUBKEY(12, bit length at
              # offset 12) + modulus (little endian) at offset 20.
              $bitlen = [BitConverter]::ToUInt32($blob, 12)
              $modlen = [int]($bitlen / 8)
              if (($modlen -le 0) -or ($blob.Length -lt (20 + $modlen))) {
                $indeterminate++; $capiSkipped++
                if ($firstIndeterminate -eq '') { $firstIndeterminate = 'capi-export/0x00000000' }
                continue
              }
              $modLE = [byte[]]($blob[20..(20 + $modlen - 1)])
              [Array]::Reverse($modLE)
              if ([Convert]::ToBase64String($modLE) -eq $pubB64) {
                return (New-KeyAbsentResult 'present' (Format-KeyAbsentReason 'capi-match' '0x00000000' $capiSeen $capiSkipped $cngSeen $cngSkipped $nonRsaSkipped $skippedPlatform ($prov + '/' + $cname)))
              }
            } finally {
              [WinCertKeyAbsentNative]::CryptDestroyKey($hKey) | Out-Null
            }
          }
        } finally {
          [WinCertKeyAbsentNative]::CryptReleaseContext($hProv, 0) | Out-Null
        }
      }
    } finally {
      [WinCertKeyAbsentNative]::CryptReleaseContext($hEnum, 0) | Out-Null
    }
  }
  # H1: the optional Platform KSP may be missing (no TPM) so its open
  # failure is a documented skip (skippedPlatform, not indeterminate:
  # an absent provider holds no keys to miss); the required Software
  # KSP open failure and any per-key enumeration error count as
  # indeterminate and enumeration continues with the next key/KSP.
  $kspRequired = 'Microsoft Software Key Storage Provider'
  $kspOptional = 'Microsoft Platform Crypto Provider'
  $ksps = @(
    @{ Name = $kspRequired; Required = $true }
    @{ Name = $kspOptional; Required = $false }
  )
  foreach ($ksp in $ksps) {
    $hKsp = [IntPtr]::Zero
    $st = [WinCertKeyAbsentNative]::NCryptOpenStorageProvider([ref]$hKsp, $ksp.Name, 0)
    if ($st -ne 0) {
      $hr = ('0x{0:X8}' -f $st)
      if ($ksp.Required) {
        $indeterminate++; $cngSkipped++
        if ($firstIndeterminate -eq '') { $firstIndeterminate = ('cng-open/' + $hr) }
        continue
      }
      $skippedPlatform = $true
      $cngSkipped++
      continue
    }
    try {
      $enumState = [IntPtr]::Zero
      try {
        while ($true) {
          $ppName = [IntPtr]::Zero
          $st = [WinCertKeyAbsentNative]::NCryptEnumKeys($hKsp, [NullString]::Value, [ref]$ppName, [ref]$enumState, $ncryptKeyFlags)
          if ([BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$st), 0) -eq $NTE_NO_MORE_ITEMS) { break }
          if ($st -ne 0) {
            $hr = ('0x{0:X8}' -f $st)
            $indeterminate++; $cngSkipped++
            if ($firstIndeterminate -eq '') { $firstIndeterminate = ('cng-enum/' + $hr) }
            break
          }
          $cngSeen++
          try {
            # Manual NCryptKeyName parse (first field is the LPWSTR
            # name): PtrToStructure on the marshaled class throws in
            # PS 5.1, CI-verified in the acceptance probe.
            $kn = @{ Name = [Runtime.InteropServices.Marshal]::PtrToStringUni([Runtime.InteropServices.Marshal]::ReadIntPtr($ppName)) }
            $hKey = [IntPtr]::Zero
            $st = [WinCertKeyAbsentNative]::NCryptOpenKey($hKsp, [ref]$hKey, $kn.Name, 0, $ncryptKeyFlags)
            if ($st -ne 0) {
              $hr = ('0x{0:X8}' -f $st)
              $indeterminate++; $cngSkipped++
              if ($firstIndeterminate -eq '') { $firstIndeterminate = ('cng-open-key/' + $hr) }
              continue
            }
            try {
              $asz = [int]0
              $st = [WinCertKeyAbsentNative]::NCryptGetProperty($hKey, 'Algorithm Group', $null, 0, [ref]$asz, 0)
              if (($st -ne 0) -or ($asz -le 0)) {
                $hr = ('0x{0:X8}' -f $st)
                $indeterminate++; $cngSkipped++
                if ($firstIndeterminate -eq '') { $firstIndeterminate = ('cng-alg/' + $hr) }
                continue
              }
              $abuf = New-Object byte[] $asz
              $st = [WinCertKeyAbsentNative]::NCryptGetProperty($hKey, 'Algorithm Group', $abuf, $asz, [ref]$asz, 0)
              if ($st -ne 0) {
                $hr = ('0x{0:X8}' -f $st)
                $indeterminate++; $cngSkipped++
                if ($firstIndeterminate -eq '') { $firstIndeterminate = ('cng-alg/' + $hr) }
                continue
              }
              $algo = [Text.Encoding]::Unicode.GetString($abuf, 0, $asz).Trim([char]0)
              if ($algo -ne 'RSA') {
                $nonRsaSkipped++
                continue
              }
              $need = [int]0
              $st = [WinCertKeyAbsentNative]::NCryptExportKey($hKey, [IntPtr]::Zero, 'RSAPUBLICBLOB', [IntPtr]::Zero, $null, 0, [ref]$need, 0)
              if (($st -ne 0) -or ($need -lt 25)) {
                $hr = ('0x{0:X8}' -f $st)
                $indeterminate++; $cngSkipped++
                if ($firstIndeterminate -eq '') { $firstIndeterminate = ('cng-export/' + $hr) }
                continue
              }
              $blob = New-Object byte[] $need
              $st = [WinCertKeyAbsentNative]::NCryptExportKey($hKey, [IntPtr]::Zero, 'RSAPUBLICBLOB', [IntPtr]::Zero, $blob, $need, [ref]$need, 0)
              if ($st -ne 0) {
                $hr = ('0x{0:X8}' -f $st)
                $indeterminate++; $cngSkipped++
                if ($firstIndeterminate -eq '') { $firstIndeterminate = ('cng-export/' + $hr) }
                continue
              }
              if ($blob.Length -lt 24) {
                $indeterminate++; $cngSkipped++
                if ($firstIndeterminate -eq '') { $firstIndeterminate = 'cng-export/0x00000000' }
                continue
              }
              # BCRYPT_RSAKEYBLOB: cbPublicExp at offset 8, modulus (big
              # endian) at 24 + cbExp.
              $cbExp = [BitConverter]::ToUInt32($blob, 8)
              $cbMod = [BitConverter]::ToUInt32($blob, 12)
              if (($cbExp -gt 65536) -or ($cbMod -gt 65536) -or ($cbMod -eq 0)) {
                $indeterminate++; $cngSkipped++
                if ($firstIndeterminate -eq '') { $firstIndeterminate = 'cng-export/0x00000000' }
                continue
              }
              $modOff = 24 + $cbExp
              if ($blob.Length -lt ($modOff + $cbMod)) {
                $indeterminate++; $cngSkipped++
                if ($firstIndeterminate -eq '') { $firstIndeterminate = 'cng-export/0x00000000' }
                continue
              }
              $mod = [byte[]]($blob[[int]$modOff..([int]($modOff + $cbMod) - 1)])
              if ([Convert]::ToBase64String($mod) -eq $pubB64) {
                return (New-KeyAbsentResult 'present' (Format-KeyAbsentReason 'cng-match' '0x00000000' $capiSeen $capiSkipped $cngSeen $cngSkipped $nonRsaSkipped $skippedPlatform ($ksp.Name + '/' + $kn.Name)))
              }
            } finally {
              [WinCertKeyAbsentNative]::NCryptFreeObject($hKey) | Out-Null
            }
          } finally {
            if ($ppName -ne [IntPtr]::Zero) { [WinCertKeyAbsentNative]::NCryptFreeBuffer($ppName) | Out-Null }
          }
        }
      } finally {
        if ($enumState -ne [IntPtr]::Zero) { [WinCertKeyAbsentNative]::NCryptFreeBuffer($enumState) | Out-Null }
      }
    } finally {
      [WinCertKeyAbsentNative]::NCryptFreeObject($hKsp) | Out-Null
    }
  }
  if ($indeterminate -gt 0) {
    return (New-KeyAbsentResult 'indeterminate' ((Format-KeyAbsentReason 'indeterminate' '0x00000000' $capiSeen $capiSkipped $cngSeen $cngSkipped $nonRsaSkipped $skippedPlatform '') + ';indeterminate=' + $indeterminate + ';first=' + $firstIndeterminate))
  }
  return (New-KeyAbsentResult 'absent' (Format-KeyAbsentReason 'full-enumeration' '0x00000000' $capiSeen $capiSkipped $cngSeen $cngSkipped $nonRsaSkipped $skippedPlatform ''))
}

# Test-CertificateKeyContainerAbsent verifies one precise container
# identity (Get-CertificateKeyContainerIdentity) by opening exactly
# that container: State 'absent' only on NTE_BAD_KEYSET (0x80090016),
# 'present' when the open succeeds, 'indeterminate' for an unknown/
# malformed identity, native-load failure or any other error. The CSP
# open passes no CRYPT_NEWKEYSET, so probing an absent container never
# creates one; CRYPT_SILENT (0x40) and the machine-keyset flag scope
# it. The CNG open passes NCRYPT_MACHINE_KEY_FLAG (0x20) for machine
# scope plus NCRYPT_SILENT_FLAG (0x40) on NCryptOpenKey — never on
# NCryptOpenStorageProvider.
function Test-CertificateKeyContainerAbsent([string]$Identity) {
  if ([string]::IsNullOrWhiteSpace($Identity)) {
    return @{ Absent = $false; State = 'indeterminate'; Reason = 'step=targeted-unknown;state=indeterminate' }
  }
  if (-not (Initialize-CertificateKeyNative)) {
    return @{ Absent = $false; State = 'indeterminate'; Reason = 'step=targeted-native-load;state=indeterminate' }
  }
  $parts = $Identity -split '\|'
  try {
    if ($parts.Count -eq 5 -and $parts[0] -eq 'csp') {
      $providerName = [Uri]::UnescapeDataString($parts[1])
      $providerType = [int]$parts[2]
      $containerName = [Uri]::UnescapeDataString($parts[4])
      if ([string]::IsNullOrWhiteSpace($providerName) -or $providerType -le 0 -or [string]::IsNullOrWhiteSpace($containerName)) {
        return @{ Absent = $false; State = 'indeterminate'; Reason = 'step=targeted-malformed;state=indeterminate' }
      }
      $flags = 0x40
      if ($parts[3] -eq 'machine') { $flags = $flags -bor 0x20 }
      $hProv = [IntPtr]::Zero
      if ([WinCertKeyAbsentNative]::CryptAcquireContext([ref]$hProv, $containerName, $providerName, $providerType, $flags)) {
        [WinCertKeyAbsentNative]::CryptReleaseContext($hProv, 0) | Out-Null
        return @{ Absent = $false; State = 'present'; Reason = 'step=targeted-present;state=present' }
      }
      $le = [WinCertKeyAbsentNative]::GetLastError()
      $hr = ('0x{0:X8}' -f $le)
      if ($hr -eq '0x80090016') {
        return @{ Absent = $true; State = 'absent'; Reason = 'step=targeted-absent;hresult=0x80090016;state=absent' }
      }
      return @{ Absent = $false; State = 'indeterminate'; Reason = ('step=targeted-csp-open;hresult=' + $hr + ';state=indeterminate') }
    }
    if ($parts.Count -eq 4 -and $parts[0] -eq 'cng') {
      $providerName = [Uri]::UnescapeDataString($parts[1])
      $uniqueName = [Uri]::UnescapeDataString($parts[3])
      if ([string]::IsNullOrWhiteSpace($providerName) -or [string]::IsNullOrWhiteSpace($uniqueName)) {
        return @{ Absent = $false; State = 'indeterminate'; Reason = 'step=targeted-malformed;state=indeterminate' }
      }
      # Defence in depth (F01): Get-CngKeyContainerIdentity never mints a
      # cng| identity for a CSP provider name, but if such an identity is
      # ever presented, NCrypt cannot open a CSP name as a KSP — report
      # indeterminate (fail closed) instead of a bogus targeted verdict.
      if (Test-CertificateCspProviderName $providerName) {
        return @{ Absent = $false; State = 'indeterminate'; Reason = 'step=targeted-csp-provider;state=indeterminate' }
      }
      $keyFlags = 0x40
      if ($parts[2] -eq 'machine') { $keyFlags = $keyFlags -bor 0x20 }
      $hKsp = [IntPtr]::Zero
      $st = [WinCertKeyAbsentNative]::NCryptOpenStorageProvider([ref]$hKsp, $providerName, 0)
      if ($st -ne 0) {
        $hr = ('0x{0:X8}' -f $st)
        return @{ Absent = $false; State = 'indeterminate'; Reason = ('step=targeted-cng-provider;hresult=' + $hr + ';state=indeterminate') }
      }
      try {
        $hKey = [IntPtr]::Zero
        $st = [WinCertKeyAbsentNative]::NCryptOpenKey($hKsp, [ref]$hKey, $uniqueName, 0, $keyFlags)
        if ($st -eq 0) {
          [WinCertKeyAbsentNative]::NCryptFreeObject($hKey) | Out-Null
          return @{ Absent = $false; State = 'present'; Reason = 'step=targeted-present;state=present' }
        }
        $hr = ('0x{0:X8}' -f $st)
        if ($hr -eq '0x80090016') {
          return @{ Absent = $true; State = 'absent'; Reason = 'step=targeted-absent;hresult=0x80090016;state=absent' }
        }
        return @{ Absent = $false; State = 'indeterminate'; Reason = ('step=targeted-cng-open;hresult=' + $hr + ';state=indeterminate') }
      } finally {
        [WinCertKeyAbsentNative]::NCryptFreeObject($hKsp) | Out-Null
      }
    }
  } catch {
    $exType = 'unknown'
    try { $exType = [string]$_.Exception.GetType().FullName } catch { }
    return @{ Absent = $false; State = 'indeterminate'; Reason = ('step=targeted-exception;ex=' + $exType + ';state=indeterminate') }
  }
  return @{ Absent = $false; State = 'indeterminate'; Reason = 'step=targeted-malformed;state=indeterminate' }
}

`

// ---------------------------------------------------------------------------
// Script builders (every user value via psQuote; payloads via stdin only)
// ---------------------------------------------------------------------------

// buildCertificateCreatePEM Streams base64(DER) on stdin. A single-element
// X509Certificate2Collection import avoids the ambiguous New-Object
// (byte[], string, flags) overload that resolves to the file-path ctor and
// fails with "cannot find the file specified" for public certificates.
func buildCertificateCreatePEM(location, store, friendlyName string) string {
	return psCertificateHeader + fmt.Sprintf(`
$storeLocation = %s
$storeName = %s
$friendlyName = %s
& {
  try { $der = [Convert]::FromBase64String(([Console]::In.ReadToEnd()).Trim()) } catch {
    Emit-Err 'corrupt_certificate' ('The PEM payload could not be decoded: ' + [string]$_.Exception.Message) @{ store_location = $storeLocation; store_name = $storeName; step = 'decode' }
    return
  }
  $flags = %s
  $coll = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
  # Decode happens before the store is opened: any Import failure here is
  # payload-side by construction (e.g. truncated DER surfaces as
  # CRYPT_E_ASN1_EOD 0x80092009 with a 'Cannot find the requested object'
  # text), so emit corrupt_certificate directly instead of classifying.
  try { $coll.Import($der) } catch {
    Emit-Err 'corrupt_certificate' ([string]$_.Exception.Message) @{ store_location = $storeLocation; store_name = $storeName; step = 'decode' }
    return
  }
  if ($coll.Count -eq 0) {
    Emit-Err 'corrupt_certificate' 'The PEM payload contained no certificates.' @{ store_location = $storeLocation; store_name = $storeName; step = 'decode' }
    return
  }
  $cert = $coll[0]
  $store = New-Object Security.Cryptography.X509Certificates.X509Store($storeName, $storeLocation)
  try { $store.Open('ReadWrite') } catch {
    Emit-Err (Classify-Certificate $_) ([string]$_.Exception.Message) @{ store_location = $storeLocation; store_name = $storeName; step = 'open' }
    return
  }
  try {
    $existing = @($store.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint })
    if ($existing.Count -gt 0) {
      Emit-Err 'already_exists' ('Certificate ' + [string]$cert.Thumbprint + ' is already present in ' + $storeLocation + '\' + $storeName + '. Import it with terraform import <name> "' + $storeLocation + '/' + $storeName + '/' + [string]$cert.Thumbprint + '".') @{ store_location = $storeLocation; store_name = $storeName; thumbprint = [string]$cert.Thumbprint }
      return
    }
    if ($friendlyName -ne '') { $cert.FriendlyName = $friendlyName }
    try { $store.Add($cert) } catch {
      Emit-Err (Classify-Certificate $_) ([string]$_.Exception.Message) @{ store_location = $storeLocation; store_name = $storeName; thumbprint = [string]$cert.Thumbprint; step = 'add' }
      return
    }
    Emit-OK (ConvertTo-CertificateJson $cert $storeLocation $storeName)
  } finally { $store.Close() }
}
`, psQuote(location), psQuote(store), psQuote(friendlyName), certificateKeyFlags(location, false))
}

// buildCertificateCreatePFX streams the PFX password as the first stdin
// line (empty when unprotected) followed by the base64 PFX bundle. The
// password is validated plan-side to contain no line breaks, so the split
// is unambiguous.
//
// Only the leaf — the first certificate carrying a private key — is
// added to the store and tracked (#554). Additional keyed certificates
// in the bundle are NOT added: previously every keyed certificate was
// stored but only the first was tracked in state, leaving the rest as
// untracked orphans (invisible to plan, never removed at destroy,
// exportable). Their thumbprints are reported back in
// additional_keyed_thumbprints so the provider layer can warn, and
// their persisted private keys (Import runs with PersistKeySet) are
// removed after the leaf Add, guarded by key-container identity so a
// container shared with a stored certificate is never deleted (a
// genuinely distinct true-KSP duplicate container carrying the same
// key is removed only when neither physical name is a legacy keyset
// file — proven via Test-CertificateIdentityProvenNonLegacy; a
// CSP-class or not-proven-non-legacy identity on either side
// protects, F01 + attempt-3 residual);
// a removal failure is reported in the payload instead of failing the create, which would
// strand the already-tracked leaf. Because exactly one certificate
// is added, a failed Add leaves no partial bundle behind. Chain
// intermediates without keys are likewise not added. A bundle with no
// keyed certificate at all is rejected (certificate_no_private_key,
// #562): importing it would leave a keyless PFX-sourced resource that
// the provider's key-loss plan check then replaces on every plan;
// public-only material belongs in certificate_pem.
//
// Failure cleanup (#651, #686): because the whole bundle is imported
// with PersistKeySet up front, a create that fails after Import
// (already_exists, store open, no keyed certificate, Add) would
// otherwise leave the persisted keys of the leaf and extras orphaned
// invisibly on the host. Every failure path therefore captures a
// pending error and falls through to one guarded cleanup phase that
// removes those keys — never a key whose public key backs a keyed
// certificate in ANY enumerable store (both locations, all store
// names; #612 widened cross-store by #686) — before the pending
// error is emitted, so a failed create leaves the host as found.
// A keyless stored certificate never protects a candidate, so the
// already_exists keyless-leaf path deterministically removes its
// just-imported container instead of leaving it orphaned. Cleanup
// uses the structured Remove-CertificatePrivateKey outcome: an
// 'unsupported:<type>' result (DSA/Ed25519-class keys with no
// deletion API) is recorded like a failure rather than mistaken for
// success. Cleanup failures are surfaced without masking the
// original outcome: in the error context on failure, and in
// cleanup_failed_thumbprints / cleanup_unsupported_keys payload
// fields on success.
func buildCertificateCreatePFX(location, store, friendlyName string, exportable bool) string {
	// psCertificateKeyAbsent rides along because
	// Remove-CertificatePrivateKey proof-gates RSA 'deleted' outcomes
	// through Confirm-CertificateKeyAbsent, with the managed
	// enumeration proof (defined in the header, lab run 2612272307
	// round 2, F05) as the legacy-CSP fallback when the PInvoke proof
	// is unavailable in the persistent session; without the PInvoke
	// helper the gate still fails closed for every key the managed
	// proof cannot scope.
	return psCertificateHeader + psCertificateKeyAbsent + fmt.Sprintf(`
$storeLocation = %s
$storeName = %s
$friendlyName = %s
& {
  $raw = [Console]::In.ReadToEnd()
  $nl = $raw.IndexOf("`+"`n"+`")
  if ($nl -lt 0) { $pfxPassword = ''; $b64 = $raw } else { $pfxPassword = $raw.Substring(0, $nl).TrimEnd("`+"`r"+`"); $b64 = $raw.Substring($nl + 1) }
  try { $pfxBytes = [Convert]::FromBase64String($b64.Trim()) } catch {
    Emit-Err 'corrupt_certificate' ('The PFX payload could not be decoded: ' + [string]$_.Exception.Message) @{ store_location = $storeLocation; store_name = $storeName; step = 'decode' }
    return
  }
  $flags = %s
  $coll = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
  # Pending-error capture (#651): the Import below runs with
  # PersistKeySet semantics, so every keyed certificate in the bundle
  # has its private key persisted on the host before we know whether
  # the leaf can be stored. The steps below therefore capture a
  # pending error instead of emitting one immediately; a single
  # cleanup phase after them removes the persisted-but-unstored keys
  # (guarded by container identity, #612/#686 semantics) and only then emits the
  # pending error, so a failed create leaves the host as found.
  # Cleanup failures never mask the pending error: they ride along
  # in its context (see the cleanup phase below).
  $pendingKind = $null
  $pendingMessage = $null
  $pendingContext = $null
  try {
    if ([string]::IsNullOrEmpty($pfxPassword)) { $coll.Import($pfxBytes, '', $flags) } else { $coll.Import($pfxBytes, $pfxPassword, $flags) }
  } catch {
    $pendingKind = Classify-Certificate $_
    $pendingMessage = [string]$_.Exception.Message
    $pendingContext = @{ store_location = $storeLocation; store_name = $storeName; step = 'import' }
  }
  # Enumerate the keyed candidates even after a failed Import: a
  # partial import may already have persisted some keys. Enumeration
  # is per certificate (#651 review): a certificate whose
  # HasPrivateKey read throws is excluded from $keyed and never
  # deleted, but it is not silently dropped either — its thumbprint
  # (when obtainable) is recorded and later surfaced as a skipped
  # candidate, and the failure count suppresses the no-keyed
  # rejection below. When even the thumbprint read throws, the
  # failure counts only: there is no thumbprint to surface.
  $keyed = @()
  $enumFailedThumbprints = @()
  $enumFailedCount = 0
  $enumError = $null
  foreach ($cert in $coll) {
    try {
      if ($cert.HasPrivateKey) { $keyed += $cert }
    } catch {
      $enumFailedCount += 1
      if ($null -eq $enumError) { $enumError = $_ }
      $enumThumb = $null
      try { $enumThumb = [string]$cert.Thumbprint } catch { $enumThumb = $null }
      if ($null -ne $enumThumb -and $enumThumb -ne '') { $enumFailedThumbprints += $enumThumb }
    }
  }
  if ($null -eq $pendingKind -and $coll.Count -eq 0) {
    $pendingKind = 'corrupt_certificate'
    $pendingMessage = 'The PFX bundle contained no certificates.'
    $pendingContext = @{ store_location = $storeLocation; store_name = $storeName; step = 'import' }
  }
  $store = $null
  $storeOpen = $false
  $leaf = $null
  # The store is opened only after a successful Import and only when
  # no pending error is captured, so a bad bundle (e.g. a wrong PFX
  # password) never creates an empty custom store as a side effect.
  if ($null -eq $pendingKind) {
    try {
      $store = New-Object Security.Cryptography.X509Certificates.X509Store($storeName, $storeLocation)
      $store.Open('ReadWrite')
      $storeOpen = $true
    } catch {
      $pendingKind = Classify-Certificate $_
      $pendingMessage = [string]$_.Exception.Message
      $pendingContext = @{ store_location = $storeLocation; store_name = $storeName; step = 'open' }
    }
  }
  if ($storeOpen) {
    if ($keyed.Count -eq 0 -and $enumFailedCount -eq 0) {
      $pendingKind = 'certificate_no_private_key'
      $pendingMessage = 'The PFX bundle contains no certificate with a private key: a PFX-backed certificate must carry its private key. Use certificate_pem for keyless (public-only) material.'
      $pendingContext = @{ store_location = $storeLocation; store_name = $storeName; step = 'import' }
    } elseif ($keyed.Count -eq 0) {
      # Every keyed read threw during enumeration (#651 review): the
      # bundle may well carry a key, so the classified enumeration
      # failure replaces the no-keyed rejection. The failing
      # certificates surface as skipped candidates in cleanup.
      $pendingKind = Classify-Certificate $enumError
      $enumMessage = ''
      try { $enumMessage = [string]$enumError.Exception.Message } catch { $enumMessage = '' }
      if ($enumMessage -eq '') { $enumMessage = [string]$enumError }
      $pendingMessage = $enumMessage
      $pendingContext = @{ store_location = $storeLocation; store_name = $storeName; step = 'import' }
    } else {
    # Only the leaf is tracked, so only the leaf is added (#554):
    # additional keyed certificates are reported, never stored.
    $leaf = $keyed[0]
    try {
    $existing = @($store.Certificates | Where-Object { $_.Thumbprint -eq $leaf.Thumbprint })
    if ($existing.Count -gt 0) {
      $pendingKind = 'already_exists'
      $pendingMessage = ('Certificate ' + [string]$leaf.Thumbprint + ' is already present in ' + $storeLocation + '\' + $storeName + '. Import it with terraform import <name> "' + $storeLocation + '/' + $storeName + '/' + [string]$leaf.Thumbprint + '".')
      $pendingContext = @{ store_location = $storeLocation; store_name = $storeName; thumbprint = [string]$leaf.Thumbprint }
    } else {
      if ($friendlyName -ne '') { $leaf.FriendlyName = $friendlyName }
      try {
        $store.Add($leaf)
      } catch {
        $pendingKind = Classify-Certificate $_
        $pendingMessage = [string]$_.Exception.Message
        $pendingContext = @{ store_location = $storeLocation; store_name = $storeName; step = 'add' }
      }
    }
    } catch {
      # The already-exists enumeration or the friendly-name setter
      # threw (#651 review): capture a pending error instead of
      # escaping past the cleanup phase and the store Close below.
      # An already-captured pending error (already_exists above)
      # keeps precedence.
      if ($null -eq $pendingKind) {
        $pendingKind = Classify-Certificate $_
        $pendingMessage = [string]$_.Exception.Message
        $pendingContext = @{ store_location = $storeLocation; store_name = $storeName; step = 'add' }
      }
    }
    }
  }
  # Single cleanup phase (#651, #686). On failure every keyed
  # certificate in the bundle is a candidate (the Import persisted its
  # key but no certificate was stored); on success only the extras are
  # candidates, as before (#554) — the leaf stays tracked. Removal is
  # guarded by key-container identity against every enumerable store
  # (both locations, all store names): a container backing any KEYED
  # certificate currently stored anywhere is never deleted (the
  # just-added leaf on success, a pre-existing certificate on the
  # already_exists path, or a same-container certificate stored in
  # another store), while a genuinely distinct true-KSP duplicate
  # container carrying the same key as a stored certificate is deleted
  # only when neither side is a legacy keyset file (proven non-legacy;
  # #686 semantics, preserved where provably safe). When either side's
  # identity is unknown, CSP-class or not proven non-legacy the guard
  # fails closed on the public key (the fresh-CSP deletion route is
  # modulus-global, F01 + attempt-3 residual). A keyless stored
  # certificate never protects a candidate, so the already_exists
  # keyless-leaf path deterministically removes the just-imported
  # container instead of leaving it orphaned and exportable. When no
  # guard snapshot is available nothing is deleted and the candidates
  # are reported as skipped instead. Cleanup never throws out of this
  # phase: failures are collected and surfaced alongside the outcome
  # below, so neither the pending error nor a successful create is
  # masked by a cleanup problem. The removal helper's structured
  # outcome is honoured: 'unsupported:<type>' is recorded in
  # $cleanupFailed (and $cleanupUnsupported with its key type) exactly
  # like a throw, never mistaken for success; candidates sharing one
  # container identity are deleted once ($deletedIdentities, with the
  # public-key dedupe kept for unknown identities) so a same-container
  # duplicate does not produce a false cleanup failure, while distinct
  # duplicate containers are each removed. Partial-import
  # limitation (#686 minor, deferred): keys persisted by an Import that
  # throws before the collection materialises cannot be enumerated
  # through the managed API on PS 5.1/.NET Framework (no PKCS#12
  # splitting API), so candidates remain whatever $coll contains.
  if ($null -ne $pendingKind) {
    $candidates = @($keyed)
  } else {
    $candidates = @($keyed | Select-Object -Skip 1)
  }
  $cleanupFailed = @()
  $cleanupFailedReasons = @()
  $cleanupUnsupported = @()
  $deletedPubKeys = @()
  $deletedIdentities = @()
  # Certificates whose keyed read threw during enumeration (#651
  # review) start out as skipped candidates: not in $keyed, never
  # deleted, and surfaced below (pending-error context on failure,
  # cleanup_failed_thumbprints payload on success) alongside any
  # candidates skipped because the guard snapshot is unavailable.
  $cleanupSkipped = @($enumFailedThumbprints)
  if ($candidates.Count -gt 0) {
    # Cross-store guard snapshot (#686): read-only enumeration of every
    # enumerable store in both locations. This block is skipped
    # entirely when there are no candidates, so a plain bad-password
    # bundle still opens no store at all. Any enumeration failure
    # leaves the guard unavailable (fail closed: skip + report).
    $storedKeyedPubKeys = @()
    $storedIdentities = @()
    $storedUnknownIdentityPubKeys = @()
    $guardAvailable = $false
    $candidatePubKeys = @()
    foreach ($candidate in $candidates) {
      try { $candidatePubKeys += [string]$candidate.GetPublicKeyString() } catch { }
    }
    try {
      $guardSnap = Get-CertificateAllStoreKeyedSnapshot $storeLocation $storeName $candidatePubKeys
      $storedKeyedPubKeys = @($guardSnap.PublicKeys)
      $storedIdentities = @($guardSnap.Identities)
      $storedUnknownIdentityPubKeys = @($guardSnap.UnknownIdentityPublicKeys)
      $guardAvailable = $true
    } catch { $guardAvailable = $false }
    foreach ($candidate in $candidates) {
      try {
        if (-not $guardAvailable) {
          $cleanupSkipped += [string]$candidate.Thumbprint
          continue
        }
        $candidatePubKey = $null
        try { $candidatePubKey = $candidate.GetPublicKeyString() } catch {
          $cleanupFailed += [string]$candidate.Thumbprint
          continue
        }
        # Identity guard (#686 rework): a candidate whose container
        # identity is known and absent from the snapshot is a distinct
        # duplicate and is deleted even when a stored keyed certificate
        # carries the same public key — unless a same-key stored
        # certificate's identity is unknown, in which case the unknown
        # container might be the candidate's own and the guard fails
        # closed. A known identity present in the snapshot is the
        # stored certificate's own container: protected. An unknown
        # candidate identity falls back to the public-key guard.
        # CSP-protects mirror (F01, destroy-side rule): the deletion
        # helper's fresh-CSP route is modulus-global, so a CSP-class
        # identity on EITHER side protects — the candidate branch below
        # (any non-true-KSP candidate identity: csp|, a CSP-labelled
        # cng| view, or a malformed identity) and the snapshot, which
        # places same-key CSP-class stored identities on the unknown
        # list above. Equal scope+name under different provider labels
        # is the same physical container and likewise protects. Either
        # side not proven non-legacy (physical name is a legacy keyset
        # file, or existence there cannot be determined) likewise
        # protects, symmetrically: a legacy file can present under a
        # non-CSP KSP label with a distinct name (attempt-3 residual).
        # Only a genuinely distinct true-KSP duplicate container that is
        # proven non-legacy on both sides keeps the deletable path; a
        # protected CSP/legacy duplicate is left orphaned but recorded
        # as skipped, never silently deleted from under a stored
        # certificate.
        # Protected candidates are recorded as skipped, never silently
        # continued, so protected material rides the skipped surfacing
        # (cleanup_skipped_thumbprints on failure, merged into
        # cleanup_failed_thumbprints on success).
        $candidateIdentity = ''
        try { $candidateIdentity = [string](Get-CertificateKeyContainerIdentity $candidate $storeLocation) } catch { $candidateIdentity = '' }
        $guardProtected = $false
        if ($candidateIdentity -ne '') {
          if ($storedIdentities -contains $candidateIdentity) { $guardProtected = $true }
          elseif ($storedUnknownIdentityPubKeys -contains $candidatePubKey) { $guardProtected = $true }
        } elseif ($storedKeyedPubKeys -contains $candidatePubKey) { $guardProtected = $true }
        # CSP-protects branch (F01): a same-key candidate whose identity
        # is not a true-KSP identity (csp|, CSP-labelled cng|, malformed)
        # is protected regardless of distinctness — its deletion route
        # is modulus-global. The stored-side mirror rides the snapshot
        # unknown list (same-key CSP-class stored identities, above).
        if (-not $guardProtected -and ($storedKeyedPubKeys -contains $candidatePubKey) -and ($candidateIdentity -ne '') -and (-not (Test-CertificateIdentityIsTrueKsp $candidateIdentity))) { $guardProtected = $true }
        # Legacy-keyset branch (attempt-3 residual): a same-key candidate
        # whose physical name is not proven non-legacy is protected
        # regardless of a true-KSP label or distinct name — its deletion
        # route is modulus-global over the legacy keyset. The stored-side
        # mirror rides the snapshot unknown list (same-key stored
        # identities not proven non-legacy, above).
        if (-not $guardProtected -and ($storedKeyedPubKeys -contains $candidatePubKey) -and ($candidateIdentity -ne '') -and (-not (Test-CertificateIdentityProvenNonLegacy $candidateIdentity))) { $guardProtected = $true }
        # Physical-container branch (F01): equal scope+name under
        # different provider labels is the same physical container as a
        # stored identity, whatever the label strings say.
        if (-not $guardProtected -and ($storedKeyedPubKeys -contains $candidatePubKey) -and ($candidateIdentity -ne '')) {
          $candidatePhysicalKey = ''
          try { $candidatePhysicalKey = [string](Get-CertificateIdentityPhysicalKey $candidateIdentity) } catch { $candidatePhysicalKey = '' }
          if ($candidatePhysicalKey -ne '') {
            foreach ($storedIdentity in $storedIdentities) {
              if ($candidatePhysicalKey -eq ([string](Get-CertificateIdentityPhysicalKey ([string]$storedIdentity)))) { $guardProtected = $true; break }
            }
          }
        }
        if ($guardProtected) { $cleanupSkipped += [string]$candidate.Thumbprint; continue }
        if ($candidateIdentity -ne '' -and ($deletedIdentities -contains $candidateIdentity)) { continue }
        if ($candidateIdentity -eq '' -and ($deletedPubKeys -contains $candidatePubKey)) { continue }
        $removeOutcome = $null
        try { $removeOutcome = Remove-CertificatePrivateKey $candidate $storeLocation } catch {
          $cleanupFailed += [string]$candidate.Thumbprint
          # Surface the helper's reason instead of discarding it
          # (lab run 2612280734, F07): the thumbprint entries stay
          # bare (Go normalises them as thumbprints), so the reason
          # rides its own additive field/context key below.
          $removeReason = ''
          try { $removeReason = ([string]$_.Exception.Message -replace '[\r\n]+', ' ') } catch { $removeReason = '' }
          if ($removeReason -ne '') { $cleanupFailedReasons += ([string]$candidate.Thumbprint + ': ' + $removeReason) }
        }
        if ($null -ne $removeOutcome -and ([string]$removeOutcome).StartsWith('unsupported:')) {
          $cleanupFailed += [string]$candidate.Thumbprint
          $cleanupUnsupported += ([string]$candidate.Thumbprint + '=' + ([string]$removeOutcome).Substring('unsupported:'.Length))
        } elseif ($removeOutcome -eq 'deleted') {
          $deletedPubKeys += $candidatePubKey
          if ($candidateIdentity -ne '') { $deletedIdentities += $candidateIdentity }
        } elseif ($null -ne $removeOutcome) {
          $cleanupFailed += [string]$candidate.Thumbprint
          $cleanupFailedReasons += ([string]$candidate.Thumbprint + ': unexpected removal outcome ' + [string]$removeOutcome)
        }
      } catch {
        try { $cleanupFailed += [string]$candidate.Thumbprint } catch { }
      }
    }
  }
  $cleanupFailed = @($cleanupFailed | Select-Object -Unique)
  $cleanupFailedReasons = @($cleanupFailedReasons | Select-Object -Unique)
  $cleanupSkipped = @($cleanupSkipped | Select-Object -Unique)
  $cleanupUnsupported = @($cleanupUnsupported | Select-Object -Unique)
  if ($storeOpen) { try { $store.Close() } catch { } }
  if ($null -ne $pendingKind) {
    if ($cleanupFailed.Count -gt 0) { $pendingContext['cleanup_failed_thumbprints'] = ($cleanupFailed -join ',') }
    if ($cleanupFailedReasons.Count -gt 0) { $pendingContext['cleanup_failed_reasons'] = ($cleanupFailedReasons -join ' | ') }
    if ($cleanupUnsupported.Count -gt 0) { $pendingContext['cleanup_unsupported_keys'] = ($cleanupUnsupported -join ',') }
    if ($cleanupSkipped.Count -gt 0) { $pendingContext['cleanup_skipped_thumbprints'] = ($cleanupSkipped -join ',') }
    Emit-Err $pendingKind $pendingMessage $pendingContext
  } else {
    $out = ConvertTo-CertificateJson $leaf $storeLocation $storeName
    if ($keyed.Count -gt 1) {
      $out['additional_keyed_thumbprints'] = @($keyed | Select-Object -Skip 1 | ForEach-Object { [string]$_.Thumbprint })
    }
    # Success-path surfacing (#651): the leaf is already stored and
    # tracked, so a failed or skipped extra-key removal must not fail
    # the create — it would strand the leaf. Report the thumbprints
    # in the payload instead so the provider layer can warn and the
    # operator can clean the leftover key material manually. Skipped
    # thumbprints ride the same field: both outcomes mean the key
    # may still be on the host.
    if (($cleanupFailed.Count + $cleanupSkipped.Count) -gt 0) {
      $out['cleanup_failed_thumbprints'] = @($cleanupFailed + $cleanupSkipped)
    }
    # Unsupported-key-type surfacing (#686): THUMBPRINT=keytype entries
    # for the subset of $cleanupFailed whose removal was skipped as
    # unsupported, so the provider warning can name thumbprint and key
    # type instead of a bare thumbprint list.
    if ($cleanupUnsupported.Count -gt 0) {
      $out['cleanup_unsupported_keys'] = @($cleanupUnsupported)
    }
    # Removal-failure reasons (#686, lab run 2612280734 F07):
    # "THUMBPRINT: reason" entries so the provider warning can name
    # why each recorded cleanup failed instead of a bare thumbprint.
    # Additive payload field only; the thumbprint entries above stay
    # bare because Go normalises them as thumbprints.
    if ($cleanupFailedReasons.Count -gt 0) {
      $out['cleanup_failed_reasons'] = @($cleanupFailedReasons)
    }
    Emit-OK $out
  }
}
`, psQuote(location), psQuote(store), psQuote(friendlyName), certificateKeyFlags(location, exportable))
}

// buildCertificateReadScript renders the exact-thumbprint read. A missing
// certificate emits not_found; the handler maps it to a state drop.
func buildCertificateReadScript(location, store, thumbprint string) string {
	return psCertificateHeader + fmt.Sprintf(`
$storeLocation = %s
$storeName = %s
$thumbprint = %s
& {
  $store = New-Object Security.Cryptography.X509Certificates.X509Store($storeName, $storeLocation)
  try { $store.Open('ReadOnly') } catch {
    Emit-Err (Classify-Certificate $_) ([string]$_.Exception.Message) @{ store_location = $storeLocation; store_name = $storeName; thumbprint = $thumbprint; step = 'open' }
    return
  }
  try {
    $cert = @($store.Certificates | Where-Object { $_.Thumbprint -eq $thumbprint } | Select-Object -First 1)
    if ($cert.Count -eq 0) {
      Emit-Err 'not_found' ('No certificate ' + $thumbprint + ' in ' + $storeLocation + '\' + $storeName + '.') @{ store_location = $storeLocation; store_name = $storeName; thumbprint = $thumbprint }
      return
    }
    Emit-OK (ConvertTo-CertificateJson $cert[0] $storeLocation $storeName)
  } finally { $store.Close() }
}
`, psQuote(location), psQuote(store), psQuote(thumbprint))
}

// buildCertificateLookupScript renders the subject lookup. Exact -eq match
// (case-insensitive, never wildcard); zero matches emit not_found and the
// whole match set is returned so the data source can pick most_recent.
// Serialisation passes -SkipExportProbe: the data source ignores
// exportability, so the per-certificate export probe is skipped (#562).
func buildCertificateLookupScript(location, store, subject string) string {
	return psCertificateHeader + fmt.Sprintf(`
$storeLocation = %s
$storeName = %s
$subject = %s
& {
  $store = New-Object Security.Cryptography.X509Certificates.X509Store($storeName, $storeLocation)
  try { $store.Open('ReadOnly') } catch {
    Emit-Err (Classify-Certificate $_) ([string]$_.Exception.Message) @{ store_location = $storeLocation; store_name = $storeName; subject = $subject; step = 'open' }
    return
  }
  try {
    $matches = @($store.Certificates | Where-Object { $_.Subject -eq $subject })
  } finally { $store.Close() }
  if ($matches.Count -eq 0) {
    Emit-Err 'not_found' ('No certificate with subject ' + $subject + ' in ' + $storeLocation + '\' + $storeName + '.') @{ store_location = $storeLocation; store_name = $storeName; subject = $subject }
    return
  }
  $out = @()
  foreach ($m in $matches) { $out += (ConvertTo-CertificateJson $m $storeLocation $storeName -SkipExportProbe) }
  Emit-OK $out
}
`, psQuote(location), psQuote(store), psQuote(subject))
}

// buildCertificateSetFriendlyScript renders the in-place friendly-name
// update plus read-back. An empty name clears the display name.
func buildCertificateSetFriendlyScript(location, store, thumbprint, friendlyName string) string {
	return psCertificateHeader + fmt.Sprintf(`
$storeLocation = %s
$storeName = %s
$thumbprint = %s
$friendlyName = %s
& {
  $store = New-Object Security.Cryptography.X509Certificates.X509Store($storeName, $storeLocation)
  try { $store.Open('ReadWrite') } catch {
    Emit-Err (Classify-Certificate $_) ([string]$_.Exception.Message) @{ store_location = $storeLocation; store_name = $storeName; thumbprint = $thumbprint; step = 'open' }
    return
  }
  try {
    $cert = @($store.Certificates | Where-Object { $_.Thumbprint -eq $thumbprint } | Select-Object -First 1)
    if ($cert.Count -eq 0) {
      Emit-Err 'not_found' ('No certificate ' + $thumbprint + ' in ' + $storeLocation + '\' + $storeName + '.') @{ store_location = $storeLocation; store_name = $storeName; thumbprint = $thumbprint }
      return
    }
    try { $cert[0].FriendlyName = $friendlyName } catch {
      Emit-Err (Classify-Certificate $_) ([string]$_.Exception.Message) @{ store_location = $storeLocation; store_name = $storeName; thumbprint = $thumbprint; step = 'rename' }
      return
    }
    Emit-OK (ConvertTo-CertificateJson $cert[0] $storeLocation $storeName)
  } finally { $store.Close() }
}
`, psQuote(location), psQuote(store), psQuote(thumbprint), psQuote(friendlyName))
}

// buildCertificateRemoveScript renders the guarded delete. A missing
// certificate emits Emit-OK null (idempotent delete). The private key is
// deleted before the store entry is removed, so a key-deletion failure
// leaves the certificate behind instead of orphaning the key. RSA
// 'deleted' outcomes are already proof-gated inside
// Remove-CertificatePrivateKey (lab run 2612272307, F01: a legacy-CSP
// container the typed accessor's Delete() never touched must surface
// as a throw, not a silent success). When the key deletion throws,
// Confirm-CertificateKeyAbsent proves whether the
// key is really gone (deleted out-of-band, F15): a proven absence warns
// and continues with the store removal, any doubt keeps the loud
// key_delete_failed error with the machine-readable proof reason in the
// delete_key context (F14 guard). An unsupported key type (#686) still
// removes the store entry (destroy stays usable for DSA/Ed25519-class
// keys) but the outcome rides the Emit-OK payload as
// unsupported_key="<thumbprint>=<key type>": the envelope prelude
// silences Write-Warning ($WarningPreference='SilentlyContinue') and
// the envelope parser ignores PS warnings, so a warning alone would be
// discarded host-side and the leftover key would look like a clean
// deletion. The Go Delete maps the payload field onto
// CertificateDeleteResult.UnsupportedKeyType and the provider warns.
//
// Shared-key guard (#612): before any key deletion, other keyed
// certificates sharing the target's persisted key container are scanned
// across every enumerable store in both locations
// (Get-CertificateSharedKeySurvivors, #686 identity semantics). A found
// survivor skips key deletion entirely — the store entry is still
// removed and the survivors ride the Emit-OK payload as
// shared_key="<thumbprint>=THUMB|Location|Store,..." for the same
// warning channel (a same-key certificate with a known distinct
// true-KSP container — distinct physical scope+name, and neither
// physical name a legacy keyset file — does not block deletion;
// CSP-class or not-proven-non-legacy identities on either side,
// unknown identities and equal physical containers under different
// provider labels always protect — see
// Get-CertificateSharedKeySurvivors). A scan failure fails closed with
// step=shared_key_scan before anything is deleted, so a destroy can
// never guess that a possibly-shared key is unshared.
func buildCertificateRemoveScript(location, store, thumbprint string, deleteKey bool) string {
	deleteToken := "$false"
	if deleteKey {
		deleteToken = "$true"
	}
	return psCertificateHeader + psCertificateKeyAbsent + fmt.Sprintf(`
$storeLocation = %s
$storeName = %s
$thumbprint = %s
$deleteKey = %s
& {
  $store = New-Object Security.Cryptography.X509Certificates.X509Store($storeName, $storeLocation)
  try { $store.Open('ReadWrite') } catch {
    Emit-Err (Classify-Certificate $_) ([string]$_.Exception.Message) @{ store_location = $storeLocation; store_name = $storeName; thumbprint = $thumbprint; step = 'open' }
    return
  }
  try {
    $cert = @($store.Certificates | Where-Object { $_.Thumbprint -eq $thumbprint } | Select-Object -First 1)
    if ($cert.Count -eq 0) {
      Emit-OK $null
      return
    }
    $unsupportedKey = $null
    $sharedKey = $null
    $skipKeyDelete = $false
    if ($deleteKey -and $cert[0].HasPrivateKey) {
      # Shared-key guard (#612): another keyed certificate sharing this
      # persisted key container must keep its key — skip deletion, still
      # remove the store entry below, and surface the survivors in the
      # Emit-OK payload (warnings alone are silenced/discarded).
      $survivors = $null
      try { $survivors = @(Get-CertificateSharedKeySurvivors $cert[0] $thumbprint $storeLocation $storeName) } catch {
        Emit-Err (Classify-Certificate $_) ([string]$_.Exception.Message) @{ store_location = $storeLocation; store_name = $storeName; thumbprint = $thumbprint; step = 'shared_key_scan' }
        return
      }
      if ($survivors.Count -gt 0) {
        $skipKeyDelete = $true
        $sharedKey = ($thumbprint + '=' + ($survivors -join ','))
        Write-Warning ('The private key for certificate ' + $thumbprint + ' is still used by certificate(s) ' + ($survivors -join ', ') + '; delete_private_key was skipped for the shared key so the surviving certificate(s) keep their private key. The key container is kept and must be removed manually once no certificate uses it.')
      }
    }
    if ($deleteKey -and $cert[0].HasPrivateKey -and -not $skipKeyDelete) {
      $keyOutcome = $null
      try { $keyOutcome = Remove-CertificatePrivateKey $cert[0] $storeLocation } catch {
        $keyErr = $_
        $absent = $null
        $confirmEx = ''
        try { $absent = Confirm-CertificateKeyAbsent $cert[0] $storeLocation } catch {
          $confirmExType = 'unknown'
          try { $confirmExType = [string]$_.Exception.GetType().FullName } catch { }
          $confirmEx = ('step=confirm-exception;ex=' + $confirmExType + ':' + ([string]$_.Exception.Message -replace '[\r\n;]+', ' '))
        }
        if (($null -ne $absent) -and ($absent.Absent -eq $true)) {
          Write-Warning ('The private key for certificate ' + $thumbprint + ' is already absent from every key store (proof: ' + [string]$absent.Reason + '). Continuing with certificate removal.')
        } else {
          $proof = 'step=confirm-failed;hresult=0xFFFFFFFF;capiSeen=0;capiSkipped=0;cngSeen=0;cngSkipped=0;nonRsaSkipped=0;skippedPlatform=False;match='
          if (($null -ne $absent) -and ($null -ne $absent.Reason)) { $proof = [string]$absent.Reason }
          if ($confirmEx -ne '') { $proof = ($proof + ';confirmEx=' + $confirmEx) }
          Emit-Err (Classify-Certificate $keyErr) ([string]$keyErr.Exception.Message) @{ store_location = $storeLocation; store_name = $storeName; thumbprint = $thumbprint; step = 'delete_key'; key_absent_reason = $proof }
          return
        }
      }
      # Structured outcome (#686): an unsupported key type never throws
      # (the store entry is still removed) but rides the Emit-OK
      # payload below as "<thumbprint>=<key type>" so the provider can
      # warn — a Write-Warning alone is silenced by the envelope
      # prelude and discarded by the envelope parser.
      if ($null -ne $keyOutcome -and ([string]$keyOutcome).StartsWith('unsupported:')) {
        $unsupportedKey = ($thumbprint + '=' + ([string]$keyOutcome).Substring('unsupported:'.Length))
        Write-Warning ('The private key for certificate ' + $thumbprint + ' has unsupported key type ' + ([string]$keyOutcome).Substring('unsupported:'.Length) + ' and could not be removed from the host key store; it may remain on the host after certificate removal.')
      }
    }
    try { $store.Remove($cert[0]) } catch {
      $kind = Classify-Certificate $_
      if ($kind -eq 'not_found') {
        Emit-OK $null
        return
      }
      Emit-Err $kind ([string]$_.Exception.Message) @{ store_location = $storeLocation; store_name = $storeName; thumbprint = $thumbprint; step = 'remove' }
      return
    }
    $deleteOut = [ordered]@{ removed = $true }
    if ($null -ne $unsupportedKey) { $deleteOut['unsupported_key'] = $unsupportedKey }
    if ($null -ne $sharedKey) { $deleteOut['shared_key'] = $sharedKey }
    Emit-OK $deleteOut
  } finally { $store.Close() }
}
`, psQuote(location), psQuote(store), psQuote(thumbprint), deleteToken)
}

// ---------------------------------------------------------------------------
// Envelope plumbing
// ---------------------------------------------------------------------------

// certificateJSON mirrors the JSON object emitted by
// ConvertTo-CertificateJson.
type certificateJSON struct {
	StoreLocation string   `json:"store_location"`
	StoreName     string   `json:"store_name"`
	Thumbprint    string   `json:"thumbprint"`
	ThumbprintSHA string   `json:"thumbprint_sha256"`
	Subject       string   `json:"subject"`
	Issuer        string   `json:"issuer"`
	SerialNumber  string   `json:"serial_number"`
	NotBefore     string   `json:"not_before"`
	NotAfter      string   `json:"not_after"`
	DNSNames      []string `json:"dns_names"`
	HasPrivateKey bool     `json:"has_private_key"`
	Exportable    *bool    `json:"exportable"`
	FriendlyName  string   `json:"friendly_name"`
	RawBase64     string   `json:"raw_base64"`
	// AdditionalKeyedThumbprints is present only on the PFX create
	// payload (#554): thumbprints of keyed certificates beyond the
	// imported leaf, which were deliberately not added to the store.
	AdditionalKeyedThumbprints flexibleStringList `json:"additional_keyed_thumbprints"`

	// CleanupFailedThumbprints is present only on the PFX create
	// payload (#651) when an extra certificate's persisted private
	// key could not be removed (or removal was skipped because the
	// identity guard snapshot was unavailable, or because a stored
	// keyed certificate shares the candidate's key container — or its
	// public key when either identity is unknown).
	CleanupFailedThumbprints flexibleStringList `json:"cleanup_failed_thumbprints"`

	// CleanupFailedReasons is present only on the PFX create
	// payload (#686) when a removal threw: "THUMBPRINT: reason"
	// entries carrying the deletion helper's failure reason. Unlike
	// CleanupFailedThumbprints these are copied verbatim; only the
	// thumbprint entries are normalised (appending reason text to
	// them would corrupt the normalisation and the warning list).
	CleanupFailedReasons flexibleStringList `json:"cleanup_failed_reasons"`

	// CleanupUnsupportedKeys is present only on the PFX create
	// payload (#686) when cleanup failed because a key type has no
	// deletion API: "THUMBPRINT=keytype" entries (a subset of
	// CleanupFailedThumbprints) so the provider warning can name the
	// thumbprint and the unsupported key type.
	CleanupUnsupportedKeys flexibleStringList `json:"cleanup_unsupported_keys"`
}

// flexibleStringList unmarshals a JSON string array, a bare JSON
// string, or null. PowerShell's ConvertTo-Json can collapse a
// one-element array to a bare string on some hosts; the PFX create
// payload carries additional_keyed_thumbprints (#554) and
// cleanup_failed_thumbprints (#651) and must never fail to parse
// after the leaf was already added host-side (that would strand an
// untracked certificate blocking retries).
type flexibleStringList []string

func (f *flexibleStringList) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*f = nil
		return nil
	}
	var arr []string
	if err := json.Unmarshal(data, &arr); err == nil {
		*f = arr
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err != nil {
		return err
	}
	if single == "" {
		*f = nil
		return nil
	}
	*f = []string{single}
	return nil
}

// parseCertificateInfo projects a certificateJSON payload onto a
// CertificateInfo, normalising the thumbprint, timestamps and PEM.
func parseCertificateInfo(raw json.RawMessage, host string) (*CertificateInfo, error) {
	var j certificateJSON
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, NewCertificateError(CertificateErrorUnknown,
			"failed to parse certificate state JSON", err,
			map[string]string{"host": host, "raw": truncate(string(raw), 512)})
	}
	info := &CertificateInfo{
		StoreLocation:    j.StoreLocation,
		StoreName:        j.StoreName,
		Thumbprint:       normalizeCertificateThumbprint(j.Thumbprint),
		ThumbprintSHA256: strings.ToUpper(strings.TrimSpace(j.ThumbprintSHA)),
		Subject:          j.Subject,
		Issuer:           j.Issuer,
		SerialNumber:     j.SerialNumber,
		NotBefore:        normalizeCertificateTime(j.NotBefore),
		NotAfter:         normalizeCertificateTime(j.NotAfter),
		DNSNames:         j.DNSNames,
		HasPrivateKey:    j.HasPrivateKey,
		Exportable:       j.Exportable,
		FriendlyName:     j.FriendlyName,
	}
	if info.DNSNames == nil {
		info.DNSNames = []string{}
	}
	for i, thumb := range j.AdditionalKeyedThumbprints {
		j.AdditionalKeyedThumbprints[i] = normalizeCertificateThumbprint(thumb)
	}
	info.AdditionalKeyedThumbprints = []string(j.AdditionalKeyedThumbprints)
	for i, thumb := range j.CleanupFailedThumbprints {
		j.CleanupFailedThumbprints[i] = normalizeCertificateThumbprint(thumb)
	}
	info.CleanupFailedThumbprints = []string(j.CleanupFailedThumbprints)
	// CleanupUnsupportedKeys entries are "THUMBPRINT=keytype" (#686):
	// normalise only the thumbprint side so the provider warning names
	// a canonical thumbprint and the host-reported key type verbatim.
	for i, entry := range j.CleanupUnsupportedKeys {
		if eq := strings.Index(entry, "="); eq > 0 {
			j.CleanupUnsupportedKeys[i] = normalizeCertificateThumbprint(entry[:eq]) + entry[eq:]
		}
	}
	info.CleanupUnsupportedKeys = []string(j.CleanupUnsupportedKeys)
	// CleanupFailedReasons entries are "THUMBPRINT: reason": copied
	// verbatim (no thumbprint normalisation — see the field note).
	info.CleanupFailedReasons = []string(j.CleanupFailedReasons)
	if j.RawBase64 != "" {
		if der, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(j.RawBase64)); derr == nil && len(der) > 0 {
			info.NormalizedPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		}
	}
	return info, nil
}

// normalizeCertificateTime parses a host timestamp and renders it as UTC
// RFC 3339. Unparseable values pass through unchanged rather than failing
// the read.
func normalizeCertificateTime(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	if t, err := time.Parse(time.RFC3339, strings.TrimSpace(raw)); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	return raw
}

// runCertificateEnvelope executes script (prefixed with psCertificateHeader
// by the builders) and parses the JSON envelope through the shared
// runEnvelope helper. stdin carries the payload for create calls.
// Transport/timeout failures map to store_not_found-free unreachable
// context; remote Emit-Err kinds map via mapCertificateKind.
func (n *CertificateClientImpl) runCertificateEnvelope(ctx context.Context, op, script, stdin string, baseCtx map[string]string) (*Envelope, error) {
	baseContext := map[string]string{
		"host":      n.c.cfg.Host,
		"port":      strconv.Itoa(n.c.cfg.Port),
		"transport": "ssh",
	}
	for k, v := range baseCtx {
		baseContext[k] = v
	}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, in string) (string, string, error) {
			return runCertificatePowerShell(ctx, n.c, full, in)
		},
		op, script, stdin, baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage == EnvelopeStageTimeout || eerr.Stage == EnvelopeStageTransport {
		return nil, NewCertificateError(CertificateErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, NewCertificateError(CertificateErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	return resp, NewCertificateError(mapCertificateKind(eerr.RemoteKind), eerr.Message, nil, eerr.Context)
}

// mapCertificateKind translates a PS-side "kind" string to a typed
// CertificateErrorKind. Unknown values fall through to Unknown.
func mapCertificateKind(k string) CertificateErrorKind {
	switch CertificateErrorKind(k) {
	case CertificateErrorStoreNotFound,
		CertificateErrorInvalidPassword,
		CertificateErrorCorruptCertificate,
		CertificateErrorAccessDenied,
		CertificateErrorAlreadyExists,
		CertificateErrorNotFound,
		CertificateErrorNoPrivateKey,
		CertificateErrorInteractiveUIRequired,
		CertificateErrorKeyDeleteFailed:
		return CertificateErrorKind(k)
	default:
		return CertificateErrorUnknown
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

// Create imports the certificate into the store: validates the input,
// streams the payload on stdin, refuses an already-present thumbprint with
// already_exists, adds it via X509Store.Add and reads the result back.
// For PFX bundles only the leaf (the first certificate carrying a
// private key) is added and tracked; additional keyed certificates are
// reported via CertificateInfo.AdditionalKeyedThumbprints and never
// stored (#554), so Delete removes exactly what Create added.
func (n *CertificateClientImpl) Create(ctx context.Context, input CertificateInput) (*CertificateInfo, error) {
	location, store, err := validateCertificateInput(input)
	if err != nil {
		return nil, err
	}
	baseCtx := map[string]string{"store_location": location, "store_name": store}
	if strings.TrimSpace(input.CertificatePEM) != "" {
		der, perr := ParseCertificatePEM(input.CertificatePEM)
		if perr != nil {
			return nil, perr
		}
		stdin := base64.StdEncoding.EncodeToString(der)
		resp, rerr := n.runCertificateEnvelope(ctx, "create",
			buildCertificateCreatePEM(location, store, input.FriendlyName), stdin, baseCtx)
		if rerr != nil {
			return nil, rerr
		}
		return parseCertificateInfo(resp.Data, n.c.cfg.Host)
	}
	password := ""
	if input.PFXPassword != nil {
		password = *input.PFXPassword
	}
	if strings.ContainsAny(password, "\r\n") {
		return nil, NewCertificateError(CertificateErrorCorruptCertificate,
			"password must not contain carriage return or line feed characters: secrets are read with ReadLine().",
			nil, baseCtx)
	}
	stdin := password + "\n" + strings.TrimSpace(input.PFXBase64)
	resp, rerr := n.runCertificateEnvelope(ctx, "create",
		buildCertificateCreatePFX(location, store, input.FriendlyName, input.Exportable), stdin, baseCtx)
	if rerr != nil {
		return nil, rerr
	}
	return parseCertificateInfo(resp.Data, n.c.cfg.Host)
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

// Read returns the observed certificate for the thumbprint in the given
// store, or (nil, nil) when the certificate is gone. A missing store
// (store_not_found) is surfaced as an error so callers do not silently drop
// state when the store path itself is wrong.
func (n *CertificateClientImpl) Read(ctx context.Context, storeLocation, storeName, thumbprint string) (*CertificateInfo, error) {
	location, err := CanonicalCertificateStoreLocation(storeLocation)
	if err != nil {
		return nil, err
	}
	store, err := canonicalCertificateStoreName(storeName)
	if err != nil {
		return nil, err
	}
	thumb := normalizeCertificateThumbprint(thumbprint)
	resp, rerr := n.runCertificateEnvelope(ctx, "read",
		buildCertificateReadScript(location, store, thumb), "",
		map[string]string{"store_location": location, "store_name": store, "thumbprint": thumb})
	if rerr != nil {
		if IsCertificateError(rerr, CertificateErrorNotFound) {
			return nil, nil
		}
		return nil, rerr
	}
	return parseCertificateInfo(resp.Data, n.c.cfg.Host)
}

// ---------------------------------------------------------------------------
// LookupBySubject (data source)
// ---------------------------------------------------------------------------

// LookupBySubject lists every certificate in the store whose Subject matches
// exactly (case-insensitive). Zero matches return not_found; the caller
// picks the winner (e.g. most recent).
func (n *CertificateClientImpl) LookupBySubject(ctx context.Context, storeLocation, storeName, subject string) ([]*CertificateInfo, error) {
	location, err := CanonicalCertificateStoreLocation(storeLocation)
	if err != nil {
		return nil, err
	}
	store, err := canonicalCertificateStoreName(storeName)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(subject) == "" {
		return nil, NewCertificateError(CertificateErrorNotFound,
			"subject must not be empty", nil,
			map[string]string{"store_location": location, "store_name": store})
	}
	resp, rerr := n.runCertificateEnvelope(ctx, "lookup",
		buildCertificateLookupScript(location, store, strings.TrimSpace(subject)), "",
		map[string]string{"store_location": location, "store_name": store, "subject": strings.TrimSpace(subject)})
	if rerr != nil {
		return nil, rerr
	}
	var arr []certificateJSON
	if jerr := json.Unmarshal(resp.Data, &arr); jerr != nil {
		return nil, NewCertificateError(CertificateErrorUnknown,
			"failed to parse certificate lookup JSON", jerr,
			map[string]string{"store_location": location, "store_name": store})
	}
	out := make([]*CertificateInfo, 0, len(arr))
	for _, j := range arr {
		raw, _ := json.Marshal(j)
		info, perr := parseCertificateInfo(raw, n.c.cfg.Host)
		if perr != nil {
			return nil, perr
		}
		out = append(out, info)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// UpdateFriendlyName
// ---------------------------------------------------------------------------

// UpdateFriendlyName sets the display name in place (empty clears it) and
// reads the result back.
func (n *CertificateClientImpl) UpdateFriendlyName(ctx context.Context, storeLocation, storeName, thumbprint, friendlyName string) (*CertificateInfo, error) {
	location, err := CanonicalCertificateStoreLocation(storeLocation)
	if err != nil {
		return nil, err
	}
	store, err := canonicalCertificateStoreName(storeName)
	if err != nil {
		return nil, err
	}
	thumb := normalizeCertificateThumbprint(thumbprint)
	resp, rerr := n.runCertificateEnvelope(ctx, "update",
		buildCertificateSetFriendlyScript(location, store, thumb, friendlyName), "",
		map[string]string{"store_location": location, "store_name": store, "thumbprint": thumb})
	if rerr != nil {
		return nil, rerr
	}
	return parseCertificateInfo(resp.Data, n.c.cfg.Host)
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

// certificateDeleteJSON mirrors the remove script's Emit-OK payload:
// removed is true when the store entry was removed, unsupported_key
// ("<thumbprint>=<key type>", #686) is present only when the private key
// could not be removed because its type has no deletion API on the
// host, and shared_key ("<thumbprint>=THUMB|Location|Store,...", #612)
// is present only when key deletion was skipped because another keyed
// certificate still uses the same persisted key container. A missing
// certificate emits a null payload instead.
type certificateDeleteJSON struct {
	Removed        bool   `json:"removed"`
	UnsupportedKey string `json:"unsupported_key"`
	SharedKey      string `json:"shared_key"`
}

// parseCertificateDeleteResult projects a remove-script Emit-OK payload
// onto a CertificateDeleteResult for the requested thumbprint. A null
// payload (certificate already gone) yields an empty result. The
// unsupported_key entry is split on its first '=': the thumbprint side
// is normalised, the key type passes through verbatim. A malformed
// entry (no '=') is treated as a bare key type against the requested
// thumbprint — the certificate is already removed host-side at this
// point, so a parse problem here must warn, never fail the destroy.
func parseCertificateDeleteResult(raw json.RawMessage, thumb string) *CertificateDeleteResult {
	result := &CertificateDeleteResult{Thumbprint: thumb}
	if len(raw) == 0 || string(raw) == "null" {
		return result
	}
	var j certificateDeleteJSON
	if err := json.Unmarshal(raw, &j); err != nil {
		return result
	}
	entry := strings.TrimSpace(j.UnsupportedKey)
	if entry != "" {
		if eq := strings.Index(entry, "="); eq > 0 {
			if parsed := normalizeCertificateThumbprint(entry[:eq]); parsed != "" {
				result.Thumbprint = parsed
			}
			result.UnsupportedKeyType = strings.TrimSpace(entry[eq+1:])
		} else {
			result.UnsupportedKeyType = entry
		}
	}
	// shared_key (#612): "<thumbprint>=<survivors>" — the thumbprint side
	// is normalised like unsupported_key's, the survivor list (comma
	// separated THUMBPRINT|Location|Store entries) passes through
	// verbatim for the provider warning.
	if shared := strings.TrimSpace(j.SharedKey); shared != "" {
		if eq := strings.Index(shared, "="); eq > 0 {
			if parsed := normalizeCertificateThumbprint(shared[:eq]); parsed != "" {
				result.Thumbprint = parsed
			}
			result.SharedKeySurvivors = strings.TrimSpace(shared[eq+1:])
		} else {
			result.SharedKeySurvivors = shared
		}
	}
	return result
}

// Delete removes the certificate from the store and reports the outcome
// in a CertificateDeleteResult. A missing certificate or store is a
// successful no-op (non-nil empty result, nil error). A private-key
// deletion failure (key_delete_failed, e.g. an unopenable key container
// at step delete_key) is always an error with a nil result: the
// certificate entry still exists, so returning success would report a
// successful destroy while orphaning the certificate and its key (F14).
// A shared-key scan failure (step=shared_key_scan, #612) is likewise
// always an error with a nil result, regardless of how
// Classify-Certificate kinded it: a discovery failure rethrown as
// "Cannot find path …" classifies store_not_found, but nothing was
// deleted, so swallowing it by kind alone would report a successful
// destroy while the certificate and its possibly-shared key remain
// on the host. The no-op tolerance therefore applies only when the
// error did not come from the scan step (genuine target-store/cert
// absence, e.g. step=open).
// An unsupported key type (#686) is not an error — the certificate entry
// was removed — but the result names the key type so the caller can
// warn that the key may remain on the host.
func (n *CertificateClientImpl) Delete(ctx context.Context, storeLocation, storeName, thumbprint string, deletePrivateKey bool) (*CertificateDeleteResult, error) {
	location, err := CanonicalCertificateStoreLocation(storeLocation)
	if err != nil {
		return nil, err
	}
	store, err := canonicalCertificateStoreName(storeName)
	if err != nil {
		return nil, err
	}
	thumb := normalizeCertificateThumbprint(thumbprint)
	resp, rerr := n.runCertificateEnvelope(ctx, "delete",
		buildCertificateRemoveScript(location, store, thumb, deletePrivateKey), "",
		map[string]string{"store_location": location, "store_name": store, "thumbprint": thumb})
	if rerr != nil {
		// Fail closed on a shared-key scan failure (#612) before the
		// kind-based no-op tolerance: the scan runs before anything is
		// deleted, and its failures can classify as store_not_found
		// (Cert: discovery "Cannot find path …", rethrown by
		// Get-CertificateSharedKeySurvivors) or not_found. Swallowing
		// those by kind alone would report a successful destroy while
		// the certificate and key remain on the host. Genuine absence
		// (step=open / no scan step) keeps the no-op tolerance below.
		var ce *CertificateError
		if errors.As(rerr, &ce) && ce.Context["step"] == "shared_key_scan" {
			return nil, rerr
		}
		if IsCertificateError(rerr, CertificateErrorNotFound) ||
			IsCertificateError(rerr, CertificateErrorStoreNotFound) {
			return &CertificateDeleteResult{Thumbprint: thumb}, nil
		}
		return nil, rerr
	}
	return parseCertificateDeleteResult(resp.Data, thumb), nil
}
