// Package winclient defines the CertificateClient interface and associated
// types for managing X.509 certificates in Windows certificate stores over
// SSH (issue #222).
//
// Scope: import a certificate into Cert:\<location>\<store> from a PEM blob
// or a PFX bundle (X509Certificate2 / X509Certificate2Collection +
// X509Store.Add), read it back, update only its friendly name, and remove
// it (optionally deleting the private key). Out of scope: enrolment and
// renewal (New-SelfSignedCertificate, Request-Certificate), ACLs on private
// keys, and store ACLs.
package winclient

import (
	"context"
)

// ---------------------------------------------------------------------------
// CertificateErrorKind — typed error categories
// ---------------------------------------------------------------------------

// CertificateErrorKind categorises errors returned by CertificateClient
// operations. Use errors.Is(err, ErrCertificate*) or IsCertificateError for
// programmatic error handling.
type CertificateErrorKind string

const (
	// CertificateErrorStoreNotFound is returned when the certificate store
	// cannot be opened (unknown store location, missing provider path).
	CertificateErrorStoreNotFound = "store_not_found"

	// CertificateErrorInvalidPassword is returned when a PFX bundle cannot
	// be decrypted with the supplied password.
	CertificateErrorInvalidPassword = "invalid_password"

	// CertificateErrorCorruptCertificate is returned when the PEM or PFX
	// payload cannot be decoded (bad base64, truncated blob, ASN.1 errors).
	CertificateErrorCorruptCertificate = "corrupt_certificate"

	// CertificateErrorAccessDenied is returned when the SSH user lacks the
	// privilege for the store operation (typically writing LocalMachine
	// without elevation).
	CertificateErrorAccessDenied = "access_denied"

	// CertificateErrorAlreadyExists is returned when a certificate with the
	// same thumbprint is already present in the store (suggest terraform
	// import).
	CertificateErrorAlreadyExists = "already_exists"

	// CertificateErrorNotFound is returned when no certificate with the
	// requested thumbprint (or subject) is present.
	CertificateErrorNotFound = "not_found"

	// CertificateErrorNoPrivateKey is returned when a PFX bundle contains
	// no certificate carrying a private key (#562): a PFX-backed resource
	// must import a key, so keyless (public-only) material belongs in
	// certificate_pem instead. Importing it anyway would leave a
	// keyless PFX-sourced certificate that the key-loss plan check then
	// replaces forever.
	CertificateErrorNoPrivateKey = "certificate_no_private_key"

	// CertificateErrorKeyDeleteFailed is returned when the private-key
	// container cannot be opened or deleted at step delete_key (e.g. an
	// unopenable CurrentUser PFX key: "Keyset does not exist" under
	// PowerShell 7, "Invalid provider type specified" under Windows
	// PowerShell 5.1). It is never mapped to a successful no-op: the
	// certificate entry still exists, so Delete surfaces it as an error
	// instead of orphaning the certificate and its key.
	CertificateErrorKeyDeleteFailed = "key_delete_failed"

	// CertificateErrorInteractiveUIRequired is returned when the host
	// demands user interaction (smart-card prompt, consent UI) to complete
	// a PFX import. Nothing is applied.
	CertificateErrorInteractiveUIRequired = "interactive_ui_required"

	// CertificateErrorUnknown is the catch-all for unmapped PowerShell or
	// SSH failures.
	CertificateErrorUnknown = "unknown"
)

// ---------------------------------------------------------------------------
// CertificateError — structured error
// ---------------------------------------------------------------------------

// CertificateError is the structured error type returned by all
// CertificateClient methods. Use errors.Is(err, ErrCertificate*) for kind
// matching, or errors.As(err, &ce) to inspect Context.
type CertificateError = ResourceError

// NewCertificateError constructs a *CertificateError. Pass a nil cause when
// no underlying error exists. The ctx map may be nil.
func NewCertificateError(kind CertificateErrorKind, message string, cause error, ctx map[string]string) *CertificateError {
	return NewResourceError("windows_certificate", string(kind), message, cause, ctx)
}

// IsCertificateError reports whether err is a *CertificateError of the given
// kind.
func IsCertificateError(err error, kind CertificateErrorKind) bool {
	return IsResourceError(err, "windows_certificate", string(kind))
}

// ---------------------------------------------------------------------------
// Sentinel errors — use with errors.Is
// ---------------------------------------------------------------------------

var (
	ErrCertificateStoreNotFound      = &CertificateError{Resource: "windows_certificate", Kind: CertificateErrorStoreNotFound}
	ErrCertificateInvalidPassword    = &CertificateError{Resource: "windows_certificate", Kind: CertificateErrorInvalidPassword}
	ErrCertificateCorruptCertificate = &CertificateError{Resource: "windows_certificate", Kind: CertificateErrorCorruptCertificate}
	ErrCertificateAccessDenied       = &CertificateError{Resource: "windows_certificate", Kind: CertificateErrorAccessDenied}
	ErrCertificateAlreadyExists      = &CertificateError{Resource: "windows_certificate", Kind: CertificateErrorAlreadyExists}
	ErrCertificateNotFound           = &CertificateError{Resource: "windows_certificate", Kind: CertificateErrorNotFound}
	ErrCertificateNoPrivateKey       = &CertificateError{Resource: "windows_certificate", Kind: CertificateErrorNoPrivateKey}
	ErrCertificateKeyDeleteFailed    = &CertificateError{Resource: "windows_certificate", Kind: CertificateErrorKeyDeleteFailed}
	ErrCertificateInteractiveUI      = &CertificateError{Resource: "windows_certificate", Kind: CertificateErrorInteractiveUIRequired}
	ErrCertificateUnknown            = &CertificateError{Resource: "windows_certificate", Kind: CertificateErrorUnknown}
)

// ---------------------------------------------------------------------------
// Store locations
// ---------------------------------------------------------------------------

// Supported Windows certificate store locations.
const (
	CertificateStoreLocalMachine = "LocalMachine"
	CertificateStoreCurrentUser  = "CurrentUser"
)

// ---------------------------------------------------------------------------
// CertificateInput — parameters for Create
// ---------------------------------------------------------------------------

// CertificateInput carries the desired certificate for Create. Exactly one
// of CertificatePEM and PFXBase64 must be set (enforced by the provider
// schema and re-checked defensively here).
type CertificateInput struct {
	// StoreLocation is "LocalMachine" or "CurrentUser".
	StoreLocation string

	// StoreName is the store name (e.g. "My"). It must not contain "/"
	// (the resource ID separator).
	StoreName string

	// CertificatePEM is the PEM-encoded certificate (CERTIFICATE block).
	// Mutually exclusive with PFXBase64.
	CertificatePEM string

	// PFXBase64 is the base64-encoded PFX/PKCS#12 bundle. It travels to
	// the host on stdin, never in the script body. Mutually exclusive
	// with CertificatePEM.
	PFXBase64 string

	// PFXPassword is the password decrypting the PFX bundle, or nil when
	// the bundle is unprotected. It travels to the host on stdin, never
	// in the script body or in logs.
	PFXPassword *string

	// Exportable marks the imported private key exportable. PFX only:
	// rejected with a PEM payload.
	Exportable bool

	// FriendlyName is the display name assigned at import. Empty means
	// "leave the Windows default".
	FriendlyName string
}

// ---------------------------------------------------------------------------
// CertificateInfo — observed state
// ---------------------------------------------------------------------------

// CertificateInfo holds the observed state of one certificate as returned
// by the Create/Read/Update pipelines.
type CertificateInfo struct {
	// StoreLocation is the canonical location ("LocalMachine" or
	// "CurrentUser").
	StoreLocation string

	// StoreName is the store name, as configured.
	StoreName string

	// Thumbprint is the SHA-1 thumbprint (uppercase hex, Windows style).
	Thumbprint string

	// ThumbprintSHA256 is the SHA-256 digest of the DER bytes (uppercase
	// hex).
	ThumbprintSHA256 string

	// Subject is the distinguished name, as observed on the host
	// (e.g. "CN=example.com, O=Example").
	Subject string

	// Issuer is the issuer distinguished name, as observed on the host.
	Issuer string

	// SerialNumber is the serial number hex string, as observed on the
	// host.
	SerialNumber string

	// NotBefore and NotAfter are RFC 3339 timestamps bounding validity.
	NotBefore string
	NotAfter  string

	// DNSNames are the DNS entries of the subject-alternative-name
	// extension, as observed on the host (possibly empty).
	DNSNames []string

	// HasPrivateKey reports whether the stored certificate carries a
	// private key.
	HasPrivateKey bool

	// Exportable reports whether the private key can be exported, as
	// observed on the host. Nil means unknown: no private key, an
	// unsupported key type, or a host probe error (#657).
	Exportable *bool

	// FriendlyName is the display name, as observed on the host (possibly
	// empty).
	FriendlyName string

	// NormalizedPEM is the canonical PEM encoding of the observed
	// certificate (first CERTIFICATE block, standard 64-column base64).
	// Empty when the host did not return the raw bytes.
	NormalizedPEM string

	// AdditionalKeyedThumbprints lists the thumbprints of keyed
	// certificates found in a PFX bundle beyond the imported leaf
	// (#554). Create-only signal: they were deliberately NOT added to
	// the store (only the tracked leaf is), so the provider layer can
	// warn instead of silently orphaning them. Empty on PEM creates
	// and on every Read.
	AdditionalKeyedThumbprints []string

	// CleanupFailedThumbprints lists thumbprints whose persisted
	// private keys could not be removed from the host key store after
	// a successful PFX create (#651): the extras' keys (and, when the
	// identity guard snapshot was unavailable or a stored keyed
	// certificate shares the candidate's key container — or its
	// public key when either identity is unknown — candidates whose
	// removal was skipped entirely) may
	// still be present on the host.
	// Create-only signal: the leaf is already stored and tracked, so
	// the create must not fail — the provider layer warns instead so
	// the operator can clean the leftover key material up manually.
	// Empty on PEM creates, on every Read, and whenever cleanup
	// succeeded.
	CleanupFailedThumbprints []string

	// CleanupFailedReasons lists "THUMBPRINT: reason" entries for
	// the subset of CleanupFailedThumbprints whose removal threw,
	// carrying the deletion helper's sanitized failure reason
	// verbatim (#686: the create caller previously discarded the
	// reason, leaving only a bare thumbprint). Entries are NOT
	// thumbprint-normalised. Create-only, like
	// CleanupFailedThumbprints; on a FAILED create the same text
	// rides the error context (cleanup_failed_reasons) instead.
	CleanupFailedReasons []string

	// CleanupUnsupportedKeys lists "THUMBPRINT=keytype" entries for
	// the subset of CleanupFailedThumbprints whose key type has no
	// deletion API on the host (#686, e.g. DSA or Ed25519 keys the
	// typed RSA/ECDSA and generic CNG/CSP paths cannot remove). The
	// key type is the host-reported public-key algorithm name (or
	// OID). Create-only, like CleanupFailedThumbprints; the provider
	// layer names both parts in its warning. On a FAILED create the
	// same information rides the error context
	// (cleanup_failed_thumbprints / cleanup_unsupported_keys) instead.
	CleanupUnsupportedKeys []string
}

// ---------------------------------------------------------------------------
// CertificateDeleteResult — outcome of Delete beyond success/failure
// ---------------------------------------------------------------------------

// CertificateDeleteResult reports what Delete did on the host, beyond the
// bare success/error outcome (#686 destroy reporting).
type CertificateDeleteResult struct {
	// Thumbprint is the canonical thumbprint of the certificate whose
	// removal was requested (uppercase hex).
	Thumbprint string

	// UnsupportedKeyType is non-empty when Delete was asked to remove
	// the private key but the key type has no deletion API on the host
	// (e.g. DSA or Ed25519-class keys): the certificate entry was still
	// removed, but the key may remain in the host key store and may
	// still be exportable, so the caller must warn (naming thumbprint
	// and key type) instead of looking like a clean deletion. Empty
	// when the key was deleted, when the certificate carried no key,
	// when key deletion was not requested, or when the certificate was
	// already gone.
	UnsupportedKeyType string

	// SharedKeySurvivors is non-empty when destroy was asked to remove
	// the private key but another keyed certificate still uses the same
	// persisted key container (#612): the certificate entry was removed,
	// the shared key container was deliberately kept, and the caller
	// must warn naming the surviving certificate(s) as comma-separated
	// "THUMBPRINT|StoreLocation|StoreName" entries so the kept key is
	// not mistaken for a clean deletion. Empty when the key was deleted,
	// when the certificate carried no key, when key deletion was not
	// requested, or when the certificate was already gone.
	SharedKeySurvivors string
}

// ---------------------------------------------------------------------------
// CertificateClient — CRUD interface
// ---------------------------------------------------------------------------

// CertificateClient defines the contract for managing certificates in
// Windows certificate stores on a remote Windows host over SSH.
//
// All methods accept a context.Context for cancellation/timeout
// propagation. All methods return *CertificateError (wrapped in error).
//
// Create streams the PEM/PFX payload to the host on stdin via
// RunPowerShellWithInput: secrets never appear in the script body, the
// encoded command or SSH session logs.
type CertificateClient interface {
	// Create imports the certificate into the store: decodes the payload,
	// refuses an already-present thumbprint with already_exists (suggesting
	// import), adds it via X509Store.Add and reads the result back.
	Create(ctx context.Context, input CertificateInput) (*CertificateInfo, error)

	// Read returns the observed certificate for the thumbprint in the
	// given store, or (nil, nil) when the certificate is gone (the resource
	// handler then drops the resource from state). A missing store
	// (store_not_found) is an error, never a silent state drop.
	Read(ctx context.Context, storeLocation, storeName, thumbprint string) (*CertificateInfo, error)

	// LookupBySubject lists every certificate in the store whose Subject
	// matches exactly (case-insensitive). Zero matches return not_found.
	// The caller picks the winner (e.g. most recent).
	LookupBySubject(ctx context.Context, storeLocation, storeName, subject string) ([]*CertificateInfo, error)

	// UpdateFriendlyName sets the display name in place (empty clears it)
	// and reads the result back.
	UpdateFriendlyName(ctx context.Context, storeLocation, storeName, thumbprint, friendlyName string) (*CertificateInfo, error)

	// Delete removes the certificate from the store and reports the
	// outcome in a CertificateDeleteResult. When deletePrivateKey is
	// true the private key is deleted from the key store before the
	// certificate entry is removed, so a key-deletion failure leaves the
	// certificate behind instead of orphaning the key. A missing
	// certificate or store is a successful no-op (non-nil empty result,
	// nil error); a private-key deletion failure (key_delete_failed) is
	// always an error with a nil result, as is a shared-key scan failure
	// (step=shared_key_scan) regardless of its classified kind — nothing
	// was deleted, so it must never be swallowed as a missing-store
	// no-op. When the key type has no
	// deletion API on the host, the certificate is still removed and
	// the result's UnsupportedKeyType names the type (#686): the caller
	// warns instead of reporting a clean destroy. When another keyed
	// certificate still uses the same persisted key container, the key
	// deletion is skipped (#612), the certificate is still removed, and
	// the result's SharedKeySurvivors names the survivor(s): the caller
	// warns that the shared key was kept.
	Delete(ctx context.Context, storeLocation, storeName, thumbprint string, deletePrivateKey bool) (*CertificateDeleteResult, error)
}
