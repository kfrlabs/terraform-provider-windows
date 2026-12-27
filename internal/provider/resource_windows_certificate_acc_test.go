//go:build acceptance

// Package provider — acceptance tests for windows_certificate.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME + at least one credential env var
//   - A Windows target with SSH enabled (the tests write to
//     Cert:\LocalMachine\My, so the SSH user needs local elevation).
//
// SAFETY: every test mints its own throwaway self-signed certificate on the
// target (New-SelfSignedCertificate with a unique tfacc DNS name), exports
// it (public DER for PEM tests, PFX bundle for PFX tests) and removes the
// minted entry immediately — no committed key material, no shared store
// entries, and CheckDestroy asserts the resource entry is gone afterwards.
package provider

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func testAccCertificatePreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// accCertificateClient builds a direct winclient for minting fixtures and
// asserting destroy. ResolveFromEnv is intentional here: the public-key CI
// leg clears WINDOWS_PASSWORD and provides WINDOWS_PRIVATE_KEY_PATH instead.
func accCertificateClient(t *testing.T) (*winclient.Client, *winclient.CertificateClientImpl) {
	t.Helper()
	cfg := winclient.Config{Timeout: 60 * time.Second}
	if err := winclient.ResolveFromEnv(&cfg, nil); err != nil {
		t.Fatalf("winclient.ResolveFromEnv: %v", err)
	}
	if cfg.KnownHostsPath == "" && cfg.HostKey == "" {
		cfg.InsecureIgnoreHostKey = winclient.BoolPtr(true)
	}
	c, err := winclient.New(cfg)
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	return c, winclient.NewCertificateClient(c)
}

// testAccCertificateMinted carries the exported material of a throwaway
// self-signed certificate minted on the target.
type testAccCertificateMinted struct {
	// PEM holds the public certificate in PEM form (empty for PFX mints).
	PEM string
	// Bundle holds the base64 PFX for PFX mints (empty for PEM mints).
	Bundle string
	// Password is the PFX password (empty for PEM mints).
	Password string
	// Subject is the distinguished name, Thumbprint the SHA-1 thumbprint.
	Subject    string
	Thumbprint string
	// DNSName is the unique tfacc DNS name minted.
	DNSName string
	// ExtraThumbprint and ExtraSubject identify the second keyed
	// certificate of a multi-certificate PFX mint (empty for
	// single-certificate mints).
	ExtraThumbprint string
	ExtraSubject    string
}

// testAccCertificateMint mints a throwaway self-signed certificate on the
// target with a unique DNS name and exports it: public DER (converted to PEM
// provider-side) for format "pem", PFX bundle for format "pfx", and an
// openssl-minted ECDSA PFX bundle (never inserted into the store) for
// format "pfx-ecdsa" (#657). With keep false the minted store entry is
// removed immediately and the material feeds a resource; with keep true
// the entry stays for data source lookups and is removed in t.Cleanup.
func testAccCertificateMint(t *testing.T, format string, keep bool) testAccCertificateMinted {
	t.Helper()
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatalf("rand: %v", err)
	}
	dns := fmt.Sprintf("tfacc-%s.example.com", hex.EncodeToString(suffix))
	password := ""
	if format != "pem" {
		pw := make([]byte, 12)
		if _, err := rand.Read(pw); err != nil {
			t.Fatalf("rand: %v", err)
		}
		password = "TFacc-" + hex.EncodeToString(pw)
	}

	c, _ := accCertificateClient(t)
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	var script string
	if format == "pfx-ecdsa" {
		// New-SelfSignedCertificate -KeyAlgorithm ECDSA fails on Server
		// 2025 PS 5.1 (0x80090027, lab-verified #657), so mint the ECDSA
		// PFX with openssl in a temp dir instead. The script emits the
		// marker line when no openssl is available and the caller skips.
		script = fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$dns = '%s'
$pw = '%s'
$openssl = $null
$opensslCmd = Get-Command openssl -ErrorAction SilentlyContinue
if ($null -ne $opensslCmd) { $openssl = $opensslCmd.Source }
if ($null -eq $openssl) {
  $fallback = 'C:\Program Files\Git\usr\bin\openssl.exe'
  if (Test-Path $fallback) { $openssl = $fallback }
}
if ($null -eq $openssl) {
  [Console]::Out.WriteLine('TFACC_ECDSA_PFX_OPENSSL_MISSING')
} else {
  $tmpDir = Join-Path $env:TEMP ('tfacc-ecdsa-' + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
  try {
    $env:TFACC_PFX_PW = $pw
    $keyFile = Join-Path $tmpDir 'key.pem'
    $certFile = Join-Path $tmpDir 'cert.pem'
    $pfxFile = Join-Path $tmpDir 'bundle.pfx'
    & $openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out $keyFile
    if ($LASTEXITCODE -ne 0) { throw 'openssl genpkey failed' }
    & $openssl req -x509 -key $keyFile -out $certFile -days 30 -subj ('/CN=' + $dns)
    if ($LASTEXITCODE -ne 0) { throw 'openssl req failed' }
    & $openssl pkcs12 -export -inkey $keyFile -in $certFile -out $pfxFile -passout env:TFACC_PFX_PW
    if ($LASTEXITCODE -ne 0) { throw 'openssl pkcs12 failed' }
    $certObj = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([IO.File]::ReadAllBytes($pfxFile), $pw)
    [Console]::Out.WriteLine($certObj.Thumbprint)
    [Console]::Out.WriteLine([string]$certObj.Subject)
    [Console]::Out.WriteLine([Convert]::ToBase64String([IO.File]::ReadAllBytes($pfxFile)))
  } finally {
    Remove-Item 'Env:TFACC_PFX_PW' -ErrorAction SilentlyContinue
    if (Test-Path $tmpDir) { Remove-Item $tmpDir -Recurse -Force }
  }
}
`, dns, password)
	} else {
		exportFlag := ""
		extraExport := ""
		if format == "pfx" {
			exportFlag = " -KeyExportPolicy Exportable"
			extraExport = fmt.Sprintf(`
$pw = ConvertTo-SecureString -String %s -AsPlainText -Force
Export-PfxCertificate -Cert $certPath -FilePath $tmpFile -Password $pw -Force | Out-Null`, "'"+password+"'")
		} else {
			extraExport = `Export-Certificate -Cert $certPath -FilePath $tmpFile -Force | Out-Null`
		}
		script = fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$dns = '%s'
$cert = New-SelfSignedCertificate -DnsName $dns -CertStoreLocation 'Cert:\LocalMachine\My'%s -NotAfter (Get-Date).AddDays(30)
$certPath = ('Cert:\LocalMachine\My\' + $cert.Thumbprint)
$tmpFile = Join-Path $env:TEMP ('tfacc-' + $cert.Thumbprint + '.bin')
try {
%s
  $b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($tmpFile))
  [Console]::Out.WriteLine($cert.Thumbprint)
  [Console]::Out.WriteLine([string]$cert.Subject)
  [Console]::Out.WriteLine($b64)
} finally {
  if (Test-Path $tmpFile) { Remove-Item $tmpFile -Force }
}
`, dns, exportFlag, extraExport)
	}
	stdout, stderr, err := c.RunPowerShell(ctx, script)
	if err != nil {
		t.Fatalf("mint self-signed certificate: %v (stderr: %s)", err, stderr)
	}
	if strings.Contains(stdout, "TFACC_ECDSA_PFX_OPENSSL_MISSING") {
		t.Skip("openssl not found on the target (PATH or Git for Windows); skipping ECDSA PFX mint")
	}
	lines := []string{}
	for _, l := range strings.Split(strings.ReplaceAll(stdout, "\r\n", "\n"), "\n") {
		if s := strings.TrimSpace(l); s != "" {
			lines = append(lines, s)
		}
	}
	if len(lines) < 3 {
		t.Fatalf("mint output has %d lines, want thumbprint/subject/base64: %q", len(lines), stdout)
	}
	thumb, subject, b64 := lines[len(lines)-3], lines[len(lines)-2], lines[len(lines)-1]

	remove := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		rm := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$p = 'Cert:\LocalMachine\My\%s'
if (Test-Path $p) { Remove-Item $p -Force }`, thumb)
		if _, _, err := c.RunPowerShell(ctx, rm); err != nil {
			t.Logf("cleanup of minted certificate %s: %v", thumb, err)
		}
	}
	if keep {
		t.Cleanup(remove)
	} else {
		remove()
	}

	minted := testAccCertificateMinted{Subject: subject, Thumbprint: thumb, DNSName: dns}
	if format != "pem" {
		minted.Bundle = b64
		minted.Password = password
		return minted
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		t.Fatalf("decode exported certificate: %v", err)
	}
	minted.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return minted
}

// testAccCertificateMintPFXMulti mints TWO throwaway self-signed
// certificates on the target and exports them as ONE PFX bundle
// (leaf first: the collection is built leaf-then-extra and the
// collection export preserves that order). The extra certificate is
// removed from the store right after the export; the leaf STAYS in
// the store as a pre-existing entry, which is exactly the setup the
// #651 already_exists cleanup scenario needs. t.Cleanup removes
// both store entries afterwards.
func testAccCertificateMintPFXMulti(t *testing.T) testAccCertificateMinted {
	t.Helper()
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand: %v", err)
	}
	leafDNS := fmt.Sprintf("tfacc-%s.example.com", hex.EncodeToString(raw[:4]))
	extraDNS := fmt.Sprintf("tfacc-%s.example.com", hex.EncodeToString(raw[4:]))
	pw := make([]byte, 12)
	if _, err := rand.Read(pw); err != nil {
		t.Fatalf("rand: %v", err)
	}
	password := "TFacc-" + hex.EncodeToString(pw)

	c, _ := accCertificateClient(t)
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	script := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$leaf = New-SelfSignedCertificate -DnsName '%s' -CertStoreLocation 'Cert:\LocalMachine\My' -KeyExportPolicy Exportable -NotAfter (Get-Date).AddDays(30)
$extra = New-SelfSignedCertificate -DnsName '%s' -CertStoreLocation 'Cert:\LocalMachine\My' -KeyExportPolicy Exportable -NotAfter (Get-Date).AddDays(30)
$coll = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
$coll.Add($leaf)
$coll.Add($extra)
$bytes = $coll.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, '%s')
$b64 = [Convert]::ToBase64String($bytes)
[Console]::Out.WriteLine($leaf.Thumbprint)
[Console]::Out.WriteLine([string]$leaf.Subject)
[Console]::Out.WriteLine($extra.Thumbprint)
[Console]::Out.WriteLine([string]$extra.Subject)
[Console]::Out.WriteLine($b64)
Remove-Item ('Cert:\LocalMachine\My\' + $extra.Thumbprint) -Force
`, leafDNS, extraDNS, password)
	stdout, stderr, err := c.RunPowerShell(ctx, script)
	if err != nil {
		t.Fatalf("mint multi-certificate PFX bundle: %v (stderr: %s)", err, stderr)
	}
	lines := []string{}
	for _, l := range strings.Split(strings.ReplaceAll(stdout, "\r\n", "\n"), "\n") {
		if s := strings.TrimSpace(l); s != "" {
			lines = append(lines, s)
		}
	}
	if len(lines) < 5 {
		t.Fatalf("mint output has %d lines, want leaf/extra thumbprint+subject/base64: %q", len(lines), stdout)
	}
	leafThumb, leafSubject := lines[len(lines)-5], lines[len(lines)-4]
	extraThumb, extraSubject := lines[len(lines)-3], lines[len(lines)-2]
	b64 := lines[len(lines)-1]

	t.Cleanup(func() {
		// Fresh client: the minting client above is closed on return.
		cc, _ := accCertificateClient(t)
		defer func() { _ = cc.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		rm := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
foreach ($thumb in @('%s', '%s')) {
  $p = 'Cert:\LocalMachine\My\' + $thumb
  if (Test-Path $p) { Remove-Item $p -Force }
}`, leafThumb, extraThumb)
		if _, _, err := cc.RunPowerShell(ctx, rm); err != nil {
			t.Logf("cleanup of minted certificates %s/%s: %v", leafThumb, extraThumb, err)
		}
	})

	return testAccCertificateMinted{
		Bundle:          b64,
		Password:        password,
		Subject:         leafSubject,
		Thumbprint:      leafThumb,
		DNSName:         leafDNS,
		ExtraThumbprint: extraThumb,
		ExtraSubject:    extraSubject,
	}
}

// testAccCertificatePEMFixture renders a windows_certificate resource fed by
// freshly minted PEM material.
func testAccCertificatePEMFixture(pemText, extra string) string {
	return fmt.Sprintf(`
resource "windows_certificate" "test" {
  certificate_pem = %q
%s
}
`, pemText, extra)
}

// testAccCertificatePFXFixture renders a windows_certificate resource fed by
// a freshly minted PFX bundle.
func testAccCertificatePFXFixture(bundle, password, extra string) string {
	return fmt.Sprintf(`
resource "windows_certificate" "test" {
  pfx_base64_wo   = %q
  pfx_password_wo = %q
  pfx_wo_version  = 1
%s
}
`, bundle, password, extra)
}

// testAccCheckWindowsCertificateDestroy asserts every managed certificate is
// gone from the store.
func testAccCheckWindowsCertificateDestroy(s *terraform.State) error {
	cfg := winclient.Config{Timeout: 60 * time.Second}
	if err := winclient.ResolveFromEnv(&cfg, nil); err != nil {
		return err
	}
	if cfg.KnownHostsPath == "" && cfg.HostKey == "" {
		cfg.InsecureIgnoreHostKey = winclient.BoolPtr(true)
	}
	c, err := winclient.New(cfg)
	if err != nil {
		return fmt.Errorf("winclient.New: %w", err)
	}
	defer func() { _ = c.Close() }()
	certs := winclient.NewCertificateClient(c)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "windows_certificate" {
			continue
		}
		parts := strings.Split(rs.Primary.ID, "/")
		if len(parts) != 3 {
			return fmt.Errorf("bad ID %q", rs.Primary.ID)
		}
		got, err := certs.Read(ctx, parts[0], parts[1], parts[2])
		if err != nil {
			return fmt.Errorf("destroy check for %s: %w", rs.Primary.ID, err)
		}
		if got != nil {
			return fmt.Errorf("certificate %s still present after destroy", rs.Primary.ID)
		}
	}
	return nil
}

// TestAccWindowsCertificate_PEM — create from PEM, friendly-name update,
// import round-trip; the fixture cert carries no private key.
func TestAccWindowsCertificate_PEM(t *testing.T) {
	testAccCertificatePreCheck(t)
	minted := testAccCertificateMint(t, "pem", false)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckWindowsCertificateDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccCertificatePEMFixture(minted.PEM, `  friendly_name = "tf-acc-cert"
`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_certificate.test", "store_location", "LocalMachine"),
					resource.TestCheckResourceAttr("windows_certificate.test", "store_name", "My"),
					resource.TestCheckResourceAttr("windows_certificate.test", "friendly_name", "tf-acc-cert"),
					resource.TestCheckResourceAttr("windows_certificate.test", "has_private_key", "false"),
					resource.TestCheckResourceAttr("windows_certificate.test", "thumbprint", minted.Thumbprint),
					resource.TestCheckResourceAttr("windows_certificate.test", "subject", minted.Subject),
					resource.TestCheckResourceAttr("windows_certificate.test", "dns_names.0", minted.DNSName),
					resource.TestCheckResourceAttrSet("windows_certificate.test", "thumbprint_sha256"),
					resource.TestCheckResourceAttrSet("windows_certificate.test", "serial_number"),
					resource.TestCheckResourceAttrSet("windows_certificate.test", "not_before"),
					resource.TestCheckResourceAttrSet("windows_certificate.test", "not_after"),
					resource.TestCheckResourceAttrSet("windows_certificate.test", "issuer"),
				),
			},
			{
				// In-place update: only the friendly name changes.
				Config: testAccCertificatePEMFixture(minted.PEM, `  friendly_name = "tf-acc-cert-renamed"
`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_certificate.test", "friendly_name", "tf-acc-cert-renamed"),
					resource.TestCheckResourceAttr("windows_certificate.test", "thumbprint", minted.Thumbprint),
				),
			},
			{
				// Import round-trip; the PEM and friendly name verify in place.
				ResourceName:      "windows_certificate.test",
				ImportState:       true,
				ImportStateId:     "LocalMachine/My/" + minted.Thumbprint,
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccWindowsCertificate_PFX — create from a PFX bundle with an
// exportable private key, then import (which records pfx_wo_version = 1).
func TestAccWindowsCertificate_PFX(t *testing.T) {
	testAccCertificatePreCheck(t)
	minted := testAccCertificateMint(t, "pfx", false)

	cfg := testAccCertificatePFXFixture(minted.Bundle, minted.Password, `  exportable    = true
  friendly_name = "tf-acc-pfx"
`)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckWindowsCertificateDestroy,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_certificate.test", "has_private_key", "true"),
					// The minted key is created -KeyExportPolicy Exportable
					// and the config sets exportable = true, so the observed
					// state must read back true (#562).
					resource.TestCheckResourceAttr("windows_certificate.test", "exportable", "true"),
					resource.TestCheckResourceAttr("windows_certificate.test", "thumbprint", minted.Thumbprint),
					resource.TestCheckResourceAttr("windows_certificate.test", "subject", minted.Subject),
					resource.TestCheckResourceAttr("windows_certificate.test", "pfx_wo_version", "1"),
				),
			},
			{
				// Import round-trip: the keyed certificate imports with
				// pfx_wo_version = 1, matching the configuration.
				// Exportability is observed on the host (#562), so the
				// imported exportable = true matches the configuration
				// and needs no ImportStateVerifyIgnore.
				ResourceName:      "windows_certificate.test",
				ImportState:       true,
				ImportStateId:     "LocalMachine/My/" + minted.Thumbprint,
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccWindowsCertificate_PFXECDSA — ECDSA PFX exportable convergence
// (#657): an exportable ECDSA key must read back exportable = true,
// survive import verify and converge; flipping the configuration to
// false must plan a replacement and converge on false. Regression
// coverage for the previous probe, which reported every CNG ECDSA key
// non-exportable.
func TestAccWindowsCertificate_PFXECDSA(t *testing.T) {
	testAccCertificatePreCheck(t)
	minted := testAccCertificateMint(t, "pfx-ecdsa", false)

	cfgTrue := testAccCertificatePFXFixture(minted.Bundle, minted.Password, `  exportable    = true
  friendly_name = "tf-acc-pfx-ecdsa"
`)
	cfgFalse := testAccCertificatePFXFixture(minted.Bundle, minted.Password, `  exportable    = false
  friendly_name = "tf-acc-pfx-ecdsa"
`)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckWindowsCertificateDestroy,
		Steps: []resource.TestStep{
			{
				Config: cfgTrue,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_certificate.test", "has_private_key", "true"),
					// The observed CNG ExportPolicy must read back
					// true so the follow-up plan is empty.
					resource.TestCheckResourceAttr("windows_certificate.test", "exportable", "true"),
					resource.TestCheckResourceAttr("windows_certificate.test", "thumbprint", minted.Thumbprint),
					resource.TestCheckResourceAttr("windows_certificate.test", "subject", minted.Subject),
					resource.TestCheckResourceAttr("windows_certificate.test", "pfx_wo_version", "1"),
				),
			},
			{
				// Import round-trip: the imported observed
				// exportable = true must match the configuration
				// (a probe-unknown import would record null and
				// fail verify).
				ResourceName:      "windows_certificate.test",
				ImportState:       true,
				ImportStateId:     "LocalMachine/My/" + minted.Thumbprint,
				ImportStateVerify: true,
			},
			{
				// Flipping exportable to false must surface a
				// non-empty (replacement) plan.
				Config:             cfgFalse,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: cfgFalse,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_certificate.test", "has_private_key", "true"),
					resource.TestCheckResourceAttr("windows_certificate.test", "exportable", "false"),
					resource.TestCheckResourceAttr("windows_certificate.test", "thumbprint", minted.Thumbprint),
					resource.TestCheckResourceAttr("windows_certificate.test", "pfx_wo_version", "1"),
				),
			},
		},
	})
}

// testAccCheckWindowsCertificatePFXMultiCleanup asserts the #651/#686
// already_exists outcome observable from Go: the pre-existing leaf is
// still stored WITH its private key (the cross-store keyed guard must
// never delete a key backing a stored certificate), and the extra
// bundle certificate was not stored by the failed create. The failed
// create's cleanup reporting (cleanup_failed_thumbprints /
// cleanup_unsupported_keys / cleanup_skipped_thumbprints in the error
// context) is asserted in
// TestAccWindowsCertificate_PFXMultiAlreadyExistsCleanup via a direct
// winclient Create, whose *CertificateError context resource.Test's
// ExpectError cannot capture. Direct key-container absence is not
// claimed by this Go test: no exported Go probe exists (winclient's
// Confirm-CertificateKeyAbsent is an unexported, RSA-only PowerShell
// helper inside the delete script, and key container names are
// opaque), so container absence on the host remains lab-scenario
// proof (PowerShell probe on LAB 203), not Go acceptance proof.
func testAccCheckWindowsCertificatePFXMultiCleanup(t *testing.T, minted testAccCertificateMinted) func(*terraform.State) error {
	t.Helper()
	return func(s *terraform.State) error {
		c, certs := accCertificateClient(t)
		defer func() { _ = c.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		leaf, err := certs.Read(ctx, "LocalMachine", "My", minted.Thumbprint)
		if err != nil {
			return fmt.Errorf("read pre-existing leaf %s: %w", minted.Thumbprint, err)
		}
		if leaf == nil {
			return fmt.Errorf("pre-existing leaf %s missing after failed create: guarded cleanup must not remove a stored certificate", minted.Thumbprint)
		}
		if !leaf.HasPrivateKey {
			return fmt.Errorf("pre-existing leaf %s lost its private key after failed create: guarded cleanup must not delete a key backing a stored certificate", minted.Thumbprint)
		}
		extra, err := certs.Read(ctx, "LocalMachine", "My", minted.ExtraThumbprint)
		if err != nil {
			return fmt.Errorf("read extra certificate %s: %w", minted.ExtraThumbprint, err)
		}
		if extra != nil {
			return fmt.Errorf("extra certificate %s unexpectedly present in the store after the failed create", minted.ExtraThumbprint)
		}
		return nil
	}
}

// TestAccWindowsCertificate_PFXMultiAlreadyExistsCleanup — #651/#686: a
// multi-keyed PFX bundle whose leaf thumbprint already exists in the
// store fails with already_exists. The failed create must leave the
// host as found: the persisted keys from the bundle Import are
// cleaned up under the cross-store keyed guard. Asserted from Go:
// the Terraform step fails with already_exists; a direct winclient
// Create of the same bundle reports the cleanup outcome in its error
// context (any cleanup_* entry must name the extra certificate,
// never the preserved leaf; no entries means the script reported
// clean cleanup — the script's own reporting, not independent
// container-absence proof); and after the failed creates the leaf
// is still stored with its private key while the extra certificate
// is absent from the store (CheckDestroy func). Direct key-container
// absence is deliberately left to the lab scenario: no exported Go
// probe exists, so this test must not be cited as container-absence
// proof.
func TestAccWindowsCertificate_PFXMultiAlreadyExistsCleanup(t *testing.T) {
	testAccCertificatePreCheck(t)
	minted := testAccCertificateMintPFXMulti(t)

	// Reporting assertion (#686 C3, Go-achievable half): drive the
	// same failed create directly through winclient so the typed
	// error context is observable in Go.
	func() {
		c, certs := accCertificateClient(t)
		defer func() { _ = c.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		pw := minted.Password
		_, err := certs.Create(ctx, winclient.CertificateInput{
			StoreLocation: "LocalMachine",
			StoreName:     "My",
			PFXBase64:     minted.Bundle,
			PFXPassword:   &pw,
		})
		if err == nil {
			t.Fatalf("direct Create of multi-cert PFX with existing leaf: want already_exists error, got nil")
		}
		var ce *winclient.CertificateError
		if !errors.As(err, &ce) {
			t.Fatalf("direct Create: want *winclient.CertificateError, got %T: %v", err, err)
		}
		if ce.Kind != winclient.CertificateErrorAlreadyExists {
			t.Fatalf("direct Create: kind = %q, want %q (context: %v)", ce.Kind, winclient.CertificateErrorAlreadyExists, ce.Context)
		}
		for _, k := range []string{"cleanup_failed_thumbprints", "cleanup_unsupported_keys", "cleanup_skipped_thumbprints"} {
			v, reported := ce.Context[k]
			if !reported {
				continue
			}
			t.Logf("direct Create already_exists context %s=%q", k, v)
			if !strings.Contains(v, minted.ExtraThumbprint) {
				t.Errorf("cleanup reporting %s=%q must name the extra certificate %s", k, v, minted.ExtraThumbprint)
			}
			if strings.Contains(v, minted.Thumbprint) {
				t.Errorf("cleanup reporting %s=%q must not name the preserved pre-existing leaf %s", k, v, minted.Thumbprint)
			}
		}
	}()

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckWindowsCertificatePFXMultiCleanup(t, minted),
		Steps: []resource.TestStep{
			{
				Config:      testAccCertificatePFXFixture(minted.Bundle, minted.Password, ""),
				ExpectError: regexp.MustCompile(`already_exists`),
			},
		},
	})
}

// TestAccWindowsCertificate_CurrentUserRootRefused pins the plan-time
// refusal of CurrentUser trusted-root stores end to end.
func TestAccWindowsCertificate_CurrentUserRootRefused(t *testing.T) {
	testAccCertificatePreCheck(t)
	minted := testAccCertificateMint(t, "pem", false)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "windows_certificate" "refused" {
  store_location = "CurrentUser"
  store_name     = "Root"
  certificate_pem = %q
}
`, minted.PEM),
				ExpectError: regexp.MustCompile(`trust anchors`),
			},
		},
	})
}
