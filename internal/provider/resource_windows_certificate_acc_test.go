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
	"sort"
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
	// LeafModulusB64 and ExtraModulusB64 are the base64 RSA public
	// moduli captured at mint time (multi-certificate PFX mints
	// only). The #686 container probe maps newly appeared keyset
	// container files to leaf/extra by modulus, so the mint must
	// supply target moduli without re-importing the bundle (a
	// persisting re-import would itself create the containers the
	// probe counts). Empty or the TFACC_MODULUS_UNREADABLE sentinel
	// means the probe is indeterminate and the test must fail, not
	// waive the container assertion.
	LeafModulusB64  string
	ExtraModulusB64 string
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
$leafMod = 'TFACC_MODULUS_UNREADABLE'
try { $leafMod = [Convert]::ToBase64String([Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($leaf).ExportParameters($false).Modulus) } catch { }
$extraMod = 'TFACC_MODULUS_UNREADABLE'
try { $extraMod = [Convert]::ToBase64String([Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($extra).ExportParameters($false).Modulus) } catch { }
[Console]::Out.WriteLine($leafMod)
[Console]::Out.WriteLine($extraMod)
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
	if len(lines) < 7 {
		t.Fatalf("mint output has %d lines, want leaf/extra thumbprint+subject/base64/moduli: %q", len(lines), stdout)
	}
	leafThumb, leafSubject := lines[len(lines)-7], lines[len(lines)-6]
	extraThumb, extraSubject := lines[len(lines)-5], lines[len(lines)-4]
	b64 := lines[len(lines)-3]
	leafModulus, extraModulus := lines[len(lines)-2], lines[len(lines)-1]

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
		LeafModulusB64:  leafModulus,
		ExtraModulusB64: extraModulus,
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

// --- #686 key-container probe (host PowerShell via winclient) ---
//
// testAccCertificateContainerSnapshot enumerates every container file
// in the four standard keyset directories (LocalMachine/CurrentUser x
// legacy-CSP RSA / CNG) on the target host. Legacy-CSP RSA files are
// fresh-opened by existing-file basename with a managed
// RSACryptoServiceProvider and their public modulus recorded — the
// same pure-managed primitive the provider's fresh-CSP route and
// managed absence proof use, proven on the lab host; only existing
// files are ever opened, so the probe creates no containers. CNG
// keyset files are listed by name only: this probe cannot read a CNG
// modulus without NCrypt enumeration, so any NEW CNG file is treated
// as indeterminate (see testAccClassifyNewContainers) and fails the
// test instead of being assumed absent or unrelated.
//
// The probe is a before/after snapshot diff: files already present
// at baseline (including the mint's own containers) are never
// counted; only files that appear after a failed create are mapped
// to leaf/extra by modulus. Any enumeration or parse failure is
// fatal (indeterminate), never a skip or a waiver.

type accCertContainerFile struct {
	Dir        string
	Name       string
	ModulusB64 string
}

const testAccCertificateContainerSnapshotScript = `
$ErrorActionPreference = 'Stop'
$tfaccDirs = @(
  @{ Key = 'LM-RSA'; Path = ([Environment]::GetFolderPath('CommonApplicationData') + '\Microsoft\Crypto\RSA\MachineKeys'); Rsa = $true; Machine = $true },
  @{ Key = 'LM-CNG'; Path = ([Environment]::GetFolderPath('CommonApplicationData') + '\Microsoft\Crypto\Keys'); Rsa = $false; Machine = $true },
  @{ Key = 'CU-RSA'; Path = ([Environment]::GetFolderPath('ApplicationData') + '\Microsoft\Crypto\RSA'); Rsa = $true; Machine = $false },
  @{ Key = 'CU-CNG'; Path = ([Environment]::GetFolderPath('ApplicationData') + '\Microsoft\Crypto\Keys'); Rsa = $false; Machine = $false }
)
foreach ($tfaccDir in $tfaccDirs) {
  if (-not [System.IO.Directory]::Exists($tfaccDir.Path)) { continue }
  $tfaccFiles = [System.IO.Directory]::GetFiles($tfaccDir.Path)
  foreach ($tfaccFile in $tfaccFiles) {
    $tfaccName = [System.IO.Path]::GetFileName($tfaccFile)
    $tfaccMod = ''
    if ($tfaccDir.Rsa) {
      try {
        $tfaccFlags = [Security.Cryptography.CspProviderFlags]::UseUserKeyStore
        if ($tfaccDir.Machine) { $tfaccFlags = [Security.Cryptography.CspProviderFlags]::UseMachineKeyStore }
        $tfaccCp = New-Object Security.Cryptography.CspParameters(1, 'Microsoft Strong Cryptographic Provider')
        $tfaccCp.KeyContainerName = $tfaccName
        $tfaccCp.Flags = $tfaccFlags
        $tfaccFresh = New-Object Security.Cryptography.RSACryptoServiceProvider($tfaccCp)
        $tfaccMod = [Convert]::ToBase64String($tfaccFresh.ExportParameters($false).Modulus)
        $tfaccFresh.Dispose()
      } catch { $tfaccMod = 'UNREADABLE' }
    }
    [Console]::Out.WriteLine($tfaccDir.Key + '|' + $tfaccName + '|' + $tfaccMod)
  }
}
`

func testAccCertificateContainerSnapshot(t *testing.T, c *winclient.Client) map[string]accCertContainerFile {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	stdout, stderr, err := c.RunPowerShell(ctx, testAccCertificateContainerSnapshotScript)
	if err != nil {
		t.Fatalf("container probe snapshot indeterminate (RunPowerShell failed, refusing to waive the container assertion): %v (stderr: %s)", err, stderr)
	}
	snap := make(map[string]accCertContainerFile)
	for _, l := range strings.Split(strings.ReplaceAll(stdout, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(l)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) != 3 {
			t.Fatalf("container probe snapshot indeterminate (unparseable line %q, refusing to waive the container assertion)", line)
		}
		f := accCertContainerFile{Dir: parts[0], Name: parts[1], ModulusB64: parts[2]}
		snap[f.Dir+"/"+f.Name] = f
	}
	return snap
}

// testAccClassifyNewContainers maps files that appeared between the
// before and after snapshots to leaf/extra by public modulus.
// New legacy-CSP files whose modulus cannot be read, and any new
// CNG-keyset file (whose modulus this probe cannot read), are
// reported as unmapped: the caller must fail on them, never assume
// they are absent or unrelated. New RSA files whose modulus was
// positively read and matches NEITHER leaf nor extra ("otherFiles")
// are returned separately and deliberately only logged by the
// caller — a documented exclusion, not an unconditional assertion:
// the failed create imports only leaf and extra keys, so a
// positively-other modulus cannot be leakage from this bundle, and
// on a shared lab host an unrelated concurrent process can create
// such a container inside the probe window. Failing on otherFiles
// would false-fail the #686 assertion for host activity the
// provider under test did not cause. The unconditional part of the
// probe is scoped accordingly: extra containers, leaf-duplicate
// containers and unmapped/indeterminate files are always asserted
// (absent-or-reported, or fail); otherFiles are the sole logged
// exclusion.
func testAccClassifyNewContainers(before, after map[string]accCertContainerFile, leafModulusB64, extraModulusB64 string) (extraFiles, leafFiles, unmapped, otherFiles []string) {
	keys := make([]string, 0, len(after))
	for k := range after {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, existed := before[k]; existed {
			continue
		}
		f := after[k]
		switch f.Dir {
		case "LM-RSA", "CU-RSA":
			switch f.ModulusB64 {
			case "", "UNREADABLE":
				unmapped = append(unmapped, k+" (unreadable modulus)")
			case extraModulusB64:
				extraFiles = append(extraFiles, k)
			case leafModulusB64:
				leafFiles = append(leafFiles, k)
			default:
				otherFiles = append(otherFiles, k)
			}
		default:
			unmapped = append(unmapped, k+" (CNG keyset file: modulus not readable by this probe)")
		}
	}
	return extraFiles, leafFiles, unmapped, otherFiles
}

// testAccCleanupContextKeyReportsThumb reports whether one cleanup
// context entry names the thumbprint. Entries are comma-separated;
// cleanup_unsupported_keys entries carry a "=TYPE" suffix.
func testAccCleanupContextKeyReportsThumb(ctx map[string]string, key, thumb string) bool {
	v, ok := ctx[key]
	if !ok {
		return false
	}
	for _, entry := range strings.Split(v, ",") {
		entry = strings.TrimSpace(entry)
		if entry == thumb || strings.HasPrefix(entry, thumb+"=") {
			return true
		}
	}
	return false
}

func testAccCleanupContextReportsThumb(ctx map[string]string, thumb string) bool {
	for _, key := range []string{"cleanup_failed_thumbprints", "cleanup_unsupported_keys", "cleanup_skipped_thumbprints"} {
		if testAccCleanupContextKeyReportsThumb(ctx, key, thumb) {
			return true
		}
	}
	return false
}

// testAccCertificateCleanupProbe carries the pre-create snapshot and
// the direct-Create cleanup reporting into CheckDestroy, where the
// cumulative container delta across both failed creates (direct +
// Terraform step) is asserted.
type testAccCertificateCleanupProbe struct {
	before        map[string]accCertContainerFile
	reportedExtra bool
	reportedLeaf  bool
}

// testAccCheckWindowsCertificatePFXMultiCleanup asserts the #651/#686
// already_exists outcome observable from Go: the
// pre-existing leaf is still stored WITH its private key (the
// cross-store keyed guard must never delete a key backing a stored
// certificate), the extra bundle certificate is absent from every
// probed store (a missing probed store, store_not_found, counts as
// absent for the extra probes only), and the cumulative
// key-container delta across both failed creates (direct winclient
// Create + Terraform step) contains no extra container and no leaf
// duplicate container that the direct Create's cleanup context did
// not report by thumbprint. That container assertion is
// unconditional for extra / leaf-duplicate / unmapped-indeterminate
// files; new RSA files with a positively-read modulus matching
// neither leaf nor extra are the documented logged exclusion (see
// testAccClassifyNewContainers). A probe that cannot determine a
// new file's owner fails here instead of waiving the assertion.
// Limitation, stated honestly: resource.Test's
// ExpectError cannot capture the Terraform step's diagnostic detail,
// so reporting evidence for the Terraform leg comes from the direct
// leg over the identical bundle and code path; the TF-leg reporting
// trace on a real host remains lab-scenario proof (Step 4).
func testAccCheckWindowsCertificatePFXMultiCleanup(t *testing.T, minted testAccCertificateMinted, probe *testAccCertificateCleanupProbe) func(*terraform.State) error {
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
		for _, store := range []struct{ location, name string }{
			{"LocalMachine", "My"},
			{"LocalMachine", "CA"},
			{"CurrentUser", "My"},
		} {
			extra, err := certs.Read(ctx, store.location, store.name, minted.ExtraThumbprint)
			if err != nil {
				// A missing store (store_not_found) cannot contain
				// the extra certificate, so for these extra-absence
				// probes only it counts as absent: hosts lacking
				// e.g. the LocalMachine/CA or CurrentUser/My store
				// path must not false-fail CheckDestroy. Every other
				// error still fails, and the leaf read above (from
				// LocalMachine/My) keeps its strict any-error-fails
				// contract.
				if winclient.IsCertificateError(err, winclient.CertificateErrorStoreNotFound) {
					t.Logf("extra probe %s/%s: store_not_found counts as absent for %s: %v", store.location, store.name, minted.ExtraThumbprint, err)
					continue
				}
				return fmt.Errorf("read extra certificate %s in %s/%s: %w", minted.ExtraThumbprint, store.location, store.name, err)
			}
			if extra != nil {
				return fmt.Errorf("extra certificate %s unexpectedly present in %s/%s after the failed create", minted.ExtraThumbprint, store.location, store.name)
			}
		}

		// Cumulative container assertion (#686 C3): files that
		// appeared since the pre-create baseline across BOTH failed
		// creates must be absent, or present AND reported by
		// thumbprint in the direct Create's cleanup context. This
		// is unconditional for extra and leaf-duplicate containers
		// and for indeterminate (unmapped) files, which return an
		// error here, never a waiver. The sole exclusion is
		// otherFiles — new RSA containers whose read modulus
		// positively matches neither leaf nor extra: logged below,
		// not failed (documented rationale in
		// testAccClassifyNewContainers).
		after := testAccCertificateContainerSnapshot(t, c)
		extraFiles, leafFiles, unmapped, otherFiles := testAccClassifyNewContainers(probe.before, after, minted.LeafModulusB64, minted.ExtraModulusB64)
		t.Logf("container probe cumulative: new extra=%v new leaf duplicate=%v unmapped=%v other-modulus-excluded(logged-only)=%v reportedExtra=%v reportedLeaf=%v",
			extraFiles, leafFiles, unmapped, otherFiles, probe.reportedExtra, probe.reportedLeaf)
		if len(unmapped) > 0 {
			return fmt.Errorf("container probe indeterminate after failed creates: cannot map new container file(s) %v to leaf/extra by modulus (refusing to waive the container-absence assertion)", unmapped)
		}
		if len(extraFiles) > 0 && !probe.reportedExtra {
			return fmt.Errorf("extra key container(s) %v present after failed creates and not reported by thumbprint %s in any cleanup_* context entry (present and unreported)", extraFiles, minted.ExtraThumbprint)
		}
		if len(leafFiles) > 0 && !probe.reportedLeaf {
			return fmt.Errorf("leaf duplicate key container(s) %v present after failed creates and not reported by thumbprint %s in any cleanup_* context entry (present and unreported)", leafFiles, minted.Thumbprint)
		}
		return nil
	}
}

// TestAccWindowsCertificate_PFXMultiAlreadyExistsCleanup — #651/#686: a
// multi-keyed PFX bundle whose leaf thumbprint already exists in the
// store fails with already_exists. The failed create must leave the
// host as found: the persisted keys from the bundle Import are
// cleaned up under the cross-store keyed guard. Asserted from Go
// (#686 C3), unconditionally for the extra container, the leaf
// duplicate container and any indeterminate (unmapped) new file —
// the sole logged exclusion is new RSA containers whose read
// modulus positively matches neither leaf nor extra (otherFiles:
// unrelated host activity; the failed create imports only leaf and
// extra — see testAccClassifyNewContainers): the Terraform step fails with
// already_exists; a direct winclient Create of the same bundle
// reports its cleanup outcome in the typed error context; a host
// container probe (PowerShell via winclient, before/after snapshot
// diff mapped by public modulus) proves the extra container is
// ABSENT or present-and-reported by thumbprint, and likewise for
// the guard-protected leaf duplicate container; and after the
// failed creates the leaf is still stored with its private key
// while the extra certificate is absent from the probed stores
// (CheckDestroy func, which re-asserts the cumulative container
// delta). What this test does NOT claim: a new CNG-keyset container
// file cannot be modulus-mapped by this probe, so one appearing
// fails the test as indeterminate rather than passing as absent;
// new RSA containers with a positively-read other modulus are
// logged as otherFiles and do not fail the test (the documented
// exclusion above — they cannot be this bundle's leaf/extra keys,
// and unrelated activity on a shared lab host must not false-fail
// the #686 assertion); and the Terraform step's own diagnostic reporting is not captured
// (ExpectError cannot see it), so TF-leg reporting evidence comes
// from the direct leg over the identical bundle/code path — the
// recorded lab trace remains the TF-leg host proof (Step 4).
func TestAccWindowsCertificate_PFXMultiAlreadyExistsCleanup(t *testing.T) {
	testAccCertificatePreCheck(t)
	minted := testAccCertificateMintPFXMulti(t)

	if minted.LeafModulusB64 == "" || minted.LeafModulusB64 == "TFACC_MODULUS_UNREADABLE" ||
		minted.ExtraModulusB64 == "" || minted.ExtraModulusB64 == "TFACC_MODULUS_UNREADABLE" {
		t.Fatalf("mint did not capture leaf/extra RSA moduli (leaf=%q extra=%q): container probe indeterminate, refusing to waive the container assertion",
			minted.LeafModulusB64, minted.ExtraModulusB64)
	}

	// Baseline snapshot before any failed create: mint containers
	// are part of the baseline and never counted as leakage.
	probe := &testAccCertificateCleanupProbe{}
	func() {
		c, _ := accCertificateClient(t)
		defer func() { _ = c.Close() }()
		probe.before = testAccCertificateContainerSnapshot(t, c)
	}()

	// Direct-leg assertion (#686 C3): drive the same failed create
	// through winclient so the typed error context is observable,
	// then prove the container outcome against that reporting —
	// extra and leaf-duplicate containers must each be absent or
	// reported by thumbprint. No reporting entry for those mapped
	// containers is ever taken on faith without the container
	// probe, and no present extra/leaf-duplicate/unmapped container
	// is ever waived without reporting; new RSA containers with a
	// positively-read other modulus (otherFiles) are the documented
	// logged exclusion (they cannot be this bundle's keys).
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
			if v, reported := ce.Context[k]; reported {
				t.Logf("direct Create already_exists context %s=%q", k, v)
			}
		}
		probe.reportedExtra = testAccCleanupContextReportsThumb(ce.Context, minted.ExtraThumbprint)
		probe.reportedLeaf = testAccCleanupContextReportsThumb(ce.Context, minted.Thumbprint)
		// The guard-protected pre-existing leaf belongs in
		// cleanup_skipped (its duplicate container is preserved
		// by the pubkey guard, F02), never in failed/unsupported:
		// naming it there would mean cleanup tried to delete a
		// key backing a stored certificate.
		for _, k := range []string{"cleanup_failed_thumbprints", "cleanup_unsupported_keys"} {
			if testAccCleanupContextKeyReportsThumb(ce.Context, k, minted.Thumbprint) {
				t.Errorf("cleanup reporting %s must not name the preserved pre-existing leaf %s (guard-protected duplicates belong in cleanup_skipped)", k, minted.Thumbprint)
			}
		}

		after := testAccCertificateContainerSnapshot(t, c)
		extraFiles, leafFiles, unmapped, otherFiles := testAccClassifyNewContainers(probe.before, after, minted.LeafModulusB64, minted.ExtraModulusB64)
		t.Logf("container probe after direct Create: new extra=%v new leaf duplicate=%v unmapped=%v other-modulus-excluded(logged-only)=%v reportedExtra=%v reportedLeaf=%v",
			extraFiles, leafFiles, unmapped, otherFiles, probe.reportedExtra, probe.reportedLeaf)
		if len(unmapped) > 0 {
			t.Fatalf("container probe indeterminate after direct Create: cannot map new container file(s) %v to leaf/extra by modulus (refusing to waive the container-absence assertion)", unmapped)
		}
		if len(extraFiles) > 0 && !probe.reportedExtra {
			t.Errorf("extra key container(s) %v present after direct Create and not reported by thumbprint %s in any cleanup_* context entry (present and unreported)", extraFiles, minted.ExtraThumbprint)
		}
		if len(leafFiles) > 0 && !probe.reportedLeaf {
			t.Errorf("leaf duplicate key container(s) %v present after direct Create and not reported by thumbprint %s in any cleanup_* context entry (present and unreported)", leafFiles, minted.Thumbprint)
		}
	}()

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckWindowsCertificatePFXMultiCleanup(t, minted, probe),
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
