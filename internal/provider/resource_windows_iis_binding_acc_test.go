//go:build acceptance

// Package provider — acceptance tests for windows_iis_binding.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME + at least one credential env var
//   - A Windows target with SSH enabled and IIS installed (Web-Server). The
//     accEnsureIIS helper (shared with the windows_iis_app_pool suite)
//     installs the feature when it is missing.
//
// Every test uses a dedicated site name so parallel runs never collide,
// and destroys what it creates (bindings are removed on destroy; the
// CheckDestroy assertion below verifies the binding is gone afterwards).
// The https test mints throwaway self-signed certificates directly into
// Cert:\LocalMachine\My (private key included) so the binding can
// reference a real thumbprint; the mint helper removes them in t.Cleanup
// after the binding is destroyed.
package provider

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func testAccIISBindingPreCheck(t *testing.T) {
	t.Helper()
	testAccIISSitePreCheck(t)
}

// testAccCheckIISBindingDestroy asserts every managed binding is gone from IIS.
func testAccCheckIISBindingDestroy(s *terraform.State) error {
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
	bindings := winclient.NewIISBindingClient(c)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "windows_iis_binding" {
			continue
		}
		site, proto, bi, err := winclient.ParseIISBindingID(rs.Primary.ID)
		if err != nil {
			return fmt.Errorf("destroy check for %s: %w", rs.Primary.ID, err)
		}
		got, err := bindings.Read(ctx, site, proto, bi)
		if err != nil {
			return fmt.Errorf("destroy check for %s: %w", rs.Primary.ID, err)
		}
		if got != nil {
			return fmt.Errorf("IIS binding %s still present after destroy", rs.Primary.ID)
		}
	}
	return nil
}

// testAccIISBindingSiteBlock renders a zero-binding site for the binding to attach to.
func testAccIISBindingSiteBlock(site string) string {
	return fmt.Sprintf(`
resource "windows_iis_site" "host" {
  name          = %[1]q
  physical_path = "C:\\inetpub\\wwwroot"
}
`, site)
}

// TestAccWindowsIISBinding_Basic — http binding lifecycle: create with a
// canonical identity, drift-free re-plan, import round-trip.
func TestAccWindowsIISBinding_Basic(t *testing.T) {
	testAccIISBindingPreCheck(t)
	accEnsureIIS(t)

	const site = "tf-acc-bind-basic"
	config := testAccIISBindingSiteBlock(site) + `
resource "windows_iis_binding" "http" {
  site_name   = windows_iis_site.host.name
  protocol    = "http"
  ip_address  = "*"
  port        = 18081
  host_header = "tf-acc-bind.example.com"
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckIISBindingDestroy,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_iis_binding.http", "id", site+"|http|*:18081:tf-acc-bind.example.com"),
					resource.TestCheckResourceAttr("windows_iis_binding.http", "binding_information", "*:18081:tf-acc-bind.example.com"),
					resource.TestCheckResourceAttr("windows_iis_binding.http", "protocol", "http"),
					resource.TestCheckResourceAttr("windows_iis_binding.http", "port", "18081"),
				),
			},
			{
				Config:   config,
				PlanOnly: true,
			},
			{
				ResourceName:      "windows_iis_binding.http",
				ImportState:       true,
				ImportStateId:     site + "|http|*:18081:tf-acc-bind.example.com",
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccWindowsIISBinding_HTTPUpdateReplaces — identity attributes are
// ForceNew: changing the host header replaces the binding.
func TestAccWindowsIISBinding_HTTPUpdateReplaces(t *testing.T) {
	testAccIISBindingPreCheck(t)
	accEnsureIIS(t)

	const site = "tf-acc-bind-replace"
	host1 := "tf-acc-replace-a.example.com"
	host2 := "tf-acc-replace-b.example.com"
	config := func(host string) string {
		return testAccIISBindingSiteBlock(site) + fmt.Sprintf(`
resource "windows_iis_binding" "http" {
  site_name   = windows_iis_site.host.name
  protocol    = "http"
  port        = 18082
  host_header = %q
}
`, host)
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckIISBindingDestroy,
		Steps: []resource.TestStep{
			{
				Config: config(host1),
				Check: resource.TestCheckResourceAttr(
					"windows_iis_binding.http", "binding_information", "*:18082:"+host1),
			},
			{
				Config: config(host2),
				Check: resource.TestCheckResourceAttr(
					"windows_iis_binding.http", "binding_information", "*:18082:"+host2),
			},
		},
	})
}

// TestAccWindowsIISBinding_HTTPSRotation — https binding with SNI plus a
// certificate, then an in-place certificate rotation to a second minted
// certificate (no replacement).
func TestAccWindowsIISBinding_HTTPSRotation(t *testing.T) {
	testAccIISBindingPreCheck(t)
	accEnsureIIS(t)

	cert1 := testAccCertificateMint(t, "pem", true)
	cert2 := testAccCertificateMint(t, "pem", true)

	const site = "tf-acc-bind-https"
	host := "tf-acc-https.example.com"
	config := func(thumb string) string {
		return testAccIISBindingSiteBlock(site) + fmt.Sprintf(`
resource "windows_iis_binding" "https" {
  site_name              = windows_iis_site.host.name
  protocol               = "https"
  port                   = 18443
  host_header            = %q
  require_sni            = true
  certificate_thumbprint = %q
}
`, host, thumb)
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckIISBindingDestroy,
		Steps: []resource.TestStep{
			{
				Config: config(cert1.Thumbprint),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_iis_binding.https", "binding_information", "*:18443:"+host),
					resource.TestCheckResourceAttr("windows_iis_binding.https", "require_sni", "true"),
					resource.TestCheckResourceAttr("windows_iis_binding.https", "certificate_thumbprint", cert1.Thumbprint),
				),
			},
			{
				Config: config(cert2.Thumbprint),
				Check: resource.TestCheckResourceAttr(
					"windows_iis_binding.https", "certificate_thumbprint", cert2.Thumbprint),
			},
		},
	})
}

// testAccCheckIISBindingCertificateStillBound reads one binding back
// through winclient and asserts it still carries the given certificate
// thumbprint (used after a rejected detach attempt — in the restore
// step's PreConfig and as a final-state check, #661).
func testAccCheckIISBindingCertificateStillBound(site, protocol, bindingInformation, thumb string) func(*terraform.State) error {
	return func(_ *terraform.State) error {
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
		bindings := winclient.NewIISBindingClient(c)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		got, err := bindings.Read(ctx, site, protocol, bindingInformation)
		if err != nil {
			return fmt.Errorf("read binding %s|%s|%s: %w", site, protocol, bindingInformation, err)
		}
		if got == nil {
			return fmt.Errorf("IIS binding %s|%s|%s no longer exists", site, protocol, bindingInformation)
		}
		if got.CertificateThumbprint != thumb {
			return fmt.Errorf("IIS binding %s|%s|%s certificate_thumbprint = %q, want still bound %q", site, protocol, bindingInformation, got.CertificateThumbprint, thumb)
		}
		return nil
	}
}

// TestAccWindowsIISBinding_HTTPSDetachRejected — an https binding whose
// certificate comes from a counted windows_certificate: toggling the
// count to zero would resolve certificate_thumbprint to null and detach
// the last certificate, which #661 rejects ("https needs a certificate")
// instead of applying a certless https binding. The binding must still
// carry its certificate afterwards (verified by a direct read-back in
// the restore step's PreConfig — after the rejected step, before the
// restore apply — proving the thumbprint was unchanged on the host
// through the rejection). The PFX mint carries a private key, as the
// binding requires.
func TestAccWindowsIISBinding_HTTPSDetachRejected(t *testing.T) {
	testAccIISBindingPreCheck(t)
	accEnsureIIS(t)

	minted := testAccCertificateMint(t, "pfx", false)

	const site = "tf-acc-bind-detach"
	host := "tf-acc-detach.example.com"
	config := func(certCount int) string {
		return testAccIISBindingSiteBlock(site) + fmt.Sprintf(`
resource "windows_certificate" "cert" {
  count             = %d
  pfx_base64_wo     = %q
  pfx_password_wo   = %q
  pfx_wo_version    = 1
}

resource "windows_iis_binding" "https" {
  site_name              = windows_iis_site.host.name
  protocol               = "https"
  port                   = 18444
  host_header            = %q
  require_sni            = true
  certificate_thumbprint = length(windows_certificate.cert) > 0 ? windows_certificate.cert[0].thumbprint : null
}
`, certCount, minted.Bundle, minted.Password, host)
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			if err := testAccCheckIISBindingDestroy(s); err != nil {
				return err
			}
			return testAccCheckWindowsCertificateDestroy(s)
		},
		Steps: []resource.TestStep{
			{
				Config: config(1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_iis_binding.https", "binding_information", "*:18444:"+host),
					resource.TestCheckResourceAttr("windows_iis_binding.https", "certificate_thumbprint", minted.Thumbprint),
				),
			},
			{
				// Count toggle to zero: the thumbprint resolves to
				// null and the detach of the last https certificate
				// is rejected instead of applied.
				Config:      config(0),
				ExpectError: regexp.MustCompile(`https needs a certificate`),
			},
			{
				// Restore the certificate. PreConfig runs before the
				// restore apply, after the rejected step: the
				// read-back there proves the thumbprint was unchanged
				// on the host through the rejection (a
				// detach-then-error regression would fail here,
				// before the restore apply could mask it). The
				// final-state check below re-verifies it afterwards.
				Config: config(1),
				PreConfig: func() {
					if err := testAccCheckIISBindingCertificateStillBound(site, "https", "*:18444:"+host, minted.Thumbprint)(nil); err != nil {
						t.Fatalf("binding must still carry its certificate after the rejected detach step: %v", err)
					}
				},
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_iis_binding.https", "certificate_thumbprint", minted.Thumbprint),
					testAccCheckIISBindingCertificateStillBound(site, "https", "*:18444:"+host, minted.Thumbprint),
				),
			},
		},
	})
}

// TestAccWindowsIISBinding_NonCanonicalSpelling — a mixed-case host header
// is accepted at create (no "Provider produced invalid plan": a known
// configured value can never be rewritten at plan time without prior
// state) and stays drift-free: the configured spelling is preserved in
// state while the canonical form lives in binding_information and id
// (aggressive CLI campaign, 2026-11-17).
func TestAccWindowsIISBinding_NonCanonicalSpelling(t *testing.T) {
	testAccIISBindingPreCheck(t)
	accEnsureIIS(t)

	const site = "tf-acc-bind-spelling"
	const host = "TF-Acc-Mixed-Case.Example.COM"
	config := testAccIISBindingSiteBlock(site) + fmt.Sprintf(`
resource "windows_iis_binding" "http" {
  site_name   = windows_iis_site.host.name
  protocol    = "http"
  ip_address  = "*"
  port        = 18084
  host_header = %q
}
`, host)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckIISBindingDestroy,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_iis_binding.http", "host_header", host),
					resource.TestCheckResourceAttr("windows_iis_binding.http", "binding_information", "*:18084:tf-acc-mixed-case.example.com"),
					resource.TestCheckResourceAttr("windows_iis_binding.http", "id", site+"|http|*:18084:tf-acc-mixed-case.example.com"),
				),
			},
			{
				Config:   config,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsIISBinding_Conflict — the same listener on two sites is a
// conflict error naming the other site.
func TestAccWindowsIISBinding_Conflict(t *testing.T) {
	testAccIISBindingPreCheck(t)
	accEnsureIIS(t)

	const siteA = "tf-acc-bind-conf-a"
	const siteB = "tf-acc-bind-conf-b"
	config := testAccIISBindingSiteBlock(siteA) + fmt.Sprintf(`
resource "windows_iis_site" "other" {
  name          = %[1]q
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "first" {
  site_name   = windows_iis_site.host.name
  protocol    = "http"
  port        = 18083
  host_header = "tf-acc-conflict.example.com"
}

resource "windows_iis_binding" "second" {
  site_name   = windows_iis_site.other.name
  protocol    = "http"
  port        = 18083
  host_header = "tf-acc-conflict.example.com"
}
`, siteB)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckIISBindingDestroy,
		Steps: []resource.TestStep{
			{
				Config:      config,
				ExpectError: regexp.MustCompile(`(?i)conflict`),
			},
		},
	})
}

// testAccCheckIISBindingSslFlags reads one binding back through winclient
// and asserts its observed sslFlags (#632): the Terraform schema exposes
// only require_sni (bit 0), so the unmanaged bits above bit 0 can only be
// verified host-side, never through state alone.
func testAccCheckIISBindingSslFlags(site, protocol, bindingInformation string, want int64) func(*terraform.State) error {
	return func(_ *terraform.State) error {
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
		bindings := winclient.NewIISBindingClient(c)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		got, err := bindings.Read(ctx, site, protocol, bindingInformation)
		if err != nil {
			return fmt.Errorf("read binding %s|%s|%s: %w", site, protocol, bindingInformation, err)
		}
		if got == nil {
			return fmt.Errorf("IIS binding %s|%s|%s no longer exists", site, protocol, bindingInformation)
		}
		if got.SslFlags != want {
			return fmt.Errorf("IIS binding %s|%s|%s sslFlags = %d, want %d (#632)", site, protocol, bindingInformation, got.SslFlags, want)
		}
		return nil
	}
}

// testAccSetIISBindingSslFlags changes one binding's sslFlags out-of-band
// (direct applicationHost.config edit, the same mechanism the provider's
// own XML fallback uses) and then polls the winclient Read until the host
// reports the new value. It fails loud when the mutation never becomes
// visible — a scenario that cannot set up sslFlags=3 must fail, never
// waive the precondition (#632). All interpolated values are test-owned
// constants with a safe charset (no quotes or $ sequences).
func testAccSetIISBindingSslFlags(t *testing.T, site, bindingInformation string, flags int64) {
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
	defer func() { _ = c.Close() }()

	script := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$cfgPath = Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config'
[xml]$cfgXml = Get-Content -Path $cfgPath -Raw -ErrorAction Stop
$siteNode = @($cfgXml.configuration.'system.applicationHost'.sites.site | Where-Object { $_.name -eq '%s' }) | Select-Object -First 1
if (-not $siteNode) { throw 'test site not found in applicationHost.config' }
$found = $false
foreach ($be in @($siteNode.bindings.binding)) {
  if ([string]$be.protocol -eq 'https' -and [string]$be.bindingInformation -eq '%s') {
    $be.SetAttribute('sslFlags', '%d')
    $found = $true
    break
  }
}
if (-not $found) { throw 'test binding not found in applicationHost.config' }
$cfgXml.Save($cfgPath)
[Console]::Out.WriteLine('TFACC_SSLFLAGS_SET')
`, site, bindingInformation, flags)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	stdout, stderr, err := c.RunPowerShell(ctx, script)
	if err != nil {
		t.Fatalf("set sslFlags=%d out-of-band: %v (stderr: %s)", flags, err, stderr)
	}
	if !regexp.MustCompile(`TFACC_SSLFLAGS_SET`).MatchString(stdout) {
		t.Fatalf("set sslFlags=%d out-of-band: marker missing from output %q (stderr: %s)", flags, stdout, stderr)
	}

	// Poll: WAS reloads applicationHost.config asynchronously after the
	// file save, so the new value may take a few seconds to become
	// visible. Bounded at ~60s; expiry fails loud (no waiver).
	bindings := winclient.NewIISBindingClient(c)
	readCtx, readCancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer readCancel()
	for {
		got, rerr := bindings.Read(readCtx, site, "https", bindingInformation)
		if rerr == nil && got != nil && got.SslFlags == flags {
			return
		}
		if readCtx.Err() != nil {
			t.Fatalf("sslFlags=%d never became visible on the host (last read %+v, err %v) (#632 precondition)", flags, got, rerr)
		}
		select {
		case <-readCtx.Done():
		case <-time.After(2 * time.Second):
		}
	}
}

// TestAccWindowsIISBinding_PreservesUnmanagedSslFlags — #632 C2: a binding
// whose observed sslFlags carry unmanaged bits above bit 0 (here bit 1,
// the central-certificate-store bit, sslFlags=3) keeps them across an
// in-place certificate rotation (still 3 with require_sni=true), and
// toggling require_sni off drops only bit 0 (sslFlags=2, not 0). The
// sslFlags=3 precondition is created out-of-band between steps (the
// resource intentionally exposes no ssl_flags attribute to write it
// with) and verified host-side before the update runs.
func TestAccWindowsIISBinding_PreservesUnmanagedSslFlags(t *testing.T) {
	testAccIISBindingPreCheck(t)
	accEnsureIIS(t)

	cert1 := testAccCertificateMint(t, "pem", true)
	cert2 := testAccCertificateMint(t, "pem", true)

	const site = "tf-acc-bind-sslflags"
	host := "tf-acc-sslflags.example.com"
	bindingInfo := "*:18445:" + host
	config := func(thumb string, sni bool) string {
		return testAccIISBindingSiteBlock(site) + fmt.Sprintf(`
resource "windows_iis_binding" "https" {
  site_name              = windows_iis_site.host.name
  protocol               = "https"
  port                   = 18445
  host_header            = %q
  require_sni            = %t
  certificate_thumbprint = %q
}
`, host, sni, thumb)
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckIISBindingDestroy,
		Steps: []resource.TestStep{
			{
				// Create writes exactly the managed bit (#632 C4):
				// require_sni=true on a new binding is sslFlags=1.
				Config: config(cert1.Thumbprint, true),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_iis_binding.https", "require_sni", "true"),
					resource.TestCheckResourceAttr("windows_iis_binding.https", "certificate_thumbprint", cert1.Thumbprint),
					testAccCheckIISBindingSslFlags(site, "https", bindingInfo, 1),
				),
			},
			{
				// PreConfig sets sslFlags=3 out-of-band (and verifies
				// it host-side) before the refresh; the certificate
				// rotation then updates in place and must keep 3.
				Config: config(cert2.Thumbprint, true),
				PreConfig: func() {
					testAccSetIISBindingSslFlags(t, site, bindingInfo, 3)
				},
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_iis_binding.https", "certificate_thumbprint", cert2.Thumbprint),
					resource.TestCheckResourceAttr("windows_iis_binding.https", "require_sni", "true"),
					testAccCheckIISBindingSslFlags(site, "https", bindingInfo, 3),
				),
			},
			{
				// Toggling require_sni off drops only bit 0: the
				// unmanaged bit survives, so sslFlags=2 (not 0).
				Config: config(cert2.Thumbprint, false),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_iis_binding.https", "require_sni", "false"),
					resource.TestCheckResourceAttr("windows_iis_binding.https", "certificate_thumbprint", cert2.Thumbprint),
					testAccCheckIISBindingSslFlags(site, "https", bindingInfo, 2),
				),
			},
		},
	})
}

// TestAccWindowsIISBinding_Lockout — binding the SSH management port is a
// would_lock_out refusal before anything is applied.
func TestAccWindowsIISBinding_Lockout(t *testing.T) {
	testAccIISBindingPreCheck(t)
	accEnsureIIS(t)

	cfg := winclient.Config{Timeout: 60 * time.Second}
	if err := winclient.ResolveFromEnv(&cfg, nil); err != nil {
		t.Fatalf("winclient.ResolveFromEnv: %v", err)
	}
	sshPort := cfg.Port
	if sshPort <= 0 || sshPort > 65535 {
		sshPort = 22
	}

	const site = "tf-acc-bind-lock"
	config := testAccIISBindingSiteBlock(site) + fmt.Sprintf(`
resource "windows_iis_binding" "ssh" {
  site_name = windows_iis_site.host.name
  protocol  = "http"
  port      = %d
}
`, sshPort)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckIISBindingDestroy,
		Steps: []resource.TestStep{
			{
				Config:      config,
				ExpectError: regexp.MustCompile(`would_lock_out`),
			},
		},
	})
}

// testAccReadIISBindingSslFlagsXML reads one binding's sslFlags attribute
// directly from applicationHost.config on the target (raw XML, independent
// of the WebAdministration object model and of any client Read). It
// returns the parsed attribute value and whether the matching <binding>
// element exists; a present element whose sslFlags attribute is missing
// or unparseable reports flags -1 so callers fail loud instead of reading
// it as 0. Site and bindingInformation are test-owned constants with a
// safe charset (no quotes or $ sequences), matched exactly like
// testAccSetIISBindingSslFlags matches them.
func testAccReadIISBindingSslFlagsXML(ctx context.Context, c *winclient.Client, site, bindingInformation string) (int64, bool, error) {
	script := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$cfgPath = Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config'
[xml]$cfgXml = Get-Content -Path $cfgPath -Raw -ErrorAction Stop
$siteNode = @($cfgXml.configuration.'system.applicationHost'.sites.site | Where-Object { $_.name -eq '%s' }) | Select-Object -First 1
if (-not $siteNode) {
  [Console]::Out.WriteLine('TFACC_SSLFLAGS_XML_NOTFOUND')
} else {
  $found = $false
  foreach ($be in @($siteNode.bindings.binding)) {
    if ([string]$be.protocol -eq 'https' -and [string]$be.bindingInformation -eq '%s') {
      [Console]::Out.WriteLine('TFACC_SSLFLAGS_XML=' + [string]$be.GetAttribute('sslFlags'))
      $found = $true
      break
    }
  }
  if (-not $found) { [Console]::Out.WriteLine('TFACC_SSLFLAGS_XML_NOTFOUND') }
}
`, site, bindingInformation)
	stdout, stderr, err := c.RunPowerShell(ctx, script)
	if err != nil {
		return -1, false, fmt.Errorf("read sslFlags from applicationHost.config: %w (stderr: %s)", err, stderr)
	}
	if strings.Contains(stdout, "TFACC_SSLFLAGS_XML_NOTFOUND") {
		return -1, false, nil
	}
	m := regexp.MustCompile(`TFACC_SSLFLAGS_XML=(-?\d*)`).FindStringSubmatch(stdout)
	if m == nil {
		return -1, false, fmt.Errorf("sslFlags XML marker missing from output %q (stderr: %s)", stdout, stderr)
	}
	if m[1] == "" {
		return -1, true, nil
	}
	n, perr := strconv.ParseInt(m[1], 10, 64)
	if perr != nil {
		return -1, true, fmt.Errorf("parse sslFlags XML attribute %q: %w", m[1], perr)
	}
	return n, true, nil
}

// testAccNilRequireSNISite is the disposable site of the #632 C3 probe
// (TestAccWindowsIISBinding_NilRequireSNIPreservesSslFlags); the XML
// assertion helper below is specific to that probe's single site.
const testAccNilRequireSNISite = "tfacc-632nil-site"

// testAccAssertIISBindingSslFlagsXML asserts the host
// applicationHost.config sslFlags attribute of one binding equals want,
// failing loud with the phase label (never a waived assertion).
func testAccAssertIISBindingSslFlagsXML(t *testing.T, c *winclient.Client, bindingInformation, phase string, want int64) {
	t.Helper()
	const site = testAccNilRequireSNISite
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	got, found, err := testAccReadIISBindingSslFlagsXML(ctx, c, site, bindingInformation)
	if err != nil {
		t.Fatalf("%s: read sslFlags XML for %s|https|%s: %v", phase, site, bindingInformation, err)
	}
	if !found {
		t.Fatalf("%s: binding %s|https|%s not found in applicationHost.config, want sslFlags=%d", phase, site, bindingInformation, want)
	}
	if got != want {
		t.Fatalf("%s: host applicationHost.config sslFlags = %d, want %d (binding %s|https|%s)", phase, got, want, site, bindingInformation)
	}
}

// testAccReadIISBindingState reads one binding back through winclient and
// fails loud when the read errors or the binding is missing.
func testAccReadIISBindingState(t *testing.T, bindings *winclient.IISBindingClient, site, bindingInformation, phase string) *winclient.IISBindingState {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	got, err := bindings.Read(ctx, site, "https", bindingInformation)
	if err != nil {
		t.Fatalf("%s: winclient Read binding %s|https|%s: %v", phase, site, bindingInformation, err)
	}
	if got == nil {
		t.Fatalf("%s: winclient Read binding %s|https|%s: not found, want present", phase, site, bindingInformation)
	}
	return got
}

// TestAccWindowsIISBinding_NilRequireSNIPreservesSslFlags — #632 C3 probe:
// proves C3 ONLY, the winclient-level nil-RequireSNI contract on a real IIS
// host: Update with RequireSNI=nil leaves SslFlags bit-for-bit unchanged
// (here sslFlags=3, the SNI bit plus the central-certificate-store bit)
// across the whole remove+re-add Update script, in both keep mode
// (CertificateThumbprint=nil) and bind mode (CertificateThumbprint=certB).
//
// The Terraform CLI route structurally cannot deliver nil to the winclient
// (F632-6: a conditional expression resolves to a known value before the
// Update RPC), so this probe calls the winclient API directly. Every core
// assertion is on the host itself — the applicationHost.config sslFlags XML
// attribute and the winclient Read/Update return values — never on
// Terraform state (no Terraform involved). It proves nothing about
// provider-layer behaviour; the Terraform-level managed-bit behaviour is
// covered by TestAccWindowsIISBinding_PreservesUnmanagedSslFlags (#632 C2).
func TestAccWindowsIISBinding_NilRequireSNIPreservesSslFlags(t *testing.T) {
	testAccIISBindingPreCheck(t)
	accEnsureIIS(t)

	certA := testAccCertificateMint(t, "pfx", true)
	certB := testAccCertificateMint(t, "pfx", true)

	const site = testAccNilRequireSNISite
	const host = "tfacc-632nil.example.com"
	const port = 18647
	bindingInfo := fmt.Sprintf("*:%d:%s", port, host)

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
	// Cleanup order (t.Cleanup runs LIFO): the client close registered
	// here runs after the binding/site deletion registered below and
	// before the minted certificates' own cleanups (registered earlier
	// by testAccCertificateMint, so they run last). The deletion runs
	// even when an assertion fails: t.Fatalf unwinds through cleanups,
	// it does not skip them.
	t.Cleanup(func() { _ = c.Close() })
	sites := winclient.NewIISSiteClient(c)
	bindings := winclient.NewIISBindingClient(c)
	// Created-flags gate the cleanup deletions below (R1, and with them
	// the binding-absence verification): each is set only after the
	// corresponding winclient Create succeeds, so a failed Create (e.g.
	// already_exists for a pre-existing object) never deletes a
	// site/binding this run did not create.
	var siteCreated, bindingCreated bool
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		if bindingCreated {
			if err := bindings.Delete(ctx, site, "https", bindingInfo); err != nil {
				t.Logf("cleanup: delete binding %s|https|%s: %v", site, bindingInfo, err)
			}
		}
		cancel()
		ctx, cancel = context.WithTimeout(context.Background(), 2*time.Minute)
		if siteCreated {
			if err := sites.Delete(ctx, site); err != nil {
				t.Logf("cleanup: delete site %s: %v", site, err)
			}
		}
		cancel()
		if bindingCreated {
			ctx, cancel = context.WithTimeout(context.Background(), 2*time.Minute)
			got, rerr := bindings.Read(ctx, site, "https", bindingInfo)
			readProvedAbsent := rerr == nil && got == nil
			switch {
			case rerr != nil:
				t.Logf("cleanup: verify binding %s|https|%s absent: read: %v", site, bindingInfo, rerr)
			case got != nil:
				t.Errorf("cleanup: binding %s|https|%s still present after delete (sslFlags=%d)", site, bindingInfo, got.SslFlags)
			}
			_, found, xerr := testAccReadIISBindingSslFlagsXML(ctx, c, site, bindingInfo)
			xmlProvedAbsent := xerr == nil && !found
			if xerr != nil {
				t.Logf("cleanup: verify binding %s|https|%s absent in applicationHost.config: %v", site, bindingInfo, xerr)
			} else if found {
				t.Errorf("cleanup: binding %s|https|%s still present in applicationHost.config after delete", site, bindingInfo)
			}
			// R2: when both channels error, neither could prove the
			// binding absent — fail loud instead of passing with a
			// potentially orphaned binding unverified. When at least
			// one channel positively proves absence this stays
			// Logf-only; when a channel proves presence the Errorf
			// above already failed the test, so no duplicate is added.
			if !readProvedAbsent && !xmlProvedAbsent && rerr != nil && xerr != nil {
				t.Errorf("cleanup: neither verification channel could prove binding %s|https|%s absent after delete; possible orphan unverified (read: %v; applicationHost.config: %v)", site, bindingInfo, rerr, xerr)
			}
			cancel()
		}
	})

	callCtx := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 2*time.Minute)
	}

	// Site + https binding created directly through winclient (a stopped
	// site with zero bindings is fine; no Terraform state involved).
	physicalPath := `C:\inetpub\wwwroot`
	ctx, cancel := callCtx()
	siteState, err := sites.Create(ctx, winclient.IISSiteInput{
		Name:     site,
		Settings: winclient.IISSiteSettings{PhysicalPath: &physicalPath},
	})
	cancel()
	if err != nil {
		t.Fatalf("create site %s: %v", site, err)
	}
	siteCreated = true
	if siteState == nil {
		t.Fatalf("create site %s: nil state", site)
	}

	ctx, cancel = callCtx()
	created, err := bindings.Create(ctx, winclient.IISBindingInput{
		SiteName:              site,
		Protocol:              "https",
		IPAddress:             "*",
		Port:                  port,
		HostHeader:            host,
		RequireSNI:            winclient.BoolPtr(true),
		CertificateStoreName:  winclient.IISBindingStoreMy,
		CertificateThumbprint: &certA.Thumbprint,
	})
	cancel()
	if err != nil {
		t.Fatalf("create https binding %s|https|%s: %v", site, bindingInfo, err)
	}
	bindingCreated = true
	if created == nil {
		t.Fatalf("create https binding %s|https|%s: nil state, want sslFlags=1", site, bindingInfo)
	}
	if created.SslFlags != 1 {
		t.Fatalf("after create: winclient Create sslFlags = %d, want 1", created.SslFlags)
	}
	if !strings.EqualFold(created.CertificateThumbprint, certA.Thumbprint) {
		t.Fatalf("after create: winclient Create certificateThumbprint = %q, want %q", created.CertificateThumbprint, certA.Thumbprint)
	}
	testAccAssertIISBindingSslFlagsXML(t, c, bindingInfo, "after create", 1)
	if got := testAccReadIISBindingState(t, bindings, site, bindingInfo, "after create"); got.SslFlags != 1 {
		t.Fatalf("after create: winclient Read sslFlags = %d, want 1", got.SslFlags)
	}

	// Fixture: sslFlags=3 out-of-band (bit 1 = central certificate store),
	// the same applicationHost.config XML edit the C2 test uses; the
	// helper polls the winclient Read until the host reports 3 and fails
	// loud when it never becomes visible. From here on IIS legitimately
	// reads certificateHash empty under the CCS bit, so no thumbprint is
	// asserted from Read in this state.
	testAccSetIISBindingSslFlags(t, site, bindingInfo, 3)
	testAccAssertIISBindingSslFlagsXML(t, c, bindingInfo, "after fixture", 3)

	// R3: the fixture helper polled sslFlags=3 through its own fresh
	// client/session, but the nil legs below run on this probe's older
	// persistent session (created before the out-of-band XML edit). Poll
	// this session's own bindings.Read until it also reports SslFlags==3
	// (bounded, fail loud) so a lagging WebAdministration view cannot make
	// Update read the pre-edit flags and spuriously rewrite them.
	pollCtx, pollCancel := context.WithTimeout(context.Background(), 30*time.Second)
	for {
		got, rerr := bindings.Read(pollCtx, site, "https", bindingInfo)
		if rerr == nil && got != nil && got.SslFlags == 3 {
			break
		}
		if pollCtx.Err() != nil {
			pollCancel()
			t.Fatalf("sslFlags=3 never became visible through the probe session (last read %+v, err %v) (#632 C3 precondition)", got, rerr)
		}
		select {
		case <-pollCtx.Done():
		case <-time.After(2 * time.Second):
		}
	}
	pollCancel()

	// Nil-keep leg (whole Update script runs: remove + re-add with
	// $NewFlags=$OldFlags): returned and host sslFlags must stay 3.
	ctx, cancel = callCtx()
	kept, err := bindings.Update(ctx, winclient.IISBindingInput{
		SiteName:              site,
		Protocol:              "https",
		IPAddress:             "*",
		Port:                  port,
		HostHeader:            host,
		RequireSNI:            nil,
		CertificateThumbprint: nil,
	})
	cancel()
	if err != nil {
		t.Fatalf("nil-keep Update (RequireSNI=nil, CertificateThumbprint=nil) binding %s|https|%s: %v", site, bindingInfo, err)
	}
	if kept == nil {
		t.Fatalf("nil-keep Update: nil returned state, want sslFlags=3")
	}
	if kept.SslFlags != 3 {
		t.Fatalf("nil-keep Update: returned sslFlags = %d, want 3 bit-for-bit (#632 C3)", kept.SslFlags)
	}
	testAccAssertIISBindingSslFlagsXML(t, c, bindingInfo, "after nil-keep update", 3)
	if got := testAccReadIISBindingState(t, bindings, site, bindingInfo, "after nil-keep update"); got.SslFlags != 3 {
		t.Fatalf("after nil-keep update: winclient Read sslFlags = %d, want 3", got.SslFlags)
	}

	// Nil-bind leg: a new certificate is bound while RequireSNI stays
	// nil; host sslFlags must still be 3 and the returned state must
	// report the just-bound certificate (CCS read-back projection).
	ctx, cancel = callCtx()
	bound, err := bindings.Update(ctx, winclient.IISBindingInput{
		SiteName:              site,
		Protocol:              "https",
		IPAddress:             "*",
		Port:                  port,
		HostHeader:            host,
		RequireSNI:            nil,
		CertificateStoreName:  winclient.IISBindingStoreMy,
		CertificateThumbprint: &certB.Thumbprint,
	})
	cancel()
	if err != nil {
		t.Fatalf("nil-bind Update (RequireSNI=nil, CertificateThumbprint=certB) binding %s|https|%s: %v", site, bindingInfo, err)
	}
	if bound == nil {
		t.Fatalf("nil-bind Update: nil returned state, want sslFlags=3")
	}
	if bound.SslFlags != 3 {
		t.Fatalf("nil-bind Update: returned sslFlags = %d, want 3 bit-for-bit (#632 C3)", bound.SslFlags)
	}
	if !strings.EqualFold(bound.CertificateThumbprint, certB.Thumbprint) {
		t.Fatalf("nil-bind Update: returned certificateThumbprint = %q, want %q (CCS read-back projection)", bound.CertificateThumbprint, certB.Thumbprint)
	}
	testAccAssertIISBindingSslFlagsXML(t, c, bindingInfo, "after nil-bind update", 3)
	// Only sslFlags is asserted from this Read: under the CCS bit the
	// host-read certificateHash is legitimately empty, so the bound
	// thumbprint is proven by the Update return projection above, never
	// by asserting (or waiving) the Read thumbprint here.
	if got := testAccReadIISBindingState(t, bindings, site, bindingInfo, "after nil-bind update"); got.SslFlags != 3 {
		t.Fatalf("after nil-bind update: winclient Read sslFlags = %d, want 3", got.SslFlags)
	}
}
