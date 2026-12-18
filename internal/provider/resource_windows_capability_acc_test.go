//go:build acceptance

// Package provider — acceptance tests for windows_capability.
//
// Requires:
//   - TF_ACC=1 and -tags acceptance
//   - WINDOWS_HOST / WINDOWS_USERNAME plus a credential (see acc_test_helper.go)
//   - A Windows target with the DISM capability cmdlets, Local Administrator
//     rights, and payload access (Windows Update / WSUS / FoD source).
//     Capability installs can take many minutes; each operation is bounded
//     by the resource's 30m default timeout.
//
// The capability under test defaults to OpenSSH.Server~~~~0.0.1.0 (the spec
// example) and the ForceNew replacement to Rsat.Dns.Tools~~~~0.0.1.0; both
// are overridable via WINDOWS_CAPABILITY_NAME / WINDOWS_CAPABILITY_NAME_2.
// Every mutating test leaves the host clean via destroy.
//
// Environmental skip: some hosts refuse Feature-on-Demand installs at the
// servicing stack (CBS E_ACCESSDENIED) even outside Terraform via raw
// Add-WindowsCapability. Each install test calls
// requireCapabilityFoDInstall, which probes a minimal install once per
// test process through a direct winclient Create/Delete and skips with
// "host servicing stack denies FoD install" when the stack refuses with
// permission_denied; any other probe failure is a hard failure so a real
// bug is never masked as a skip (mirrors the windows_language_pack suite).
package provider

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func testAccCapabilityPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// capabilityName returns the capability under test.
func capabilityName() string {
	if n := os.Getenv("WINDOWS_CAPABILITY_NAME"); n != "" {
		return n
	}
	return "OpenSSH.Server~~~~0.0.1.0"
}

// capabilityName2 returns the ForceNew replacement capability.
func capabilityName2() string {
	if n := os.Getenv("WINDOWS_CAPABILITY_NAME_2"); n != "" {
		return n
	}
	return "Rsat.Dns.Tools~~~~0.0.1.0"
}

// newAccCapabilityClient builds a direct winclient for out-of-band
// reads/deletes (probe, drift, CheckDestroy). ResolveFromEnv is intentional:
// the public-key CI leg clears WINDOWS_PASSWORD and provides
// WINDOWS_PRIVATE_KEY_PATH instead.
func newAccCapabilityClient() (*winclient.CapabilityClientImpl, error) {
	cfg := winclient.Config{Timeout: 60 * time.Second}
	if err := winclient.ResolveFromEnv(&cfg); err != nil {
		return nil, err
	}
	if cfg.KnownHostsPath == "" && cfg.HostKey == "" {
		cfg.InsecureIgnoreHostKey = winclient.BoolPtr(true)
	}
	c, err := winclient.New(cfg)
	if err != nil {
		return nil, err
	}
	return winclient.NewCapabilityClient(c), nil
}

func accCapabilityClient(t *testing.T) *winclient.CapabilityClientImpl {
	t.Helper()
	c, err := newAccCapabilityClient()
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	return c
}

// capabilityFoDProbeResult is the cached outcome of the once-per-process
// FoD probe (see the file header).
type capabilityFoDProbeResult struct {
	runnable bool
	skipMsg  string
	fatalErr error
}

var (
	capabilityFoDProbeOnce   sync.Once
	capabilityFoDProbeCached capabilityFoDProbeResult
)

// probeCapabilityFoDInstall reports whether the host servicing stack
// permits Add-WindowsCapability installs: ReadInstalled means runnable;
// otherwise a minimal Create + Delete cleanup. A permission_denied refusal
// is environmental (skip); any other failure is fatal.
func probeCapabilityFoDInstall(name string) capabilityFoDProbeResult {
	c, err := newAccCapabilityClient()
	if err != nil {
		return capabilityFoDProbeResult{fatalErr: fmt.Errorf("winclient.New: %w", err)}
	}
	readCtx, readCancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer readCancel()
	st, err := c.Read(readCtx, name)
	if err != nil {
		return capabilityFoDProbeResult{fatalErr: fmt.Errorf("FoD probe read %q: %w", name, err)}
	}
	if st != nil && st.Installed {
		return capabilityFoDProbeResult{runnable: true}
	}
	createCtx, createCancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer createCancel()
	if _, err := c.Create(createCtx, winclient.CapabilityInput{Name: name}); err != nil {
		if winclient.IsCapabilityError(err, winclient.CapabilityErrorPermissionDenied) {
			return capabilityFoDProbeResult{skipMsg: fmt.Sprintf("host servicing stack denies FoD install (%s probe: %v); FoD lifecycle needs a host whose CBS permits capability install; skipping", name, err)}
		}
		return capabilityFoDProbeResult{fatalErr: fmt.Errorf("FoD probe create %q: %w", name, err)}
	}
	delCtx, delCancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer delCancel()
	if _, err := c.Delete(delCtx, name); err != nil {
		return capabilityFoDProbeResult{fatalErr: fmt.Errorf("FoD probe cleanup delete %q: %w", name, err)}
	}
	return capabilityFoDProbeResult{runnable: true}
}

func requireCapabilityFoDInstall(t *testing.T, name string) {
	t.Helper()
	capabilityFoDProbeOnce.Do(func() {
		capabilityFoDProbeCached = probeCapabilityFoDInstall(name)
	})
	res := capabilityFoDProbeCached
	if res.fatalErr != nil {
		t.Fatalf("capability FoD probe failed: %v", res.fatalErr)
	}
	if !res.runnable {
		t.Skipf("%s", res.skipMsg)
	}
}

func capabilityAccConfig(name string) string {
	return fmt.Sprintf(`
resource "windows_capability" "acc" {
  name = %q
}
`, name)
}

func capabilityAccConfigSource(name, source string) string {
	return fmt.Sprintf(`
resource "windows_capability" "acc" {
  name   = %q
  source = %q
}
`, name, source)
}

// checkAccCapabilityGone verifies the capability is absent after destroy.
// The winclient Read contract returns NotPresent for catalog-known but
// uninstalled capabilities, so gone means nil or NotPresent.
func checkAccCapabilityGone(name string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		c, err := newAccCapabilityClient()
		if err != nil {
			return fmt.Errorf("winclient.New: %w", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		st, err := c.Read(ctx, name)
		if err != nil {
			return fmt.Errorf("post-destroy read: %w", err)
		}
		if st != nil && st.InstallState != winclient.CapabilityInstallStateNotPresent {
			return fmt.Errorf("capability %q still present after destroy (install_state=%s)", name, st.InstallState)
		}
		return nil
	}
}

// TestAccWindowsCapability_Basic — Create + Read + idempotency.
func TestAccWindowsCapability_Basic(t *testing.T) {
	testAccCapabilityPreCheck(t)
	name := capabilityName()
	requireCapabilityFoDInstall(t, name)

	cfg := capabilityAccConfig(name)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccCapabilityGone(name),
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_capability.acc", "id", name),
					resource.TestCheckResourceAttr("windows_capability.acc", "name", name),
					resource.TestCheckResourceAttr("windows_capability.acc", "installed", "true"),
					resource.TestCheckResourceAttr("windows_capability.acc", "install_state", "Installed"),
					resource.TestCheckResourceAttrSet("windows_capability.acc", "display_name"),
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsCapability_UpdateInPlace — changing source (in-place only)
// converges without replacement. The capability is already installed, so
// the winclient apply skips Add entirely (the documented DISM no-op); the
// point under test is that source/limit_access changes reach Update and
// persist in state without recreating the resource.
func TestAccWindowsCapability_UpdateInPlace(t *testing.T) {
	testAccCapabilityPreCheck(t)
	name := capabilityName()
	requireCapabilityFoDInstall(t, name)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccCapabilityGone(name),
		Steps: []resource.TestStep{
			{
				Config: capabilityAccConfig(name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_capability.acc", "installed", "true"),
				),
			},
			{
				Config: capabilityAccConfigSource(name, `C:\Windows\Logs`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_capability.acc", "source", `C:\Windows\Logs`),
					resource.TestCheckResourceAttr("windows_capability.acc", "installed", "true"),
					resource.TestCheckResourceAttr("windows_capability.acc", "install_state", "Installed"),
				),
			},
			{
				Config:   capabilityAccConfigSource(name, `C:\Windows\Logs`),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsCapability_ForceNew — changing name destroys the old
// capability and installs the new one.
func TestAccWindowsCapability_ForceNew(t *testing.T) {
	testAccCapabilityPreCheck(t)
	name := capabilityName()
	name2 := capabilityName2()
	requireCapabilityFoDInstall(t, name)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			if err := checkAccCapabilityGone(name)(s); err != nil {
				return err
			}
			return checkAccCapabilityGone(name2)(s)
		},
		Steps: []resource.TestStep{
			{
				Config: capabilityAccConfig(name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_capability.acc", "id", name),
					resource.TestCheckResourceAttr("windows_capability.acc", "installed", "true"),
				),
			},
			{
				Config: capabilityAccConfig(name2),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_capability.acc", "id", name2),
					resource.TestCheckResourceAttr("windows_capability.acc", "name", name2),
					resource.TestCheckResourceAttr("windows_capability.acc", "installed", "true"),
					resource.TestCheckResourceAttr("windows_capability.acc", "install_state", "Installed"),
				),
			},
		},
	})
}

// TestAccWindowsCapability_Import — import an installed capability by its
// exact name (== id).
func TestAccWindowsCapability_Import(t *testing.T) {
	testAccCapabilityPreCheck(t)
	name := capabilityName()
	requireCapabilityFoDInstall(t, name)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccCapabilityGone(name),
		Steps: []resource.TestStep{
			{
				Config: capabilityAccConfig(name),
			},
			{
				ResourceName:      "windows_capability.acc",
				ImportState:       true,
				ImportStateId:     name,
				ImportStateVerify: false, // source/limit_access inputs are not read back
			},
		},
	})
}

// TestAccWindowsCapability_Drift — out-of-band removal surfaces a
// non-empty plan (the capability is reinstalled on next apply).
func TestAccWindowsCapability_Drift(t *testing.T) {
	testAccCapabilityPreCheck(t)
	name := capabilityName()
	requireCapabilityFoDInstall(t, name)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccCapabilityGone(name),
		Steps: []resource.TestStep{
			{
				Config: capabilityAccConfig(name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_capability.acc", "installed", "true"),
					// Remove the capability behind Terraform's back: the
					// next refresh must report drift (recreate plan).
					func(*terraform.State) error {
						c := accCapabilityClient(t)
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
						defer cancel()
						_, err := c.Delete(ctx, name)
						return err
					},
				),
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

// TestAccWindowsCapability_Delete — destroy removes the capability
// (CheckDestroy verifies via a direct winclient Read).
func TestAccWindowsCapability_Delete(t *testing.T) {
	testAccCapabilityPreCheck(t)
	name := capabilityName()
	requireCapabilityFoDInstall(t, name)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccCapabilityGone(name),
		Steps: []resource.TestStep{
			{
				Config: capabilityAccConfig(name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_capability.acc", "installed", "true"),
				),
			},
		},
	})
}

// TestAccWindowsCapability_LimitAccessWithoutSource — plan-time
// cross-field validation rejects limit_access=true with no source before
// anything touches the host.
func TestAccWindowsCapability_LimitAccessWithoutSource(t *testing.T) {
	testAccCapabilityPreCheck(t)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "windows_capability" "bad" {
  name         = %q
  limit_access = true
}
`, capabilityName()),
				ExpectError: regexp.MustCompile(`limit_access requires source`),
			},
		},
	})
}
