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
// test process (a transitional-state outcome is not cached, so the next
// test re-probes and a host that has since settled runs instead of
// skipping for the rest of the process) through a direct winclient
// Create/Delete and skips with
// "host servicing stack denies FoD install" when the stack refuses with
// permission_denied; any other probe failure is a hard failure so a real
// bug is never masked as a skip (mirrors the windows_language_pack suite).
//
// Transitional-state skip: the suite reuses one capability name on one
// shared host (mirroring windows_feature's single Telnet-Client and
// windows_language_pack's single fr-FR), and a destroy can leave that
// capability UninstallPending in CBS — on the self-target CI runner the
// default capability is OpenSSH.Server, the very transport sshd runs
// from, so the removal cannot settle without a reboot and outlives the
// test. Create correctly refuses to race a transitional state, so each
// test additionally live-reads the capability and skips with
// "transitional state" while a previous test's removal is still
// settling (see .github/testacc-allowed-skips.json). On hosts where the
// uninstall settles without a reboot the tests run normally.
package provider

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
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
	if err := winclient.ResolveFromEnv(&cfg, nil); err != nil {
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

// capabilityFoDProbeResult is the outcome of the FoD probe (see the file
// header). All outcomes are cached for the rest of the test process except
// a transitional one (transitional=true): that state can settle between
// tests, so caching it would skip every later test on a host that is by
// then runnable.
type capabilityFoDProbeResult struct {
	runnable     bool
	skipMsg      string
	transitional bool
	fatalErr     error
}

var (
	capabilityFoDProbeMu     sync.Mutex
	capabilityFoDProbeCached capabilityFoDProbeResult
	capabilityFoDProbeDone   bool
)

// capabilityFoDProbe returns the once-per-process FoD probe outcome,
// probing on first use. A transitional-state outcome is deliberately not
// stored: the next caller re-probes against live host state instead of
// replaying the stale skip. The mutex is held across the probe (as
// sync.Once held its callers), so concurrent callers wait for the single
// probe and then read the cached result. Success, permission_denied /
// environmental skip, and fatal outcomes are cached as before.
func capabilityFoDProbe(name string) capabilityFoDProbeResult {
	capabilityFoDProbeMu.Lock()
	defer capabilityFoDProbeMu.Unlock()
	if capabilityFoDProbeDone {
		return capabilityFoDProbeCached
	}
	res := probeCapabilityFoDInstall(name)
	if !res.transitional {
		capabilityFoDProbeCached = res
		capabilityFoDProbeDone = true
	}
	return res
}

// probeCapabilityFoDInstall reports whether the host servicing stack
// permits Add-WindowsCapability installs: ReadInstalled means runnable;
// otherwise a minimal Create + Delete cleanup. A permission_denied refusal
// is environmental (skip), as is a capability already stranded in a
// transitional CBS state by an earlier test's destroy (its removal has
// not settled — reboot-gated on the self-target CI host); any other
// failure is fatal.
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
	if st != nil && (st.InstallState == winclient.CapabilityInstallStateInstallPending ||
		st.InstallState == winclient.CapabilityInstallStateUninstallPending) {
		return capabilityFoDProbeResult{skipMsg: fmt.Sprintf("capability %q probe: capability is in transitional state %q (CBS servicing from a previous operation has not settled; reboot or wait for the host to settle, then rerun); skipping", name, st.InstallState), transitional: true}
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
	res := capabilityFoDProbe(name)
	if res.fatalErr != nil {
		t.Fatalf("capability FoD probe failed: %v", res.fatalErr)
	}
	if !res.runnable {
		t.Skipf("%s", res.skipMsg)
	}
	// Per-test live check (deliberately NOT cached with the probe): a
	// previous test's destroy on this shared host may have left the
	// capability in a transitional CBS state (UninstallPending proven
	// on the GH windows-latest runner, where the default capability
	// OpenSSH.Server is the sshd transport and its removal is
	// reboot-gated). Create correctly refuses transitional states, so
	// skip this test with the named condition instead of failing the
	// whole lane on a host state no test here can settle. A read error
	// is fatal, mirroring the probe, so a real breakage is not masked.
	// Accepted limitation: this is a single read with no settle poll —
	// a reboot-gated pending state persists for the lane on the GH
	// runner, so polling here would only burn minutes per skipped test;
	// the CheckDestroy poll handles the destroy side instead.
	c, err := newAccCapabilityClient()
	if err != nil {
		t.Fatalf("capability transitional-state check: winclient.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	st, err := c.Read(ctx, name)
	if err != nil {
		t.Fatalf("capability transitional-state check read %q: %v", name, err)
	}
	if st != nil && (st.InstallState == winclient.CapabilityInstallStateInstallPending ||
		st.InstallState == winclient.CapabilityInstallStateUninstallPending) {
		t.Skipf("capability %q is in transitional state %q (CBS servicing from a previous test's destroy on this shared host has not settled; reboot or wait for the host to settle, then rerun); skipping", name, st.InstallState)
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

// Bounds for the post-destroy settle poll in checkAccCapabilityGone.
const (
	capabilityGonePollInterval = 10 * time.Second
	capabilityGonePollTimeout  = 2 * time.Minute
)

// checkAccCapabilityGone verifies the capability is gone after destroy by
// polling a direct winclient Read for a bounded settle window. When CBS
// settles within the bound, eventual absence is verified strictly: gone
// means nil (catalog-absent) or NotPresent (catalog-known, uninstalled).
// If the bound expires in a pending-removal state, the capability is
// accepted as gone on the installed-derived rule — the same rule
// windows_language_pack's CheckDestroy uses (its Read returns nil for
// anything not Installed, and its CheckDestroy asserts just that). This
// resource's own Delete applies a related but not identical rule, with
// one nuance for Staged: Delete accepts a post-remove UninstallPending
// (forcing restart_pending so the provider warns about the reboot) and
// accepts Staged only with Removed=true, because its apply payload
// reports whether a removal actually happened (Staged with
// Removed=false fails). Read exposes no Removed flag, so this
// post-destroy check cannot distinguish those two Staged cases and
// accepts Staged on installed-derived grounds alone (no longer
// Installed), not as an exact equivalent of Delete's check. A
// capability that is still Installed — or stranded in InstallPending /
// an unexpected state — at the deadline still fails, so destroy
// verification is not weakened to always-pass.
func checkAccCapabilityGone(name string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		c, err := newAccCapabilityClient()
		if err != nil {
			return fmt.Errorf("winclient.New: %w", err)
		}
		deadline := time.Now().Add(capabilityGonePollTimeout)
		for {
			st, err := func() (*winclient.CapabilityState, error) {
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				return c.Read(ctx, name)
			}()
			if err != nil {
				return fmt.Errorf("post-destroy read: %w", err)
			}
			if st == nil || st.InstallState == winclient.CapabilityInstallStateNotPresent {
				return nil
			}
			if !time.Now().Before(deadline) {
				switch {
				case st.Installed:
					return fmt.Errorf("capability %q still installed after destroy (install_state=%s)", name, st.InstallState)
				case st.InstallState == winclient.CapabilityInstallStateUninstallPending ||
					st.InstallState == winclient.CapabilityInstallStateStaged:
					// Removal initiated and CBS settling (or payload
					// left staged, no longer installed): accepted
					// as gone after the bounded poll did not settle.
					return nil
				default:
					return fmt.Errorf("capability %q still present after destroy (install_state=%s)", name, st.InstallState)
				}
			}
			wait := capabilityGonePollInterval
			if remaining := time.Until(deadline); remaining < wait {
				wait = remaining
			}
			time.Sleep(wait)
		}
	}
}

// TestAccWindowsCapability_Basic — Create + Read + idempotency. Step 1
// deliberately uses a lowercase config spelling (#549): `id` must carry
// the canonical host casing while `name` preserves the configured
// spelling, so the lowercase follow-up plan is empty; the final
// canonical-spelling PlanOnly step proves ModifyPlan folds a case-only
// config/state difference back to the state spelling (no perpetual
// RequiresReplace), mirroring TestAccWindowsPowershellModule_Basic.
func TestAccWindowsCapability_Basic(t *testing.T) {
	testAccCapabilityPreCheck(t)
	name := capabilityName()
	requireCapabilityFoDInstall(t, name)

	lowerName := strings.ToLower(name)
	cfg := capabilityAccConfig(lowerName)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccCapabilityGone(name),
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_capability.acc", "id", name),
					resource.TestCheckResourceAttr("windows_capability.acc", "name", lowerName),
					resource.TestCheckResourceAttr("windows_capability.acc", "installed", "true"),
					resource.TestCheckResourceAttr("windows_capability.acc", "install_state", "Installed"),
					resource.TestCheckResourceAttrSet("windows_capability.acc", "display_name"),
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
			{
				// Canonical config spelling vs lowercase state spelling:
				// ModifyPlan folds the case-only difference to the state
				// spelling, so this plan must also be empty (#549).
				Config:   capabilityAccConfig(name),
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
	requireCapabilityFoDInstall(t, name2)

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
