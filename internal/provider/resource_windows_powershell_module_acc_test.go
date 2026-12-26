//go:build acceptance

// Package provider — acceptance tests for windows_powershell_module.
//
// Requires:
//
//   - TF_ACC=1 and -tags acceptance
//   - WINDOWS_HOST / WINDOWS_USERNAME plus a credential (see acc_test_helper.go)
//   - A Windows target with pwsh >= 7.4 and Microsoft.PowerShell.PSResourceGet
//     (a PowerShell 5.1-only host is skipped via requirePowershellModuleEngine:
//     every operation correctly fails there with module_missing)
//   - Local Administrator rights (AllUsers scope writes machine-wide)
//   - Outbound HTTPS from the target to PSGallery (the default repository,
//     which must already be registered host-side)
//
// The module under test defaults to Pester (small, straight from PSGallery)
// and the ForceNew replacement to PSScriptAnalyzer; both are overridable via
// WINDOWS_POWERSHELL_MODULE_NAME / WINDOWS_POWERSHELL_MODULE_NAME_2 (use the
// canonical PSGallery casing — `id` carries the host casing while `name`
// preserves the config spelling; the exact-id assertions below assume the
// canonical spelling). The pinned version defaults to 5.5.0 and is
// overridable via WINDOWS_POWERSHELL_MODULE_VERSION; override name and
// version together.
//
// The prerelease scenario (TestAccWindowsPowershellModule_PrereleasePinned)
// is env-gated: set WINDOWS_POWERSHELL_MODULE_PRERELEASE_VERSION to a real
// prerelease of the test module published in the default repository (with
// WINDOWS_POWERSHELL_MODULE_NAME/VERSION naming that same module and a
// stable pin for it). Without it the test skips rather than guessing a
// prerelease label that may not exist.
//
// Every mutating test verifies post-destroy absence through CheckDestroy
// (a direct winclient Read), which covers the Delete scenario; the dedicated
// DeletePinned test additionally pins the pinned-delete semantics (only the
// pinned version is removed, other side-by-side versions remain).
package provider

import (
	"context"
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

func testAccPowershellModulePreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// psmAccName returns the module under test.
func psmAccName() string {
	if n := os.Getenv("WINDOWS_POWERSHELL_MODULE_NAME"); n != "" {
		return n
	}
	return "Pester"
}

// psmAccName2 returns the ForceNew replacement module.
func psmAccName2() string {
	if n := os.Getenv("WINDOWS_POWERSHELL_MODULE_NAME_2"); n != "" {
		return n
	}
	return "PSScriptAnalyzer"
}

// psmAccVersion returns the pinned version used by the pinned scenarios.
func psmAccVersion() string {
	if v := os.Getenv("WINDOWS_POWERSHELL_MODULE_VERSION"); v != "" {
		return v
	}
	return "5.5.0"
}

// psmAccPrereleaseVersion returns the env-supplied prerelease pin for the
// prerelease scenario, or "" when unset (the scenario then skips).
func psmAccPrereleaseVersion() string {
	return strings.TrimSpace(os.Getenv("WINDOWS_POWERSHELL_MODULE_PRERELEASE_VERSION"))
}

// newAccPowershellModuleClient builds a direct winclient for out-of-band
// reads/deletes (engine probe, drift, CheckDestroy). ResolveFromEnv is
// intentional: the public-key CI leg clears WINDOWS_PASSWORD and provides
// WINDOWS_PRIVATE_KEY_PATH instead.
func newAccPowershellModuleClient() (*winclient.PowershellModuleClientImpl, error) {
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
	return winclient.NewPowershellModuleClient(c), nil
}

func psmAccClient(t *testing.T) *winclient.PowershellModuleClientImpl {
	t.Helper()
	c, err := newAccPowershellModuleClient()
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	return c
}

// requirePowershellModuleEngine skips the test on a host without the
// PSResourceGet engine (PowerShell 5.1-only): the resource correctly fails
// there with module_missing, which is a host prerequisite, not a bug. Any
// other probe failure is fatal so a real breakage is never masked as a skip.
func requirePowershellModuleEngine(t *testing.T, name string) {
	t.Helper()
	c := psmAccClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if _, err := c.Read(ctx, name, ""); err != nil {
		if winclient.IsPowershellModuleError(err, winclient.PowershellModuleErrorModuleMissing) {
			t.Skipf("host lacks Microsoft.PowerShell.PSResourceGet (pwsh 7.4+ required): %v; skipping", err)
		}
		t.Fatalf("powershell_module engine probe read %q: %v", name, err)
	}
}

func psmAccConfig(name, version string) string {
	if version != "" {
		return fmt.Sprintf(`
resource "windows_powershell_module" "acc" {
  name    = %q
  version = %q
}
`, name, version)
	}
	return fmt.Sprintf(`
resource "windows_powershell_module" "acc" {
  name = %q
}
`, name)
}

func psmAccConfigRepository(name, repository string) string {
	return fmt.Sprintf(`
resource "windows_powershell_module" "acc" {
  name       = %q
  repository = %q
}
`, name, repository)
}

func psmAccConfigPrerelease(name, version string) string {
	return fmt.Sprintf(`
resource "windows_powershell_module" "acc" {
  name              = %q
  version           = %q
  allow_prerelease = true
}
`, name, version)
}

// psmAccCheckInstalledVersionEqual asserts installed_version denotes the
// same release as want under PowershellModuleVersionsEqual (numeric-equal
// components, case-insensitive prerelease remainder): the shipped
// installed_version is the reconstructed full version, whose label casing
// is the host's, not necessarily the env spelling's.
func psmAccCheckInstalledVersionEqual(want string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources["windows_powershell_module.acc"]
		if !ok || rs.Primary == nil {
			return fmt.Errorf("windows_powershell_module.acc not found in state")
		}
		got := rs.Primary.Attributes["installed_version"]
		if !winclient.PowershellModuleVersionsEqual(want, got) {
			return fmt.Errorf("installed_version = %q, want release equal to %q", got, want)
		}
		return nil
	}
}

// Bounds for the post-destroy settle poll in checkAccPowershellModuleGone.
const (
	psmAccGonePollInterval = 5 * time.Second
	psmAccGonePollTimeout  = 2 * time.Minute
)

// checkAccPowershellModuleGone verifies absence in AllUsers scope after
// destroy by polling a direct winclient Read for a bounded settle window.
// version "" means any version (unpinned semantics); a pinned check only
// requires the pinned version to be gone (side-by-side versions may remain,
// per the documented pinned-delete semantics).
func checkAccPowershellModuleGone(name, version string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		c, err := newAccPowershellModuleClient()
		if err != nil {
			return fmt.Errorf("winclient.New: %w", err)
		}
		deadline := time.Now().Add(psmAccGonePollTimeout)
		for {
			st, err := func() (*winclient.PowershellModuleState, error) {
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				return c.Read(ctx, name, version)
			}()
			if err != nil {
				return fmt.Errorf("post-destroy read: %w", err)
			}
			if st == nil {
				return nil
			}
			if !time.Now().Before(deadline) {
				return fmt.Errorf("module %q (version %q) still present in AllUsers scope after destroy (installed_version=%s)", name, version, st.InstalledVersion)
			}
			wait := psmAccGonePollInterval
			if remaining := time.Until(deadline); remaining < wait {
				wait = remaining
			}
			time.Sleep(wait)
		}
	}
}

// cleanupAccPowershellModuleVersions removes, out of band via a direct
// winclient Delete, only the enumerated AllUsers versions of name (each
// Delete pinned to one version) and verifies each version is gone. It is
// the UpdateInPlace side-by-side cleanup: clearing the pin installs the
// latest version next to the pinned one, and the final pinned destroy
// removes only the pin by design, so the latest version this test
// installed would otherwise linger on the shared CI lane. Registered via
// t.Cleanup (the same pattern as the certificate/disk acceptance
// cleanups), it runs after resource.Test's destroy and CheckDestroy, so
// the provider pinned-delete semantics are exercised first and untouched.
func cleanupAccPowershellModuleVersions(t *testing.T, name string, versions ...string) {
	t.Helper()
	c, err := newAccPowershellModuleClient()
	if err != nil {
		t.Errorf("powershell_module cleanup client for %q: %v", name, err)
		return
	}
	seen := make([]string, 0, len(versions))
	for _, version := range versions {
		if version == "" {
			continue
		}
		dup := false
		for _, s := range seen {
			if winclient.PowershellModuleVersionsEqual(s, version) {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		seen = append(seen, version)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		delErr := c.Delete(ctx, winclient.PowershellModuleInput{Name: name, Version: version, Repository: "PSGallery"})
		cancel()
		if delErr != nil {
			t.Errorf("cleanup powershell_module %q version %q: %v", name, version, delErr)
			continue
		}
		if err := checkAccPowershellModuleGone(name, version)(&terraform.State{}); err != nil {
			t.Errorf("cleanup verify powershell_module %q version %q gone: %v", name, version, err)
		}
	}
}

// TestAccWindowsPowershellModule_Basic — Create + Read (unpinned) +
// idempotency, with the destroy at the end verified by CheckDestroy.
func TestAccWindowsPowershellModule_Basic(t *testing.T) {
	testAccPowershellModulePreCheck(t)
	name := psmAccName()
	requirePowershellModuleEngine(t, name)

	cfg := psmAccConfig(name, "")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccPowershellModuleGone(name, ""),
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "id", name),
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "name", name),
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "repository", "PSGallery"),
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "allow_prerelease", "false"),
					resource.TestCheckResourceAttrSet("windows_powershell_module.acc", "installed_version"),
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
			{
				// Same module, lowercase config spelling: host matching
				// is case-insensitive and `name` preserves the
				// config/state spelling, so this second plan must be
				// empty (no perpetual RequiresReplace).
				Config:   psmAccConfig(strings.ToLower(name), ""),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsPowershellModule_PinnedVersion — Create pinned: the observed
// installed_version must equal the pin exactly.
func TestAccWindowsPowershellModule_PinnedVersion(t *testing.T) {
	testAccPowershellModulePreCheck(t)
	name := psmAccName()
	version := psmAccVersion()
	requirePowershellModuleEngine(t, name)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccPowershellModuleGone(name, version),
		Steps: []resource.TestStep{
			{
				Config: psmAccConfig(name, version),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "id", name),
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "version", version),
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "installed_version", version),
				),
			},
			{
				Config:   psmAccConfig(name, version),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsPowershellModule_UpdateInPlace — pinning, clearing the pin
// and re-pinning are all in-place updates (version is never ForceNew): the
// resource id must stay the module name throughout and no destroy/recreate
// may happen. The final destroy runs in the re-pinned state, so by the
// documented pinned-delete semantics it removes only the pin and the
// latest version installed at the clear-pin step survives side-by-side.
// CheckDestroy therefore checks the pin only (as DeletePinned does), and
// a t.Cleanup removes — and verifies removal of — exactly the versions
// this test installed (the pin plus the captured clear-pin latest), so
// the shared lane is not polluted without altering pinned-delete
// provider behaviour.
func TestAccWindowsPowershellModule_UpdateInPlace(t *testing.T) {
	testAccPowershellModulePreCheck(t)
	name := psmAccName()
	version := psmAccVersion()
	requirePowershellModuleEngine(t, name)

	// clearPinVersion is captured from the clear-pin step's
	// installed_version below, so cleanup enumerates the exact latest
	// version this test installed rather than assuming one.
	var clearPinVersion string
	t.Cleanup(func() {
		cleanupAccPowershellModuleVersions(t, name, version, clearPinVersion)
	})

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccPowershellModuleGone(name, version),
		Steps: []resource.TestStep{
			{
				Config: psmAccConfig(name, version),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "installed_version", version),
				),
			},
			{
				// Clear the pin: in-place update to latest, id unchanged.
				Config: psmAccConfig(name, ""),
				Check: resource.ComposeTestCheckFunc(
					// Capture the latest version installed by
					// clearing the pin: it survives the final
					// pinned destroy side-by-side and is removed
					// by the t.Cleanup above. This runs first so
					// ComposeTestCheckFunc's stop-on-first-failure
					// semantics cannot skip the capture (and thus
					// cleanup) when a later check fails after a
					// successful apply.
					func(s *terraform.State) error {
						rs, ok := s.RootModule().Resources["windows_powershell_module.acc"]
						if !ok || rs.Primary == nil {
							return fmt.Errorf("windows_powershell_module.acc not found in state")
						}
						clearPinVersion = rs.Primary.Attributes["installed_version"]
						return nil
					},
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "id", name),
					resource.TestCheckNoResourceAttr("windows_powershell_module.acc", "version"),
					resource.TestCheckResourceAttrSet("windows_powershell_module.acc", "installed_version"),
				),
			},
			{
				// Re-pin: in-place update back to the exact version.
				Config: psmAccConfig(name, version),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "id", name),
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "version", version),
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "installed_version", version),
				),
			},
			{
				Config:   psmAccConfig(name, version),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsPowershellModule_ForceNew — changing name destroys the old
// module and installs the new one (name is ForceNew).
func TestAccWindowsPowershellModule_ForceNew(t *testing.T) {
	testAccPowershellModulePreCheck(t)
	name := psmAccName()
	name2 := psmAccName2()
	requirePowershellModuleEngine(t, name)
	requirePowershellModuleEngine(t, name2)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			if err := checkAccPowershellModuleGone(name, "")(s); err != nil {
				return err
			}
			return checkAccPowershellModuleGone(name2, "")(s)
		},
		Steps: []resource.TestStep{
			{
				Config: psmAccConfig(name, ""),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "id", name),
					resource.TestCheckResourceAttrSet("windows_powershell_module.acc", "installed_version"),
				),
			},
			{
				Config: psmAccConfig(name2, ""),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "id", name2),
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "name", name2),
					resource.TestCheckResourceAttrSet("windows_powershell_module.acc", "installed_version"),
				),
			},
		},
	})
}

// TestAccWindowsPowershellModule_Import — import by bare module name (no
// repository/pin encoding in v1). The create config sets only name, and the
// computed/defaulted attributes (repository=PSGallery, allow_prerelease=false,
// version=null) are exactly what the import Read reconstructs, so a strict
// verify is expected to hold.
func TestAccWindowsPowershellModule_Import(t *testing.T) {
	testAccPowershellModulePreCheck(t)
	name := psmAccName()
	requirePowershellModuleEngine(t, name)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccPowershellModuleGone(name, ""),
		Steps: []resource.TestStep{
			{
				Config: psmAccConfig(name, ""),
			},
			{
				ResourceName:      "windows_powershell_module.acc",
				ImportState:       true,
				ImportStateId:     name,
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccWindowsPowershellModule_Drift — out-of-band removal surfaces a
// non-empty plan (the module is reinstalled on next apply).
func TestAccWindowsPowershellModule_Drift(t *testing.T) {
	testAccPowershellModulePreCheck(t)
	name := psmAccName()
	requirePowershellModuleEngine(t, name)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccPowershellModuleGone(name, ""),
		Steps: []resource.TestStep{
			{
				Config: psmAccConfig(name, ""),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrSet("windows_powershell_module.acc", "installed_version"),
					// Remove the module behind Terraform's back: the
					// next refresh must report drift (recreate plan).
					func(*terraform.State) error {
						c := psmAccClient(t)
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
						defer cancel()
						return c.Delete(ctx, winclient.PowershellModuleInput{Name: name, Repository: "PSGallery"})
					},
				),
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

// TestAccWindowsPowershellModule_DeletePinned — destroy of pinned state
// removes only the pinned version (CheckDestroy checks the pin); this is the
// explicit Delete scenario (Basic covers the unpinned delete-all path).
func TestAccWindowsPowershellModule_DeletePinned(t *testing.T) {
	testAccPowershellModulePreCheck(t)
	name := psmAccName()
	version := psmAccVersion()
	requirePowershellModuleEngine(t, name)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccPowershellModuleGone(name, version),
		Steps: []resource.TestStep{
			{
				Config: psmAccConfig(name, version),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "installed_version", version),
				),
			},
		},
	})
}

// TestAccWindowsPowershellModule_PrereleasePinned — pinned prerelease
// lifecycle: Create at the prerelease pin (allow_prerelease=true) records
// the full installed version (host Version + Prerelease label), the next
// plan is empty, updating to the stable pin and back to the prerelease
// converges in place, and destroy removes only the pinned prerelease
// version (CheckDestroy checks the pin; the stable side-by-side version
// may remain). Env-gated on
// WINDOWS_POWERSHELL_MODULE_PRERELEASE_VERSION (see file header).
func TestAccWindowsPowershellModule_PrereleasePinned(t *testing.T) {
	testAccPowershellModulePreCheck(t)
	preVersion := psmAccPrereleaseVersion()
	if preVersion == "" {
		t.Skip("WINDOWS_POWERSHELL_MODULE_PRERELEASE_VERSION not set; skipping prerelease acceptance scenario (set it to a real prerelease of the test module, with WINDOWS_POWERSHELL_MODULE_NAME/VERSION naming it)")
	}
	name := psmAccName()
	stableVersion := psmAccVersion()
	requirePowershellModuleEngine(t, name)

	preCfg := psmAccConfigPrerelease(name, preVersion)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccPowershellModuleGone(name, preVersion),
		Steps: []resource.TestStep{
			{
				Config: preCfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrSet("windows_powershell_module.acc", "id"),
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "version", preVersion),
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "allow_prerelease", "true"),
					psmAccCheckInstalledVersionEqual(preVersion),
				),
			},
			{
				// Read/second plan: the prerelease pin is converged.
				Config:   preCfg,
				PlanOnly: true,
			},
			{
				// In-place update to the stable pin.
				Config: psmAccConfig(name, stableVersion),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "installed_version", stableVersion),
					psmAccCheckInstalledVersionEqual(stableVersion),
				),
			},
			{
				// In-place update back to the prerelease pin.
				Config: preCfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_powershell_module.acc", "version", preVersion),
					psmAccCheckInstalledVersionEqual(preVersion),
				),
			},
			{
				Config:   preCfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsPowershellModule_RepositoryNotFound — an unregistered
// repository fails Create with repository_not_found before any install
// attempt (nothing is created, so there is no CheckDestroy).
func TestAccWindowsPowershellModule_RepositoryNotFound(t *testing.T) {
	testAccPowershellModulePreCheck(t)
	name := psmAccName()
	requirePowershellModuleEngine(t, name)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      psmAccConfigRepository(name, "TfAccMissingRepo"),
				ExpectError: regexp.MustCompile(`repository_not_found`),
			},
		},
	})
}
