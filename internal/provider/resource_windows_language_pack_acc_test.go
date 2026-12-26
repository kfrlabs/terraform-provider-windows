//go:build acceptance

// Package provider — acceptance tests for windows_language_pack.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME plus a credential (see acc_test_helper.go)
//   - A Windows target with Features on Demand access (Windows Update / WSUS /
//     FoD ISO) and Local Administrator rights. Language installs can take
//     10+ minutes; each operation is bounded by a 30m default timeout.
//
// The suite uses fr-FR (and de-DE for the ForceNew step) as representative
// BCP-47 tags. Every mutating test leaves the host clean via destroy, and the
// drift test removes the pack out-of-band through a direct winclient call.
//
// Environmental skip: some hosts (notably the CI windows-latest runner and
// the lab host) refuse FoD language-capability installs at the servicing
// stack (CBS E_ACCESSDENIED / Access is denied), reproducibly even outside
// Terraform via raw Add-WindowsCapability. Each test calls
// requireLanguagePackFoDInstall, which probes a minimal FoD install once per
// test process through a direct winclient Create/Delete and skips with
// "host servicing stack denies FoD install" when the stack refuses; any other
// probe failure is a hard failure so a real bug is never masked as a skip.
package provider

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func testAccLanguagePackPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// newAccLanguagePackClient builds a direct winclient for out-of-band
// reads/deletes (drift + CheckDestroy). ResolveFromEnv is intentional here:
// the public-key CI leg clears WINDOWS_PASSWORD and provides
// WINDOWS_PRIVATE_KEY_PATH instead.
func newAccLanguagePackClient() (*winclient.LanguagePackClientImpl, error) {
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
	return winclient.NewLanguagePackClient(c), nil
}

func accLanguagePackClient(t *testing.T) *winclient.LanguagePackClientImpl {
	t.Helper()
	c, err := newAccLanguagePackClient()
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	return c
}

// languagePackFoDProbeResult is the cached outcome of the once-per-process
// FoD install probe. runnable means the host servicing stack permits FoD
// language-capability installs and the suite should run; otherwise the suite
// must skip (skipMsg, environmental) or fail hard (fatalErr, real bug).
type languagePackFoDProbeResult struct {
	runnable bool
	skipMsg  string
	fatalErr error
}

var (
	languagePackFoDProbeOnce   sync.Once
	languagePackFoDProbeCached languagePackFoDProbeResult
)

// probeLanguagePackFoDInstall checks whether the target host permits FoD
// language-capability installs. It performs no testing.T calls; the caller
// decides between Skip and Fail. Steps: direct winclient Read(tag) —
// installed means runnable; otherwise a minimal FoD Create
// ({Language: tag, Type: "LanguagePack", InstallViaCapability: true} — the
// Type/flag must be set explicitly, zero values would take the DISM path)
// followed by a Delete cleanup on success. An
// insufficient_privileges/capability_not_available Create failure means the
// host servicing stack refuses FoD installs (environmental skip); any other
// failure is returned as fatalErr; a failed cleanup is always fatal to avoid
// leftovers.
func probeLanguagePackFoDInstall(tag string) languagePackFoDProbeResult {
	c, err := newAccLanguagePackClient()
	if err != nil {
		return languagePackFoDProbeResult{fatalErr: fmt.Errorf("winclient.New: %w", err)}
	}
	readCtx, readCancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer readCancel()
	st, err := c.Read(readCtx, tag)
	if err != nil {
		return languagePackFoDProbeResult{fatalErr: fmt.Errorf("FoD probe read %q: %w", tag, err)}
	}
	if st != nil && st.Installed {
		return languagePackFoDProbeResult{runnable: true}
	}
	createCtx, createCancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer createCancel()
	if _, err := c.Create(createCtx, winclient.LanguagePackInput{
		Language:             tag,
		Type:                 "LanguagePack",
		InstallViaCapability: true,
	}); err != nil {
		if winclient.IsLanguagePackError(err, winclient.LanguagePackErrorInsufficientPrivileges) ||
			winclient.IsLanguagePackError(err, winclient.LanguagePackErrorCapabilityNotAvailable) {
			return languagePackFoDProbeResult{skipMsg: fmt.Sprintf("host servicing stack denies FoD install (%s probe: %v); FoD lifecycle needs a host whose CBS permits language-capability install; skipping", tag, err)}
		}
		return languagePackFoDProbeResult{fatalErr: fmt.Errorf("FoD probe create %q: %w", tag, err)}
	}
	delCtx, delCancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer delCancel()
	if err := c.Delete(delCtx, tag); err != nil {
		return languagePackFoDProbeResult{fatalErr: fmt.Errorf("FoD probe cleanup delete %q: %w", tag, err)}
	}
	return languagePackFoDProbeResult{runnable: true}
}

// requireLanguagePackFoDInstall runs the once-per-process FoD install probe
// (result cached; the acceptance tests run sequentially) and either returns
// (host permits FoD installs), skips (host servicing stack denies FoD
// installs — environmental), or fails hard (any other probe failure, so a
// real bug is never masked as a skip).
func requireLanguagePackFoDInstall(t *testing.T, tag string) {
	t.Helper()
	languagePackFoDProbeOnce.Do(func() {
		languagePackFoDProbeCached = probeLanguagePackFoDInstall(tag)
	})
	res := languagePackFoDProbeCached
	if res.fatalErr != nil {
		t.Fatalf("language pack FoD probe failed: %v", res.fatalErr)
	}
	if !res.runnable {
		t.Skipf("%s", res.skipMsg)
	}
}

func languagePackAccConfig(tag string) string {
	return fmt.Sprintf(`
resource "windows_language_pack" "acc" {
  language = %q
}
`, tag)
}

func languagePackAccConfigRegional(tag, regional string) string {
	return fmt.Sprintf(`
resource "windows_language_pack" "acc" {
  language        = %q
  regional_format = %q
}
`, tag, regional)
}

// checkAccLanguagePackGone verifies the pack is absent after destroy.
func checkAccLanguagePackGone(tag string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		c, err := newAccLanguagePackClient()
		if err != nil {
			return fmt.Errorf("winclient.New: %w", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		st, err := c.Read(ctx, tag)
		if err != nil {
			return fmt.Errorf("post-destroy read: %w", err)
		}
		if st != nil {
			return fmt.Errorf("language pack %q still installed after destroy", tag)
		}
		return nil
	}
}

// TestAccWindowsLanguagePack_Basic — Create + Read + idempotency.
func TestAccWindowsLanguagePack_Basic(t *testing.T) {
	testAccLanguagePackPreCheck(t)
	requireLanguagePackFoDInstall(t, "fr-FR")

	cfg := languagePackAccConfig("fr-FR")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccLanguagePackGone("fr-FR"),
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_language_pack.acc", "id", "fr-FR"),
					resource.TestCheckResourceAttr("windows_language_pack.acc", "language", "fr-FR"),
					resource.TestCheckResourceAttr("windows_language_pack.acc", "installed", "true"),
					resource.TestCheckResourceAttr("windows_language_pack.acc", "capability_name", "Language.Basic~~~fr-FR~0.0.1.0"),
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsLanguagePack_UpdateInPlace — changing regional_format (and
// other settings-only attributes) converges without replacement.
func TestAccWindowsLanguagePack_UpdateInPlace(t *testing.T) {
	testAccLanguagePackPreCheck(t)
	requireLanguagePackFoDInstall(t, "fr-FR")

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccLanguagePackGone("fr-FR"),
		Steps: []resource.TestStep{
			{
				Config: languagePackAccConfig("fr-FR"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_language_pack.acc", "installed", "true"),
				),
			},
			{
				Config: languagePackAccConfigRegional("fr-FR", "fr-FR"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_language_pack.acc", "regional_format", "fr-FR"),
					resource.TestCheckResourceAttr("windows_language_pack.acc", "installed", "true"),
				),
			},
		},
	})
}

// TestAccWindowsLanguagePack_ForceNew — changing language replaces the pack.
func TestAccWindowsLanguagePack_ForceNew(t *testing.T) {
	testAccLanguagePackPreCheck(t)
	requireLanguagePackFoDInstall(t, "fr-FR")

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: languagePackAccConfig("fr-FR"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_language_pack.acc", "id", "fr-FR"),
				),
			},
			{
				Config: languagePackAccConfig("de-DE"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_language_pack.acc", "id", "de-DE"),
					resource.TestCheckResourceAttr("windows_language_pack.acc", "language", "de-DE"),
					resource.TestCheckResourceAttr("windows_language_pack.acc", "installed", "true"),
				),
			},
		},
	})
}

// TestAccWindowsLanguagePack_Import — import an installed pack by its BCP-47 tag.
func TestAccWindowsLanguagePack_Import(t *testing.T) {
	testAccLanguagePackPreCheck(t)
	requireLanguagePackFoDInstall(t, "fr-FR")

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccLanguagePackGone("fr-FR"),
		Steps: []resource.TestStep{
			{
				Config: languagePackAccConfig("fr-FR"),
			},
			{
				ResourceName:      "windows_language_pack.acc",
				ImportState:       true,
				ImportStateId:     "fr-FR",
				ImportStateVerify: false, // configured inputs (type/viaCap/flags) are not read back
			},
		},
	})
}

// TestAccWindowsLanguagePack_Drift — out-of-band delete surfaces a
// non-empty plan (the pack is recreated on next apply).
func TestAccWindowsLanguagePack_Drift(t *testing.T) {
	testAccLanguagePackPreCheck(t)
	requireLanguagePackFoDInstall(t, "fr-FR")

	cfg := languagePackAccConfig("fr-FR")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccLanguagePackGone("fr-FR"),
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_language_pack.acc", "installed", "true"),
					// Remove the pack behind Terraform's back: the next
					// refresh must report drift (recreate plan).
					func(*terraform.State) error {
						c := accLanguagePackClient(t)
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
						defer cancel()
						return c.Delete(ctx, "fr-FR")
					},
				),
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

// TestAccWindowsLanguagePack_Delete — destroy removes the pack (CheckDestroy).
func TestAccWindowsLanguagePack_Delete(t *testing.T) {
	testAccLanguagePackPreCheck(t)
	requireLanguagePackFoDInstall(t, "fr-FR")

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkAccLanguagePackGone("fr-FR"),
		Steps: []resource.TestStep{
			{
				Config: languagePackAccConfig("fr-FR"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_language_pack.acc", "installed", "true"),
				),
			},
		},
	})
}
