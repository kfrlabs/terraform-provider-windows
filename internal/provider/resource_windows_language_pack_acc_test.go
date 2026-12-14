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
package provider

import (
	"context"
	"fmt"
	"os"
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
			// A typed not_found from a host that validates the tag is also gone.
			if winclient.IsLanguagePackError(err, winclient.LanguagePackErrorNotFound) ||
				winclient.IsLanguagePackError(err, winclient.LanguagePackErrorNotInstalled) {
				return nil
			}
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
					resource.TestCheckResourceAttr("windows_language_pack.acc", "capability_name", "Language.Basic~~~~fr-FR~0.0.1.0"),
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
