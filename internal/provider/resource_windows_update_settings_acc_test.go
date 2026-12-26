//go:build acceptance

// Package provider — acceptance tests for windows_update_settings.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME plus a credential (see acc_test_helper.go)
//   - A Windows target with SSH enabled and Local Administrator rights
//     (the resource writes HKLM policy keys).
//
// SAFETY: this is a singleton over the host's WindowsUpdate.admx policy
// keys. Applying it converges the full managed value set (null deletes),
// and destroy removes every managed value (Not Configured). These tests
// therefore only ever write benign, obviously-test values (example WSUS
// URLs that need not resolve — registry configuration never contacts the
// service) and the framework destroy at the end of each case cleans up.
package provider

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func testAccUpdateSettingsPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// newAccUpdateSettingsClient builds a direct winclient for out-of-band
// drift mutation and the destroy check. ResolveFromEnv is intentional
// here (mirrors the provider's own env fallback, incl. the public-key leg).
func newAccUpdateSettingsClient() (*winclient.UpdateSettingsClientImpl, error) {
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
	return winclient.NewUpdateSettingsClient(c), nil
}

func updateSettingsAccConfig(label, body string) string {
	return fmt.Sprintf(`
resource "windows_update_settings" %q {
%s
}
`, label, body)
}

const updateSettingsAccWSUSBody = `
  use_wsus_server        = true
  wsus_server_url        = "http://wsus.tfacc.example:8530"
  wsus_status_server_url = "http://wsus.tfacc.example:8530/status"
`

// TestAccWindowsUpdateSettings_Basic — create + read + idempotency.
func TestAccWindowsUpdateSettings_Basic(t *testing.T) {
	testAccUpdateSettingsPreCheck(t)

	cfg := updateSettingsAccConfig("test", updateSettingsAccWSUSBody+`
  target_group_enabled = true
  target_group         = "TFACC;Servers"
  no_auto_update       = false
  au_options           = 2
`)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_update_settings.test", "id", "windows_update_settings"),
					resource.TestCheckResourceAttr("windows_update_settings.test", "use_wsus_server", "true"),
					resource.TestCheckResourceAttr("windows_update_settings.test", "wsus_server_url", "http://wsus.tfacc.example:8530"),
					resource.TestCheckResourceAttr("windows_update_settings.test", "wsus_status_server_url", "http://wsus.tfacc.example:8530/status"),
					resource.TestCheckResourceAttr("windows_update_settings.test", "target_group", "TFACC;Servers"),
					resource.TestCheckResourceAttr("windows_update_settings.test", "no_auto_update", "false"),
					resource.TestCheckResourceAttr("windows_update_settings.test", "au_options", "2"),
					resource.TestCheckResourceAttrSet("windows_update_settings.test", "reboot_required"),
				),
			},
			// Idempotency: replanning the same config yields no diff
			// (absent-vs-0 tri-state fidelity must round-trip exactly).
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsUpdateSettings_UpdateInPlace — changing wsus_server_url and
// au_options/scheduled settings updates in place: no attribute is ForceNew.
func TestAccWindowsUpdateSettings_UpdateInPlace(t *testing.T) {
	testAccUpdateSettingsPreCheck(t)

	v1 := updateSettingsAccConfig("upd", updateSettingsAccWSUSBody+`
  au_options = 2
`)
	v2 := updateSettingsAccConfig("upd", `
  use_wsus_server        = true
  wsus_server_url        = "http://wsus2.tfacc.example:8530"
  wsus_status_server_url = "http://wsus2.tfacc.example:8530/status"
  au_options                 = 4
  scheduled_install_day      = 1
  scheduled_install_time     = 3
  scheduled_install_every_week = true
`)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: v1,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_update_settings.upd", "wsus_server_url", "http://wsus.tfacc.example:8530"),
					resource.TestCheckResourceAttr("windows_update_settings.upd", "au_options", "2"),
				),
			},
			{
				Config: v2,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_update_settings.upd", "id", "windows_update_settings"),
					resource.TestCheckResourceAttr("windows_update_settings.upd", "wsus_server_url", "http://wsus2.tfacc.example:8530"),
					resource.TestCheckResourceAttr("windows_update_settings.upd", "au_options", "4"),
					resource.TestCheckResourceAttr("windows_update_settings.upd", "scheduled_install_day", "1"),
					resource.TestCheckResourceAttr("windows_update_settings.upd", "scheduled_install_time", "3"),
					resource.TestCheckResourceAttr("windows_update_settings.upd", "scheduled_install_every_week", "true"),
				),
			},
		},
	})
}

// TestAccWindowsUpdateSettings_TriStateExplicitFalse — explicit false/0 is
// written as DWORD 0 (Disabled) and reads back as false/0; removing the
// attributes afterwards deletes the registry values (Not Configured).
func TestAccWindowsUpdateSettings_TriStateExplicitFalse(t *testing.T) {
	testAccUpdateSettingsPreCheck(t)

	v1 := updateSettingsAccConfig("tri", `
  use_wsus_server                   = false
  wsus_server_url                   = "http://wsus.tfacc.example:8530"
  wsus_status_server_url            = "http://wsus.tfacc.example:8530/status"
  defer_quality_updates_enabled     = true
  defer_quality_updates_period_in_days = 0
  no_auto_update                    = false
  au_options                        = 2
`)
	v2 := updateSettingsAccConfig("tri", `
  au_options = 2
`)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: v1,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_update_settings.tri", "use_wsus_server", "false"),
					resource.TestCheckResourceAttr("windows_update_settings.tri", "defer_quality_updates_period_in_days", "0"),
					resource.TestCheckResourceAttr("windows_update_settings.tri", "no_auto_update", "false"),
				),
			},
			// Removing the attributes converges to Not Configured: the
			// empty plan that follows proves the read-back matches.
			{
				Config: v2,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_update_settings.tri", "id", "windows_update_settings"),
					resource.TestCheckResourceAttr("windows_update_settings.tri", "au_options", "2"),
				),
			},
			{
				Config:   v2,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsUpdateSettings_ScanSources — per-class scan sources. On
// Server 2019 the values are written verbatim and a warning is raised
// (never an error), so this is safe on every supported build.
func TestAccWindowsUpdateSettings_ScanSources(t *testing.T) {
	testAccUpdateSettingsPreCheck(t)

	cfg := updateSettingsAccConfig("scan", `
  use_update_class_policy_source        = true
  scan_source_for_feature_updates       = "wsus"
  scan_source_for_quality_updates       = "windows_update"
  scan_source_for_driver_updates        = "windows_update"
  scan_source_for_other_updates         = "wsus"
`)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_update_settings.scan", "use_update_class_policy_source", "true"),
					resource.TestCheckResourceAttr("windows_update_settings.scan", "scan_source_for_feature_updates", "wsus"),
					resource.TestCheckResourceAttr("windows_update_settings.scan", "scan_source_for_quality_updates", "windows_update"),
					resource.TestCheckResourceAttr("windows_update_settings.scan", "scan_source_for_driver_updates", "windows_update"),
					resource.TestCheckResourceAttr("windows_update_settings.scan", "scan_source_for_other_updates", "wsus"),
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsUpdateSettings_Drift — an out-of-band registry change is
// surfaced as a non-empty plan, and re-applying reconverges. The mutation
// runs in PreConfig after the managed apply, so the host already carries
// exactly the configured set (a partial SetConfig is therefore safe).
func TestAccWindowsUpdateSettings_Drift(t *testing.T) {
	testAccUpdateSettingsPreCheck(t)

	cfg := updateSettingsAccConfig("drift", `
  use_wsus_server = false
  au_options      = 2
`)
	two := int64(3)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.TestCheckResourceAttr(
					"windows_update_settings.drift", "au_options", "2"),
			},
			{
				PreConfig: func() {
					c, err := newAccUpdateSettingsClient()
					if err != nil {
						t.Fatalf("winclient.New: %v", err)
					}
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
					defer cancel()
					f := false
					if _, err := c.SetConfig(ctx, winclient.UpdateSettingsInput{
						UseWSUSServer: &f,
						AUOptions:     &two,
					}); err != nil {
						t.Fatalf("out-of-band drift update: %v", err)
					}
				},
				Config:             cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				// Applying again must converge back to the config.
				Config: cfg,
				Check: resource.TestCheckResourceAttr(
					"windows_update_settings.drift", "au_options", "2"),
			},
		},
	})
}

// TestAccWindowsUpdateSettings_Import — import by the fixed singleton ID.
func TestAccWindowsUpdateSettings_Import(t *testing.T) {
	testAccUpdateSettingsPreCheck(t)

	cfg := updateSettingsAccConfig("imp", updateSettingsAccWSUSBody+`
  au_options = 2
`)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
			},
			{
				ResourceName:      "windows_update_settings.imp",
				ImportState:       true,
				ImportStateId:     "windows_update_settings",
				ImportStateVerify: true,
				// timeouts has no prior value on import; reboot_required is
				// a live host probe and may legitimately move between the
				// apply and the import read.
				ImportStateVerifyIgnore: []string{"timeouts", "reboot_required"},
			},
		},
	})
}

// TestAccWindowsUpdateSettings_ImportInvalidID — only the exact singleton
// marker is a valid import ID.
func TestAccWindowsUpdateSettings_ImportInvalidID(t *testing.T) {
	testAccUpdateSettingsPreCheck(t)

	cfg := updateSettingsAccConfig("impbad", `
  au_options = 2
`)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
			},
			{
				ResourceName:  "windows_update_settings.impbad",
				ImportState:   true,
				ImportStateId: "bogus",
				ExpectError:   regexp.MustCompile(`(?i)invalid import id`),
			},
		},
	})
}

// TestAccWindowsUpdateSettings_DeleteResetsToNotConfigured — destroy
// removes every managed registry value; CheckDestroy proves the values set
// by this test are gone afterwards (deleted, never zero-written).
func TestAccWindowsUpdateSettings_DeleteResetsToNotConfigured(t *testing.T) {
	testAccUpdateSettingsPreCheck(t)

	cfg := updateSettingsAccConfig("del", updateSettingsAccWSUSBody+`
  no_auto_update = false
  au_options     = 2
`)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(_ *terraform.State) error {
			c, err := newAccUpdateSettingsClient()
			if err != nil {
				return fmt.Errorf("winclient.New: %w", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			st, err := c.GetConfig(ctx)
			if err != nil {
				return fmt.Errorf("post-destroy GetConfig: %w", err)
			}
			if st.UseWSUSServer != nil || st.WSUSServerURL != nil || st.WSUSStatusServerURL != nil ||
				st.NoAutoUpdate != nil || st.AUOptions != nil {
				return fmt.Errorf("managed values still present after destroy: %+v", st)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_update_settings.del", "use_wsus_server", "true"),
					resource.TestCheckResourceAttr("windows_update_settings.del", "au_options", "2"),
				),
			},
		},
	})
}

// TestAccWindowsUpdateSettings_InvalidCompanion — use_wsus_server=true
// without the paired URLs fails at plan time, before any host mutation.
func TestAccWindowsUpdateSettings_InvalidCompanion(t *testing.T) {
	testAccUpdateSettingsPreCheck(t)

	cfg := updateSettingsAccConfig("bad", `
  use_wsus_server = true
`)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      cfg,
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`wsus_server_url must be configured`),
			},
		},
	})
}

// TestAccWindowsUpdateSettings_ScheduledRequiresAU4 — scheduled_install_*
// without au_options=4 fails at plan time.
func TestAccWindowsUpdateSettings_ScheduledRequiresAU4(t *testing.T) {
	testAccUpdateSettingsPreCheck(t)

	cfg := updateSettingsAccConfig("bad2", `
  scheduled_install_day = 1
`)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      cfg,
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?i)au_options = 4 required`),
			},
		},
	})
}

// TestAccWindowsUpdateSettings_InvalidURL — non-http(s) WSUS URLs fail at
// plan time.
func TestAccWindowsUpdateSettings_InvalidURL(t *testing.T) {
	testAccUpdateSettingsPreCheck(t)

	cfg := updateSettingsAccConfig("bad3", `
  wsus_server_url = "ftp://wsus.tfacc.example:8530"
`)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      cfg,
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`must be a valid http/https URL`),
			},
		},
	})
}
