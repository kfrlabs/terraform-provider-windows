//go:build acceptance

// Package provider — acceptance tests for the windows_language_pack data source.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME plus a credential (see acc_test_helper.go)
//   - A reachable Windows target; reads are non-mutating and need no elevation.
//
// DS-AT-1  Basic lookup of the always-present en-US pack (no FoD install needed,
//
//	so no servicing-stack probe and no cleanup).
//
// DS-AT-2  Missing pack returns a Terraform not_found error (never a silent
//
//	empty result, never a state-clear like the resource drift path).
//
// All tests skip immediately when TF_ACC is not set. NO Update/Drift/Import,
// NO CheckDestroy: a data source manages no lifecycle.
package provider

import (
	"os"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// testAccLanguagePackDSPreCheck guards all language_pack data source acceptance tests.
func testAccLanguagePackDSPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// ---------------------------------------------------------------------------
// DS-AT-1 — Basic lookup of the always-installed en-US pack
// ---------------------------------------------------------------------------

// TestAccWindowsLanguagePackDataSource_Basic verifies that the data source
// reads the preinstalled en-US pack and maps id/capability/installed/live
// settings into state. en-US is guaranteed present on every Windows host, so
// no resource seed, FoD install, or cleanup is required.
func TestAccWindowsLanguagePackDataSource_Basic(t *testing.T) {
	testAccLanguagePackDSPreCheck(t)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `data "windows_language_pack" "test" { language = "en-US" }`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_language_pack.test", "id", "en-US"),
					resource.TestCheckResourceAttr("data.windows_language_pack.test", "language", "en-US"),
					resource.TestCheckResourceAttr("data.windows_language_pack.test", "installed", "true"),
					resource.TestCheckResourceAttr("data.windows_language_pack.test", "capability_name", "Language.Basic~~~en-US~0.0.1.0"),
					resource.TestCheckResourceAttrSet("data.windows_language_pack.test", "system_ui_language"),
					resource.TestCheckResourceAttrSet("data.windows_language_pack.test", "regional_format"),
				),
			},
		},
	})
}

// ---------------------------------------------------------------------------
// DS-AT-2 — Missing pack returns a Terraform not_found error
// ---------------------------------------------------------------------------

// TestAccWindowsLanguagePackDataSource_NotFound verifies that looking up a
// pack that is not installed on the target produces a Terraform error
// mentioning "not found" instead of an empty result. fr-FR is the
// representative install target of the resource suite (installed on demand,
// never preinstalled), so a pristine host reports it missing.
func TestAccWindowsLanguagePackDataSource_NotFound(t *testing.T) {
	testAccLanguagePackDSPreCheck(t)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      `data "windows_language_pack" "missing" { language = "fr-FR" }`,
				ExpectError: regexp.MustCompile(`not found`),
			},
		},
	})
}
