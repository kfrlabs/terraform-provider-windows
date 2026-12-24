//go:build acceptance

// Package provider — acceptance test for the windows_update_settings
// data source.
//
// Singleton contract: there are no lookup keys and no not_found case —
// an absent ROOT/AU configuration is a successful all-null read on any
// reachable host, so (unlike keyed data sources) there is deliberately
// no _notFound step and no CheckDestroy. The read does pay one slow
// cost: the Windows Update Agent COM pending-update search, bounded by
// an explicit timeouts.read below.
//
// Requires: TF_ACC=1, WINDOWS_HOST, WINDOWS_USERNAME plus a credential
// (see acc_test_helper.go), and a reachable Windows target whose
// wuauserv is running (the pending enumeration is fail-closed).
package provider

import (
	"fmt"
	"os"
	"strconv"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func testAccUpdateSettingsDSPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// testAccCheckUpdateSettingsPendingInvariant verifies the supported-host
// invariant on the live host: pending_update_count always equals
// len(pending_update_titles), regardless of whether any updates pend.
func testAccCheckUpdateSettingsPendingInvariant(name string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("resource %q not found in state", name)
		}
		count, err := strconv.Atoi(rs.Primary.Attributes["pending_update_count"])
		if err != nil {
			return fmt.Errorf("pending_update_count is not a number: %v (attributes: %v)", err, rs.Primary.Attributes["pending_update_count"])
		}
		nTitles, err := strconv.Atoi(rs.Primary.Attributes["pending_update_titles.#"])
		if err != nil {
			return fmt.Errorf("pending_update_titles.# is not a number: %v", err)
		}
		if count != nTitles {
			return fmt.Errorf("pending_update_count = %d, want len(pending_update_titles) = %d", count, nTitles)
		}
		return nil
	}
}

// TestAccWindowsUpdateSettingsDataSource_Basic reads the singleton
// Windows Update configuration of the target host with no inputs and
// verifies the fixed singleton id plus the always-computed status
// attributes (reboot_required, pending_update_count). Config values
// themselves are host-dependent (absent = null is a valid result), so
// they are not asserted beyond the invariant above.
func TestAccWindowsUpdateSettingsDataSource_Basic(t *testing.T) {
	testAccUpdateSettingsDSPreCheck(t)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
data "windows_update_settings" "current" {
  timeouts = {
    read = "10m"
  }
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_update_settings.current", "id", "windows_update_settings"),
					resource.TestCheckResourceAttrSet("data.windows_update_settings.current", "reboot_required"),
					resource.TestCheckResourceAttrSet("data.windows_update_settings.current", "pending_update_count"),
					testAccCheckUpdateSettingsPendingInvariant("data.windows_update_settings.current"),
				),
			},
		},
	})
}
