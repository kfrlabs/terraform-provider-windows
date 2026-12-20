//go:build acceptance

// Package provider — acceptance tests for the windows_capability data source.
//
// Requires:
//   - TF_ACC=1 and -tags acceptance
//   - WINDOWS_HOST / WINDOWS_USERNAME plus a credential (see acc_test_helper.go)
//   - A Windows target with the DISM capability cmdlets and Local
//     Administrator rights for the SSH account.
//
// The capability under test defaults to OpenSSH.Server~~~~0.0.1.0 and is
// overridable via WINDOWS_CAPABILITY_NAME (shared with the resource suite in
// resource_windows_capability_acc_test.go). A data source read manages no
// lifecycle: there is deliberately no Update/Drift/Import step and no
// CheckDestroy — the basic lookup succeeds for every catalog-known
// capability whatever its State (including NotPresent), so it must not
// assert installed=true.
package provider

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// TestAccWindowsCapabilityDataSource_Basic — happy-path lookup by exact
// name: the canonical id/name and the computed observed attributes are
// populated. install_state/installed are checked for presence/coherence
// only, since a catalog-known capability may legitimately be NotPresent.
func TestAccWindowsCapabilityDataSource_Basic(t *testing.T) {
	testAccCapabilityPreCheck(t)
	name := capabilityName()

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
data "windows_capability" "test" {
  name = %q
}
`, name),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_capability.test", "id", name),
					resource.TestCheckResourceAttr("data.windows_capability.test", "name", name),
					resource.TestCheckResourceAttrSet("data.windows_capability.test", "display_name"),
					resource.TestCheckResourceAttrSet("data.windows_capability.test", "install_state"),
					resource.TestCheckResourceAttrSet("data.windows_capability.test", "installed"),
					resource.TestCheckResourceAttrSet("data.windows_capability.test", "restart_pending"),
				),
			},
		},
	})
}

// TestAccWindowsCapabilityDataSource_NotFound — a name absent from the host
// capability catalog is a hard error, never a silent empty state. The
// diagnostic summary is "Data source not found: windows_capability ..."
// (the not_found kind); the pattern accepts either spelling of that signal.
func TestAccWindowsCapabilityDataSource_NotFound(t *testing.T) {
	testAccCapabilityPreCheck(t)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
data "windows_capability" "missing" {
  name = "CapabilityThatDoesNotExist-ZZZ~~~~0.0.1.0"
}
`,
				ExpectError: regexp.MustCompile(`(not_found|Data source not found: windows_capability)`),
			},
		},
	})
}
