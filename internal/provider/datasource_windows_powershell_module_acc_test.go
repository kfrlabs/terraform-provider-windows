//go:build acceptance

// Package provider — acceptance tests for the windows_powershell_module
// data source (read-only twin of the windows_powershell_module resource).
//
// Requires:
//
//   - TF_ACC=1 and -tags acceptance
//   - WINDOWS_HOST / WINDOWS_USERNAME plus a credential (see acc_test_helper.go)
//   - A Windows target with pwsh >= 7.4 and Microsoft.PowerShell.PSResourceGet
//     (a PowerShell 5.1-only host is skipped via requirePowershellModuleEngine
//     from the twin resource acceptance tests: every operation correctly
//     fails there with module_missing)
//   - Local Administrator rights (the seed resource installs AllUsers scope)
//   - Outbound HTTPS from the target to PSGallery (seed install)
//
// The Basic scenario seeds the module through the twin resource in the same
// configuration (the data source references the resource attributes, so the
// graph installs before the read) and verifies the observed computed
// attributes. The module/pin default to Pester 5.5.0 and are overridable via
// WINDOWS_POWERSHELL_MODULE_NAME / WINDOWS_POWERSHELL_MODULE_VERSION — see
// the twin resource acceptance file header (helpers psmAccName/psmAccVersion
// are shared; use the canonical PSGallery casing, which `id` carries).
//
// No CheckDestroy: the data source creates nothing; the seed resource is
// destroyed by the framework's normal teardown.
package provider

import (
	"fmt"
	"os"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func testAccPowershellModuleDSPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// psmDSAccConfig renders the data source block. Name and version reference
// the seed resource so Terraform installs the module before reading it.
func psmDSAccConfig() string {
	return `
data "windows_powershell_module" "acc" {
  name       = windows_powershell_module.acc.name
  version    = windows_powershell_module.acc.version
  depends_on = [windows_powershell_module.acc]
}
`
}

// psmDSAccCheckInstalledVersionEqual asserts the data source's
// installed_version denotes the same release as want under
// PowershellModuleVersionsEqual (numeric-equal components, case-insensitive
// prerelease remainder). This mirrors the twin resource's
// psmAccCheckInstalledVersionEqual: the shipped installed_version is the
// reconstructed full version, so a short pin (e.g. 5.5) is observed as
// 5.5.0 on the host and exact string equality would fail spuriously.
func psmDSAccCheckInstalledVersionEqual(want string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources["data.windows_powershell_module.acc"]
		if !ok || rs.Primary == nil {
			return fmt.Errorf("data.windows_powershell_module.acc not found in state")
		}
		got := rs.Primary.Attributes["installed_version"]
		if !winclient.PowershellModuleVersionsEqual(want, got) {
			return fmt.Errorf("installed_version = %q, want release equal to %q", got, want)
		}
		return nil
	}
}

// TestAccWindowsPowershellModuleDataSource_Basic — seed via the twin
// resource (pinned), then read back through the data source and verify the
// computed attributes: id is the canonical module name, version echoes the
// pin, installed_version is numeric-equal to the pin (the host reconstructs
// the full version, e.g. pin 5.5 -> observed 5.5.0), repository defaults to
// PSGallery (config echo).
func TestAccWindowsPowershellModuleDataSource_Basic(t *testing.T) {
	testAccPowershellModuleDSPreCheck(t)
	name := psmAccName()
	version := psmAccVersion()
	requirePowershellModuleEngine(t, name)

	cfg := psmAccConfig(name, version) + psmDSAccConfig()
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_powershell_module.acc", "id", name),
					resource.TestCheckResourceAttr("data.windows_powershell_module.acc", "name", name),
					resource.TestCheckResourceAttr("data.windows_powershell_module.acc", "version", version),
					psmDSAccCheckInstalledVersionEqual(version),
					resource.TestCheckResourceAttr("data.windows_powershell_module.acc", "repository", "PSGallery"),
					resource.TestCheckResourceAttrSet("data.windows_powershell_module.acc", "description"),
				),
			},
			{
				// Data source reads are always re-evaluated; a second
				// plan against the same config must be empty.
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsPowershellModuleDataSource_NotFound — looking up a module
// that is not installed in AllUsers scope surfaces an explicit not_found
// error (never silent empty state).
func TestAccWindowsPowershellModuleDataSource_NotFound(t *testing.T) {
	testAccPowershellModuleDSPreCheck(t)
	requirePowershellModuleEngine(t, psmAccName())

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
data "windows_powershell_module" "missing" {
  name = "TfAccDefinitelyNotInstalledModuleXyz123"
}
`,
				ExpectError: regexp.MustCompile(`not_found`),
			},
		},
	})
}
