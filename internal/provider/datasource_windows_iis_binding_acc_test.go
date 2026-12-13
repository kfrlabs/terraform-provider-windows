//go:build acceptance

// Package provider — acceptance tests for the windows_iis_binding data source.
//
// Requires: TF_ACC=1, WINDOWS_HOST, WINDOWS_USERNAME + at least one credential,
// and a Windows target with IIS installed.
// Run with: go test -tags acceptance ./internal/provider/ -run TestAccWindowsIISBindingDataSource
//
// DS-AT-1  Basic: seed a throwaway site + http binding via the sibling
// resource, look it up through the data source, check computed attributes.
// DS-AT-2  NotFound: missing binding returns a Terraform error.
//
// All tests skip immediately when TF_ACC is not set; fixtures are destroyed
// by the framework at the end of each test.
package provider

import (
	"fmt"
	"os"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

func testAccIISBindingDSPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

func testAccIISBindingDSFixtureConfig(site, binding string) string {
	return fmt.Sprintf(`
resource "windows_iis_site" "fixture" {
  name          = %[1]q
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "fixture" {
  site_name           = windows_iis_site.fixture.name
  binding_information = %[2]q
  protocol            = "http"
}

data "windows_iis_binding" "lookup" {
  site_name           = windows_iis_binding.fixture.site_name
  binding_information = windows_iis_binding.fixture.binding_information
}
`, site, binding)
}

// TestAccWindowsIISBindingDataSource_Basic seeds a site + binding and looks it
// up through the data source by (site_name, binding_information).
func TestAccWindowsIISBindingDataSource_Basic(t *testing.T) {
	testAccIISBindingDSPreCheck(t)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccIISBindingDSFixtureConfig("TF-ACC-iisbind-ds", "*:8081:ds.example.com"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_iis_binding.lookup", "site_name", "TF-ACC-iisbind-ds"),
					resource.TestCheckResourceAttr("data.windows_iis_binding.lookup", "protocol", "http"),
					resource.TestCheckResourceAttr("data.windows_iis_binding.lookup", "port", "8081"),
					resource.TestCheckResourceAttr("data.windows_iis_binding.lookup", "host_header", "ds.example.com"),
					resource.TestCheckResourceAttr("data.windows_iis_binding.lookup", "ip_address", "*"),
					resource.TestCheckResourceAttr("data.windows_iis_binding.lookup", "id", "TF-ACC-iisbind-ds|http|*:8081:ds.example.com"),
				),
			},
		},
	})
}

// TestAccWindowsIISBindingDataSource_NotFound verifies that a missing binding
// returns an error rather than a silent empty state.
func TestAccWindowsIISBindingDataSource_NotFound(t *testing.T) {
	testAccIISBindingDSPreCheck(t)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
data "windows_iis_binding" "missing" {
  site_name           = "TF-ACC-iisbind-ds-does-not-exist"
  binding_information = "*:18081:missing.example.com"
}
`,
				ExpectError: regexp.MustCompile(`not found`),
			},
		},
	})
}
