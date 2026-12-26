//go:build acceptance

// Package provider — acceptance-test skeleton for the windows_registry_value data source.
//
// Requires: TF_ACC=1, WINDOWS_HOST, WINDOWS_USERNAME, WINDOWS_PASSWORD.
// Run with: go test -tags acceptance ./internal/provider/ -run TestAccWindowsRegistryValueDataSource
package provider

import (
	"os"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

func testAccRegistryValueDSPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// TestAccWindowsRegistryValueDataSource_REGSZ reads a well-known REG_SZ value
// from HKLM that is always present on Windows hosts.
func TestAccWindowsRegistryValueDataSource_REGSZ(t *testing.T) {
	testAccRegistryValueDSPreCheck(t)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
data "windows_registry_value" "os_name" {
  hive = "HKLM"
  path = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"
  name = "ProductName"
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("data.windows_registry_value.os_name", "id"),
					resource.TestCheckResourceAttr("data.windows_registry_value.os_name", "type", "REG_SZ"),
					resource.TestCheckResourceAttrSet("data.windows_registry_value.os_name", "value_string"),
				),
			},
		},
	})
}

// TestAccWindowsRegistryValueDataSource_DefaultValue (#560) reads the
// unnamed Default value (name = "") of a key this test creates via the
// sibling resource, since no well-known host key guarantees a Default
// value. Previously the data source rejected name="" at plan time.
func TestAccWindowsRegistryValueDataSource_DefaultValue(t *testing.T) {
	testAccRegistryValueDSPreCheck(t)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
resource "windows_registry_value" "def" {
  hive         = "HKLM"
  path         = "SOFTWARE\\TF-Acc-Test-Registry"
  type         = "REG_SZ"
  value_string = "DefaultContent560"
}
`,
			},
			{
				Config: `
resource "windows_registry_value" "def" {
  hive         = "HKLM"
  path         = "SOFTWARE\\TF-Acc-Test-Registry"
  type         = "REG_SZ"
  value_string = "DefaultContent560"
}

data "windows_registry_value" "def" {
  hive       = "HKLM"
  path       = "SOFTWARE\\TF-Acc-Test-Registry"
  name       = ""
  depends_on = [windows_registry_value.def]
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_registry_value.def", "name", ""),
					resource.TestCheckResourceAttr("data.windows_registry_value.def", "value_string", "DefaultContent560"),
					resource.TestCheckResourceAttr("data.windows_registry_value.def", "id", `HKLM\SOFTWARE\TF-Acc-Test-Registry\`),
				),
			},
		},
	})
}

// TestAccWindowsRegistryValueDataSource_NotFound verifies that a missing value
// returns an error.
func TestAccWindowsRegistryValueDataSource_NotFound(t *testing.T) {
	testAccRegistryValueDSPreCheck(t)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
data "windows_registry_value" "missing" {
  hive = "HKLM"
  path = "SOFTWARE\\DoesNotExist\\ZZZ"
  name = "NoSuchValue"
}
`,
				ExpectError: regexp.MustCompile(`No registry value named .* was found`),
			},
		},
	})
}
