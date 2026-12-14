//go:build acceptance

// Package provider — acceptance tests for the windows_dsc_resource data source.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME plus a credential env (see acc_test_helper.go)
//   - A Windows target with SSH enabled and Local Administrator rights
//     (machine-scope environment variables need admin).
//   - A node whose LCM uses PUSH (or Disabled) refresh mode with an Idle
//     state: the gateway never changes LCM settings and refuses Pull/busy
//     nodes with lcm_conflict (same gates as the twin resource tests).
//
// The _basic test seeds a dedicated TF_ACC_DSC_DS_TEST machine variable
// through the twin resource (converge plus destroy_properties teardown so
// nothing leaks), then reads it back through the data source. The _notFound
// test pins the module_not_found diagnostic with a bogus module name.
//
// Neither test skips by design: both run wherever the twin resource tests run
// (inbox PSDesiredStateConfiguration on Server 2025), so no
// testacc-allowed-skips.json entry is needed.
package provider

import (
	"os"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// testAccDSCDataSourcePreCheck guards every windows_dsc_resource data source
// acceptance test.
func testAccDSCDataSourcePreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// ---------------------------------------------------------------------------
// DS-AT-1 — Basic lookup of a managed Environment instance
// ---------------------------------------------------------------------------

// TestAccWindowsDSCResourceDataSource_Basic converges one machine environment
// variable via the twin resource, then reads it back through the data source
// and checks the projected computed attributes.
func TestAccWindowsDSCResourceDataSource_Basic(t *testing.T) {
	testAccDSCDataSourcePreCheck(t)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
resource "windows_dsc_resource" "ds_seed" {
  module_name   = "PSDesiredStateConfiguration"
  resource_name = "Environment"

  properties = {
    Ensure = "Present"
    Name   = "TF_ACC_DSC_DS_TEST"
    Value  = "ds-acc"
  }

  destroy_properties = {
    Ensure = "Absent"
    Name   = "TF_ACC_DSC_DS_TEST"
  }
}

data "windows_dsc_resource" "read" {
  module_name   = "PSDesiredStateConfiguration"
  resource_name = "Environment"

  properties = {
    Ensure = "Present"
    Name   = "TF_ACC_DSC_DS_TEST"
    Value  = "ds-acc"
  }

  depends_on = [windows_dsc_resource.ds_seed]
}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_dsc_resource.read", "module_name", "PSDesiredStateConfiguration"),
					resource.TestCheckResourceAttr("data.windows_dsc_resource.read", "resource_name", "Environment"),
					resource.TestCheckResourceAttr("data.windows_dsc_resource.read", "in_desired_state", "true"),
					resource.TestCheckResourceAttr("data.windows_dsc_resource.read", "reboot_required", "false"),
					resource.TestMatchResourceAttr("data.windows_dsc_resource.read", "id", regexp.MustCompile(`^PSDesiredStateConfiguration\|Environment\|[0-9a-f]{64}$`)),
					resource.TestMatchResourceAttr("data.windows_dsc_resource.read", "resolved_module_version", regexp.MustCompile(`^\d+\.\d+`)),
					resource.TestMatchResourceAttr("data.windows_dsc_resource.read", "current_state_json", regexp.MustCompile(`"Value":"ds-acc"`)),
				),
			},
		},
	})
}

// ---------------------------------------------------------------------------
// DS-AT-2 — Missing module returns a Terraform error
// ---------------------------------------------------------------------------

// TestAccWindowsDSCResourceDataSource_NotFound verifies that looking up a
// resource in a non-existent module produces a module_not_found Terraform
// error (not a silent empty result).
func TestAccWindowsDSCResourceDataSource_NotFound(t *testing.T) {
	testAccDSCDataSourcePreCheck(t)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
data "windows_dsc_resource" "missing" {
  module_name   = "NoSuchModuleTFACC"
  resource_name = "Environment"

  properties = {
    Ensure = "Present"
    Name   = "TF_ACC_DSC_DS_MISSING"
    Value  = "x"
  }
}
`,
				ExpectError: regexp.MustCompile(`module_not_found`),
			},
		},
	})
}
