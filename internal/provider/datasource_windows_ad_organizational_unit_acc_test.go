//go:build acceptance

// Package provider — acceptance tests for windows_ad_organizational_unit data source.
//
// Requires TF_ACC=1, WINDOWS_HOST / WINDOWS_USERNAME / a credential
// (see acc_test_helper.go), and a Windows target reachable over SSH
// that can run the RSAT ActiveDirectory module (Windows PowerShell
// 5.1) against a domain controller (see the twin resource acceptance
// suite, resource_windows_ad_organizational_unit_acc_test.go).
//
// Happy-path tests provision their own throwaway OU via the sibling
// windows_ad_organizational_unit resource (unprotected, so the
// framework destroy can succeed) and then read it back through the
// data source. Gated on the same cached AD probe as the resource
// suite: non-AD hosts skip cleanly instead of failing at fixture
// Create.
package provider

import (
	"fmt"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

func testAccADOUDSPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
	testAccADUserRequireADHost(t)
}

// dsADOUAccFixtureConfig renders a fixture
// windows_ad_organizational_unit resource (unprotected, so destroy
// succeeds) plus a data source that looks it up via the given lookup
// block body (`distinguished_name = ...` or `object_guid = ...`,
// referencing the fixture so the OU always exists at read time).
func dsADOUAccFixtureConfig(name, lookup string) string {
	return fmt.Sprintf(`
resource "windows_ad_organizational_unit" "fixture" {
  name = %q
  description = "created by data source acceptance test"
  display_name = "Fixture OU"
  protected_from_accidental_deletion = false
}

data "windows_ad_organizational_unit" "lookup" {
  %s
}
`, name, lookup)
}

// TestAccWindowsADOrganizationalUnitDataSource_Basic — happy-path
// lookup by distinguished_name referenced from the fixture: computed
// attributes (synthesised id/object_guid, DN, protection flag) match.
func TestAccWindowsADOrganizationalUnitDataSource_Basic(t *testing.T) {
	testAccADOUDSPreCheck(t)

	name := adOUAccName("odsb")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADOUDestroyed,
		Steps: []resource.TestStep{
			{
				Config: dsADOUAccFixtureConfig(name, "distinguished_name = windows_ad_organizational_unit.fixture.distinguished_name"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_ad_organizational_unit.lookup", "name", name),
					resource.TestCheckResourceAttr("data.windows_ad_organizational_unit.lookup", "description", "created by data source acceptance test"),
					resource.TestCheckResourceAttr("data.windows_ad_organizational_unit.lookup", "display_name", "Fixture OU"),
					resource.TestCheckResourceAttr("data.windows_ad_organizational_unit.lookup", "protected_from_accidental_deletion", "false"),
					resource.TestMatchResourceAttr("data.windows_ad_organizational_unit.lookup", "id", adUserAccGUIDPattern),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_organizational_unit.lookup", "id",
						"windows_ad_organizational_unit.fixture", "id"),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_organizational_unit.lookup", "object_guid",
						"windows_ad_organizational_unit.fixture", "id"),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_organizational_unit.lookup", "distinguished_name",
						"windows_ad_organizational_unit.fixture", "distinguished_name"),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_organizational_unit.lookup", "path",
						"windows_ad_organizational_unit.fixture", "path"),
				),
			},
		},
	})
}

// TestAccWindowsADOrganizationalUnitDataSource_ByDistinguishedName —
// lookup by a literal DN assembled from the fixture name and path
// (rather than the fixture's distinguished_name attribute), proving
// the -Identity DN resolution directly.
func TestAccWindowsADOrganizationalUnitDataSource_ByDistinguishedName(t *testing.T) {
	testAccADOUDSPreCheck(t)

	name := adOUAccName("odsd")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADOUDestroyed,
		Steps: []resource.TestStep{
			{
				Config: dsADOUAccFixtureConfig(name,
					fmt.Sprintf("distinguished_name = \"OU=%s,${windows_ad_organizational_unit.fixture.path}\"", name)),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_ad_organizational_unit.lookup", "name", name),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_organizational_unit.lookup", "id",
						"windows_ad_organizational_unit.fixture", "id"),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_organizational_unit.lookup", "distinguished_name",
						"windows_ad_organizational_unit.fixture", "distinguished_name"),
				),
			},
		},
	})
}

// TestAccWindowsADOrganizationalUnitDataSource_ByObjectGUID — lookup
// by object_guid (the fixture's id, an unbraced lowercase GUID).
func TestAccWindowsADOrganizationalUnitDataSource_ByObjectGUID(t *testing.T) {
	testAccADOUDSPreCheck(t)

	name := adOUAccName("odsg")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADOUDestroyed,
		Steps: []resource.TestStep{
			{
				Config: dsADOUAccFixtureConfig(name, "object_guid = windows_ad_organizational_unit.fixture.id"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_ad_organizational_unit.lookup", "name", name),
					resource.TestMatchResourceAttr("data.windows_ad_organizational_unit.lookup", "id", adUserAccGUIDPattern),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_organizational_unit.lookup", "object_guid",
						"windows_ad_organizational_unit.fixture", "id"),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_organizational_unit.lookup", "distinguished_name",
						"windows_ad_organizational_unit.fixture", "distinguished_name"),
				),
			},
		},
	})
}

// TestAccWindowsADOrganizationalUnitDataSource_NotFound — looking up
// an OU that does not exist is a Terraform error naming the lookup
// key, never a silent empty result.
func TestAccWindowsADOrganizationalUnitDataSource_NotFound(t *testing.T) {
	testAccADOUDSPreCheck(t)

	ghost := fmt.Sprintf("%08x-1111-2222-3333-444455556666", time.Now().Unix()%0xffffffff)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
data "windows_ad_organizational_unit" "missing" {
  object_guid = %q
}
`, ghost),
				ExpectError: regexp.MustCompile(`(?i)not[_ ]found`),
			},
		},
	})
}
