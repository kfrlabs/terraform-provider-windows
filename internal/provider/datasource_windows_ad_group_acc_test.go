//go:build acceptance

// Package provider — acceptance tests for windows_ad_group data source.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME / a credential (see acc_test_helper.go)
//   - A Windows target reachable over SSH that can run the RSAT
//     ActiveDirectory module (Windows PowerShell 5.1) against a domain
//     controller: either the SSH target is itself a DC, or the provider
//     active_directory block / WINDOWS_AD_SERVER + WINDOWS_AD_USERNAME +
//     WINDOWS_AD_PASSWORD supply a pinned DC and a service credential with
//     rights to create/read groups in the default container (see the twin
//     resource acceptance suite, resource_windows_ad_group_acc_test.go).
//
// Both happy-path tests provision their own throwaway group via the sibling
// windows_ad_group resource and then look it up through the data source by a
// different key than the resource used to create it, so no pre-existing
// group (with a machine-specific GUID/SID/DN) is assumed. The framework
// destroy at the end of each test removes the fixture.
//
// All tests skip immediately when TF_ACC is not set. They are also
// gated on the cached AD probe in the twin resource suite
// (testAccADGroupRequireADHost): on a non-AD host (e.g. GitHub
// windows-latest, no RSAT module / no domain) they skip with a
// clear message instead of failing at fixture Create; on a LAB DC
// the probe passes and they run normally.
package provider

import (
	"fmt"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

func testAccADGroupDSPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
	testAccADGroupRequireADHost(t)
}

// dsADGroupAccFixtureConfig renders a fixture windows_ad_group resource (a
// throwaway group) plus a data source that looks it up via the given lookup
// block body (`sam_account_name = ...`, `distinguished_name = ...` or
// `object_guid = ...`, referencing the fixture so the group always exists
// at read time).
func dsADGroupAccFixtureConfig(sam, lookup string) string {
	return fmt.Sprintf(`
resource "windows_ad_group" "fixture" {
  name             = %q
  scope            = "Global"
  category         = "Security"
  sam_account_name = %q
  description      = "created by data source acceptance test"
  display_name     = "Fixture Group"
}

data "windows_ad_group" "lookup" {
  %s
}
`, adGroupAccName(sam), sam, lookup)
}

// TestAccWindowsADGroupDataSource_Basic — happy-path lookup by
// sAMAccountName: computed attributes (synthesised id/object_guid, DN, SID,
// scope/category) match the fixture resource.
func TestAccWindowsADGroupDataSource_Basic(t *testing.T) {
	testAccADGroupDSPreCheck(t)

	sam := adGroupAccSAM("dsb")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADGroupDestroyed,
		Steps: []resource.TestStep{
			{
				Config: dsADGroupAccFixtureConfig(sam, "sam_account_name = windows_ad_group.fixture.sam_account_name"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_ad_group.lookup", "sam_account_name", sam),
					resource.TestCheckResourceAttr("data.windows_ad_group.lookup", "name", adGroupAccName(sam)),
					resource.TestCheckResourceAttr("data.windows_ad_group.lookup", "scope", "Global"),
					resource.TestCheckResourceAttr("data.windows_ad_group.lookup", "category", "Security"),
					resource.TestCheckResourceAttr("data.windows_ad_group.lookup", "description", "created by data source acceptance test"),
					resource.TestCheckResourceAttr("data.windows_ad_group.lookup", "display_name", "Fixture Group"),
					resource.TestMatchResourceAttr("data.windows_ad_group.lookup", "id", adGroupAccGUIDPattern),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_group.lookup", "id",
						"windows_ad_group.fixture", "id"),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_group.lookup", "object_guid",
						"windows_ad_group.fixture", "id"),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_group.lookup", "distinguished_name",
						"windows_ad_group.fixture", "distinguished_name"),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_group.lookup", "sid",
						"windows_ad_group.fixture", "sid"),
					resource.TestMatchResourceAttr("data.windows_ad_group.lookup", "sid",
						regexp.MustCompile(`^S-1-5-`)),
					resource.TestCheckResourceAttrSet("data.windows_ad_group.lookup", "path"),
				),
			},
		},
	})
}

// TestAccWindowsADGroupDataSource_ByDistinguishedName — happy-path lookup by
// distinguished_name (the value AD assigned, referenced from the fixture).
func TestAccWindowsADGroupDataSource_ByDistinguishedName(t *testing.T) {
	testAccADGroupDSPreCheck(t)

	sam := adGroupAccSAM("dsd")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADGroupDestroyed,
		Steps: []resource.TestStep{
			{
				Config: dsADGroupAccFixtureConfig(sam, "distinguished_name = windows_ad_group.fixture.distinguished_name"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_ad_group.lookup", "sam_account_name", sam),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_group.lookup", "id",
						"windows_ad_group.fixture", "id"),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_group.lookup", "distinguished_name",
						"windows_ad_group.fixture", "distinguished_name"),
				),
			},
		},
	})
}

// TestAccWindowsADGroupDataSource_ByObjectGUID — happy-path lookup by
// object_guid (the fixture's id, an unbraced lowercase GUID).
func TestAccWindowsADGroupDataSource_ByObjectGUID(t *testing.T) {
	testAccADGroupDSPreCheck(t)

	sam := adGroupAccSAM("dsg")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADGroupDestroyed,
		Steps: []resource.TestStep{
			{
				Config: dsADGroupAccFixtureConfig(sam, "object_guid = windows_ad_group.fixture.id"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_ad_group.lookup", "sam_account_name", sam),
					resource.TestMatchResourceAttr("data.windows_ad_group.lookup", "id", adGroupAccGUIDPattern),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_group.lookup", "object_guid",
						"windows_ad_group.fixture", "id"),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_group.lookup", "distinguished_name",
						"windows_ad_group.fixture", "distinguished_name"),
				),
			},
		},
	})
}

// TestAccWindowsADGroupDataSource_NotFound — looking up a group that does not
// exist is a Terraform error naming the lookup key, never a silent empty
// result (data sources never remove themselves from state).
func TestAccWindowsADGroupDataSource_NotFound(t *testing.T) {
	testAccADGroupDSPreCheck(t)

	// A sAMAccountName that cannot collide with a leftover fixture (the
	// tfno<6-digit> shape shares the adGroupAccSAM namespace).
	ghost := fmt.Sprintf("tfno%06d", time.Now().Unix()%1_000_000)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
data "windows_ad_group" "missing" {
  sam_account_name = %q
}
`, ghost),
				ExpectError: regexp.MustCompile(`(?i)not[_ ]found`),
			},
		},
	})
}
