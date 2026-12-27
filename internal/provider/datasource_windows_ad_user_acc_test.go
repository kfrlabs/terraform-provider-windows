//go:build acceptance

// Package provider — acceptance tests for windows_ad_user data source.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME / a credential (see acc_test_helper.go)
//   - A Windows target reachable over SSH that can run the RSAT
//     ActiveDirectory module (Windows PowerShell 5.1) against a domain
//     controller: either the SSH target is itself a DC, or the provider
//     active_directory block / WINDOWS_AD_SERVER + WINDOWS_AD_USERNAME +
//     WINDOWS_AD_PASSWORD supply a pinned DC and a service credential with
//     rights to create/read users in the default container (see the twin
//     resource acceptance suite, resource_windows_ad_user_acc_test.go).
//
// Both happy-path tests provision their own throwaway user via the sibling
// windows_ad_user resource and then look it up through the data source by a
// different key than the resource used to create it, so no pre-existing
// account (with a machine-specific GUID/SID/DN) is assumed. The framework
// destroy at the end of each test removes the fixture.
//
// All tests skip immediately when TF_ACC is not set. They are also
// gated on the cached AD probe in the twin resource suite
// (testAccADUserRequireADHost): on a non-AD host (e.g. GitHub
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

func testAccADUserDSPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
	testAccADUserRequireADHost(t)
}

// dsADUserAccFixtureConfig renders a fixture windows_ad_user resource (a
// disabled throwaway user) plus a data source that looks it up via the given
// lookup block body (`sam_account_name = ...`, `distinguished_name = ...`
// or `object_guid = ...`, referencing the fixture so the user always exists
// at read time). The password literal is a dummy complexity-satisfying
// value, shared with the resource acceptance suite; it is WriteOnly and
// never asserted on.
func dsADUserAccFixtureConfig(sam, lookup string) string {
	return fmt.Sprintf(`
resource "windows_ad_user" "fixture" {
  name                = %q
  sam_account_name    = %q
  given_name          = "Ada"
  surname             = "Lovelace"
  title               = "Engineer"
  description         = "created by data source acceptance test"
  enabled             = false
  password_wo         = "Xq9!vB7#mZ2$pL8wQ3nR7"
  password_wo_version = 1
}

data "windows_ad_user" "lookup" {
  %s
}
`, sam, sam, lookup)
}

// TestAccWindowsADUserDataSource_Basic — happy-path lookup by
// sAMAccountName: a few computed attributes (synthesised id/object_guid,
// DN, SID, profile fields) match the fixture resource.
func TestAccWindowsADUserDataSource_Basic(t *testing.T) {
	testAccADUserDSPreCheck(t)

	sam := adUserAccSAM("dsb")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: dsADUserAccFixtureConfig(sam, "sam_account_name = windows_ad_user.fixture.sam_account_name"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_ad_user.lookup", "sam_account_name", sam),
					resource.TestCheckResourceAttr("data.windows_ad_user.lookup", "name", sam),
					resource.TestCheckResourceAttr("data.windows_ad_user.lookup", "given_name", "Ada"),
					resource.TestCheckResourceAttr("data.windows_ad_user.lookup", "surname", "Lovelace"),
					resource.TestCheckResourceAttr("data.windows_ad_user.lookup", "title", "Engineer"),
					resource.TestCheckResourceAttr("data.windows_ad_user.lookup", "enabled", "false"),
					resource.TestMatchResourceAttr("data.windows_ad_user.lookup", "id", adUserAccGUIDPattern),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_user.lookup", "id",
						"windows_ad_user.fixture", "id"),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_user.lookup", "object_guid",
						"windows_ad_user.fixture", "id"),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_user.lookup", "distinguished_name",
						"windows_ad_user.fixture", "distinguished_name"),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_user.lookup", "sid",
						"windows_ad_user.fixture", "sid"),
					resource.TestMatchResourceAttr("data.windows_ad_user.lookup", "sid",
						regexp.MustCompile(`^S-1-5-`)),
					// Fixture omits UPN: stored empty, AD does not generate it (F04).
					resource.TestCheckResourceAttr("data.windows_ad_user.lookup", "user_principal_name", ""),
					resource.TestCheckResourceAttrSet("data.windows_ad_user.lookup", "path"),
					resource.TestCheckNoResourceAttr("data.windows_ad_user.lookup", "account_expiration_date"),
				),
			},
		},
	})
}

// TestAccWindowsADUserDataSource_ByDistinguishedName — happy-path lookup by
// distinguished_name (the value AD assigned, referenced from the fixture).
func TestAccWindowsADUserDataSource_ByDistinguishedName(t *testing.T) {
	testAccADUserDSPreCheck(t)

	sam := adUserAccSAM("dsd")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: dsADUserAccFixtureConfig(sam, "distinguished_name = windows_ad_user.fixture.distinguished_name"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_ad_user.lookup", "sam_account_name", sam),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_user.lookup", "id",
						"windows_ad_user.fixture", "id"),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_user.lookup", "distinguished_name",
						"windows_ad_user.fixture", "distinguished_name"),
				),
			},
		},
	})
}

// TestAccWindowsADUserDataSource_ByObjectGUID — happy-path lookup by
// object_guid (the fixture's id, an unbraced lowercase GUID).
func TestAccWindowsADUserDataSource_ByObjectGUID(t *testing.T) {
	testAccADUserDSPreCheck(t)

	sam := adUserAccSAM("dsg")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: dsADUserAccFixtureConfig(sam, "object_guid = windows_ad_user.fixture.id"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_ad_user.lookup", "sam_account_name", sam),
					resource.TestMatchResourceAttr("data.windows_ad_user.lookup", "id", adUserAccGUIDPattern),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_user.lookup", "object_guid",
						"windows_ad_user.fixture", "id"),
					resource.TestCheckResourceAttrPair(
						"data.windows_ad_user.lookup", "distinguished_name",
						"windows_ad_user.fixture", "distinguished_name"),
				),
			},
		},
	})
}

// TestAccWindowsADUserDataSource_NotFound — looking up a user that does not
// exist is a Terraform error naming the lookup key, never a silent empty
// result (data sources never remove themselves from state).
func TestAccWindowsADUserDataSource_NotFound(t *testing.T) {
	testAccADUserDSPreCheck(t)

	// A sAMAccountName that cannot collide with a leftover fixture (the
	// tfno<6-digit> shape shares the adUserAccSAM namespace).
	ghost := fmt.Sprintf("tfno%06d", time.Now().Unix()%1_000_000)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
data "windows_ad_user" "missing" {
  sam_account_name = %q
}
`, ghost),
				ExpectError: regexp.MustCompile(`(?i)not[_ ]found`),
			},
		},
	})
}
