//go:build acceptance

// Package provider — acceptance tests for windows_ad_group_membership
// data source.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME / a credential (see acc_test_helper.go)
//   - A Windows target reachable over SSH that can run the RSAT
//     ActiveDirectory module (Windows PowerShell 5.1) against a domain
//     controller (the same AD gate as the twin resource suite: the probe in
//     testAccADGroupMembershipPreCheck skips cleanly on non-AD hosts such
//     as GitHub windows-latest runners).
//
// The fixture group and member users are throwaway tfacc-* objects created
// out-of-band through the raw winclient (see the twin resource suite,
// resource_windows_ad_group_membership_acc_test.go) and deleted by test
// cleanup, so nothing here assumes a pre-existing group with a
// machine-specific GUID/DN. The happy-path test pre-populates the group
// out-of-band, reads it back through the data source, checks the computed
// attributes against the fixture, and re-reads the live member attribute
// through the raw winclient to prove the read changed nothing in AD (the
// data source is read-only — unlike the authoritative resource twin).
//
// Deliberately absent (data source scope): no Update, Drift or Import
// steps and no CheckDestroy. Fixture teardown is the t.Cleanup registered
// by agmAccSetup.
package provider

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func testAccADGroupMembershipDSPreCheck(t *testing.T) {
	t.Helper()
	testAccADGroupMembershipPreCheck(t)
}

// dsADGroupMembershipAccConfig renders a single data-source lookup of the
// group identified by the given lookup key (any form Get-ADGroup -Identity
// accepts: DN, objectGUID, SID or sAMAccountName).
func dsADGroupMembershipAccConfig(group string) string {
	return fmt.Sprintf(`
data "windows_ad_group_membership" "lookup" {
  group = %q
}
`, group)
}

// TestAccWindowsADGroupMembershipDataSource_Basic — happy-path lookup by
// sAMAccountName of a group pre-populated out-of-band with two members:
// id is the group objectGUID, group echoes the lookup key, members are the
// two observed DNs exactly as stored in AD, and the live member attribute
// still holds exactly those DNs afterwards (a read changes nothing).
func TestAccWindowsADGroupMembershipDataSource_Basic(t *testing.T) {
	testAccADGroupMembershipDSPreCheck(t)

	raw, group, users := agmAccSetup(t, "gds", "mda", "mdb")
	u1, u2 := users[0], users[1]

	// Pre-populate the group out-of-band through the raw winclient: the
	// data source observation must come from AD, not from any Terraform
	// resource in this test.
	c := agmAccMembershipClient(raw)
	prior, err := c.Read(context.Background(), group.ID)
	if err != nil || prior == nil {
		t.Fatalf("pre-populate read: prior=%v err=%v", prior, err)
	}
	if _, err := c.Update(context.Background(), group.ID, prior, winclient.ADGroupMembershipInput{
		Group:   group.ID,
		Members: []string{u1.DistinguishedName, u2.DistinguishedName},
	}); err != nil {
		t.Fatalf("pre-populate update: %v", err)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: dsADGroupMembershipAccConfig(group.SamAccountName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_ad_group_membership.lookup", "group", group.SamAccountName),
					resource.TestCheckResourceAttr("data.windows_ad_group_membership.lookup", "id", group.ID),
					resource.TestMatchResourceAttr("data.windows_ad_group_membership.lookup", "id", adGroupAccGUIDPattern),
					resource.TestCheckResourceAttr("data.windows_ad_group_membership.lookup", "members.#", "2"),
					resource.TestCheckTypeSetElemAttr("data.windows_ad_group_membership.lookup", "members.*", u1.DistinguishedName),
					resource.TestCheckTypeSetElemAttr("data.windows_ad_group_membership.lookup", "members.*", u2.DistinguishedName),
					// Behavioural proof on the host: the live member
					// attribute still holds exactly the two DNs the
					// data source reported — reading removed and
					// added nothing.
					agmAccCheckObserved(raw, group.ID, u1.DistinguishedName, u2.DistinguishedName),
				),
			},
		},
	})
}

// TestAccWindowsADGroupMembershipDataSource_NotFound — looking up a group
// that does not exist is a Terraform error naming the lookup key (a
// not_found error), never a silent empty result: a data source must never
// succeed or empty itself for a missing group.
func TestAccWindowsADGroupMembershipDataSource_NotFound(t *testing.T) {
	testAccADGroupMembershipDSPreCheck(t)

	// A sAMAccountName that cannot collide with a leftover fixture (the
	// tf< code><6-digit> shape shares the adGroupAccSAM namespace).
	ghost := adGroupAccSAM("gdn")

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      dsADGroupMembershipAccConfig(ghost),
				ExpectError: regexp.MustCompile(`(?i)not[_ ]found`),
			},
		},
	})
}
