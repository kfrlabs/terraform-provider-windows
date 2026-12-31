//go:build acceptance

// Package provider — acceptance tests for windows_ad_group_membership.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME / a credential (see acc_test_helper.go)
//   - A Windows target reachable over SSH that can run the RSAT
//     ActiveDirectory module (Windows PowerShell 5.1) against a domain
//     controller (the same AD gate as windows_ad_group: the probe in
//     testAccADGroupPreCheck skips cleanly on non-AD hosts such as
//     GitHub windows-latest runners).
//
// The managed group and member users are throwaway tfacc-* objects
// created out-of-band through the raw winclient (ADGroup / ADUser) and
// deleted by test cleanup, so each test isolates the membership
// resource itself. Behavioural assertions read the group member
// attribute back through the raw winclient — state-only checks are
// never the sole proof of a host behaviour.
package provider

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func testAccADGroupMembershipPreCheck(t *testing.T) {
	t.Helper()
	testAccADGroupPreCheck(t)
}

// agmAccMembershipClient builds the raw membership winclient for
// out-of-band observation/manipulation on top of an existing raw client.
func agmAccMembershipClient(raw *winclient.Client) winclient.ADGroupMembershipClient {
	return winclient.NewWindowsADGroupMembershipClient(raw)
}

// agmAccCreateGroup creates one throwaway empty group out-of-band.
func agmAccCreateGroup(t *testing.T, raw *winclient.Client, code string) *winclient.ADGroupState {
	t.Helper()
	sam := adGroupAccSAM(code)
	st, err := winclient.NewWindowsADGroupClient(raw).Create(context.Background(), winclient.ADGroupInput{
		Name:           adGroupAccName(sam),
		Scope:          "Global",
		SamAccountName: &sam,
	})
	if err != nil || st == nil || st.ID == "" || st.DistinguishedName == "" || st.SamAccountName == "" {
		t.Fatalf("out-of-band group create (%s): state=%+v err=%v", code, st, err)
	}
	return st
}

// agmAccCreateUser creates one throwaway password-not-required user.
func agmAccCreateUser(t *testing.T, raw *winclient.Client, code string) *winclient.ADUserState {
	t.Helper()
	sam := adGroupAccSAM(code)
	st, err := winclient.NewWindowsADUserClient(raw).Create(context.Background(), winclient.ADUserInput{
		Name:                sam,
		SamAccountName:      sam,
		PasswordNotRequired: true,
	}, "")
	if err != nil || st == nil || st.ID == "" || st.DistinguishedName == "" || st.SamAccountName == "" {
		t.Fatalf("out-of-band user create (%s): state=%+v err=%v", code, st, err)
	}
	return st
}

// agmAccSetup creates the raw client, one group and the given users,
// registering cleanup that empties/deletes every fixture object.
func agmAccSetup(t *testing.T, groupCode string, userCodes ...string) (*winclient.Client, *winclient.ADGroupState, []*winclient.ADUserState) {
	t.Helper()
	raw, err := accADGroupRawClientE()
	if err != nil {
		t.Fatalf("building raw client: %v", err)
	}
	group := agmAccCreateGroup(t, raw, groupCode)
	users := make([]*winclient.ADUserState, 0, len(userCodes))
	for _, code := range userCodes {
		users = append(users, agmAccCreateUser(t, raw, code))
	}
	t.Cleanup(func() {
		ctx := context.Background()
		// Empty the group first so user/group deletion cannot trip on
		// lingering membership, whatever state the test left behind.
		if derr := agmAccMembershipClient(raw).Delete(ctx, group.ID); derr != nil {
			t.Logf("cleanup: empty group %q: %v", group.ID, derr)
		}
		for _, u := range users {
			if derr := winclient.NewWindowsADUserClient(raw).Delete(ctx, u.ID); derr != nil {
				t.Logf("cleanup: delete user %q: %v", u.ID, derr)
			}
		}
		if derr := winclient.NewWindowsADGroupClient(raw).Delete(ctx, group.ID); derr != nil {
			t.Logf("cleanup: delete group %q: %v", group.ID, derr)
		}
		_ = raw.Close()
	})
	return raw, group, users
}

// agmAccObservedMembers reads the live member attribute (sorted DNs).
func agmAccObservedMembers(raw *winclient.Client, groupID string) ([]string, error) {
	st, err := agmAccMembershipClient(raw).Read(context.Background(), groupID)
	if err != nil {
		return nil, fmt.Errorf("membership read for group %q: %w", groupID, err)
	}
	if st == nil {
		return nil, fmt.Errorf("group %q no longer exists", groupID)
	}
	out := append([]string{}, st.Members...)
	sort.Strings(out)
	return out, nil
}

// agmAccCheckObserved asserts the live member DN set equals wantDNs.
func agmAccCheckObserved(raw *winclient.Client, groupID string, wantDNs ...string) resource.TestCheckFunc {
	return func(_ *terraform.State) error {
		got, err := agmAccObservedMembers(raw, groupID)
		if err != nil {
			return err
		}
		want := append([]string{}, wantDNs...)
		sort.Strings(want)
		if strings.Join(got, "|") != strings.Join(want, "|") {
			return fmt.Errorf("observed members = %v, want %v", got, want)
		}
		return nil
	}
}

func agmAccConfig(group string, members []string) string {
	quoted := make([]string, 0, len(members))
	for _, m := range members {
		quoted = append(quoted, fmt.Sprintf("%q", m))
	}
	return fmt.Sprintf(`
resource "windows_ad_group_membership" "test" {
  group   = %q
  members = [%s]
}
`, group, strings.Join(quoted, ", "))
}

func agmAccCheckID(want string) resource.TestCheckFunc {
	return resource.TestCheckResourceAttr("windows_ad_group_membership.test", "id", want)
}

// TestAccWindowsADGroupMembership_Basic — create on an empty group and
// read back: id is the group objectGUID, the configured sAM group form
// and sAM member forms are preserved, the host member attribute holds
// exactly the two DNs, and a second plan is empty.
func TestAccWindowsADGroupMembership_Basic(t *testing.T) {
	testAccADGroupMembershipPreCheck(t)

	raw, group, users := agmAccSetup(t, "gmb", "mba", "mbb")
	cfg := agmAccConfig(group.SamAccountName, []string{users[0].SamAccountName, users[1].SamAccountName})

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					agmAccCheckID(group.ID),
					resource.TestCheckResourceAttr("windows_ad_group_membership.test", "group", group.SamAccountName),
					resource.TestCheckResourceAttr("windows_ad_group_membership.test", "members.#", "2"),
					resource.TestMatchResourceAttr("windows_ad_group_membership.test", "id", adGroupAccGUIDPattern),
					agmAccCheckObserved(raw, group.ID, users[0].DistinguishedName, users[1].DistinguishedName),
				),
			},
			{
				// Identity-form preservation: no perpetual diff for the
				// sAM group/member forms after refresh.
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsADGroupMembership_UpdateInPlace — member changes apply
// in place (same group GUID): add, then add+remove, then the empty set
// empties the group. The host attribute is verified after every step.
func TestAccWindowsADGroupMembership_UpdateInPlace(t *testing.T) {
	testAccADGroupMembershipPreCheck(t)

	raw, group, users := agmAccSetup(t, "gmu", "mu1", "mu2", "mu3")
	u1, u2, u3 := users[0], users[1], users[2]

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: agmAccConfig(group.ID, []string{u1.SamAccountName}),
				Check: resource.ComposeTestCheckFunc(
					agmAccCheckID(group.ID),
					agmAccCheckObserved(raw, group.ID, u1.DistinguishedName),
				),
			},
			{
				Config: agmAccConfig(group.ID, []string{u1.SamAccountName, u2.SamAccountName}),
				Check: resource.ComposeTestCheckFunc(
					agmAccCheckID(group.ID),
					agmAccCheckObserved(raw, group.ID, u1.DistinguishedName, u2.DistinguishedName),
				),
			},
			{
				// Add u3 before removing u1 (host ends with exactly u2,u3).
				Config: agmAccConfig(group.ID, []string{u2.SamAccountName, u3.SamAccountName}),
				Check: resource.ComposeTestCheckFunc(
					agmAccCheckID(group.ID),
					agmAccCheckObserved(raw, group.ID, u2.DistinguishedName, u3.DistinguishedName),
				),
			},
			{
				// Empty authoritative set empties the group in place.
				Config: agmAccConfig(group.ID, []string{}),
				Check: resource.ComposeTestCheckFunc(
					agmAccCheckID(group.ID),
					resource.TestCheckResourceAttr("windows_ad_group_membership.test", "members.#", "0"),
					agmAccCheckObserved(raw, group.ID),
				),
			},
		},
	})
}

// TestAccWindowsADGroupMembership_ForceNewAndGroupFormFold — changing
// only the group identity FORM (GUID -> sAMAccountName of the same
// group) folds with an empty plan (no replacement); pointing the
// resource at a different group replaces it (new id = the new group's
// GUID) and leaves the old group empty.
func TestAccWindowsADGroupMembership_ForceNewAndGroupFormFold(t *testing.T) {
	testAccADGroupMembershipPreCheck(t)

	raw, err := accADGroupRawClientE()
	if err != nil {
		t.Fatalf("building raw client: %v", err)
	}
	g1 := agmAccCreateGroup(t, raw, "gfa")
	g2 := agmAccCreateGroup(t, raw, "gfb")
	u1 := agmAccCreateUser(t, raw, "mfa")
	t.Cleanup(func() {
		ctx := context.Background()
		for _, gid := range []string{g1.ID, g2.ID} {
			if derr := agmAccMembershipClient(raw).Delete(ctx, gid); derr != nil {
				t.Logf("cleanup: empty group %q: %v", gid, derr)
			}
		}
		if derr := winclient.NewWindowsADUserClient(raw).Delete(ctx, u1.ID); derr != nil {
			t.Logf("cleanup: delete user %q: %v", u1.ID, derr)
		}
		for _, gid := range []string{g1.ID, g2.ID} {
			if derr := winclient.NewWindowsADGroupClient(raw).Delete(ctx, gid); derr != nil {
				t.Logf("cleanup: delete group %q: %v", gid, derr)
			}
		}
		_ = raw.Close()
	})

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: agmAccConfig(g1.ID, []string{u1.DistinguishedName}),
				Check: resource.ComposeTestCheckFunc(
					agmAccCheckID(g1.ID),
					agmAccCheckObserved(raw, g1.ID, u1.DistinguishedName),
				),
			},
			{
				// Same group, sAM form instead of GUID: must fold to an
				// empty plan (no replacement, no diff).
				Config:   agmAccConfig(g1.SamAccountName, []string{u1.DistinguishedName}),
				PlanOnly: true,
			},
			{
				// Different group: replacement. New id is g2's GUID, g2
				// gains the member and g1 is left empty.
				Config: agmAccConfig(g2.ID, []string{u1.DistinguishedName}),
				Check: resource.ComposeTestCheckFunc(
					agmAccCheckID(g2.ID),
					agmAccCheckObserved(raw, g2.ID, u1.DistinguishedName),
					agmAccCheckObserved(raw, g1.ID),
				),
			},
		},
	})
}

// TestAccWindowsADGroupMembership_Import — import by the group GUID
// with DN-form members verifies byte-identically (modulo timeouts).
func TestAccWindowsADGroupMembership_Import(t *testing.T) {
	testAccADGroupMembershipPreCheck(t)

	raw, group, users := agmAccSetup(t, "gmi", "mi1", "mi2")
	_ = raw
	cfg := agmAccConfig(group.ID, []string{users[0].DistinguishedName, users[1].DistinguishedName})

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					agmAccCheckID(group.ID),
					resource.TestCheckResourceAttr("windows_ad_group_membership.test", "members.#", "2"),
				),
			},
			{
				ResourceName:            "windows_ad_group_membership.test",
				ImportState:             true,
				ImportStateId:           group.ID,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"timeouts"},
			},
		},
	})
}

// TestAccWindowsADGroupMembership_Drift — a member added out-of-band
// surfaces as a non-empty plan and is removed by the next apply.
func TestAccWindowsADGroupMembership_Drift(t *testing.T) {
	testAccADGroupMembershipPreCheck(t)

	raw, group, users := agmAccSetup(t, "gdr", "dr1", "dr2")
	u1, u2 := users[0], users[1]
	cfg := agmAccConfig(group.ID, []string{u1.DistinguishedName})

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check:  agmAccCheckObserved(raw, group.ID, u1.DistinguishedName),
			},
			{
				PreConfig: func() {
					c := agmAccMembershipClient(raw)
					ctx := context.Background()
					prior, err := c.Read(ctx, group.ID)
					if err != nil || prior == nil {
						t.Fatalf("out-of-band read: prior=%v err=%v", prior, err)
					}
					if _, err := c.Update(ctx, group.ID, prior, winclient.ADGroupMembershipInput{
						Group:   group.ID,
						Members: []string{u1.DistinguishedName, u2.DistinguishedName},
					}); err != nil {
						t.Fatalf("out-of-band add: %v", err)
					}
				},
				Config:             cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					agmAccCheckID(group.ID),
					agmAccCheckObserved(raw, group.ID, u1.DistinguishedName),
				),
			},
		},
	})
}

// TestAccWindowsADGroupMembership_DeleteLeavesGroupEmpty — destroying
// the membership resource empties the (out-of-band) group but leaves
// the group object itself in place.
func TestAccWindowsADGroupMembership_DeleteLeavesGroupEmpty(t *testing.T) {
	testAccADGroupMembershipPreCheck(t)

	raw, group, users := agmAccSetup(t, "gde", "de1")

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(_ *terraform.State) error {
			got, err := agmAccObservedMembers(raw, group.ID)
			if err != nil {
				return fmt.Errorf("after destroy the group object must still exist: %w", err)
			}
			if len(got) != 0 {
				return fmt.Errorf("after destroy the group must be empty, still has %v", got)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: agmAccConfig(group.ID, []string{users[0].SamAccountName}),
				Check:  agmAccCheckObserved(raw, group.ID, users[0].DistinguishedName),
			},
		},
	})
}

// TestAccWindowsADGroupMembership_CreateOnNonEmptyGroup — creating the
// resource for a group that already has members fails with the typed
// group_not_empty error (import hint) and changes nothing on the host.
func TestAccWindowsADGroupMembership_CreateOnNonEmptyGroup(t *testing.T) {
	testAccADGroupMembershipPreCheck(t)

	raw, group, users := agmAccSetup(t, "gne", "ne1", "ne2")
	u1, u2 := users[0], users[1]

	// Pre-populate the group out-of-band.
	c := agmAccMembershipClient(raw)
	prior, err := c.Read(context.Background(), group.ID)
	if err != nil || prior == nil {
		t.Fatalf("pre-populate read: prior=%v err=%v", prior, err)
	}
	if _, err := c.Update(context.Background(), group.ID, prior, winclient.ADGroupMembershipInput{
		Group:   group.ID,
		Members: []string{u1.DistinguishedName},
	}); err != nil {
		t.Fatalf("pre-populate update: %v", err)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      agmAccConfig(group.ID, []string{u2.DistinguishedName}),
				ExpectError: regexp.MustCompile(`(?i)group_not_empty|already has \d+ direct member|terraform import`),
			},
		},
	})

	// Nothing was adopted or destroyed: the pre-existing member alone
	// remains on the host.
	observed, err := agmAccObservedMembers(raw, group.ID)
	if err != nil {
		t.Fatalf("post-failure read: %v", err)
	}
	if len(observed) != 1 || observed[0] != u1.DistinguishedName {
		t.Errorf("observed members after refused create = %v, want exactly [%s]", observed, u1.DistinguishedName)
	}
}

// TestAccWindowsADGroupMembership_GroupNotFound — a missing group is a
// typed not_found create error, never silent success.
func TestAccWindowsADGroupMembership_GroupNotFound(t *testing.T) {
	testAccADGroupMembershipPreCheck(t)

	_, group, _ := agmAccSetup(t, "ggn")
	ghost := adGroupAccSAM("gho")

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      agmAccConfig(ghost, []string{}),
				ExpectError: regexp.MustCompile(`(?i)not_found|cannot find an object|does not exist`),
			},
		},
	})
	_ = group
}
