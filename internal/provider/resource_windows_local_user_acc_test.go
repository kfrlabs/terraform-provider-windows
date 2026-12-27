//go:build acceptance

// Package provider — acceptance tests for windows_local_user.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME / WINDOWS_PASSWORD env vars
//   - A Windows target with SSH enabled and Local Administrator rights.
//   - WINDOWS_LOCAL_USER_SUFFIX (optional): suffix appended to test user names
//     to avoid collisions on shared lab hosts; defaults to "tf-test".
//
// The password literals below are dummy complexity-satisfying values; they are
// never asserted on and never logged (ADR-LU-3). None may share a 3+ char
// substring with a configured full_name token, or Windows' complexity filter
// rejects the password as containing part of the account's full name.
// `userSuffix` and `testAccLocalUserPreCheck` are shared with the local_user
// data-source suite.
package provider

import (
	"fmt"
	"os"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// testAccLocalUserPreCheck guards the acceptance-test suite.
func testAccLocalUserPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// userSuffix returns the optional test user name suffix (default: "tf-test").
func userSuffix() string {
	if s := os.Getenv("WINDOWS_LOCAL_USER_SUFFIX"); s != "" {
		return s
	}
	return "tf-test"
}

// TestAccWindowsLocalUser_Basic — create + read + idempotency.
func TestAccWindowsLocalUser_Basic(t *testing.T) {
	testAccLocalUserPreCheck(t)

	name := "usr-" + userSuffix()
	cfg := fmt.Sprintf(`
resource "windows_local_user" "test" {
  name        = %q
  password    = "Tr0ub4dour&Zx9!Xyz-Basic-Qw7mK"
  full_name   = "TF Acc User"
  description = "created by acceptance test"
}
`, name)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_local_user.test", "name", name),
					resource.TestCheckResourceAttr("windows_local_user.test", "enabled", "true"),
					resource.TestCheckResourceAttrSet("windows_local_user.test", "sid"),
					resource.TestMatchResourceAttr("windows_local_user.test", "sid", regexp.MustCompile(`^S-1-5-`)),
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsLocalUser_DisabledAndFlags — enabled=false plus flag toggles
// applied in place.
func TestAccWindowsLocalUser_DisabledAndFlags(t *testing.T) {
	testAccLocalUserPreCheck(t)

	name := "usr-flags-" + userSuffix()
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "windows_local_user" "flags" {
  name                   = %q
  password               = "Tr0ub4dour&Zx9!Acc-Flags-Vb3nR"
  enabled                = false
  password_never_expires = true
}
`, name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_local_user.flags", "enabled", "false"),
					resource.TestCheckResourceAttr("windows_local_user.flags", "password_never_expires", "true"),
				),
			},
		},
	})
}

// TestAccWindowsLocalUser_RenameNoRecreate — renaming keeps the same SID
// (in-place Rename-LocalUser, not ForceNew).
func TestAccWindowsLocalUser_RenameNoRecreate(t *testing.T) {
	testAccLocalUserPreCheck(t)

	var originalSID string
	cfg := func(name string) string {
		return fmt.Sprintf(`
resource "windows_local_user" "rn" {
  name     = %q
  password = "Tr0ub4dour&Zx9!Acc-Rename-Fp2k"
}
`, name)
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg("usr-rn-" + userSuffix()),
				Check: resource.TestCheckResourceAttrWith(
					"windows_local_user.rn", "sid",
					func(v string) error { originalSID = v; return nil },
				),
			},
			{
				Config: cfg("usr-rn2-" + userSuffix()),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_local_user.rn", "name", "usr-rn2-"+userSuffix()),
					resource.TestCheckResourceAttrWith(
						"windows_local_user.rn", "sid",
						func(v string) error {
							if v != originalSID {
								return fmt.Errorf("SID changed on rename: %q -> %q", originalSID, v)
							}
							return nil
						},
					),
				),
			},
		},
	})
}

// TestAccWindowsLocalUser_ImportByName — import an existing user by SAM name;
// password is null after import so state verification skips it.
func TestAccWindowsLocalUser_ImportByName(t *testing.T) {
	testAccLocalUserPreCheck(t)

	name := "usr-imp-" + userSuffix()
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "windows_local_user" "imp" {
  name     = %q
  password = "Tr0ub4dour&Zx9!Acc-Import-Ht8w"
}
`, name),
			},
			{
				ResourceName:            "windows_local_user.imp",
				ImportState:             true,
				ImportStateId:           name,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"password"},
			},
		},
	})
}

// TestAccWindowsLocalUser_PasswordWo_CreateAndRotate — issue #99: a user
// created with only password_wo + password_wo_version must succeed, and a
// password_wo_version bump must rotate the password. The WriteOnly value is
// null in the plan at apply time, so the provider reads it from req.Config
// (windows_file content_wo precedent).
func TestAccWindowsLocalUser_PasswordWo_CreateAndRotate(t *testing.T) {
	testAccLocalUserPreCheck(t)

	name := "usr-wo-" + userSuffix()
	var originalSID string
	cfg := func(pw string, ver int) string {
		return fmt.Sprintf(`
resource "windows_local_user" "wo" {
  name                = %q
  password_wo         = %q
  password_wo_version = %d
}
`, name, pw, ver)
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg("Tr0ub4dour&Zx9!Xyz-Wo1-Qw7mK", 1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_local_user.wo", "name", name),
					resource.TestCheckResourceAttr("windows_local_user.wo", "password_wo_version", "1"),
					resource.TestCheckResourceAttrSet("windows_local_user.wo", "sid"),
					resource.TestMatchResourceAttr("windows_local_user.wo", "sid", regexp.MustCompile(`^S-1-5-`)),
					resource.TestCheckNoResourceAttr("windows_local_user.wo", "password_wo"),
					resource.TestCheckResourceAttrWith(
						"windows_local_user.wo", "sid",
						func(v string) error {
							if v == "" {
								return fmt.Errorf("sid must be non-empty after create")
							}
							originalSID = v
							return nil
						},
					),
				),
			},
			{
				Config: cfg("Tr0ub4dour&Zx9!Xyz-Wo2-Rt4pL", 2),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_local_user.wo", "password_wo_version", "2"),
					resource.TestCheckResourceAttrSet("windows_local_user.wo", "sid"),
					resource.TestCheckNoResourceAttr("windows_local_user.wo", "password_wo"),
					resource.TestCheckResourceAttrWith(
						"windows_local_user.wo", "sid",
						func(v string) error {
							if originalSID == "" {
								return fmt.Errorf("originalSID was empty; step1 sid capture failed")
							}
							if v != originalSID {
								return fmt.Errorf("SID changed on password rotation: %q -> %q", originalSID, v)
							}
							return nil
						},
					),
				),
			},
		},
	})
}

// TestAccWindowsLocalUser_EmptyAccountExpiresRejected — issue #659: an
// explicit empty account_expires is rejected at plan time instead of
// planning "" and failing apply with an inconsistent result. This is a
// plan-only check, so it never reaches the host.
func TestAccWindowsLocalUser_EmptyAccountExpiresRejected(t *testing.T) {
	testAccLocalUserPreCheck(t)

	name := "usr-expempty-" + userSuffix()
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "windows_local_user" "expempty" {
  name                  = %q
  password              = "Tr0ub4dour&Zx9!Acc-ExpEmpty-Qw7mK"
  account_never_expires = false
  account_expires       = ""
}
`, name),
				ExpectError: regexp.MustCompile(`account_expires must not be empty|omit the attribute`),
				PlanOnly:    true,
			},
		},
	})
}
