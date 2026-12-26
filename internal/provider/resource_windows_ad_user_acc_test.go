//go:build acceptance

// Package provider — acceptance tests for windows_ad_user.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME / a credential (see acc_test_helper.go)
//   - A Windows target reachable over SSH that can run the RSAT
//     ActiveDirectory module (Windows PowerShell 5.1) against a domain
//     controller: either the SSH target is itself a DC, or the provider
//     active_directory block / WINDOWS_AD_SERVER + WINDOWS_AD_USERNAME +
//     WINDOWS_AD_PASSWORD supply a pinned DC and a service credential with
//     rights to create/read/update/delete users in the default container
//     (see spec.yaml permissions_required).
//
// Test users are named tf<case><6-digit run suffix> (sAMAccountName <= 20
// chars) and are removed by the framework destroy at the end of each test.
// The password literals are dummy complexity-satisfying values that share no
// 3+ character substring with a configured name/given_name/surname token;
// they are never asserted on and never logged (WriteOnly, stdin only).
package provider

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func testAccADUserPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// adUserAccSAM returns a unique-enough sAMAccountName for one acceptance
// case, e.g. "tfbas482910". The time-derived suffix keeps re-runs against a
// shared lab DC from colliding with a leftover from a failed destroy.
func adUserAccSAM(caseCode string) string {
	return fmt.Sprintf("tf%s%06d", caseCode, time.Now().Unix()%1_000_000)
}

// accADUserClientE builds a direct winclient for out-of-band manipulation
// (drift simulation in PreConfig) and for CheckDestroy. ResolveFromEnv is
// intentional, mirroring accFileClient: the public-key CI leg may provide
// WINDOWS_PRIVATE_KEY_PATH instead of WINDOWS_PASSWORD, and the AD
// (WINDOWS_AD_*) configuration must be honoured exactly like the provider's.
func accADUserClientE() (winclient.ADUserClient, error) {
	cfg := winclient.Config{Timeout: 180 * time.Second}
	if err := winclient.ResolveFromEnv(&cfg, nil); err != nil {
		return nil, err
	}
	if cfg.KnownHostsPath == "" && cfg.HostKey == "" {
		cfg.InsecureIgnoreHostKey = winclient.BoolPtr(true)
	}
	c, err := winclient.New(cfg)
	if err != nil {
		return nil, err
	}
	return winclient.NewWindowsADUserClient(c), nil
}

func accADUserClient(t *testing.T) winclient.ADUserClient {
	t.Helper()
	c, err := accADUserClientE()
	if err != nil {
		t.Fatalf("building AD user client: %v", err)
	}
	return c
}

// testAccCheckADUserDestroyed asserts no managed test user survives destroy.
func testAccCheckADUserDestroyed(s *terraform.State) error {
	var client winclient.ADUserClient
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "windows_ad_user" {
			continue
		}
		if client == nil {
			c, err := accADUserClientE()
			if err != nil {
				return err
			}
			client = c
		}
		st, err := client.Read(context.Background(), rs.Primary.ID)
		if err != nil {
			return err
		}
		if st != nil {
			return fmt.Errorf("windows_ad_user %q still exists after destroy (id %q)", rs.Primary.Attributes["sam_account_name"], rs.Primary.ID)
		}
	}
	return nil
}

func adUserAccStrPtr(s string) *string { return &s }
func adUserAccBoolPtr(b bool) *bool    { return &b }

// adUserAccInputFromState rebuilds a desired input identical to the observed
// state, for out-of-band drift updates through the winclient directly.
func adUserAccInputFromState(st *winclient.ADUserState) winclient.ADUserInput {
	in := winclient.ADUserInput{
		Name:                   st.Name,
		SamAccountName:         st.SamAccountName,
		GivenName:              st.GivenName,
		Surname:                st.Surname,
		Initials:               st.Initials,
		OtherName:              st.OtherName,
		Description:            st.Description,
		Enabled:                st.Enabled,
		CannotChangePassword:   st.CannotChangePassword,
		PasswordNeverExpires:   st.PasswordNeverExpires,
		PasswordNotRequired:    st.PasswordNotRequired,
		SmartcardLogonRequired: st.SmartcardLogonRequired,
		AccountNotDelegated:    st.AccountNotDelegated,
		Title:                  st.Title,
		Department:             st.Department,
		Division:               st.Division,
		Company:                st.Company,
		Organization:           st.Organization,
		Office:                 st.Office,
		EmployeeID:             st.EmployeeID,
		EmployeeNumber:         st.EmployeeNumber,
		Manager:                st.Manager,
		EmailAddress:           st.EmailAddress,
		OfficePhone:            st.OfficePhone,
		MobilePhone:            st.MobilePhone,
		HomePhone:              st.HomePhone,
		Fax:                    st.Fax,
		HomePage:               st.HomePage,
		StreetAddress:          st.StreetAddress,
		POBox:                  st.POBox,
		City:                   st.City,
		State:                  st.State,
		PostalCode:             st.PostalCode,
		Country:                st.Country,
		HomeDirectory:          st.HomeDirectory,
		HomeDrive:              st.HomeDrive,
		ProfilePath:            st.ProfilePath,
		ScriptPath:             st.ScriptPath,
		LogonWorkstations:      st.LogonWorkstations,
	}
	if st.UserPrincipalName != "" {
		in.UserPrincipalName = adUserAccStrPtr(st.UserPrincipalName)
	}
	if st.Path != "" {
		in.Path = adUserAccStrPtr(st.Path)
	}
	if st.DisplayName != "" {
		in.DisplayName = adUserAccStrPtr(st.DisplayName)
	}
	if st.AccountExpirationDate != "" {
		in.AccountExpirationDate = adUserAccStrPtr(st.AccountExpirationDate)
	}
	in.ChangePasswordAtLogon = adUserAccBoolPtr(st.ChangePasswordAtLogon)
	return in
}

var adUserAccGUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// TestAccWindowsADUser_Basic — create (disabled, WriteOnly password) + read
// back of every computed identity attribute + empty second plan.
// NOTE: change_password_at_logon is intentionally not configured/asserted
// here; its pwdLastSet derivation needs LAB confirmation (spec settled
// point 2) and is covered at unit level. Do not block on it in this suite.
func TestAccWindowsADUser_Basic(t *testing.T) {
	testAccADUserPreCheck(t)

	sam := adUserAccSAM("bas")
	cfg := fmt.Sprintf(`
resource "windows_ad_user" "test" {
  name                = %q
  sam_account_name    = %q
  given_name          = "Ada"
  surname             = "Lovelace"
  title               = "Engineer"
  department          = "Platform"
  description         = "created by acceptance test"
  email_address       = "ada.lovelace@example.test"
  enabled             = false
  password_wo         = "Xq9!vB7#mZ2$pL8wQ3nR7"
  password_wo_version = 1
}
`, sam, sam)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADUserDestroyed,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_user.test", "name", sam),
					resource.TestCheckResourceAttr("windows_ad_user.test", "sam_account_name", sam),
					resource.TestCheckResourceAttr("windows_ad_user.test", "given_name", "Ada"),
					resource.TestCheckResourceAttr("windows_ad_user.test", "surname", "Lovelace"),
					resource.TestCheckResourceAttr("windows_ad_user.test", "enabled", "false"),
					resource.TestCheckResourceAttr("windows_ad_user.test", "password_wo_version", "1"),
					resource.TestCheckNoResourceAttr("windows_ad_user.test", "password_wo"),
					resource.TestMatchResourceAttr("windows_ad_user.test", "id", adUserAccGUIDPattern),
					resource.TestMatchResourceAttr("windows_ad_user.test", "sid", regexp.MustCompile(`^S-1-5-`)),
					resource.TestCheckResourceAttrSet("windows_ad_user.test", "distinguished_name"),
					resource.TestCheckResourceAttrSet("windows_ad_user.test", "user_principal_name"),
					resource.TestCheckResourceAttrSet("windows_ad_user.test", "display_name"),
					resource.TestCheckResourceAttrSet("windows_ad_user.test", "path"),
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsADUser_UpdateInPlaceAndClear — scalar changes apply in place
// (same objectGUID) and omitting a previously set plain string clears it in
// AD (-Clear), reading back as "".
func TestAccWindowsADUser_UpdateInPlaceAndClear(t *testing.T) {
	testAccADUserPreCheck(t)

	sam := adUserAccSAM("upd")
	var originalID string
	cfg := func(description, titleExtra string) string {
		return fmt.Sprintf(`
resource "windows_ad_user" "upd" {
  name                = %q
  sam_account_name    = %q
  description         = %q
  %s
  enabled             = false
  password_wo         = "Xq9!vB7#mZ2$pL8wQ3nR7"
  password_wo_version = 1
}
`, sam, sam, description, titleExtra)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg("first", `title = "One"`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_user.upd", "description", "first"),
					resource.TestCheckResourceAttr("windows_ad_user.upd", "title", "One"),
					resource.TestCheckResourceAttrWith("windows_ad_user.upd", "id", func(v string) error {
						originalID = v
						return nil
					}),
				),
			},
			{
				// title omitted (static "" default -> -Clear title),
				// description changed, department added.
				Config: cfg("second", `department = "Engineering"`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_user.upd", "description", "second"),
					resource.TestCheckResourceAttr("windows_ad_user.upd", "title", ""),
					resource.TestCheckResourceAttr("windows_ad_user.upd", "department", "Engineering"),
					resource.TestCheckResourceAttrWith("windows_ad_user.upd", "id", func(v string) error {
						if originalID == "" {
							return fmt.Errorf("originalID was empty; step1 capture failed")
						}
						if v != originalID {
							return fmt.Errorf("objectGUID changed on in-place update: %q -> %q", originalID, v)
						}
						return nil
					}),
				),
			},
		},
	})
}

// TestAccWindowsADUser_RenameNoRecreate — a name (CN) change renames in
// place via Rename-ADObject: objectGUID and SID stay stable (no ForceNew
// exists on this resource).
func TestAccWindowsADUser_RenameNoRecreate(t *testing.T) {
	testAccADUserPreCheck(t)

	sam := adUserAccSAM("ren")
	var originalID, originalSID string
	cfg := func(name string) string {
		return fmt.Sprintf(`
resource "windows_ad_user" "rn" {
  name                = %q
  sam_account_name    = %q
  enabled             = false
  password_wo         = "Xq9!vB7#mZ2$pL8wQ3nR7"
  password_wo_version = 1
}
`, name, sam)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg(sam + "x1"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith("windows_ad_user.rn", "id", func(v string) error { originalID = v; return nil }),
					resource.TestCheckResourceAttrWith("windows_ad_user.rn", "sid", func(v string) error { originalSID = v; return nil }),
				),
			},
			{
				Config: cfg(sam + "x2"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_user.rn", "name", sam+"x2"),
					resource.TestCheckResourceAttrWith("windows_ad_user.rn", "id", func(v string) error {
						if v != originalID {
							return fmt.Errorf("objectGUID changed on rename: %q -> %q", originalID, v)
						}
						return nil
					}),
					resource.TestCheckResourceAttrWith("windows_ad_user.rn", "sid", func(v string) error {
						if v != originalSID {
							return fmt.Errorf("SID changed on rename: %q -> %q", originalSID, v)
						}
						return nil
					}),
				),
			},
		},
	})
}

// TestAccWindowsADUser_PasswordRotation — bumping password_wo_version (with
// new WriteOnly material) rotates via Set-ADAccountPassword -Reset in place;
// the plaintext never lands in state.
func TestAccWindowsADUser_PasswordRotation(t *testing.T) {
	testAccADUserPreCheck(t)

	sam := adUserAccSAM("rot")
	var originalID string
	cfg := func(pw string, ver int) string {
		return fmt.Sprintf(`
resource "windows_ad_user" "rot" {
  name                = %q
  sam_account_name    = %q
  enabled             = false
  password_wo         = %q
  password_wo_version = %d
}
`, sam, sam, pw, ver)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg("Xq9!vB7#mZ2$pL8wQ3nR7", 1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_user.rot", "password_wo_version", "1"),
					resource.TestCheckNoResourceAttr("windows_ad_user.rot", "password_wo"),
					resource.TestCheckResourceAttrWith("windows_ad_user.rot", "id", func(v string) error { originalID = v; return nil }),
				),
			},
			{
				Config: cfg("Zr4!kT8#wP5$vN2xQ9mL6", 2),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_user.rot", "password_wo_version", "2"),
					resource.TestCheckNoResourceAttr("windows_ad_user.rot", "password_wo"),
					resource.TestCheckResourceAttrWith("windows_ad_user.rot", "id", func(v string) error {
						if v != originalID {
							return fmt.Errorf("objectGUID changed on password rotation: %q -> %q", originalID, v)
						}
						return nil
					}),
				),
			},
		},
	})
}

// TestAccWindowsADUser_ImportBySAM — import by sAMAccountName; the imported
// state differs only in the password rotation marker (null after import).
func TestAccWindowsADUser_ImportBySAM(t *testing.T) {
	testAccADUserPreCheck(t)

	sam := adUserAccSAM("imp")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADUserDestroyed,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "windows_ad_user" "imp" {
  name                = %q
  sam_account_name    = %q
  description         = "importable"
  enabled             = false
  password_wo         = "Xq9!vB7#mZ2$pL8wQ3nR7"
  password_wo_version = 1
}
`, sam, sam),
			},
			{
				ResourceName:            "windows_ad_user.imp",
				ImportState:             true,
				ImportStateId:           sam,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"password_wo_version", "timeouts"},
			},
		},
	})
}

// TestAccWindowsADUser_ImportByGUID — import by braced objectGUID; the state
// id normalises to the unbraced lowercase GUID.
func TestAccWindowsADUser_ImportByGUID(t *testing.T) {
	testAccADUserPreCheck(t)

	sam := adUserAccSAM("igb")
	var originalID string
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "windows_ad_user" "igb" {
  name                = %q
  sam_account_name    = %q
  enabled             = false
  password_wo         = "Xq9!vB7#mZ2$pL8wQ3nR7"
  password_wo_version = 1
}
`, sam, sam),
				Check: resource.TestCheckResourceAttrWith("windows_ad_user.igb", "id", func(v string) error { originalID = v; return nil }),
			},
			{
				ResourceName: "windows_ad_user.igb",
				ImportState:  true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					rs, ok := s.RootModule().Resources["windows_ad_user.igb"]
					if !ok {
						return "", fmt.Errorf("windows_ad_user.igb not in state")
					}
					// Braced form on purpose: import must normalise it.
					return "{" + rs.Primary.ID + "}", nil
				},
				ImportStateVerify: false,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith("windows_ad_user.igb", "id", func(v string) error {
						if v != originalID {
							return fmt.Errorf("imported id %q != applied id %q (braced GUID not normalised?)", v, originalID)
						}
						if !adUserAccGUIDPattern.MatchString(v) {
							return fmt.Errorf("imported id %q is not an unbraced lowercase GUID", v)
						}
						return nil
					}),
					resource.TestCheckResourceAttr("windows_ad_user.igb", "sam_account_name", sam),
				),
			},
		},
	})
}

// TestAccWindowsADUser_ExpiryAndWorkstationsClear — setting
// account_expiration_date / logon_workstations, then removing both, clears
// them in AD (account_expiration_date reads back as null/absent,
// logon_workstations as an empty list = unrestricted).
func TestAccWindowsADUser_ExpiryAndWorkstationsClear(t *testing.T) {
	testAccADUserPreCheck(t)

	sam := adUserAccSAM("exp")
	cfgWith := fmt.Sprintf(`
resource "windows_ad_user" "exp" {
  name                    = %q
  sam_account_name        = %q
  description             = "clearable"
  account_expiration_date = "2099-01-01T00:00:00Z"
  logon_workstations      = ["WS01", "WS02"]
  enabled                 = false
  password_wo             = "Xq9!vB7#mZ2$pL8wQ3nR7"
  password_wo_version     = 1
}
`, sam, sam)
	cfgWithout := fmt.Sprintf(`
resource "windows_ad_user" "exp" {
  name                = %q
  sam_account_name    = %q
  enabled             = false
  password_wo         = "Xq9!vB7#mZ2$pL8wQ3nR7"
  password_wo_version = 1
}
`, sam, sam)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfgWith,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_user.exp", "account_expiration_date", "2099-01-01T00:00:00Z"),
					resource.TestCheckResourceAttr("windows_ad_user.exp", "logon_workstations.#", "2"),
					resource.TestCheckResourceAttr("windows_ad_user.exp", "logon_workstations.0", "WS01"),
					resource.TestCheckResourceAttr("windows_ad_user.exp", "logon_workstations.1", "WS02"),
					resource.TestCheckResourceAttr("windows_ad_user.exp", "description", "clearable"),
				),
			},
			{
				Config: cfgWithout,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckNoResourceAttr("windows_ad_user.exp", "account_expiration_date"),
					resource.TestCheckResourceAttr("windows_ad_user.exp", "logon_workstations.#", "0"),
					resource.TestCheckResourceAttr("windows_ad_user.exp", "description", ""),
				),
			},
		},
	})
}

// TestAccWindowsADUser_DriftAndDisappearance — an out-of-band attribute
// change surfaces as a non-empty plan (drift reconverges on apply), and an
// out-of-band delete surfaces as a recreation plan. The out-of-band writes
// go through a second winclient built from the same environment (the only
// way to simulate drift), mirroring windows_file's acc drift test.
func TestAccWindowsADUser_DriftAndDisappearance(t *testing.T) {
	testAccADUserPreCheck(t)

	sam := adUserAccSAM("dft")
	cfg := fmt.Sprintf(`
resource "windows_ad_user" "drift" {
  name                = %q
  sam_account_name    = %q
  description         = "managed"
  enabled             = false
  password_wo         = "Xq9!vB7#mZ2$pL8wQ3nR7"
  password_wo_version = 1
}
`, sam, sam)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: cfg},
			{
				PreConfig: func() {
					c := accADUserClient(t)
					ctx := context.Background()
					prior, err := c.Read(ctx, sam)
					if err != nil || prior == nil {
						t.Fatalf("out-of-band read: prior=%v err=%v", prior, err)
					}
					input := adUserAccInputFromState(prior)
					input.Description = "tampered-out-of-band"
					if _, err := c.Update(ctx, prior.ID, prior, input, ""); err != nil {
						t.Fatalf("out-of-band update: %v", err)
					}
				},
				Config:             cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{Config: cfg},
			{
				PreConfig: func() {
					c := accADUserClient(t)
					if err := c.Delete(context.Background(), sam); err != nil {
						t.Fatalf("out-of-band delete: %v", err)
					}
				},
				Config:             cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{Config: cfg},
		},
	})
}

// TestAccWindowsADUser_EnabledWithoutPassword — plan-time rejection:
// enabled=true at create needs password_wo(+version) or
// password_not_required=true. No remote object is created.
func TestAccWindowsADUser_EnabledWithoutPassword(t *testing.T) {
	testAccADUserPreCheck(t)

	sam := adUserAccSAM("enb")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "windows_ad_user" "bad" {
  name             = %q
  sam_account_name = %q
  enabled          = true
}
`, sam, sam),
				ExpectError: regexp.MustCompile(`enabled account requires a password`),
			},
		},
	})
}

// TestAccWindowsADUser_ChangePasswordConflict — plan-time rejection of
// change_password_at_logon=true together with password_never_expires=true.
func TestAccWindowsADUser_ChangePasswordConflict(t *testing.T) {
	testAccADUserPreCheck(t)

	sam := adUserAccSAM("cfp")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "windows_ad_user" "bad" {
  name                     = %q
  sam_account_name         = %q
  enabled                  = false
  change_password_at_logon = true
  password_never_expires   = true
  password_wo              = "Xq9!vB7#mZ2$pL8wQ3nR7"
  password_wo_version      = 1
}
`, sam, sam),
				ExpectError: regexp.MustCompile(`cannot both be true`),
			},
		},
	})
}
