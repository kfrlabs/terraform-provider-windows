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
//
// Environmental skip: GitHub's windows-latest runners have no
// ActiveDirectory module and no domain, so every fixture Create fails
// with __AD_MODULE_MISSING__ there. testAccADUserPreCheck therefore
// also runs a cheap, cached-once-per-process AD probe (winclient
// ActiveDirectory Ping: module check + Get-ADDomain) and skips with a
// clear message when the host is demonstrably not an AD host. On a
// real LAB DC the probe passes and the tests run normally; an
// inconclusive probe (transport/auth) never skips — the tests then
// fail loudly as they would without the probe. The classification is
// the pure classifyADUserProbe in
// resource_windows_ad_user_probe_test.go (no acceptance tag, unit
// tested in the short build). This gate is ad_user-specific on
// purpose: it must NOT move into the shared testAccRequireEnv, or
// non-AD acceptance tests would stop running on CI runners.
package provider

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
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
	testAccADUserRequireADHost(t)
}

// adUserAccSAM returns a unique-enough sAMAccountName for one acceptance
// case, e.g. "tfbas482910". The time-derived suffix keeps re-runs against a
// shared lab DC from colliding with a leftover from a failed destroy.
func adUserAccSAM(caseCode string) string {
	return fmt.Sprintf("tf%s%06d", caseCode, time.Now().Unix()%1_000_000)
}

// accADUserRawClientE builds the raw SSH winclient for out-of-band
// manipulation and for the AD probe. ResolveFromEnv is intentional,
// mirroring accFileClient: the public-key CI leg may provide
// WINDOWS_PRIVATE_KEY_PATH instead of WINDOWS_PASSWORD, the
// WINDOWS_INSECURE_IGNORE_HOST_KEY / WINDOWS_HOST_KEY /
// WINDOWS_KNOWN_HOSTS host-identity settings must be honoured exactly
// like the provider's, and the WINDOWS_AD_* second-hop configuration
// must ride along for the AD clients built on top of it.
func accADUserRawClientE() (*winclient.Client, error) {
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
	return c, nil
}

// accADUserClientE builds a direct ADUser winclient for out-of-band
// manipulation (drift simulation in PreConfig) and for CheckDestroy.
func accADUserClientE() (winclient.ADUserClient, error) {
	c, err := accADUserRawClientE()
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

// adUserAccProbeTimeout bounds the one-shot AD probe. Ping is a
// module check plus one Get-ADDomain — seconds on a healthy DC — so
// two minutes is a generous ceiling, not an expected duration; it
// only caps a hung discovery attempt.
const adUserAccProbeTimeout = 2 * time.Minute

// Cached once per test process (sync.Once), shared by the resource
// and data-source suites in this package: every acceptance test
// must not pay its own probe round-trip, and all must agree on the
// verdict.
var (
	adUserAccProbeOnce   sync.Once
	adUserAccProbeResult adUserProbeVerdict
	adUserAccProbeReason string
)

// runADUserAccProbe executes the AD probe at most once per process
// and returns the cached classification. The probe is the
// foundation Ping the winclient already ships: under the shared AD
// prelude (PS 5.1 one-shot, $__AdCommon -Server/-Credential splat
// from WINDOWS_AD_*), it checks Get-Module -ListAvailable
// ActiveDirectory and throws __AD_MODULE_MISSING__ when the RSAT
// ActiveDirectory module is absent, and otherwise runs
// Get-ADDomain — so one cheap call establishes BOTH prerequisites
// (module available AND domain reachable), through exactly the
// transport and second-hop configuration the provider's own AD
// cmdlets use. The raw client built for the probe is closed;
// clients built for manipulation keep the usual pooled lifetime.
func runADUserAccProbe() (adUserProbeVerdict, string) {
	adUserAccProbeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), adUserAccProbeTimeout)
		defer cancel()

		raw, err := accADUserRawClientE()
		if err != nil {
			adUserAccProbeResult = adUserProbeInconclusive
			adUserAccProbeReason = fmt.Sprintf("building AD probe client: %v", err)
			return
		}
		defer func() { _ = raw.Close() }()

		info, err := winclient.NewActiveDirectoryClient(raw).Ping(ctx)
		adUserAccProbeResult, adUserAccProbeReason = classifyADUserProbe(info, err)
	})
	return adUserAccProbeResult, adUserAccProbeReason
}

// testAccADUserRequireADHost gates the windows_ad_user /
// windows_ad_user data-source suites on the target being an AD host:
//
//   - probe ok (LAB-AD-01 shape): proceed normally.
//   - probe skip (no RSAT module, or no DC reachable — the GitHub
//     windows-latest shape): skip with a clear message instead of
//     failing every test at fixture Create with
//     __AD_MODULE_MISSING__.
//   - probe inconclusive (transport/auth/garbage): log and proceed.
//     The tests then fail loudly exactly as they did before this
//     gate existed; a probe success can never mask a genuine
//     operation failure, because the gate only ever skips on the
//     two demonstrably-non-AD conditions above.
//
// Called from testAccADUserPreCheck (resource suite, this file) and
// testAccADUserDSPreCheck (data-source suite, same package) — after
// the TF_ACC / env checks, so the probe never runs in the default
// short build. Deliberately NOT folded into the shared
// testAccRequireEnv: non-AD resources must keep running on CI
// runners that have no domain.
func testAccADUserRequireADHost(t *testing.T) {
	t.Helper()
	verdict, reason := runADUserAccProbe()
	switch verdict {
	case adUserProbeOK:
		// Module present and a domain answered: run normally.
		return
	case adUserProbeSkip:
		t.Skipf("requires a domain controller / domain-joined host with RSAT-AD-PowerShell (LAB AD); skipping on non-AD host: %s", reason)
	default:
		t.Logf("AD probe inconclusive (not skipping; the acceptance test will fail loudly if the host is unusable): %s", reason)
	}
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

// accADUserDomainRootDN returns the longest suffix of dn made only of
// DC= RDNs (the domain naming context), preserving the original DN
// text. It splits on unescaped commas only, so an RDN value such as
// "Sales\, EMEA" stays one segment. Returns "" when dn has no DC
// suffix (not a DN under a domain root).
func accADUserDomainRootDN(dn string) string {
	type rdn struct {
		text  string
		start int
	}
	var rdns []rdn
	segStart := 0
	for i := 0; i < len(dn); i++ {
		if dn[i] == '\\' {
			i++
			continue
		}
		if dn[i] == ',' {
			rdns = append(rdns, rdn{text: dn[segStart:i], start: segStart})
			segStart = i + 1
		}
	}
	rdns = append(rdns, rdn{text: dn[segStart:], start: segStart})

	start := len(rdns)
	for start > 0 {
		seg := strings.TrimSpace(rdns[start-1].text)
		eq := strings.Index(seg, "=")
		if eq <= 0 || !strings.EqualFold(seg[:eq], "DC") {
			break
		}
		start--
	}
	if start >= len(rdns) {
		return ""
	}
	return strings.TrimLeft(dn[rdns[start].start:], " ")
}

// TestAccWindowsADUser_Basic — create (disabled, WriteOnly password) + read
// back of every computed identity attribute + empty second plan.
// NOTE: change_password_at_logon is intentionally not configured here;
// its pwdLastSet derivation is asserted against a live DC in
// TestAccWindowsADUser_ChangePasswordAtLogonRoundTrip.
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
					// Omitted UPN/display_name are stored empty: AD does not
					// generate them (F04 — generation is an ADUC GUI behaviour).
					resource.TestCheckResourceAttr("windows_ad_user.test", "user_principal_name", ""),
					resource.TestCheckResourceAttr("windows_ad_user.test", "display_name", ""),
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

// TestAccWindowsADUser_Move — a path change moves the object in place
// via Move-ADObject: objectGUID and SID stay stable, the DN suffix
// follows the new container, and moving back converges with an empty
// plan. There is no windows_ad_organizational_unit resource in this
// branch and the lab DC's containers cannot be assumed, so the two
// containers are discovered first with a throwaway probe user created
// through the winclient directly (its default container is where
// New-ADUser without -Path lands users; the domain root is always a
// valid Move-ADObject target distinct from it, or CN=Users,<root>
// when the default already is the root).
func TestAccWindowsADUser_Move(t *testing.T) {
	testAccADUserPreCheck(t)

	probeSAM := adUserAccSAM("mv0")
	probeClient := accADUserClient(t)
	probe, err := probeClient.Create(context.Background(), winclient.ADUserInput{
		Name:                probeSAM,
		SamAccountName:      probeSAM,
		PasswordNotRequired: true,
	}, "")
	if err != nil || probe == nil {
		t.Fatalf("move probe create: state=%v err=%v", probe, err)
	}
	defer func() {
		if derr := probeClient.Delete(context.Background(), probe.ID); derr != nil {
			t.Logf("move probe cleanup delete %q: %v", probe.ID, derr)
		}
	}()

	homePath := probe.Path
	rootDN := accADUserDomainRootDN(homePath)
	if homePath == "" || rootDN == "" {
		t.Skipf("move test: cannot derive a domain-root container from probe path %q", homePath)
	}
	targetPath := rootDN
	if targetPath == homePath {
		targetPath = "CN=Users," + rootDN
	}
	if targetPath == homePath {
		t.Skipf("move test: no container distinct from probe path %q found", homePath)
	}

	sam := adUserAccSAM("mov")
	var movedID, movedSID string
	cfg := func(p string) string {
		pathLine := ""
		if p != "" {
			pathLine = fmt.Sprintf("  path = %q\n", p)
		}
		return fmt.Sprintf(`
resource "windows_ad_user" "mov" {
  name                = %q
  sam_account_name    = %q
%s  enabled             = false
  password_wo         = "Xq9!vB7#mZ2$pL8wQ3nR7"
  password_wo_version = 1
}
`, sam, sam, pathLine)
	}
	checkStableIdentity := func(wantPath string) resource.TestCheckFunc {
		return resource.ComposeTestCheckFunc(
			resource.TestCheckResourceAttr("windows_ad_user.mov", "path", wantPath),
			resource.TestCheckResourceAttrWith("windows_ad_user.mov", "distinguished_name", func(v string) error {
				if !strings.HasSuffix(v, ","+wantPath) {
					return fmt.Errorf("distinguished_name %q does not end with path %q", v, wantPath)
				}
				return nil
			}),
			resource.TestCheckResourceAttrWith("windows_ad_user.mov", "id", func(v string) error {
				if movedID == "" {
					movedID = v
					return nil
				}
				if v != movedID {
					return fmt.Errorf("objectGUID changed on move: %q -> %q", movedID, v)
				}
				return nil
			}),
			resource.TestCheckResourceAttrWith("windows_ad_user.mov", "sid", func(v string) error {
				if movedSID == "" {
					movedSID = v
					return nil
				}
				if v != movedSID {
					return fmt.Errorf("SID changed on move: %q -> %q", movedSID, v)
				}
				return nil
			}),
		)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADUserDestroyed,
		Steps: []resource.TestStep{
			{
				// No path configured: AD's default container, which
				// the probe showed is homePath.
				Config: cfg(""),
				Check:  checkStableIdentity(homePath),
			},
			{
				// Move to the other discovered container.
				Config: cfg(targetPath),
				Check:  checkStableIdentity(targetPath),
			},
			{
				// Move back home.
				Config: cfg(homePath),
				Check:  checkStableIdentity(homePath),
			},
			{
				Config:   cfg(homePath),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsADUser_PasswordPolicyPartialFailure — a domain
// password-policy rejection at create is the ADR-0012 partial
// failure: New-ADUser has already created the (disabled) account
// when Set-ADAccountPassword -Reset fails, so the provider persists
// the observed disabled account with password_wo_version NOT
// advanced (still null). The assertions are layered because
// TestStep.Check does not run on an ExpectError step:
//   - step 2 PreConfig reads the account back out-of-band and fails
//     the test unless it exists and is disabled on the DC;
//   - step 2 pairs the persisted state (enabled=false) with a
//     config that only differs in password_wo_version (1), so
//     ExpectNonEmptyPlan can only pass if the version marker stayed
//     null — an advanced marker would produce an empty plan;
//   - step 3 retries with a compliant password at the SAME version
//     (1): it converges and enables the account only because the
//     rotation still diffs. A recreate would fail already_exists.
//
// The weak password violates both the length and complexity parts
// of the default domain policy on any stock DC.
func TestAccWindowsADUser_PasswordPolicyPartialFailure(t *testing.T) {
	testAccADUserPreCheck(t)

	sam := adUserAccSAM("ppf")
	cfg := func(pw string, enabled bool) string {
		return fmt.Sprintf(`
resource "windows_ad_user" "ppf" {
  name                = %q
  sam_account_name    = %q
  enabled             = %t
  password_wo         = %q
  password_wo_version = 1
}
`, sam, sam, enabled, pw)
	}
	const strongPassword = "Xq9!vB7#mZ2$pL8wQ3nR7"
	var probeID string

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADUserDestroyed,
		Steps: []resource.TestStep{
			{
				Config:      cfg("weak", true),
				ExpectError: regexp.MustCompile(`(?i)password_policy|does not meet`),
			},
			{
				PreConfig: func() {
					c := accADUserClient(t)
					st, err := c.Read(context.Background(), sam)
					if err != nil || st == nil {
						t.Fatalf("partial-failure probe read: state=%v err=%v", st, err)
					}
					probeID = st.ID
					if st.Enabled {
						t.Fatalf("persisted account must stay disabled after a password-policy rejection, got enabled=true (id %s)", st.ID)
					}
				},
				// enabled=false matches the persisted disabled
				// account, so the version marker (config 1 vs
				// persisted null) is the only planned diff.
				Config:             cfg(strongPassword, false),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: cfg(strongPassword, true),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_user.ppf", "enabled", "true"),
					resource.TestCheckResourceAttr("windows_ad_user.ppf", "password_wo_version", "1"),
					resource.TestCheckNoResourceAttr("windows_ad_user.ppf", "password_wo"),
					resource.TestCheckResourceAttrWith("windows_ad_user.ppf", "id", func(v string) error {
						if probeID == "" {
							return fmt.Errorf("partial-failure probe did not capture an id")
						}
						if v != probeID {
							return fmt.Errorf("recovery recreated the account: probe id %q != state id %q", probeID, v)
						}
						return nil
					}),
				),
			},
			{
				Config:   cfg(strongPassword, true),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsADUser_ChangePasswordAtLogonRoundTrip — explicit
// change_password_at_logon round-trip against a live DC (review
// Medium 3): true at create reads back true (pwdLastSet derivation),
// toggling false/true applies in place, a same-apply password
// rotation with planned=true re-sends the trailing
// -ChangePasswordAtLogon phase (the reset alone would clear
// must-change), and every step converges with an empty follow-up
// plan. Nobody signs in during this test, so no post-logon
// true->false diff can appear (spec settled point 2).
func TestAccWindowsADUser_ChangePasswordAtLogonRoundTrip(t *testing.T) {
	testAccADUserPreCheck(t)

	sam := adUserAccSAM("cpl")
	cfg := func(cpl bool, pw string, ver int) string {
		return fmt.Sprintf(`
resource "windows_ad_user" "cpl" {
  name                     = %q
  sam_account_name         = %q
  enabled                  = false
  change_password_at_logon = %t
  password_wo              = %q
  password_wo_version      = %d
}
`, sam, sam, cpl, pw, ver)
	}
	const strongPassword = "Xq9!vB7#mZ2$pL8wQ3nR7"
	const rotatedPassword = "Zr4!kT8#wP5$vN2xQ9mL6"

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADUserDestroyed,
		Steps: []resource.TestStep{
			{
				Config: cfg(true, strongPassword, 1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_user.cpl", "change_password_at_logon", "true"),
					resource.TestCheckResourceAttr("windows_ad_user.cpl", "password_wo_version", "1"),
				),
			},
			{
				// Second plan empty before any logon occurs.
				Config:   cfg(true, strongPassword, 1),
				PlanOnly: true,
			},
			{
				Config: cfg(false, strongPassword, 1),
				Check: resource.TestCheckResourceAttr(
					"windows_ad_user.cpl", "change_password_at_logon", "false"),
			},
			{
				Config: cfg(true, strongPassword, 1),
				Check: resource.TestCheckResourceAttr(
					"windows_ad_user.cpl", "change_password_at_logon", "true"),
			},
			{
				// Rotation with planned=true (prior=true): the
				// reset clears pwdLastSet, so the trailing phase
				// must re-force must-change at next logon.
				Config: cfg(true, rotatedPassword, 2),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_user.cpl", "change_password_at_logon", "true"),
					resource.TestCheckResourceAttr("windows_ad_user.cpl", "password_wo_version", "2"),
				),
			},
			{
				Config:   cfg(true, rotatedPassword, 2),
				PlanOnly: true,
			},
		},
	})
}
