//go:build acceptance

// Package provider — acceptance tests for windows_ad_organizational_unit.
//
// Requires TF_ACC=1, WINDOWS_HOST / WINDOWS_USERNAME / a credential
// (see acc_test_helper.go), and a Windows target reachable over SSH
// that can run the RSAT ActiveDirectory module (Windows PowerShell
// 5.1) against a domain controller (see the windows_ad_user suite).
//
// Gate: testAccADOUPreCheck mirrors testAccADUserRequireADHost — the
// cached-once-per-process Ping probe from the windows_ad_user suite
// skips cleanly on a non-AD host (e.g. GitHub windows-latest has no
// RSAT module and no domain) and never runs a probe in the short
// build. It is deliberately NOT folded into testAccRequireEnv.
//
// OU names are tf<case><6-digit run suffix>, unique per run against a
// shared lab DC. Every test ends able to destroy: tests that exercise
// the protected default finish with an explicit
// protected_from_accidental_deletion = false apply (or clean the
// out-of-band child up before a destroy step), because the framework
// destroy would otherwise — correctly — refuse a protected OU.
package provider

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func testAccADOUPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
	testAccADUserRequireADHost(t)
}

// adOUAccName returns a unique-enough OU name for one acceptance case,
// e.g. "tfobas482910".
func adOUAccName(caseCode string) string {
	return fmt.Sprintf("tf%s%06d", caseCode, time.Now().Unix()%1_000_000)
}

// accADOUClientE builds a direct ADOU winclient for out-of-band
// manipulation (drift/child simulation in PreConfig) and for
// CheckDestroy, reusing the windows_ad_user suite's raw-client builder
// (same package) so WINDOWS_* and WINDOWS_AD_* handling matches the
// provider's exactly.
func accADOUClientE() (winclient.ADOrganizationalUnitClient, error) {
	c, err := accADUserRawClientE()
	if err != nil {
		return nil, err
	}
	return winclient.NewWindowsADOrganizationalUnitClient(c), nil
}

func accADOUClient(t *testing.T) winclient.ADOrganizationalUnitClient {
	t.Helper()
	c, err := accADOUClientE()
	if err != nil {
		t.Fatalf("building AD organizational unit client: %v", err)
	}
	return c
}

func adOUAccStrPtr(s string) *string { return &s }

// adOUAccInputFromState rebuilds a desired input identical to the
// observed state, for out-of-band drift updates through the winclient.
func adOUAccInputFromState(st *winclient.ADOrganizationalUnitState) winclient.ADOrganizationalUnitInput {
	in := winclient.ADOrganizationalUnitInput{
		Name:                            st.Name,
		Description:                     st.Description,
		DisplayName:                     st.DisplayName,
		ManagedBy:                       st.ManagedBy,
		StreetAddress:                   st.StreetAddress,
		City:                            st.City,
		State:                           st.State,
		PostalCode:                      st.PostalCode,
		Country:                         st.Country,
		ProtectedFromAccidentalDeletion: st.Protected,
	}
	if st.Path != "" {
		in.Path = adOUAccStrPtr(st.Path)
	}
	return in
}

// testAccCheckADOUDestroyed asserts no managed test OU survives destroy.
func testAccCheckADOUDestroyed(s *terraform.State) error {
	var client winclient.ADOrganizationalUnitClient
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "windows_ad_organizational_unit" {
			continue
		}
		if client == nil {
			c, err := accADOUClientE()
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
			return fmt.Errorf("windows_ad_organizational_unit %q still exists after destroy (id %q)", rs.Primary.Attributes["name"], rs.Primary.ID)
		}
	}
	return nil
}

// TestAccWindowsADOrganizationalUnit_Basic — create at the domain root
// (no path configured) with the protected default, read back of the
// computed identity attributes, an empty follow-up plan, then an
// explicit unprotect so the framework destroy can succeed.
func TestAccWindowsADOrganizationalUnit_Basic(t *testing.T) {
	testAccADOUPreCheck(t)

	name := adOUAccName("obas")
	var originalID, capturedPath string
	cfg := func(protectedLine string) string {
		return fmt.Sprintf(`
resource "windows_ad_organizational_unit" "test" {
  name             = %q
  description      = "created by acceptance test"
  display_name     = "Acceptance OU"
  street_address   = "1 Acceptance Way"
  city             = "Cityville"
  postal_code      = "75001"
  country          = "FR"
%s}
`, name, protectedLine)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADOUDestroyed,
		Steps: []resource.TestStep{
			{
				Config: cfg(""),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.test", "name", name),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.test", "description", "created by acceptance test"),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.test", "display_name", "Acceptance OU"),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.test", "street_address", "1 Acceptance Way"),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.test", "city", "Cityville"),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.test", "postal_code", "75001"),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.test", "country", "FR"),
					// The schema default protects the OU.
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.test", "protected_from_accidental_deletion", "true"),
					resource.TestMatchResourceAttr("windows_ad_organizational_unit.test", "id", adUserAccGUIDPattern),
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.test", "id", func(v string) error { originalID = v; return nil }),
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.test", "path", func(v string) error { capturedPath = v; return nil }),
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.test", "distinguished_name", func(v string) error {
						if capturedPath == "" {
							return fmt.Errorf("captured path was empty; DN check order failed")
						}
						if !strings.HasSuffix(v, ","+capturedPath) {
							return fmt.Errorf("distinguished_name %q does not end with path %q", v, capturedPath)
						}
						return nil
					}),
				),
			},
			{
				Config:   cfg(""),
				PlanOnly: true,
			},
			{
				// Unprotect in place (same GUID) so destroy can run.
				Config: cfg("  protected_from_accidental_deletion = false\n"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.test", "protected_from_accidental_deletion", "false"),
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.test", "id", func(v string) error {
						if v != originalID {
							return fmt.Errorf("objectGUID changed on unprotect: %q -> %q", originalID, v)
						}
						return nil
					}),
				),
			},
		},
	})
}

// TestAccWindowsADOrganizationalUnit_UpdateInPlaceAndClear — scalar
// changes apply in place (same objectGUID) and omitting a previously
// set plain string clears it in AD, reading back as "".
func TestAccWindowsADOrganizationalUnit_UpdateInPlaceAndClear(t *testing.T) {
	testAccADOUPreCheck(t)

	name := adOUAccName("oupd")
	var originalID string
	cfg := func(description, extra string) string {
		return fmt.Sprintf(`
resource "windows_ad_organizational_unit" "upd" {
  name             = %q
  description      = %q
  %s
  protected_from_accidental_deletion = false
}
`, name, description, extra)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADOUDestroyed,
		Steps: []resource.TestStep{
			{
				Config: cfg("first", `
  display_name   = "Upd OU"
  street_address = "1 Acceptance Way"
  city           = "Cityville"
  postal_code    = "75001"
  country        = "FR"`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.upd", "description", "first"),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.upd", "display_name", "Upd OU"),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.upd", "street_address", "1 Acceptance Way"),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.upd", "city", "Cityville"),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.upd", "postal_code", "75001"),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.upd", "country", "FR"),
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.upd", "id", func(v string) error { originalID = v; return nil }),
				),
			},
			{
				// display_name/street_address/city/postal_code/country
				// omitted (static "" default -> -Clear displayName/
				// street/l/postalCode/c respectively; the street clear
				// proves the LDAP "street" mapping live), description
				// changed, state added.
				Config: cfg("second", `state = "ST"`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.upd", "description", "second"),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.upd", "display_name", ""),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.upd", "street_address", ""),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.upd", "city", ""),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.upd", "postal_code", ""),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.upd", "country", ""),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.upd", "state", "ST"),
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.upd", "id", func(v string) error {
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
			{
				Config:   cfg("second", `state = "ST"`),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsADOrganizationalUnit_RenameProtected — a renamed
// protected OU keeps its objectGUID and its protection (Rename-ADObject
// needs no unprotection, lab-verified). A final unprotect lets the
// framework destroy succeed.
func TestAccWindowsADOrganizationalUnit_RenameProtected(t *testing.T) {
	testAccADOUPreCheck(t)

	name1 := adOUAccName("oren") + "a"
	name2 := adOUAccName("oren") + "b"
	var originalID string
	cfg := func(name, protectedLine string) string {
		return fmt.Sprintf(`
resource "windows_ad_organizational_unit" "rn" {
  name = %q
%s}
`, name, protectedLine)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADOUDestroyed,
		Steps: []resource.TestStep{
			{
				Config: cfg(name1, ""),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.rn", "protected_from_accidental_deletion", "true"),
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.rn", "id", func(v string) error { originalID = v; return nil }),
				),
			},
			{
				Config: cfg(name2, ""),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.rn", "name", name2),
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.rn", "protected_from_accidental_deletion", "true"),
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.rn", "id", func(v string) error {
						if originalID == "" {
							return fmt.Errorf("originalID was empty; step1 capture failed")
						}
						if v != originalID {
							return fmt.Errorf("objectGUID changed on protected rename: %q -> %q", originalID, v)
						}
						return nil
					}),
				),
			},
			{
				Config:   cfg(name2, ""),
				PlanOnly: true,
			},
			{
				Config: cfg(name2, "  protected_from_accidental_deletion = false\n"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.rn", "protected_from_accidental_deletion", "false"),
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.rn", "id", func(v string) error {
						if v != originalID {
							return fmt.Errorf("objectGUID changed on unprotect: %q -> %q", originalID, v)
						}
						return nil
					}),
				),
			},
		},
	})
}

// TestAccWindowsADOrganizationalUnit_MoveProtectedDefault — moving a
// protected OU (default protection) between two discovered containers
// unprotects and re-protects in place: objectGUID stable, protection
// true after each move, including a simultaneous move+rename. The
// containers are discovered with throwaway OUs created through the
// winclient directly (its default container is the domain root where
// New-ADOrganizationalUnit without -Path lands OUs; a second probe OU
// created there supplies the distinct move target), mirroring the
// windows_ad_user move probe.
func TestAccWindowsADOrganizationalUnit_MoveProtectedDefault(t *testing.T) {
	testAccADOUPreCheck(t)

	probeClient := accADOUClient(t)
	ctx := context.Background()
	container, err := probeClient.Create(ctx, winclient.ADOrganizationalUnitInput{
		Name: adOUAccName("omvc"),
	})
	if err != nil || container == nil {
		t.Fatalf("move probe container create: state=%v err=%v", container, err)
	}
	defer func() {
		if derr := probeClient.Delete(ctx, container.ID); derr != nil {
			t.Logf("move probe container cleanup delete %q: %v", container.ID, derr)
		}
	}()

	homePath := container.Path
	targetPath := container.DistinguishedName
	if homePath == "" || targetPath == "" || targetPath == homePath {
		t.Skipf("move test: cannot derive two distinct containers (home %q, target %q)", homePath, targetPath)
	}

	name1 := adOUAccName("omov") + "a"
	name2 := adOUAccName("omov") + "b"
	var movedID string
	cfg := func(name, p, protectedLine string) string {
		pathLine := ""
		if p != "" {
			pathLine = fmt.Sprintf("  path = %q\n", p)
		}
		return fmt.Sprintf(`
resource "windows_ad_organizational_unit" "mov" {
  name = %q
%s%s}
`, name, pathLine, protectedLine)
	}
	checkStable := func(wantPath, wantName string) resource.TestCheckFunc {
		return resource.ComposeTestCheckFunc(
			resource.TestCheckResourceAttr("windows_ad_organizational_unit.mov", "path", wantPath),
			resource.TestCheckResourceAttr("windows_ad_organizational_unit.mov", "name", wantName),
			resource.TestCheckResourceAttr("windows_ad_organizational_unit.mov", "protected_from_accidental_deletion", "true"),
			resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.mov", "distinguished_name", func(v string) error {
				if !strings.HasSuffix(v, ","+wantPath) {
					return fmt.Errorf("distinguished_name %q does not end with path %q", v, wantPath)
				}
				return nil
			}),
			resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.mov", "id", func(v string) error {
				if movedID == "" {
					movedID = v
					return nil
				}
				if v != movedID {
					return fmt.Errorf("objectGUID changed on protected move: %q -> %q", movedID, v)
				}
				return nil
			}),
		)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADOUDestroyed,
		Steps: []resource.TestStep{
			{
				// No path configured: domain root (homePath, per probe).
				Config: cfg(name1, "", ""),
				Check:  checkStable(homePath, name1),
			},
			{
				// Simultaneous move + rename of the protected OU.
				Config: cfg(name2, targetPath, ""),
				Check:  checkStable(targetPath, name2),
			},
			{
				// Move back home, still protected by default.
				Config: cfg(name2, homePath, ""),
				Check:  checkStable(homePath, name2),
			},
			{
				Config:   cfg(name2, homePath, ""),
				PlanOnly: true,
			},
			{
				// Unprotect so the framework destroy can succeed.
				Config: cfg(name2, homePath, "  protected_from_accidental_deletion = false\n"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.mov", "protected_from_accidental_deletion", "false"),
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.mov", "id", func(v string) error {
						if v != movedID {
							return fmt.Errorf("objectGUID changed on unprotect: %q -> %q", movedID, v)
						}
						return nil
					}),
				),
			},
		},
	})
}

// TestAccWindowsADOrganizationalUnit_DestroyProtected — destroying a
// protected OU fails with the typed protected error and the OU is
// still there afterwards (verified out-of-band in the next step's
// PreConfig); an explicit unprotect apply then lets destroy succeed.
func TestAccWindowsADOrganizationalUnit_DestroyProtected(t *testing.T) {
	testAccADOUPreCheck(t)

	name := adOUAccName("odpr")
	var capturedID string
	cfg := func(protectedLine string) string {
		return fmt.Sprintf(`
resource "windows_ad_organizational_unit" "dpr" {
  name = %q
%s}
`, name, protectedLine)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADOUDestroyed,
		Steps: []resource.TestStep{
			{
				Config: cfg(""),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.dpr", "protected_from_accidental_deletion", "true"),
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.dpr", "id", func(v string) error { capturedID = v; return nil }),
				),
			},
			{
				Config:      cfg(""),
				Destroy:     true,
				ExpectError: regexp.MustCompile(`(?i)protected_from_accidental_deletion|protected from accidental deletion`),
			},
			{
				PreConfig: func() {
					c := accADOUClient(t)
					st, err := c.Read(context.Background(), capturedID)
					if err != nil || st == nil {
						t.Fatalf("protected OU must survive the failed destroy: state=%v err=%v", st, err)
					}
					if !st.Protected {
						t.Fatalf("OU must still be protected after the failed destroy, got %+v", st)
					}
				},
				Config: cfg("  protected_from_accidental_deletion = false\n"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.dpr", "protected_from_accidental_deletion", "false"),
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.dpr", "id", func(v string) error {
						if v != capturedID {
							return fmt.Errorf("objectGUID changed: %q -> %q", capturedID, v)
						}
						return nil
					}),
				),
			},
		},
	})
}

// TestAccWindowsADOrganizationalUnit_DestroyNonEmpty — destroying an
// OU that still contains a child object fails with the non-empty kind
// (never a recursive delete); the child is then removed out-of-band
// and the destroy succeeds.
func TestAccWindowsADOrganizationalUnit_DestroyNonEmpty(t *testing.T) {
	testAccADOUPreCheck(t)

	name := adOUAccName("odne")
	childName := adOUAccName("odnc")
	var parentID, parentDN, childID string
	cfg := fmt.Sprintf(`
resource "windows_ad_organizational_unit" "dne" {
  name = %q
  protected_from_accidental_deletion = false
}
`, name)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADOUDestroyed,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.dne", "id", func(v string) error { parentID = v; return nil }),
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.dne", "distinguished_name", func(v string) error { parentDN = v; return nil }),
				),
			},
			{
				PreConfig: func() {
					c := accADOUClient(t)
					child, err := c.Create(context.Background(), winclient.ADOrganizationalUnitInput{
						Name: childName,
						Path: adOUAccStrPtr(parentDN),
					})
					if err != nil || child == nil {
						t.Fatalf("out-of-band child create: state=%v err=%v", child, err)
					}
					childID = child.ID
					// Safety net (established acc pattern): remove the
					// child at test cleanup even if a later step fails
					// before the step-3 PreConfig cleanup runs. Delete
					// is idempotent here (client not_found = success),
					// so this coexists with that cleanup — whichever
					// runs second simply no-ops.
					t.Cleanup(func() {
						if err := c.Delete(context.Background(), childID); err != nil {
							t.Logf("out-of-band child cleanup delete %q: %v", childID, err)
						}
					})
				},
				Config:      cfg,
				Destroy:     true,
				ExpectError: regexp.MustCompile(`(?i)non_empty|non-empty|still contains`),
			},
			{
				PreConfig: func() {
					c := accADOUClient(t)
					ctx := context.Background()
					st, err := c.Read(ctx, parentID)
					if err != nil || st == nil {
						t.Fatalf("non-empty OU must survive the failed destroy: state=%v err=%v", st, err)
					}
					if err := c.Delete(ctx, childID); err != nil {
						t.Fatalf("out-of-band child cleanup delete: %v", err)
					}
				},
				Config:  cfg,
				Destroy: true,
			},
		},
	})
}

// TestAccWindowsADOrganizationalUnit_ImportByGUID — import by braced
// objectGUID; the state id normalises to the unbraced lowercase GUID.
func TestAccWindowsADOrganizationalUnit_ImportByGUID(t *testing.T) {
	testAccADOUPreCheck(t)

	name := adOUAccName("oigb")
	var originalID string
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADOUDestroyed,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "windows_ad_organizational_unit" "igb" {
  name = %q
  description = "importable"
  protected_from_accidental_deletion = false
}
`, name),
				Check: resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.igb", "id", func(v string) error { originalID = v; return nil }),
			},
			{
				ResourceName: "windows_ad_organizational_unit.igb",
				ImportState:  true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					rs, ok := s.RootModule().Resources["windows_ad_organizational_unit.igb"]
					if !ok {
						return "", fmt.Errorf("windows_ad_organizational_unit.igb not in state")
					}
					// Braced form on purpose: import must normalise it.
					return "{" + rs.Primary.ID + "}", nil
				},
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"timeouts"},
				Check: resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.igb", "id", func(v string) error {
					if v != originalID {
						return fmt.Errorf("imported id %q != applied id %q (braced GUID not normalised?)", v, originalID)
					}
					if !adUserAccGUIDPattern.MatchString(v) {
						return fmt.Errorf("imported id %q is not an unbraced lowercase GUID", v)
					}
					return nil
				}),
			},
		},
	})
}

// TestAccWindowsADOrganizationalUnit_ImportByDN — import by the
// distinguished name AD assigned at create.
func TestAccWindowsADOrganizationalUnit_ImportByDN(t *testing.T) {
	testAccADOUPreCheck(t)

	name := adOUAccName("oidn")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADOUDestroyed,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "windows_ad_organizational_unit" "idn" {
  name = %q
  description = "importable by DN"
  protected_from_accidental_deletion = false
}
`, name),
			},
			{
				ResourceName: "windows_ad_organizational_unit.idn",
				ImportState:  true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					rs, ok := s.RootModule().Resources["windows_ad_organizational_unit.idn"]
					if !ok {
						return "", fmt.Errorf("windows_ad_organizational_unit.idn not in state")
					}
					dn := rs.Primary.Attributes["distinguished_name"]
					if dn == "" {
						return "", fmt.Errorf("distinguished_name not in state")
					}
					return dn, nil
				},
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"timeouts"},
			},
		},
	})
}

// TestAccWindowsADOrganizationalUnit_DriftAndDisappearance — an
// out-of-band attribute change surfaces as a non-empty plan (drift
// reconverges on apply), and an out-of-band delete surfaces as a
// recreation plan. The out-of-band writes go through a second
// winclient built from the same environment.
func TestAccWindowsADOrganizationalUnit_DriftAndDisappearance(t *testing.T) {
	testAccADOUPreCheck(t)

	name := adOUAccName("odft")
	var capturedID string
	cfg := fmt.Sprintf(`
resource "windows_ad_organizational_unit" "drift" {
  name = %q
  description = "managed"
  protected_from_accidental_deletion = false
}
`, name)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADOUDestroyed,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check:  resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.drift", "id", func(v string) error { capturedID = v; return nil }),
			},
			{
				PreConfig: func() {
					c := accADOUClient(t)
					ctx := context.Background()
					prior, err := c.Read(ctx, capturedID)
					if err != nil || prior == nil {
						t.Fatalf("out-of-band read: prior=%v err=%v", prior, err)
					}
					input := adOUAccInputFromState(prior)
					input.Description = "tampered-out-of-band"
					if _, err := c.Update(ctx, prior.ID, prior, input); err != nil {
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
					c := accADOUClient(t)
					if err := c.Delete(context.Background(), capturedID); err != nil {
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

// TestAccWindowsADOrganizationalUnit_ManagedBy — managed_by set to a
// live user DN (a throwaway windows_ad_user from the same config), then
// cleared by omission (static "" default -> -Clear managedBy), with an
// empty follow-up plan after each step and the objectGUID unchanged.
// Closes the #532 live-coverage gap: managed_by was unit-pinned only.
func TestAccWindowsADOrganizationalUnit_ManagedBy(t *testing.T) {
	testAccADOUPreCheck(t)

	name := adOUAccName("omgb")
	sam := fmt.Sprintf("tfmgb%06d", time.Now().Unix()%1_000_000)
	var originalID string
	cfg := func(managedByLine string) string {
		return fmt.Sprintf(`
resource "windows_ad_user" "mgr" {
  name                = %q
  sam_account_name    = %q
  enabled             = false
  password_wo         = "Xq9!vB7#mZ2$pL8wQ3nR7"
  password_wo_version = 1
}

resource "windows_ad_organizational_unit" "mgb" {
  name                               = %q
  protected_from_accidental_deletion = false
%s}
`, sam, sam, name, managedByLine)
	}
	withManager := cfg("  managed_by = windows_ad_user.mgr.distinguished_name\n")
	cleared := cfg("")

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADOUDestroyed,
		Steps: []resource.TestStep{
			{
				Config: withManager,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrPair("windows_ad_organizational_unit.mgb", "managed_by", "windows_ad_user.mgr", "distinguished_name"),
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.mgb", "id", func(v string) error { originalID = v; return nil }),
					func(s *terraform.State) error {
						st, err := accADOUClient(t).Read(context.Background(), originalID)
						if err != nil || st == nil {
							return fmt.Errorf("direct AD read: state=%v err=%v", st, err)
						}
						want := s.RootModule().Resources["windows_ad_user.mgr"].Primary.Attributes["distinguished_name"]
						if !strings.EqualFold(st.ManagedBy, want) {
							return fmt.Errorf("managedBy in AD = %q, want %q", st.ManagedBy, want)
						}
						return nil
					},
				),
			},
			{
				Config:   withManager,
				PlanOnly: true,
			},
			{
				Config: cleared,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_organizational_unit.mgb", "managed_by", ""),
					resource.TestCheckResourceAttrWith("windows_ad_organizational_unit.mgb", "id", func(v string) error {
						if v != originalID {
							return fmt.Errorf("objectGUID changed on managed_by clear: %q -> %q", originalID, v)
						}
						return nil
					}),
					func(_ *terraform.State) error {
						st, err := accADOUClient(t).Read(context.Background(), originalID)
						if err != nil || st == nil {
							return fmt.Errorf("direct AD read: state=%v err=%v", st, err)
						}
						if st.ManagedBy != "" {
							return fmt.Errorf("managedBy still set in AD after clear: %q", st.ManagedBy)
						}
						return nil
					},
				),
			},
			{
				Config:   cleared,
				PlanOnly: true,
			},
		},
	})
}
