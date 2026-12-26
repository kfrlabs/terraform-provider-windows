//go:build acceptance

// Package provider — acceptance tests for windows_powershell_profile.
//
// Requires:
//
//   - TF_ACC=1 and -tags acceptance
//   - WINDOWS_HOST / WINDOWS_USERNAME plus a credential (see acc_test_helper.go)
//   - A Windows target with pwsh 7 (default scenarios) and/or Windows
//     PowerShell 5.1 (edition=powershell scenarios) installed; a missing
//     target edition is skipped via requirePowershellProfileEdition
//   - Local Administrator rights for the all_users_* scenarios (none of
//     the default scenarios use them: they manage the SSH account's own
//     current_user_* profiles so a shared lab host keeps working)
//
// WARNING: a profile file lives at a fixed, well-known path per
// (edition, profile_type) — there is no scratch directory to confine
// writes to like windows_file's C:\TF-Acc-File. Every scenario here
// manages current_user_* profiles of the connecting account and destroys
// them afterwards (CheckDestroy verifies absence). Run this suite only
// against disposable/lab targets, never a host whose interactive
// profiles matter. Content used here is a harmless marker variable
// definition so even a leftover file cannot break future sessions.
//
// The edition under test defaults to pwsh and is overridable via
// WINDOWS_POWERSHELL_PROFILE_EDITION (pwsh|powershell).
//
// Scenarios: Basic (Create+Read+idempotent plan), UpdateInPlace,
// ForceNew (profile_type change), Import, Drift (out-of-band edit and
// delete), Delete, OverwriteFalse guard, write-only content with the
// version token, and the powershell (5.1) non-ASCII round-trip. The
// 8-combination path-resolution spike matrix and the
// windows_powershell_module composition scenario live in the lab
// campaign (test/acc/powershell_profile/), not here.
package provider

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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

func testAccPowershellProfilePreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// psProfileAccEdition returns the edition under test.
func psProfileAccEdition() string {
	if e := strings.TrimSpace(os.Getenv("WINDOWS_POWERSHELL_PROFILE_EDITION")); e != "" {
		return e
	}
	return winclient.PowershellProfileEditionPwsh
}

const (
	psProfileAccTypeAllHosts  = winclient.PowershellProfileTypeCurrentUserAllHosts
	psProfileAccTypeCurHost   = winclient.PowershellProfileTypeCurrentUserCurrentHost
	psProfileAccContentV1     = "$global:TfAccPowershellProfileMarker = 'v1'\n"
	psProfileAccContentV2     = "$global:TfAccPowershellProfileMarker = 'v2'\n"
	psProfileAccContentNonASC = "# caf\u00e9 \u6f22\u5b57 profile\n$global:TfAccPowershellProfileMarker = 'nonascii'\n"
)

// expectedEncodedSHA returns the SHA-256 of content encoded as utf8bom
// (the resource default), for exact digest assertions.
func psProfileAccExpectedSHA(content string) string {
	raw := append([]byte{0xEF, 0xBB, 0xBF}, []byte(content)...)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func psProfileAccConfig(edition, profileType, content string) string {
	return fmt.Sprintf(`
resource "windows_powershell_profile" "acc" {
  edition      = %q
  profile_type = %q
  content      = %q
}
`, edition, profileType, content)
}

func psProfileAccConfigWO(edition, profileType, secret, version string) string {
	return fmt.Sprintf(`
resource "windows_powershell_profile" "acc" {
  edition            = %q
  profile_type       = %q
  content_wo         = %q
  content_wo_version = %q
}
`, edition, profileType, secret, version)
}

// newAccPowershellProfileClient builds a direct winclient for
// out-of-band reads/deletes (drift, CheckDestroy). ResolveFromEnv is
// intentional: the public-key CI leg provides WINDOWS_PRIVATE_KEY_PATH
// instead of WINDOWS_PASSWORD.
func newAccPowershellProfileClient() (*winclient.PowershellProfileClientImpl, error) {
	cfg := winclient.Config{Timeout: 60 * time.Second}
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
	return winclient.NewPowershellProfileClient(c), nil
}

func psProfileAccClient(t *testing.T) *winclient.PowershellProfileClientImpl {
	t.Helper()
	c, err := newAccPowershellProfileClient()
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	return c
}

// requirePowershellProfileEdition skips the test when the target edition
// cannot be resolved on the host (cross-edition probe reports
// edition_not_available). Any other probe failure is fatal so a real
// breakage is never masked as a skip.
func requirePowershellProfileEdition(t *testing.T, edition string) {
	t.Helper()
	c := psProfileAccClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if _, err := c.Read(ctx, edition, psProfileAccTypeCurHost); err != nil {
		if winclient.IsPowershellProfileError(err, winclient.PowershellProfileErrorEditionNotAvailable) {
			t.Skipf("host lacks the %q PowerShell edition: %v; skipping", edition, err)
		}
		t.Fatalf("powershell_profile edition probe read (%q, %q): %v", edition, psProfileAccTypeCurHost, err)
	}
}

// psProfileAccCheckGone verifies the profile file is absent after
// destroy by polling a direct winclient Read for a bounded settle
// window (Read returns (nil, nil) for an absent file).
func psProfileAccCheckGone(edition, profileType string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		c, err := newAccPowershellProfileClient()
		if err != nil {
			return fmt.Errorf("winclient.New: %w", err)
		}
		deadline := time.Now().Add(90 * time.Second)
		for {
			st, err := func() (*winclient.PowershellProfileState, error) {
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				return c.Read(ctx, edition, profileType)
			}()
			if err != nil {
				return fmt.Errorf("post-destroy read: %w", err)
			}
			if st == nil {
				return nil
			}
			if !time.Now().Before(deadline) {
				return fmt.Errorf("profile %s:%s still present after destroy at %s", edition, profileType, st.Path)
			}
			time.Sleep(5 * time.Second)
		}
	}
}

// psProfileAccCheckContent verifies via ReadContent (import-grade read
// back through a direct client) that the bytes at the resolved profile
// path are exactly want, proving Create wrote the expected content to
// the expected place.
func psProfileAccCheckContent(edition, profileType string, want []byte) resource.TestCheckFunc {
	return func(*terraform.State) error {
		c, err := newAccPowershellProfileClient()
		if err != nil {
			return fmt.Errorf("winclient.New: %w", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		got, err := c.ReadContent(ctx, edition, profileType, winclient.FileImportMaxBytes)
		if err != nil {
			return fmt.Errorf("readback: %w", err)
		}
		if got.Truncated {
			return fmt.Errorf("profile unexpectedly above the readback ceiling")
		}
		raw, err := base64.StdEncoding.DecodeString(got.ContentBase64)
		if err != nil {
			return fmt.Errorf("decode readback: %w", err)
		}
		if string(raw) != string(want) {
			return fmt.Errorf("profile content = %q, want %q", raw, want)
		}
		return nil
	}
}

func psProfileAccBOMBytes(content string) []byte {
	return append([]byte{0xEF, 0xBB, 0xBF}, []byte(content)...)
}

var psProfileAccSHA256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// TestAccWindowsPowershellProfile_Basic — Create + Read (defaults:
// edition from env, utf8bom, overwrite/create_parents true), exact
// digest/size assertions, byte-exact readback, and an empty second plan.
func TestAccWindowsPowershellProfile_Basic(t *testing.T) {
	testAccPowershellProfilePreCheck(t)
	edition := psProfileAccEdition()
	requirePowershellProfileEdition(t, edition)

	cfg := psProfileAccConfig(edition, psProfileAccTypeAllHosts, psProfileAccContentV1)
	wantSize := fmt.Sprint(len(psProfileAccBOMBytes(psProfileAccContentV1)))

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             psProfileAccCheckGone(edition, psProfileAccTypeAllHosts),
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "id", edition+":"+psProfileAccTypeAllHosts),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "edition", edition),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "profile_type", psProfileAccTypeAllHosts),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "encoding", "utf8bom"),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "overwrite", "true"),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "create_parents", "true"),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "content_sha256", psProfileAccExpectedSHA(psProfileAccContentV1)),
					resource.TestMatchResourceAttr("windows_powershell_profile.acc", "content_sha256", psProfileAccSHA256Re),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "size_bytes", wantSize),
					resource.TestCheckResourceAttrSet("windows_powershell_profile.acc", "path"),
					resource.TestCheckResourceAttrSet("windows_powershell_profile.acc", "last_write_time"),
					psProfileAccCheckContent(edition, psProfileAccTypeAllHosts, psProfileAccBOMBytes(psProfileAccContentV1)),
				),
			},
			{
				// Idempotency: a re-apply of the same config is a no-op.
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsPowershellProfile_UpdateInPlace — changing content is an
// in-place update (same composite id, new digest/size).
func TestAccWindowsPowershellProfile_UpdateInPlace(t *testing.T) {
	testAccPowershellProfilePreCheck(t)
	edition := psProfileAccEdition()
	requirePowershellProfileEdition(t, edition)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             psProfileAccCheckGone(edition, psProfileAccTypeAllHosts),
		Steps: []resource.TestStep{
			{
				Config: psProfileAccConfig(edition, psProfileAccTypeAllHosts, psProfileAccContentV1),
				Check:  resource.TestCheckResourceAttr("windows_powershell_profile.acc", "content_sha256", psProfileAccExpectedSHA(psProfileAccContentV1)),
			},
			{
				Config: psProfileAccConfig(edition, psProfileAccTypeAllHosts, psProfileAccContentV2),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "id", edition+":"+psProfileAccTypeAllHosts),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "content_sha256", psProfileAccExpectedSHA(psProfileAccContentV2)),
					psProfileAccCheckContent(edition, psProfileAccTypeAllHosts, psProfileAccBOMBytes(psProfileAccContentV2)),
				),
			},
			{
				Config:   psProfileAccConfig(edition, psProfileAccTypeAllHosts, psProfileAccContentV2),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsPowershellProfile_ForceNew — changing profile_type
// destroys the old profile file and creates the new one at the
// current-host path (profile_type is ForceNew).
func TestAccWindowsPowershellProfile_ForceNew(t *testing.T) {
	testAccPowershellProfilePreCheck(t)
	edition := psProfileAccEdition()
	requirePowershellProfileEdition(t, edition)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(s *terraform.State) error {
			if err := psProfileAccCheckGone(edition, psProfileAccTypeAllHosts)(s); err != nil {
				return err
			}
			return psProfileAccCheckGone(edition, psProfileAccTypeCurHost)(s)
		},
		Steps: []resource.TestStep{
			{
				Config: psProfileAccConfig(edition, psProfileAccTypeAllHosts, psProfileAccContentV1),
				Check:  resource.TestCheckResourceAttr("windows_powershell_profile.acc", "id", edition+":"+psProfileAccTypeAllHosts),
			},
			{
				Config: psProfileAccConfig(edition, psProfileAccTypeCurHost, psProfileAccContentV1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "id", edition+":"+psProfileAccTypeCurHost),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "profile_type", psProfileAccTypeCurHost),
					psProfileAccCheckContent(edition, psProfileAccTypeCurHost, psProfileAccBOMBytes(psProfileAccContentV1)),
					// The replaced all-hosts file is gone immediately.
					psProfileAccCheckGone(edition, psProfileAccTypeAllHosts),
				),
			},
		},
	})
}

// TestAccWindowsPowershellProfile_Import — import by composite
// "<edition>:<profile_type>"; content below the import ceiling is read
// back (BOM-aware), so the imported state verifies cleanly.
func TestAccWindowsPowershellProfile_Import(t *testing.T) {
	testAccPowershellProfilePreCheck(t)
	edition := psProfileAccEdition()
	requirePowershellProfileEdition(t, edition)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             psProfileAccCheckGone(edition, psProfileAccTypeAllHosts),
		Steps: []resource.TestStep{
			{
				Config: psProfileAccConfig(edition, psProfileAccTypeAllHosts, psProfileAccContentV1),
				Check:  resource.TestCheckResourceAttr("windows_powershell_profile.acc", "content_sha256", psProfileAccExpectedSHA(psProfileAccContentV1)),
			},
			{
				ResourceName:            "windows_powershell_profile.acc",
				ImportState:             true,
				ImportStateId:           edition + ":" + psProfileAccTypeAllHosts,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"timeouts"},
			},
		},
	})
}

// TestAccWindowsPowershellProfile_Drift — an out-of-band edit surfaces a
// non-empty plan (D-2 digest mismatch) and the next apply heals it; an
// out-of-band delete likewise forces recreation.
func TestAccWindowsPowershellProfile_Drift(t *testing.T) {
	testAccPowershellProfilePreCheck(t)
	edition := psProfileAccEdition()
	requirePowershellProfileEdition(t, edition)

	cfg := psProfileAccConfig(edition, psProfileAccTypeAllHosts, psProfileAccContentV1)
	tamperedB64 := base64.StdEncoding.EncodeToString([]byte("# tampered out of band\n"))

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             psProfileAccCheckGone(edition, psProfileAccTypeAllHosts),
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check:  resource.TestCheckResourceAttr("windows_powershell_profile.acc", "content_sha256", psProfileAccExpectedSHA(psProfileAccContentV1)),
			},
			{
				// Content changed behind Terraform's back.
				PreConfig: func() {
					c := psProfileAccClient(t)
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
					defer cancel()
					if _, err := c.Update(ctx, winclient.PowershellProfileInput{
						Edition:       edition,
						ProfileType:   psProfileAccTypeAllHosts,
						ContentBase64: tamperedB64,
						Overwrite:     true,
						CreateParents: true,
					}); err != nil {
						t.Fatalf("out-of-band tamper: %v", err)
					}
				},
				Config:             cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				// Apply heals the drift back to the desired digest.
				Config: cfg,
				Check:  resource.TestCheckResourceAttr("windows_powershell_profile.acc", "content_sha256", psProfileAccExpectedSHA(psProfileAccContentV1)),
			},
			{
				// File removed behind Terraform's back.
				PreConfig: func() {
					c := psProfileAccClient(t)
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
					defer cancel()
					if err := c.Delete(ctx, winclient.PowershellProfileInput{
						Edition:     edition,
						ProfileType: psProfileAccTypeAllHosts,
					}); err != nil {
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

// TestAccWindowsPowershellProfile_Delete — the dedicated destroy
// scenario on the current-host profile (Basic covers the all-hosts
// path; every scenario's CheckDestroy verifies the file is gone).
func TestAccWindowsPowershellProfile_Delete(t *testing.T) {
	testAccPowershellProfilePreCheck(t)
	edition := psProfileAccEdition()
	requirePowershellProfileEdition(t, edition)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             psProfileAccCheckGone(edition, psProfileAccTypeCurHost),
		Steps: []resource.TestStep{
			{
				Config: psProfileAccConfig(edition, psProfileAccTypeCurHost, psProfileAccContentV1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "content_sha256", psProfileAccExpectedSHA(psProfileAccContentV1)),
					psProfileAccCheckContent(edition, psProfileAccTypeCurHost, psProfileAccBOMBytes(psProfileAccContentV1)),
				),
			},
		},
	})
}

// TestAccWindowsPowershellProfile_OverwriteFalse — a pre-existing
// (hand-written) profile makes Create with overwrite=false fail
// already_exists; import is the adoption path. The pre-existing file is
// created and removed out of band by this test.
func TestAccWindowsPowershellProfile_OverwriteFalse(t *testing.T) {
	testAccPowershellProfilePreCheck(t)
	edition := psProfileAccEdition()
	requirePowershellProfileEdition(t, edition)

	// Seed a pre-existing profile, then clean it up no matter what.
	seed := func() {
		c := psProfileAccClient(t)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if _, err := c.Create(ctx, winclient.PowershellProfileInput{
			Edition:       edition,
			ProfileType:   psProfileAccTypeAllHosts,
			ContentBase64: base64.StdEncoding.EncodeToString([]byte("# hand-written pre-existing profile\n")),
			Overwrite:     true,
			CreateParents: true,
		}); err != nil {
			t.Fatalf("seed pre-existing profile: %v", err)
		}
	}
	seed()
	t.Cleanup(func() {
		c, err := newAccPowershellProfileClient()
		if err != nil {
			t.Errorf("overwrite-false cleanup client: %v", err)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if err := c.Delete(ctx, winclient.PowershellProfileInput{
			Edition:     edition,
			ProfileType: psProfileAccTypeAllHosts,
		}); err != nil {
			t.Errorf("overwrite-false cleanup delete: %v", err)
		}
		if err := psProfileAccCheckGone(edition, psProfileAccTypeAllHosts)(&terraform.State{}); err != nil {
			t.Errorf("overwrite-false cleanup verify gone: %v", err)
		}
	})

	cfg := fmt.Sprintf(`
resource "windows_powershell_profile" "acc" {
  edition      = %q
  profile_type = %q
  content      = %q
  overwrite    = false
}
`, edition, psProfileAccTypeAllHosts, psProfileAccContentV1)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      cfg,
				ExpectError: regexp.MustCompile(`already_exists`),
			},
		},
	})
}

// TestAccWindowsPowershellProfile_WriteOnlyContent — the secret never
// lands in state, and only a content_wo_version bump rewrites the file.
func TestAccWindowsPowershellProfile_WriteOnlyContent(t *testing.T) {
	testAccPowershellProfilePreCheck(t)
	edition := psProfileAccEdition()
	requirePowershellProfileEdition(t, edition)

	secretV1 := "$global:TfAccPowershellProfileSecret = 'v1'\n"
	secretV2 := "$global:TfAccPowershellProfileSecret = 'v2-longer'\n"

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             psProfileAccCheckGone(edition, psProfileAccTypeAllHosts),
		Steps: []resource.TestStep{
			{
				Config: psProfileAccConfigWO(edition, psProfileAccTypeAllHosts, secretV1, "1"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckNoResourceAttr("windows_powershell_profile.acc", "content_wo"),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "content_wo_version", "1"),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "content_sha256", psProfileAccExpectedSHA(secretV1)),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "size_bytes", fmt.Sprint(len(psProfileAccBOMBytes(secretV1)))),
				),
			},
			{
				// Same version token: no rewrite, even though the
				// write-only value itself changed.
				Config:   psProfileAccConfigWO(edition, psProfileAccTypeAllHosts, "completely-different-secret\n", "1"),
				PlanOnly: true,
			},
			{
				// Bumped version: the file is rewritten.
				Config: psProfileAccConfigWO(edition, psProfileAccTypeAllHosts, secretV2, "2"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "content_wo_version", "2"),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "content_sha256", psProfileAccExpectedSHA(secretV2)),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "size_bytes", fmt.Sprint(len(psProfileAccBOMBytes(secretV2)))),
				),
			},
		},
	})
}

// TestAccWindowsPowershellProfile_Powershell51NonASCII — edition
// powershell (Windows PowerShell 5.1) with non-ASCII content under the
// default utf8bom encoding round-trips byte-exactly (the OQ3 rationale).
func TestAccWindowsPowershellProfile_Powershell51NonASCII(t *testing.T) {
	testAccPowershellProfilePreCheck(t)
	edition := winclient.PowershellProfileEditionPowershell
	requirePowershellProfileEdition(t, edition)

	cfg := psProfileAccConfig(edition, psProfileAccTypeAllHosts, psProfileAccContentNonASC)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             psProfileAccCheckGone(edition, psProfileAccTypeAllHosts),
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "id", edition+":"+psProfileAccTypeAllHosts),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "encoding", "utf8bom"),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "content_sha256", psProfileAccExpectedSHA(psProfileAccContentNonASC)),
					resource.TestCheckResourceAttr("windows_powershell_profile.acc", "size_bytes", fmt.Sprint(len(psProfileAccBOMBytes(psProfileAccContentNonASC)))),
					psProfileAccCheckContent(edition, psProfileAccTypeAllHosts, psProfileAccBOMBytes(psProfileAccContentNonASC)),
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}
