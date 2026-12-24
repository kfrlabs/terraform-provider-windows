//go:build acceptance

// Package provider — acceptance tests for the windows_powershell_profile
// data source (read-only twin of the windows_powershell_profile resource).
//
// Requires:
//
//   - TF_ACC=1 and -tags acceptance
//   - WINDOWS_HOST / WINDOWS_USERNAME plus a credential (see acc_test_helper.go)
//   - A Windows target with the edition under test installed (pwsh by
//     default, overridable via WINDOWS_POWERSHELL_PROFILE_EDITION); a
//     missing target edition is skipped via requirePowershellProfileEdition
//     from the twin resource acceptance tests
//
// WARNING: a profile file lives at a fixed, well-known path per
// (edition, profile_type) — there is no scratch directory. The Basic
// scenario seeds the profile through the twin resource in the same
// configuration (current_user_* of the connecting SSH account, so a
// shared lab host keeps working) and the framework destroys that seed
// resource at teardown, which deletes the profile file. Run this suite
// only against disposable/lab targets, never a host whose interactive
// profiles matter (see the twin resource acceptance file header).
//
// The Basic scenario verifies the observed computed attributes through
// the data source (pairwise against the seed resource). The NotFound
// scenario deletes the current-host profile out of band first, so the
// lookup is absent on any host shape, then expects a not_found error
// instead of silent empty state.
//
// No CheckDestroy: the data source creates nothing; the seed resource is
// destroyed by the framework's normal teardown. No Update/Drift/Import:
// a data source has none. Helpers (edition, seed config builder, SHA
// expectation, edition probe, direct client) are shared with the twin
// resource acceptance tests in resource_windows_powershell_profile_acc_test.go.
package provider

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func testAccPowershellProfileDSPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// psProfileDSAccConfig renders the seed resource plus the data source block.
// The data source references the seed's identity attributes and depends_on
// it explicitly: edition/profile_type are known at plan time, so without
// the dependency edge Terraform would read the data source during plan,
// before the seed file exists.
func psProfileDSAccConfig(edition, profileType, content string) string {
	return fmt.Sprintf(`
resource "windows_powershell_profile" "acc" {
  edition      = %q
  profile_type = %q
  content      = %q
}

data "windows_powershell_profile" "lookup" {
  edition      = windows_powershell_profile.acc.edition
  profile_type = windows_powershell_profile.acc.profile_type
  depends_on   = [windows_powershell_profile.acc]
}
`, edition, profileType, content)
}

// TestAccWindowsPowershellProfileDataSource_Basic — seed via the twin
// resource, then read back through the data source and verify the
// computed attributes: id is the composite "<edition>:<profile_type>",
// path/content_sha256/size_bytes match the seed pairwise, and the digest
// is the exact expected SHA-256 of the seeded content.
func TestAccWindowsPowershellProfileDataSource_Basic(t *testing.T) {
	testAccPowershellProfileDSPreCheck(t)
	edition := psProfileAccEdition()
	requirePowershellProfileEdition(t, edition)

	cfg := psProfileDSAccConfig(edition, psProfileAccTypeAllHosts, psProfileAccContentV1)
	wantSize := fmt.Sprint(len(psProfileAccBOMBytes(psProfileAccContentV1)))

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_powershell_profile.lookup", "id", edition+":"+psProfileAccTypeAllHosts),
					resource.TestCheckResourceAttr("data.windows_powershell_profile.lookup", "edition", edition),
					resource.TestCheckResourceAttr("data.windows_powershell_profile.lookup", "profile_type", psProfileAccTypeAllHosts),
					resource.TestCheckResourceAttrPair(
						"data.windows_powershell_profile.lookup", "path",
						"windows_powershell_profile.acc", "path"),
					resource.TestCheckResourceAttrPair(
						"data.windows_powershell_profile.lookup", "content_sha256",
						"windows_powershell_profile.acc", "content_sha256"),
					resource.TestCheckResourceAttr(
						"data.windows_powershell_profile.lookup", "content_sha256",
						psProfileAccExpectedSHA(psProfileAccContentV1)),
					resource.TestCheckResourceAttrPair(
						"data.windows_powershell_profile.lookup", "size_bytes",
						"windows_powershell_profile.acc", "size_bytes"),
					resource.TestCheckResourceAttr(
						"data.windows_powershell_profile.lookup", "size_bytes", wantSize),
					resource.TestCheckResourceAttrSet("data.windows_powershell_profile.lookup", "last_write_time"),
				),
			},
			{
				// Data source reads are always re-evaluated; a second
				// plan against the same config must be empty.
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsPowershellProfileDataSource_NotFound — looking up a
// profile that does not exist on the target host surfaces an explicit
// not_found error (never silent empty state). The current-host profile
// of the connecting account is removed out of band first so the lookup
// is absent regardless of the host's pre-existing profiles; deletion is
// idempotent (an already-absent file is success).
func TestAccWindowsPowershellProfileDataSource_NotFound(t *testing.T) {
	testAccPowershellProfileDSPreCheck(t)
	edition := psProfileAccEdition()
	requirePowershellProfileEdition(t, edition)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					c := psProfileAccClient(t)
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
					defer cancel()
					if err := c.Delete(ctx, winclient.PowershellProfileInput{
						Edition:     edition,
						ProfileType: psProfileAccTypeCurHost,
					}); err != nil {
						t.Fatalf("out-of-band delete of the current-host profile: %v", err)
					}
				},
				Config: fmt.Sprintf(`
data "windows_powershell_profile" "missing" {
  edition      = %q
  profile_type = %q
}
`, edition, psProfileAccTypeCurHost),
				ExpectError: regexp.MustCompile(`not_found`),
			},
		},
	})
}
