//go:build acceptance

// Package provider — acceptance tests for the windows_partition data source.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME + at least one credential env var
//     (see acc_test_helper.go)
//   - WINDOWS_ACC_STORAGE=1 (extra gate shared with windows_disk and the
//     windows_partition resource: the _basic test carves a real partition on
//     a throwaway VHDX, so it stays off unless explicitly enabled)
//   - A Windows *Server* target with diskpart available and Local
//     Administrator rights for the SSH user.
//
// SAFETY: the _basic test creates its own throwaway dynamically-expanding
// 64 MiB VHDX via testAccDiskCreateVHDX (fixture setup/teardown shared with
// the resource tests), initializes it to GPT out of band, and carves a
// partition through the windows_partition resource. Everything the test
// writes lands inside that fixture and disappears with the t.Cleanup
// detach/delete when the test finishes. The _notFound test touches no
// storage: it looks up a bogus key and pins the not-found diagnostic.
package provider

import (
	"os"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// testAccPartitionDataSourcePreCheck guards every windows_partition data
// source acceptance test.
func testAccPartitionDataSourcePreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
	if os.Getenv("WINDOWS_ACC_STORAGE") != "1" {
		t.Skip("WINDOWS_ACC_STORAGE != 1; skipping storage acceptance test " +
			"(requires attaching a throwaway VHDX on the target host)")
	}
}

// ---------------------------------------------------------------------------
// DS-AT-1 — Basic GPT lookup through the managed resource
// ---------------------------------------------------------------------------

// TestAccWindowsPartitionDataSource_Basic carves a 16 MiB basic_data GPT
// partition via the windows_partition resource, then reads it back through
// the data source keyed by (disk_unique_id, guid) and checks the projected
// computed attributes.
func TestAccWindowsPartitionDataSource_Basic(t *testing.T) {
	testAccPartitionDataSourcePreCheck(t)
	fix := testAccDiskCreateVHDX(t)
	testAccPartitionInitDisk(t, fix.UniqueID, "GPT")
	letters := testAccPartitionFreeLetters(t, 1)

	const size16 = int64(16777216)

	cfg := testAccPartitionFixtureConfig(fix.UniqueID, size16, letters[0], "  gpt_type = \"basic_data\"\n") + `
data "windows_partition" "read" {
  disk_unique_id = windows_partition.acc.disk_unique_id
  guid           = windows_partition.acc.guid
}
`

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_partition.read", "disk_unique_id", fix.UniqueID),
					resource.TestCheckResourceAttr("data.windows_partition.read", "drive_letter", letters[0]),
					resource.TestCheckResourceAttrSet("data.windows_partition.read", "id"),
					resource.TestCheckResourceAttrSet("data.windows_partition.read", "guid"),
					resource.TestCheckResourceAttrSet("data.windows_partition.read", "size_bytes"),
					resource.TestCheckResourceAttr("data.windows_partition.read", "operational_status", "Online"),
					resource.TestMatchResourceAttr("data.windows_partition.read", "id",
						regexp.MustCompile(`^[A-Za-z0-9_\\:-]+\|[0-9A-Fa-f-]{36}$`)),
				),
			},
		},
	})
}

// ---------------------------------------------------------------------------
// DS-AT-2 — Missing partition returns a Terraform error
// ---------------------------------------------------------------------------

// TestAccWindowsPartitionDataSource_NotFound verifies that looking up a
// non-existent partition GUID produces a Terraform error (not a silent
// empty result). No fixture disk is needed: an unknown disk UniqueId can
// never host the key, so the lookup misses either way.
func TestAccWindowsPartitionDataSource_NotFound(t *testing.T) {
	testAccPartitionDataSourcePreCheck(t)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
data "windows_partition" "missing" {
  disk_unique_id = "TF-ACC-NO-SUCH-DISK-0000"
  guid           = "11111111-2222-3333-4444-555555555555"
}
`,
				ExpectError: regexp.MustCompile(`not[_ ]found`),
			},
		},
	})
}
