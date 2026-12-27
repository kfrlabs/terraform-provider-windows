//go:build acceptance

// Package provider — acceptance tests for windows_pagefile.
//
// Requires:
//   - TF_ACC=1 (and the acceptance build tag)
//   - WINDOWS_HOST / WINDOWS_USERNAME plus a credential (see acc_test_helper.go)
//   - A Windows target where the pending pagefile configuration can be
//     written (local administrator with SeCreatePagefilePrivilege).
//
// Safety: mutating tests set restore_on_destroy = true, so destroy
// re-applies the pre-existing pending configuration captured at Create and
// the shared target host is never left without its original pagefile
// setup. The provider never reboots the host; a pending reboot only
// surfaces as reboot_required plus a warning diagnostic. Tests that need
// a mutable target probe first and Skip with a visible reason instead of
// failing on immutable targets (e.g. targets where the CIM flag write or
// the registry write does not take effect).
//
// Volumes are declared on C: (the boot/system volume every target has).
// The no_pagefile assertion uses D:, which needs no volume to exist:
// no_pagefile entries assert absence only and are not pre-flighted, while
// the sized C: entry guarantees the host always keeps a boot-volume
// pagefile and is never left pagefile-less by a test.
package provider

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func testAccPagefilePreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// newAccPagefileClient builds a direct winclient for out-of-band reads and
// the mutability probe. ResolveFromEnv is intentional here: the public-key
// CI leg clears WINDOWS_PASSWORD and provides WINDOWS_PRIVATE_KEY_PATH
// instead.
func newAccPagefileClient() (*winclient.PagefileClientImpl, error) {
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
	return winclient.NewPagefileClient(c), nil
}

func accPagefileClient(t *testing.T) *winclient.PagefileClientImpl {
	t.Helper()
	c, err := newAccPagefileClient()
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	return c
}

// accPagefileInputFromState rebuilds the Set input that re-applies an
// observed pending configuration verbatim (the restore path).
func accPagefileInputFromState(st *winclient.PagefileState) winclient.PagefileInput {
	in := winclient.PagefileInput{AutomaticManaged: st.AutomaticManaged}
	if st.AutomaticManaged {
		return in
	}
	for _, v := range st.Volumes {
		in.Volumes = append(in.Volumes, winclient.PagefileVolumeInput{
			DriveLetter:   v.DriveLetter,
			InitialSizeMB: v.InitialSizeMB,
			MaximumSizeMB: v.MaximumSizeMB,
			NoPagefile:    v.NoPagefile,
		})
	}
	return in
}

// accPagefilePendingEqual compares the pending-relevant projection of two
// states (flag plus sized entries, canonically sorted by the client).
func accPagefilePendingEqual(a, b *winclient.PagefileState) bool {
	if a.AutomaticManaged != b.AutomaticManaged {
		return false
	}
	if a.AutomaticManaged {
		return true
	}
	if len(a.Volumes) != len(b.Volumes) {
		return false
	}
	sized := func(vols []winclient.PagefileVolume) []winclient.PagefileVolume {
		out := make([]winclient.PagefileVolume, 0, len(vols))
		for _, v := range vols {
			if !v.NoPagefile {
				out = append(out, v)
			}
		}
		return out
	}
	return reflect.DeepEqual(sized(a.Volumes), sized(b.Volumes))
}

// accPagefileEnsureMutable probes whether the pending configuration can
// be changed on the target: it applies a probe C: sizing that differs
// from the live one, verifies the re-read, and restores the original
// pending configuration. On targets where the write does not take effect
// it skips with a visible reason instead of failing. Returns the
// pre-existing (restored) state.
func accPagefileEnsureMutable(t *testing.T) *winclient.PagefileState {
	t.Helper()
	c := accPagefileClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	orig, err := c.Read(ctx)
	if err != nil {
		t.Skipf("cannot read live pagefile configuration; skipping: %v", err)
	}
	if !orig.AutomaticManaged && len(orig.Volumes) == 0 {
		t.Skip("live pending configuration is custom with no volumes; cannot probe-restore it verbatim; skipping")
	}
	probe := winclient.PagefileInput{
		Volumes: []winclient.PagefileVolumeInput{{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048}},
	}
	if accPagefilePendingEqual(&winclient.PagefileState{Volumes: []winclient.PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048}}}, orig) {
		probe.Volumes[0].InitialSizeMB = 2048
		probe.Volumes[0].MaximumSizeMB = 4096
	}
	applied, err := c.Set(ctx, probe)
	if err != nil {
		t.Skipf("host pagefile configuration immutable or writability lacking; skipping: %v", err)
	}
	wantState := &winclient.PagefileState{Volumes: []winclient.PagefileVolume{{DriveLetter: "C:", InitialSizeMB: probe.Volumes[0].InitialSizeMB, MaximumSizeMB: probe.Volumes[0].MaximumSizeMB}}}
	if !accPagefilePendingEqual(applied, wantState) {
		_, _ = c.Set(ctx, accPagefileInputFromState(orig))
		t.Skipf("host pagefile configuration immutable: probe did not take effect (observed auto=%v volumes=%v); skipping",
			applied.AutomaticManaged, applied.Volumes)
	}
	if _, err := c.Set(ctx, accPagefileInputFromState(orig)); err != nil {
		t.Logf("warning: could not restore original pagefile configuration: %v", err)
	}
	return orig
}

// pagefileAccCustomConfig renders a custom-mode windows_pagefile on C:
// with restore_on_destroy so the suite leaves the pre-existing pending
// configuration behind.
func pagefileAccCustomConfig(initial, maximum int64) string {
	return fmt.Sprintf(`
resource "windows_pagefile" "acc" {
  automatic_managed = false
  volumes = [
    {
      drive_letter    = "C:"
      initial_size_mb = %d
      maximum_size_mb = %d
    },
  ]
  restore_on_destroy = true
}
`, initial, maximum)
}

func pagefileAccAutomaticConfig() string {
	return `
resource "windows_pagefile" "acc" {
  automatic_managed  = true
  restore_on_destroy = true
}
`
}

// TestAccWindowsPagefile_Basic — custom C: pagefile: create+read,
// idempotent replan (pending-based drift), and import adoption.
func TestAccWindowsPagefile_Basic(t *testing.T) {
	testAccPagefilePreCheck(t)
	accPagefileEnsureMutable(t)

	cfg := pagefileAccCustomConfig(1024, 2048)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_pagefile.acc", "automatic_managed", "false"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.#", "1"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.0.drive_letter", "C:"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.0.initial_size_mb", "1024"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.0.maximum_size_mb", "2048"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.0.no_pagefile", "false"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "total_initial_size_mb", "1024"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "total_maximum_size_mb", "2048"),
					resource.TestCheckResourceAttrSet("windows_pagefile.acc", "id"),
					resource.TestCheckResourceAttrSet("windows_pagefile.acc", "reboot_required"),
					resource.TestCheckResourceAttrSet("windows_pagefile.acc", "active_volumes.#"),
				),
			},
			{
				// Idempotency: replanning the same config yields no
				// diff even though the pending change has not been
				// activated by a reboot yet (drift compares pending).
				Config:   cfg,
				PlanOnly: true,
			},
			{
				// Import round-trip: the live pending configuration is
				// adopted under any non-empty ID. Volatile/active and
				// restore fields are excluded from verification:
				// active usage moves constantly, reboot_required is a
				// computed projection, and restore_on_destroy is
				// config-only (reset to false on import).
				ResourceName:      "windows_pagefile.acc",
				ImportState:       true,
				ImportStateId:     "current",
				ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{
					"restore_on_destroy",
					"restore_snapshot_captured",
					"active_volumes",
					"reboot_required",
					"timeouts",
				},
			},
		},
	})
}

// TestAccWindowsPagefile_UpdateInPlace — resizing converges in place: the
// singleton id (MachineGuid) is unchanged across the update.
func TestAccWindowsPagefile_UpdateInPlace(t *testing.T) {
	testAccPagefilePreCheck(t)
	accPagefileEnsureMutable(t)

	var firstID string
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: pagefileAccCustomConfig(1024, 2048),
				Check: resource.ComposeTestCheckFunc(
					func(s *terraform.State) error {
						firstID = s.RootModule().Resources["windows_pagefile.acc"].Primary.ID
						if firstID == "" {
							return fmt.Errorf("id must be set after create")
						}
						return nil
					},
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.0.initial_size_mb", "1024"),
				),
			},
			{
				// Fixed-size update (initial == maximum) in place.
				Config: pagefileAccCustomConfig(2048, 2048),
				Check: resource.ComposeTestCheckFunc(
					func(s *terraform.State) error {
						got := s.RootModule().Resources["windows_pagefile.acc"].Primary.ID
						if got != firstID {
							return fmt.Errorf("id changed across in-place update: %q -> %q (want stable MachineGuid)", firstID, got)
						}
						return nil
					},
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.0.initial_size_mb", "2048"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.0.maximum_size_mb", "2048"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "total_initial_size_mb", "2048"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "total_maximum_size_mb", "2048"),
				),
			},
		},
	})
}

// TestAccWindowsPagefile_NoPagefileSecondary — a sized C: entry plus a
// no_pagefile assertion for D:: the pending list keeps only the C: entry
// and state merges the assertion back.
func TestAccWindowsPagefile_NoPagefileSecondary(t *testing.T) {
	testAccPagefilePreCheck(t)
	accPagefileEnsureMutable(t)

	cfg := `
resource "windows_pagefile" "acc" {
  automatic_managed = false
  volumes = [
    {
      drive_letter    = "C:"
      initial_size_mb = 1024
      maximum_size_mb = 2048
    },
    {
      drive_letter = "D:"
      no_pagefile  = true
    },
  ]
  restore_on_destroy = true
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.#", "2"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.1.drive_letter", "D:"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.1.no_pagefile", "true"),
					resource.TestCheckNoResourceAttr("windows_pagefile.acc", "volumes.1.initial_size_mb"),
					resource.TestCheckNoResourceAttr("windows_pagefile.acc", "volumes.1.maximum_size_mb"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "total_initial_size_mb", "1024"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "total_maximum_size_mb", "2048"),
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsPagefile_SystemManagedZeroPair — the 0/0 pair selects the
// Windows system-managed size: state keeps 0/0 and totals stay zero.
func TestAccWindowsPagefile_SystemManagedZeroPair(t *testing.T) {
	testAccPagefilePreCheck(t)
	accPagefileEnsureMutable(t)

	cfg := `
resource "windows_pagefile" "acc" {
  automatic_managed = false
  volumes = [
    {
      drive_letter    = "C:"
      initial_size_mb = 0
      maximum_size_mb = 0
    },
  ]
  restore_on_destroy = true
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.0.drive_letter", "C:"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.0.initial_size_mb", "0"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.0.maximum_size_mb", "0"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "total_initial_size_mb", "0"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "total_maximum_size_mb", "0"),
					resource.TestCheckResourceAttrSet("windows_pagefile.acc", "reboot_required"),
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsPagefile_AutomaticManaged — switching to automatic
// management clears the custom pending projection (empty volumes, zero
// totals, flag true on re-read).
func TestAccWindowsPagefile_AutomaticManaged(t *testing.T) {
	testAccPagefilePreCheck(t)
	accPagefileEnsureMutable(t)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: pagefileAccCustomConfig(1024, 2048),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.#", "1"),
				),
			},
			{
				Config: pagefileAccAutomaticConfig(),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_pagefile.acc", "automatic_managed", "true"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "volumes.#", "0"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "total_initial_size_mb", "0"),
					resource.TestCheckResourceAttr("windows_pagefile.acc", "total_maximum_size_mb", "0"),
					resource.TestCheckResourceAttrSet("windows_pagefile.acc", "reboot_required"),
				),
			},
			{
				Config:   pagefileAccAutomaticConfig(),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsPagefile_RestoreOnDestroy — destroy re-applies the
// pre-existing pending configuration captured at creation time.
func TestAccWindowsPagefile_RestoreOnDestroy(t *testing.T) {
	testAccPagefilePreCheck(t)
	orig := accPagefileEnsureMutable(t)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			c, err := newAccPagefileClient()
			if err != nil {
				return fmt.Errorf("winclient.New: %w", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			live, err := c.Read(ctx)
			if err != nil {
				return fmt.Errorf("post-destroy read: %w", err)
			}
			if !accPagefilePendingEqual(live, orig) {
				return fmt.Errorf("restore_on_destroy did not re-apply the pre-existing pending configuration: want auto=%v volumes=%v, live auto=%v volumes=%v",
					orig.AutomaticManaged, orig.Volumes, live.AutomaticManaged, live.Volumes)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: pagefileAccCustomConfig(1024, 2048),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_pagefile.acc", "restore_on_destroy", "true"),
				),
			},
		},
	})
}

// TestAccWindowsPagefile_InvalidAutomaticWithVolumes — volumes are
// forbidden in automatic mode; rejected at plan time before any SSH call.
func TestAccWindowsPagefile_InvalidAutomaticWithVolumes(t *testing.T) {
	testAccPagefilePreCheck(t)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
resource "windows_pagefile" "acc" {
  automatic_managed = true
  volumes = [
    {
      drive_letter    = "C:"
      initial_size_mb = 1024
      maximum_size_mb = 2048
    },
  ]
}
`,
				ExpectError: regexp.MustCompile(`(?i)automatic_managed is true|Volumes forbidden`),
				PlanOnly:    true,
			},
		},
	})
}

// TestAccWindowsPagefile_InvalidCustomWithoutVolumes — custom mode
// (the default) requires at least one volume; rejected at plan time.
func TestAccWindowsPagefile_InvalidCustomWithoutVolumes(t *testing.T) {
	testAccPagefilePreCheck(t)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
resource "windows_pagefile" "acc" {
}
`,
				ExpectError: regexp.MustCompile(`(?i)Missing pagefile volumes|at least one volume`),
				PlanOnly:    true,
			},
		},
	})
}
