//go:build acceptance

// Package provider — acceptance tests for the windows_pagefile data source.
//
// Requires TF_ACC=1 (and the acceptance build tag) plus WINDOWS_HOST /
// WINDOWS_USERNAME and a credential (see acc_test_helper.go). Guards reuse
// testAccPagefilePreCheck from the twin resource acceptance suite.
//
// The data source is a singleton: the host always has exactly one pagefile
// configuration, so there is no not-found outcome and therefore no
// _notFound scenario (spec edge case). Host/identity failures (unreachable
// host, unreadable MachineGuid) surface as plain errors and are covered by
// the unit tests. There is likewise no Update/Drift/Import and no
// CheckDestroy for a data source.
//
// Mutating scenarios reuse the resource suite's mutability probe
// (accPagefileEnsureMutable) and restore_on_destroy configs, and compare
// the data source projection against the resource applied in the same
// configuration. reboot_required is only checked for presence, not paired
// against the resource: the resource's post-apply value can be raised by
// the transient "changed by this apply" semantics of Set, while the data
// source always reports the live pending-vs-active comparison, and active
// usage moves constantly — pairing the two would be flaky by construction.
package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// TestAccWindowsPagefileDataSource_Basic — singleton read returns the full
// computed attribute set on any reachable host (read-only, no probe needed).
func TestAccWindowsPagefileDataSource_Basic(t *testing.T) {
	testAccPagefilePreCheck(t)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
data "windows_pagefile" "current" {}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrSet("data.windows_pagefile.current", "id"),
					resource.TestCheckResourceAttrSet("data.windows_pagefile.current", "automatic_managed"),
					resource.TestCheckResourceAttrSet("data.windows_pagefile.current", "total_initial_size_mb"),
					resource.TestCheckResourceAttrSet("data.windows_pagefile.current", "total_maximum_size_mb"),
					resource.TestCheckResourceAttrSet("data.windows_pagefile.current", "reboot_required"),
					resource.TestCheckResourceAttrSet("data.windows_pagefile.current", "active_volumes.#"),
				),
			},
		},
	})
}

// TestAccWindowsPagefileDataSource_MatchesCustomResource — after applying a
// custom windows_pagefile, the data source returns the identical pending
// volumes, totals, mode and id.
func TestAccWindowsPagefileDataSource_MatchesCustomResource(t *testing.T) {
	testAccPagefilePreCheck(t)
	accPagefileEnsureMutable(t)

	cfg := pagefileAccCustomConfig(1024, 2048) + `
data "windows_pagefile" "current" {
  depends_on = [windows_pagefile.acc]
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_pagefile.current", "automatic_managed", "false"),
					resource.TestCheckResourceAttr("data.windows_pagefile.current", "volumes.#", "1"),
					resource.TestCheckResourceAttr("data.windows_pagefile.current", "volumes.0.drive_letter", "C:"),
					resource.TestCheckResourceAttr("data.windows_pagefile.current", "volumes.0.initial_size_mb", "1024"),
					resource.TestCheckResourceAttr("data.windows_pagefile.current", "volumes.0.maximum_size_mb", "2048"),
					resource.TestCheckResourceAttr("data.windows_pagefile.current", "volumes.0.no_pagefile", "false"),
					resource.TestCheckResourceAttr("data.windows_pagefile.current", "total_initial_size_mb", "1024"),
					resource.TestCheckResourceAttr("data.windows_pagefile.current", "total_maximum_size_mb", "2048"),
					resource.TestCheckResourceAttrSet("data.windows_pagefile.current", "reboot_required"),
					resource.TestCheckResourceAttrPair(
						"data.windows_pagefile.current", "id",
						"windows_pagefile.acc", "id"),
					resource.TestCheckResourceAttrPair(
						"data.windows_pagefile.current", "total_initial_size_mb",
						"windows_pagefile.acc", "total_initial_size_mb"),
					resource.TestCheckResourceAttrPair(
						"data.windows_pagefile.current", "total_maximum_size_mb",
						"windows_pagefile.acc", "total_maximum_size_mb"),
				),
			},
		},
	})
}

// TestAccWindowsPagefileDataSource_AutomaticProjection — in automatic mode
// the data source projects volumes=[] and totals=0, matching the resource.
func TestAccWindowsPagefileDataSource_AutomaticProjection(t *testing.T) {
	testAccPagefilePreCheck(t)
	accPagefileEnsureMutable(t)

	cfg := pagefileAccAutomaticConfig() + `
data "windows_pagefile" "current" {
  depends_on = [windows_pagefile.acc]
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_pagefile.current", "automatic_managed", "true"),
					resource.TestCheckResourceAttr("data.windows_pagefile.current", "volumes.#", "0"),
					resource.TestCheckResourceAttr("data.windows_pagefile.current", "total_initial_size_mb", "0"),
					resource.TestCheckResourceAttr("data.windows_pagefile.current", "total_maximum_size_mb", "0"),
					resource.TestCheckResourceAttrSet("data.windows_pagefile.current", "reboot_required"),
					resource.TestCheckResourceAttrPair(
						"data.windows_pagefile.current", "id",
						"windows_pagefile.acc", "id"),
					resource.TestCheckResourceAttrPair(
						"data.windows_pagefile.current", "automatic_managed",
						"windows_pagefile.acc", "automatic_managed"),
				),
			},
		},
	})
}
