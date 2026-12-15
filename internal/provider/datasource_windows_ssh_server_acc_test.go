//go:build acceptance

// Package provider — acceptance tests for the windows_ssh_server data source.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME plus a credential (see acc_test_helper.go)
//   - A Windows target with OpenSSH Server (sshd) installed and reachable
//     over SSH.
//
// The data source is a singleton with no lookup keys: the host always
// returns its single host-wide sshd instance. DS-AT-1 exercises the
// happy-path lookup and checks computed attributes; DS-AT-2 covers the
// sshd-absent error, which can only trigger on a target without sshd —
// when sshd is present it skips with a reason (the path is covered by
// unit tests instead). No Update/Drift/Import/CheckDestroy: read-only.
package provider

import (
	"context"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// testAccSSHServerDSPreCheck guards all windows_ssh_server data source
// acceptance tests.
func testAccSSHServerDSPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// accSSHServerDSProbe reads the live sshd state out-of-band. It returns
// false (with a skip) when sshd is absent or unreachable, so the happy-path
// test only runs where the singleton exists.
func accSSHServerDSProbe(t *testing.T) {
	t.Helper()
	c, err := newAccSSHServerClient()
	if err != nil {
		t.Skipf("no SSH client for probe (%v); skipping", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	st, err := c.Read(ctx)
	if err != nil {
		t.Skipf("sshd unavailable on target (%v); skipping", err)
	}
	if st == nil {
		t.Skip("sshd not installed on target (found=false); skipping")
	}
}

// ---------------------------------------------------------------------------
// DS-AT-1 — singleton lookup, computed attributes populated
// ---------------------------------------------------------------------------

// TestAccWindowsSSHServerDataSource_Basic reads the singleton data source
// and verifies the stable shape: fixed id "sshd", the effective sshd_config
// directives, service state and the drift-detection config hash.
func TestAccWindowsSSHServerDataSource_Basic(t *testing.T) {
	testAccSSHServerDSPreCheck(t)
	accSSHServerDSProbe(t)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `data "windows_ssh_server" "test" {}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.windows_ssh_server.test", "id", "sshd"),
					resource.TestCheckResourceAttrSet("data.windows_ssh_server.test", "port"),
					resource.TestCheckResourceAttrSet("data.windows_ssh_server.test", "password_authentication"),
					resource.TestCheckResourceAttrSet("data.windows_ssh_server.test", "pubkey_authentication"),
					resource.TestCheckResourceAttrSet("data.windows_ssh_server.test", "service_startup"),
					resource.TestCheckResourceAttrSet("data.windows_ssh_server.test", "service_state"),
					resource.TestCheckResourceAttrSet("data.windows_ssh_server.test", "firewall_enabled"),
					resource.TestCheckResourceAttrSet("data.windows_ssh_server.test", "config_hash"),
				),
			},
		},
	})
}

// ---------------------------------------------------------------------------
// DS-AT-2 — sshd absent surfaces a not_found error
// ---------------------------------------------------------------------------

// TestAccWindowsSSHServerDataSource_NotFound verifies that a target without
// OpenSSH Server produces a Terraform not_found error instead of an empty
// result. The acceptance target always has sshd installed, so when the
// probe finds sshd the test skips (the error path is covered by
// TestSSHServerDS_Read_NilStateNotFound / TestSSHServerDS_Read_NotFoundError
// unit tests); it only runs the ExpectError plan on sshd-less targets.
func TestAccWindowsSSHServerDataSource_NotFound(t *testing.T) {
	testAccSSHServerDSPreCheck(t)
	c, err := newAccSSHServerClient()
	if err != nil {
		t.Skipf("no SSH client for probe (%v); skipping", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if st, err := c.Read(ctx); err == nil && st != nil {
		t.Skip("sshd installed on target; not_found path covered by unit tests")
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      `data "windows_ssh_server" "missing" {}`,
				ExpectError: regexp.MustCompile(`not found`),
			},
		},
	})
}
