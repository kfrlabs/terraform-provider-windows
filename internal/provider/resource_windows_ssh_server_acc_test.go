//go:build acceptance

// Package provider — acceptance tests for windows_ssh_server.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME plus a credential (see acc_test_helper.go)
//   - A Windows target with OpenSSH Server (sshd) installed and reachable
//     over SSH, with Local Administrator rights.
//
// SAFETY: the resource never changes the sshd listening port in this suite
// (changing it drops the provider's own SSH session mid-run), and it never
// disables the in-use auth method. The update/drift scenarios toggle
// strict_modes only, which has no connection impact. Delete restores the
// Port 22 + pubkey defaults and removes the managed firewall rule, so the
// delete test captures the pre-existing directives first and writes them
// back in CheckDestroy to leave the host as found.
package provider

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func testAccSSHServerPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// newAccSSHServerClient builds a direct winclient for out-of-band reads and
// the mutability probe. ResolveFromEnv is intentional here: the public-key
// CI leg clears WINDOWS_PASSWORD and provides WINDOWS_PRIVATE_KEY_PATH
// instead.
func newAccSSHServerClient() (*winclient.SSHServerClientImpl, error) {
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
	return winclient.NewSSHServerClient(c), nil
}

// accSSHServerEnsureMutable probes whether sshd is present and manageable on
// the target: it reads the live state and writes it back verbatim. On
// targets without sshd it skips with a visible reason instead of failing.
func accSSHServerEnsureMutable(t *testing.T) *winclient.SSHServerState {
	t.Helper()
	c, err := newAccSSHServerClient()
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	orig, err := c.Read(ctx)
	if err != nil {
		t.Skipf("sshd unavailable on target (%v); skipping", err)
	}
	if orig == nil {
		t.Skip("sshd not installed on target (found=false); skipping")
	}
	probe := winclient.SSHServerInput{
		Port:                   &orig.Port,
		PasswordAuthentication: &orig.PasswordAuthentication,
		PubkeyAuthentication:   &orig.PubkeyAuthentication,
		PermitEmptyPasswords:   &orig.PermitEmptyPasswords,
		StrictModes:            &orig.StrictModes,
	}
	if _, err := c.Update(ctx, probe); err != nil {
		t.Skipf("sshd not mutable on target (%v); skipping", err)
	}
	return orig
}

// sshServerAccConfig renders a windows_ssh_server resource pinning only
// connection-safe directives. The port and auth methods are deliberately
// left unmanaged so the suite can never lock itself out.
func sshServerAccConfig(strictModes bool) string {
	return fmt.Sprintf(`
resource "windows_ssh_server" "acc" {
  password_authentication = true
  pubkey_authentication   = true
  strict_modes            = %t
  service_state           = "running"
}
`, strictModes)
}

// TestAccWindowsSSHServer_Basic — create + read: apply connection-safe
// directives, verify the singleton id and computed attributes, then prove
// idempotency with an empty plan.
func TestAccWindowsSSHServer_Basic(t *testing.T) {
	testAccSSHServerPreCheck(t)
	accSSHServerEnsureMutable(t)

	cfg := sshServerAccConfig(true)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "id", "sshd"),
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "password_authentication", "true"),
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "pubkey_authentication", "true"),
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "strict_modes", "true"),
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "service_state", "running"),
					resource.TestCheckResourceAttrSet("windows_ssh_server.acc", "port"),
					resource.TestCheckResourceAttrSet("windows_ssh_server.acc", "service_startup"),
					resource.TestCheckResourceAttrSet("windows_ssh_server.acc", "config_hash"),
					resource.TestCheckResourceAttrSet("windows_ssh_server.acc", "host_key_fingerprints.#"),
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsSSHServer_UpdateInPlace — toggling strict_modes converges
// without replacing the singleton (id stays "sshd") and the config_hash
// tracks the effective directives.
func TestAccWindowsSSHServer_UpdateInPlace(t *testing.T) {
	testAccSSHServerPreCheck(t)
	accSSHServerEnsureMutable(t)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: sshServerAccConfig(true),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "id", "sshd"),
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "strict_modes", "true"),
					resource.TestCheckResourceAttrSet("windows_ssh_server.acc", "config_hash"),
				),
			},
			{
				Config: sshServerAccConfig(false),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "id", "sshd"),
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "strict_modes", "false"),
					resource.TestCheckResourceAttrSet("windows_ssh_server.acc", "config_hash"),
				),
			},
		},
	})
}

// TestAccWindowsSSHServer_Drift — an out-of-band strict_modes flip is
// detected at the next plan (non-empty plan). The flip runs in PreConfig
// after the managed apply, so the second step compares live (drifted) state
// against the pinned config.
func TestAccWindowsSSHServer_Drift(t *testing.T) {
	testAccSSHServerPreCheck(t)
	accSSHServerEnsureMutable(t)

	cfg := sshServerAccConfig(true)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "strict_modes", "true"),
				),
			},
			{
				Config: cfg,
				PreConfig: func() {
					c, err := newAccSSHServerClient()
					if err != nil {
						t.Fatalf("winclient.New: %v", err)
					}
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
					defer cancel()
					drift := false
					if _, err := c.Update(ctx, winclient.SSHServerInput{StrictModes: &drift}); err != nil {
						t.Fatalf("out-of-band drift update: %v", err)
					}
				},
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

// TestAccWindowsSSHServer_Import — import round-trip of the live sshd
// configuration. The only valid import ID is the singleton id "sshd".
func TestAccWindowsSSHServer_Import(t *testing.T) {
	testAccSSHServerPreCheck(t)
	accSSHServerEnsureMutable(t)

	cfg := sshServerAccConfig(true)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "id", "sshd"),
				),
			},
			{
				ResourceName:      "windows_ssh_server.acc",
				ImportState:       true,
				ImportStateId:     "sshd",
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccWindowsSSHServer_DeleteLeavesSshdRunning — destroy never uninstalls
// OpenSSH: the managed firewall rule is removed and Port 22 + pubkey
// defaults are restored, but sshd stays installed and running. CheckDestroy
// proves sshd is still present, then writes the captured pre-existing
// directives back so the suite leaves the host as found.
func TestAccWindowsSSHServer_DeleteLeavesSshdRunning(t *testing.T) {
	testAccSSHServerPreCheck(t)
	orig := accSSHServerEnsureMutable(t)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			c, err := newAccSSHServerClient()
			if err != nil {
				return fmt.Errorf("winclient.New: %w", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			live, err := c.Read(ctx)
			if err != nil {
				return fmt.Errorf("post-destroy read: %w", err)
			}
			if live == nil {
				return fmt.Errorf("destroy removed sshd itself; Delete must never uninstall OpenSSH")
			}
			if live.ServiceState != "running" {
				return fmt.Errorf("post-destroy sshd service state = %q, want running", live.ServiceState)
			}
			// Leave the host as found: re-apply the pre-existing
			// directives (Delete restores Port 22 + pubkey defaults).
			if _, err := c.Update(ctx, winclient.SSHServerInput{
				Port:                   &orig.Port,
				PasswordAuthentication: &orig.PasswordAuthentication,
				PubkeyAuthentication:   &orig.PubkeyAuthentication,
				PermitEmptyPasswords:   &orig.PermitEmptyPasswords,
				StrictModes:            &orig.StrictModes,
			}); err != nil {
				return fmt.Errorf("post-destroy restore: %w", err)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: sshServerAccConfig(false),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "strict_modes", "false"),
				),
			},
		},
	})
}
