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
	"strings"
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

// ---------------------------------------------------------------------------
// Issue #654 — legacy firewall migration acceptance legs
// ---------------------------------------------------------------------------

// accSSHServerDisplayName is the shared legacy/managed DisplayName.
const accSSHServerDisplayName = "Terraform windows_ssh_server sshd"

// accSSHServerUniqueRuleName is the #558 deterministic managed rule name.
const accSSHServerUniqueRuleName = "Terraform.windows_ssh_server.sshd"

// accSSHServerRunPS builds a raw winclient from the environment and runs
// a PowerShell script, returning trimmed stdout. Used to seed/inspect
// firewall rules out-of-band (the ssh_server client surface cannot).
// Stderr handling (CI-verified, PR #675): the persistent-session client
// returns a CLIXML progress blob ("#< CLIXML" … "#_CLIXML") on EVERY
// call — benign serialization noise from the session/firewall cmdlets,
// present even on success, so a bare non-empty-stderr check fails all
// legs vacuously. Genuine failures instead surface as (a) non-CLIXML
// stderr text, or (b) ErrorRecord entries inside the CLIXML (serialized
// pipeline binding/terminating errors — e.g. piping a rule object into
// Set-NetFirewall*Filter, lab-verified iteration 2 — which still exit
// 0). Fail loudly on either, with the full stderr in the message. The
// sole non-CLIXML line stripped before that check is the one-shot
// EOF-confirmation sentinel ("tfwinclient-eof-confirmed", #615): on
// 5.1-only hosts RunPowerShell pins the one-shot transport, whose
// bootstrap emits that exact line on every successful call; any other
// stderr remainder stays loud.
// Read-back assertions after seeds are kept regardless (defense in depth).
func accSSHServerRunPS(t *testing.T, script string) string {
	t.Helper()
	cfg := winclient.Config{Timeout: 60 * time.Second}
	if err := winclient.ResolveFromEnv(&cfg, nil); err != nil {
		t.Fatalf("winclient.ResolveFromEnv: %v", err)
	}
	if cfg.KnownHostsPath == "" && cfg.HostKey == "" {
		cfg.InsecureIgnoreHostKey = winclient.BoolPtr(true)
	}
	c, err := winclient.New(cfg)
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, stderr, err := c.RunPowerShell(ctx, script)
	if err != nil {
		t.Fatalf("RunPowerShell(%q): %v", script, err)
	}
	// Strip every CLIXML span (#< CLIXML … #_CLIXML inclusive) and the
	// one-shot EOF-confirmation sentinel line; fail on a non-empty
	// remainder or an ErrorRecord inside any span.
	hasErrorRecord := false
	remainder := stderr
	for {
		start := strings.Index(remainder, "#< CLIXML")
		if start < 0 {
			break
		}
		if endRel := strings.Index(remainder[start:], "#_CLIXML"); endRel >= 0 {
			end := start + endRel + len("#_CLIXML")
			if strings.Contains(remainder[start:end], "ErrorRecord") {
				hasErrorRecord = true
			}
			remainder = remainder[:start] + remainder[end:]
		} else {
			// Unterminated span: the rest is CLIXML content.
			if strings.Contains(remainder[start:], "ErrorRecord") {
				hasErrorRecord = true
			}
			remainder = remainder[:start]
			break
		}
	}
	// Strip the exact one-shot EOF-confirmation sentinel line (#615):
	// on 5.1-only hosts RunPowerShell pins one-shot, so every successful
	// bootstrap leaves this line on stderr. Remove just that line (the
	// token plus its terminator when present); any other remainder —
	// the token embedded in a longer warning included — stays loud
	// for the emptiness check below.
	for {
		start := strings.Index(remainder, "tfwinclient-eof-confirmed")
		if start < 0 {
			break
		}
		end := start + len("tfwinclient-eof-confirmed")
		switch {
		case strings.HasPrefix(remainder[end:], "\r\n"):
			end += len("\r\n")
		case strings.HasPrefix(remainder[end:], "\n"), strings.HasPrefix(remainder[end:], "\r"):
			end++
		}
		remainder = remainder[:start] + remainder[end:]
	}
	if hasErrorRecord || strings.TrimSpace(remainder) != "" {
		t.Fatalf("RunPowerShell(%q) wrote to stderr: %s", script, strings.TrimSpace(stderr))
	}
	return strings.TrimSpace(out)
}

// accSSHServerRuleNames returns the Names of every rule carrying the
// managed DisplayName.
func accSSHServerRuleNames(t *testing.T) []string {
	t.Helper()
	out := accSSHServerRunPS(t, fmt.Sprintf(
		"@((Get-NetFirewallRule -DisplayName '%s' -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name })) -join \"`n\"",
		accSSHServerDisplayName))
	if out == "" {
		return nil
	}
	return strings.Split(out, "\n")
}

func accSSHServerRuleNamesContain(t *testing.T, names []string, want string) bool {
	t.Helper()
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

// accSSHServerSeedRule creates a same-DisplayName rule out-of-band and
// returns its (host-generated GUID) Name by diffing against before.
func accSSHServerSeedRule(t *testing.T, createScript string, before []string) string {
	t.Helper()
	accSSHServerRunPS(t, createScript)
	for _, n := range accSSHServerRuleNames(t) {
		found := false
		for _, b := range before {
			if n == b {
				found = true
				break
			}
		}
		if !found {
			return n
		}
	}
	t.Fatalf("seeded rule not found after %q", createScript)
	return ""
}

// accSSHServerCleanupDisplayNameRules removes every rule carrying the
// managed DisplayName (unique rule included). It is IDEMPOTENT and safe
// on an empty host: Get with SilentlyContinue yields nothing when no
// rule matches, so a second call (CheckDestroy on the success path,
// then t.Cleanup, or vice versa) is a no-op. Legs register it via
// t.Cleanup as well as CheckDestroy so seeded host rules are removed
// even when an assertion fails mid-test.
func accSSHServerCleanupDisplayNameRules(t *testing.T) {
	t.Helper()
	accSSHServerRunPS(t, fmt.Sprintf(
		"Get-NetFirewallRule -DisplayName '%s' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop",
		accSSHServerDisplayName))
}

// sshServerAccConfigFW renders the connection-safe config plus an
// explicit firewall_enabled so the #654 firewall block runs.
func sshServerAccConfigFW(firewallEnabled bool) string {
	return fmt.Sprintf(`
resource "windows_ssh_server" "acc" {
  password_authentication = true
  pubkey_authentication   = true
  strict_modes            = true
  service_state           = "running"
  firewall_enabled        = %t
}
`, firewallEnabled)
}

// TestAccWindowsSSHServer_LegacyMigrationForeignRuleSurvives — issue
// #654 leg (a): a foreign scoped same-DisplayName rule (RemoteAddress
// 192.0.2.0/24, Profile Private) deviates from the tightened legacy
// fingerprint. Its survival on the step-1 firewall_enabled=true apply
// (marker still absent — the sweep really runs there) proves the
// fingerprint exclusion. The later false apply and destroy survivals
// are marker-GATED survivals only (the step-1 apply consumed the
// marker, so no sweep runs there at all); they prove gate-off and
// by-Name unique-rule removal, not fingerprint exclusion. The unique
// managed rule is created/removed by -Name as usual throughout.
func TestAccWindowsSSHServer_LegacyMigrationForeignRuleSurvives(t *testing.T) {
	testAccSSHServerPreCheck(t)
	orig := accSSHServerEnsureMutable(t)
	t.Cleanup(func() { accSSHServerCleanupDisplayNameRules(t) })

	var seededName string
	checkSeeded := func(wantPresent bool) resource.TestCheckFunc {
		return func(*terraform.State) error {
			present := accSSHServerRuleNamesContain(t, accSSHServerRuleNames(t), seededName)
			if present != wantPresent {
				return fmt.Errorf("foreign seeded rule %q present=%v, want %v", seededName, present, wantPresent)
			}
			return nil
		}
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			if err := checkSeeded(true)(nil); err != nil {
				return err
			}
			accSSHServerCleanupDisplayNameRules(t)
			return nil
		},
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					before := accSSHServerRuleNames(t)
					seededName = accSSHServerSeedRule(t, fmt.Sprintf(
						"New-NetFirewallRule -DisplayName '%s' -Direction Inbound -Protocol TCP -LocalPort %d -RemoteAddress 192.0.2.0/24 -Profile Private -Action Allow -ErrorAction Stop | Out-Null",
						accSSHServerDisplayName, orig.Port), before)
				},
				Config: sshServerAccConfigFW(true),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "firewall_enabled", "true"),
					checkSeeded(true),
					func(*terraform.State) error {
						if !accSSHServerRuleNamesContain(t, accSSHServerRuleNames(t), accSSHServerUniqueRuleName) {
							return fmt.Errorf("unique managed rule %q not created alongside the foreign rule", accSSHServerUniqueRuleName)
						}
						return nil
					},
				),
			},
			{
				Config: sshServerAccConfigFW(false),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "firewall_enabled", "false"),
					checkSeeded(true),
					func(*terraform.State) error {
						if accSSHServerRuleNamesContain(t, accSSHServerRuleNames(t), accSSHServerUniqueRuleName) {
							return fmt.Errorf("unique managed rule %q still present after firewall_enabled=false", accSSHServerUniqueRuleName)
						}
						return nil
					},
				),
			},
		},
	})
}

// TestAccWindowsSSHServer_LegacyMigrationSweepsOnce — issue #654 leg
// (b): a true pre-#581 legacy GUID duplicate (created exactly as the
// pre-#581 code did — New-NetFirewallRule without -Name) is swept by
// the first firewall apply; an identical rule reseeded afterwards
// survives later REAL Updates because the one-time marker is consumed.
// The firewall_enabled toggles in steps 2–3 are load-bearing: replaying
// the identical config would be a refresh-only no-op plan (Update never
// runs), which would prove nothing about the marker gate.
func TestAccWindowsSSHServer_LegacyMigrationSweepsOnce(t *testing.T) {
	testAccSSHServerPreCheck(t)
	orig := accSSHServerEnsureMutable(t)
	t.Cleanup(func() { accSSHServerCleanupDisplayNameRules(t) })

	seedLegacy := func() string {
		before := accSSHServerRuleNames(t)
		return accSSHServerSeedRule(t, fmt.Sprintf(
			"New-NetFirewallRule -DisplayName '%s' -Direction Inbound -Protocol TCP -LocalPort %d -Action Allow -ErrorAction Stop | Out-Null",
			accSSHServerDisplayName, orig.Port), before)
	}
	// present/absent take *string and dereference at CHECK time: the
	// Steps slice is built BEFORE any PreConfig runs, so a by-value
	// name parameter would capture "" eagerly (CI attempt-2). By-
	// reference capture is load-bearing here.
	present := func(name *string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			if !accSSHServerRuleNamesContain(t, accSSHServerRuleNames(t), *name) {
				return fmt.Errorf("expected legacy rule %q to survive, names=%v", *name, accSSHServerRuleNames(t))
			}
			return nil
		}
	}
	absent := func(name *string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			if accSSHServerRuleNamesContain(t, accSSHServerRuleNames(t), *name) {
				return fmt.Errorf("expected legacy rule %q to be swept, names=%v", *name, accSSHServerRuleNames(t))
			}
			return nil
		}
	}
	uniquePresent := func() resource.TestCheckFunc {
		return func(*terraform.State) error {
			if !accSSHServerRuleNamesContain(t, accSSHServerRuleNames(t), accSSHServerUniqueRuleName) {
				return fmt.Errorf("expected unique managed rule %q to be present, names=%v", accSSHServerUniqueRuleName, accSSHServerRuleNames(t))
			}
			return nil
		}
	}
	uniqueAbsent := func() resource.TestCheckFunc {
		return func(*terraform.State) error {
			if accSSHServerRuleNamesContain(t, accSSHServerRuleNames(t), accSSHServerUniqueRuleName) {
				return fmt.Errorf("expected unique managed rule %q to be absent, names=%v", accSSHServerUniqueRuleName, accSSHServerRuleNames(t))
			}
			return nil
		}
	}

	var firstSeeded, secondSeeded string
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			// The reseeded legacy rule must survive destroy too (Delete
			// gate: marker consumed) and the unique rule must be gone;
			// clean the host up afterwards.
			if err := present(&secondSeeded)(nil); err != nil {
				return err
			}
			if err := uniqueAbsent()(nil); err != nil {
				return err
			}
			accSSHServerCleanupDisplayNameRules(t)
			return nil
		},
		Steps: []resource.TestStep{
			{
				// Step 1: first FW apply sweeps the legacy duplicate
				// (marker unset), sets the marker, creates the unique rule.
				PreConfig: func() { firstSeeded = seedLegacy() },
				Config:    sshServerAccConfigFW(true),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "firewall_enabled", "true"),
					absent(&firstSeeded),
					uniquePresent(),
				),
			},
			{
				// Step 2: reseed an identical legacy duplicate (new GUID
				// Name), then toggle firewall_enabled=false so a real
				// Update runs the FW=false path. The reseeded rule must
				// SURVIVE (marker consumed); the unique rule is removed.
				PreConfig: func() { secondSeeded = seedLegacy() },
				Config:    sshServerAccConfigFW(false),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "firewall_enabled", "false"),
					present(&secondSeeded),
					uniqueAbsent(),
				),
			},
			{
				// Step 3: toggle back to true so a real Update runs the
				// FW=true path. The reseeded rule must STILL survive
				// (marker consumed); the unique rule is recreated.
				Config: sshServerAccConfigFW(true),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "firewall_enabled", "true"),
					present(&secondSeeded),
					uniquePresent(),
				),
			},
			{
				// Step 4: steady state — empty plan even with the
				// reseeded legacy duplicate present (presence is judged
				// on the unique rule only).
				Config:   sshServerAccConfigFW(true),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsSSHServer_UniqueRuleDriftRepairedInPlace — issue #654
// leg (c): out-of-band drift of the UNIQUE rule (Profile=Private, then
// RemoteAddress=192.0.2.0/24) is detected by the strict presence read
// (firewall_enabled=false), repaired in place by one apply to the full
// desired shape, and the following plan is empty. The Action=Block leg
// is unit-pin only (#654 Q8): a Block drift on the unique SSH rule in
// PreConfig would sever the provider's own fresh SSH dial, so it
// cannot be exercised live.
func TestAccWindowsSSHServer_UniqueRuleDriftRepairedInPlace(t *testing.T) {
	testAccSSHServerPreCheck(t)
	accSSHServerEnsureMutable(t)
	t.Cleanup(func() { accSSHServerCleanupDisplayNameRules(t) })

	cfg := sshServerAccConfigFW(true)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "firewall_enabled", "true"),
				),
			},
			{
				PreConfig: func() {
					accSSHServerRunPS(t, fmt.Sprintf(
						"Set-NetFirewallRule -Name '%s' -Profile Private -ErrorAction Stop | Out-Null",
						accSSHServerUniqueRuleName))
					// Read-back assert (mandatory): a silently failed seed
					// must not pass vacuously into the repair step.
					out := accSSHServerRunPS(t, fmt.Sprintf(
						"[string](Get-NetFirewallRule -Name '%s' -ErrorAction Stop).Profile",
						accSSHServerUniqueRuleName))
					if out != "Private" {
						t.Fatalf("Profile drift seed failed: read-back Profile = %q, want Private", out)
					}
				},
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "firewall_enabled", "true"),
					func(*terraform.State) error {
						out := accSSHServerRunPS(t, fmt.Sprintf(
							"[string](Get-NetFirewallRule -Name '%s' -ErrorAction Stop).Profile",
							accSSHServerUniqueRuleName))
						if out != "Any" {
							return fmt.Errorf("unique rule Profile = %q after repair, want Any", out)
						}
						return nil
					},
				),
			},
			{
				PreConfig: func() {
					// Getter-pipe form (lab-verified iteration 2): piping
					// the rule object into Set-NetFirewallAddressFilter
					// does not bind and fails silently.
					accSSHServerRunPS(t, fmt.Sprintf(
						"Get-NetFirewallRule -Name '%s' -ErrorAction Stop | Get-NetFirewallAddressFilter | Set-NetFirewallAddressFilter -RemoteAddress 192.0.2.0/24 -ErrorAction Stop | Out-Null",
						accSSHServerUniqueRuleName))
					// Read-back assert (mandatory): seed must have landed.
					out := accSSHServerRunPS(t, fmt.Sprintf(
						"[string]((Get-NetFirewallRule -Name '%s' -ErrorAction Stop | Get-NetFirewallAddressFilter -ErrorAction Stop).RemoteAddress)",
						accSSHServerUniqueRuleName))
					// Windows reads the CIDR back in dotted-netmask form
					// (192.0.2.0/255.255.255.0, lab-verified), so match the
					// address+prefix separator, not the "/24" suffix.
					if !strings.Contains(out, "192.0.2.0/") {
						t.Fatalf("RemoteAddress drift seed failed: read-back RemoteAddress = %q, want 192.0.2.0/24 (read back in dotted-netmask form)", out)
					}
				},
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ssh_server.acc", "firewall_enabled", "true"),
					func(*terraform.State) error {
						out := accSSHServerRunPS(t, fmt.Sprintf(
							"[string]((Get-NetFirewallRule -Name '%s' -ErrorAction Stop | Get-NetFirewallAddressFilter -ErrorAction Stop).RemoteAddress)",
							accSSHServerUniqueRuleName))
						if out != "Any" {
							return fmt.Errorf("unique rule RemoteAddress = %q after repair, want Any", out)
						}
						return nil
					},
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsSSHServer_LegacyMigrationDestroySweep — issue #654 leg
// (d): the destroy-time sweep (Q9). The config OMITS firewall_enabled
// entirely (sshServerAccConfig), so at create the Optional+Computed
// value is unknown → the winclient input carries FirewallEnabled=nil →
// the firewall block never runs and the one-time migration marker is
// never set. A true pre-#581 legacy duplicate seeded before the apply
// therefore survives the apply untouched, and only the destroy —
// Delete gate = marker absent AND opt-out not false — sweeps it.
func TestAccWindowsSSHServer_LegacyMigrationDestroySweep(t *testing.T) {
	testAccSSHServerPreCheck(t)
	orig := accSSHServerEnsureMutable(t)
	t.Cleanup(func() { accSSHServerCleanupDisplayNameRules(t) })

	var seededName string
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			names := accSSHServerRuleNames(t)
			if accSSHServerRuleNamesContain(t, names, seededName) {
				return fmt.Errorf("legacy rule %q survived destroy; the marker-absent Delete sweep must remove it (names=%v)", seededName, names)
			}
			if accSSHServerRuleNamesContain(t, names, accSSHServerUniqueRuleName) {
				return fmt.Errorf("unique managed rule %q survived destroy (names=%v)", accSSHServerUniqueRuleName, names)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					before := accSSHServerRuleNames(t)
					seededName = accSSHServerSeedRule(t, fmt.Sprintf(
						"New-NetFirewallRule -DisplayName '%s' -Direction Inbound -Protocol TCP -LocalPort %d -Action Allow -ErrorAction Stop | Out-Null",
						accSSHServerDisplayName, orig.Port), before)
				},
				Config: sshServerAccConfig(true),
				Check: func(*terraform.State) error {
					// No firewall block ran on apply: the seeded legacy
					// duplicate must still be there (sweep is destroy-only
					// here because the marker was never consumed).
					if !accSSHServerRuleNamesContain(t, accSSHServerRuleNames(t), seededName) {
						return fmt.Errorf("seeded legacy rule %q missing after FW-less apply; marker-absent fixture broken (names=%v)", seededName, accSSHServerRuleNames(t))
					}
					return nil
				},
			},
		},
	})
}
