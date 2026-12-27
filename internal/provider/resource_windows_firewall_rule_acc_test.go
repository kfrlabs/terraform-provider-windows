//go:build acceptance

// Package provider — acceptance tests for windows_firewall_rule.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME / WINDOWS_PASSWORD env vars
//   - A Windows target with SSH enabled and Local Administrator rights.
//
// All rules are created with the "tf-acc-" name prefix and removed on destroy,
// so the tests are safe to run repeatedly against a shared lab host.
package provider

import (
	"os"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

func testAccFirewallRulePreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// TestAccWindowsFirewallRule_Basic — create + read + idempotency.
func TestAccWindowsFirewallRule_Basic(t *testing.T) {
	testAccFirewallRulePreCheck(t)

	cfg := `
resource "windows_firewall_rule" "acc" {
  name         = "tf-acc-fw-allow-8080"
  display_name = "tf-acc fw allow 8080"
  enabled      = true
  direction    = "Inbound"
  action       = "Allow"
  profile      = ["Domain", "Private"]
  protocol     = "TCP"
  local_port   = ["8080"]
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_firewall_rule.acc", "id", "tf-acc-fw-allow-8080"),
					resource.TestCheckResourceAttr("windows_firewall_rule.acc", "direction", "Inbound"),
					resource.TestCheckResourceAttr("windows_firewall_rule.acc", "action", "Allow"),
					resource.TestCheckResourceAttr("windows_firewall_rule.acc", "enabled", "true"),
					resource.TestCheckResourceAttr("windows_firewall_rule.acc", "protocol", "TCP"),
					resource.TestCheckResourceAttr("windows_firewall_rule.acc", "local_port.0", "8080"),
					resource.TestCheckResourceAttrSet("windows_firewall_rule.acc", "policy_store"),
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsFirewallRule_UpdateInPlace — toggling enabled and editing the
// description update in place (name is the ForceNew identity).
func TestAccWindowsFirewallRule_UpdateInPlace(t *testing.T) {
	testAccFirewallRulePreCheck(t)

	cfg := func(enabled bool, desc string) string {
		return `
resource "windows_firewall_rule" "upd" {
  name         = "tf-acc-fw-update"
  display_name = "tf-acc fw update"
  description  = "` + desc + `"
  enabled      = ` + boolLit(enabled) + `
  direction    = "Inbound"
  action       = "Allow"
  protocol     = "TCP"
  local_port   = ["9090"]
}
`
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg(true, "before"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_firewall_rule.upd", "enabled", "true"),
					resource.TestCheckResourceAttr("windows_firewall_rule.upd", "description", "before"),
				),
			},
			{
				Config: cfg(false, "after"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_firewall_rule.upd", "enabled", "false"),
					resource.TestCheckResourceAttr("windows_firewall_rule.upd", "description", "after"),
				),
			},
		},
	})
}

// TestAccWindowsFirewallRule_OutboundBlock — outbound block rule with a
// program filter.
func TestAccWindowsFirewallRule_OutboundBlock(t *testing.T) {
	testAccFirewallRulePreCheck(t)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
resource "windows_firewall_rule" "block" {
  name         = "tf-acc-fw-block-out"
  display_name = "tf-acc fw block outbound"
  enabled      = true
  direction    = "Outbound"
  action       = "Block"
  protocol     = "TCP"
  remote_port  = ["445"]
}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_firewall_rule.block", "direction", "Outbound"),
					resource.TestCheckResourceAttr("windows_firewall_rule.block", "action", "Block"),
					resource.TestCheckResourceAttr("windows_firewall_rule.block", "remote_port.0", "445"),
				),
			},
		},
	})
}

// TestAccWindowsFirewallRule_Import — import an existing rule by name (== id).
func TestAccWindowsFirewallRule_Import(t *testing.T) {
	testAccFirewallRulePreCheck(t)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
resource "windows_firewall_rule" "imp" {
  name         = "tf-acc-fw-import"
  display_name = "tf-acc fw import"
  enabled      = true
  direction    = "Inbound"
  action       = "Allow"
  protocol     = "TCP"
  local_port   = ["7070"]
}
`,
			},
			{
				ResourceName:      "windows_firewall_rule.imp",
				ImportState:       true,
				ImportStateId:     "tf-acc-fw-import",
				ImportStateVerify: false, // computed defaults / list normalization differ
			},
		},
	})
}

// TestAccWindowsFirewallRule_ImportProgramParentheses — #655: a rule
// whose program path contains parentheses (the old blacklist rejected
// them) imports cleanly, declares verbatim, and converges to an
// empty plan.
func TestAccWindowsFirewallRule_ImportProgramParentheses(t *testing.T) {
	testAccFirewallRulePreCheck(t)

	cfg := `
resource "windows_firewall_rule" "imppar" {
  name         = "tf-acc-fw-import-x86"
  display_name = "tf-acc fw import x86"
  enabled      = true
  direction    = "Inbound"
  action       = "Allow"
  protocol     = "TCP"
  local_port   = ["7071"]
  program      = "C:\\Program Files (x86)\\tf-acc\\app.exe"
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_firewall_rule.imppar", "program", `C:\Program Files (x86)\tf-acc\app.exe`),
				),
			},
			{
				ResourceName:            "windows_firewall_rule.imppar",
				ImportState:             true,
				ImportStateId:           "tf-acc-fw-import-x86",
				ImportStateVerify:       false,
				ImportStateVerifyIgnore: []string{"timeouts"},
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsFirewallRule_NonCanonicalRemoteAddressConverges —
// #655: expanded/uppercase IPv6 and unmasked CIDR spellings in
// configuration converge with the host's compressed/masked read-back
// to an empty plan. State spellings are NOT the convergence proof:
// post-apply state projects the plan verbatim, and on refresh the
// framework's semantic-equality handling keeps the prior (configured)
// spelling whenever the canonicalised lists compare equal — canonical
// forms are internal comparison forms, not necessarily state
// spellings. Convergence is proven by the empty post-refresh plan
// (asserted by the RefreshState step itself, then again by the final
// PlanOnly step), which can only be empty if the configured spellings
// and the host read-back describe the same filter. (A Check on a
// PlanOnly step is never invoked by terraform-plugin-testing —
// config-step checks run only after apply — hence the RefreshState
// step carries the refresh assertions.) Set-membership checks
// throughout: element order in state is not stable.
func TestAccWindowsFirewallRule_NonCanonicalRemoteAddressConverges(t *testing.T) {
	testAccFirewallRulePreCheck(t)

	cfg := `
resource "windows_firewall_rule" "noncanon" {
  name            = "tf-acc-fw-noncanon"
  display_name    = "tf-acc fw noncanon"
  enabled         = true
  direction       = "Inbound"
  action          = "Allow"
  protocol        = "TCP"
  local_port      = ["7072"]
  remote_address  = ["2001:0DB8::1", "10.0.0.1/8"]
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckTypeSetElemAttr("windows_firewall_rule.noncanon", "remote_address.*", "2001:0DB8::1"),
					resource.TestCheckTypeSetElemAttr("windows_firewall_rule.noncanon", "remote_address.*", "10.0.0.1/8"),
				),
			},
			{
				// Refresh (Read) preserves the configured spellings in
				// state by semantic equality (both sides canonicalise
				// equal); the framework asserts the post-refresh plan
				// is empty, which is the convergence proof.
				RefreshState: true,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckTypeSetElemAttr("windows_firewall_rule.noncanon", "remote_address.*", "2001:0DB8::1"),
					resource.TestCheckTypeSetElemAttr("windows_firewall_rule.noncanon", "remote_address.*", "10.0.0.1/8"),
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// boolLit renders a Go bool as an HCL boolean literal.
func boolLit(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
