//go:build acceptance

// Package provider — acceptance tests for windows_registry_value.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME / WINDOWS_PASSWORD env vars
//   - A Windows target with SSH enabled and Local Administrator rights
//     (values are written under HKLM\SOFTWARE\TF-Acc-Test-Registry).
//
// Every test confines its writes to the dedicated test key so they are safe
// to run repeatedly and are removed on destroy.
package provider

import (
	"fmt"
	"os"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

const regTestPath = `SOFTWARE\\TF-Acc-Test-Registry`

func testAccRegistryValuePreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
}

// TestAccWindowsRegistryValue_StringCreateUpdate — REG_SZ create, idempotency,
// and in-place value update (value_string is not ForceNew).
func TestAccWindowsRegistryValue_StringCreateUpdate(t *testing.T) {
	testAccRegistryValuePreCheck(t)

	cfg := func(val string) string {
		return `
resource "windows_registry_value" "sz" {
  hive         = "HKLM"
  path         = "` + regTestPath + `"
  name         = "TestString"
  type         = "REG_SZ"
  value_string = "` + val + `"
}
`
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg("hello"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_registry_value.sz", "type", "REG_SZ"),
					resource.TestCheckResourceAttr("windows_registry_value.sz", "value_string", "hello"),
					resource.TestCheckResourceAttr("windows_registry_value.sz", "id", `HKLM\SOFTWARE\TF-Acc-Test-Registry\TestString`),
				),
			},
			{
				Config:   cfg("hello"),
				PlanOnly: true,
			},
			{
				// In-place update of the value.
				Config: cfg("world"),
				Check: resource.TestCheckResourceAttr(
					"windows_registry_value.sz", "value_string", "world"),
			},
		},
	})
}

// TestAccWindowsRegistryValue_Dword — REG_DWORD stored as decimal string.
func TestAccWindowsRegistryValue_Dword(t *testing.T) {
	testAccRegistryValuePreCheck(t)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
resource "windows_registry_value" "dword" {
  hive         = "HKLM"
  path         = "` + regTestPath + `"
  name         = "TestDword"
  type         = "REG_DWORD"
  value_string = "4294967295"
}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_registry_value.dword", "type", "REG_DWORD"),
					resource.TestCheckResourceAttr("windows_registry_value.dword", "value_string", "4294967295"),
				),
			},
		},
	})
}

// TestAccWindowsRegistryValue_DwordQwordCanonicalEmptyPlan — #636 C2:
// canonical REG_DWORD "1" and REG_QWORD "42" apply cleanly and the
// follow-up plan is empty (no perpetual diff). The PlanOnly step fails on
// a non-empty plan, mirroring TestAccWindowsRegistryValue_EmptyString.
func TestAccWindowsRegistryValue_DwordQwordCanonicalEmptyPlan(t *testing.T) {
	testAccRegistryValuePreCheck(t)

	cfg := `
resource "windows_registry_value" "dword636" {
  hive         = "HKLM"
  path         = "` + regTestPath + `"
  name         = "TestDword636"
  type         = "REG_DWORD"
  value_string = "1"
}

resource "windows_registry_value" "qword636" {
  hive         = "HKLM"
  path         = "` + regTestPath + `"
  name         = "TestQword636"
  type         = "REG_QWORD"
  value_string = "42"
}
`
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_registry_value.dword636", "type", "REG_DWORD"),
					resource.TestCheckResourceAttr("windows_registry_value.dword636", "value_string", "1"),
					resource.TestCheckResourceAttr("windows_registry_value.qword636", "type", "REG_QWORD"),
					resource.TestCheckResourceAttr("windows_registry_value.qword636", "value_string", "42"),
				),
			},
			{
				// #636 C2: refresh-only follow-up plan must be empty.
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsRegistryValue_MultiString — REG_MULTI_SZ list ordering preserved.
func TestAccWindowsRegistryValue_MultiString(t *testing.T) {
	testAccRegistryValuePreCheck(t)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
resource "windows_registry_value" "multi" {
  hive          = "HKLM"
  path          = "` + regTestPath + `"
  name          = "TestMulti"
  type          = "REG_MULTI_SZ"
  value_strings = ["alpha", "beta", "gamma"]
}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_registry_value.multi", "value_strings.#", "3"),
					resource.TestCheckResourceAttr("windows_registry_value.multi", "value_strings.0", "alpha"),
					resource.TestCheckResourceAttr("windows_registry_value.multi", "value_strings.2", "gamma"),
				),
			},
		},
	})
}

// TestAccWindowsRegistryValue_Binary — REG_BINARY as lowercase hex.
func TestAccWindowsRegistryValue_Binary(t *testing.T) {
	testAccRegistryValuePreCheck(t)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
resource "windows_registry_value" "bin" {
  hive         = "HKLM"
  path         = "` + regTestPath + `"
  name         = "TestBinary"
  type         = "REG_BINARY"
  value_binary = "deadbeef"
}
`,
				Check: resource.TestCheckResourceAttr(
					"windows_registry_value.bin", "value_binary", "deadbeef"),
			},
		},
	})
}

// TestAccWindowsRegistryValue_ExpandSZ — REG_EXPAND_SZ. With
// expand_environment_variables=true (#560), value_string stays raw (so the
// follow-up plan is empty) and the expanded form lands in the computed
// value_string_expanded.
func TestAccWindowsRegistryValue_ExpandSZ(t *testing.T) {
	testAccRegistryValuePreCheck(t)

	cfg := func(expand bool) string {
		expandLine := ""
		if expand {
			expandLine = "\n  expand_environment_variables = true"
		}
		return `
resource "windows_registry_value" "expand" {
  hive         = "HKLM"
  path         = "` + regTestPath + `"
  name         = "TestExpand"
  type         = "REG_EXPAND_SZ"
  value_string = "%SystemRoot%\\notepad.exe"` + expandLine + `
}
`
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg(false),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_registry_value.expand", "type", "REG_EXPAND_SZ"),
					resource.TestCheckResourceAttr("windows_registry_value.expand", "value_string", "%SystemRoot%\\notepad.exe"),
				),
			},
			{
				// #560: turning expansion on must keep value_string raw and
				// expose the expanded form only in value_string_expanded.
				Config: cfg(true),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_registry_value.expand", "value_string", "%SystemRoot%\\notepad.exe"),
					resource.TestCheckResourceAttrSet("windows_registry_value.expand", "value_string_expanded"),
					resource.TestMatchResourceAttr("windows_registry_value.expand", "value_string_expanded",
						regexp.MustCompile(`^[^%]+\\notepad\.exe$`)),
				),
			},
			{
				// #560 convergence: raw state equals raw config, so the
				// second plan is empty (PlanOnly fails on a non-empty plan).
				Config:   cfg(true),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsRegistryValue_Import — import by composite "HIVE\PATH\NAME" ID.
func TestAccWindowsRegistryValue_Import(t *testing.T) {
	testAccRegistryValuePreCheck(t)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
resource "windows_registry_value" "imp" {
  hive         = "HKLM"
  path         = "` + regTestPath + `"
  name         = "TestImport"
  type         = "REG_SZ"
  value_string = "importable"
}
`,
			},
			{
				ResourceName:      "windows_registry_value.imp",
				ImportState:       true,
				ImportStateId:     `HKLM\SOFTWARE\TF-Acc-Test-Registry\TestImport`,
				ImportStateVerify: true,
				// #634: import no longer persists the observed value (null
				// in imported state) and records the state-only sentinel
				// value_wo_version=0, so both differ from the created
				// state. The _wo attributes are WriteOnly and never in state.
				ImportStateVerifyIgnore: []string{"value_string", "value_wo_version"},
			},
		},
	})
}

// TestAccWindowsRegistryValue_EmptyString — empty REG_SZ is legitimate Windows
// state (R2-01: CV-1 used to reject value_string = "" at plan). Create empty,
// verify the empty string round-trips with a clean second plan, update away
// and back.
func TestAccWindowsRegistryValue_EmptyString(t *testing.T) {
	testAccRegistryValuePreCheck(t)

	cfg := func(val string) string {
		return `
resource "windows_registry_value" "empty" {
  hive         = "HKLM"
  path         = "` + regTestPath + `"
  name         = "TestEmpty"
  type         = "REG_SZ"
  value_string = "` + val + `"
}
`
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg(""),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_registry_value.empty", "type", "REG_SZ"),
					resource.TestCheckResourceAttr("windows_registry_value.empty", "value_string", ""),
				),
			},
			{
				Config:   cfg(""),
				PlanOnly: true,
			},
			{
				Config: cfg("not-empty"),
				Check: resource.TestCheckResourceAttr(
					"windows_registry_value.empty", "value_string", "not-empty"),
			},
			{
				Config: cfg(""),
				Check: resource.TestCheckResourceAttr(
					"windows_registry_value.empty", "value_string", ""),
			},
		},
	})
}

// TestAccWindowsRegistryValue_WriteOnlyRotateInPlace — #634: bumping
// value_wo_version rotates the write-only value in place via Update. The
// host value after each apply is read back through the data source in the
// final step; the resource state itself must keep value_string empty
// (TestCheckResourceAttr asserts the empty-string form of a null attr via
// the state dump — the authoritative null-state proof is the unit suite).
func TestAccWindowsRegistryValue_WriteOnlyRotateInPlace(t *testing.T) {
	testAccRegistryValuePreCheck(t)

	cfg := func(value string, version int) string {
		return fmt.Sprintf(`
resource "windows_registry_value" "wo" {
  hive             = "HKLM"
  path             = "%s"
  name             = "TestWO"
  type             = "REG_SZ"
  value_string_wo  = %q
  value_wo_version = %d
}
`, regTestPath, value, version)
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg("wo-first-secret-634", 1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_registry_value.wo", "value_wo_version", "1"),
					resource.TestCheckResourceAttr("windows_registry_value.wo", "type", "REG_SZ"),
				),
			},
			{
				Config: cfg("wo-rotated-secret-634", 2),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_registry_value.wo", "value_wo_version", "2"),
				),
			},
			{
				Config: cfg("wo-rotated-secret-634", 2) + `
data "windows_registry_value" "chk" {
  hive = "HKLM"
  path = "` + regTestPath + `"
  name = "TestWO"
}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_registry_value.wo", "value_wo_version", "2"),
					resource.TestCheckResourceAttr("data.windows_registry_value.chk", "value_string", "wo-rotated-secret-634"),
				),
			},
		},
	})
}
