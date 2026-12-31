//go:build acceptance

// Package provider — acceptance tests for windows_ad_group.
//
// Requires:
//   - TF_ACC=1
//   - WINDOWS_HOST / WINDOWS_USERNAME / a credential (see acc_test_helper.go)
//   - A Windows target reachable over SSH that can run the RSAT
//     ActiveDirectory module (Windows PowerShell 5.1) against a domain
//     controller: either the SSH target is itself a DC, or the provider
//     active_directory block / WINDOWS_AD_SERVER + WINDOWS_AD_USERNAME +
//     WINDOWS_AD_PASSWORD supply a pinned DC and a service credential with
//     rights to create/read/update/delete groups in the default container
//     (see the twin windows_ad_user acceptance suite).
//
// Test groups are named tfacc-<sam> (sAMAccountName <= 20 chars) and are
// removed by the framework destroy at the end of each test; CheckDestroy
// only asserts on tfacc-* groups.
//
// Environmental skip: GitHub's windows-latest runners have no
// ActiveDirectory module and no domain, so every fixture Create fails
// with __AD_MODULE_MISSING__ there. testAccADGroupPreCheck therefore
// also runs a cheap, cached-once-per-process AD probe (winclient
// ActiveDirectory Ping: module check + Get-ADDomain) and skips with a
// clear message when the host is demonstrably not an AD host. On a
// real LAB DC the probe passes and the tests run normally; an
// inconclusive probe (transport/auth) never skips — the tests then
// fail loudly as they would without the probe. The classification is
// the pure classifyADGroupProbe in
// resource_windows_ad_group_probe_test.go (no acceptance tag, unit
// tested in the short build). This gate is ad_group-specific on
// purpose: it must NOT move into the shared testAccRequireEnv, or
// non-AD acceptance tests would stop running on CI runners.
package provider

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func testAccADGroupPreCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping acceptance test")
	}
	testAccRequireEnv(t)
	testAccADGroupRequireADHost(t)
}

// adGroupAccSAM returns a unique-enough sAMAccountName for one acceptance
// case, e.g. "tfbas482910". The time-derived suffix keeps re-runs against a
// shared lab DC from colliding with a leftover from a failed destroy.
func adGroupAccSAM(caseCode string) string {
	return fmt.Sprintf("tf%s%06d", caseCode, time.Now().Unix()%1_000_000)
}

// adGroupAccName derives the tfacc- prefixed CN for a test group.
func adGroupAccName(sam string) string {
	return "tfacc-" + sam
}

// accADGroupRawClientE builds the raw SSH winclient for out-of-band
// manipulation and for the AD probe. ResolveFromEnv is intentional,
// mirroring accADUserRawClientE: the public-key CI leg may provide
// WINDOWS_PRIVATE_KEY_PATH instead of WINDOWS_PASSWORD, the
// WINDOWS_INSECURE_IGNORE_HOST_KEY / WINDOWS_HOST_KEY /
// WINDOWS_KNOWN_HOSTS host-identity settings must be honoured exactly
// like the provider's, and the WINDOWS_AD_* second-hop configuration
// must ride along for the AD clients built on top of it.
func accADGroupRawClientE() (*winclient.Client, error) {
	cfg := winclient.Config{Timeout: 180 * time.Second}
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
	return c, nil
}

// accADGroupClientE builds a direct ADGroup winclient for out-of-band
// manipulation (drift simulation in PreConfig) and for CheckDestroy.
func accADGroupClientE() (winclient.ADGroupClient, error) {
	c, err := accADGroupRawClientE()
	if err != nil {
		return nil, err
	}
	return winclient.NewWindowsADGroupClient(c), nil
}

func accADGroupClient(t *testing.T) winclient.ADGroupClient {
	t.Helper()
	c, err := accADGroupClientE()
	if err != nil {
		t.Fatalf("building AD group client: %v", err)
	}
	return c
}

// adGroupAccProbeTimeout bounds the one-shot AD probe. Ping is a
// module check plus one Get-ADDomain — seconds on a healthy DC — so
// two minutes is a generous ceiling, not an expected duration; it
// only caps a hung discovery attempt.
const adGroupAccProbeTimeout = 2 * time.Minute

// Cached once per test process (sync.Once), shared by the resource
// and data-source suites in this package: every acceptance test
// must not pay its own probe round-trip, and all must agree on the
// verdict.
var (
	adGroupAccProbeOnce   sync.Once
	adGroupAccProbeResult adGroupProbeVerdict
	adGroupAccProbeReason string
)

// runADGroupAccProbe executes the AD probe at most once per process
// and returns the cached classification. The probe is the foundation
// Ping the winclient already ships: under the shared AD prelude
// (PS 5.1 one-shot, $__AdCommon -Server/-Credential splat from
// WINDOWS_AD_*), it checks Get-Module -ListAvailable
// ActiveDirectory and throws __AD_MODULE_MISSING__ when the RSAT
// ActiveDirectory module is absent, and otherwise runs
// Get-ADDomain — so one cheap call establishes BOTH prerequisites
// (module available AND domain reachable), through exactly the
// transport and second-hop configuration the provider's own AD
// cmdlets use. The raw client built for the probe is closed;
// clients built for manipulation keep the usual pooled lifetime.
func runADGroupAccProbe() (adGroupProbeVerdict, string) {
	adGroupAccProbeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), adGroupAccProbeTimeout)
		defer cancel()

		raw, err := accADGroupRawClientE()
		if err != nil {
			adGroupAccProbeResult = adGroupProbeInconclusive
			adGroupAccProbeReason = fmt.Sprintf("building AD probe client: %v", err)
			return
		}
		defer func() { _ = raw.Close() }()

		info, err := winclient.NewActiveDirectoryClient(raw).Ping(ctx)
		adGroupAccProbeResult, adGroupAccProbeReason = classifyADGroupProbe(info, err)
	})
	return adGroupAccProbeResult, adGroupAccProbeReason
}

// testAccADGroupRequireADHost gates the windows_ad_group /
// windows_ad_group data-source suites on the target being an AD host:
//
//   - probe ok (LAB-AD-01 shape): proceed normally.
//   - probe skip (no RSAT module, or no DC reachable — the GitHub
//     windows-latest shape): skip with a clear message instead of
//     failing every test at fixture Create with
//     __AD_MODULE_MISSING__.
//   - probe inconclusive (transport/auth/garbage): log and proceed.
//     The tests then fail loudly exactly as they did before this
//     gate existed; a probe success can never mask a genuine
//     operation failure, because the gate only ever skips on the
//     two demonstrably-non-AD conditions above.
//
// Called from testAccADGroupPreCheck (resource suite, this file) and
// testAccADGroupDSPreCheck (data-source suite, same package) — after
// the TF_ACC / env checks, so the probe never runs in the default
// short build. Deliberately NOT folded into the shared
// testAccRequireEnv: non-AD resources must keep running on CI
// runners that have no domain.
func testAccADGroupRequireADHost(t *testing.T) {
	t.Helper()
	verdict, reason := runADGroupAccProbe()
	switch verdict {
	case adGroupProbeOK:
		// Module present and a domain answered: run normally.
		return
	case adGroupProbeSkip:
		t.Skipf("requires a domain controller / domain-joined host with RSAT-AD-PowerShell (LAB AD); skipping on non-AD host: %s", reason)
	default:
		t.Logf("AD probe inconclusive (not skipping; the acceptance test will fail loudly if the host is unusable): %s", reason)
	}
}

// testAccCheckADGroupDestroyed asserts no managed tfacc-* test group
// survives destroy. Groups whose name lacks the tfacc- prefix are
// ignored (this check must never touch foreign objects).
func testAccCheckADGroupDestroyed(s *terraform.State) error {
	var client winclient.ADGroupClient
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "windows_ad_group" {
			continue
		}
		if !strings.HasPrefix(rs.Primary.Attributes["name"], "tfacc-") {
			continue
		}
		if client == nil {
			c, err := accADGroupClientE()
			if err != nil {
				return err
			}
			client = c
		}
		st, err := client.Read(context.Background(), rs.Primary.ID)
		if err != nil {
			return err
		}
		if st != nil {
			return fmt.Errorf("windows_ad_group %q still exists after destroy (id %q)", rs.Primary.Attributes["sam_account_name"], rs.Primary.ID)
		}
	}
	return nil
}

func adGroupAccStrPtr(s string) *string { return &s }

// adGroupAccInputFromState rebuilds a desired input identical to the observed
// state, for out-of-band drift updates through the winclient directly.
func adGroupAccInputFromState(st *winclient.ADGroupState) winclient.ADGroupInput {
	in := winclient.ADGroupInput{
		Name:        st.Name,
		Scope:       st.Scope,
		Description: st.Description,
		HomePage:    st.HomePage,
		ManagedBy:   st.ManagedBy,
	}
	if st.Category != "" {
		in.Category = adGroupAccStrPtr(st.Category)
	}
	if st.SamAccountName != "" {
		in.SamAccountName = adGroupAccStrPtr(st.SamAccountName)
	}
	if st.Path != "" {
		in.Path = adGroupAccStrPtr(st.Path)
	}
	if st.DisplayName != "" {
		in.DisplayName = adGroupAccStrPtr(st.DisplayName)
	}
	return in
}

var adGroupAccGUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// accADGroupDomainRootDN returns the longest suffix of dn made only of
// DC= RDNs (the domain naming context), preserving the original DN
// text. It splits on unescaped commas only, so an RDN value such as
// "Sales\, EMEA" stays one segment. Returns "" when dn has no DC
// suffix (not a DN under a domain root).
func accADGroupDomainRootDN(dn string) string {
	type rdn struct {
		text  string
		start int
	}
	var rdns []rdn
	segStart := 0
	for i := 0; i < len(dn); i++ {
		if dn[i] == '\\' {
			i++
			continue
		}
		if dn[i] == ',' {
			rdns = append(rdns, rdn{text: dn[segStart:i], start: segStart})
			segStart = i + 1
		}
	}
	rdns = append(rdns, rdn{text: dn[segStart:], start: segStart})

	start := len(rdns)
	for start > 0 {
		seg := strings.TrimSpace(rdns[start-1].text)
		eq := strings.Index(seg, "=")
		if eq <= 0 || !strings.EqualFold(seg[:eq], "DC") {
			break
		}
		start--
	}
	if start >= len(rdns) {
		return ""
	}
	return strings.TrimLeft(dn[rdns[start].start:], " ")
}

// TestAccWindowsADGroup_Basic — create + read back of every computed identity
// attribute + empty second plan.
func TestAccWindowsADGroup_Basic(t *testing.T) {
	testAccADGroupPreCheck(t)

	sam := adGroupAccSAM("bas")
	name := adGroupAccName(sam)
	cfg := fmt.Sprintf(`
resource "windows_ad_group" "test" {
  name             = %q
  scope            = "Global"
  category         = "Security"
  sam_account_name = %q
  description      = "created by acceptance test"
  display_name     = "Acceptance Developers"
  home_page        = "https://example.test/devs"
}
`, name, sam)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADGroupDestroyed,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.test", "name", name),
					resource.TestCheckResourceAttr("windows_ad_group.test", "sam_account_name", sam),
					resource.TestCheckResourceAttr("windows_ad_group.test", "scope", "Global"),
					resource.TestCheckResourceAttr("windows_ad_group.test", "category", "Security"),
					resource.TestCheckResourceAttr("windows_ad_group.test", "description", "created by acceptance test"),
					resource.TestCheckResourceAttr("windows_ad_group.test", "display_name", "Acceptance Developers"),
					resource.TestCheckResourceAttr("windows_ad_group.test", "home_page", "https://example.test/devs"),
					resource.TestCheckResourceAttr("windows_ad_group.test", "managed_by", ""),
					resource.TestMatchResourceAttr("windows_ad_group.test", "id", adGroupAccGUIDPattern),
					resource.TestMatchResourceAttr("windows_ad_group.test", "sid", regexp.MustCompile(`^S-1-5-`)),
					resource.TestCheckResourceAttrSet("windows_ad_group.test", "distinguished_name"),
					resource.TestCheckResourceAttrSet("windows_ad_group.test", "path"),
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsADGroup_UpdateInPlaceAndClear — scalar changes apply in place
// (same objectGUID) and omitting previously set clearable plain strings
// (description is changed; home_page and managed_by are omitted) clears them
// in AD (-Clear), reading back as "". The manager object is a throwaway user
// created out-of-band through the raw ADUser winclient.
func TestAccWindowsADGroup_UpdateInPlaceAndClear(t *testing.T) {
	testAccADGroupPreCheck(t)

	sam := adGroupAccSAM("upd")
	name := adGroupAccName(sam)

	raw, err := accADGroupRawClientE()
	if err != nil {
		t.Fatalf("building raw client for manager user: %v", err)
	}
	defer func() { _ = raw.Close() }()
	mgrSAM := adGroupAccSAM("mgr")
	manager, err := winclient.NewWindowsADUserClient(raw).Create(context.Background(), winclient.ADUserInput{
		Name:                mgrSAM,
		SamAccountName:      mgrSAM,
		PasswordNotRequired: true,
	}, "")
	if err != nil || manager == nil {
		t.Fatalf("manager user create: state=%v err=%v", manager, err)
	}
	defer func() {
		if derr := winclient.NewWindowsADUserClient(raw).Delete(context.Background(), manager.ID); derr != nil {
			t.Logf("manager user cleanup delete %q: %v", manager.ID, derr)
		}
	}()

	var originalID string
	cfg := func(description, homePage, managedBy string) string {
		extra := ""
		if homePage != "" {
			extra += fmt.Sprintf("  home_page = %q\n", homePage)
		}
		if managedBy != "" {
			extra += fmt.Sprintf("  managed_by = %q\n", managedBy)
		}
		return fmt.Sprintf(`
resource "windows_ad_group" "upd" {
  name             = %q
  scope            = "Global"
  category         = "Security"
  sam_account_name = %q
  description      = %q
%s}
`, name, sam, description, extra)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADGroupDestroyed,
		Steps: []resource.TestStep{
			{
				Config: cfg("first", "https://example.test/one", manager.DistinguishedName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.upd", "description", "first"),
					resource.TestCheckResourceAttr("windows_ad_group.upd", "home_page", "https://example.test/one"),
					resource.TestCheckResourceAttr("windows_ad_group.upd", "managed_by", manager.DistinguishedName),
					resource.TestCheckResourceAttrWith("windows_ad_group.upd", "id", func(v string) error {
						originalID = v
						return nil
					}),
				),
			},
			{
				// home_page and managed_by omitted (static "" defaults ->
				// -Clear wWWHomePage / -Clear managedBy), description changed.
				Config: cfg("second", "", ""),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.upd", "description", "second"),
					resource.TestCheckResourceAttr("windows_ad_group.upd", "home_page", ""),
					resource.TestCheckResourceAttr("windows_ad_group.upd", "managed_by", ""),
					resource.TestCheckResourceAttrWith("windows_ad_group.upd", "id", func(v string) error {
						if originalID == "" {
							return fmt.Errorf("originalID was empty; step1 capture failed")
						}
						if v != originalID {
							return fmt.Errorf("objectGUID changed on in-place update: %q -> %q", originalID, v)
						}
						return nil
					}),
				),
			},
			{
				Config:   cfg("second", "", ""),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsADGroup_ManagedByForms — managed_by in each accepted
// non-DN form (SID, objectGUID, sAMAccountName) denoting the same
// manager object: create with the SID form, then switch the
// configured form to the GUID and then the sAMAccountName of the same
// throwaway manager user. Each form must converge with an empty
// follow-up plan (refresh included, so the recorded form survives
// Read), the group's objectGUID/SID must stay stable, the state must
// hold the configured form after each apply, and the manager object
// itself must be unchanged. The manager user is created out-of-band
// through the raw ADUser winclient and deleted by this test.
func TestAccWindowsADGroup_ManagedByForms(t *testing.T) {
	testAccADGroupPreCheck(t)

	sam := adGroupAccSAM("mbf")
	name := adGroupAccName(sam)

	raw, err := accADGroupRawClientE()
	if err != nil {
		t.Fatalf("building raw client for manager user: %v", err)
	}
	defer func() { _ = raw.Close() }()
	mgrSAM := adGroupAccSAM("mgr")
	manager, err := winclient.NewWindowsADUserClient(raw).Create(context.Background(), winclient.ADUserInput{
		Name:                mgrSAM,
		SamAccountName:      mgrSAM,
		PasswordNotRequired: true,
	}, "")
	if err != nil || manager == nil {
		t.Fatalf("manager user create: state=%v err=%v", manager, err)
	}
	defer func() {
		if derr := winclient.NewWindowsADUserClient(raw).Delete(context.Background(), manager.ID); derr != nil {
			t.Logf("manager user cleanup delete %q: %v", manager.ID, derr)
		}
	}()
	if manager.SID == "" || manager.ID == "" || manager.SamAccountName == "" || manager.DistinguishedName == "" {
		t.Fatalf("manager user missing identity forms needed by this test: %+v", manager)
	}

	var originalID, originalSID string
	cfg := func(managedBy string) string {
		return fmt.Sprintf(`
resource "windows_ad_group" "mbf" {
  name             = %q
  scope            = "Global"
  category         = "Security"
  sam_account_name = %q
  managed_by       = %q
}
`, name, sam, managedBy)
	}
	stableIdentity := func() resource.TestCheckFunc {
		return resource.ComposeTestCheckFunc(
			resource.TestCheckResourceAttrWith("windows_ad_group.mbf", "id", func(v string) error {
				if originalID == "" {
					originalID = v
					return nil
				}
				if v != originalID {
					return fmt.Errorf("objectGUID changed across managed_by forms: %q -> %q", originalID, v)
				}
				return nil
			}),
			resource.TestCheckResourceAttrWith("windows_ad_group.mbf", "sid", func(v string) error {
				if originalSID == "" {
					originalSID = v
					return nil
				}
				if v != originalSID {
					return fmt.Errorf("SID changed across managed_by forms: %q -> %q", originalSID, v)
				}
				return nil
			}),
		)
	}
	checkManagerUnchanged := func(_ *terraform.State) error {
		st, err := winclient.NewWindowsADUserClient(raw).Read(context.Background(), manager.ID)
		if err != nil {
			return fmt.Errorf("manager read-back: %w", err)
		}
		if st == nil {
			return fmt.Errorf("manager user %q no longer exists", manager.ID)
		}
		if st.ID != manager.ID || st.SID != manager.SID ||
			st.DistinguishedName != manager.DistinguishedName || st.SamAccountName != manager.SamAccountName {
			return fmt.Errorf("manager object changed: got id=%q sid=%q dn=%q sam=%q, want id=%q sid=%q dn=%q sam=%q",
				st.ID, st.SID, st.DistinguishedName, st.SamAccountName,
				manager.ID, manager.SID, manager.DistinguishedName, manager.SamAccountName)
		}
		return nil
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADGroupDestroyed,
		Steps: []resource.TestStep{
			{
				// Create with the manager SID form: state must
				// hold the SID, not the DN AD stores.
				Config: cfg(manager.SID),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.mbf", "managed_by", manager.SID),
					stableIdentity(),
					checkManagerUnchanged,
				),
			},
			{
				// Refresh must preserve the SID form: empty plan.
				Config:   cfg(manager.SID),
				PlanOnly: true,
			},
			{
				// Same manager in objectGUID form.
				Config: cfg(manager.ID),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.mbf", "managed_by", manager.ID),
					stableIdentity(),
					checkManagerUnchanged,
				),
			},
			{
				Config:   cfg(manager.ID),
				PlanOnly: true,
			},
			{
				// Same manager in sAMAccountName form.
				Config: cfg(manager.SamAccountName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.mbf", "managed_by", manager.SamAccountName),
					stableIdentity(),
					checkManagerUnchanged,
				),
			},
			{
				Config:   cfg(manager.SamAccountName),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsADGroup_RenameNoRecreate — a name (CN) change renames in
// place via Rename-ADObject: objectGUID and SID stay stable (no ForceNew
// exists on this resource). The same flow also proves a
// sam_account_name change applies in place (GUID/SID/DN stable, the old
// sAM no longer resolves and the new one does) and that display_name is
// non-clearable: setting it and then omitting it from configuration
// leaves the AD value unchanged with an empty follow-up plan.
func TestAccWindowsADGroup_RenameNoRecreate(t *testing.T) {
	testAccADGroupPreCheck(t)

	sam := adGroupAccSAM("ren")
	sam2 := sam + "b" // in-place rename target; still <= 20 chars
	var originalID, originalSID, renamedDN string
	cfg := func(name, samAccountName, displayName string) string {
		displayLine := ""
		if displayName != "" {
			displayLine = fmt.Sprintf("  display_name     = %q\n", displayName)
		}
		return fmt.Sprintf(`
resource "windows_ad_group" "rn" {
  name             = %q
  scope            = "Global"
  category         = "Security"
  sam_account_name = %q
%s}
`, name, samAccountName, displayLine)
	}
	stableIdentity := func() resource.TestCheckFunc {
		return resource.ComposeTestCheckFunc(
			resource.TestCheckResourceAttrWith("windows_ad_group.rn", "id", func(v string) error {
				if originalID == "" {
					originalID = v
					return nil
				}
				if v != originalID {
					return fmt.Errorf("objectGUID changed in place: %q -> %q", originalID, v)
				}
				return nil
			}),
			resource.TestCheckResourceAttrWith("windows_ad_group.rn", "sid", func(v string) error {
				if originalSID == "" {
					originalSID = v
					return nil
				}
				if v != originalSID {
					return fmt.Errorf("SID changed in place: %q -> %q", originalSID, v)
				}
				return nil
			}),
		)
	}
	checkDNUnchangedAfterRename := resource.TestCheckResourceAttrWith("windows_ad_group.rn", "distinguished_name", func(v string) error {
		if renamedDN == "" {
			return fmt.Errorf("renamedDN was empty; rename-step capture failed")
		}
		if v != renamedDN {
			return fmt.Errorf("distinguished_name changed outside rename/move: %q -> %q", renamedDN, v)
		}
		return nil
	})
	// After the in-place sAM change the old sAM must no longer
	// resolve and the new sAM must resolve to the same object.
	checkSamLookup := func(oldSAM, newSAM string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			c, err := accADGroupClientE()
			if err != nil {
				return err
			}
			ctx := context.Background()
			oldSt, err := c.Read(ctx, oldSAM)
			if err != nil {
				return fmt.Errorf("old sAMAccountName lookup %q: %w", oldSAM, err)
			}
			if oldSt != nil {
				return fmt.Errorf("old sAMAccountName %q still resolves to %q after the in-place change", oldSAM, oldSt.ID)
			}
			newSt, err := c.Read(ctx, newSAM)
			if err != nil {
				return fmt.Errorf("new sAMAccountName lookup %q: %w", newSAM, err)
			}
			if newSt == nil {
				return fmt.Errorf("new sAMAccountName %q does not resolve after the in-place change", newSAM)
			}
			if originalID != "" && newSt.ID != originalID {
				return fmt.Errorf("new sAMAccountName %q resolves to %q, want the original object %q", newSAM, newSt.ID, originalID)
			}
			if newSt.SamAccountName != newSAM {
				return fmt.Errorf("new sAMAccountName lookup reports sam_account_name %q, want %q", newSt.SamAccountName, newSAM)
			}
			return nil
		}
	}

	renamedName := adGroupAccName(sam) + "x2"
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADGroupDestroyed,
		Steps: []resource.TestStep{
			{
				Config: cfg(adGroupAccName(sam)+"x1", sam, ""),
				Check:  stableIdentity(),
			},
			{
				Config: cfg(renamedName, sam, ""),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.rn", "name", renamedName),
					resource.TestCheckResourceAttr("windows_ad_group.rn", "sam_account_name", sam),
					stableIdentity(),
					resource.TestCheckResourceAttrWith("windows_ad_group.rn", "distinguished_name", func(v string) error { renamedDN = v; return nil }),
				),
			},
			{
				// sAMAccountName change in place: GUID/SID stable
				// and the DN unchanged (the CN follows name only).
				Config: cfg(renamedName, sam2, ""),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.rn", "sam_account_name", sam2),
					stableIdentity(),
					checkDNUnchangedAfterRename,
					checkSamLookup(sam, sam2),
				),
			},
			{
				Config:   cfg(renamedName, sam2, ""),
				PlanOnly: true,
			},
			{
				// Set display_name explicitly.
				Config: cfg(renamedName, sam2, "Renamed Display"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.rn", "display_name", "Renamed Display"),
					resource.TestCheckResourceAttr("windows_ad_group.rn", "sam_account_name", sam2),
					stableIdentity(),
					checkDNUnchangedAfterRename,
				),
			},
			{
				// Omitting display_name must not clear it
				// (non-clearable): the AD value reads back
				// unchanged.
				Config: cfg(renamedName, sam2, ""),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.rn", "display_name", "Renamed Display"),
					resource.TestCheckResourceAttr("windows_ad_group.rn", "sam_account_name", sam2),
					stableIdentity(),
					checkDNUnchangedAfterRename,
				),
			},
			{
				Config:   cfg(renamedName, sam2, ""),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsADGroup_Move — a path change moves the object in place via
// Move-ADObject: objectGUID and SID stay stable, the DN suffix follows the
// new container, and moving back converges with an empty plan. There is no
// windows_ad_organizational_unit resource yet (#532) and the lab DC's
// containers cannot be assumed, so the two containers are discovered first
// with a throwaway probe group created through the raw winclient directly
// (its default container is where New-ADGroup without -Path lands groups;
// the domain root is always a valid Move-ADObject target distinct from it,
// or CN=Users,<root> when the default already is the root) — mirroring the
// windows_ad_user Move acceptance test.
func TestAccWindowsADGroup_Move(t *testing.T) {
	testAccADGroupPreCheck(t)

	probeSAM := adGroupAccSAM("mv0")
	probeClient := accADGroupClient(t)
	probe, err := probeClient.Create(context.Background(), winclient.ADGroupInput{
		Name:           adGroupAccName(probeSAM),
		Scope:          "Global",
		SamAccountName: &probeSAM,
	})
	if err != nil || probe == nil {
		t.Fatalf("move probe create: state=%v err=%v", probe, err)
	}
	defer func() {
		if derr := probeClient.Delete(context.Background(), probe.ID); derr != nil {
			t.Logf("move probe cleanup delete %q: %v", probe.ID, derr)
		}
	}()

	homePath := probe.Path
	rootDN := accADGroupDomainRootDN(homePath)
	if homePath == "" || rootDN == "" {
		t.Skipf("move test: cannot derive a domain-root container from probe path %q", homePath)
	}
	targetPath := rootDN
	if targetPath == homePath {
		targetPath = "CN=Users," + rootDN
	}
	if targetPath == homePath {
		t.Skipf("move test: no container distinct from probe path %q found", homePath)
	}

	sam := adGroupAccSAM("mov")
	name := adGroupAccName(sam)
	var movedID, movedSID string
	cfg := func(p string) string {
		pathLine := ""
		if p != "" {
			pathLine = fmt.Sprintf("  path = %q\n", p)
		}
		return fmt.Sprintf(`
resource "windows_ad_group" "mov" {
  name             = %q
  scope            = "Global"
  category         = "Security"
  sam_account_name = %q
%s}
`, name, sam, pathLine)
	}
	checkStableIdentity := func(wantPath string) resource.TestCheckFunc {
		return resource.ComposeTestCheckFunc(
			resource.TestCheckResourceAttr("windows_ad_group.mov", "path", wantPath),
			resource.TestCheckResourceAttrWith("windows_ad_group.mov", "distinguished_name", func(v string) error {
				if !strings.HasSuffix(v, ","+wantPath) {
					return fmt.Errorf("distinguished_name %q does not end with path %q", v, wantPath)
				}
				return nil
			}),
			resource.TestCheckResourceAttrWith("windows_ad_group.mov", "id", func(v string) error {
				if movedID == "" {
					movedID = v
					return nil
				}
				if v != movedID {
					return fmt.Errorf("objectGUID changed on move: %q -> %q", movedID, v)
				}
				return nil
			}),
			resource.TestCheckResourceAttrWith("windows_ad_group.mov", "sid", func(v string) error {
				if movedSID == "" {
					movedSID = v
					return nil
				}
				if v != movedSID {
					return fmt.Errorf("SID changed on move: %q -> %q", movedSID, v)
				}
				return nil
			}),
		)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADGroupDestroyed,
		Steps: []resource.TestStep{
			{
				// No path configured: AD's default container, which
				// the probe showed is homePath.
				Config: cfg(""),
				Check:  checkStableIdentity(homePath),
			},
			{
				// Move to the other discovered container.
				Config: cfg(targetPath),
				Check:  checkStableIdentity(targetPath),
			},
			{
				// Move back home.
				Config: cfg(homePath),
				Check:  checkStableIdentity(homePath),
			},
			{
				Config:   cfg(homePath),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsADGroup_ScopeChange — Global <-> Universal applies in place
// via Set-ADGroup: objectGUID and SID stay stable (a scope change must never
// replace the group, which would change the SID).
func TestAccWindowsADGroup_ScopeChange(t *testing.T) {
	testAccADGroupPreCheck(t)

	sam := adGroupAccSAM("scp")
	name := adGroupAccName(sam)
	var originalID, originalSID string
	cfg := func(scope string) string {
		return fmt.Sprintf(`
resource "windows_ad_group" "scp" {
  name             = %q
  scope            = %q
  category         = "Security"
  sam_account_name = %q
}
`, name, scope, sam)
	}
	stable := func() resource.TestCheckFunc {
		return resource.ComposeTestCheckFunc(
			resource.TestCheckResourceAttrWith("windows_ad_group.scp", "id", func(v string) error {
				if originalID == "" {
					originalID = v
					return nil
				}
				if v != originalID {
					return fmt.Errorf("objectGUID changed on scope change: %q -> %q", originalID, v)
				}
				return nil
			}),
			resource.TestCheckResourceAttrWith("windows_ad_group.scp", "sid", func(v string) error {
				if originalSID == "" {
					originalSID = v
					return nil
				}
				if v != originalSID {
					return fmt.Errorf("SID changed on scope change: %q -> %q", originalSID, v)
				}
				return nil
			}),
		)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADGroupDestroyed,
		Steps: []resource.TestStep{
			{
				Config: cfg("Global"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.scp", "scope", "Global"),
					stable(),
				),
			},
			{
				Config: cfg("Universal"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.scp", "scope", "Universal"),
					stable(),
				),
			},
			{
				Config: cfg("Global"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.scp", "scope", "Global"),
					stable(),
				),
			},
			{
				Config:   cfg("Global"),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsADGroup_CategoryChange — Security <-> Distribution applies in
// place via Set-ADGroup: objectGUID and SID stay stable.
func TestAccWindowsADGroup_CategoryChange(t *testing.T) {
	testAccADGroupPreCheck(t)

	sam := adGroupAccSAM("cat")
	name := adGroupAccName(sam)
	var originalID, originalSID string
	cfg := func(category string) string {
		return fmt.Sprintf(`
resource "windows_ad_group" "cat" {
  name             = %q
  scope            = "Global"
  category         = %q
  sam_account_name = %q
}
`, name, category, sam)
	}
	stable := func() resource.TestCheckFunc {
		return resource.ComposeTestCheckFunc(
			resource.TestCheckResourceAttrWith("windows_ad_group.cat", "id", func(v string) error {
				if originalID == "" {
					originalID = v
					return nil
				}
				if v != originalID {
					return fmt.Errorf("objectGUID changed on category change: %q -> %q", originalID, v)
				}
				return nil
			}),
			resource.TestCheckResourceAttrWith("windows_ad_group.cat", "sid", func(v string) error {
				if originalSID == "" {
					originalSID = v
					return nil
				}
				if v != originalSID {
					return fmt.Errorf("SID changed on category change: %q -> %q", originalSID, v)
				}
				return nil
			}),
		)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADGroupDestroyed,
		Steps: []resource.TestStep{
			{
				Config: cfg("Security"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.cat", "category", "Security"),
					stable(),
				),
			},
			{
				Config: cfg("Distribution"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.cat", "category", "Distribution"),
					stable(),
				),
			},
			{
				Config: cfg("Security"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("windows_ad_group.cat", "category", "Security"),
					stable(),
				),
			},
			{
				Config:   cfg("Security"),
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsADGroup_ImportBySAM — import by sAMAccountName.
func TestAccWindowsADGroup_ImportBySAM(t *testing.T) {
	testAccADGroupPreCheck(t)

	sam := adGroupAccSAM("imp")
	name := adGroupAccName(sam)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADGroupDestroyed,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "windows_ad_group" "imp" {
  name             = %q
  scope            = "Global"
  category         = "Security"
  sam_account_name = %q
  description      = "importable"
}
`, name, sam),
			},
			{
				ResourceName:            "windows_ad_group.imp",
				ImportState:             true,
				ImportStateId:           sam,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"timeouts"},
			},
		},
	})
}

// TestAccWindowsADGroup_ImportByGUID — import by braced objectGUID; the state
// id normalises to the unbraced lowercase GUID.
func TestAccWindowsADGroup_ImportByGUID(t *testing.T) {
	testAccADGroupPreCheck(t)

	sam := adGroupAccSAM("igb")
	name := adGroupAccName(sam)
	var originalID string
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADGroupDestroyed,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "windows_ad_group" "igb" {
  name             = %q
  scope            = "Global"
  category         = "Security"
  sam_account_name = %q
}
`, name, sam),
				Check: resource.TestCheckResourceAttrWith("windows_ad_group.igb", "id", func(v string) error { originalID = v; return nil }),
			},
			{
				ResourceName: "windows_ad_group.igb",
				ImportState:  true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					rs, ok := s.RootModule().Resources["windows_ad_group.igb"]
					if !ok {
						return "", fmt.Errorf("windows_ad_group.igb not in state")
					}
					// Braced form on purpose: import must normalise it.
					return "{" + rs.Primary.ID + "}", nil
				},
				ImportStateVerify: false,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith("windows_ad_group.igb", "id", func(v string) error {
						if v != originalID {
							return fmt.Errorf("imported id %q != applied id %q (braced GUID not normalised?)", v, originalID)
						}
						if !adGroupAccGUIDPattern.MatchString(v) {
							return fmt.Errorf("imported id %q is not an unbraced lowercase GUID", v)
						}
						return nil
					}),
					resource.TestCheckResourceAttr("windows_ad_group.igb", "sam_account_name", sam),
				),
			},
		},
	})
}

// TestAccWindowsADGroup_ImportByDN — import by distinguished name.
func TestAccWindowsADGroup_ImportByDN(t *testing.T) {
	testAccADGroupPreCheck(t)

	sam := adGroupAccSAM("idn")
	name := adGroupAccName(sam)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADGroupDestroyed,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "windows_ad_group" "idn" {
  name             = %q
  scope            = "Global"
  category         = "Security"
  sam_account_name = %q
  description      = "importable by dn"
}
`, name, sam),
			},
			{
				ResourceName: "windows_ad_group.idn",
				ImportState:  true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					rs, ok := s.RootModule().Resources["windows_ad_group.idn"]
					if !ok {
						return "", fmt.Errorf("windows_ad_group.idn not in state")
					}
					return rs.Primary.Attributes["distinguished_name"], nil
				},
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"timeouts"},
			},
		},
	})
}

// TestAccWindowsADGroup_ImportBySID — import by the group's SID; the
// state id is the objectGUID and a follow-up plan against the same
// configuration is empty.
func TestAccWindowsADGroup_ImportBySID(t *testing.T) {
	testAccADGroupPreCheck(t)

	sam := adGroupAccSAM("isd")
	name := adGroupAccName(sam)
	var originalID string
	cfg := fmt.Sprintf(`
resource "windows_ad_group" "isd" {
  name             = %q
  scope            = "Global"
  category         = "Security"
  sam_account_name = %q
  description      = "importable by sid"
}
`, name, sam)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADGroupDestroyed,
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith("windows_ad_group.isd", "id", func(v string) error { originalID = v; return nil }),
					resource.TestCheckResourceAttrSet("windows_ad_group.isd", "sid"),
				),
			},
			{
				ResourceName: "windows_ad_group.isd",
				ImportState:  true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					rs, ok := s.RootModule().Resources["windows_ad_group.isd"]
					if !ok {
						return "", fmt.Errorf("windows_ad_group.isd not in state")
					}
					sid := rs.Primary.Attributes["sid"]
					if sid == "" {
						return "", fmt.Errorf("windows_ad_group.isd has no sid attribute to import by")
					}
					return sid, nil
				},
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"timeouts"},
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith("windows_ad_group.isd", "id", func(v string) error {
						if originalID == "" {
							return fmt.Errorf("originalID was empty; step1 capture failed")
						}
						if v != originalID {
							return fmt.Errorf("imported id %q != applied id %q (SID import must land on the objectGUID)", v, originalID)
						}
						if !adGroupAccGUIDPattern.MatchString(v) {
							return fmt.Errorf("imported id %q is not an unbraced lowercase GUID", v)
						}
						return nil
					}),
					resource.TestCheckResourceAttr("windows_ad_group.isd", "sam_account_name", sam),
				),
			},
			{
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

// TestAccWindowsADGroup_DriftAndDisappearance — an out-of-band attribute
// change surfaces as a non-empty plan (drift reconverges on apply), and an
// out-of-band delete surfaces as a recreation plan. The out-of-band writes
// go through a second winclient built from the same environment (the only
// way to simulate drift).
func TestAccWindowsADGroup_DriftAndDisappearance(t *testing.T) {
	testAccADGroupPreCheck(t)

	sam := adGroupAccSAM("dft")
	name := adGroupAccName(sam)
	cfg := fmt.Sprintf(`
resource "windows_ad_group" "drift" {
  name             = %q
  scope            = "Global"
  category         = "Security"
  sam_account_name = %q
  description      = "managed"
}
`, name, sam)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckADGroupDestroyed,
		Steps: []resource.TestStep{
			{Config: cfg},
			{
				PreConfig: func() {
					c := accADGroupClient(t)
					ctx := context.Background()
					prior, err := c.Read(ctx, sam)
					if err != nil || prior == nil {
						t.Fatalf("out-of-band read: prior=%v err=%v", prior, err)
					}
					input := adGroupAccInputFromState(prior)
					input.Description = "tampered-out-of-band"
					if _, err := c.Update(ctx, prior.ID, prior, input); err != nil {
						t.Fatalf("out-of-band update: %v", err)
					}
				},
				Config:             cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{Config: cfg},
			{
				PreConfig: func() {
					c := accADGroupClient(t)
					if err := c.Delete(context.Background(), sam); err != nil {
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

// TestAccWindowsADGroup_AlreadyExists — creating a group whose
// sAMAccountName is already taken (created out-of-band through the raw
// winclient) fails with a typed already_exists error carrying a
// terraform import hint; no duplicate state is persisted (the apply
// errors before anything is created by Terraform).
func TestAccWindowsADGroup_AlreadyExists(t *testing.T) {
	testAccADGroupPreCheck(t)

	sam := adGroupAccSAM("aex")
	name := adGroupAccName(sam)

	client := accADGroupClient(t)
	pre, err := client.Create(context.Background(), winclient.ADGroupInput{
		Name:           name,
		Scope:          "Global",
		SamAccountName: &sam,
		Description:    "pre-existing out-of-band group",
	})
	if err != nil || pre == nil {
		t.Fatalf("out-of-band pre-create: state=%v err=%v", pre, err)
	}
	defer func() {
		if derr := client.Delete(context.Background(), pre.ID); derr != nil {
			t.Logf("already-exists cleanup delete %q: %v", pre.ID, derr)
		}
	}()

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "windows_ad_group" "dup" {
  name             = %q
  scope            = "Global"
  category         = "Security"
  sam_account_name = %q
}
`, name, sam),
				ExpectError: regexp.MustCompile(`(?i)already_exists|already exists`),
			},
		},
	})
}
