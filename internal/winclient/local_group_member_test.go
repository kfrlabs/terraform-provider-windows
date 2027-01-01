// Package winclient — unit tests for LocalGroupMemberClient.
//
// These tests stub the package-level runPowerShell seam to inject scripted
// stdout/stderr/error triples, following the same pattern as
// local_group_client_impl_test.go.
//
// Edge cases covered (aligned with spec EC-* identifiers):
//
//	EC-1  Duplicate membership at Create        → ErrLocalGroupMemberAlreadyExists
//	EC-2  Group not found at Create             → ErrLocalGroupMemberGroupNotFound
//	EC-3  Member identity unresolvable          → ErrLocalGroupMemberUnresolvable
//	EC-4  Drift: membership removed externally  → Get returns (nil, nil)
//	EC-5  Drift: group deleted externally       → List/Get returns GroupNotFound error
//	EC-6  Orphaned AD SID — CIM fallback (tier2, #561)
//	EC-6  Orphaned AD SID — net localgroup fallback (tier3)
//	EC-6  All fallbacks fail → enumeration_failed error (#561; previously
//	      empty slice, no error — that collapse removed state on a total
//	      read failure)
//	EC-7  SID case-insensitive match in Get
//	EC-8  Permission denied on Add
//	      malformed group/member SID → invalid_input before dialing; WQL-escaped group SID in tier 2/3 -Filter (#631)
//	      resolveMemberSID: 5 input formats (DOMAIN\u, MACHINE\u, u, u@d, S-1-5-… SID validation + existence probe, F01)
//	      nil Get after Add → hard member_unresolvable error, never a minimal-state fallback (F01)
//	      Remove: success, idempotent (member/group not found), permission denied
//	      normalizePrincipalSource: all enum values including integer forms
//	      mapLGMKind: all known + unknown strings
//	      LocalGroupMemberError: Error, Unwrap, Is, New, IsLocalGroupMemberError, sentinels
//	      runLGMEnvelope: context cancellation, transport error, no JSON, malformed JSON
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// lgm helpers (supplement helpers from local_group_client_impl_test.go)
// ---------------------------------------------------------------------------

// lgmNewClient creates a LocalGroupMemberClient wrapping the shared LG test client.
func lgmNewClient(t *testing.T) *LocalGroupMemberClient {
	t.Helper()
	return NewLocalGroupMemberClient(newLGTestClient(t))
}

// lgmListRespData builds the "data" payload for a List response.
// members is a slice of map[string]any with keys SID, Name, PrincipalSource.
func lgmListRespData(tier string, members []map[string]any) map[string]any {
	if members == nil {
		members = []map[string]any{}
	}
	return map[string]any{
		"tier":    tier,
		"members": members,
	}
}

// lgmMemberEntry builds a single member map for lgmListRespData.
func lgmMemberEntry(sid, name, source string) map[string]any {
	return map[string]any{
		"SID":             sid,
		"Name":            name,
		"PrincipalSource": source,
	}
}

// lgmSIDRespData builds the data payload for resolveMemberSID response.
func lgmSIDRespData(sid string) map[string]any {
	return map[string]any{"sid": sid}
}

// lgmAddedRespData builds the data payload for addMember response.
func lgmAddedRespData() map[string]any {
	return map[string]any{"added": true}
}

// lgmRemovedRespData builds the data payload for Remove response.
func lgmRemovedRespData() map[string]any {
	return map[string]any{"removed": true}
}

// ---------------------------------------------------------------------------
// LocalGroupMemberError — type tests
// ---------------------------------------------------------------------------

func TestLocalGroupMemberError_ErrorAndUnwrap(t *testing.T) {
	cause := errors.New("underlying-ssh-error")
	e := NewLocalGroupMemberError(
		LocalGroupMemberErrorPermission,
		"access denied",
		cause,
		map[string]string{"host": "win01", "operation": "add"},
	)
	if !errors.Is(e, cause) {
		t.Error("Unwrap() did not return underlying cause")
	}
	msg := e.Error()
	if !strings.Contains(msg, "permission_denied") {
		t.Errorf("Error() missing kind: %q", msg)
	}
	if !strings.Contains(msg, "access denied") {
		t.Errorf("Error() missing message: %q", msg)
	}
	if !strings.Contains(msg, "underlying-ssh-error") {
		t.Errorf("Error() missing cause: %q", msg)
	}

	// No-cause variant must not leak "<nil>".
	e2 := NewLocalGroupMemberError(LocalGroupMemberErrorGroupNotFound, "gone", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("no-cause Error() leaks <nil>: %q", e2.Error())
	}
}

func TestLocalGroupMemberError_Is_And_IsLocalGroupMemberError(t *testing.T) {
	e := NewLocalGroupMemberError(LocalGroupMemberErrorAlreadyExists, "dup", nil, nil)

	// errors.Is with matching sentinel.
	if !errors.Is(e, ErrLocalGroupMemberAlreadyExists) {
		t.Error("errors.Is(ErrLocalGroupMemberAlreadyExists) should be true")
	}
	// errors.Is with non-matching sentinel.
	if errors.Is(e, ErrLocalGroupMemberGroupNotFound) {
		t.Error("errors.Is across kinds must not match")
	}
	// IsLocalGroupMemberError helper.
	if !IsLocalGroupMemberError(e, LocalGroupMemberErrorAlreadyExists) {
		t.Error("IsLocalGroupMemberError() should be true for matching kind")
	}
	if IsLocalGroupMemberError(errors.New("plain"), LocalGroupMemberErrorAlreadyExists) {
		t.Error("IsLocalGroupMemberError() on plain error must be false")
	}
	// Is() against non-*LocalGroupMemberError.
	if e.Is(errors.New("plain")) {
		t.Error("Is() against non-LocalGroupMemberError must be false")
	}
}

func TestLocalGroupMemberError_Sentinels(t *testing.T) {
	sentinels := []*LocalGroupMemberError{
		ErrLocalGroupMemberGroupNotFound,
		ErrLocalGroupMemberAlreadyExists,
		ErrLocalGroupMemberUnresolvable,
		ErrLocalGroupMemberNotFound,
		ErrLocalGroupMemberPermission,
		ErrLocalGroupMemberEnumerationFailed,
		ErrLocalGroupMemberUnsupportedOnDC,
		ErrLocalGroupMemberInvalidInput,
		ErrLocalGroupMemberUnknown,
	}
	kinds := []LocalGroupMemberErrorKind{
		LocalGroupMemberErrorGroupNotFound,
		LocalGroupMemberErrorAlreadyExists,
		LocalGroupMemberErrorUnresolvable,
		LocalGroupMemberErrorNotFound,
		LocalGroupMemberErrorPermission,
		LocalGroupMemberErrorEnumerationFailed,
		LocalGroupMemberErrorUnsupportedOnDC,
		LocalGroupMemberErrorInvalidInput,
		LocalGroupMemberErrorUnknown,
	}
	for i, s := range sentinels {
		if s.Kind != string(kinds[i]) {
			t.Errorf("sentinel[%d] kind = %q, want %q", i, s.Kind, kinds[i])
		}
	}
}

// ---------------------------------------------------------------------------
// mapLGMKind — pure helper
// ---------------------------------------------------------------------------

func TestMapLGMKind(t *testing.T) {
	cases := map[string]LocalGroupMemberErrorKind{
		"group_not_found":                  LocalGroupMemberErrorGroupNotFound,
		"member_already_exists":            LocalGroupMemberErrorAlreadyExists,
		"member_unresolvable":              LocalGroupMemberErrorUnresolvable,
		"member_not_found":                 LocalGroupMemberErrorNotFound,
		"permission_denied":                LocalGroupMemberErrorPermission,
		"enumeration_failed":               LocalGroupMemberErrorEnumerationFailed,
		"unsupported_on_domain_controller": LocalGroupMemberErrorUnsupportedOnDC,
		"invalid_input":                    LocalGroupMemberErrorInvalidInput,
		"unknown":                          LocalGroupMemberErrorUnknown,
		"":                                 LocalGroupMemberErrorUnknown,
		"totally_unknown_kind":             LocalGroupMemberErrorUnknown,
	}
	for in, want := range cases {
		if got := mapLGMKind(in); got != want {
			t.Errorf("mapLGMKind(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---------------------------------------------------------------------------
// normalizePrincipalSource — pure helper
// ---------------------------------------------------------------------------

func TestNormalizePrincipalSource(t *testing.T) {
	cases := []struct{ in, want string }{
		{"Local", "Local"},
		{"1", "Local"},
		{"ActiveDirectory", "ActiveDirectory"},
		{"2", "ActiveDirectory"},
		{"MicrosoftAccount", "MicrosoftAccount"},
		{"4", "MicrosoftAccount"},
		{"AzureAD", "AzureAD"},
		{"8", "AzureAD"},
		{"Unknown", "Unknown"},
		{"0", "Unknown"},
		{"", "Unknown"},
		{"garbage", "Unknown"},
	}
	for _, tc := range cases {
		got := normalizePrincipalSource(tc.in)
		if got != tc.want {
			t.Errorf("normalizePrincipalSource(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// runLGMEnvelope — transport/envelope error paths
// ---------------------------------------------------------------------------

func TestRunLGMEnvelope_ContextCancelled(t *testing.T) {
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", context.Canceled
	})
	defer restore()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	mc := lgmNewClient(t)
	err := mc.Remove(ctx, "S-1-5-32-544", "S-1-5-21-1-2-3-500", false)
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnknown) {
		t.Errorf("cancelled ctx should yield unknown error, got %v", err)
	}
	if !strings.Contains(err.Error(), "timed out or was cancelled") {
		t.Errorf("error should mention cancellation: %v", err)
	}
}

func TestRunLGMEnvelope_TransportError(t *testing.T) {
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "junk", "stderr-junk", errors.New("ssh: tcp reset")
	})
	defer restore()

	mc := lgmNewClient(t)
	err := mc.Remove(context.Background(), "S-1-5-32-544", "S-1-5-21-1-2-3-500", false)
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnknown) {
		t.Errorf("transport error should yield unknown, got %v", err)
	}
	var lgme *LocalGroupMemberError
	if !errors.As(err, &lgme) {
		t.Fatal("expected *LocalGroupMemberError")
	}
	if lgme.Context["host"] != "winlg01" {
		t.Errorf("context[host] = %q, want winlg01", lgme.Context["host"])
	}
}

func TestRunLGMEnvelope_NoJSONOutput(t *testing.T) {
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "no JSON here\nplain text\n", "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	err := mc.Remove(context.Background(), "S-1-5-32-544", "S-1-5-21-1-2-3-500", false)
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnknown) {
		t.Errorf("no JSON should yield unknown, got %v", err)
	}
}

func TestRunLGMEnvelope_MalformedJSON(t *testing.T) {
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "{not-valid-json\n", "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	err := mc.Remove(context.Background(), "S-1-5-32-544", "S-1-5-21-1-2-3-500", false)
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnknown) {
		t.Errorf("malformed JSON should yield unknown, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// List — tier1 (primary), tier2 (WMI), tier3 (net localgroup), all-failed
// ---------------------------------------------------------------------------

func TestLGMList_Primary_HappyPath(t *testing.T) {
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, lgmListRespData("primary", []map[string]any{
			lgmMemberEntry("S-1-5-21-100-200-300-500", "DOMAIN\\alice", "ActiveDirectory"),
			lgmMemberEntry("S-1-5-21-100-200-300-501", "WIN01\\bob", "Local"),
		})), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	members, err := mc.List(context.Background(), "S-1-5-32-544")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(members) != 2 {
		t.Fatalf("expected 2 members, got %d", len(members))
	}
	if members[0].MemberSID != "S-1-5-21-100-200-300-500" {
		t.Errorf("members[0].MemberSID = %q", members[0].MemberSID)
	}
	if members[0].MemberName != "DOMAIN\\alice" {
		t.Errorf("members[0].MemberName = %q", members[0].MemberName)
	}
	if members[0].PrincipalSource != "ActiveDirectory" {
		t.Errorf("members[0].PrincipalSource = %q", members[0].PrincipalSource)
	}
	if members[0].GroupSID != "S-1-5-32-544" {
		t.Errorf("members[0].GroupSID = %q, want S-1-5-32-544", members[0].GroupSID)
	}
}

func TestLGMList_Empty(t *testing.T) {
	// Confirmed-empty pin (#561): a tier that authoritatively reports no
	// members (tier1 primary, empty) still yields ([], nil) — distinct
	// from the all-tiers-failed enumeration_failed error.
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, lgmListRespData("primary", nil)), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	members, err := mc.List(context.Background(), "S-1-5-32-544")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(members) != 0 {
		t.Errorf("expected 0 members, got %d", len(members))
	}
}

func TestLGMList_CIMFallback_EC6(t *testing.T) {
	// EC-6: orphaned SID — tier2 CIM fallback (#561 replaced the WMI tier).
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, lgmListRespData("cim", []map[string]any{
			lgmMemberEntry("S-1-5-21-100-200-300-9999", "S-1-5-21-100-200-300-9999", "Unknown"),
		})), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	members, err := mc.List(context.Background(), "S-1-5-32-544")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(members) != 1 {
		t.Fatalf("expected 1 member, got %d", len(members))
	}
	if members[0].MemberSID != "S-1-5-21-100-200-300-9999" {
		t.Errorf("expected orphan SID, got %q", members[0].MemberSID)
	}
	if members[0].PrincipalSource != "Unknown" {
		t.Errorf("orphan member source = %q, want Unknown", members[0].PrincipalSource)
	}
}

func TestLGMList_NetLocalGroupFallback_EC6(t *testing.T) {
	// EC-6: tier3 net localgroup fallback.
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, lgmListRespData("net_localgroup", []map[string]any{
			lgmMemberEntry("S-1-5-21-100-200-300-500", "DOMAIN\\charlie", "Unknown"),
		})), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	members, err := mc.List(context.Background(), "S-1-5-32-544")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(members) != 1 {
		t.Errorf("expected 1 member, got %d", len(members))
	}
}

func TestLGMList_AllFallbacksFail_EC6(t *testing.T) {
	// EC-6/#561: all tiers fail → enumeration_failed error, never an empty
	// slice. The stub mirrors the real script: Get-LgmMembers returns
	// allFailed and the List script emits Emit-Err 'enumeration_failed'
	// with the joined per-tier messages.
	const tierMsg = "all member enumeration tiers failed for SID S-1-5-32-544; " +
		"tier1(Get-LocalGroupMember): tier1 boom; tier2(CIM): tier2 boom; tier3(net localgroup): tier3 boom"
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgErr(t, "enumeration_failed", tierMsg), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	members, err := mc.List(context.Background(), "S-1-5-32-544")
	if err == nil {
		t.Fatalf("all-failed must return an error, got members=%v err=nil", members)
	}
	if members != nil {
		t.Errorf("all-failed List members = %v, want nil (not an empty slice)", members)
	}
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorEnumerationFailed) {
		t.Errorf("all-failed List kind = %v, want enumeration_failed", err)
	}
	if !errors.Is(err, ErrLocalGroupMemberEnumerationFailed) {
		t.Errorf("errors.Is(err, ErrLocalGroupMemberEnumerationFailed) = false: %v", err)
	}
	if !strings.Contains(err.Error(), "tier2(CIM): tier2 boom") ||
		!strings.Contains(err.Error(), "tier3(net localgroup): tier3 boom") {
		t.Errorf("enumeration_failed error must carry the per-tier messages, got %q", err.Error())
	}

	// Get must surface the same typed error, never (nil, nil) — a swallowed
	// failure here is what removed state as membership-absent (#561).
	state, err := mc.Get(context.Background(), "S-1-5-32-544", "S-1-5-21-100-200-300-500")
	if state != nil {
		t.Errorf("all-failed Get state = %+v, want nil", state)
	}
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorEnumerationFailed) {
		t.Errorf("all-failed Get kind = %v, want enumeration_failed (not (nil, nil))", err)
	}
}

// TestLGMList_Script561 pins the #561 script shape: CIM tiers replace the
// dead WMI cmdlets (unavailable on PowerShell 7) — Tier 2 via REFERENCES
// OF the Win32_Group key path with property-first reference parsing and a
// loud unparseable throw — tier 3 checks the net exit code immediately
// and requires the member separator line, every tier failure is captured,
// the all-fail collapse returns allFailed with joined tier messages, and
// the member List script emits enumeration_failed for it.
func TestLGMList_Script561(t *testing.T) {
	// The legacy cmdlet name is built by concatenation so this test file
	// itself carries no literal match for the repo-wide grep guard.
	legacyWMI := "Get-" + "WmiObject"
	if strings.Contains(lgmMembersPsFunction, legacyWMI) {
		t.Errorf("lgmMembersPsFunction still contains %s (dead on pwsh 7)", legacyWMI)
	}
	// ASSOCIATORS returns endpoint instances (no PartComponent); the
	// Tier 2 query must be REFERENCES OF the group key path instead.
	if strings.Contains(lgmMembersPsFunction, `Get-CimInstance -Query "ASSOCIATORS OF`) {
		t.Error("lgmMembersPsFunction still queries ASSOCIATORS OF (endpoint instances, unparseable)")
	}
	for _, want := range []string{
		// Tier 2: group existence by SID, key-path construction from the
		// fetched object, and REFERENCES enumeration (association
		// instances — ASSOCIATORS would return endpoint objects with no
		// PartComponent to parse).
		`Get-CimInstance -ClassName Win32_Group -Filter "SID='$escGroupSID'"`,
		`$grp      = $grpCIM[0]`,
		`$escDom   = ([string]$grp.Domain).Replace('\','\\').Replace('"','\"')`,
		`$escName  = ([string]$grp.Name).Replace('\','\\').Replace('"','\"')`,
		`$grpPath  = 'Win32_Group.Domain="{0}",Name="{1}"' -f $escDom, $escName`,
		`Get-CimInstance -Query "REFERENCES OF {$grpPath} WHERE ResultClass = Win32_GroupUser Role = GroupComponent" -ErrorAction Stop`,
		`throw "Win32_Group key property empty for SID $GroupSID"`,
		// Tier 2 parser: property-first Domain/Name read, both-quote-style
		// reference regex fallback, loud throw when neither yields a name.
		`$pcProps -contains 'Domain'`,
		`$dom = [string]$pcRef.Domain`,
		`'\.Domain=["'']([^"'']+)["''],Name=["'']([^"'']+)["'']'`,
		`throw "unparseable Win32_GroupUser reference: $([string]$pcRef)"`,
		`tier = 'cim'`,
		// Tier 3 separator guard (#561 review): no separator line in the
		// net output is a tier failure, never an authoritative empty list.
		`$sawSeparator = $false`,
		`$sawSeparator = $true`,
		`if (-not $sawSeparator) { throw "net localgroup $grpName output contained no member separator line" }`,
		// Per-tier error capture.
		`$t1Err = $_`,
		`$t2Err = $_.Exception.Message`,
		`$t3Err = $_.Exception.Message`,
		// All-fail shape with joined tier messages.
		`allFailed = $true`,
		`tier1(Get-LocalGroupMember): $t1Msg`,
		`tier2(CIM): $t2Msg`,
		`tier3(net localgroup): $t3Msg`,
	} {
		if !strings.Contains(lgmMembersPsFunction, want) {
			t.Errorf("lgmMembersPsFunction missing %q", want)
		}
	}
	// Tier 3 name fallback is the second CIM Win32_Group lookup.
	if n := strings.Count(lgmMembersPsFunction, `Get-CimInstance -ClassName Win32_Group -Filter "SID='$escGroupSID'"`); n != 2 {
		t.Errorf("CIM Win32_Group-by-SID lookups (escaped) = %d, want 2 (tier2 + tier3 name fallback)", n)
	}
	// #631: the raw group SID must never be interpolated into a WQL
	// -Filter literal; only the WQL-escaped $escGroupSID may.
	if strings.Contains(lgmMembersPsFunction, `"SID='$GroupSID'"`) {
		t.Error("lgmMembersPsFunction still interpolates the raw $GroupSID into a WQL -Filter (#631)")
	}
	// Tier 3 must capture $LASTEXITCODE immediately after the net call,
	// before any other native/cmdlet can overwrite it.
	netIdx := strings.Index(lgmMembersPsFunction, "& net localgroup $grpName 2>&1")
	if netIdx < 0 {
		t.Fatal("lgmMembersPsFunction missing the net localgroup call")
	}
	rest := lgmMembersPsFunction[netIdx:]
	rest = rest[strings.Index(rest, "\n")+1:]
	nextLine := strings.TrimSpace(rest[:strings.Index(rest, "\n")])
	if nextLine != "$netExit = $LASTEXITCODE" {
		t.Errorf("line after net localgroup = %q, want %q (exit code checked immediately)", nextLine, "$netExit = $LASTEXITCODE")
	}
	if !strings.Contains(lgmMembersPsFunction, "if ($netExit -ne 0)") {
		t.Error("lgmMembersPsFunction missing the tier3 exit-code check")
	}

	// The member List wrapper script (captured through the stub) must map
	// allFailed to enumeration_failed ahead of the group_not_found branch,
	// carrying the tier message in both Message and Context.
	var script string
	restore := stubLGRun(func(_ context.Context, _ *Client, s string) (string, string, error) {
		script = s
		return lgErr(t, "enumeration_failed", "all tiers failed"), "", nil
	})
	defer restore()
	mc := lgmNewClient(t)
	_, _ = mc.List(context.Background(), "S-1-5-32-544")
	if strings.Contains(script, legacyWMI) {
		t.Errorf("captured List script still contains %s", legacyWMI)
	}
	for _, want := range []string{
		"$res.ContainsKey('allFailed')",
		"Emit-Err 'enumeration_failed' $res.message @{ group_sid = $gSID; tier = $res.tier; message = $res.message }",
		"Emit-Err 'group_not_found' $res.message @{ group_sid = $gSID }",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("captured List script missing %q", want)
		}
	}
	allFailedIdx := strings.Index(script, "enumeration_failed")
	notFoundIdx := strings.Index(script, "'group_not_found'")
	if allFailedIdx < 0 || notFoundIdx < 0 || allFailedIdx > notFoundIdx {
		t.Error("enumeration_failed branch must precede the group_not_found branch in the List script")
	}
}

// TestLGMList_Script656SIDFailClosed pins #656: tiers 2/3 must never emit
// the unresolved name as the SID. Tier 2 uses a SID-shaped Name directly
// (full SID regex, Name = bare SID) and otherwise throws naming the member
// so the tier catch captures it; tier 3 collects the non-blank lines
// after the separator and drops the last one positionally (the localized
// success footer on exit 0 — real net.exe output has no blank line
// before it), uses the same full SID regex, and throws on Translate
// failure.
func TestLGMList_Script656SIDFailClosed(t *testing.T) {
	sidRe := `'^S-\d+-\d+-\d+(-\d+)*$'`
	if n := strings.Count(lgmMembersPsFunction, sidRe); n != 2 {
		t.Errorf("full SID regex occurrences = %d, want 2 (tier2 + tier3)", n)
	}
	for _, want := range []string{
		`$nm -match '^S-\d+-\d+-\d+(-\d+)*$'`,
		`Name            = $memberName`,
		`throw "tier2(CIM): cannot translate member '$dn': $($_.Exception.Message)"`,
		`throw "tier3(net localgroup): cannot translate member '$name': $($_.Exception.Message)"`,
		`if (-not ($name -match '^S-\d+-\d+-\d+(-\d+)*$'))`,
	} {
		if !strings.Contains(lgmMembersPsFunction, want) {
			t.Errorf("lgmMembersPsFunction missing %q", want)
		}
	}
	// The partial tier-3 short-circuit ("^S-\d" prefix only) must be gone;
	// a name merely starting S-<digit> is not a SID and must be translated.
	if strings.Contains(lgmMembersPsFunction, `'^S-\d'`) {
		t.Error("lgmMembersPsFunction still contains the partial ^S-\\d short-circuit")
	}
	// No empty catch{} adjacent to a Translate in tiers 2/3: each Translate
	// must be followed (within its catch window) by a throw naming the member.
	if n := strings.Count(lgmMembersPsFunction, ".Translate("); n != 2 {
		t.Fatalf("Translate occurrences = %d, want 2 (tier2 + tier3)", n)
	}
	for offset := 0; ; {
		rel := strings.Index(lgmMembersPsFunction[offset:], ".Translate(")
		if rel < 0 {
			break
		}
		idx := offset + rel
		end := idx + 240
		if end > len(lgmMembersPsFunction) {
			end = len(lgmMembersPsFunction)
		}
		window := lgmMembersPsFunction[idx:end]
		if strings.Contains(window, "catch {}") {
			t.Errorf("empty catch{} adjacent to Translate at offset %d (#656)", idx)
		}
		if !strings.Contains(window, "throw ") {
			t.Errorf("Translate at offset %d is not followed by a throw (#656)", idx)
		}
		offset = idx + len(".Translate(")
	}
	// Tier 3 positional parse (#656 review, live LAB 203 capture): real
	// net.exe output has no blank line between the last member (or the
	// separator, for an empty group) and the localized success footer,
	// so tier 3 must collect the non-blank lines after the separator
	// (skipping blanks, never breaking on them) and drop the last
	// collected line positionally — on exit 0 the footer is always
	// last — before processing the rest as members.
	netIdx := strings.Index(lgmMembersPsFunction, "& net localgroup $grpName 2>&1")
	if netIdx < 0 {
		t.Fatal("lgmMembersPsFunction missing the net localgroup call")
	}
	tier3 := lgmMembersPsFunction[netIdx:]
	blankIdx := strings.Index(tier3, "if ($name -eq '')")
	if blankIdx < 0 {
		t.Fatal("tier3 missing the blank-name skip check")
	}
	blankLine := tier3[blankIdx:]
	if nl := strings.Index(blankLine, "\n"); nl >= 0 {
		blankLine = blankLine[:nl]
	}
	if !strings.Contains(blankLine, "{ continue }") {
		t.Errorf("tier3 blank line must be skipped with continue, got %q", blankLine)
	}
	if strings.Contains(blankLine, "break") {
		t.Errorf("tier3 blank line must not break (no blank separator in real net.exe output), got %q", blankLine)
	}
	if strings.Contains(tier3, "{ break }") {
		t.Error("tier3 must not break anywhere: parsing is positional (collect, drop last, process)")
	}
	collectIdx := strings.Index(tier3, "$names += $name")
	if collectIdx < 0 {
		t.Fatal("tier3 missing the post-separator name collection")
	}
	dropIdx := strings.Index(tier3, "$names.Count - 2")
	if dropIdx < 0 {
		t.Fatal("tier3 missing the positional last-line (footer) drop")
	}
	if !strings.Contains(tier3, "$names.Count -eq 1") {
		t.Error("tier3 drop must guard the footer-only (empty group) single-line case")
	}
	processIdx := strings.Index(tier3, "foreach ($name in $names)")
	if processIdx < 0 {
		t.Fatal("tier3 missing the member processing loop over the collected names")
	}
	if collectIdx > dropIdx {
		t.Errorf("tier3 must collect (%d) before dropping the last line (%d)", collectIdx, dropIdx)
	}
	if dropIdx > processIdx {
		t.Errorf("tier3 must drop the last line (%d) before processing members (%d)", dropIdx, processIdx)
	}
	// The localized English footer must never be matched: on a non-English
	// host it would otherwise be parsed as a phantom member (#656). Built
	// by concatenation so this file carries no literal footer either.
	footer := "The command " + "completed"
	if strings.Contains(lgmMembersPsFunction, footer) {
		t.Errorf("lgmMembersPsFunction still matches the English footer %q", footer)
	}
}

// TestLGMList_InvalidMemberSID656 pins the Go-side fail-closed check
// (#656): a tier returning a non-SID (the old unresolved-name artefact) or
// an empty SID must fail List with enumeration_failed naming the tier and
// the offending entry, preserving prior state, instead of persisting a
// bogus MemberSID.
func TestLGMList_InvalidMemberSID656(t *testing.T) {
	cases := []struct {
		name       string
		tier       string
		sid        string
		memberName string
	}{
		{"nameAsSID", "cim", `DOMAIN\user`, `DOMAIN\user`},
		{"emptySID", "net_localgroup", "", `DOMAIN\user`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
				return lgOK(t, lgmListRespData(tc.tier, []map[string]any{
					lgmMemberEntry(tc.sid, tc.memberName, "Unknown"),
				})), "", nil
			})
			defer restore()

			mc := lgmNewClient(t)
			members, err := mc.List(context.Background(), "S-1-5-32-544")
			if err == nil {
				t.Fatalf("invalid member SID %q must fail List, got members=%v err=nil", tc.sid, members)
			}
			if members != nil {
				t.Errorf("invalid member SID List members = %v, want nil", members)
			}
			if !IsLocalGroupMemberError(err, LocalGroupMemberErrorEnumerationFailed) {
				t.Errorf("invalid member SID kind = %v, want enumeration_failed", err)
			}
			if !errors.Is(err, ErrLocalGroupMemberEnumerationFailed) {
				t.Errorf("errors.Is(err, ErrLocalGroupMemberEnumerationFailed) = false: %v", err)
			}
			msg := err.Error()
			// The message %q-quotes the offending entry, so a backslash in
			// it renders escaped ("DOMAIN\\user"); Context below carries
			// the exact unescaped values.
			memberEscaped := strings.ReplaceAll(tc.memberName, `\`, `\\`)
			for _, want := range []string{tc.tier, memberEscaped, "re-import", "previously dropped"} {
				if !strings.Contains(msg, want) {
					t.Errorf("error must contain %q (tier + offending entry + re-import hint), got %q", want, msg)
				}
			}
			if tc.sid != "" {
				sidEscaped := strings.ReplaceAll(tc.sid, `\`, `\\`)
				if !strings.Contains(msg, sidEscaped) {
					t.Errorf("error must name the offending SID %q, got %q", tc.sid, msg)
				}
			}
			var lgme *LocalGroupMemberError
			if !errors.As(err, &lgme) {
				t.Fatalf("expected *LocalGroupMemberError, got %T", err)
			}
			if lgme.Context["tier"] != tc.tier {
				t.Errorf("context[tier] = %q, want %q", lgme.Context["tier"], tc.tier)
			}
			if lgme.Context["group_sid"] != "S-1-5-32-544" {
				t.Errorf("context[group_sid] = %q, want S-1-5-32-544", lgme.Context["group_sid"])
			}
			if lgme.Context["member_sid"] != tc.sid {
				t.Errorf("context[member_sid] = %q, want %q", lgme.Context["member_sid"], tc.sid)
			}
			if lgme.Context["member"] != tc.memberName {
				t.Errorf("context[member] = %q, want %q", lgme.Context["member"], tc.memberName)
			}
			if lgme.Context["host"] != "winlg01" {
				t.Errorf("context[host] = %q, want winlg01", lgme.Context["host"])
			}
		})
	}
}

// TestLGMList_GetInvalidMemberSID656 pins #656 at the Get level: Get
// delegates to List, so a name-as-SID envelope must surface
// enumeration_failed rather than (nil, nil) membership-absent.
func TestLGMList_GetInvalidMemberSID656(t *testing.T) {
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, lgmListRespData("cim", []map[string]any{
			lgmMemberEntry(`DOMAIN\user`, `DOMAIN\user`, "Unknown"),
		})), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	state, err := mc.Get(context.Background(), "S-1-5-32-544", "S-1-5-21-100-200-300-500")
	if state != nil {
		t.Errorf("Get state = %+v, want nil", state)
	}
	if err == nil {
		t.Fatal("Get with invalid member SID must error, not return (nil, nil)")
	}
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorEnumerationFailed) {
		t.Errorf("Get kind = %v, want enumeration_failed (not (nil, nil))", err)
	}
}

func TestLGMList_GroupNotFound_EC5(t *testing.T) {
	// EC-5: group SID not found → ErrLocalGroupMemberGroupNotFound.
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgErr(t, "group_not_found", "group S-1-5-32-9999 was not found"), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	_, err := mc.List(context.Background(), "S-1-5-32-9999")
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorGroupNotFound) {
		t.Errorf("EC-5: expected group_not_found, got %v", err)
	}
}

func TestLGMList_PermissionDenied(t *testing.T) {
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgErr(t, "permission_denied", "Access is denied"), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	_, err := mc.List(context.Background(), "S-1-5-32-544")
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorPermission) {
		t.Errorf("expected permission_denied, got %v", err)
	}
}

func TestLGMList_MalformedData(t *testing.T) {
	// Data field is present but not a valid lgmListData object.
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		b, _ := json.Marshal(map[string]any{"ok": true, "data": "not an object"})
		return string(b) + "\n", "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	_, err := mc.List(context.Background(), "S-1-5-32-544")
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnknown) {
		t.Errorf("malformed data should yield unknown error, got %v", err)
	}
}

func TestLGMList_MemberNameFallsBackToSID(t *testing.T) {
	// When Name is empty, MemberName should fall back to MemberSID (EC-6 orphan).
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, lgmListRespData("primary", []map[string]any{
			{"SID": "S-1-5-21-100-200-300-9999", "Name": "", "PrincipalSource": "Unknown"},
		})), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	members, err := mc.List(context.Background(), "S-1-5-32-544")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(members) == 0 {
		t.Fatal("expected at least 1 member")
	}
	if members[0].MemberName != "S-1-5-21-100-200-300-9999" {
		t.Errorf("empty Name should fall back to SID, got MemberName=%q", members[0].MemberName)
	}
}

// ---------------------------------------------------------------------------
// Get — happy path, EC-4 drift, EC-5 group gone, EC-7 case-insensitive SID
// ---------------------------------------------------------------------------

func TestLGMGet_HappyPath(t *testing.T) {
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, lgmListRespData("primary", []map[string]any{
			lgmMemberEntry("S-1-5-21-100-200-300-500", "DOMAIN\\alice", "ActiveDirectory"),
		})), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	state, err := mc.Get(context.Background(), "S-1-5-32-544", "S-1-5-21-100-200-300-500")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state == nil {
		t.Fatal("expected non-nil state")
	}
	if state.MemberSID != "S-1-5-21-100-200-300-500" {
		t.Errorf("MemberSID = %q", state.MemberSID)
	}
	if state.PrincipalSource != "ActiveDirectory" {
		t.Errorf("PrincipalSource = %q", state.PrincipalSource)
	}
}

func TestLGMGet_MemberAbsent_EC4(t *testing.T) {
	// EC-4: membership removed out-of-band → Get returns (nil, nil).
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, lgmListRespData("primary", []map[string]any{
			lgmMemberEntry("S-1-5-21-100-200-300-502", "DOMAIN\\second", "ActiveDirectory"),
		})), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	state, err := mc.Get(context.Background(), "S-1-5-32-544", "S-1-5-21-100-200-300-500")
	if err != nil {
		t.Fatalf("EC-4: expected (nil, nil), got err=%v", err)
	}
	if state != nil {
		t.Errorf("EC-4: expected nil state (member absent), got %+v", state)
	}
}

func TestLGMGet_GroupNotFound_EC5(t *testing.T) {
	// EC-5: group deleted → Get returns (nil, ErrLocalGroupMemberGroupNotFound).
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgErr(t, "group_not_found", "group not found"), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	state, err := mc.Get(context.Background(), "S-1-5-32-9999", "S-1-5-21-100-200-300-500")
	if err == nil {
		t.Fatal("EC-5: expected error, got nil")
	}
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorGroupNotFound) {
		t.Errorf("EC-5: expected group_not_found, got %v", err)
	}
	if state != nil {
		t.Error("EC-5: state must be nil when group not found")
	}
}

func TestLGMGet_SIDCaseInsensitive_EC7(t *testing.T) {
	// EC-7: SID comparison must be case-insensitive (strings.EqualFold).
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, lgmListRespData("primary", []map[string]any{
			lgmMemberEntry("S-1-5-21-100-200-300-500", "DOMAIN\\alice", "ActiveDirectory"),
		})), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	// Look up with lowercase SID — should still match via EqualFold.
	state, err := mc.Get(context.Background(), "S-1-5-32-544", "s-1-5-21-100-200-300-500")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state == nil {
		t.Fatal("EC-7: case-insensitive SID match failed — expected non-nil state")
	}
}

// ---------------------------------------------------------------------------
// resolveMemberSID — 5 identity formats + shortcut for S- prefix
// ---------------------------------------------------------------------------

func TestResolveMemberSID_SIDInputValidated_F01(t *testing.T) {
	// F01: an S-prefixed member is syntax/range-validated Go-side, then its
	// existence is probed on the target via a SecurityIdentifier
	// round-trip — one PS call returning the canonical SID.
	callCount := 0
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		callCount++
		return lgOK(t, lgmSIDRespData("S-1-5-21-100-200-300-500")), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	sid, err := mc.resolveMemberSID(context.Background(), "S-1-5-21-100-200-300-500")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sid != "S-1-5-21-100-200-300-500" {
		t.Errorf("SID = %q, want S-1-5-21-100-200-300-500", sid)
	}
	if callCount != 1 {
		t.Errorf("SID input must be probed with exactly 1 PS call, got %d", callCount)
	}
}

func TestResolveMemberSID_SIDSubAuthorityOverflow_F01(t *testing.T) {
	// F01 repro SID: each 9999999999 subauthority exceeds DWORD max, which
	// Windows would clamp to 4294967295 and store. Must be rejected Go-side
	// with EC-3 and zero PS calls.
	callCount := 0
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		callCount++
		return lgOK(t, lgmSIDRespData("S-1-5-21-100-200-300-500")), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	_, err := mc.resolveMemberSID(context.Background(), "S-1-5-21-9999999999-9999999999-9999999999-9999")
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnresolvable) {
		t.Fatalf("F01: expected member_unresolvable, got %v", err)
	}
	if callCount != 0 {
		t.Errorf("overflow SID must be rejected without any PS call, got %d calls", callCount)
	}
	var lgme *LocalGroupMemberError
	if errors.As(err, &lgme) {
		if lgme.Context["sub_type"] != "local" {
			t.Errorf("sub_type = %q, want local", lgme.Context["sub_type"])
		}
		if lgme.Context["member"] == "" || lgme.Context["host"] == "" {
			t.Errorf("context must carry member + host, got %+v", lgme.Context)
		}
	}
}

func TestResolveMemberSID_SIDMalformed_F01(t *testing.T) {
	// Structurally malformed SIDs are rejected Go-side with EC-3, no PS call.
	cases := []string{
		"S-1-5-xyz",                   // non-numeric subauthority
		"S-1-5-21-",                   // empty trailing subauthority
		"S-1-5",                       // no subauthority at all
		"S-999-5-21-500",              // revision out of range
		"S-1-5-21--500",               // empty middle subauthority
		"s-1-5-21-9999999999-1-2-500", // lowercase prefix still validated (overflow)
	}
	for _, in := range cases {
		callCount := 0
		restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			callCount++
			return lgOK(t, lgmSIDRespData("S-1-5-21-100-200-300-500")), "", nil
		})
		mc := lgmNewClient(t)
		_, err := mc.resolveMemberSID(context.Background(), in)
		restore()
		if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnresolvable) {
			t.Errorf("F01: input %q: expected member_unresolvable, got %v", in, err)
		}
		if callCount != 0 {
			t.Errorf("F01: input %q: malformed SID must not reach the target, got %d PS calls", in, callCount)
		}
	}
}

func TestResolveMemberSID_SIDWellFormedButUnresolvable_F01(t *testing.T) {
	// Syntactically valid SID that the target cannot translate to an
	// account (IdentityNotMapped) → EC-3 member_unresolvable from the probe.
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		b, _ := json.Marshal(map[string]any{
			"ok":      false,
			"kind":    "member_unresolvable",
			"message": "Some or all identity references could not be translated.",
			"context": map[string]string{"member": "S-1-5-21-1-2-3-9999", "sub_type": "local"},
		})
		return string(b) + "\n", "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	_, err := mc.resolveMemberSID(context.Background(), "S-1-5-21-1-2-3-9999")
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnresolvable) {
		t.Errorf("F01: expected member_unresolvable for nonexistent SID, got %v", err)
	}
}

func TestValidateMemberSIDSyntax_F01(t *testing.T) {
	valid := []string{
		"S-1-5-32-544",
		"S-1-5-21-100-200-300-500",
		"S-1-1-0",
		"S-1-5-18",
		"S-1-0x0-0",
	}
	for _, sid := range valid {
		if err := validateMemberSIDSyntax(sid); err != nil {
			t.Errorf("validateMemberSIDSyntax(%q) = %v, want nil", sid, err)
		}
	}
	invalid := []string{
		"S-1-5-21-9999999999-1-2-500", // F01 overflow
		"S-1-5-21-4294967296-1-2-500", // DWORD max + 1
		"S-1-5-xyz",
		"S-1-5-",
		"S-1-5",
		"X-1-5-32-544",   // bad prefix
		"S-256-5-32-544", // revision > 255
		"S-1-5-21--500",  // empty subauthority
		"S-1-5-21-500-",  // trailing dash
		"NOT-A-SID",
	}
	for _, sid := range invalid {
		if err := validateMemberSIDSyntax(sid); err == nil {
			t.Errorf("validateMemberSIDSyntax(%q) = nil, want error", sid)
		}
	}
	// 16 subauthorities exceed the 15 maximum.
	many := "S-1-5" + strings.Repeat("-1", 16)
	if err := validateMemberSIDSyntax(many); err == nil {
		t.Errorf("validateMemberSIDSyntax(16 subauthorities) = nil, want error")
	}
	// DWORD max itself is accepted.
	if err := validateMemberSIDSyntax("S-1-5-21-4294967295-4294967295-4294967295-9999"); err != nil {
		t.Errorf("DWORD-max subauthorities must be valid, got %v", err)
	}
}

// TestLGMInvalidSID_InvalidInput631 pins #631 defence-in-depth layer 1:
// a malformed or quote-bearing group SID (and, on Get/Remove, member
// SID) derived from state or an import ID is rejected Go-side with
// invalid_input before any dial — the stub would happily answer, so a
// zero call count proves nothing reached the target. The quote-bearing
// payload is the criteria C2 example.
func TestLGMInvalidSID_InvalidInput631(t *testing.T) {
	const (
		goodGroup  = "S-1-5-32-544"
		goodMember = "S-1-5-21-100-200-300-500"
		quoteSID   = `S-1-5-32-544' OR Name='Administrators`
	)
	cases := []struct {
		name       string
		op         string
		call       func(mc *LocalGroupMemberClient) error
		groupSID   string // expected context[group_sid]
		memberSID  string // expected context[member_sid]; "" skips the member_sid check
		paramInMsg string
	}{
		{
			name: "ListQuoteEscalation", op: "list",
			call: func(mc *LocalGroupMemberClient) error {
				_, err := mc.List(context.Background(), quoteSID)
				return err
			},
			groupSID: quoteSID, paramInMsg: "group SID",
		},
		{
			name: "ListGroupNameNotSID", op: "list",
			call: func(mc *LocalGroupMemberClient) error {
				_, err := mc.List(context.Background(), "Administrators")
				return err
			},
			groupSID: "Administrators", paramInMsg: "group SID",
		},
		{
			name: "ListEmptyGroupSID", op: "list",
			call: func(mc *LocalGroupMemberClient) error {
				_, err := mc.List(context.Background(), "")
				return err
			},
			groupSID: "", paramInMsg: "group SID",
		},
		{
			name: "ListBackslashGroupSID", op: "list",
			call: func(mc *LocalGroupMemberClient) error {
				_, err := mc.List(context.Background(), `S-1-5-32-544\`)
				return err
			},
			groupSID: `S-1-5-32-544\`, paramInMsg: "group SID",
		},
		{
			name: "GetBadGroupSID", op: "get",
			call: func(mc *LocalGroupMemberClient) error {
				_, err := mc.Get(context.Background(), quoteSID, goodMember)
				return err
			},
			groupSID: quoteSID, memberSID: goodMember, paramInMsg: "group SID",
		},
		{
			name: "GetBadMemberSID", op: "get",
			call: func(mc *LocalGroupMemberClient) error {
				_, err := mc.Get(context.Background(), goodGroup, quoteSID)
				return err
			},
			groupSID: goodGroup, memberSID: quoteSID, paramInMsg: "member SID",
		},
		{
			name: "AddBadGroupSID", op: "add",
			call: func(mc *LocalGroupMemberClient) error {
				_, err := mc.Add(context.Background(), LocalGroupMemberInput{GroupSID: quoteSID, Member: "alice"})
				return err
			},
			groupSID: quoteSID, paramInMsg: "group SID",
		},
		{
			name: "RemoveBadGroupSID", op: "remove",
			call: func(mc *LocalGroupMemberClient) error {
				return mc.Remove(context.Background(), quoteSID, goodMember, false)
			},
			groupSID: quoteSID, memberSID: goodMember, paramInMsg: "group SID",
		},
		{
			name: "RemoveBadMemberSID", op: "remove",
			call: func(mc *LocalGroupMemberClient) error {
				return mc.Remove(context.Background(), goodGroup, `S-1-5-21-100-200-300-500' OR '1'='1`, false)
			},
			groupSID: goodGroup, memberSID: `S-1-5-21-100-200-300-500' OR '1'='1`, paramInMsg: "member SID",
		},
		{
			name: "RemoveOverflowGroupSID", op: "remove",
			call: func(mc *LocalGroupMemberClient) error {
				return mc.Remove(context.Background(), "S-1-5-32-4294967296", goodMember, false)
			},
			groupSID: "S-1-5-32-4294967296", memberSID: goodMember, paramInMsg: "group SID",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			callCount := 0
			restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
				callCount++
				return lgOK(t, lgmListRespData("primary", nil)), "", nil
			})
			defer restore()

			mc := lgmNewClient(t)
			err := tc.call(mc)
			if err == nil {
				t.Fatal("#631: malformed SID must fail, got nil error")
			}
			if callCount != 0 {
				t.Errorf("#631: malformed SID must be rejected without dialing, got %d PS calls", callCount)
			}
			if !IsLocalGroupMemberError(err, LocalGroupMemberErrorInvalidInput) {
				t.Errorf("#631: kind = %v, want invalid_input", err)
			}
			if !errors.Is(err, ErrLocalGroupMemberInvalidInput) {
				t.Errorf("#631: errors.Is(err, ErrLocalGroupMemberInvalidInput) = false: %v", err)
			}
			if !strings.Contains(err.Error(), tc.paramInMsg) {
				t.Errorf("#631: error must name the %q, got %q", tc.paramInMsg, err.Error())
			}
			var lgme *LocalGroupMemberError
			if !errors.As(err, &lgme) {
				t.Fatalf("#631: expected *LocalGroupMemberError, got %T", err)
			}
			if lgme.Context["group_sid"] != tc.groupSID {
				t.Errorf("#631: context[group_sid] = %q, want %q", lgme.Context["group_sid"], tc.groupSID)
			}
			if tc.memberSID != "" && lgme.Context["member_sid"] != tc.memberSID {
				t.Errorf("#631: context[member_sid] = %q, want %q", lgme.Context["member_sid"], tc.memberSID)
			}
			if lgme.Context["operation"] != tc.op {
				t.Errorf("#631: context[operation] = %q, want %q", lgme.Context["operation"], tc.op)
			}
			if lgme.Context["host"] != "winlg01" {
				t.Errorf("#631: context[host] = %q, want winlg01", lgme.Context["host"])
			}
		})
	}
}

// TestLGMValidSIDForms_Unchanged631 pins #631 criterion C3 at the
// validation boundary: legitimate SID forms already accepted by
// validateMemberSIDSyntax (the reused helper) keep reaching the target
// unchanged — well-known/builtin, SYSTEM, Everyone/NULL, capability,
// lowercase, hex identifier authority, and DWORD-max subauthorities.
// The stub answers an empty primary tier, so success + exactly one
// call proves validation passed the SID through.
func TestLGMValidSIDForms_Unchanged631(t *testing.T) {
	valid := []string{
		"S-1-5-32-544",   // BUILTIN\Administrators
		"S-1-5-32-555",   // BUILTIN\Remote Desktop Users
		"S-1-5-18",       // SYSTEM (single subauthority)
		"S-1-1-0",        // Everyone
		"S-1-0-0",        // NULL
		"S-1-15-2-1",     // capability SID authority
		"s-1-5-32-545",   // lowercase prefix (EC-7 forms)
		"S-1-0x5-32-544", // hex identifier authority (helper form)
		"S-1-5-21-4294967295-4294967295-4294967295-9999", // DWORD-max subauthority
	}
	for _, sid := range valid {
		callCount := 0
		restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			callCount++
			return lgOK(t, lgmListRespData("primary", nil)), "", nil
		})
		mc := lgmNewClient(t)
		members, err := mc.List(context.Background(), sid)
		restore()
		if err != nil {
			t.Errorf("#631: valid group SID %q must pass validation, got %v", sid, err)
			continue
		}
		if members == nil {
			t.Errorf("#631: valid group SID %q: members = nil, want empty slice", sid)
		}
		if callCount != 1 {
			t.Errorf("#631: valid group SID %q: got %d PS calls, want 1 (validation passed, dialed once)", sid, callCount)
		}
	}
}

// TestLGMAdd_MemberQuoteSID_Unresolvable631 pins the Add member-identity
// side of #631: the member argument is an identity (names/UPNs are
// legitimate), not a state SID, so a quote-bearing S-form member keeps the
// existing F01 path — syntax validation in resolveMemberSID rejects it as
// member_unresolvable with zero PS calls, never reaching a dial. This is
// deliberately distinct from the group-SID invalid_input above.
func TestLGMAdd_MemberQuoteSID_Unresolvable631(t *testing.T) {
	const quoteMember = `S-1-5-21-100-200-300-500' OR '1'='1`
	callCount := 0
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		callCount++
		return lgOK(t, lgmSIDRespData("S-1-5-21-100-200-300-500")), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	_, err := mc.Add(context.Background(), LocalGroupMemberInput{
		GroupSID: "S-1-5-32-544",
		Member:   quoteMember,
	})
	if err == nil {
		t.Fatal("#631: quote-bearing member SID must fail Add, got nil error")
	}
	if callCount != 0 {
		t.Errorf("#631: quote-bearing member SID must be rejected without dialing, got %d PS calls", callCount)
	}
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnresolvable) {
		t.Errorf("#631: Add member SID kind = %v, want member_unresolvable (F01 path, not invalid_input)", err)
	}
	if !errors.Is(err, ErrLocalGroupMemberUnresolvable) {
		t.Errorf("#631: errors.Is(err, ErrLocalGroupMemberUnresolvable) = false: %v", err)
	}
	var lgme *LocalGroupMemberError
	if !errors.As(err, &lgme) {
		t.Fatalf("#631: expected *LocalGroupMemberError, got %T", err)
	}
	if lgme.Context["member"] != quoteMember {
		t.Errorf("#631: context[member] = %q, want %q", lgme.Context["member"], quoteMember)
	}
}

// TestLGMScript631WQLEscaping pins #631 defence-in-depth layer 2: the
// WQL -Filter literals in tiers 2 and 3 use $escGroupSID (backslash
// escaped first, then the single quote — WQL rules), computed before
// tier 1, and no raw $GroupSID interpolation remains in a -Filter.
func TestLGMScript631WQLEscaping(t *testing.T) {
	escAssign := `$escGroupSID = ([string]$GroupSID).Replace('\','\\').Replace("'", "\'")`
	if !strings.Contains(lgmMembersPsFunction, escAssign) {
		t.Errorf("lgmMembersPsFunction missing WQL escape assignment %q (#631)", escAssign)
	}
	// Backslash must be escaped before the quote escape is added,
	// otherwise the backslash introduced for \' would be doubled.
	bsIdx := strings.Index(escAssign, `.Replace('\','\\')`)
	quoteIdx := strings.Index(escAssign, `.Replace("'", "\'")`)
	if bsIdx < 0 || quoteIdx < 0 || bsIdx > quoteIdx {
		t.Errorf("escape order in %q: backslash replace (@%d) must precede quote replace (@%d) (#631)", escAssign, bsIdx, quoteIdx)
	}
	escIdx := strings.Index(lgmMembersPsFunction, escAssign)
	filterNeedle := `Get-CimInstance -ClassName Win32_Group -Filter "SID='$escGroupSID'"`
	if n := strings.Count(lgmMembersPsFunction, filterNeedle); n != 2 {
		t.Errorf("escaped -Filter constructions = %d, want 2 (tier2 + tier3) (#631)", n)
	}
	if first := strings.Index(lgmMembersPsFunction, filterNeedle); first < 0 || escIdx > first {
		t.Errorf("#631: $escGroupSID must be assigned (%d) before the first -Filter use (%d)", escIdx, first)
	}
	if strings.Contains(lgmMembersPsFunction, `"SID='$GroupSID'"`) {
		t.Error("lgmMembersPsFunction still contains raw SID='$GroupSID' WQL interpolation (#631)")
	}
}

func TestResolveMemberSID_DomainBackslash(t *testing.T) {
	// DOMAIN\user format.
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, lgmSIDRespData("S-1-5-21-100-200-300-501")), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	sid, err := mc.resolveMemberSID(context.Background(), "DOMAIN\\jdoe")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sid != "S-1-5-21-100-200-300-501" {
		t.Errorf("SID = %q", sid)
	}
}

func TestResolveMemberSID_MachineBackslash(t *testing.T) {
	// MACHINE\user format.
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, lgmSIDRespData("S-1-5-21-100-200-300-502")), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	sid, err := mc.resolveMemberSID(context.Background(), "WIN01\\localuser")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sid != "S-1-5-21-100-200-300-502" {
		t.Errorf("SID = %q", sid)
	}
}

func TestResolveMemberSID_BareUsername(t *testing.T) {
	// bare "username" format (implicit local machine).
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, lgmSIDRespData("S-1-5-21-100-200-300-503")), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	sid, err := mc.resolveMemberSID(context.Background(), "localadmin")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sid != "S-1-5-21-100-200-300-503" {
		t.Errorf("SID = %q", sid)
	}
}

func TestResolveMemberSID_UPN(t *testing.T) {
	// user@domain.tld format.
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, lgmSIDRespData("S-1-5-21-100-200-300-504")), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	sid, err := mc.resolveMemberSID(context.Background(), "alice@corp.example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sid != "S-1-5-21-100-200-300-504" {
		t.Errorf("SID = %q", sid)
	}
}

func TestResolveMemberSID_Unresolvable_Local_EC3(t *testing.T) {
	// EC-3: member unresolvable (local sub_type).
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		b, _ := json.Marshal(map[string]any{
			"ok":      false,
			"kind":    "member_unresolvable",
			"message": "The user does not exist",
			"context": map[string]string{"member": "nosuchuser", "sub_type": "local"},
		})
		return string(b) + "\n", "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	_, err := mc.resolveMemberSID(context.Background(), "nosuchuser")
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnresolvable) {
		t.Errorf("EC-3: expected member_unresolvable, got %v", err)
	}
}

func TestResolveMemberSID_Unresolvable_Domain_EC10(t *testing.T) {
	// EC-10: member unresolvable (domain sub_type).
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		b, _ := json.Marshal(map[string]any{
			"ok":      false,
			"kind":    "member_unresolvable",
			"message": "The specified domain either does not exist or could not be contacted",
			"context": map[string]string{"member": "UNREACHABLE\\jdoe", "sub_type": "domain"},
		})
		return string(b) + "\n", "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	_, err := mc.resolveMemberSID(context.Background(), "UNREACHABLE\\jdoe")
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnresolvable) {
		t.Errorf("EC-10: expected member_unresolvable, got %v", err)
	}
	var lgme *LocalGroupMemberError
	if errors.As(err, &lgme) {
		if lgme.Context["sub_type"] != "domain" {
			t.Errorf("EC-10: sub_type = %q, want domain", lgme.Context["sub_type"])
		}
	}
}

func TestResolveMemberSID_UnexpectedDataShape(t *testing.T) {
	// PS returns OK but data.sid is missing.
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		b, _ := json.Marshal(map[string]any{"ok": true, "data": map[string]any{"not_sid": "value"}})
		return string(b) + "\n", "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	_, err := mc.resolveMemberSID(context.Background(), "someuser")
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnknown) {
		t.Errorf("missing sid field should yield unknown error, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Remove — success, idempotent (member not found, group not found), permission
// ---------------------------------------------------------------------------

func TestLGMRemove_Success(t *testing.T) {
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, lgmRemovedRespData()), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	err := mc.Remove(context.Background(), "S-1-5-32-544", "S-1-5-21-100-200-300-500", false)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestLGMRemove_MemberNotFound_Idempotent_EC4(t *testing.T) {
	// EC-4: PowerShell emits Emit-OK with note=member_not_found (idempotent).
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, map[string]any{"removed": true, "note": "member_not_found"}), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	err := mc.Remove(context.Background(), "S-1-5-32-544", "S-1-5-21-100-200-300-500", false)
	if err != nil {
		t.Errorf("EC-4: remove of absent member should succeed, got %v", err)
	}
}

func TestLGMRemove_GroupNotFound_Idempotent_EC5(t *testing.T) {
	// EC-5: PowerShell emits Emit-OK with note=group_not_found (idempotent).
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, map[string]any{"removed": true, "note": "group_not_found"}), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	err := mc.Remove(context.Background(), "S-1-5-32-9999", "S-1-5-21-100-200-300-500", false)
	if err != nil {
		t.Errorf("EC-5: remove from absent group should succeed, got %v", err)
	}
}

func TestLGMRemove_OrphanedSID_EC6(t *testing.T) {
	// EC-6: orphaned AD SID — Remove uses SID string directly so it succeeds.
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgOK(t, lgmRemovedRespData()), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	err := mc.Remove(context.Background(), "S-1-5-32-544", "S-1-5-21-100-200-300-9999", false)
	if err != nil {
		t.Errorf("EC-6: orphaned SID remove should succeed, got %v", err)
	}
}

func TestLGMRemove_PermissionDenied_EC8(t *testing.T) {
	// EC-8: permission denied on remove.
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		b, _ := json.Marshal(map[string]any{
			"ok":      false,
			"kind":    "permission_denied",
			"message": "Access is denied",
			"context": map[string]string{"group_sid": "S-1-5-32-544", "operation": "remove"},
		})
		return string(b) + "\n", "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	err := mc.Remove(context.Background(), "S-1-5-32-544", "S-1-5-21-100-200-300-500", false)
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorPermission) {
		t.Errorf("EC-8: expected permission_denied, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Add — success, EC-1 (duplicate), EC-2 (group not found during List),
//       EC-3 (unresolvable), EC-8 (permission), member-as-SID validation +
//       existence probe (F01), nil-Get hard error (F01),
//       principal source normalisation
// ---------------------------------------------------------------------------

// lgmAddSuccessSeq returns stub triples for a successful Add with a non-SID member:
//
//	call 1: resolveMemberSID → sid
//	call 2: List (pre-flight) → empty
//	call 3: addMember → {added: true}
//	call 4: Get → List → member entry
func lgmAddSuccessSeq(t *testing.T, memberSID, memberName, source string) [][3]any {
	t.Helper()
	return [][3]any{
		{lgOK(t, lgmSIDRespData(memberSID)), "", nil},
		{lgOK(t, lgmListRespData("primary", nil)), "", nil},
		{lgOK(t, lgmAddedRespData()), "", nil},
		{lgOK(t, lgmListRespData("primary", []map[string]any{lgmMemberEntry(memberSID, memberName, source)})), "", nil},
	}
}

func TestLGMAdd_HappyPath_DomainUser(t *testing.T) {
	const memberSID = "S-1-5-21-100-200-300-500"
	restore := stubLGSequence(lgmAddSuccessSeq(t, memberSID, "DOMAIN\\alice", "ActiveDirectory")...)
	defer restore()

	mc := lgmNewClient(t)
	state, err := mc.Add(context.Background(), LocalGroupMemberInput{
		GroupSID: "S-1-5-32-544",
		Member:   "DOMAIN\\alice",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state == nil {
		t.Fatal("expected non-nil state")
	}
	if state.MemberSID != memberSID {
		t.Errorf("MemberSID = %q, want %q", state.MemberSID, memberSID)
	}
	if state.MemberName != "DOMAIN\\alice" {
		t.Errorf("MemberName = %q", state.MemberName)
	}
	if state.PrincipalSource != "ActiveDirectory" {
		t.Errorf("PrincipalSource = %q", state.PrincipalSource)
	}
	if state.GroupSID != "S-1-5-32-544" {
		t.Errorf("GroupSID = %q", state.GroupSID)
	}
}

func TestLGMAdd_HappyPath_SIDInput(t *testing.T) {
	// SID member input: resolveMemberSID validates + probes existence (1 PS
	// call), then List (pre-flight), addMember, Get — 4 PS calls total.
	const memberSID = "S-1-5-21-100-200-300-500"
	seq := [][3]any{
		{lgOK(t, lgmSIDRespData(memberSID)), "", nil}, // existence probe
		{lgOK(t, lgmListRespData("primary", nil)), "", nil},
		{lgOK(t, lgmAddedRespData()), "", nil},
		{lgOK(t, lgmListRespData("primary", []map[string]any{lgmMemberEntry(memberSID, "WIN01\\Administrator", "Local")})), "", nil},
	}
	restore := stubLGSequence(seq...)
	defer restore()

	mc := lgmNewClient(t)
	state, err := mc.Add(context.Background(), LocalGroupMemberInput{
		GroupSID: "S-1-5-32-544",
		Member:   memberSID,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state.MemberSID != memberSID {
		t.Errorf("MemberSID = %q", state.MemberSID)
	}
}

func TestLGMAdd_SIDOverflowRejected_F01(t *testing.T) {
	// F01: overflow SID member is rejected at pre-resolution with EC-3 —
	// Add-LocalGroupMember is never reached (single PS call would be the
	// probe, but validation fails Go-side with zero calls).
	callCount := 0
	restore := stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		callCount++
		return lgOK(t, lgmAddedRespData()), "", nil
	})
	defer restore()

	mc := lgmNewClient(t)
	_, err := mc.Add(context.Background(), LocalGroupMemberInput{
		GroupSID: "S-1-5-32-544",
		Member:   "S-1-5-21-9999999999-9999999999-9999999999-9999",
	})
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnresolvable) {
		t.Fatalf("F01: expected member_unresolvable, got %v", err)
	}
	if callCount != 0 {
		t.Errorf("F01: overflow SID must be rejected with zero PS calls, got %d", callCount)
	}
}

func TestLGMAdd_HappyPath_UPN(t *testing.T) {
	const memberSID = "S-1-5-21-100-200-300-600"
	restore := stubLGSequence(lgmAddSuccessSeq(t, memberSID, "bob@corp.example.com", "ActiveDirectory")...)
	defer restore()

	mc := lgmNewClient(t)
	state, err := mc.Add(context.Background(), LocalGroupMemberInput{
		GroupSID: "S-1-5-32-544",
		Member:   "bob@corp.example.com",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state.MemberSID != memberSID {
		t.Errorf("MemberSID = %q", state.MemberSID)
	}
}

func TestLGMAdd_HappyPath_LocalUser(t *testing.T) {
	const memberSID = "S-1-5-21-100-200-300-700"
	restore := stubLGSequence(lgmAddSuccessSeq(t, memberSID, "WIN01\\localadmin", "Local")...)
	defer restore()

	mc := lgmNewClient(t)
	state, err := mc.Add(context.Background(), LocalGroupMemberInput{
		GroupSID: "S-1-5-32-544",
		Member:   "localadmin",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state.PrincipalSource != "Local" {
		t.Errorf("PrincipalSource = %q", state.PrincipalSource)
	}
}

func TestLGMAdd_Duplicate_EC1(t *testing.T) {
	// EC-1: pre-flight List finds existing member → ErrLocalGroupMemberAlreadyExists.
	const memberSID = "S-1-5-21-100-200-300-500"
	seq := [][3]any{
		// resolveMemberSID
		{lgOK(t, lgmSIDRespData(memberSID)), "", nil},
		// List (pre-flight) — member already present!
		{lgOK(t, lgmListRespData("primary", []map[string]any{
			lgmMemberEntry(memberSID, "DOMAIN\\alice", "ActiveDirectory"),
		})), "", nil},
		// No further calls — returns error immediately.
	}
	restore := stubLGSequence(seq...)
	defer restore()

	mc := lgmNewClient(t)
	_, err := mc.Add(context.Background(), LocalGroupMemberInput{
		GroupSID: "S-1-5-32-544",
		Member:   "DOMAIN\\alice",
	})
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorAlreadyExists) {
		t.Errorf("EC-1: expected member_already_exists, got %v", err)
	}
	var lgme *LocalGroupMemberError
	if errors.As(err, &lgme) {
		if !strings.Contains(lgme.Message, memberSID) {
			t.Errorf("EC-1: diagnostic should mention member SID: %q", lgme.Message)
		}
		if !strings.Contains(lgme.Message, "terraform import") {
			t.Errorf("EC-1: diagnostic should contain import hint: %q", lgme.Message)
		}
	}
}

func TestLGMAdd_Duplicate_EC1_CaseInsensitiveSID(t *testing.T) {
	// EC-1 + EC-7: duplicate detected even if SID case differs.
	const memberSID = "S-1-5-21-100-200-300-500"
	seq := [][3]any{
		{lgOK(t, lgmSIDRespData(memberSID)), "", nil},
		// List returns member with uppercase SID; resolvedSID is lowercase → EqualFold catches it.
		{lgOK(t, lgmListRespData("primary", []map[string]any{
			lgmMemberEntry(strings.ToUpper(memberSID), "DOMAIN\\alice", "ActiveDirectory"),
		})), "", nil},
	}
	restore := stubLGSequence(seq...)
	defer restore()

	mc := lgmNewClient(t)
	_, err := mc.Add(context.Background(), LocalGroupMemberInput{
		GroupSID: "S-1-5-32-544",
		Member:   "DOMAIN\\alice",
	})
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorAlreadyExists) {
		t.Errorf("EC-1+EC-7: expected member_already_exists with case-insensitive SID, got %v", err)
	}
}

func TestLGMAdd_GroupNotFound_EC2_DuringList(t *testing.T) {
	// EC-2: group not found during pre-flight List.
	seq := [][3]any{
		{lgOK(t, lgmSIDRespData("S-1-5-21-100-200-300-500")), "", nil},
		{lgErr(t, "group_not_found", "group not found"), "", nil},
	}
	restore := stubLGSequence(seq...)
	defer restore()

	mc := lgmNewClient(t)
	_, err := mc.Add(context.Background(), LocalGroupMemberInput{
		GroupSID: "S-1-5-32-9999",
		Member:   "DOMAIN\\alice",
	})
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorGroupNotFound) {
		t.Errorf("EC-2: expected group_not_found from List, got %v", err)
	}
}

func TestLGMAdd_EnumerationFailed_DuringList(t *testing.T) {
	// #561: total member-read failure during the Add pre-flight duplicate
	// check must fail loudly with enumeration_failed instead of proceeding
	// on a fabricated empty member list.
	seq := [][3]any{
		{lgOK(t, lgmSIDRespData("S-1-5-21-100-200-300-500")), "", nil},
		{lgErr(t, "enumeration_failed", "all member enumeration tiers failed; tier2(CIM): boom"), "", nil},
	}
	restore := stubLGSequence(seq...)
	defer restore()

	mc := lgmNewClient(t)
	state, err := mc.Add(context.Background(), LocalGroupMemberInput{
		GroupSID: "S-1-5-32-544",
		Member:   "DOMAIN\\alice",
	})
	if state != nil {
		t.Errorf("enumeration_failed during Add pre-check: state = %+v, want nil", state)
	}
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorEnumerationFailed) {
		t.Errorf("#561: expected enumeration_failed from List pre-check, got %v", err)
	}
}

func TestLGMAdd_MemberUnresolvable_EC3(t *testing.T) {
	// EC-3: resolveMemberSID fails → ErrLocalGroupMemberUnresolvable.
	seq := [][3]any{
		{lgErr(t, "member_unresolvable", "The user 'nosuchuser' was not found"), "", nil},
	}
	restore := stubLGSequence(seq...)
	defer restore()

	mc := lgmNewClient(t)
	_, err := mc.Add(context.Background(), LocalGroupMemberInput{
		GroupSID: "S-1-5-32-544",
		Member:   "nosuchuser",
	})
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnresolvable) {
		t.Errorf("EC-3: expected member_unresolvable, got %v", err)
	}
}

func TestLGMAdd_PermissionDenied_EC8(t *testing.T) {
	// EC-8: addMember returns permission_denied.
	const memberSID = "S-1-5-21-100-200-300-500"
	seq := [][3]any{
		{lgOK(t, lgmSIDRespData(memberSID)), "", nil},
		{lgOK(t, lgmListRespData("primary", nil)), "", nil},
		{lgErr(t, "permission_denied", "Access is denied"), "", nil},
	}
	restore := stubLGSequence(seq...)
	defer restore()

	mc := lgmNewClient(t)
	_, err := mc.Add(context.Background(), LocalGroupMemberInput{
		GroupSID: "S-1-5-32-544",
		Member:   "DOMAIN\\alice",
	})
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorPermission) {
		t.Errorf("EC-8: expected permission_denied, got %v", err)
	}
}

func TestLGMAdd_GetReturnsNil_HardError_F01(t *testing.T) {
	// F01: Get returns nil after a successful Add (stored SID differs from
	// the resolved SID, e.g. Windows clamped it) → hard
	// member_unresolvable error, never a minimal-state fallback.
	const memberSID = "S-1-5-21-100-200-300-500"
	seq := [][3]any{
		{lgOK(t, lgmSIDRespData(memberSID)), "", nil},
		{lgOK(t, lgmListRespData("primary", nil)), "", nil},
		{lgOK(t, lgmAddedRespData()), "", nil},
		{lgOK(t, lgmListRespData("primary", nil)), "", nil}, // Get→List returns empty → nil
	}
	restore := stubLGSequence(seq...)
	defer restore()

	mc := lgmNewClient(t)
	state, err := mc.Add(context.Background(), LocalGroupMemberInput{
		GroupSID: "S-1-5-32-544",
		Member:   "DOMAIN\\alice",
	})
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnresolvable) {
		t.Fatalf("F01: expected member_unresolvable hard error, got state=%+v err=%v", state, err)
	}
	if state != nil {
		t.Errorf("F01: state must be nil on post-Add verification failure, got %+v", state)
	}
	var lgme *LocalGroupMemberError
	if errors.As(err, &lgme) {
		if lgme.Context["member_sid"] != memberSID {
			t.Errorf("context[member_sid] = %q, want %q", lgme.Context["member_sid"], memberSID)
		}
		if lgme.Context["group_sid"] != "S-1-5-32-544" {
			t.Errorf("context[group_sid] = %q", lgme.Context["group_sid"])
		}
	}
}

func TestLGMAdd_PrincipalSourceNormalization(t *testing.T) {
	// Verify numeric PS enum value "1" (Local) is normalised to "Local".
	const memberSID = "S-1-5-21-100-200-300-777"
	seq := [][3]any{
		{lgOK(t, lgmSIDRespData(memberSID)), "", nil},
		{lgOK(t, lgmListRespData("primary", nil)), "", nil},
		{lgOK(t, lgmAddedRespData()), "", nil},
		{lgOK(t, lgmListRespData("primary", []map[string]any{
			{"SID": memberSID, "Name": "WIN01\\dave", "PrincipalSource": "1"}, // numeric Local
		})), "", nil},
	}
	restore := stubLGSequence(seq...)
	defer restore()

	mc := lgmNewClient(t)
	state, err := mc.Add(context.Background(), LocalGroupMemberInput{
		GroupSID: "S-1-5-32-544",
		Member:   "WIN01\\dave",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state.PrincipalSource != "Local" {
		t.Errorf("PrincipalSource = %q, want Local (numeric 1 → Local)", state.PrincipalSource)
	}
}

// Every member operation, group resolution included, refuses a domain
// controller and never reaches a cmdlet before the guard (#650).
func TestLocalGroupMemberDCGuard_AllOperations(t *testing.T) {
	const group, member = "S-1-5-32-544", "S-1-5-21-111-222-333-1001"
	cases := []struct {
		name   string
		marker string
		call   func(mc *LocalGroupMemberClient) error
	}{
		{"ResolveGroup", "Get-LocalGroup -Name", func(mc *LocalGroupMemberClient) error {
			_, err := ResolveGroup(context.Background(), mc.c, "Administrators")
			return err
		}},
		{"AddByName", "NTAccount($m)", func(mc *LocalGroupMemberClient) error {
			_, err := mc.Add(context.Background(), LocalGroupMemberInput{GroupSID: group, Member: "alice"})
			return err
		}},
		{"AddBySID", "SecurityIdentifier($sidStr)", func(mc *LocalGroupMemberClient) error {
			_, err := mc.Add(context.Background(), LocalGroupMemberInput{GroupSID: group, Member: member})
			return err
		}},
		{"AddCmdlet", "Add-LocalGroupMember -SID", func(mc *LocalGroupMemberClient) error {
			return mc.addMember(context.Background(), group, "alice")
		}},
		{"Get", "Get-LgmMembers $gSID", func(mc *LocalGroupMemberClient) error {
			_, err := mc.Get(context.Background(), group, member)
			return err
		}},
		{"List", "Get-LgmMembers $gSID", func(mc *LocalGroupMemberClient) error {
			_, err := mc.List(context.Background(), group)
			return err
		}},
		{"Remove", "Remove-LocalGroupMember -SID", func(mc *LocalGroupMemberClient) error {
			return mc.Remove(context.Background(), group, member, false)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mc := lgmNewClient(t)
			var scripts []string
			defer stubLGRun(func(_ context.Context, _ *Client, s string) (string, string, error) {
				scripts = append(scripts, s)
				return lgErr(t, "unsupported_on_domain_controller", "not supported on a domain controller"), "", nil
			})()

			err := tc.call(mc)
			unsupported := IsLocalGroupMemberError(err, LocalGroupMemberErrorUnsupportedOnDC) ||
				IsLocalGroupError(err, LocalGroupErrorUnsupportedOnDC)
			if !unsupported {
				t.Fatalf("expected unsupported_on_domain_controller, got %v", err)
			}
			if len(scripts) != 1 {
				t.Fatalf("expected the first script to be refused, ran %d", len(scripts))
			}
			guard := strings.Index(scripts[0], "windows_local_group_member is not supported on a domain controller")
			marker := strings.Index(scripts[0], tc.marker)
			if guard < 0 || marker < 0 || guard > marker {
				t.Errorf("guard (%d) must precede %q (%d)", guard, tc.marker, marker)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Last-administrator guard (#645) — script rendering + kind mapping
// ---------------------------------------------------------------------------

// TestLGMRemove_LastAdminGuardAdministratorsOnly pins C1/C2 rendering:
// removing from Administrators (S-1-5-32-544) carries the guard before the
// mutation by default and ships none with the opt-out; removal from any
// other group is never guarded.
func TestLGMRemove_LastAdminGuardAdministratorsOnly(t *testing.T) {
	cases := []struct {
		name      string
		groupSID  string
		unsafe    bool
		wantGuard bool
	}{
		{"AdministratorsDefaultGuarded", "S-1-5-32-544", false, true},
		{"AdministratorsLowercaseSIDGuarded", "s-1-5-32-544", false, true},
		{"AdministratorsUnsafeOmitsGuard", "S-1-5-32-544", true, false},
		{"OtherGroupNeverGuarded", "S-1-5-32-555", false, false},
		{"OtherGroupUnsafeStillUnguarded", "S-1-5-32-555", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mc := lgmNewClient(t)
			var script string
			defer stubLGRun(func(_ context.Context, _ *Client, s string) (string, string, error) {
				script = s
				return lgOK(t, lgmRemovedRespData()), "", nil
			})()

			err := mc.Remove(context.Background(), tc.groupSID, "S-1-5-21-100-200-300-1001", tc.unsafe)
			if err != nil {
				t.Fatalf("Remove() error = %v", err)
			}
			hasGuard := strings.Contains(script, "$__laTargetSID") && strings.Contains(script, "last_admin_guard")
			if hasGuard != tc.wantGuard {
				t.Errorf("guard present = %v, want %v\nscript:\n%s", hasGuard, tc.wantGuard, script)
			}
			if tc.wantGuard {
				for _, want := range []string{
					"Get-LocalGroupMember -SID $__laAdminSID",
					"'S-1-5-32-544'",
					"Get-LocalUser -SID $__laMSID",
					"sole remaining enabled local administrator",
					"unsafe_allow_last_admin_removal = true to proceed anyway",
				} {
					if !strings.Contains(script, want) {
						t.Errorf("script missing guard fragment %q", want)
					}
				}
				guardIdx := strings.Index(script, "$__laTargetSID =")
				mutIdx := strings.Index(script, "Remove-LocalGroupMember -SID")
				if guardIdx < 0 || mutIdx < 0 || guardIdx >= mutIdx {
					t.Errorf("guard (%d) must precede Remove-LocalGroupMember (%d)", guardIdx, mutIdx)
				}
			}
			if !strings.Contains(script, "Remove-LocalGroupMember -SID") {
				t.Error("script missing Remove-LocalGroupMember mutation")
			}
		})
	}
}

// TestLGMRemove_LastAdministratorKindMapping pins C5's kind plumbing for
// the group-member client.
func TestLGMRemove_LastAdministratorKindMapping(t *testing.T) {
	if got := mapLGMKind("last_administrator"); got != LocalGroupMemberErrorLastAdministrator {
		t.Errorf("mapLGMKind(last_administrator) = %q, want %q", got, LocalGroupMemberErrorLastAdministrator)
	}
	mc := lgmNewClient(t)
	defer stubLGRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lgErr(t, "last_administrator",
			"refusing to remove member from the Administrators group (S-1-5-32-544) 'alice' (SID: S-1-5-21-100-200-300-1001): it is the sole remaining enabled local administrator of the Administrators group (S-1-5-32-544). Set unsafe_allow_last_admin_removal = true to proceed anyway."), "", nil
	})()

	err := mc.Remove(context.Background(), "S-1-5-32-544", "S-1-5-21-100-200-300-1001", false)
	if !IsLocalGroupMemberError(err, LocalGroupMemberErrorLastAdministrator) {
		t.Fatalf("expected last_administrator, got: %v", err)
	}
	if !errors.Is(err, ErrLocalGroupMemberLastAdministrator) {
		t.Errorf("errors.Is(err, ErrLocalGroupMemberLastAdministrator) = false: %v", err)
	}
	for _, want := range []string{"alice", "S-1-5-21-100-200-300-1001", "Administrators", "S-1-5-32-544", "unsafe_allow_last_admin_removal"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("last_administrator diagnostic missing %q: %q", want, err.Error())
		}
	}
}
