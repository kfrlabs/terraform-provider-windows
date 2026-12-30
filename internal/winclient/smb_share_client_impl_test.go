// Package winclient — unit tests for SmbShareClient.
//
// These tests stub the package-level seam runSmbSharePowerShell to inject
// scripted stdout/stderr/err triples. They cover the edge cases from the
// windows_smb_share spec (issue #221):
//
//	EC-1  Share absent in Read           -> (nil, nil)
//	EC-2  Create on existing share       -> already_exists + import hint
//	EC-3  Share path missing             -> path_not_found
//	EC-4  Trustee unresolvable           -> principal_not_found
//	EC-5  Delete already absent          -> no-op, no error
//	EC-6  Admin/auchen share import      -> refused at the provider layer
//	EC-7  LanmanServer stopped           -> server_service_unavailable
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

func newSmbTestClient(t *testing.T) *Client {
	t.Helper()
	c, err := New(Config{
		Host:                  "win01",
		Username:              "u",
		Password:              "p",
		Timeout:               30 * time.Second,
		InsecureIgnoreHostKey: BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

// stubSmbRun replaces runSmbSharePowerShell for the duration of a test.
func stubSmbRun(fn func(ctx context.Context, c *Client, script string) (string, string, error)) func() {
	prev := runSmbSharePowerShell
	runSmbSharePowerShell = fn
	return func() { runSmbSharePowerShell = prev }
}

func smbOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("marshal ok: %v", err)
	}
	return string(b) + "\n"
}

func smbErr(t *testing.T, kind, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok":      false,
		"kind":    kind,
		"message": msg,
		"context": map[string]string{},
	})
	if err != nil {
		t.Fatalf("marshal err: %v", err)
	}
	return string(b) + "\n"
}

func fakeSmbData() map[string]any {
	return map[string]any{
		"found":                   true,
		"name":                    "Finance",
		"path":                    `D:\Shares\Finance`,
		"description":             "Finance share",
		"folder_enumeration_mode": "AccessBased",
		"caching_mode":            "None",
		"concurrent_user_limit":   0,
		"encrypt_data":            true,
		"special":                 false,
		"full_access":             []any{map[string]any{"name": `BUILTIN\Administrators`, "sid": "S-1-5-32-544"}},
		"change_access":           []any{},
		"read_access":             []any{map[string]any{"name": "Everyone", "sid": "S-1-1-0"}},
		"no_access":               []any{},
	}
}

// -----------------------------------------------------------------------------
// SmbShareError type
// -----------------------------------------------------------------------------

func TestSmbShareError_ErrorAndUnwrap(t *testing.T) {
	cause := errors.New("underlying")
	e := NewSmbShareError(SmbShareErrorAccessDenied, "denied", cause, map[string]string{"name": "Finance"})
	if !errors.Is(e, cause) {
		t.Error("Unwrap mismatch")
	}
	msg := e.Error()
	if !strings.Contains(msg, "permission_denied") || !strings.Contains(msg, "denied") || !strings.Contains(msg, "underlying") {
		t.Errorf("Error() unexpected: %q", msg)
	}
	e2 := NewSmbShareError(SmbShareErrorNotFound, "gone", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("no-cause Error leaks <nil>: %q", e2.Error())
	}
}

func TestSmbShareError_Is_And_IsSmbShareError(t *testing.T) {
	e := NewSmbShareError(SmbShareErrorNotFound, "x", nil, nil)
	if !errors.Is(e, ErrSmbShareNotFound) {
		t.Error("errors.Is(ErrSmbShareNotFound) should match by kind")
	}
	if errors.Is(e, ErrSmbShareAccessDenied) {
		t.Error("errors.Is across kinds should not match")
	}
	if !IsSmbShareError(e, SmbShareErrorNotFound) {
		t.Error("IsSmbShareError should match")
	}
	if IsSmbShareError(errors.New("plain"), SmbShareErrorNotFound) {
		t.Error("IsSmbShareError on plain error must be false")
	}
	if e.Is(errors.New("plain")) {
		t.Error("Is against non-SmbShareError should be false")
	}
}

func TestMapSmbShareKind(t *testing.T) {
	cases := map[string]SmbShareErrorKind{
		"not_found":                  SmbShareErrorNotFound,
		"already_exists":             SmbShareErrorAlreadyExists,
		"path_not_found":             SmbShareErrorPathNotFound,
		"permission_denied":          SmbShareErrorAccessDenied,
		"invalid_name":               SmbShareErrorInvalidName,
		"principal_not_found":        SmbShareErrorPrincipalNotFound,
		"server_service_unavailable": SmbShareErrorServerServiceUnavailable,
		"":                           SmbShareErrorUnknown,
		"weird_kind":                 SmbShareErrorUnknown,
	}
	for in, want := range cases {
		if got := mapSmbShareKind(in); got != want {
			t.Errorf("mapSmbShareKind(%q) = %q, want %q", in, got, want)
		}
	}
}

// -----------------------------------------------------------------------------
// ValidateSmbShareName / NormalizeSmbSharePath
// -----------------------------------------------------------------------------

func TestValidateSmbShareName(t *testing.T) {
	valid := []string{"Finance", "finance-data_2026", "S-1-5-32-544-data", strings.Repeat("a", 80)}
	for _, n := range valid {
		if err := ValidateSmbShareName(n); err != nil {
			t.Errorf("name %q should be valid, got %v", n, err)
		}
	}
	invalid := []string{
		"",
		strings.Repeat("a", 81),
		`a\b`, `a/b`, "a[b", "a]b", "a:b", "a|b", "a<b", "a>b",
		"a+b", "a=b", "a;b", "a,b", "a*b", "a?b", `a"b`,
		"a\x00b", "IPC$", "ipc$", "ADMIN$", "C$", "z$",
	}
	for _, n := range invalid {
		err := ValidateSmbShareName(n)
		if !IsSmbShareError(err, SmbShareErrorInvalidName) {
			t.Errorf("name %q should yield invalid_name, got %v", n, err)
		}
	}
}

func TestNormalizeSmbSharePath(t *testing.T) {
	got, err := NormalizeSmbSharePath(`D:\Shares\Finance\`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != `D:\Shares\Finance` {
		t.Errorf("trailing backslash not normalised: %q", got)
	}
	got, err = NormalizeSmbSharePath(`D:\`)
	if err != nil || got != `D:\` {
		t.Errorf("drive root must be preserved: %q, %v", got, err)
	}
	for _, p := range []string{`\\server\share`, `D:/Shares`, `relative\path`, `D:`, ``} {
		if _, err := NormalizeSmbSharePath(p); !IsSmbShareError(err, SmbShareErrorInvalidName) {
			t.Errorf("path %q should yield invalid_name, got %v", p, err)
		}
	}
}

// -----------------------------------------------------------------------------
// ValidateSmbShareSettings
// -----------------------------------------------------------------------------

func TestNormalizeSmbSharePath_RejectsForwardSlashes(t *testing.T) {
	for _, p := range []string{`D:\Shares/Sub`, `D:\Shares/`, `D:/Shares`} {
		if _, err := NormalizeSmbSharePath(p); !IsSmbShareError(err, SmbShareErrorInvalidName) {
			t.Errorf("path %q mixes or uses forward slashes and must yield invalid_name, got %v", p, err)
		}
	}
}

func TestValidateSmbShareSettings_Limits(t *testing.T) {
	s := SmbShareSettings{ConcurrentUserLimit: SmbShareMaxConcurrentUserLimit + 1}
	if err := ValidateSmbShareSettings(&s); !IsSmbShareError(err, SmbShareErrorInvalidName) {
		t.Errorf("concurrent_user_limit above UInt32 must yield invalid_name, got %v", err)
	}
	s = SmbShareSettings{Description: strings.Repeat("a", SmbShareMaxDescriptionLength+1)}
	if err := ValidateSmbShareSettings(&s); !IsSmbShareError(err, SmbShareErrorInvalidName) {
		t.Errorf("description above %d chars must yield invalid_name, got %v", SmbShareMaxDescriptionLength, err)
	}
}

func TestValidateSmbShareSettings_DuplicateAcrossSets(t *testing.T) {
	s := SmbShareSettings{FullAccess: []string{`BUILTIN\Administrators`}, ReadAccess: []string{`builtin\administrators`}}
	if err := ValidateSmbShareSettings(&s); !IsSmbShareError(err, SmbShareErrorInvalidName) {
		t.Errorf("case-insensitive duplicate should yield invalid_name, got %v", err)
	}
	// SID-aware: Everyone and its canonical SID are the same trustee.
	s = SmbShareSettings{FullAccess: []string{"Everyone"}, ReadAccess: []string{"S-1-1-0"}}
	if err := ValidateSmbShareSettings(&s); !IsSmbShareError(err, SmbShareErrorInvalidName) {
		t.Errorf("Everyone/S-1-1-0 duplicate should yield invalid_name, got %v", err)
	}
	// Same principal twice within one set is fine (sets cannot hold it twice).
	s = SmbShareSettings{FullAccess: []string{"Everyone"}}
	if err := ValidateSmbShareSettings(&s); err != nil {
		t.Errorf("single-set use should be valid, got %v", err)
	}
}

func TestValidateSmbShareSettings_EnumsAndLimit(t *testing.T) {
	s := SmbShareSettings{FolderEnumerationMode: "Bogus"}
	if err := ValidateSmbShareSettings(&s); !IsSmbShareError(err, SmbShareErrorInvalidName) {
		t.Errorf("bad folder_enumeration_mode should yield invalid_name, got %v", err)
	}
	s = SmbShareSettings{CachingMode: "Bogus"}
	if err := ValidateSmbShareSettings(&s); !IsSmbShareError(err, SmbShareErrorInvalidName) {
		t.Errorf("bad caching_mode should yield invalid_name, got %v", err)
	}
	s = SmbShareSettings{ConcurrentUserLimit: -1}
	if err := ValidateSmbShareSettings(&s); !IsSmbShareError(err, SmbShareErrorInvalidName) {
		t.Errorf("negative concurrent_user_limit should yield invalid_name, got %v", err)
	}
	s = SmbShareSettings{}
	if err := ValidateSmbShareSettings(&s); err != nil {
		t.Fatalf("empty settings should be valid, got %v", err)
	}
	if s.FolderEnumerationMode != SmbShareFolderEnumerationUnrestricted || s.CachingMode != SmbShareCachingManual {
		t.Errorf("empty enums should fall back to Windows defaults, got %+v", s)
	}
}

func TestSmbShareBroadPrincipal(t *testing.T) {
	for _, p := range []string{"Everyone", "everyone", "S-1-1-0", "Authenticated Users", "S-1-5-11"} {
		if !SmbShareBroadPrincipal(p) {
			t.Errorf("%q should be a broad principal", p)
		}
	}
	for _, p := range []string{`BUILTIN\Administrators`, "S-1-5-32-544", "DOMAIN\\user", "", "S-1-1-1"} {
		if SmbShareBroadPrincipal(p) {
			t.Errorf("%q should not be a broad principal", p)
		}
	}
}

// TestValidateSmbShareSettings_UnknownSIDIsDistinct pins the F04 mirror
// case: S-1-1-1 is not Everyone's SID (that is S-1-1-0) and resolves to
// nothing on the host, so Everyone + S-1-1-1 must NOT be flagged as a
// cross-set duplicate at plan time. The host rejects the unknown SID at
// apply time with principal_not_found instead.
func TestValidateSmbShareSettings_UnknownSIDIsDistinct(t *testing.T) {
	s := SmbShareSettings{FullAccess: []string{"Everyone"}, ReadAccess: []string{"S-1-1-1"}}
	if err := ValidateSmbShareSettings(&s); err != nil {
		t.Errorf("Everyone/S-1-1-1 are distinct trustees and must not duplicate, got %v", err)
	}
}

// TestValidateSmbShareSettings_DescriptionCountsRunes pins F01 on the
// winclient side: the limit is SmbShareMaxDescriptionLength runes, so a
// 256-rune / 318-byte description is valid while 257 runes are not.
func TestValidateSmbShareSettings_DescriptionCountsRunes(t *testing.T) {
	s := SmbShareSettings{Description: strings.Repeat("A", 200) + strings.Repeat("é", 50) + "日本語日本語"}
	if got := len(s.Description); got != 318 {
		t.Fatalf("fixture must be 318 UTF-8 bytes, got %d", got)
	}
	if err := ValidateSmbShareSettings(&s); err != nil {
		t.Errorf("256-rune description must be valid, got %v", err)
	}
	s = SmbShareSettings{Description: strings.Repeat("é", 257)}
	if err := ValidateSmbShareSettings(&s); !IsSmbShareError(err, SmbShareErrorInvalidName) {
		t.Errorf("257-rune description should yield invalid_name, got %v", err)
	}
}

// -----------------------------------------------------------------------------
// runSmbShareEnvelope: ctx cancel / transport / no envelope / bad JSON
// -----------------------------------------------------------------------------

func TestRunSmbShareEnvelope_Timeout(t *testing.T) {
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return "", "", context.Canceled
	})
	defer restore()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := NewSmbShareClient(newSmbTestClient(t))
	_, err := s.Read(ctx, "Finance")
	if !IsSmbShareError(err, SmbShareErrorUnknown) {
		t.Errorf("expected unknown (timeout) kind, got %v", err)
	}
	var se *SmbShareError
	if !errors.As(err, &se) {
		t.Fatalf("expected *SmbShareError, got %T", err)
	}
	if !strings.Contains(se.Message, `"read"`) || !strings.Contains(se.Message, "Finance") {
		t.Errorf("Message = %q, want operation and share name", se.Message)
	}
}

func TestRunSmbShareEnvelope_TransportError(t *testing.T) {
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return "", "boom", errors.New("ssh dial failed")
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	_, err := s.Read(context.Background(), "Finance")
	if !IsSmbShareError(err, SmbShareErrorUnknown) {
		t.Errorf("expected unknown kind, got %v", err)
	}
}

func TestRunSmbShareEnvelope_NoEnvelope(t *testing.T) {
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return "not json at all", "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	_, err := s.Read(context.Background(), "Finance")
	if !IsSmbShareError(err, SmbShareErrorUnknown) {
		t.Errorf("expected unknown kind, got %v", err)
	}
}

func TestRunSmbShareEnvelope_BadJSON(t *testing.T) {
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return "{not valid json}", "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	_, err := s.Read(context.Background(), "Finance")
	if !IsSmbShareError(err, SmbShareErrorUnknown) {
		t.Errorf("expected unknown kind, got %v", err)
	}
}

// -----------------------------------------------------------------------------
// Remote error kinds, one fixture each
// -----------------------------------------------------------------------------

func TestSmbShareRemoteKinds(t *testing.T) {
	cases := []struct {
		remote string
		want   SmbShareErrorKind
	}{
		{"not_found", SmbShareErrorNotFound},
		{"already_exists", SmbShareErrorAlreadyExists},
		{"path_not_found", SmbShareErrorPathNotFound},
		{"permission_denied", SmbShareErrorAccessDenied},
		{"invalid_name", SmbShareErrorInvalidName},
		{"principal_not_found", SmbShareErrorPrincipalNotFound},
		{"server_service_unavailable", SmbShareErrorServerServiceUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.remote, func(t *testing.T) {
			restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
				return smbErr(t, tc.remote, "boom "+tc.remote), "", nil
			})
			defer restore()

			s := NewSmbShareClient(newSmbTestClient(t))
			_, err := s.Read(context.Background(), "Finance")
			if !IsSmbShareError(err, tc.want) {
				t.Errorf("remote kind %q should map to %q, got %v", tc.remote, tc.want, err)
			}
		})
	}
}

// TestClassifySmbShare_CimJobExceptionRecord pins the Server 2025 /
// PowerShell 7 missing-share record: Get-SmbShare throws
// Microsoft.PowerShell.Cmdletization.Cim.CimJobException (not CimException)
// with CategoryInfo Category ObjectNotFound, FullyQualifiedErrorId
// CmdletizationQuery_NotFound_Name,Get-SmbShare and the message "No
// MSFT_SMBShare objects found with property 'Name' equal to ...".
//
// PowerShell cannot run in unit tests, so this pins the facets of that
// record the embedded Classify-SmbShare must honour — type-agnostic
// CategoryInfo/FullyQualifiedErrorId checks plus the MSFT_SMBShare message
// fallback — on the exact script shipped to the host. Envelope-kind mapping
// alone (TestSmbShareRemoteKinds) cannot catch a classifier that only
// recognises the PS5 CimException type: on PS7 the record classified as
// unknown, so read returned an error and the create preflight aborted.
func TestClassifySmbShare_CimJobExceptionRecord(t *testing.T) {
	// The classifier ships inside every script: capture what Read sends.
	var gotScript string
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		gotScript = script
		// What the fixed classifier emits for the PS7 record: the share is
		// absent, so the script reports found:false rather than an error.
		return smbOK(t, map[string]any{"found": false}), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	if st, err := s.Read(context.Background(), "Finance"); err != nil || st != nil {
		t.Fatalf("expected (nil, nil) for a missing share, got (%+v, %v)", st, err)
	}
	if !strings.Contains(gotScript, "function Classify-SmbShare") {
		t.Fatal("read script must ship Classify-SmbShare to the host")
	}
	// PS7 throws CimJobException, not CimException: the CategoryInfo and
	// FullyQualifiedErrorId checks must not sit behind a CimException-only
	// gate, or the ObjectNotFound/CmdletizationQuery_NotFound_Name record
	// classifies as unknown.
	if strings.Contains(gotScript, "if ($ex -is [Microsoft.Management.Infrastructure.CimException])") {
		t.Error("Classify-SmbShare must not gate CategoryInfo/FullyQualifiedErrorId checks on CimException: PS7 throws CimJobException")
	}
	for _, want := range []string{
		"$Rec.CategoryInfo.Category",
		"ObjectNotFound",
		"$Rec.FullyQualifiedErrorId",
		"CmdletizationQuery_NotFound_Name",
		"No MSFT_SMBShare objects found",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("Classify-SmbShare must honour the CimJobException missing-share record, script missing %q", want)
		}
	}
}

// -----------------------------------------------------------------------------
// Create
// -----------------------------------------------------------------------------

func TestSmbShareCreate_HappyPath(t *testing.T) {
	var gotScript string
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		gotScript = script
		return smbOK(t, fakeSmbData()), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	st, err := s.Create(context.Background(), SmbShareInput{
		Name: "Finance",
		Path: `D:\Shares\Finance`,
		SmbShareSettings: SmbShareSettings{
			Description:           "Finance share",
			FolderEnumerationMode: SmbShareFolderEnumerationAccessBased,
			CachingMode:           SmbShareCachingNone,
			EncryptData:           true,
			FullAccess:            []string{"S-1-5-32-544"},
			ManageAccess:          true,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st.Name != "Finance" || st.Path != `D:\Shares\Finance` || !st.EncryptData {
		t.Errorf("unexpected state: %+v", st)
	}
	if len(st.FullAccess) != 1 || st.FullAccess[0].SID != "S-1-5-32-544" {
		t.Errorf("unexpected full_access: %+v", st.FullAccess)
	}
	// Every user value is quoted: the SID must appear as a PS literal.
	if !strings.Contains(gotScript, "'S-1-5-32-544'") {
		t.Errorf("script must interpolate the trustee through psQuote, got:\n%s", gotScript)
	}
	// Update ordering is grant-new-first, then revoke-stale: the Sync function
	// grants (Grant/Block) in Phase 1 and revokes in Phase 2.
	grantIdx := strings.Index(gotScript, "Phase 1")
	revokeIdx := strings.Index(gotScript, "Phase 2")
	if grantIdx < 0 || revokeIdx < 0 || grantIdx > revokeIdx {
		t.Errorf("Sync-SmbShareAccess must grant (Phase 1) before revoking (Phase 2)")
	}
	if !strings.Contains(gotScript, "Grant-SmbShareAccess") || !strings.Contains(gotScript, "Revoke-SmbShareAccess") {
		t.Errorf("sync script must use Grant/Block/Revoke-SmbShareAccess -Force")
	}
	// Create converges with New-SmbShare. Since #613 the only
	// Remove-SmbShare in a create script is the post-create-sync rollback
	// (remove the just-created share when the sync fails) — exactly one.
	if !strings.Contains(gotScript, "New-SmbShare @newShareParams") {
		t.Errorf("create script must create via the splatted New-SmbShare params")
	}
	if n := strings.Count(gotScript, "Remove-SmbShare -Name $Name -Force"); n != 1 {
		t.Errorf("create script must contain exactly the #613 sync-rollback removal, found %d", n)
	}
}

// #613: a managed create must never pass through New-SmbShare's default
// Everyone:Read ACL. Desired trustees are resolved (with the duplicate
// check) BEFORE New-SmbShare runs, the desired sets are splatted into
// New-SmbShare itself (empty sets omitted; all-empty managed gets the
// restrictive -NoAccess Everyone placeholder), and a post-create sync
// failure removes the just-created share before surfacing the error.
// Unmanaged mode keeps the bare default (no splat access keys execute).
func TestSmbShareCreate_ManagedBornWithDesiredACL(t *testing.T) {
	render := func(manage bool) string {
		body := buildSmbShareScript(psSmbShareCreateBody, "Finance", `D:\Shares\Finance`, SmbShareSettings{
			Description:           "Finance share",
			FolderEnumerationMode: SmbShareFolderEnumerationAccessBased,
			CachingMode:           SmbShareCachingNone,
			FullAccess:            []string{"S-1-5-32-544"},
			ReadAccess:            []string{"S-1-5-32-545"},
			ManageAccess:          manage,
		})
		return psSmbShareHeader + "\n" + body
	}
	s := render(true)
	resolveIdx := strings.Index(s, "$sid = Resolve-SmbShareSID $p")
	createIdx := strings.Index(s, "New-SmbShare @newShareParams")
	if resolveIdx < 0 || createIdx < 0 || resolveIdx > createIdx {
		t.Fatalf("desired trustees must be resolved before New-SmbShare (resolve=%d create=%d)", resolveIdx, createIdx)
	}
	for _, want := range []string{
		"if ($seenSids.ContainsKey($sid)) { throw ('duplicate trustee in desired access list: ' + $p) }",
		"$newShareParams['FullAccess'] = $fullList",
		"$newShareParams['ChangeAccess'] = $changeList",
		"$newShareParams['ReadAccess'] = $readList",
		"$newShareParams['NoAccess'] = $noList",
		"$newShareParams['NoAccess'] = @((Resolve-SmbShareDisplayName 'S-1-1-0' 'Everyone'))",
		"if ($true) {",
		"Remove-SmbShare -Name $Name -Force -ErrorAction Stop",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("managed create script must contain %q", want)
		}
	}
	// The rollback removal must sit AFTER the post-create sync call:
	// it fires only when that sync throws.
	syncIdx := strings.Index(s, "Sync-SmbShareAccess -Name $Name -Full")
	rollbackIdx := strings.Index(s, "Remove-SmbShare -Name $Name -Force")
	if syncIdx < 0 || rollbackIdx < 0 || rollbackIdx <= syncIdx {
		t.Fatalf("sync rollback (idx %d) must follow the sync call (idx %d)", rollbackIdx, syncIdx)
	}
	u := render(false)
	if !strings.Contains(u, "if ($false) {") {
		t.Error("unmanaged create must keep every managed ACL block inert (if ($false))")
	}
	if !strings.Contains(u, "New-SmbShare @newShareParams") {
		t.Error("unmanaged create must still create via New-SmbShare (default ACL)")
	}
}

func TestSmbShareCreate_NormalisesTrailingBackslash(t *testing.T) {
	var gotScript string
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		gotScript = script
		return smbOK(t, fakeSmbData()), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	if _, err := s.Create(context.Background(), SmbShareInput{Name: "Finance", Path: `D:\Shares\Finance\`}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(gotScript, `D:\Shares\Finance\`) {
		t.Errorf("path must be normalised before interpolation, got:\n%s", gotScript)
	}
}

func TestSmbShareCreate_AlreadyExists(t *testing.T) {
	calls := 0
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		calls++
		return smbErr(t, "already_exists", "SMB share Finance already exists"), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	st, err := s.Create(context.Background(), SmbShareInput{Name: "Finance", Path: `D:\Shares\Finance`})
	if !IsSmbShareError(err, SmbShareErrorAlreadyExists) {
		t.Errorf("expected already_exists, got %v", err)
	}
	if st != nil {
		t.Errorf("already_exists pre-flight must not persist partial state, got %+v", st)
	}
	if calls != 1 {
		t.Errorf("already_exists pre-flight must not trigger a follow-up Read, got %d host calls", calls)
	}
}

// TestSmbShareCreate_PartialFailureReturnsState pins F09: when the grant
// phase fails after New-SmbShare succeeded, Create must return (st, err) so
// the provider ADR-0012 branch persists the half-created share (tainted)
// instead of dropping it.
func TestSmbShareCreate_PartialFailureReturnsState(t *testing.T) {
	calls := 0
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		calls++
		if calls == 1 {
			return smbErr(t, "principal_not_found", "unknown trustee cannot resolve identity"), "", nil
		}
		return smbOK(t, fakeSmbData()), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	st, err := s.Create(context.Background(), SmbShareInput{
		Name: "Finance",
		Path: `D:\Shares\Finance`,
		SmbShareSettings: SmbShareSettings{
			ReadAccess:   []string{"NOSUCHUSER"},
			ManageAccess: true,
		},
	})
	if !IsSmbShareError(err, SmbShareErrorPrincipalNotFound) {
		t.Fatalf("expected principal_not_found, got %v", err)
	}
	if !strings.Contains(err.Error(), "unknown trustee") {
		t.Errorf("original error message must be preserved, got %q", err.Error())
	}
	if st == nil {
		t.Fatalf("expected partial state alongside the error, got nil")
	}
	if st.Name != "Finance" || st.Path != `D:\Shares\Finance` {
		t.Errorf("unexpected partial state: %+v", st)
	}
	if calls != 2 {
		t.Errorf("expected create + follow-up Read, got %d host calls", calls)
	}
}

// TestSmbShareCreate_FailureWithoutShareReturnsNil: when the follow-up Read
// finds no share (failure before New-SmbShare), Create stays (nil, err).
func TestSmbShareCreate_FailureWithoutShareReturnsNil(t *testing.T) {
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		if strings.Contains(script, "Get-SmbShareData") && !strings.Contains(script, "New-SmbShare") {
			return smbOK(t, map[string]any{"found": false}), "", nil
		}
		return smbErr(t, "path_not_found", "share path does not exist"), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	st, err := s.Create(context.Background(), SmbShareInput{Name: "Finance", Path: `D:\Shares\Finance`})
	if !IsSmbShareError(err, SmbShareErrorPathNotFound) {
		t.Fatalf("expected path_not_found, got %v", err)
	}
	if st != nil {
		t.Errorf("no share on host must stay (nil, err), got %+v", st)
	}
}

func TestSmbShareCreate_InvalidNameShortCircuits(t *testing.T) {
	called := false
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		called = true
		return "", "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	if _, err := s.Create(context.Background(), SmbShareInput{Name: "IPC$", Path: `D:\x`}); !IsSmbShareError(err, SmbShareErrorInvalidName) {
		t.Errorf("expected invalid_name, got %v", err)
	}
	if called {
		t.Error("invalid input must not reach the host")
	}
}

// -----------------------------------------------------------------------------
// Read
// -----------------------------------------------------------------------------

func TestSmbShareRead_NotFound(t *testing.T) {
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return smbOK(t, map[string]any{"found": false}), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	st, err := s.Read(context.Background(), "Finance")
	if err != nil || st != nil {
		t.Errorf("expected (nil, nil), got (%+v, %v)", st, err)
	}
}

func TestSmbShareRead_HappyPath(t *testing.T) {
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return smbOK(t, fakeSmbData()), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	st, err := s.Read(context.Background(), "Finance")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st.FolderEnumerationMode != "AccessBased" || st.CachingMode != "None" || st.Special {
		t.Errorf("unexpected state: %+v", st)
	}
	if len(st.ReadAccess) != 1 || st.ReadAccess[0].Name != "Everyone" {
		t.Errorf("unexpected read_access: %+v", st.ReadAccess)
	}
}

// TestSmbShareRead_SingleElementObject pins the ConvertTo-Json quirk: a
// one-element access list arrives as a bare object, not an array.
func TestSmbShareRead_SingleElementObject(t *testing.T) {
	data := fakeSmbData()
	data["read_access"] = map[string]any{"name": "Everyone", "sid": "S-1-1-0"}
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return smbOK(t, data), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	st, err := s.Read(context.Background(), "Finance")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(st.ReadAccess) != 1 || st.ReadAccess[0].SID != "S-1-1-0" {
		t.Errorf("single-element object not parsed: %+v", st.ReadAccess)
	}
}

// -----------------------------------------------------------------------------
// Update
// -----------------------------------------------------------------------------

func TestSmbShareUpdate_HappyPath(t *testing.T) {
	var gotScript string
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		gotScript = script
		return smbOK(t, fakeSmbData()), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	st, err := s.Update(context.Background(), SmbShareUpdateInput{
		Name: "Finance",
		SmbShareSettings: SmbShareSettings{
			Description:  "updated",
			EncryptData:  true,
			ManageAccess: true,
			ReadAccess:   []string{"Everyone"},
			FullAccess:   []string{`BUILTIN\Administrators`},
			ChangeAccess: []string{},
			NoAccess:     []string{},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st == nil || st.Name != "Finance" {
		t.Errorf("unexpected state: %+v", st)
	}
	if !strings.Contains(gotScript, "Set-SmbShare") || !strings.Contains(gotScript, "-Force") {
		t.Errorf("update script must use Set-SmbShare -Force, got:\n%s", gotScript)
	}
}

func TestSmbShareUpdate_NotFound(t *testing.T) {
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return smbErr(t, "not_found", "share not found"), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	_, err := s.Update(context.Background(), SmbShareUpdateInput{Name: "Finance"})
	if !IsSmbShareError(err, SmbShareErrorNotFound) {
		t.Errorf("expected not_found, got %v", err)
	}
}

// TestSmbShareUpdate_PartialFailureReturnsState pins the Update half of F09:
// when Set/Sync fails after part of the change was applied, Update must
// return (st, err) so the provider ADR-0012 branch persists the partial
// state; a missing share stays (nil, err).
func TestSmbShareUpdate_PartialFailureReturnsState(t *testing.T) {
	calls := 0
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		calls++
		if calls == 1 {
			return smbErr(t, "principal_not_found", "unknown trustee cannot resolve identity"), "", nil
		}
		return smbOK(t, fakeSmbData()), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	st, err := s.Update(context.Background(), SmbShareUpdateInput{Name: "Finance"})
	if !IsSmbShareError(err, SmbShareErrorPrincipalNotFound) {
		t.Fatalf("expected principal_not_found, got %v", err)
	}
	if st == nil || st.Name != "Finance" {
		t.Fatalf("expected partial state alongside the error, got %+v", st)
	}
	if calls != 2 {
		t.Errorf("expected update + follow-up Read, got %d host calls", calls)
	}
}

// -----------------------------------------------------------------------------
// Delete
// -----------------------------------------------------------------------------

func TestSmbShareDelete_HappyPath(t *testing.T) {
	var gotScript string
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		gotScript = script
		return smbOK(t, map[string]any{"deleted": true}), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	if err := s.Delete(context.Background(), "Finance"); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if !strings.Contains(gotScript, "Remove-SmbShare") || !strings.Contains(gotScript, "-Force") {
		t.Errorf("delete script must use Remove-SmbShare -Force, got:\n%s", gotScript)
	}
}

func TestSmbShareDelete_Idempotent(t *testing.T) {
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return smbOK(t, map[string]any{"deleted": false}), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	if err := s.Delete(context.Background(), "Finance"); err != nil {
		t.Errorf("deleting an absent share should be a no-op, got %v", err)
	}
}

func TestSmbShareDelete_EmptyName(t *testing.T) {
	s := NewSmbShareClient(newSmbTestClient(t))
	if err := s.Delete(context.Background(), ""); !IsSmbShareError(err, SmbShareErrorInvalidName) {
		t.Errorf("expected invalid_name, got %v", err)
	}
}

// TestValidateSmbShareReadName_SpecialSharesReadable pins F10: the read
// path accepts the reserved administrative share names (C$, ADMIN$, IPC$)
// so the data source can observe the special shares Windows owns, while
// still rejecting empty, overlong and forbidden-character names.
func TestValidateSmbShareReadName_SpecialSharesReadable(t *testing.T) {
	for _, n := range []string{"C$", "ADMIN$", "IPC$", "admin$", "c$", "Finance"} {
		if err := ValidateSmbShareReadName(n); err != nil {
			t.Errorf("read name %q should be valid, got %v", n, err)
		}
	}
	for _, n := range []string{"", strings.Repeat("a", 81), "a/b", "a:b", "a\x00b"} {
		if err := ValidateSmbShareReadName(n); !IsSmbShareError(err, SmbShareErrorInvalidName) {
			t.Errorf("read name %q should yield invalid_name, got %v", n, err)
		}
	}
}

// TestSmbShareRead_SpecialSharesReachHost pins F10 end to end: Read of a
// special share reaches runSmbSharePowerShell instead of failing Go-side
// with invalid_name.
func TestSmbShareRead_SpecialSharesReachHost(t *testing.T) {
	for _, name := range []string{"C$", "ADMIN$", "IPC$"} {
		t.Run(name, func(t *testing.T) {
			called := false
			data := fakeSmbData()
			data["name"] = name
			data["special"] = true
			restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
				called = true
				return smbOK(t, data), "", nil
			})
			defer restore()

			s := NewSmbShareClient(newSmbTestClient(t))
			st, err := s.Read(context.Background(), name)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !called {
				t.Fatal("Read of a special share must reach the host")
			}
			if st == nil || st.Name != name || !st.Special {
				t.Errorf("unexpected state: %+v", st)
			}
		})
	}
}

// TestSmbShareWritePaths_StillRejectReservedNames pins the F10 boundary:
// Create/Update/Delete keep the full create-time reserved-name rejection
// and never reach the host for them.
func TestSmbShareWritePaths_StillRejectReservedNames(t *testing.T) {
	s := NewSmbShareClient(newSmbTestClient(t))
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		t.Error("reserved names must not reach the host on write paths")
		return "", "", nil
	})
	defer restore()

	if _, err := s.Create(context.Background(), SmbShareInput{Name: "C$", Path: `D:\x`}); !IsSmbShareError(err, SmbShareErrorInvalidName) {
		t.Errorf("Create C$ should yield invalid_name, got %v", err)
	}
	if _, err := s.Update(context.Background(), SmbShareUpdateInput{Name: "C$"}); !IsSmbShareError(err, SmbShareErrorInvalidName) {
		t.Errorf("Update C$ should yield invalid_name, got %v", err)
	}
	if err := s.Delete(context.Background(), "C$"); !IsSmbShareError(err, SmbShareErrorInvalidName) {
		t.Errorf("Delete C$ should yield invalid_name, got %v", err)
	}
}

// TestClassifySmbShare_ServiceInstallErrorIsNotNotFound pins F11: the
// BranchCache host error "The specified service does not exist as an
// installed service." arrives with CategoryInfo.Category ObjectNotFound
// (CimException from New-SmbShare -CachingMode BranchCache on a host
// without BranchCache), so a message-only guard placed after the
// category/FQID returns is never reached (attempt 2). The guard must test
// the combined fields ahead of every ObjectNotFound/NotFound return.
// PowerShell cannot run in unit tests, so this pins the shipped classifier
// text — the combined-fields guard resolving to unknown and its position
// ahead of the category, FQID and message not_found returns.
func TestClassifySmbShare_ServiceInstallErrorIsNotNotFound(t *testing.T) {
	var gotScript string
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		gotScript = script
		return smbOK(t, map[string]any{"found": false}), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	if st, err := s.Read(context.Background(), "Finance"); err != nil || st != nil {
		t.Fatalf("expected (nil, nil) for a missing share, got (%+v, %v)", st, err)
	}
	guard := "does not exist as an installed service"
	catchAll := "cannot find|was not found|no such share|does not exist"
	guardIdx := strings.Index(gotScript, guard)
	catchIdx := strings.Index(gotScript, catchAll)
	if guardIdx < 0 {
		t.Fatalf("Classify-SmbShare must guard service-installation errors, script missing %q", guard)
	}
	if catchIdx < 0 {
		t.Fatalf("Classify-SmbShare must keep the not_found catch-all, script missing %q", catchAll)
	}
	if guardIdx > catchIdx {
		t.Error("service-installation guard must precede the not_found catch-all or the BranchCache error still classifies as not_found")
	}
	// Attempt 2 regression: the live BranchCache record carries
	// Category ObjectNotFound (and may carry a NotFound FQID), so the
	// guard must also precede those returns — not just the message
	// catch-all.
	for _, probe := range []string{
		"$cat -match 'ObjectNotFound'",
		"$fid -match 'NotFound'",
		"No MSFT_SMBShare objects found",
	} {
		idx := strings.Index(gotScript, probe)
		if idx < 0 {
			t.Fatalf("Classify-SmbShare must keep the real not_found detection, script missing %q", probe)
		}
		if guardIdx > idx {
			t.Errorf("service-installation guard must precede %q or Category=ObjectNotFound preempts it (F11)", probe)
		}
	}
	// The guard must test the combined error fields (exception, category,
	// FQID, message), not the message alone: the BranchCache text can sit
	// in the inner-exception message while $msg alone differs.
	guardLineStart := strings.LastIndex(gotScript[:guardIdx], "\n")
	guardLine := gotScript[guardLineStart+1:]
	if end := strings.Index(guardLine, "\n"); end >= 0 {
		guardLine = guardLine[:end]
	}
	for _, field := range []string{"$cmsg", "$cat", "$fid", "$msg"} {
		if !strings.Contains(guardLine, field) {
			t.Errorf("service-installation guard must test combined fields, guard line missing %q, got: %s", field, guardLine)
		}
	}
	lineStart := guardLineStart
	line := gotScript[lineStart+1:]
	if end := strings.Index(line, "\n"); end >= 0 {
		line = line[:end]
	}
	if !strings.Contains(line, "return 'unknown'") {
		t.Errorf("service-installation guard must resolve to unknown, got line: %s", line)
	}
}

// TestSmbShareBranchCacheError_IsUnknownNotNotFound: the envelope kind the
// guarded classifier emits for the BranchCache host failure surfaces as
// unknown (an honest host error), never not_found (no out-of-band hint).
func TestSmbShareBranchCacheError_IsUnknownNotNotFound(t *testing.T) {
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return smbErr(t, "unknown", "The specified service does not exist as an installed service."), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	_, err := s.Create(context.Background(), SmbShareInput{Name: "Finance", Path: `D:\Shares\Finance`})
	if err == nil {
		t.Fatal("expected an error for the missing BranchCache feature")
	}
	if IsSmbShareError(err, SmbShareErrorNotFound) {
		t.Errorf("service-installation failure must not classify as not_found, got %v", err)
	}
	if !IsSmbShareError(err, SmbShareErrorUnknown) {
		t.Errorf("service-installation failure should surface as unknown, got %v", err)
	}
}

// TestClassifySmbShare_OrphanedSidNoMappingIsPrincipalNotFound pins F13: an
// orphaned well-formed SID passes Resolve-SmbShareSID (format-valid, no
// IdentityNotMappedException) and reaches Grant-SmbShareAccess verbatim via
// the F04 raw-spelling fallback, where the host raises CimException "No
// mapping between account names and security IDs was done." The classifier
// must map that message to principal_not_found (not unknown) so the provider
// renders "unknown trustee". PowerShell cannot run in unit tests, so this
// pins the shipped classifier text — the token on the principal_not_found
// -match line, and nowhere on a not_found line (narrowness: the token shares
// no substring with the not_found catch-all, so real missing-share records
// keep classifying as not_found).
func TestClassifySmbShare_OrphanedSidNoMappingIsPrincipalNotFound(t *testing.T) {
	var gotScript string
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		gotScript = script
		return smbOK(t, map[string]any{"found": false}), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	if st, err := s.Read(context.Background(), "Finance"); err != nil || st != nil {
		t.Fatalf("expected (nil, nil) for a missing share, got (%+v, %v)", st, err)
	}
	var classifierLine string
	for _, line := range strings.Split(gotScript, "\n") {
		if strings.Contains(line, "No mapping between") && strings.Contains(line, "-match") {
			classifierLine = line
		}
		if strings.Contains(line, "No mapping between") && strings.Contains(line, "return 'not_found'") {
			t.Errorf("orphaned-SID token must not appear on a not_found line or real missing shares misclassify, got: %s", line)
		}
	}
	if classifierLine == "" {
		t.Fatal("Classify-SmbShare must match the orphaned-SID host message, script missing 'No mapping between' on a -match line")
	}
	if !strings.Contains(classifierLine, "return 'principal_not_found'") {
		t.Errorf("orphaned-SID token must resolve to principal_not_found, got: %s", classifierLine)
	}
}

// TestSyncSmbShareAccess_ResolvesSIDToDisplayName pins F04: Grant/Block
// -SmbShareAccess reject raw SID spellings ("No mapping between account
// names and security IDs"), so Sync-SmbShareAccess must translate every
// desired SID to its NTAccount display name (S-1-1-0 -> Everyone,
// S-1-5-32-544 -> BUILTIN\Administrators) before granting or blocking. An
// untranslatable (orphaned) SID falls back to the configured spelling so it
// still reaches the cmdlet verbatim and surfaces principal_not_found.
func TestSyncSmbShareAccess_ResolvesSIDToDisplayName(t *testing.T) {
	var gotScript string
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		gotScript = script
		return smbOK(t, fakeSmbData()), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	if _, err := s.Create(context.Background(), SmbShareInput{
		Name: "Finance",
		Path: `D:\Shares\Finance`,
		SmbShareSettings: SmbShareSettings{
			FullAccess:   []string{"S-1-5-32-544"},
			ReadAccess:   []string{"S-1-1-0"},
			ManageAccess: true,
		},
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"function Resolve-SmbShareDisplayName",
		"Translate([System.Security.Principal.NTAccount])",
		"(Resolve-SmbShareDisplayName $sid $p)",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("sync script must resolve SIDs to display names, missing %q", want)
		}
	}
	// No desired entry may keep the raw configured spelling for Grant/Block.
	for _, raw := range []string{
		"@{ level = 'Full'; name = $p }",
		"@{ level = 'Change'; name = $p }",
		"@{ level = 'Read'; name = $p }",
		"@{ level = 'No'; name = $p }",
	} {
		if strings.Contains(gotScript, raw) {
			t.Errorf("sync script must not pass the raw spelling to Grant/Block, found %q", raw)
		}
	}
	// Revoke paths already use observed host names and must be untouched.
	if !strings.Contains(gotScript, "Revoke-SmbShareAccess -Name $Name -AccountName $obs.name") {
		t.Errorf("revoke paths must keep using observed host names, got:\n%s", gotScript)
	}
}

// TestSyncSmbShareAccess_RevokesObservedDenyWithUnblock pins F12: stale
// Deny/No entries must be removed with Unblock-SmbShareAccess, because
// Revoke-SmbShareAccess silently ignores Deny ACEs (proved live: Revoke on
// BUILTIN\Guests leaves the Block-created Deny in place, Unblock removes
// it). Both the Phase 1 level-change revoke and the Phase 2 revoke-stale
// must branch on the OBSERVED level, and both revoke paths must keep using
// the observed host names.
func TestSyncSmbShareAccess_RevokesObservedDenyWithUnblock(t *testing.T) {
	var gotScript string
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		gotScript = script
		return smbOK(t, fakeSmbData()), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	if _, err := s.Create(context.Background(), SmbShareInput{
		Name: "Finance",
		Path: `D:\Shares\Finance`,
		SmbShareSettings: SmbShareSettings{
			FullAccess:   []string{"S-1-5-32-544"},
			ManageAccess: true,
		},
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Both revoke paths must use the observed host names.
	for _, want := range []string{
		"Revoke-SmbShareAccess -Name $Name -AccountName $obs.name",
		"Unblock-SmbShareAccess -Name $Name -AccountName $obs.name",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("sync script must revoke via observed host names, missing %q", want)
		}
	}
	// #614: both phases must act on the independently-tracked Allow and
	// Deny sides (Unblock for the Deny side, Revoke for the Allow side)
	// instead of branching on a single collapsed observed level.
	for _, want := range []string{
		"if ($obs.deny -and $want.level -ne 'No')",
		"if ($null -ne $obs.allow -and -not $allowOk)",
	} {
		if got := strings.Count(gotScript, want); got != 1 {
			t.Errorf("phase 1 must gate %q exactly once, got %d", want, got)
		}
	}
	phase2Idx := strings.Index(gotScript, "# Phase 2")
	if phase2Idx < 0 {
		t.Fatal("sync script missing Phase 2")
	}
	phase2 := gotScript[phase2Idx:]
	for _, want := range []string{
		"if ($null -ne $obs.allow)",
		"if ($obs.deny)",
	} {
		if !strings.Contains(phase2, want) {
			t.Errorf("phase 2 must remove both ACE types where present, missing %q in:\n%s", want, phase2)
		}
	}
}

// #614: observed state must retain BOTH ACE types per trustee — the old
// SID -> single-level map overwrote the first ACE enumerated, so a
// trustee holding Allow+Deny kept only the survivor and the hidden ACE
// (a residual Allow behind a Deny, or a hidden Deny behind the correct
// Allow) survived every apply.
func TestSyncSmbShareAccess_TracksAllowAndDenyIndependently(t *testing.T) {
	var gotScript string
	restore := stubSmbRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		gotScript = script
		return smbOK(t, fakeSmbData()), "", nil
	})
	defer restore()

	s := NewSmbShareClient(newSmbTestClient(t))
	if _, err := s.Create(context.Background(), SmbShareInput{
		Name: "Finance",
		Path: `D:\Shares\Finance`,
		SmbShareSettings: SmbShareSettings{
			ReadAccess:   []string{"S-1-5-32-545"},
			ManageAccess: true,
		},
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		// Entry created once per SID, then both sides accumulated.
		"$observed[$sid] = @{ name = $acct; allow = $null; deny = $false }",
		"$observed[$sid].deny = $true",
		"$observed[$sid].allow = 'Custom'",
		"$observed[$sid].allow = $level",
		// Phase 1 correctness is per-side, not level equality.
		"$allowOk = ($null -ne $obs -and $obs.allow -eq $want.level -and $want.level -ne 'No')",
		"$denyOk = ($null -ne $obs -and $obs.deny -and $want.level -eq 'No')",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("sync script must contain %q", want)
		}
	}
	if strings.Contains(gotScript, "$observed[$sid] = @{ level") {
		t.Error("observed state must not collapse to a single level per trustee (#614)")
	}
	if strings.Contains(gotScript, "$observed[$sid].level") {
		t.Error("no single-level observed model may remain (#614)")
	}
}
