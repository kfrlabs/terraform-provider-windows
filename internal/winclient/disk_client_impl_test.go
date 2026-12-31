// Package winclient — unit tests for DiskClient.
//
// These tests stub the package-level seam runDiskPowerShell to inject
// scripted stdout/stderr/err triples. They cover the envelope mapping for
// every DiskErrorKind, selector short-circuits (no remote call), the
// RAW-only Initialize gate, the Set scripts, and the invariant that scripts
// never terminate the persistent session (no `exit`).
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func newDiskTestClient(t *testing.T) *Client {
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

// stubDiskRun replaces runDiskPowerShell for the duration of a test.
func stubDiskRun(fn func(ctx context.Context, c *Client, script string) (string, string, error)) func() {
	prev := runDiskPowerShell
	runDiskPowerShell = fn
	return func() { runDiskPowerShell = prev }
}

func diskOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("marshal ok: %v", err)
	}
	return string(b) + "\n"
}

func diskErr(t *testing.T, kind, msg string) string {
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

func fakeDiskData(uniqueID string) map[string]any {
	return map[string]any{
		"number":             2,
		"unique_id":          uniqueID,
		"serial_number":      "6000C296-ABC",
		"location":           "PCI Slot 0",
		"friendly_name":      "Msft Virtual Disk",
		"bus_type":           "Virtual",
		"health_status":      "Healthy",
		"operational_status": "Online",
		"partition_style":    "GPT",
		"is_offline":         false,
		"is_read_only":       false,
		"is_boot":            false,
		"is_system":          false,
		"is_clustered":       false,
		"size_bytes":         int64(137438953472),
	}
}

// ---------------------------------------------------------------------------
// DiskError type
// ---------------------------------------------------------------------------

func TestDiskError_ErrorAndUnwrap(t *testing.T) {
	cause := errors.New("underlying")
	e := NewDiskError(DiskErrorUnknown, "timed out", cause, map[string]string{"host": "win01"})
	if !errors.Is(e, cause) {
		t.Error("Unwrap mismatch")
	}
	msg := e.Error()
	if !strings.Contains(msg, "unknown") || !strings.Contains(msg, "timed out") ||
		!strings.Contains(msg, "underlying") {
		t.Errorf("Error() unexpected: %q", msg)
	}
	e2 := NewDiskError(DiskErrorNotFound, "gone", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("no-cause Error leaks <nil>: %q", e2.Error())
	}
}

func TestDiskError_Is_And_IsDiskError(t *testing.T) {
	e := NewDiskError(DiskErrorAmbiguous, "x", nil, nil)
	if !errors.Is(e, ErrDiskAmbiguous) {
		t.Error("errors.Is(ErrDiskAmbiguous) should match by kind")
	}
	if errors.Is(e, ErrDiskNotFound) {
		t.Error("errors.Is across kinds should not match")
	}
	if !IsDiskError(e, DiskErrorAmbiguous) {
		t.Error("IsDiskError should match")
	}
	if IsDiskError(errors.New("plain"), DiskErrorAmbiguous) {
		t.Error("IsDiskError on plain error must be false")
	}
	if e.Is(errors.New("plain")) {
		t.Error("Is against non-DiskError should be false")
	}
}

func TestMapDiskKind(t *testing.T) {
	cases := map[string]DiskErrorKind{
		"disk_not_found":           DiskErrorNotFound,
		"ambiguous_disk":           DiskErrorAmbiguous,
		"protected_storage":        DiskErrorProtected,
		"partition_style_mismatch": DiskErrorPartitionStyleMismatch,
		"disk_offline":             DiskErrorOffline,
		"access_denied":            DiskErrorAccessDenied,
		"unsupported":              DiskErrorUnsupported,
		"unknown":                  DiskErrorUnknown,
		"":                         DiskErrorUnknown,
		"weird_kind":               DiskErrorUnknown,
	}
	for in, want := range cases {
		if got := mapDiskKind(in); got != want {
			t.Errorf("mapDiskKind(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---------------------------------------------------------------------------
// Script invariants: quoting, no exit, prelude
// ---------------------------------------------------------------------------

var exitWord = regexp.MustCompile(`(?i)\bexit\b`)

func TestDiskScripts_NeverUseExit(t *testing.T) {
	sel := DiskSelectorByUniqueID("SCSI\\DISK&VEN_MSFT&PROD_VIRTUAL_DISK")
	scripts := map[string]string{
		"read":    buildDiskReadScript(sel),
		"set_off": buildDiskSetOfflineScript("U", true),
		"set_ro":  buildDiskSetReadOnlyScript("U", true),
		"prelude": psStorageHeader + "\n" + psDiskFunctions,
	}
	init, err := buildDiskInitializeScript("U", "GPT")
	if err != nil {
		t.Fatalf("buildDiskInitializeScript: %v", err)
	}
	scripts["initialize"] = init
	for name, s := range scripts {
		t.Run(name, func(t *testing.T) {
			if exitWord.MatchString(s) {
				t.Errorf("script must never use `exit` (it would kill the persistent session)")
			}
			if !strings.Contains(s, "$ErrorActionPreference = 'Stop'") {
				t.Error("script must pin $ErrorActionPreference")
			}
			if !strings.Contains(s, "Update-HostStorageCache") {
				t.Error("script must refresh the storage cache")
			}
		})
	}
}

func TestDiskScripts_MutationsCarryNoConfirm(t *testing.T) {
	init, err := buildDiskInitializeScript("U", "GPT")
	if err != nil {
		t.Fatalf("buildDiskInitializeScript: %v", err)
	}
	if !strings.Contains(init, "-Confirm:$false") {
		t.Errorf("initialize: Initialize-Disk supports Confirm and must carry -Confirm:$false")
	}
	// Set-Disk declares no Confirm parameter on current Windows builds
	// (Server 2025): binding -Confirm there is fatal, so these scripts
	// must not carry it.
	for name, s := range map[string]string{
		"set_off": buildDiskSetOfflineScript("U", true),
		"set_ro":  buildDiskSetReadOnlyScript("U", false),
	} {
		if strings.Contains(s, "-Confirm:$false") {
			t.Errorf("%s: Set-Disk has no Confirm parameter; -Confirm:$false would fail the call", name)
		}
	}
}

// TestDiskScripts_LocationMatchTrims pins the documented case-insensitive,
// trim-tolerant location match: the host side is trimmed just like the
// serial branch, while -eq keeps the comparison case-insensitive and both
// selector values are upper-cased Go-side via NormalizeDiskIdentity. The
// unique_id branch follows the same rule: XenServer PVDISK UniqueIds carry
// a trailing space, which previously made every unique_id adoption fail
// with disk_not_found on such hosts.
func TestDiskScripts_LocationMatchTrims(t *testing.T) {
	if !strings.Contains(psDiskFunctions, "([string]$d.Location).Trim() -eq $selLocation") {
		t.Error("Resolve-Disk must trim the host location before comparing, mirroring the serial branch")
	}
	if !strings.Contains(psDiskFunctions, "([string]$d.SerialNumber).Trim() -eq $selSerial") {
		t.Error("Resolve-Disk must keep trimming the host serial number before comparing")
	}
	if !strings.Contains(psDiskFunctions, "([string]$d.UniqueId).Trim() -eq $selUniqueID") {
		t.Error("Resolve-Disk must trim the host UniqueId before comparing (XenServer IDs have trailing spaces)")
	}
	script := buildDiskReadScript(DiskSelectorByLocation("  pci slot 0  "))
	if !strings.Contains(script, "$selLocation = 'PCI SLOT 0'") {
		t.Errorf("location selector must be normalized (trimmed + upper-cased), got:\n%s", script)
	}
}

// TestDiskScripts_ProtectedGuardOrder pins the Test-DiskProtected reason
// precedence shared with DiskGuardInfo.ProtectedStorageReason (Go): boot,
// system, clustered, pagefile, crash-dump. The script additionally
// short-circuits offline disks between clustered and the placement probe.
func TestDiskScripts_ProtectedGuardOrder(t *testing.T) {
	probes := []string{
		"the disk is the boot disk",
		"the disk is the system disk",
		"the disk is clustered",
		"the disk hosts the active pagefile",
		"the disk hosts the crash-dump target",
	}
	prev := -1
	for _, p := range probes {
		idx := strings.Index(psDiskFunctions, p)
		if idx < 0 {
			t.Fatalf("Test-DiskProtected must report %q", p)
		}
		if idx <= prev {
			t.Errorf("guard order drift: %q must come after the previous probe (shared precedence boot > system > clustered > pagefile > crash-dump)", p)
		}
		prev = idx
	}
}

// TestDiskScripts_ProtectedGuardReadsPartitionLetters (#610) pins the
// fail-closed contract of Test-DiskProtected: drive letters are resolved
// from the Get-Partition object itself (DriveLetter / AccessPaths), never
// via a per-partition Get-Volume call wrapped in a catch that swallows the
// failure. The old empty catch turned every Get-Volume error — including
// real storage failures on a disk hosting the pagefile — into "partition
// has no drive letter", so the pagefile/crash-dump comparison passed
// vacuously. With no per-partition volume lookup there is no failure to
// swallow: letter-less partitions (EFI/MSR/RAW) simply contribute no
// letter, and any genuine probe error propagates to the outer catch,
// which returns the undeterminable-placement reason.
func TestDiskScripts_ProtectedGuardReadsPartitionLetters(t *testing.T) {
	start := strings.Index(psDiskFunctions, "function Test-DiskProtected")
	end := strings.Index(psDiskFunctions, "function ConvertTo-DiskJson")
	if start < 0 || end < 0 || end <= start {
		t.Fatalf("cannot slice Test-DiskProtected out of psDiskFunctions (start=%d end=%d)", start, end)
	}
	guard := psDiskFunctions[start:end]
	if strings.Contains(guard, "| Get-Volume") || strings.Contains(guard, "Get-Volume -ErrorAction") {
		t.Errorf("Test-DiskProtected must not resolve letters via a Get-Volume invocation (its no-volume error is indistinguishable from a real failure once caught):\n%s", guard)
	}
	if !strings.Contains(guard, "$part.DriveLetter") {
		t.Error("Test-DiskProtected must read the drive letter from the partition object ($part.DriveLetter)")
	}
	if !strings.Contains(guard, "$part.AccessPaths") {
		t.Error("Test-DiskProtected must also read AccessPaths from the partition object")
	}
	emptyCatch := regexp.MustCompile(`catch\s*\{\s*\}`)
	if m := emptyCatch.FindString(guard); m != "" {
		t.Errorf("Test-DiskProtected must contain no empty catch (found %q); a swallowed probe failure is fail-open", m)
	}
	if !strings.Contains(guard, "pagefile/crash-dump placement could not be determined: ") {
		t.Error("the outer fail-closed catch must stay: probe failures return the undeterminable-placement reason")
	}
	// The pagefile / crash-dump comparisons must keep consuming the
	// collected letters, so a normal lettered data disk with no pagefile
	// or crash-dump target still returns '' (safe) and a letter-less
	// partition is skipped without protecting the disk.
	for _, want := range []string{
		"if ($letters -contains $pd)",
		"if ($letters -contains $dl)",
		"$letters += $dl.ToUpperInvariant()",
		// Letter-less partitions carry a NUL char drive letter: it must be
		// excluded explicitly (Trim does not strip NUL), and only bare
		// drive roots in AccessPaths count — a folder mount such as
		// "C:\Mount\" must never credit this partition with letter C.
		"$dl -ne ([string][char]0)",
		"[char]::IsLetter($dl[0])",
		"$a.Length -le 3",
	} {
		if !strings.Contains(guard, want) {
			t.Errorf("Test-DiskProtected must keep %q", want)
		}
	}
}

// diskGuardSlice610 slices the Test-DiskProtected function (only) out of a
// rendered script, so script pins never wander into Resolve-Disk (whose one
// empty catch around Update-HostStorageCache is pre-existing and benign).
func diskGuardSlice610(t *testing.T, script string) string {
	t.Helper()
	start := strings.Index(script, "function Test-DiskProtected")
	end := strings.Index(script, "function ConvertTo-DiskJson")
	if start < 0 || end < 0 || end <= start {
		t.Fatalf("cannot slice Test-DiskProtected out of script (start=%d end=%d)", start, end)
	}
	return script[start:end]
}

// TestDiskScripts_ProtectedGuardEnumerationClassification610 (#610 follow-up)
// pins the partition-enumeration classification in Test-DiskProtected on
// EVERY rendered script (read/initialize/set-offline/set-read-only): only a
// FullyQualifiedErrorId prefixed CmdletizationQuery_NotFound_* — the stable,
// locale-independent id a RAW/partition-less disk produces instead of an
// empty list — is treated as zero partitions; every other enumeration
// failure is rethrown to the outer fail-closed catch. The classification
// must stay FQID-based (never message text, never error category), because
// localized messages cannot be matched portably.
func TestDiskScripts_ProtectedGuardEnumerationClassification610(t *testing.T) {
	sel := DiskSelectorByUniqueID("U1")
	initScript, err := buildDiskInitializeScript("U1", "GPT")
	if err != nil {
		t.Fatalf("buildDiskInitializeScript: %v", err)
	}
	scripts := map[string]string{
		"read":          buildDiskReadScript(sel),
		"initialize":    initScript,
		"set_offline":   buildDiskSetOfflineScript("U1", true),
		"set_read_only": buildDiskSetReadOnlyScript("U1", true),
	}
	const wantLine = "if ([string]$_.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound*') { $parts = @() } else { throw }"
	getVolumeInvocation := regexp.MustCompile(`(^|[|&;(])\s*Get-Volume\s+[-$(]|Get-Volume\s+-ErrorAction`)
	emptyCatch := regexp.MustCompile(`catch\s*\{\s*\}`)

	for name, script := range scripts {
		t.Run(name, func(t *testing.T) {
			guard := diskGuardSlice610(t, script)
			if !strings.Contains(guard, wantLine) {
				t.Errorf("enumeration must treat only CmdletizationQuery_NotFound* FQIDs as zero partitions, via exactly:\n%s\nguard:\n%s", wantLine, guard)
			}
			// The rethrown branch is the fail-closed half: an unconditional
			// catch assigning $parts would be the old fail-open shape.
			if !strings.Contains(guard, "} else { throw }") {
				t.Error("non-NotFound enumeration failures must be rethrown (else { throw }) to the outer fail-closed catch")
			}
			// Exactly two $parts assignments: the initial empty list and
			// the FQID-gated NotFound branch. A third would be an
			// unconditional swallow.
			if n := strings.Count(guard, "$parts = @()"); n != 2 {
				t.Errorf("$parts must be assigned @() exactly twice (init + FQID-gated branch), found %d", n)
			}
			// No empty catch and no per-partition Get-Volume invocation in
			// the guard (comments mentioning the words are fine; an actual
			// invocation is not).
			if m := emptyCatch.FindString(guard); m != "" {
				t.Errorf("Test-DiskProtected must contain no empty catch (found %q)", m)
			}
			if m := getVolumeInvocation.FindString(guard); m != "" {
				t.Errorf("Test-DiskProtected must not invoke Get-Volume (found %q)", m)
			}
			// Classification is FQID-only: the gating line must not also
			// consult message text or the error category.
			line := ""
			for _, l := range strings.Split(guard, "\n") {
				if strings.Contains(l, "CmdletizationQuery_NotFound*") && strings.Contains(l, "$parts = @()") {
					line = l
				}
			}
			if line == "" {
				t.Fatal("FQID gating line not found in guard")
			}
			for _, forbidden := range []string{"Exception.Message", "-match", "Category", "*NotFound*"} {
				if strings.Contains(line, forbidden) {
					t.Errorf("FQID gating line must not consult %q (prefix-matched FQID only): %s", forbidden, line)
				}
			}
			// Order: enumerate -> classify -> collect letters -> pagefile
			// and crash-dump probes -> outer fail-closed catch. The CIM
			// probes must run even after a NotFound enumeration, so the
			// outer catch is the only thing that can turn them into a
			// protected verdict.
			landmarks := []string{
				"Get-Partition -DiskNumber ([int]$D.Number) -ErrorAction Stop",
				wantLine,
				"foreach ($part in $parts)",
				"Get-CimInstance -ClassName Win32_PageFileUsage",
				"Get-CimInstance -ClassName Win32_OSRecoveryConfiguration",
				"pagefile/crash-dump placement could not be determined: ",
			}
			prev := -1
			for _, lm := range landmarks {
				idx := strings.Index(guard, lm)
				if idx < 0 {
					t.Fatalf("guard missing landmark %q", lm)
				}
				if idx <= prev {
					t.Errorf("guard order drift at %q (want enumerate < classify < letters < pagefile probe < crash-dump probe < outer catch)", lm)
				}
				prev = idx
			}
		})
	}
}

// TestDiskProtected_PwshBehaviour610 (#610, incl. the RAW-disk delta)
// executes the REAL Test-DiskProtected, extracted verbatim from
// psDiskFunctions, under a local pwsh with Get-Partition / Get-CimInstance
// stubbed to host-shaped objects and ErrorRecords (real
// FullyQualifiedErrorIds), and a Get-Volume trap that throws if invoked.
// This is the behavioural leg of the proof — the substring pins above only
// prove the script text. Skips honestly when pwsh is not on PATH (mirrors
// TestWPGetWPState_Pwsh644); CI ubuntu runners ship pwsh.
func TestDiskProtected_PwshBehaviour610(t *testing.T) {
	pwshPath, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not on PATH: #610 PowerShell-behavioural cells do not execute in this environment (run under a pwsh-equipped runner/sidecar)")
	}
	guard := diskGuardSlice610(t, psDiskFunctions)
	if !strings.Contains(guard, "function Test-DiskProtected([object]$D)") {
		t.Fatal("extracted guard must be the real Test-DiskProtected function")
	}

	const placementUnknown = "pagefile/crash-dump placement could not be determined"
	type guardCase610 struct {
		name string
		// Partition enumeration: either a throw (FQID + message) or a
		// PowerShell array expression of partition objects.
		partitionThrowFQID string
		partitionThrowMsg  string
		partitionsPS       string
		// CIM placement probes.
		pagefileNames []string
		pagefileThrow string // exception message when Win32_PageFileUsage throws
		recoveryDebug string
		recoveryMini  string
		recoveryThrow string // exception message when Win32_OSRecoveryConfiguration throws
		// Expectation on the returned reason string.
		exact           string
		wantExact       bool
		wantContains    []string
		wantNotContains []string
	}
	cases := []guardCase610{
		{
			// New delta: partition-less RAW disk. The filtered
			// Get-Partition query throws Cmdletization...NotFound
			// instead of returning an empty list; that alone must
			// mean zero partitions (safe ''), with the CIM probes
			// still passing normally.
			name:               "raw_partitionless_notfound_cim_pass_safe",
			partitionThrowFQID: "CmdletizationQuery_NotFound_DiskNumber,Get-Partition",
			partitionThrowMsg:  "No matching MSFT_Partition objects found by CIM query.",
			pagefileNames:      []string{`C:\pagefile.sys`},
			recoveryMini:       `C:\Windows\Minidump`,
			wantExact:          true,
			exact:              "",
		},
		{
			// The NotFound swallow must not bypass the remaining
			// probes: RAW disk + failing CIM placement probe still
			// fails closed.
			name:               "raw_partitionless_notfound_cim_failure_fails_closed",
			partitionThrowFQID: "CmdletizationQuery_NotFound_DiskNumber,Get-Partition",
			partitionThrowMsg:  "No matching MSFT_Partition objects found by CIM query.",
			pagefileThrow:      "simulated pagefile probe failure",
			recoveryMini:       `C:\Windows\Minidump`,
			wantContains:       []string{placementUnknown, "simulated pagefile probe failure"},
		},
		{
			// C1: a generic (non-NotFound) enumeration failure is
			// rethrown to the outer catch — non-empty reason
			// mentioning placement could not be determined.
			name:               "generic_enumeration_failure_fails_closed",
			partitionThrowFQID: "SimulatedStorageFailure,Get-Partition",
			partitionThrowMsg:  "simulated enumeration failure",
			pagefileNames:      []string{`C:\pagefile.sys`},
			wantContains:       []string{placementUnknown, "simulated enumeration failure"},
		},
		{
			// Classification trap: ObjectNotFound category, a
			// not-found-looking message, AND an FQID containing
			// "NotFound" mid-string but without the required
			// CmdletizationQuery_NotFound prefix. Neither message,
			// category, nor a substring match may classify as zero
			// partitions — only the prefix-matched FQID may.
			name:               "notfound_message_and_category_but_fqid_mismatch_fails_closed",
			partitionThrowFQID: "Simulated_NotFound_Failure,Get-Partition",
			partitionThrowMsg:  "No matching MSFT_Partition objects found by CIM query.",
			pagefileNames:      []string{`C:\pagefile.sys`},
			wantContains:       []string{placementUnknown, "No matching MSFT_Partition objects found"},
		},
		{
			// C2 + C1 Get-Volume leg: lettered data disk, no
			// pagefile/crash-dump on it -> ''. The harness
			// Get-Volume trap throws if invoked, so '' also
			// proves no per-partition Get-Volume resolution
			// (its old failure could only be swallowed silently).
			name:          "lettered_safe_disk_getvolume_trap_skipped",
			partitionsPS:  `@([pscustomobject]@{ DriveLetter = [char]'D'; AccessPaths = @('D:\') })`,
			pagefileNames: []string{`C:\pagefile.sys`},
			recoveryMini:  `C:\Windows\Minidump`,
			wantExact:     true,
			exact:         "",
		},
		{
			// Positive detection without Get-Volume: the pagefile
			// on the lettered data disk IS detected (the old
			// swallowed Get-Volume failure dropped exactly this
			// letter and returned '').
			name:            "lettered_pagefile_detected_without_getvolume",
			partitionsPS:    `@([pscustomobject]@{ DriveLetter = [char]'D'; AccessPaths = @('D:\') })`,
			pagefileNames:   []string{`D:\pagefile.sys`},
			wantContains:    []string{"the disk hosts the active pagefile on drive D:"},
			wantNotContains: []string{placementUnknown, "Get-Volume invoked"},
		},
		{
			// Letter carried only by AccessPaths (DriveLetter NUL)
			// still detects the pagefile.
			name:          "accesspaths_only_letter_pagefile_detected",
			partitionsPS:  `@([pscustomobject]@{ DriveLetter = [char]0; AccessPaths = @('D:\') })`,
			pagefileNames: []string{`D:\pagefile.sys`},
			wantContains:  []string{"the disk hosts the active pagefile on drive D:"},
		},
		{
			// C2: volume-less EFI/MSR-style partitions (NUL drive
			// letter, GUID-only or no access paths) are skipped
			// without protecting the disk.
			name:          "volumeless_efi_msr_partitions_skipped_safe",
			partitionsPS:  `@([pscustomobject]@{ DriveLetter = [char]0; AccessPaths = @('\\?\Volume{11111111-1111-1111-1111-111111111111}\') }, [pscustomobject]@{ DriveLetter = [char]0; AccessPaths = @() })`,
			pagefileNames: []string{`C:\pagefile.sys`},
			recoveryMini:  `C:\Windows\Minidump`,
			wantExact:     true,
			exact:         "",
		},
		{
			// A folder mount on a volume-less partition must not
			// credit it with the host folder's letter: pagefile
			// on C must not protect this disk.
			name:          "volumeless_folder_mount_not_credited_with_host_letter",
			partitionsPS:  `@([pscustomobject]@{ DriveLetter = [char]0; AccessPaths = @('C:\Mount\') })`,
			pagefileNames: []string{`C:\pagefile.sys`},
			recoveryMini:  `C:\Windows\Minidump`,
			wantExact:     true,
			exact:         "",
		},
		{
			// Successful-but-empty enumeration (some builds return
			// @() instead of throwing) is also safe '' when the
			// CIM probes pass.
			name:          "empty_enumeration_safe",
			partitionsPS:  `@()`,
			pagefileNames: []string{`C:\pagefile.sys`},
			recoveryMini:  `C:\Windows\Minidump`,
			wantExact:     true,
			exact:         "",
		},
		{
			// Crash-dump target on the lettered disk is detected.
			name:          "lettered_crashdump_detected",
			partitionsPS:  `@([pscustomobject]@{ DriveLetter = [char]'D'; AccessPaths = @('D:\') })`,
			pagefileNames: []string{`C:\pagefile.sys`},
			recoveryDebug: `D:\crash\memory.dmp`,
			wantContains:  []string{`the disk hosts the crash-dump target (D:\crash\memory.dmp)`},
		},
	}

	throwRecord := func(msg, fqid, category string) string {
		return fmt.Sprintf("throw [System.Management.Automation.ErrorRecord]::new([System.Exception]::new(%s), %s, [System.Management.Automation.ErrorCategory]::%s, $null)",
			psQuote(msg), psQuote(fqid), category)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var b strings.Builder
			b.WriteString("$ErrorActionPreference = 'Stop'\n")
			// Host-shaped Get-Partition stub (advanced function so the
			// caller's -ErrorAction binds).
			b.WriteString("function Get-Partition {\n  [CmdletBinding()] param([int]$DiskNumber)\n  if ($DiskNumber -ne 2) { throw ('unexpected DiskNumber: ' + $DiskNumber) }\n")
			if tc.partitionThrowFQID != "" {
				b.WriteString("  " + throwRecord(tc.partitionThrowMsg, tc.partitionThrowFQID, "ObjectNotFound") + "\n")
			} else {
				if tc.partitionsPS == "" {
					t.Fatal("case needs partitionsPS or a partition throw")
				}
				b.WriteString("  return " + tc.partitionsPS + "\n")
			}
			b.WriteString("}\n")
			// Host-shaped Get-CimInstance stub.
			b.WriteString("function Get-CimInstance {\n  [CmdletBinding()] param([string]$ClassName)\n")
			b.WriteString("  if ($ClassName -eq 'Win32_PageFileUsage') {\n")
			if tc.pagefileThrow != "" {
				b.WriteString("    " + throwRecord(tc.pagefileThrow, "SimulatedProbeFailure,Get-CimInstance", "InvalidOperation") + "\n")
			} else {
				var names []string
				for _, n := range tc.pagefileNames {
					names = append(names, "[pscustomobject]@{ Name = "+psQuote(n)+" }")
				}
				b.WriteString("    return @(" + strings.Join(names, ", ") + ")\n")
			}
			b.WriteString("  }\n")
			b.WriteString("  if ($ClassName -eq 'Win32_OSRecoveryConfiguration') {\n")
			if tc.recoveryThrow != "" {
				b.WriteString("    " + throwRecord(tc.recoveryThrow, "SimulatedProbeFailure,Get-CimInstance", "InvalidOperation") + "\n")
			} else {
				fmt.Fprintf(&b, "    return [pscustomobject]@{ DebugFilePath = %s; MiniDumpDirectory = %s }\n",
					psQuote(tc.recoveryDebug), psQuote(tc.recoveryMini))
			}
			b.WriteString("  }\n  throw ('unexpected CIM class: ' + $ClassName)\n}\n")
			// Get-Volume trap: any invocation fails loudly; cases
			// expecting '' or a pagefile verdict prove the guard
			// never resolves letters this way anymore.
			b.WriteString("function Get-Volume {\n  [CmdletBinding()] param([Parameter(ValueFromRemainingArguments = $true)][object[]]$Rest)\n  throw 'Get-Volume invoked: Test-DiskProtected must not resolve drive letters via Get-Volume (#610)'\n}\n")
			// The real guard, verbatim, then the probe call.
			b.WriteString(guard)
			b.WriteString(`
$d = [pscustomobject]@{ Number = 2; IsBoot = $false; IsSystem = $false; IsClustered = $false; IsOffline = $false }
$r = Test-DiskProtected $d
Write-Output ('RESULT:[' + $r + ']')
`)

			path := filepath.Join(t.TempDir(), "disk610_harness.ps1")
			if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
				t.Fatalf("write harness: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, pwshPath, "-NoProfile", "-NonInteractive", "-File", path).CombinedOutput()
			if err != nil {
				t.Fatalf("pwsh harness failed: %v\noutput:\n%s\nscript:\n%s", err, out, b.String())
			}
			got := ""
			found := false
			for _, line := range strings.Split(string(out), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "RESULT:[") && strings.HasSuffix(line, "]") {
					got = line[len("RESULT:[") : len(line)-1]
					found = true
				}
			}
			if !found {
				t.Fatalf("no RESULT line from harness, output:\n%s\nscript:\n%s", out, b.String())
			}
			if tc.wantExact && got != tc.exact {
				t.Errorf("Test-DiskProtected = %q, want exactly %q (safe '')", got, tc.exact)
			}
			for _, want := range tc.wantContains {
				if !strings.Contains(got, want) {
					t.Errorf("Test-DiskProtected = %q, want it to contain %q", got, want)
				}
			}
			for _, notWant := range tc.wantNotContains {
				if strings.Contains(got, notWant) {
					t.Errorf("Test-DiskProtected = %q, must not contain %q", got, notWant)
				}
			}
		})
	}
}

// TestDiskInitialize_ProtectedPlacementUndetermined610 is the Go-side leg:
// a host that reports the guard's undeterminable-placement reason surfaces
// it as protected_storage on a mutating path (never swallowed into success).
// The reason itself is produced host-side; the pwsh harness above proves
// that production, this test proves the envelope mapping does not drop it.
func TestDiskInitialize_ProtectedPlacementUndetermined610(t *testing.T) {
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return diskErr(t, "protected_storage",
			"Refusing to manage protected storage: pagefile/crash-dump placement could not be determined: simulated enumeration failure."), "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	_, err := f.Initialize(context.Background(), "U1", "GPT")
	if !IsDiskError(err, DiskErrorProtected) {
		t.Fatalf("undeterminable placement must surface as protected_storage, got %v", err)
	}
	for _, want := range []string{"placement could not be determined", "simulated enumeration failure"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("protected error must carry %q, got: %s", want, err.Error())
		}
	}
}

func TestDiskScripts_QuoteSelector(t *testing.T) {
	var captured string
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return diskOK(t, fakeDiskData("U1")), "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	// A hostile serial must land in the script only as a quoted literal
	// (normalized to upper-case, embedded quotes doubled).
	if _, err := f.Read(context.Background(), DiskSelector{SerialNumber: "x'; $evil; '"}); err != nil {
		t.Fatalf("Read err: %v", err)
	}
	if !strings.Contains(captured, "'X''; $EVIL; '''") {
		t.Errorf("script must carry the quoted doubled serial, got: %s", captured)
	}
	if strings.Contains(captured, "x'; $evil; '") {
		t.Errorf("unquoted hostile value must not appear in the script: %s", captured)
	}
}

// ---------------------------------------------------------------------------
// Input validation short-circuits (no remote call)
// ---------------------------------------------------------------------------

func TestDiskRead_EmptySelector_NoRemoteCall(t *testing.T) {
	called := false
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		called = true
		return "", "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	if _, err := f.Read(context.Background(), DiskSelector{}); err == nil {
		t.Error("empty selector should fail validation")
	}
	if called {
		t.Error("validation failure must not reach the host")
	}
}

func TestDiskInitialize_InvalidStyle_NoRemoteCall(t *testing.T) {
	called := false
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		called = true
		return "", "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	for _, style := range []string{"", "RAW", "dynamic", "basic"} {
		if _, err := f.Initialize(context.Background(), "U", style); err == nil {
			t.Errorf("style %q should fail validation", style)
		}
	}
	if called {
		t.Error("validation failure must not reach the host")
	}
}

func TestDiskSet_EmptyUniqueID_NoRemoteCall(t *testing.T) {
	called := false
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		called = true
		return "", "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	if _, err := f.SetOnlineState(context.Background(), "  ", true); err == nil {
		t.Error("empty UniqueId should fail")
	}
	if _, err := f.SetReadOnlyState(context.Background(), "", true); err == nil {
		t.Error("empty UniqueId should fail")
	}
	if called {
		t.Error("validation failure must not reach the host")
	}
}

// ---------------------------------------------------------------------------
// runDiskEnvelope mapping
// ---------------------------------------------------------------------------

func TestRunDiskEnvelope_Timeout(t *testing.T) {
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return "", "", context.Canceled
	})
	defer restore()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := NewDiskClient(newDiskTestClient(t))
	_, err := f.Read(ctx, DiskSelectorByNumber(2))
	if !IsDiskError(err, DiskErrorUnknown) {
		t.Errorf("timeout should map to unknown (no dedicated timeout kind), got %v", err)
	}
}

func TestRunDiskEnvelope_TransportError(t *testing.T) {
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return "stdout-junk", "stderr-junk", errors.New("ssh: tcp reset")
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	_, err := f.Read(context.Background(), DiskSelectorByNumber(2))
	if !IsDiskError(err, DiskErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestRunDiskEnvelope_NoJSON(t *testing.T) {
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return "WARNING: no JSON\n", "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	_, err := f.Read(context.Background(), DiskSelectorByNumber(2))
	if !IsDiskError(err, DiskErrorUnknown) {
		t.Errorf("missing envelope should yield unknown, got %v", err)
	}
}

func TestRunDiskEnvelope_MalformedJSON(t *testing.T) {
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return "{not:valid,json}\n", "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	_, err := f.Read(context.Background(), DiskSelectorByNumber(2))
	if !IsDiskError(err, DiskErrorUnknown) {
		t.Errorf("malformed JSON should yield unknown, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestDiskRead_HappyPath(t *testing.T) {
	var captured string
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return diskOK(t, fakeDiskData("SCSI\\DISK&VEN_MSFT&PROD_VIRTUAL_DISK")), "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	info, err := f.Read(context.Background(), DiskSelectorByUniqueID("SCSI\\DISK&VEN_MSFT&PROD_VIRTUAL_DISK"))
	if err != nil {
		t.Fatalf("Read err: %v", err)
	}
	if info == nil {
		t.Fatal("expected info, got nil")
	}
	if info.UniqueID != "SCSI\\DISK&VEN_MSFT&PROD_VIRTUAL_DISK" || info.Number != 2 || info.SizeBytes != 137438953472 {
		t.Errorf("unexpected info: %+v", info)
	}
	if info.PartitionStyle != "GPT" || info.IsOffline || info.IsReadOnly {
		t.Errorf("unexpected flags: %+v", info)
	}
	if !strings.Contains(captured, "'SCSI\\DISK&VEN_MSFT&PROD_VIRTUAL_DISK'") {
		t.Errorf("script missing quoted UniqueId: %s", captured)
	}
}

func TestDiskRead_NotFound_NilNil(t *testing.T) {
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return diskErr(t, "disk_not_found", "No disk matches number 9."), "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	info, err := f.Read(context.Background(), DiskSelectorByNumber(9))
	if err != nil {
		t.Errorf("disk_not_found should be swallowed by Read, got %v", err)
	}
	if info != nil {
		t.Errorf("expected nil info, got %+v", info)
	}
}

func TestDiskRead_Ambiguous(t *testing.T) {
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return diskErr(t, "ambiguous_disk", "2 disks match serial_number."), "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	_, err := f.Read(context.Background(), DiskSelectorBySerialNumber("DUP"))
	if !IsDiskError(err, DiskErrorAmbiguous) {
		t.Errorf("expected ambiguous_disk, got %v", err)
	}
}

func TestDiskRead_Protected(t *testing.T) {
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return diskErr(t, "protected_storage", "Refusing to manage protected storage: the disk is the boot disk."), "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	_, err := f.Read(context.Background(), DiskSelectorByNumber(0))
	if !IsDiskError(err, DiskErrorProtected) {
		t.Errorf("expected protected_storage, got %v", err)
	}
	if !strings.Contains(err.Error(), "boot") {
		t.Errorf("message should carry the reason: %s", err.Error())
	}
}

func TestDiskRead_UnparseablePayload(t *testing.T) {
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return `{"ok":true,"data":"not-an-object"}` + "\n", "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	_, err := f.Read(context.Background(), DiskSelectorByNumber(2))
	if !IsDiskError(err, DiskErrorUnknown) {
		t.Errorf("expected unknown for unparseable payload, got %v", err)
	}
}

func TestDiskRead_MissingUniqueID(t *testing.T) {
	data := fakeDiskData("")
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return diskOK(t, data), "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	_, err := f.Read(context.Background(), DiskSelectorByNumber(2))
	if !IsDiskError(err, DiskErrorUnknown) {
		t.Errorf("a disk without UniqueId cannot be adopted, want unknown, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Initialize (RAW-only gate)
// ---------------------------------------------------------------------------

func TestDiskInitialize_HappyPath(t *testing.T) {
	var captured string
	data := fakeDiskData("U1")
	data["partition_style"] = "GPT"
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return diskOK(t, data), "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	info, err := f.Initialize(context.Background(), "U1", "gpt")
	if err != nil {
		t.Fatalf("Initialize err: %v", err)
	}
	if info == nil || info.PartitionStyle != "GPT" {
		t.Errorf("unexpected info: %+v", info)
	}
	if !strings.Contains(captured, "Initialize-Disk") {
		t.Errorf("script must call Initialize-Disk: %s", captured)
	}
	if !strings.Contains(captured, "-PartitionStyle GPT") {
		t.Errorf("script must initialize to GPT: %s", captured)
	}
	if !strings.Contains(captured, "'RAW'") {
		t.Errorf("script must gate on RAW: %s", captured)
	}
	if !strings.Contains(captured, "partition_style_mismatch") {
		t.Errorf("script must emit partition_style_mismatch for non-RAW: %s", captured)
	}
}

func TestDiskInitialize_Mismatch(t *testing.T) {
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return diskErr(t, "partition_style_mismatch", "already carries partition style GPT"), "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	_, err := f.Initialize(context.Background(), "U1", "MBR")
	if !IsDiskError(err, DiskErrorPartitionStyleMismatch) {
		t.Errorf("expected partition_style_mismatch, got %v", err)
	}
}

func TestDiskInitialize_OfflineDisk(t *testing.T) {
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return diskErr(t, "disk_offline", "is offline; bring it online"), "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	_, err := f.Initialize(context.Background(), "U1", "GPT")
	if !IsDiskError(err, DiskErrorOffline) {
		t.Errorf("expected disk_offline, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// SetOnlineState / SetReadOnlyState
// ---------------------------------------------------------------------------

func TestDiskSetOnlineState_HappyPath(t *testing.T) {
	var captured string
	data := fakeDiskData("U1")
	data["is_offline"] = true
	data["operational_status"] = "Offline"
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return diskOK(t, data), "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	info, err := f.SetOnlineState(context.Background(), "U1", true)
	if err != nil {
		t.Fatalf("SetOnlineState err: %v", err)
	}
	if info == nil || !info.IsOffline {
		t.Errorf("unexpected info: %+v", info)
	}
	if !strings.Contains(captured, "Set-Disk") || !strings.Contains(captured, "-IsOffline:$true") {
		t.Errorf("script must take the disk offline: %s", captured)
	}
}

func TestDiskSetReadOnlyState_HappyPath(t *testing.T) {
	var captured string
	data := fakeDiskData("U1")
	data["is_read_only"] = true
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return diskOK(t, data), "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	info, err := f.SetReadOnlyState(context.Background(), "U1", true)
	if err != nil {
		t.Fatalf("SetReadOnlyState err: %v", err)
	}
	if info == nil || !info.IsReadOnly {
		t.Errorf("unexpected info: %+v", info)
	}
	if !strings.Contains(captured, "-IsReadOnly:$true") {
		t.Errorf("script must set read-only: %s", captured)
	}
}

func TestDiskSet_AccessDenied(t *testing.T) {
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return diskErr(t, "access_denied", "Access is denied"), "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	_, err := f.SetOnlineState(context.Background(), "U1", false)
	if !IsDiskError(err, DiskErrorAccessDenied) {
		t.Errorf("expected access_denied, got %v", err)
	}
}

func TestDiskRead_Unsupported(t *testing.T) {
	restore := stubDiskRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return diskErr(t, "unsupported", "Get-Disk is not recognized"), "", nil
	})
	defer restore()
	f := NewDiskClient(newDiskTestClient(t))
	_, err := f.Read(context.Background(), DiskSelectorByNumber(0))
	if !IsDiskError(err, DiskErrorUnsupported) {
		t.Errorf("expected unsupported, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Compile-time assertion mirror.
// ---------------------------------------------------------------------------

func TestDiskClient_ImplementsInterface(t *testing.T) {
	var _ WindowsDiskClient = (*DiskClient)(nil)
}
