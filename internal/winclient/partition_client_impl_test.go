// Package winclient — unit tests for PartitionClient.
//
// These tests stub the package-level seam runPartitionPowerShell to inject
// scripted stdout/stderr/err triples. They cover the envelope mapping for
// every PartitionErrorKind, the pure-Go helpers (drive-letter normalize,
// GPT aliases, MBR validation, ID build/parse, grow-vs-shrink), input
// validation short-circuits (no remote call), and the script invariants:
// quoting, no `exit`, -Confirm:$false, Update-HostStorageCache,
// -AssignDriveLetter:$false on create, and the protected-partition guard.
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func newPartitionTestClient(t *testing.T) *Client {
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

// stubPartitionRun replaces runPartitionPowerShell for the duration of a test.
func stubPartitionRun(fn func(ctx context.Context, c *Client, script string) (string, string, error)) func() {
	prev := runPartitionPowerShell
	runPartitionPowerShell = fn
	return func() { runPartitionPowerShell = prev }
}

func partitionOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("marshal ok: %v", err)
	}
	return string(b) + "\n"
}

func partitionErr(t *testing.T, kind, msg string) string {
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

func fakePartitionData(key string) map[string]any {
	data := map[string]any{
		"disk_unique_id":     "U1",
		"partition_number":   3,
		"guid":               "",
		"offset_bytes":       1048576,
		"size_bytes":         16777216,
		"drive_letter":       "E",
		"gpt_type":           "",
		"mbr_type":           "0x07",
		"is_hidden":          false,
		"is_active":          false,
		"is_boot":            false,
		"is_system":          false,
		"operational_status": "Online",
		"access_paths":       []string{`E:\`},
	}
	if strings.Contains(key, "-") {
		data["guid"] = key
		data["gpt_type"] = GPTBasicDataPartitionGUID
		data["mbr_type"] = ""
	}
	return data
}

func okPartitionCreateOpts() PartitionCreateOptions {
	return PartitionCreateOptions{
		DiskUniqueID: "SCSI\\DISK&VEN_MSFT&PROD_VIRTUAL_DISK",
		SizeBytes:    16777216,
		DriveLetter:  "E",
	}
}

// ---------------------------------------------------------------------------
// PartitionError type
// ---------------------------------------------------------------------------

func TestPartitionError_ErrorAndUnwrap(t *testing.T) {
	cause := errors.New("underlying")
	e := NewPartitionError(PartitionErrorUnknown, "timed out", cause, map[string]string{"host": "win01"})
	if !errors.Is(e, cause) {
		t.Error("Unwrap mismatch")
	}
	msg := e.Error()
	if !strings.Contains(msg, "unknown") || !strings.Contains(msg, "timed out") ||
		!strings.Contains(msg, "underlying") {
		t.Errorf("Error() unexpected: %q", msg)
	}
	e2 := NewPartitionError(PartitionErrorNotFound, "gone", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("no-cause Error leaks <nil>: %q", e2.Error())
	}
}

func TestPartitionError_Is_And_IsPartitionError(t *testing.T) {
	e := NewPartitionError(PartitionErrorProtected, "x", nil, nil)
	if !errors.Is(e, ErrPartitionProtected) {
		t.Error("errors.Is(ErrPartitionProtected) should match by kind")
	}
	if errors.Is(e, ErrPartitionNotFound) {
		t.Error("errors.Is across kinds should not match")
	}
	if !IsPartitionError(e, PartitionErrorProtected) {
		t.Error("IsPartitionError should match")
	}
	if IsPartitionError(errors.New("plain"), PartitionErrorProtected) {
		t.Error("IsPartitionError on plain error must be false")
	}
	if e.Is(errors.New("plain")) {
		t.Error("Is against non-PartitionError should be false")
	}
}

func TestMapPartitionKind(t *testing.T) {
	cases := map[string]PartitionErrorKind{
		"not_found":                PartitionErrorNotFound,
		"disk_not_found":           PartitionErrorDiskNotFound,
		"disk_not_ready":           PartitionErrorDiskNotReady,
		"insufficient_space":       PartitionErrorInsufficientSpace,
		"drive_letter_in_use":      PartitionErrorDriveLetterInUse,
		"partition_style_mismatch": PartitionErrorStyleMismatch,
		"shrink_not_supported":     PartitionErrorShrinkNotSupported,
		"protected_storage":        PartitionErrorProtected,
		"access_denied":            PartitionErrorAccessDenied,
		"unknown":                  PartitionErrorUnknown,
		"":                         PartitionErrorUnknown,
		"weird_kind":               PartitionErrorUnknown,
	}
	for in, want := range cases {
		if got := mapPartitionKind(in); got != want {
			t.Errorf("mapPartitionKind(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestClassifyPartition_AvailableCapacityIsInsufficientSpace pins F01 (run
// 2612092055): New-Partition on a full disk fails with "Not enough available
// capacity" (+ Activity ID), which Classify-Partition must map to
// insufficient_space instead of unknown.
func TestClassifyPartition_AvailableCapacityIsInsufficientSpace(t *testing.T) {
	script := buildPartitionCreateScript(okPartitionCreateOpts())
	var classifierLine string
	for _, line := range strings.Split(script, "\n") {
		if strings.Contains(line, "return 'insufficient_space'") {
			classifierLine = line
		}
	}
	if classifierLine == "" {
		t.Fatal("create script must ship an insufficient_space classifier line")
	}
	if !strings.Contains(classifierLine, "not enough available capacity") {
		t.Errorf("insufficient_space classifier must match the New-Partition full-disk message, line missing 'not enough available capacity': %s", classifierLine)
	}
	// PowerShell -match is case-insensitive substring matching: mirror it
	// Go-side to prove the exact live host message (Activity ID excluded
	// from the pattern) and its case/spacing variants hit the new motif.
	hostMsg := "Not enough available capacity\nActivity ID: {30ffaa98-87a0-0003-a511-1231a087dd01}"
	for _, msg := range []string{
		hostMsg,
		strings.ToUpper(hostMsg),
		strings.ToLower(hostMsg),
		"  Not enough available capacity  ",
	} {
		if !strings.Contains(strings.ToLower(msg), "not enough available capacity") {
			t.Errorf("host message variant must hit the insufficient_space pattern: %q", msg)
		}
	}
	// Non-regression: other kinds must neither hit the new motif nor lose
	// their own classifier arm to the edit.
	for _, msg := range []string{
		"There is not enough space on the disk",
		"The drive letter E is already in use",
		"Disk 1 is offline",
		"No MSFT_Partition object found",
		"Access is denied",
	} {
		if strings.Contains(strings.ToLower(msg), "not enough available capacity") {
			t.Errorf("other-kind message must not hit the new motif: %q", msg)
		}
	}
	for _, want := range []string{
		"return 'drive_letter_in_use'",
		"return 'disk_not_ready'",
		"return 'not_found'",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("create script must keep the %s classifier arm", want)
		}
	}
}

// ---------------------------------------------------------------------------
// Pure-Go: drive letters
// ---------------------------------------------------------------------------

func TestNormalizeDriveLetter_Table(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"E", "E", false},
		{"e", "E", false},
		{"  f  ", "F", false},
		{"D", "D", false},
		{"Z", "Z", false},
		{"z", "Z", false},
		{"A", "", true},
		{"B", "", true},
		{"C", "", true},
		{"c", "", true},
		{"", "", true},
		{"  ", "", true},
		{"EE", "", true},
		{"1", "", true},
		{"E:", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got, err := NormalizeDriveLetter(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Errorf("NormalizeDriveLetter(%q) = %q, want error", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeDriveLetter(%q) err: %v", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("NormalizeDriveLetter(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Pure-Go: GPT aliases
// ---------------------------------------------------------------------------

func TestCanonicalizeGPTType_Table(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"basic_data", GPTBasicDataPartitionGUID, false},
		{"BASIC_DATA", GPTBasicDataPartitionGUID, false},
		{"  msr  ", GPTMicrosoftReservedGUID, false},
		{"Recovery", GPTRecoveryPartitionGUID, false},
		{"ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", GPTBasicDataPartitionGUID, false},
		{"{EBD0A0A2-B9E5-4433-87C0-68B6B72699C7}", GPTBasicDataPartitionGUID, false},
		{"not-a-guid", "", true},
		{"basic", "", true},
		{"ebd0a0a2-b9e5", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got, err := CanonicalizeGPTType(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Errorf("CanonicalizeGPTType(%q) = %q, want error", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("CanonicalizeGPTType(%q) err: %v", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("CanonicalizeGPTType(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Pure-Go: MBR types
// ---------------------------------------------------------------------------

func TestCanonicalizeMBRType_Table(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"IFS", "0x07", false},
		{"ifs", "0x07", false},
		{"NTFS", "0x07", false},
		{"FAT32", "0x0B", false},
		{"fat32_lba", "0x0C", false},
		{"EXTENDED", "0x0F", false},
		{"0x07", "0x07", false},
		{"0x7", "0x07", false},
		{"0x27", "0x27", false},
		{"7", "0x07", false},
		{"39", "0x27", false},
		{"0", "0x00", false},
		{"255", "0xFF", false},
		{"0x100", "", true},
		{"256", "", true},
		{"-1", "", true},
		{"IFS2", "", true},
		{"0xZZ", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got, err := CanonicalizeMBRType(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Errorf("CanonicalizeMBRType(%q) = %q, want error", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("CanonicalizeMBRType(%q) err: %v", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("CanonicalizeMBRType(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Pure-Go: ID build/parse round-trip (GPT vs MBR)
// ---------------------------------------------------------------------------

func TestPartitionID_RoundTrip(t *testing.T) {
	disk := `SCSI\DISK&VEN_MSFT&PROD_VIRTUAL_DISK`
	for _, key := range []string{
		"EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
		"1048576",
	} {
		id, err := BuildPartitionID(disk, key)
		if err != nil {
			t.Fatalf("BuildPartitionID: %v", err)
		}
		gotDisk, gotKey, err := ParsePartitionID(id)
		if err != nil {
			t.Fatalf("ParsePartitionID(%q): %v", id, err)
		}
		if gotDisk != disk || gotKey != key {
			t.Errorf("round-trip(%q) = (%q, %q)", id, gotDisk, gotKey)
		}
	}
}

func TestParsePartitionID_Invalid(t *testing.T) {
	for _, id := range []string{"", "no-separator", "|key", "disk|", "  |  "} {
		if _, _, err := ParsePartitionID(id); err == nil {
			t.Errorf("ParsePartitionID(%q) should fail", id)
		}
	}
}

func TestPartitionResourceKey_GPTvsMBR(t *testing.T) {
	gpt := &PartitionInfo{GUID: "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}", OffsetBytes: 1048576}
	if got := PartitionResourceKey(gpt); got != "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" {
		t.Errorf("GPT key = %q", got)
	}
	mbr := &PartitionInfo{OffsetBytes: 32256}
	if got := PartitionResourceKey(mbr); got != "32256" {
		t.Errorf("MBR key = %q", got)
	}
	zeroGUID := &PartitionInfo{GUID: "00000000-0000-0000-0000-000000000000", OffsetBytes: 32256}
	if got := PartitionResourceKey(zeroGUID); got != "32256" {
		t.Errorf("all-zero GUID must fall back to offset, got %q", got)
	}
	if got := PartitionResourceKey(nil); got != "" {
		t.Errorf("nil info key = %q, want empty", got)
	}
}

// ---------------------------------------------------------------------------
// Pure-Go: grow-vs-shrink decision
// ---------------------------------------------------------------------------

func TestDecidePartitionResize_Table(t *testing.T) {
	grow, err := DecidePartitionResize(16777216, 33554432)
	if err != nil || !grow {
		t.Errorf("grow case = (%v, %v), want (true, nil)", grow, err)
	}
	grow, err = DecidePartitionResize(16777216, 16777216)
	if err != nil || grow {
		t.Errorf("equal case = (%v, %v), want (false, nil)", grow, err)
	}
	_, err = DecidePartitionResize(33554432, 16777216)
	if !IsPartitionError(err, PartitionErrorShrinkNotSupported) {
		t.Errorf("shrink must be shrink_not_supported, got %v", err)
	}
	if !errors.Is(err, ErrPartitionShrinkNotSupported) {
		t.Errorf("shrink must match the sentinel, got %v", err)
	}
	if _, err = DecidePartitionResize(16777216, 0); err == nil {
		t.Error("zero desired size must fail")
	}
	if _, err = DecidePartitionResize(16777216, -8); err == nil {
		t.Error("negative desired size must fail")
	}
	// F11: the host aligns extents to 1 MiB, so a sub-MiB desire would round
	// up and desynchronise the plan from the state.
	if _, err = DecidePartitionResize(16777216, 1048575); err == nil {
		t.Error("sub-MiB desired size must fail")
	}
	if _, err = DecidePartitionResize(16777216, 17825793); err == nil {
		t.Error("non-MiB-multiple desired size must fail")
	}
	if grow, err := DecidePartitionResize(16777216, 17825792); err != nil || !grow {
		t.Errorf("MiB-aligned grow case = (%v, %v), want (true, nil)", grow, err)
	}
}

func TestValidatePartitionCreateOptions(t *testing.T) {
	if err := ValidatePartitionCreateOptions(okPartitionCreateOpts()); err != nil {
		t.Errorf("valid opts rejected: %v", err)
	}
	bad := okPartitionCreateOpts()
	bad.DiskUniqueID = "  "
	if err := ValidatePartitionCreateOptions(bad); err == nil {
		t.Error("empty disk id must fail")
	}
	bad = okPartitionCreateOpts()
	bad.SizeBytes = 0
	if err := ValidatePartitionCreateOptions(bad); err == nil {
		t.Error("zero size without use_maximum_size must fail")
	}
	// F11: the host aligns extents to 1 MiB (1048575 creates 1048576), so a
	// non-multiple must be refused before any remote call.
	bad = okPartitionCreateOpts()
	bad.SizeBytes = 1048575
	if err := ValidatePartitionCreateOptions(bad); err == nil {
		t.Error("sub-MiB size must fail")
	}
	maxOpts := okPartitionCreateOpts()
	maxOpts.SizeBytes = 0
	maxOpts.UseMaximumSize = true
	if err := ValidatePartitionCreateOptions(maxOpts); err != nil {
		t.Errorf("use_maximum_size with zero size must pass: %v", err)
	}
	bad = okPartitionCreateOpts()
	bad.DriveLetter = "C"
	if err := ValidatePartitionCreateOptions(bad); err == nil {
		t.Error("reserved letter must fail")
	}
	bad = okPartitionCreateOpts()
	bad.GptType = "x"
	bad.MbrType = "y"
	if err := ValidatePartitionCreateOptions(bad); err == nil {
		t.Error("gpt+mbr together must fail")
	}
	bad = okPartitionCreateOpts()
	bad.GptType = "not-a-guid"
	if err := ValidatePartitionCreateOptions(bad); err == nil {
		t.Error("malformed gpt_type must fail even without mbr_type")
	}
	bad = okPartitionCreateOpts()
	bad.MbrType = "0xZZ"
	if err := ValidatePartitionCreateOptions(bad); err == nil {
		t.Error("malformed mbr_type must fail even without gpt_type")
	}
	aliasOpts := okPartitionCreateOpts()
	aliasOpts.GptType = "basic_data"
	if err := ValidatePartitionCreateOptions(aliasOpts); err != nil {
		t.Errorf("gpt alias must pass validation: %v", err)
	}
	aliasOpts = okPartitionCreateOpts()
	aliasOpts.MbrType = "ifs"
	if err := ValidatePartitionCreateOptions(aliasOpts); err != nil {
		t.Errorf("mbr alias must pass validation: %v", err)
	}
	bad = okPartitionCreateOpts()
	bad.HasOffset = true
	bad.OffsetBytes = -1
	if err := ValidatePartitionCreateOptions(bad); err == nil {
		t.Error("negative offset must fail")
	}
	bad = okPartitionCreateOpts()
	bad.UseMaximumSize = true
	bad.SizeBytes = 16777216
	if err := ValidatePartitionCreateOptions(bad); err == nil {
		t.Error("use_maximum_size with an explicit size must fail (size is silently ignored)")
	}
	// #548: protected types (EFI/MSR/recovery GUIDs, MBR 0x27) must be
	// refused up front: creating one succeeds host-side and is then
	// refused by Read/Update/Delete, bricking the resource.
	for _, gpt := range []string{"msr", "MSR", "recovery", GPTEFIPartitionGUID,
		strings.ToLower(GPTEFIPartitionGUID), "{" + GPTMicrosoftReservedGUID + "}"} {
		bad = okPartitionCreateOpts()
		bad.GptType = gpt
		if err := ValidatePartitionCreateOptions(bad); err == nil {
			t.Errorf("protected gpt_type %q must fail validation", gpt)
		} else if !IsPartitionError(err, PartitionErrorProtected) {
			t.Errorf("protected gpt_type %q: want protected_storage kind, got %v", gpt, err)
		}
	}
	for _, mbr := range []string{"0x27", "0X27", "39"} {
		bad = okPartitionCreateOpts()
		bad.MbrType = mbr
		if err := ValidatePartitionCreateOptions(bad); err == nil {
			t.Errorf("protected mbr_type %q must fail validation", mbr)
		} else if !IsPartitionError(err, PartitionErrorProtected) {
			t.Errorf("protected mbr_type %q: want protected_storage kind, got %v", mbr, err)
		}
	}
}

func TestProtectedPartitionTypeReason_Table(t *testing.T) {
	cases := []struct {
		gpt, mbr string
		want     bool // protected?
	}{
		{"msr", "", true},
		{"Recovery", "", true},
		{GPTEFIPartitionGUID, "", true},
		{strings.ToLower(GPTMicrosoftReservedGUID), "", true},
		{"{" + GPTRecoveryPartitionGUID + "}", "", true},
		{"", "0x27", true},
		{"", "39", true},
		{"basic_data", "", false},
		{GPTBasicDataPartitionGUID, "", false},
		{"", "0x07", false},
		{"", "IFS", false},
		{"", "", false},
		{"not-a-guid", "", false}, // form validation owns malformed input
		{"", "bogus", false},
	}
	for _, tc := range cases {
		got := ProtectedPartitionTypeReason(tc.gpt, tc.mbr) != ""
		if got != tc.want {
			t.Errorf("ProtectedPartitionTypeReason(%q, %q): protected=%v, want %v", tc.gpt, tc.mbr, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// Script invariants: quoting, no exit, prelude
// ---------------------------------------------------------------------------

func partitionTestScripts(t *testing.T) map[string]string {
	t.Helper()
	opts := okPartitionCreateOpts()
	boolPtr := func(b bool) *bool { return &b }
	return map[string]string{
		"create": buildPartitionCreateScript(opts),
		"read":   buildPartitionReadScript("U", "K"),
		"grow":   buildPartitionGrowScript("U", "K", 33554432),
		"letter": buildPartitionLetterScript("U", "K", "E"),
		"flags":  buildPartitionFlagsScript("U", "K", boolPtr(true), boolPtr(false)),
		"delete": buildPartitionDeleteScript("U", "K"),
		"lib":    psStorageHeader + "\n" + psDiskFunctions + "\n" + psPartitionFunctions,
	}
}

func TestPartitionScripts_NeverUseExit(t *testing.T) {
	scripts := partitionTestScripts(t)
	for name, s := range scripts {
		t.Run(name, func(t *testing.T) {
			if exitWord.MatchString(s) {
				t.Error("script must never use `exit` (it would kill the persistent session)")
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

func TestPartitionScripts_MutationsCarryNoConfirm(t *testing.T) {
	hidden := true
	for name, s := range map[string]string{
		"grow":   buildPartitionGrowScript("U", "K", 33554432),
		"letter": buildPartitionLetterScript("U", "K", "E"),
		"flags":  buildPartitionFlagsScript("U", "K", &hidden, nil),
		"delete": buildPartitionDeleteScript("U", "K"),
	} {
		if !strings.Contains(s, "-Confirm:$false") {
			t.Errorf("%s: mutating cmdlet must carry -Confirm:$false", name)
		}
	}
	// New-Partition declares no Confirm parameter on current Windows builds
	// (Server 2025): binding -Confirm there is a fatal "parameter cannot be
	// found" error, so the create script must not carry it on the
	// New-Partition call (the letter-assignment Set-Partition keeps its own).
	create := buildPartitionCreateScript(okPartitionCreateOpts())
	if strings.Contains(create, "New-Partition @params -Confirm") {
		t.Errorf("create: New-Partition has no Confirm parameter; -Confirm:$false would fail the call")
	}
	if !strings.Contains(create, "Set-Partition -NewDriveLetter") {
		t.Errorf("create: letter assignment must go through Set-Partition")
	}
}

// Create must pin -AssignDriveLetter:$false and assign the configured letter
// explicitly afterwards (no random letters, no Explorer format race).
func TestPartitionCreateScript_AssignDriveLetterFalse(t *testing.T) {
	s := buildPartitionCreateScript(okPartitionCreateOpts())
	if !strings.Contains(s, "-AssignDriveLetter:$false") && !strings.Contains(s, "AssignDriveLetter = $false") {
		t.Errorf("create must pin -AssignDriveLetter:$false:\n%s", s)
	}
	if !strings.Contains(s, "Set-Partition -NewDriveLetter") {
		t.Errorf("create must assign the configured letter explicitly:\n%s", s)
	}
	if !strings.Contains(s, "'E'") {
		t.Errorf("create must carry the quoted drive letter:\n%s", s)
	}
}

// New-Partition -GptType rejects the bare canonical GUID ("The specified
// partition type is not valid" on Server 2025); the create script must send
// the braced form.
func TestPartitionCreateScript_GptTypeBraced(t *testing.T) {
	s := buildPartitionCreateScript(PartitionCreateOptions{
		DiskUniqueID:   "U",
		UseMaximumSize: true,
		DriveLetter:    "E",
		GptType:        GPTBasicDataPartitionGUID,
	})
	if !strings.Contains(s, "$gptType = '{EBD0A0A2-B9E5-4433-87C0-68B6B72699C7}'") {
		t.Errorf("create must brace the GPT type GUID")
	}
}

// TestPartitionScripts_ProtectedGuardOrder pins the Test-PartitionProtected
// reason precedence: boot, system, EFI, MSR, recovery, pagefile.
func TestPartitionScripts_ProtectedGuardOrder(t *testing.T) {
	probes := []string{
		"the partition is the boot partition",
		"the partition is the system partition",
		"the partition is the EFI system partition",
		"the partition is a Microsoft reserved (MSR) partition",
		"the partition is a recovery partition",
		"the partition hosts the active pagefile",
	}
	prev := -1
	for _, p := range probes {
		idx := strings.Index(psPartitionFunctions, p)
		if idx < 0 {
			t.Fatalf("Test-PartitionProtected must report %q", p)
		}
		if idx <= prev {
			t.Errorf("guard order drift: %q must come after the previous probe", p)
		}
		prev = idx
	}
}

// The guard must be fail-closed: an undeterminable pagefile placement is a
// reason, and a letterless partition skips the probe without failing.
func TestPartitionScripts_GuardFailClosed(t *testing.T) {
	if !strings.Contains(psPartitionFunctions, "pagefile placement could not be determined") {
		t.Error("guard must fail closed when pagefile placement cannot be determined")
	}
	// Letterless partitions (NUL char DriveLetter, no bare root in
	// AccessPaths) skip the probe: the NUL char is not stripped by Trim,
	// so the old `if ($dl -eq '')` check never fired for them (#610
	// sibling alignment). Only bare roots ("X:\") count as letters.
	start := strings.Index(psPartitionFunctions, "function Test-PartitionProtected")
	end := strings.Index(psPartitionFunctions, "function ConvertTo-PartitionJson")
	if start < 0 || end < 0 || end <= start {
		t.Fatalf("cannot slice Test-PartitionProtected (start=%d end=%d)", start, end)
	}
	guard := psPartitionFunctions[start:end]
	for _, want := range []string{
		"$dl -ne ([string][char]0)",
		"[char]::IsLetter($dl[0])",
		"$a.Length -le 3",
		"if ($letters.Count -eq 0)",
	} {
		if !strings.Contains(guard, want) {
			t.Errorf("Test-PartitionProtected must keep %q", want)
		}
	}
	if strings.Contains(guard, "([string]$P.DriveLetter).Trim().ToUpperInvariant()") {
		t.Error("Test-PartitionProtected must not treat the NUL drive letter of a letterless partition as a letter")
	}
	// Delete (and every other op body) must consult the guard.
	for name, s := range partitionTestScripts(t) {
		if name == "lib" {
			continue
		}
		if !strings.Contains(s, "Test-PartitionProtected") && name != "create" {
			t.Errorf("%s must consult Test-PartitionProtected", name)
		}
	}
	if !strings.Contains(psDiskFunctions, "Test-DiskProtected") {
		t.Error("partition package must reuse the shared disk guard")
	}
	if !strings.Contains(partitionTestScripts(t)["create"], "Test-DiskProtected") {
		t.Error("create must reuse the shared disk guard")
	}
}

func TestPartitionScripts_IdentityNeverByNumber(t *testing.T) {
	// Resolve-Partition takes GUID-or-offset keys; PartitionNumber must never
	// select (it is only forwarded to cmdlets that require it, alongside the
	// disk number that scopes them).
	lib := psDiskFunctions + "\n" + psPartitionFunctions
	if strings.Contains(lib, "Get-Partition -PartitionNumber") {
		t.Error("partition lookup must never select by partition number")
	}
	for _, s := range []string{
		buildPartitionReadScript("U", "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"),
		buildPartitionDeleteScript("U", "1048576"),
	} {
		if !strings.Contains(s, "$partKey") {
			t.Error("op scripts must thread the GUID/offset key")
		}
	}
}

func TestPartitionScripts_QuoteInputs(t *testing.T) {
	var captured string
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return partitionOK(t, fakePartitionData("1048576")), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	// A hostile disk id must land in the script only as a quoted literal.
	if _, err := f.Read(context.Background(), "x'; $evil; '", "1048576"); err != nil {
		t.Fatalf("Read err: %v", err)
	}
	if !strings.Contains(captured, "'X''; $EVIL; '''") {
		t.Errorf("script must carry the quoted doubled disk id, got: %s", captured)
	}
	if strings.Contains(captured, "x'; $evil; '") {
		t.Errorf("unquoted hostile value must not appear in the script: %s", captured)
	}
}

// ---------------------------------------------------------------------------
// Input validation short-circuits (no remote call)
// ---------------------------------------------------------------------------

func TestPartitionRead_EmptyRef_NoRemoteCall(t *testing.T) {
	called := false
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		called = true
		return "", "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	for _, tc := range [][2]string{{"", "K"}, {"U", ""}, {"  ", "  "}} {
		if _, err := f.Read(context.Background(), tc[0], tc[1]); err == nil {
			t.Errorf("empty ref (%q, %q) should fail validation", tc[0], tc[1])
		}
	}
	if called {
		t.Error("validation failure must not reach the host")
	}
}

func TestPartitionCreate_InvalidOpts_NoRemoteCall(t *testing.T) {
	called := false
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		called = true
		return "", "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	bad := okPartitionCreateOpts()
	bad.SizeBytes = -1
	if _, err := f.Create(context.Background(), bad); err == nil {
		t.Error("negative size should fail validation")
	}
	bad = okPartitionCreateOpts()
	bad.DriveLetter = "C"
	if _, err := f.Create(context.Background(), bad); err == nil {
		t.Error("reserved letter should fail validation")
	}
	if called {
		t.Error("validation failure must not reach the host")
	}
}

func TestPartitionGrow_InvalidSize_NoRemoteCall(t *testing.T) {
	called := false
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		called = true
		return "", "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	if _, err := f.Grow(context.Background(), "U", "K", 0); err == nil {
		t.Error("zero grow size should fail")
	}
	if called {
		t.Error("validation failure must not reach the host")
	}
}

func TestPartitionSetDriveLetter_InvalidLetter_NoRemoteCall(t *testing.T) {
	called := false
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		called = true
		return "", "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	if _, err := f.SetDriveLetter(context.Background(), "U", "K", "C"); err == nil {
		t.Error("reserved letter should fail validation")
	}
	if called {
		t.Error("validation failure must not reach the host")
	}
}

func TestPartitionDelete_EmptyRef_NoRemoteCall(t *testing.T) {
	called := false
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		called = true
		return "", "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	if err := f.Delete(context.Background(), "", "K"); err == nil {
		t.Error("empty disk id should fail")
	}
	if called {
		t.Error("validation failure must not reach the host")
	}
}

// ---------------------------------------------------------------------------
// runPartitionEnvelope mapping
// ---------------------------------------------------------------------------

func TestRunPartitionEnvelope_Timeout(t *testing.T) {
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return "", "", context.Canceled
	})
	defer restore()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := NewPartitionClient(newPartitionTestClient(t))
	_, err := f.Read(ctx, "U", "K")
	if !IsPartitionError(err, PartitionErrorUnknown) {
		t.Errorf("timeout should map to unknown (no dedicated timeout kind), got %v", err)
	}
}

func TestRunPartitionEnvelope_TransportError(t *testing.T) {
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return "stdout-junk", "stderr-junk", errors.New("ssh: tcp reset")
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	_, err := f.Read(context.Background(), "U", "K")
	if !IsPartitionError(err, PartitionErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestPartitionRead_HappyPath(t *testing.T) {
	var captured string
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return partitionOK(t, fakePartitionData("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7")), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	info, err := f.Read(context.Background(), "U1", "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7")
	if err != nil {
		t.Fatalf("Read err: %v", err)
	}
	if info == nil {
		t.Fatal("expected info, got nil")
	}
	if info.DiskUniqueID != "U1" || info.SizeBytes != 16777216 {
		t.Errorf("unexpected info: %+v", info)
	}
	if info.GUID != "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" || info.PartitionNumber != 3 {
		t.Errorf("unexpected identity: %+v", info)
	}
	if info.DriveLetter != "E" || info.PartitionNumber != 3 {
		t.Errorf("unexpected flags: %+v", info)
	}
	if !strings.Contains(captured, "'U1'") {
		t.Errorf("script missing quoted disk id: %s", captured)
	}
}

func TestPartitionRead_NotFound_NilNil(t *testing.T) {
	for _, kind := range []string{"not_found", "disk_not_found"} {
		restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
			return partitionErr(t, kind, "gone"), "", nil
		})
		f := NewPartitionClient(newPartitionTestClient(t))
		info, err := f.Read(context.Background(), "U", "K")
		restore()
		if err != nil {
			t.Errorf("%s should be swallowed by Read, got %v", kind, err)
		}
		if info != nil {
			t.Errorf("%s: expected nil info, got %+v", kind, info)
		}
	}
}

func TestPartitionRead_Protected(t *testing.T) {
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return partitionErr(t, "protected_storage", "Refusing to manage a protected partition: the partition is the boot partition."), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	_, err := f.Read(context.Background(), "U", "K")
	if !IsPartitionError(err, PartitionErrorProtected) {
		t.Errorf("expected protected_storage, got %v", err)
	}
	if !strings.Contains(err.Error(), "boot") {
		t.Errorf("message should carry the reason: %s", err.Error())
	}
}

func TestPartitionRead_UnparseablePayload(t *testing.T) {
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return `{"ok":true,"data":"not-an-object"}` + "\n", "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	_, err := f.Read(context.Background(), "U", "K")
	if !IsPartitionError(err, PartitionErrorUnknown) {
		t.Errorf("expected unknown for unparseable payload, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestPartitionCreate_HappyPath(t *testing.T) {
	var captured string
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return partitionOK(t, fakePartitionData("1048576")), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	info, err := f.Create(context.Background(), okPartitionCreateOpts())
	if err != nil {
		t.Fatalf("Create err: %v", err)
	}
	if info == nil || info.SizeBytes != 16777216 {
		t.Errorf("unexpected info: %+v", info)
	}
	for _, want := range []string{"New-Partition", "AllocatedSize", "insufficient_space", "disk_not_ready"} {
		if !strings.Contains(captured, want) {
			t.Errorf("create script must contain %q", want)
		}
	}
}

func TestPartitionCreate_InsufficientSpace(t *testing.T) {
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return partitionErr(t, "insufficient_space", "largest free extent is 4096 bytes"), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	_, err := f.Create(context.Background(), okPartitionCreateOpts())
	if !IsPartitionError(err, PartitionErrorInsufficientSpace) {
		t.Errorf("expected insufficient_space, got %v", err)
	}
	if !strings.Contains(err.Error(), "4096") {
		t.Errorf("message should carry the largest extent: %s", err.Error())
	}
}

func TestPartitionCreateScript_DiskFreeProbeF02(t *testing.T) {
	// F02 (run 2612092129): the create probe ran
	// Get-PartitionSupportedSize -DiskNumber without -PartitionNumber, which
	// returns one grow-range object per existing partition (an array on a
	// disk with >= 2 partitions, not free space), so [uint64]$sup.SizeMax
	// threw and every explicit-size create was refused with largest = 0
	// despite ~2 GiB really free. The probe must measure unallocated bytes
	// via the Get-Disk object (Size - AllocatedSize) instead.
	s := buildPartitionCreateScript(okPartitionCreateOpts())
	// Absence assertions run on executable code only: strip full-line PS
	// comments ("#" as first non-blank char) so explanatory comments can
	// neither trip nor mask them; presence assertions stay on the full
	// script.
	var codeLines []string
	for _, ln := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), "#") {
			continue
		}
		codeLines = append(codeLines, ln)
	}
	code := strings.Join(codeLines, "\n")
	if strings.Contains(code, "Get-PartitionSupportedSize") {
		t.Error("create must not probe Get-PartitionSupportedSize (array of per-partition grow ranges without -PartitionNumber, never free space)")
	}
	if strings.Contains(code, "SizeMax") {
		t.Error("create must not read SizeMax (a per-partition grow bound, not unallocated space)")
	}
	if strings.Contains(code, "catch { $alloc = 0 }") {
		t.Error("create must fail closed (probe_extent) when the AllocatedSize cast throws, not absorb it with alloc=0")
	}
	for _, want := range []string{
		"AllocatedSize",
		"largest_free_extent_bytes",
		"insufficient_space",
		"$total -gt $alloc",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("create script must contain %q", want)
		}
	}
	// Honesty both ways: a truly full disk (Size == AllocatedSize) still
	// yields largest 0 and keeps the insufficient_space refusal (F01 stays
	// green); only the bogus always-zero probe is gone.
	if !strings.Contains(s, "if ($total -gt $alloc) { $largest = $total - $alloc } else { $largest = 0 }") {
		t.Error("create must clamp a full disk (Size == AllocatedSize) to largest 0")
	}
	// The grow body keeps its own targeted probe (-PartitionNumber scopes a
	// single partition, so SizeMax is valid there) and must be untouched.
	if !strings.Contains(buildPartitionGrowScript("U", "K", 33554432), "Get-PartitionSupportedSize -DiskNumber ([int]$d.Number) -PartitionNumber") {
		t.Error("grow must keep its targeted Get-PartitionSupportedSize -PartitionNumber probe")
	}
}

func TestPartitionCreate_DiskNotReady(t *testing.T) {
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return partitionErr(t, "disk_not_ready", "is not initialized (RAW)"), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	_, err := f.Create(context.Background(), okPartitionCreateOpts())
	if !IsPartitionError(err, PartitionErrorDiskNotReady) {
		t.Errorf("expected disk_not_ready, got %v", err)
	}
}

func TestPartitionCreate_DriveLetterInUse(t *testing.T) {
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return partitionErr(t, "drive_letter_in_use", "letter E is already in use"), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	_, err := f.Create(context.Background(), okPartitionCreateOpts())
	if !IsPartitionError(err, PartitionErrorDriveLetterInUse) {
		t.Errorf("expected drive_letter_in_use, got %v", err)
	}
}

// Aliases must be canonicalized client-side so direct API callers never send
// a friendly spelling to the host (which would fail host-side as unknown).
func TestPartitionCreate_CanonicalizesTypes(t *testing.T) {
	var captured string
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return partitionOK(t, fakePartitionData("1048576")), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	opts := okPartitionCreateOpts()
	opts.GptType = "basic_data"
	if _, err := f.Create(context.Background(), opts); err != nil {
		t.Fatalf("Create err: %v", err)
	}
	if !strings.Contains(captured, GPTBasicDataPartitionGUID) {
		t.Errorf("create script must carry the canonical GPT GUID, got: %s", captured)
	}
	if strings.Contains(captured, "basic_data") {
		t.Errorf("create script must not carry the raw alias, got: %s", captured)
	}
	opts = okPartitionCreateOpts()
	opts.MbrType = "ifs"
	if _, err := f.Create(context.Background(), opts); err != nil {
		t.Fatalf("Create err: %v", err)
	}
	if !strings.Contains(captured, "0x07") {
		t.Errorf("create script must carry the canonical MBR byte, got: %s", captured)
	}
}

// ---------------------------------------------------------------------------
// Grow / SetDriveLetter / SetFlags / Delete
// ---------------------------------------------------------------------------

func TestPartitionGrow_HappyPath(t *testing.T) {
	var captured string
	data := fakePartitionData("1048576")
	data["size_bytes"] = 33554432
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return partitionOK(t, data), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	info, err := f.Grow(context.Background(), "U1", "1048576", 33554432)
	if err != nil {
		t.Fatalf("Grow err: %v", err)
	}
	if info == nil || info.SizeBytes != 33554432 {
		t.Errorf("unexpected info: %+v", info)
	}
	if !strings.Contains(captured, "Resize-Partition") || !strings.Contains(captured, "Get-PartitionSupportedSize") {
		t.Errorf("grow script must probe supported size and resize: %s", captured)
	}
}

// The grow script must refuse shrinking host-side against the re-read size
// (a stale desired size must never resize blindly) and treat an equal size
// as a no-op re-read.
func TestPartitionGrowScript_ShrinkBackstop(t *testing.T) {
	s := buildPartitionGrowScript("U", "K", 33554432)
	for _, want := range []string{"$cur", "shrink_not_supported", "Resize-Partition"} {
		if !strings.Contains(s, want) {
			t.Errorf("grow script must contain %q", want)
		}
	}
}

func TestPartitionSetDriveLetter_Removal(t *testing.T) {
	var captured string
	data := fakePartitionData("1048576")
	data["drive_letter"] = ""
	data["access_paths"] = []string{}
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return partitionOK(t, data), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	info, err := f.SetDriveLetter(context.Background(), "U1", "1048576", "")
	if err != nil {
		t.Fatalf("SetDriveLetter err: %v", err)
	}
	if info == nil || info.DriveLetter != "" {
		t.Errorf("unexpected info: %+v", info)
	}
	if !strings.Contains(captured, "Remove-PartitionAccessPath") {
		t.Errorf("letter removal must use Remove-PartitionAccessPath: %s", captured)
	}
}

func TestPartitionSetFlags_HiddenOnly(t *testing.T) {
	var captured string
	hidden := true
	data := fakePartitionData("1048576")
	data["is_hidden"] = true
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return partitionOK(t, data), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	info, err := f.SetFlags(context.Background(), "U1", "1048576", &hidden, nil)
	if err != nil {
		t.Fatalf("SetFlags err: %v", err)
	}
	if info == nil || !info.IsHidden {
		t.Errorf("unexpected info: %+v", info)
	}
	if !strings.Contains(captured, "IsHidden") {
		t.Errorf("flags script must set IsHidden: %s", captured)
	}
}

func TestPartitionSetFlags_BothNil_ReReads(t *testing.T) {
	called := 0
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		called++
		return partitionOK(t, fakePartitionData("1048576")), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	if _, err := f.SetFlags(context.Background(), "U1", "1048576", nil, nil); err != nil {
		t.Fatalf("SetFlags err: %v", err)
	}
	if called != 1 {
		t.Errorf("both-nil flags should re-read once, calls=%d", called)
	}
}

func TestPartitionDelete_HappyPath(t *testing.T) {
	var captured string
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		captured = script
		return partitionOK(t, nil), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	if err := f.Delete(context.Background(), "U1", "1048576"); err != nil {
		t.Fatalf("Delete err: %v", err)
	}
	if !strings.Contains(captured, "Remove-Partition") {
		t.Errorf("delete script must call Remove-Partition: %s", captured)
	}
	if !strings.Contains(captured, "Test-PartitionProtected") {
		t.Errorf("delete must consult the partition guard: %s", captured)
	}
}

// Delete must consult the disk guard and use a non-quiet lookup: enumerate
// and probe failures must surface as errors, while a genuine not_found is
// swallowed Go-side as success (Delete stays idempotent).
func TestPartitionDeleteScript_GuardsAndNonQuietLookup(t *testing.T) {
	s := buildPartitionDeleteScript("U", "K")
	if !strings.Contains(s, "Test-DiskProtected") {
		t.Error("delete must consult the disk guard")
	}
	if !strings.Contains(s, "Resolve-Partition $d $partKey $false") {
		t.Error("delete lookup must be non-quiet so enumerate failures surface")
	}
	// The missing-partition branch must return without emitting success
	// script-side: the not_found envelope is swallowed Go-side instead.
	if !strings.Contains(s, "$p = Resolve-Partition $d $partKey $false\n  if ($null -eq $p) { return }") {
		t.Error("delete must return (not Emit-OK) when the lookup finds nothing")
	}
}

func TestPartitionDelete_NotFound_Success(t *testing.T) {
	for _, kind := range []string{"not_found", "disk_not_found"} {
		restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
			return partitionErr(t, kind, "gone"), "", nil
		})
		f := NewPartitionClient(newPartitionTestClient(t))
		err := f.Delete(context.Background(), "U", "K")
		restore()
		if err != nil {
			t.Errorf("%s should be success on Delete, got %v", kind, err)
		}
	}
}

func TestPartitionDelete_Protected(t *testing.T) {
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return partitionErr(t, "protected_storage", "Refusing to manage a protected partition: the partition hosts the active pagefile on drive C:"), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	err := f.Delete(context.Background(), "U", "K")
	if !IsPartitionError(err, PartitionErrorProtected) {
		t.Errorf("expected protected_storage, got %v", err)
	}
}

func TestPartitionDelete_AccessDenied(t *testing.T) {
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return partitionErr(t, "access_denied", "Access is denied"), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	err := f.Delete(context.Background(), "U", "K")
	if !IsPartitionError(err, PartitionErrorAccessDenied) {
		t.Errorf("expected access_denied, got %v", err)
	}
}

// F04 (run 2612092208): a failed drive-letter assignment at create time
// must not leave an orphaned partition behind. The create script rolls
// back the just-created partition ($fresh, resolved from the $created key
// — never a pre-existing object) before emitting the original
// drive_letter_in_use error (phase/kind/message preserved).
func TestPartitionCreateScript_AssignLetterRollback(t *testing.T) {
	s := buildPartitionCreateScript(okPartitionCreateOpts())
	if !strings.Contains(s, "$fresh | Remove-Partition") {
		t.Error("create must roll back the just-created partition when the letter assignment fails")
	}
	// The rollback targets the in-hand object: it must never select by
	// partition number (scan-time assignment, unsafe).
	if strings.Contains(s, "Remove-Partition -PartitionNumber") {
		t.Error("rollback must remove the just-created object, never select by partition number")
	}
	// The original failure stays honest: kind mapping, phase, letter and
	// the best-effort rollback outcome (ok/failed) in the error context.
	for _, want := range []string{
		"phase = 'assign_letter'",
		"drive_letter = $driveLetter",
		"rollback = $rollback",
		"return 'drive_letter_in_use'",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("create must preserve the assignment failure (%q)", want)
		}
	}
	// Ordering: the rollback runs before the assignment Emit-Err (the
	// error is stashed first so the swallowed rollback failure cannot mask
	// it).
	rb := strings.Index(s, "$fresh | Remove-Partition")
	emit := strings.Index(s, "phase = 'assign_letter'")
	if rb < 0 || emit < 0 || rb > emit {
		t.Error("rollback Remove-Partition must precede the assign_letter Emit-Err")
	}
	if !strings.Contains(s, "$assignErr = $_") {
		t.Error("create must stash the assignment error before the best-effort rollback")
	}
	// The guarded delete path is untouched: delete still consults the
	// partition guard (rollback of the just-created data partition is the
	// only unguarded removal).
	if !strings.Contains(buildPartitionDeleteScript("U", "K"), "Test-PartitionProtected") {
		t.Error("delete must keep consulting the partition guard")
	}
}

// Empty access-path entries carry no mount point (a hidden partition
// exposes access_paths[0] == "") and must not reach the state: F06 showed
// them as a phantom diff element (was "" now "J:\"). NUL-padded entries
// (cf. F07) are blank too.
func TestPartitionRead_FiltersEmptyAccessPaths(t *testing.T) {
	data := fakePartitionData("1048576")
	data["access_paths"] = []string{"", "  ", "E:\\", "\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\"}
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return partitionOK(t, data), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	info, err := f.Read(context.Background(), "U1", "1048576")
	if err != nil {
		t.Fatalf("Read err: %v", err)
	}
	if len(info.AccessPaths) != 2 || info.AccessPaths[0] != "E:\\" {
		t.Errorf("blank access paths must be filtered, got %q", info.AccessPaths)
	}
}

func TestCleanPartitionAccessPaths_Table(t *testing.T) {
	got := CleanPartitionAccessPaths([]string{"", "\x00", " \x00 ", "E:\\", "\\\\?\\Volume{x}\\"})
	if len(got) != 2 || got[0] != "E:\\" {
		t.Errorf("NUL/blank entries must be dropped, order kept: %q", got)
	}
	if got := CleanPartitionAccessPaths(nil); len(got) != 0 {
		t.Errorf("nil must project an empty list, got %q", got)
	}
}

// F03 (run 2612092208): New-Partition refuses an explicit offset beyond the
// disk with "The specified offset is not valid" (phase=create, live log
// 03-s5-apply + 04-s2 replay) — previously Kind unknown. Classify-Partition
// maps that exact refusal to insufficient_space.
func TestPartitionClassify_OffsetBeyondDiskIsInsufficientSpace(t *testing.T) {
	s := buildPartitionCreateScript(okPartitionCreateOpts())
	var line string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, "specified offset is not valid") {
			line = l
			break
		}
	}
	if line == "" {
		t.Fatal("Classify-Partition must match 'The specified offset is not valid'")
	}
	if !strings.Contains(line, "insufficient_space") {
		t.Errorf("offset out of range must map to insufficient_space, got: %s", strings.TrimSpace(line))
	}
	if !strings.Contains(line, "not enough") {
		t.Error("offset mapping must sit on the insufficient_space line, not a new Kind branch")
	}
}

// F08 (run 2612092325): the create style guards (mbr_type on a GPT disk,
// gpt_type on an MBR disk) refused with a hard-coded 'unknown' Kind. Both
// guards must emit the dedicated partition_style_mismatch Kind (mirroring
// DiskErrorPartitionStyleMismatch on windows_disk), mapped end to end to
// PartitionErrorStyleMismatch / ErrPartitionStyleMismatch via errors.Is.
func TestPartitionCreateScript_StyleMismatchGuards(t *testing.T) {
	s := buildPartitionCreateScript(okPartitionCreateOpts())
	// Both guards emit the precise Kind with their human message intact.
	for _, want := range []string{
		"Emit-Err 'partition_style_mismatch' ('gpt_type '",
		"Emit-Err 'partition_style_mismatch' ('mbr_type '",
		"requires a GPT disk",
		"requires an MBR disk",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("create style guard must contain %q", want)
		}
	}
	// No style guard may fall back to the catch-all: the only remaining
	// 'unknown' literals live in Go-side constructors and the
	// Classify-Partition fallthrough, never in the style guards.
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, "requires a GPT disk") || strings.Contains(l, "requires an MBR disk") {
			if strings.Contains(l, "'unknown'") {
				t.Errorf("style guard must not emit 'unknown': %s", strings.TrimSpace(l))
			}
		}
	}
	// Non-regression: the neighbouring guards keep their own Kinds.
	for _, want := range []string{
		"Emit-Err 'protected_storage'",
		"Emit-Err 'disk_not_ready'",
		"Emit-Err 'insufficient_space'",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("create must keep the %s guard", want)
		}
	}
	// End to end: the envelope Kind maps to the typed error and sentinel.
	restore := stubPartitionRun(func(ctx context.Context, c *Client, script string) (string, string, error) {
		return partitionErr(t, "partition_style_mismatch", "mbr_type 0x07 requires an MBR disk, but disk U carries partition style GPT."), "", nil
	})
	defer restore()
	f := NewPartitionClient(newPartitionTestClient(t))
	_, err := f.Create(context.Background(), okPartitionCreateOpts())
	if !IsPartitionError(err, PartitionErrorStyleMismatch) {
		t.Fatalf("expected partition_style_mismatch, got %v", err)
	}
	if !errors.Is(err, ErrPartitionStyleMismatch) {
		t.Errorf("style mismatch must match the sentinel, got %v", err)
	}
	if errors.Is(err, ErrPartitionUnknown) {
		t.Errorf("style mismatch must not match ErrPartitionUnknown, got %v", err)
	}
}

// #548: the defence-in-depth protected-type guard in the create script
// must keep its four fragments (EFI/MSR/recovery GUID prefixes, MBR
// 0x27), each emitting protected_storage before New-Partition. The
// Go-side ValidatePartitionCreateOptions pre-empts it on every current
// path, but the layer must not regress silently if a future refactor
// makes it load-bearing (same pinning style as the style-mismatch test).
func TestPartitionCreateScript_ProtectedTypeGuards(t *testing.T) {
	s := buildPartitionCreateScript(okPartitionCreateOpts())
	for _, want := range []string{
		"$gptType -like '*C12A7328*'",
		"$gptType -like '*E3C9E316*'",
		"$gptType -like '*DE94BBA4*'",
		"$mbrType -eq '0x27'",
		"Refusing to create a protected partition type",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("create script must contain the protected-type guard fragment %q", want)
		}
	}
	// Each guard line emits the precise Kind, never the catch-all.
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, "Refusing to create a protected partition type") {
			if !strings.Contains(l, "Emit-Err 'protected_storage'") {
				t.Errorf("protected-type guard must emit protected_storage: %s", strings.TrimSpace(l))
			}
		}
	}
}

// F07 (run 2612092208): a letterless Get-Partition DriveLetter stringifies
// to U+0000, which neither PowerShell .Trim() nor Go strings.TrimSpace
// remove. parse must project "" ("no letter"), never "\x00" — the same NUL
// pattern as dns_client F01.
func TestParsePartitionInfo_NulDriveLetterMeansNone(t *testing.T) {
	for _, raw := range []string{"\x00", " \x00 ", "\x00\x00"} {
		data := fakePartitionData("1048576")
		data["drive_letter"] = raw
		payload, err := json.Marshal(data)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		info, err := parsePartitionInfo(payload, "win01")
		if err != nil {
			t.Fatalf("parsePartitionInfo(%q) err: %v", raw, err)
		}
		if info.DriveLetter != "" {
			t.Errorf("parsePartitionInfo(%q) DriveLetter = %q, want \"\"", raw, info.DriveLetter)
		}
	}
	// A real letter still normalises to upper-case.
	data := fakePartitionData("1048576")
	data["drive_letter"] = "e"
	payload, err := json.Marshal(data)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	info, err := parsePartitionInfo(payload, "win01")
	if err != nil {
		t.Fatalf("parsePartitionInfo err: %v", err)
	}
	if info.DriveLetter != "E" {
		t.Errorf("DriveLetter = %q, want \"E\"", info.DriveLetter)
	}
}

// F07 (run 2612092208): the drive-letter removal branch must treat NUL as
// "no letter" so removing an already-absent letter is a clean no-op instead
// of attempting Remove-PartitionAccessPath on an empty path.
func TestPartitionLetterScript_NulDriveLetterIsNoop(t *testing.T) {
	s := buildPartitionLetterScript("U", "K", "")
	if !strings.Contains(s, "-replace [string][char]0") {
		t.Error("letter-removal branch must strip NUL before comparing the current letter")
	}
}

// ---------------------------------------------------------------------------
// Compile-time assertion mirror.
// ---------------------------------------------------------------------------

func TestPartitionClient_ImplementsInterface(t *testing.T) {
	var _ WindowsPartitionClient = (*PartitionClient)(nil)
}
