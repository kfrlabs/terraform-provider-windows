// Package winclient — unit tests for PagefileClient.
//
// These tests stub the package-level seam runPagefilePowerShell to inject
// scripted stdout/stderr/err triples and capture the emitted scripts. They
// cover:
//
//	Pure helpers       — NormalizePagefileDriveLetter, ParsePagingFilesValue
//	                     (normal, 0/0, ? wildcard, lower-case, empty/missing,
//	                     malformed), FormatPagingFilesValue (sorted canonical
//	                     entries, all-no_pagefile empty value),
//	                     ValidatePagefileInput matrix, ComputePagefileTotals,
//	                     reboot-required computation, pending-match helpers
//	Read               — payload mapping (pending + active projection),
//	                     automatic-mode empty projection, missing MachineGuid,
//	                     malformed PagingFiles entries, remote kind mapping,
//	                     transport error, timeout, malformed envelope/payload
//	Set                — idempotent no-write path with read-only pre-flight
//	                     (incl. automatic mode and no_pagefile assertions;
//	                     preflight errors/warnings surface, writes stay
//	                     zero; malformed/transport preflight failures are
//	                     errors), flag-before-registry write
//	                     order, psQuote interpolation, Get-Volume pre-flight,
//	                     verification mismatch -> wmi_error, all-no_pagefile
//	                     warning injection, transient warnings, remote kind
//	                     mapping, pre-set-read failure propagation
//	Script invariants  — $ErrorActionPreference prelude, no exit statement
//	                     (shared session), classifier kinds
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func newPagefileTestClient(t *testing.T) *Client {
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

// pfCall records one invocation of the stubbed runner.
type pfCall struct {
	script string
}

// stubPagefileRun replaces runPagefilePowerShell with fn and captures every
// script. It returns the captured calls and a restore function.
func stubPagefileRun(calls *[]pfCall, fn func(script string) (string, string, error)) func() {
	prev := runPagefilePowerShell
	runPagefilePowerShell = func(_ context.Context, _ *Client, script string) (string, string, error) {
		*calls = append(*calls, pfCall{script: script})
		return fn(script)
	}
	return func() { runPagefilePowerShell = prev }
}

func pfOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("marshal ok: %v", err)
	}
	return string(b) + "\n"
}

func pfErr(t *testing.T, kind, msg string, ctx map[string]string) string {
	t.Helper()
	if ctx == nil {
		ctx = map[string]string{}
	}
	b, err := json.Marshal(map[string]any{
		"ok":      false,
		"kind":    kind,
		"message": msg,
		"context": ctx,
	})
	if err != nil {
		t.Fatalf("marshal err: %v", err)
	}
	return string(b) + "\n"
}

// pfPayload builds a Read-PagefileState payload with the given overrides.
// The base payload is a custom-mode host with one sized pending C: entry
// whose active counterpart sits inside the pending range (no reboot
// pending).
func pfPayload(overrides map[string]any) map[string]any {
	base := map[string]any{
		"machine_id":              "11111111-2222-3333-4444-555555555555",
		"automatic_managed":       false,
		"paging_files":            []string{`C:\pagefile.sys 1024 2048`},
		"system_drive":            `C:\`,
		"total_visible_memory_mb": int64(8192),
		"active_volumes": []map[string]any{
			{"name": `C:\pagefile.sys`, "allocated_base_size": int64(1024), "current_usage": int64(10), "peak_usage": int64(20), "temp_pagefile": false},
		},
		"pagefile_settings": []map[string]any{
			{"name": `C:\pagefile.sys`, "initial_size": int64(1024), "maximum_size": int64(2048)},
		},
		"warnings": []string{},
	}
	for k, v := range overrides {
		base[k] = v
	}
	return base
}

func pfActive(name string, allocated int64, temp bool) map[string]any {
	return map[string]any{
		"name":                name,
		"allocated_base_size": allocated,
		"current_usage":       int64(10),
		"peak_usage":          int64(20),
		"temp_pagefile":       temp,
	}
}

var pfExitRe = regexp.MustCompile(`(?m)^\s*exit(\s|;|$)`)

// pfIsSetScript reports whether a captured script is the Set body (as
// opposed to a Read-PagefileState probe).
func pfIsSetScript(script string) bool {
	return strings.Contains(script, "$DesiredEntries")
}

// pfIsPreflightScript reports whether a captured script is the read-only
// pre-flight body (as opposed to a Read probe or the Set write script).
func pfIsPreflightScript(script string) bool {
	return strings.Contains(script, "$Preflight") && !pfIsSetScript(script)
}

// ---------------------------------------------------------------------------
// Header / script invariants
// ---------------------------------------------------------------------------

func TestPagefileHeader_Conventions(t *testing.T) {
	for _, want := range []string{
		"function Classify-Pagefile",
		"function Read-PagefileState",
		"MachineGuid",
		"PagingFiles",
		"AutomaticManagedPagefile",
		"Win32_ComputerSystem",
		"Win32_PageFileUsage",
		"Win32_PageFileSetting",
		"Win32_OperatingSystem",
		"function Emit-OK",
		"function Emit-Err",
		"$ErrorActionPreference",
	} {
		if !strings.Contains(psPagefileHeader, want) {
			t.Errorf("psPagefileHeader missing %q", want)
		}
	}
}

func TestPagefileSetBody_Conventions(t *testing.T) {
	for _, want := range []string{
		"Get-Volume",
		"Set-CimInstance",
		"AutomaticManagedPagefile",
		"Set-ItemProperty",
		"PagingFiles",
		"MultiString",
		"volume_not_found",
		"size_exceeds_volume",
		"Read-PagefileState",
		"crash-dump warning",
		"no permanent pagefile",
	} {
		if !strings.Contains(psPagefileSetBody, want) {
			t.Errorf("psPagefileSetBody missing %q", want)
		}
	}
	// Mandatory write order: the CIM flag is flipped before the registry
	// value is written (flipping the flag can reset PagingFiles).
	flagIdx := strings.Index(psPagefileSetBody, "Set-CimInstance")
	regIdx := strings.Index(psPagefileSetBody, "Set-ItemProperty")
	if flagIdx < 0 || regIdx < 0 || flagIdx > regIdx {
		t.Errorf("write order violated: Set-CimInstance at %d, Set-ItemProperty at %d", flagIdx, regIdx)
	}
	// Rollback to the before-state must exist after the flip.
	if !strings.Contains(psPagefileSetBody, "$beforeAuto") {
		t.Error("set body must capture the before-state for rollback")
	}
	if pfExitRe.MatchString(psPagefileSetBody) || pfExitRe.MatchString(psPagefileHeader) {
		t.Error("pagefile scripts must not contain an exit statement (shared session)")
	}
}

func TestPagefilePreflightBody_Conventions(t *testing.T) {
	for _, want := range []string{
		"Get-Volume",
		"volume_not_found",
		"size_exceeds_volume",
		"crash-dump warning",
		"Read-PagefileState",
		"@@PREFLIGHT@@",
	} {
		if !strings.Contains(psPagefilePreflightBody, want) {
			t.Errorf("psPagefilePreflightBody missing %q", want)
		}
	}
	// The pre-flight body is read-only: no CIM/registry writes, and no
	// Set-script markers (so script classification stays unambiguous).
	for _, unwanted := range []string{"Set-CimInstance", "Set-ItemProperty", "$DesiredEntries", "$DesiredAuto"} {
		if strings.Contains(psPagefilePreflightBody, unwanted) {
			t.Errorf("preflight body must not contain %q (read-only)", unwanted)
		}
	}
	if pfExitRe.MatchString(psPagefilePreflightBody) {
		t.Error("preflight script must not contain an exit statement (shared session)")
	}
}

// ---------------------------------------------------------------------------
// Pure helpers: NormalizePagefileDriveLetter
// ---------------------------------------------------------------------------

func TestNormalizePagefileDriveLetter(t *testing.T) {
	for _, tc := range []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"C", "C:", false},
		{"c", "C:", false},
		{"C:", "C:", false},
		{"c:", "C:", false},
		{"z", "Z:", false},
		{"A:", "A:", false},
		{"", "", true},
		{"CC", "", true},
		{"C::", "", true},
		{"1:", "", true},
		{"1", "", true},
		{":", "", true},
		{"?:", "", true},
		{" C", "", true},
		{"C ", "", true},
		{`C:\`, "", true},
		{"é", "", true},
	} {
		got, err := NormalizePagefileDriveLetter(tc.in)
		if tc.wantErr {
			if !errors.Is(err, ErrPagefileDriveLetterInvalid) {
				t.Errorf("NormalizePagefileDriveLetter(%q): expected ErrPagefileDriveLetterInvalid, got %v", tc.in, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizePagefileDriveLetter(%q): unexpected error %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizePagefileDriveLetter(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// Pure helpers: ParsePagingFilesValue / FormatPagingFilesValue / totals
// ---------------------------------------------------------------------------

func TestParsePagingFilesValue(t *testing.T) {
	for _, tc := range []struct {
		name     string
		values   []string
		sysDrive string
		want     []PagefileVolume
		wantErr  bool
	}{
		{
			name:   "normal single entry",
			values: []string{`C:\pagefile.sys 1024 2048`},
			want:   []PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048}},
		},
		{
			name:   "sorted by drive letter",
			values: []string{`D:\pagefile.sys 512 1024`, `C:\pagefile.sys 1024 2048`},
			want: []PagefileVolume{
				{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048},
				{DriveLetter: "D:", InitialSizeMB: 512, MaximumSizeMB: 1024},
			},
		},
		{
			name:   "0/0 system-managed pair preserved",
			values: []string{`C:\pagefile.sys 0 0`},
			want:   []PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 0, MaximumSizeMB: 0}},
		},
		{
			name:     "wildcard drive resolves to system drive",
			values:   []string{`?:\pagefile.sys 0 0`},
			sysDrive: `C:\`,
			want:     []PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 0, MaximumSizeMB: 0}},
		},
		{
			name:     "unsized automatic-managed sentinel parses as 0/0 on the system drive",
			values:   []string{`?:\pagefile.sys`},
			sysDrive: `C:\`,
			want:     []PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 0, MaximumSizeMB: 0}},
		},
		{
			name:     "unsized automatic-managed sentinel is case-insensitive",
			values:   []string{`?:\PAGEFILE.SYS`},
			sysDrive: `c:\`,
			want:     []PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 0, MaximumSizeMB: 0}},
		},
		{
			name:     "unsized automatic-managed sentinel without system drive is an error",
			values:   []string{`?:\pagefile.sys`},
			sysDrive: "",
			wantErr:  true,
		},
		{
			name:    "concrete-drive single-field entry is an error",
			values:  []string{`C:\pagefile.sys`},
			wantErr: true,
		},
		{
			name:     "wildcard with a single size is an error",
			values:   []string{`?:\pagefile.sys 1024`},
			sysDrive: `C:\`,
			wantErr:  true,
		},
		{
			name:     "single-field wildcard with a different filename is an error",
			values:   []string{`?:\other.sys`},
			sysDrive: `C:\`,
			wantErr:  true,
		},
		{
			name:   "lower-case path canonicalised",
			values: []string{`c:\pagefile.sys 1024 2048`},
			want:   []PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048}},
		},
		{
			name:   "extra whitespace tolerated",
			values: []string{"  C:\\pagefile.sys   1024\t2048  "},
			want:   []PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048}},
		},
		{
			name:   "empty entries ignored",
			values: []string{"", "  ", `D:\pagefile.sys 512 512`},
			want:   []PagefileVolume{{DriveLetter: "D:", InitialSizeMB: 512, MaximumSizeMB: 512}},
		},
		{
			name:   "missing value reads as empty",
			values: nil,
			want:   []PagefileVolume{},
		},
		{
			name:   "empty slice reads as empty",
			values: []string{},
			want:   []PagefileVolume{},
		},
		{
			name:    "too few fields is an error",
			values:  []string{`C:\pagefile.sys 1024`},
			wantErr: true,
		},
		{
			name:    "too many fields is an error",
			values:  []string{`C:\pagefile.sys 1024 2048 extra`},
			wantErr: true,
		},
		{
			name:    "non-numeric initial size is an error",
			values:  []string{`C:\pagefile.sys big 2048`},
			wantErr: true,
		},
		{
			name:    "non-numeric maximum size is an error",
			values:  []string{`C:\pagefile.sys 1024 big`},
			wantErr: true,
		},
		{
			name:    "bad drive letter is an error",
			values:  []string{`1:\pagefile.sys 1024 2048`},
			wantErr: true,
		},
		{
			name:     "wildcard without system drive is an error",
			values:   []string{`?:\pagefile.sys 0 0`},
			sysDrive: "",
			wantErr:  true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePagingFilesValue(tc.values, tc.sysDrive)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got volumes %v", got)
				}
				if !errors.Is(err, ErrPagefileUnknown) {
					t.Errorf("expected ErrPagefileUnknown, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("len = %d, want %d (%v)", len(got), len(tc.want), got)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Errorf("volume[%d] = %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestFormatPagingFilesValue(t *testing.T) {
	got := FormatPagingFilesValue([]PagefileVolumeInput{
		{DriveLetter: "d", InitialSizeMB: 512, MaximumSizeMB: 1024},
		{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048},
		{DriveLetter: "E:", NoPagefile: true},
	})
	want := []string{`C:\pagefile.sys 1024 2048`, `D:\pagefile.sys 512 1024`}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry[%d] = %q, want %q", i, got[i], want[i])
		}
	}

	// All-no_pagefile configuration formats to an empty value.
	if got := FormatPagingFilesValue([]PagefileVolumeInput{
		{DriveLetter: "C:", NoPagefile: true},
		{DriveLetter: "D:", NoPagefile: true},
	}); len(got) != 0 {
		t.Errorf("all-no_pagefile must format to empty value, got %v", got)
	}

	// 0/0 system-managed pair is rendered verbatim.
	got = FormatPagingFilesValue([]PagefileVolumeInput{
		{DriveLetter: "C:", InitialSizeMB: 0, MaximumSizeMB: 0},
	})
	if len(got) != 1 || got[0] != `C:\pagefile.sys 0 0` {
		t.Errorf("0/0 entry = %v, want [C:\\pagefile.sys 0 0]", got)
	}

	// Unparseable letters are skipped rather than rendered.
	if got := FormatPagingFilesValue([]PagefileVolumeInput{
		{DriveLetter: "CC", InitialSizeMB: 1, MaximumSizeMB: 1},
	}); len(got) != 0 {
		t.Errorf("invalid letter must be skipped, got %v", got)
	}
}

func TestComputePagefileTotals(t *testing.T) {
	initial, maximum := ComputePagefileTotals([]PagefileVolume{
		{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048},
		{DriveLetter: "D:", InitialSizeMB: 0, MaximumSizeMB: 0},     // system-managed: 0
		{DriveLetter: "E:", NoPagefile: true, InitialSizeMB: 999},   // no_pagefile: skipped
		{DriveLetter: "F:", InitialSizeMB: 512, MaximumSizeMB: 512}, // fixed
	})
	if initial != 1536 || maximum != 2560 {
		t.Errorf("totals = %d/%d, want 1536/2560", initial, maximum)
	}
	if i, m := ComputePagefileTotals(nil); i != 0 || m != 0 {
		t.Errorf("empty totals = %d/%d, want 0/0", i, m)
	}
}

// ---------------------------------------------------------------------------
// Pure helpers: ValidatePagefileInput matrix
// ---------------------------------------------------------------------------

func TestValidatePagefileInput(t *testing.T) {
	sized := func(letter string, initial, maximum int64) PagefileVolumeInput {
		return PagefileVolumeInput{DriveLetter: letter, InitialSizeMB: initial, MaximumSizeMB: maximum}
	}
	for _, tc := range []struct {
		name    string
		input   PagefileInput
		wantErr error // sentinel, nil means valid
	}{
		{"automatic with no volumes is valid", PagefileInput{AutomaticManaged: true}, nil},
		{"automatic with volumes conflicts", PagefileInput{
			AutomaticManaged: true,
			Volumes:          []PagefileVolumeInput{sized("C:", 1024, 2048)},
		}, ErrPagefileAutomaticManagedConflict},
		{"custom without volumes conflicts", PagefileInput{AutomaticManaged: false}, ErrPagefileAutomaticManagedConflict},
		{"custom sized is valid", PagefileInput{Volumes: []PagefileVolumeInput{sized("C:", 1024, 2048)}}, nil},
		{"custom 0/0 system-managed is valid", PagefileInput{Volumes: []PagefileVolumeInput{sized("C:", 0, 0)}}, nil},
		{"custom no_pagefile only is valid", PagefileInput{Volumes: []PagefileVolumeInput{{DriveLetter: "D:", NoPagefile: true}}}, nil},
		{"custom all no_pagefile is valid", PagefileInput{Volumes: []PagefileVolumeInput{
			{DriveLetter: "C:", NoPagefile: true}, {DriveLetter: "D:", NoPagefile: true},
		}}, nil},
		{"no_pagefile with sizes is invalid", PagefileInput{Volumes: []PagefileVolumeInput{
			{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048, NoPagefile: true},
		}}, ErrPagefileInvalidSize},
		{"mixed 0 initial is invalid", PagefileInput{Volumes: []PagefileVolumeInput{sized("C:", 0, 2048)}}, ErrPagefileInvalidSize},
		{"mixed 0 maximum is invalid", PagefileInput{Volumes: []PagefileVolumeInput{sized("C:", 1024, 0)}}, ErrPagefileInvalidSize},
		{"custom below 2 MB is invalid", PagefileInput{Volumes: []PagefileVolumeInput{sized("C:", 1, 1)}}, ErrPagefileInvalidSize},
		{"maximum below initial is invalid", PagefileInput{Volumes: []PagefileVolumeInput{sized("C:", 2048, 1024)}}, ErrPagefileInvalidSize},
		{"negative size is invalid", PagefileInput{Volumes: []PagefileVolumeInput{sized("C:", -5, 100)}}, ErrPagefileInvalidSize},
		{"size above schema maximum is invalid", PagefileInput{Volumes: []PagefileVolumeInput{sized("C:", 1024, PagefileMaxSizeMB+1)}}, ErrPagefileInvalidSize},
		{"fixed size is valid", PagefileInput{Volumes: []PagefileVolumeInput{sized("C:", 2048, 2048)}}, nil},
		{"minimum custom size is valid", PagefileInput{Volumes: []PagefileVolumeInput{sized("C:", 2, 2)}}, nil},
		{"duplicate canonical letters rejected", PagefileInput{Volumes: []PagefileVolumeInput{
			sized("C", 1024, 2048), sized("c:", 512, 512),
		}}, ErrPagefileDuplicateDriveLetter},
		{"invalid drive letter rejected", PagefileInput{Volumes: []PagefileVolumeInput{sized("CC", 1024, 2048)}}, ErrPagefileDriveLetterInvalid},
		{"multiple distinct volumes valid", PagefileInput{Volumes: []PagefileVolumeInput{
			sized("C:", 1024, 2048), {DriveLetter: "d", NoPagefile: true},
		}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePagefileInput(tc.input)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("expected valid, got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("expected %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestNormalizePagefileInputSortsAndCanonicalises(t *testing.T) {
	out, err := normalizePagefileInput(PagefileInput{Volumes: []PagefileVolumeInput{
		{DriveLetter: "d", InitialSizeMB: 512, MaximumSizeMB: 512},
		{DriveLetter: "c:", InitialSizeMB: 1024, MaximumSizeMB: 2048},
	}})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if len(out.Volumes) != 2 || out.Volumes[0].DriveLetter != "C:" || out.Volumes[1].DriveLetter != "D:" {
		t.Errorf("normalized = %+v, want canonical sorted C:,D:", out.Volumes)
	}
	// Automatic input normalises to no volumes.
	out, err = normalizePagefileInput(PagefileInput{AutomaticManaged: true})
	if err != nil || out.AutomaticManaged != true || len(out.Volumes) != 0 {
		t.Errorf("automatic normalize = %+v, %v", out, err)
	}
	if _, err := normalizePagefileInput(PagefileInput{}); !errors.Is(err, ErrPagefileAutomaticManagedConflict) {
		t.Errorf("empty custom normalize: expected conflict, got %v", err)
	}
}

func TestPagefilePreflightLiteral(t *testing.T) {
	got := pagefilePreflightLiteral([]PagefileVolumeInput{
		{DriveLetter: "c", InitialSizeMB: 1024, MaximumSizeMB: 2048},
		{DriveLetter: "D:", NoPagefile: true},
	})
	for _, want := range []string{`'C'`, `'C:'`, "1024", "2048"} {
		if !strings.Contains(got, want) {
			t.Errorf("preflight literal %q missing %q", got, want)
		}
	}
	if strings.Contains(got, "'D'") {
		t.Errorf("no_pagefile volumes must be excluded from preflight, got %q", got)
	}
	if got := pagefilePreflightLiteral(nil); got != "@()" {
		t.Errorf("empty preflight = %q, want @()", got)
	}
}

// ---------------------------------------------------------------------------
// Reboot computation + pending matching (pure)
// ---------------------------------------------------------------------------

func TestComputePagefileRebootRequired(t *testing.T) {
	pending := []PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048}}
	active := func(letter string, allocated int64, temp bool) PagefileActiveVolume {
		return PagefileActiveVolume{DriveLetter: letter, AllocatedSizeMB: allocated, TempPageFile: temp}
	}
	for _, tc := range []struct {
		name      string
		automatic bool
		pending   []PagefileVolume
		active    []PagefileActiveVolume
		want      bool
	}{
		{"automatic with active pagefile needs no reboot", true, nil, []PagefileActiveVolume{active("C:", 4096, false)}, false},
		{"automatic without any active pagefile needs reboot", true, nil, nil, true},
		{"automatic with only a temp pagefile needs reboot", true, nil, []PagefileActiveVolume{active("C:", 4096, true)}, true},
		{"automatic with temp plus non-temp needs no reboot", true, nil, []PagefileActiveVolume{active("D:", 512, true), active("C:", 4096, false)}, false},
		{"matching pending and active", false, pending, []PagefileActiveVolume{active("C:", 1500, false)}, false},
		{"allocated below pending range", false, pending, []PagefileActiveVolume{active("C:", 512, false)}, true},
		{"allocated above pending range", false, pending, []PagefileActiveVolume{active("C:", 4096, false)}, true},
		{"pending letter missing from active", false, pending, nil, true},
		{"extra active letter diverges", false, pending, []PagefileActiveVolume{active("C:", 1500, false), active("D:", 512, false)}, true},
		{"temp pagefile excluded from match", false, pending, []PagefileActiveVolume{active("C:", 1500, false), active("D:", 512, true)}, false},
		{"0/0 pending accepts any allocation", false,
			[]PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 0, MaximumSizeMB: 0}},
			[]PagefileActiveVolume{active("C:", 8192, false)}, false},
		{"0/0 pending letter must exist", false,
			[]PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 0, MaximumSizeMB: 0}},
			nil, true},
		{"no_pagefile pending rows ignored", false,
			[]PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048}, {DriveLetter: "D:", NoPagefile: true}},
			[]PagefileActiveVolume{active("C:", 1500, false)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := computePagefileRebootRequired(tc.automatic, tc.pending, tc.active); got != tc.want {
				t.Errorf("rebootRequired = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPendingMatchesInput(t *testing.T) {
	state := &PagefileState{
		AutomaticManaged: false,
		Volumes:          []PagefileVolume{{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048}},
	}
	if !pendingMatchesInput(state, PagefileInput{Volumes: []PagefileVolumeInput{
		{DriveLetter: "c", InitialSizeMB: 1024, MaximumSizeMB: 2048},
		{DriveLetter: "D:", NoPagefile: true}, // absent on host: matches
	}}) {
		t.Error("matching pending (with absent no_pagefile drive) must match")
	}
	if pendingMatchesInput(state, PagefileInput{Volumes: []PagefileVolumeInput{
		{DriveLetter: "C:", InitialSizeMB: 512, MaximumSizeMB: 2048},
	}}) {
		t.Error("size mismatch must not match")
	}
	if pendingMatchesInput(state, PagefileInput{Volumes: []PagefileVolumeInput{
		{DriveLetter: "D:", InitialSizeMB: 512, MaximumSizeMB: 512},
	}}) {
		t.Error("different letter set must not match")
	}
	if pendingMatchesInput(nil, PagefileInput{AutomaticManaged: true}) {
		t.Error("nil state must not match")
	}
	auto := &PagefileState{AutomaticManaged: true, Volumes: []PagefileVolume{{DriveLetter: "C:"}}}
	if !pendingMatchesInput(auto, PagefileInput{AutomaticManaged: true}) {
		t.Error("automatic mode matches on the flag alone (vestigial entries ignored)")
	}
	if pendingMatchesInput(auto, PagefileInput{Volumes: []PagefileVolumeInput{{DriveLetter: "C:", InitialSizeMB: 1, MaximumSizeMB: 1}}}) {
		t.Error("automatic state must not match a custom input")
	}
	// A no_pagefile drive that unexpectedly has a pending entry diverges.
	withD := &PagefileState{AutomaticManaged: false, Volumes: []PagefileVolume{
		{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048},
		{DriveLetter: "D:", InitialSizeMB: 512, MaximumSizeMB: 512},
	}}
	if pendingMatchesInput(withD, PagefileInput{Volumes: []PagefileVolumeInput{
		{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048},
		{DriveLetter: "D:", NoPagefile: true},
	}}) {
		t.Error("entry present on a no_pagefile drive must not match")
	}
	if !pendingConfigsEqual(state, state) {
		t.Error("identical states must be equal")
	}
	if pendingConfigsEqual(state, nil) || pendingConfigsEqual(nil, state) {
		t.Error("nil states must never be equal")
	}
	if pendingConfigsEqual(auto, state) {
		t.Error("automatic vs custom must not be equal")
	}
}

// ---------------------------------------------------------------------------
// Error kinds
// ---------------------------------------------------------------------------

func TestMapPagefileKind(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want PagefileErrorKind
	}{
		{"drive_letter_invalid", PagefileErrorDriveLetterInvalid},
		{"duplicate_drive_letter", PagefileErrorDuplicateDriveLetter},
		{"volume_not_found", PagefileErrorVolumeNotFound},
		{"invalid_size", PagefileErrorInvalidSize},
		{"size_exceeds_volume", PagefileErrorSizeExceedsVolume},
		{"automatic_managed_conflict", PagefileErrorAutomaticManagedConflict},
		{"access_denied", PagefileErrorAccessDenied},
		{"wmi_error", PagefileErrorWMI},
		{"timeout", PagefileErrorTimeout},
		{"unknown", PagefileErrorUnknown},
		{"bogus", PagefileErrorUnknown},
		{"", PagefileErrorUnknown},
	} {
		if got := mapPagefileKind(tc.in); got != tc.want {
			t.Errorf("mapPagefileKind(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestPagefileError_Is(t *testing.T) {
	if !errors.Is(NewPagefileError(PagefileErrorInvalidSize, "m", nil, nil), ErrPagefileInvalidSize) {
		t.Error("Kind-only Is matching must hold for invalid_size")
	}
	if errors.Is(NewPagefileError(PagefileErrorUnknown, "m", nil, nil), ErrPagefileAccessDenied) {
		t.Error("unknown must not match access_denied")
	}
	if !IsPagefileError(NewPagefileError(PagefileErrorTimeout, "m", nil, nil), PagefileErrorTimeout) {
		t.Error("IsPagefileError must report timeout")
	}
	wrapped := fmt.Errorf("outer: %w", NewPagefileError(PagefileErrorVolumeNotFound, "m", errors.New("cause"), map[string]string{"drive_letter": "D:"}))
	var pe *PagefileError
	if !errors.As(wrapped, &pe) || pe.Context["drive_letter"] != "D:" {
		t.Errorf("errors.As must surface context, got %v", wrapped)
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestPagefileRead_MapsPayload(t *testing.T) {
	var calls []pfCall
	defer stubPagefileRun(&calls, func(string) (string, string, error) {
		return pfOK(t, pfPayload(map[string]any{
			"paging_files": []string{`D:\pagefile.sys 512 512`, `C:\pagefile.sys 1024 2048`, `E:\pagefile.sys 0 0`},
			"active_volumes": []map[string]any{
				pfActive(`D:\pagefile.sys`, 512, false),
				pfActive(`C:\pagefile.sys`, 1500, false),
				pfActive(`E:\pagefile.sys`, 4096, false),
			},
		})), "", nil
	})()

	st, err := NewPagefileClient(newPagefileTestClient(t)).Read(context.Background())
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if st.MachineID != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("MachineID = %q", st.MachineID)
	}
	if st.AutomaticManaged {
		t.Error("AutomaticManaged must be false")
	}
	wantVolumes := []PagefileVolume{
		{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048},
		{DriveLetter: "D:", InitialSizeMB: 512, MaximumSizeMB: 512},
		{DriveLetter: "E:", InitialSizeMB: 0, MaximumSizeMB: 0},
	}
	if len(st.Volumes) != len(wantVolumes) {
		t.Fatalf("Volumes = %v, want %v", st.Volumes, wantVolumes)
	}
	for i := range wantVolumes {
		if st.Volumes[i] != wantVolumes[i] {
			t.Errorf("Volumes[%d] = %+v, want %+v", i, st.Volumes[i], wantVolumes[i])
		}
	}
	// 0/0 entry contributes 0 to the totals.
	if st.TotalInitialSizeMB != 1536 || st.TotalMaximumSizeMB != 2560 {
		t.Errorf("totals = %d/%d, want 1536/2560", st.TotalInitialSizeMB, st.TotalMaximumSizeMB)
	}
	if len(st.ActiveVolumes) != 3 || st.ActiveVolumes[0].DriveLetter != "C:" || st.ActiveVolumes[0].AllocatedSizeMB != 1500 {
		t.Errorf("ActiveVolumes = %+v", st.ActiveVolumes)
	}
	if st.RebootRequired {
		t.Error("pending within range of active must not require reboot")
	}
	if st.Changed {
		t.Error("Read must never report Changed")
	}
	for _, s := range calls {
		if pfExitRe.MatchString(s.script) {
			t.Error("read script must not contain an exit statement (shared session)")
		}
		if !strings.Contains(s.script, "Read-PagefileState") {
			t.Error("read script must call Read-PagefileState")
		}
	}
}

func TestPagefileRead_AutomaticProjectsEmpty(t *testing.T) {
	var calls []pfCall
	defer stubPagefileRun(&calls, func(string) (string, string, error) {
		return pfOK(t, pfPayload(map[string]any{
			"automatic_managed": true,
			// Vestigial registry entries left by Windows or the CIM toggle
			// must be projected away in automatic mode.
			"paging_files": []string{`C:\pagefile.sys 0 0`},
		})), "", nil
	})()

	st, err := NewPagefileClient(newPagefileTestClient(t)).Read(context.Background())
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !st.AutomaticManaged {
		t.Error("AutomaticManaged must be true")
	}
	if len(st.Volumes) != 0 || st.TotalInitialSizeMB != 0 || st.TotalMaximumSizeMB != 0 {
		t.Errorf("automatic projection = volumes %v totals %d/%d, want empty/0/0",
			st.Volumes, st.TotalInitialSizeMB, st.TotalMaximumSizeMB)
	}
	if st.RebootRequired {
		t.Error("automatic mode with an active pagefile must not require reboot")
	}
}

func TestPagefileRead_AutomaticWildcardSentinelProjectsEmpty(t *testing.T) {
	// The stock Windows automatic-managed pending state: a single unsized
	// "?:\pagefile.sys" PagingFiles entry with no sizes (regress-F01). The
	// reader must accept it and project it away, exactly like a sized
	// vestigial entry. The base payload carries a non-temp active
	// pagefile, so no reboot is pending.
	var calls []pfCall
	defer stubPagefileRun(&calls, func(string) (string, string, error) {
		return pfOK(t, pfPayload(map[string]any{
			"automatic_managed": true,
			"paging_files":      []string{`?:\pagefile.sys`},
		})), "", nil
	})()

	st, err := NewPagefileClient(newPagefileTestClient(t)).Read(context.Background())
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !st.AutomaticManaged {
		t.Error("AutomaticManaged must be true")
	}
	if len(st.Volumes) != 0 || st.TotalInitialSizeMB != 0 || st.TotalMaximumSizeMB != 0 {
		t.Errorf("automatic sentinel projection = volumes %v totals %d/%d, want empty/0/0",
			st.Volumes, st.TotalInitialSizeMB, st.TotalMaximumSizeMB)
	}
	if st.RebootRequired {
		t.Error("automatic mode with an active pagefile must not require reboot")
	}
}

func TestPagefileRead_AutomaticMalformedPagingFilesIsError(t *testing.T) {
	// Automatic projection discards vestigial entries, but a genuinely
	// malformed entry must still fail rather than be silently masked: only
	// the documented sentinel (and well-formed entries) are tolerated.
	var calls []pfCall
	defer stubPagefileRun(&calls, func(string) (string, string, error) {
		return pfOK(t, pfPayload(map[string]any{
			"automatic_managed": true,
			"paging_files":      []string{`C:\pagefile.sys not-a-number 2048`},
		})), "", nil
	})()

	_, err := NewPagefileClient(newPagefileTestClient(t)).Read(context.Background())
	if !errors.Is(err, ErrPagefileUnknown) {
		t.Errorf("malformed PagingFiles entry in automatic mode must surface ErrPagefileUnknown, got %v", err)
	}
}

func TestPagefileRead_AutomaticTempOnlyRequiresReboot(t *testing.T) {
	// Automatic mode: only a non-temp active pagefile counts as
	// "Windows is managing a pagefile". A TempPageFile alone means no
	// permanent pagefile is active yet, so reboot_required stays true
	// (the spec temp-exclusion rule for the automatic branch).
	for _, tc := range []struct {
		name   string
		active []map[string]any
		want   bool
	}{
		{
			name:   "temp pagefile only",
			active: []map[string]any{pfActive(`C:\pagefile.sys`, 4096, true)},
			want:   true,
		},
		{
			name: "temp plus non-temp",
			active: []map[string]any{
				pfActive(`C:\pagefile.sys`, 4096, true),
				pfActive(`D:\pagefile.sys`, 512, false),
			},
			want: false,
		},
		{
			name:   "no active pagefile at all",
			active: []map[string]any{},
			want:   true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []pfCall
			restore := stubPagefileRun(&calls, func(string) (string, string, error) {
				return pfOK(t, pfPayload(map[string]any{
					"automatic_managed": true,
					"active_volumes":    tc.active,
				})), "", nil
			})
			st, err := NewPagefileClient(newPagefileTestClient(t)).Read(context.Background())
			restore()
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			if st.RebootRequired != tc.want {
				t.Errorf("RebootRequired = %v, want %v (temp entries excluded in automatic mode)", st.RebootRequired, tc.want)
			}
		})
	}
}

func TestPagefileRead_RebootRequiredWhenPendingDivergesFromActive(t *testing.T) {
	var calls []pfCall
	defer stubPagefileRun(&calls, func(string) (string, string, error) {
		// Active allocation (512) is below the pending minimum (1024):
		// the change only takes effect after a reboot.
		return pfOK(t, pfPayload(map[string]any{
			"active_volumes": []map[string]any{pfActive(`C:\pagefile.sys`, 512, false)},
		})), "", nil
	})()

	st, err := NewPagefileClient(newPagefileTestClient(t)).Read(context.Background())
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !st.RebootRequired {
		t.Error("pending/active divergence must set RebootRequired")
	}
}

func TestPagefileRead_WildcardAndDriveLetterFallback(t *testing.T) {
	var calls []pfCall
	defer stubPagefileRun(&calls, func(string) (string, string, error) {
		return pfOK(t, pfPayload(map[string]any{
			"paging_files": []string{`?:\pagefile.sys 0 0`},
			"active_volumes": []map[string]any{
				// Name carries no parseable drive: the drive_letter field
				// is the fallback.
				{"name": "pagefile.sys", "drive_letter": "c:", "allocated_base_size": int64(4096), "current_usage": int64(1), "peak_usage": int64(2), "temp_pagefile": false},
				// Fully unparseable entries are skipped, not fatal.
				{"name": "", "drive_letter": "", "allocated_base_size": int64(1), "current_usage": int64(1), "peak_usage": int64(1), "temp_pagefile": false},
				pfActive(`D:\pagefile.sys`, 512, true),
			},
		})), "", nil
	})()

	st, err := NewPagefileClient(newPagefileTestClient(t)).Read(context.Background())
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(st.Volumes) != 1 || st.Volumes[0].DriveLetter != "C:" || st.Volumes[0].InitialSizeMB != 0 {
		t.Errorf("wildcard pending = %v, want single 0/0 C:", st.Volumes)
	}
	if len(st.ActiveVolumes) != 2 {
		t.Fatalf("ActiveVolumes = %+v, want 2 (unparseable skipped)", st.ActiveVolumes)
	}
	if st.ActiveVolumes[0].DriveLetter != "C:" || !st.ActiveVolumes[1].TempPageFile {
		t.Errorf("ActiveVolumes = %+v", st.ActiveVolumes)
	}
	if st.RebootRequired {
		t.Error("0/0 pending with a matching active letter (temp excluded) must not require reboot")
	}
}

func TestPagefileRead_MissingMachineGuidIsError(t *testing.T) {
	var calls []pfCall
	defer stubPagefileRun(&calls, func(string) (string, string, error) {
		return pfOK(t, pfPayload(map[string]any{"machine_id": "  "})), "", nil
	})()

	_, err := NewPagefileClient(newPagefileTestClient(t)).Read(context.Background())
	if !errors.Is(err, ErrPagefileUnknown) {
		t.Errorf("missing MachineGuid must be a hard unknown error (no placeholder id), got %v", err)
	}
}

func TestPagefileRead_MalformedPagingFilesIsError(t *testing.T) {
	var calls []pfCall
	defer stubPagefileRun(&calls, func(string) (string, string, error) {
		return pfOK(t, pfPayload(map[string]any{
			"paging_files": []string{`C:\pagefile.sys not-a-number 2048`},
		})), "", nil
	})()

	_, err := NewPagefileClient(newPagefileTestClient(t)).Read(context.Background())
	if !errors.Is(err, ErrPagefileUnknown) {
		t.Errorf("malformed PagingFiles entry must surface ErrPagefileUnknown, got %v", err)
	}
}

func TestPagefileRead_Timeout(t *testing.T) {
	var calls []pfCall
	defer stubPagefileRun(&calls, func(string) (string, string, error) {
		return "", "", context.DeadlineExceeded
	})()

	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	_, err := NewPagefileClient(newPagefileTestClient(t)).Read(ctx)
	if !errors.Is(err, ErrPagefileTimeout) {
		t.Errorf("expected ErrPagefileTimeout, got %v", err)
	}
}

func TestPagefileRead_TransportError(t *testing.T) {
	var calls []pfCall
	defer stubPagefileRun(&calls, func(string) (string, string, error) {
		return "", "boom", fmt.Errorf("dial tcp: connection refused")
	})()

	_, err := NewPagefileClient(newPagefileTestClient(t)).Read(context.Background())
	if !errors.Is(err, ErrPagefileUnknown) {
		t.Errorf("expected ErrPagefileUnknown, got %v", err)
	}
}

func TestPagefileRead_RemoteKindMapping(t *testing.T) {
	for _, tc := range []struct {
		kind string
		want *PagefileError
	}{
		{"access_denied", ErrPagefileAccessDenied},
		{"volume_not_found", ErrPagefileVolumeNotFound},
		{"size_exceeds_volume", ErrPagefileSizeExceedsVolume},
		{"invalid_size", ErrPagefileInvalidSize},
		{"wmi_error", ErrPagefileWMI},
		{"drive_letter_invalid", ErrPagefileDriveLetterInvalid},
		{"duplicate_drive_letter", ErrPagefileDuplicateDriveLetter},
		{"automatic_managed_conflict", ErrPagefileAutomaticManagedConflict},
		{"timeout", ErrPagefileTimeout},
		{"bogus_kind", ErrPagefileUnknown},
	} {
		var calls []pfCall
		restore := stubPagefileRun(&calls, func(string) (string, string, error) {
			return pfErr(t, tc.kind, "remote failure", nil), "", nil
		})
		_, err := NewPagefileClient(newPagefileTestClient(t)).Read(context.Background())
		restore()
		if !errors.Is(err, tc.want) {
			t.Errorf("kind %q: expected %v, got %v", tc.kind, tc.want, err)
		}
	}
}

func TestPagefileRead_MalformedEnvelopeAndPayload(t *testing.T) {
	t.Run("no envelope", func(t *testing.T) {
		var calls []pfCall
		defer stubPagefileRun(&calls, func(string) (string, string, error) {
			return "this is not json\n", "", nil
		})()
		_, err := NewPagefileClient(newPagefileTestClient(t)).Read(context.Background())
		if !errors.Is(err, ErrPagefileUnknown) {
			t.Errorf("expected ErrPagefileUnknown, got %v", err)
		}
	})
	t.Run("envelope data is not a payload object", func(t *testing.T) {
		var calls []pfCall
		defer stubPagefileRun(&calls, func(string) (string, string, error) {
			return pfOK(t, "a-string-not-a-payload"), "", nil
		})()
		_, err := NewPagefileClient(newPagefileTestClient(t)).Read(context.Background())
		if !errors.Is(err, ErrPagefileUnknown) {
			t.Errorf("expected ErrPagefileUnknown, got %v", err)
		}
	})
}

// ---------------------------------------------------------------------------
// Set
// ---------------------------------------------------------------------------

func TestPagefileSet_IdempotentCustom(t *testing.T) {
	var calls []pfCall
	defer stubPagefileRun(&calls, func(script string) (string, string, error) {
		if pfIsPreflightScript(script) {
			return pfOK(t, map[string]any{
				"warnings": []string{"maximum_size_mb 2048 for drive C: exceeds the currently free space (warning only)"},
			}), "", nil
		}
		return pfOK(t, pfPayload(nil)), "", nil
	})()

	st, err := NewPagefileClient(newPagefileTestClient(t)).Set(context.Background(), PagefileInput{
		Volumes: []PagefileVolumeInput{{DriveLetter: "c", InitialSizeMB: 1024, MaximumSizeMB: 2048}},
	})
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if st.Changed {
		t.Error("idempotent Set must report Changed=false")
	}
	// Pre-set read + read-only pre-flight; writes stay at zero.
	if len(calls) != 2 {
		t.Fatalf("idempotent Set must issue the pre-set read plus the preflight, got %d calls", len(calls))
	}
	if pfIsSetScript(calls[0].script) || pfIsSetScript(calls[1].script) {
		t.Error("idempotent Set must not run the write script")
	}
	if !pfIsPreflightScript(calls[1].script) {
		t.Error("second idempotent call must be the read-only preflight")
	}
	if strings.Contains(calls[1].script, "Set-CimInstance") || strings.Contains(calls[1].script, "Set-ItemProperty") {
		t.Error("idempotent preflight must perform no writes")
	}
	if len(st.Warnings) != 1 || !strings.Contains(st.Warnings[0], "free space") {
		t.Errorf("preflight warnings must surface on the idempotent path, got %v", st.Warnings)
	}
}

func TestPagefileSet_IdempotentAutomaticAndNoPagefile(t *testing.T) {
	t.Run("automatic matches on the flag alone", func(t *testing.T) {
		var calls []pfCall
		defer stubPagefileRun(&calls, func(string) (string, string, error) {
			return pfOK(t, pfPayload(map[string]any{
				"automatic_managed": true,
				"paging_files":      []string{`C:\pagefile.sys 0 0`},
			})), "", nil
		})()
		st, err := NewPagefileClient(newPagefileTestClient(t)).Set(context.Background(), PagefileInput{AutomaticManaged: true})
		if err != nil {
			t.Fatalf("Set: %v", err)
		}
		if st.Changed || len(calls) != 1 {
			t.Errorf("Changed=%v calls=%d, want false/1", st.Changed, len(calls))
		}
	})
	t.Run("no_pagefile drive absent on host matches", func(t *testing.T) {
		var calls []pfCall
		defer stubPagefileRun(&calls, func(string) (string, string, error) {
			return pfOK(t, pfPayload(nil)), "", nil
		})()
		st, err := NewPagefileClient(newPagefileTestClient(t)).Set(context.Background(), PagefileInput{
			Volumes: []PagefileVolumeInput{
				{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048},
				{DriveLetter: "D:", NoPagefile: true},
			},
		})
		if err != nil {
			t.Fatalf("Set: %v", err)
		}
		// The sized C: entry triggers the read-only pre-flight (2 calls);
		// the stub answers it with the payload (empty warnings).
		if st.Changed || len(calls) != 2 || (len(calls) == 2 && !pfIsPreflightScript(calls[1].script)) {
			t.Errorf("Changed=%v calls=%d, want false/2 with preflight second", st.Changed, len(calls))
		}
		for _, c := range calls {
			if pfIsSetScript(c.script) {
				t.Error("idempotent Set must not run the write script")
			}
		}
	})
}

func TestPagefileSet_FromAutomaticWildcardSentinelToCustom(t *testing.T) {
	// A stock automatic-managed host (unsized "?:\pagefile.sys" sentinel)
	// must be readable by the pre-set read so a custom Set can proceed to
	// the write script instead of dying on the parse (regress-F01).
	var calls []pfCall
	defer stubPagefileRun(&calls, func(script string) (string, string, error) {
		if pfIsSetScript(script) {
			return pfOK(t, pfPayload(nil)), "", nil
		}
		return pfOK(t, pfPayload(map[string]any{
			"automatic_managed": true,
			"paging_files":      []string{`?:\pagefile.sys`},
		})), "", nil
	})()

	st, err := NewPagefileClient(newPagefileTestClient(t)).Set(context.Background(), PagefileInput{
		Volumes: []PagefileVolumeInput{{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048}},
	})
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if st.AutomaticManaged {
		t.Error("AutomaticManaged must be false after switching to custom")
	}
	if !st.Changed {
		t.Error("switching from automatic to custom must report Changed=true")
	}
	if len(st.Volumes) != 1 || st.Volumes[0].DriveLetter != "C:" || st.Volumes[0].InitialSizeMB != 1024 || st.Volumes[0].MaximumSizeMB != 2048 {
		t.Errorf("volumes = %+v, want single sized C: 1024/2048", st.Volumes)
	}
	if len(calls) != 2 {
		t.Fatalf("expected pre-set read + write script, got %d calls", len(calls))
	}
	if pfIsSetScript(calls[0].script) {
		t.Error("first call must be the pre-set read, not the write script")
	}
	if !pfIsSetScript(calls[1].script) {
		t.Error("second call must be the write script")
	}
}

func TestPagefileSet_IdempotentPreflightErrorSurfaces(t *testing.T) {
	// Even when the pending configuration already matches, a volume that
	// no longer exists (or can no longer hold the configured maximum)
	// must surface from the read-only pre-flight — with zero writes.
	for _, tc := range []struct {
		kind string
		want *PagefileError
	}{
		{"volume_not_found", ErrPagefileVolumeNotFound},
		{"size_exceeds_volume", ErrPagefileSizeExceedsVolume},
	} {
		var calls []pfCall
		restore := stubPagefileRun(&calls, func(script string) (string, string, error) {
			if pfIsPreflightScript(script) {
				return pfErr(t, tc.kind, "preflight failure", map[string]string{"drive_letter": "C:"}), "", nil
			}
			return pfOK(t, pfPayload(nil)), "", nil
		})
		_, err := NewPagefileClient(newPagefileTestClient(t)).Set(context.Background(), PagefileInput{
			Volumes: []PagefileVolumeInput{{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048}},
		})
		restore()
		if !errors.Is(err, tc.want) {
			t.Errorf("kind %q on the idempotent path: expected %v, got %v", tc.kind, tc.want, err)
		}
		if len(calls) != 2 {
			t.Errorf("kind %q: expected pre-set read + preflight, got %d calls", tc.kind, len(calls))
		}
		for _, c := range calls {
			if pfIsSetScript(c.script) {
				t.Error("idempotent preflight failure must not run the write script")
			}
		}
	}
}

func TestPagefileSet_IdempotentPreflightMalformedAndTransportErrors(t *testing.T) {
	// A malformed or failed read-only pre-flight on the idempotent path
	// must surface an error (never silently accept the configuration)
	// and must still perform zero writes.
	t.Run("malformed preflight payload", func(t *testing.T) {
		var calls []pfCall
		defer stubPagefileRun(&calls, func(script string) (string, string, error) {
			if pfIsPreflightScript(script) {
				return pfOK(t, "a-string-not-a-payload"), "", nil
			}
			return pfOK(t, pfPayload(nil)), "", nil
		})()
		_, err := NewPagefileClient(newPagefileTestClient(t)).Set(context.Background(), PagefileInput{
			Volumes: []PagefileVolumeInput{{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048}},
		})
		if !errors.Is(err, ErrPagefileUnknown) {
			t.Fatalf("expected ErrPagefileUnknown, got %v", err)
		}
		if len(calls) != 2 {
			t.Errorf("expected pre-set read + preflight, got %d calls", len(calls))
		}
		for _, c := range calls {
			if pfIsSetScript(c.script) {
				t.Error("malformed preflight must not run the write script")
			}
		}
	})
	t.Run("preflight transport failure", func(t *testing.T) {
		var calls []pfCall
		defer stubPagefileRun(&calls, func(script string) (string, string, error) {
			if pfIsPreflightScript(script) {
				return "", "boom", fmt.Errorf("dial tcp: connection refused")
			}
			return pfOK(t, pfPayload(nil)), "", nil
		})()
		_, err := NewPagefileClient(newPagefileTestClient(t)).Set(context.Background(), PagefileInput{
			Volumes: []PagefileVolumeInput{{DriveLetter: "C:", InitialSizeMB: 1024, MaximumSizeMB: 2048}},
		})
		if !errors.Is(err, ErrPagefileUnknown) {
			t.Fatalf("expected ErrPagefileUnknown, got %v", err)
		}
		for _, c := range calls {
			if pfIsSetScript(c.script) {
				t.Error("failed preflight must not run the write script")
			}
		}
	})
}

func TestMergePagefileWarningsSkipsBlanksAndDuplicates(t *testing.T) {
	got := mergePagefileWarnings(
		[]string{"alpha", " "},
		[]string{"beta", "alpha", "", "beta", "gamma"},
	)
	want := []string{"alpha", " ", "beta", "gamma"}
	if len(got) != len(want) {
		t.Fatalf("merged = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("merged[%d] = %q, want %q (full: %v)", i, got[i], want[i], got)
		}
	}
	if got := mergePagefileWarnings(nil, nil); len(got) != 0 {
		t.Errorf("nil merge = %v, want empty", got)
	}
}

func TestPagefileSet_IdempotentAllNoPagefileWarns(t *testing.T) {
	var calls []pfCall
	defer stubPagefileRun(&calls, func(string) (string, string, error) {
		return pfOK(t, pfPayload(map[string]any{
			"paging_files":   []string{},
			"active_volumes": []map[string]any{pfActive(`C:\pagefile.sys`, 1024, true)},
			"warnings":       []string{},
		})), "", nil
	})()

	st, err := NewPagefileClient(newPagefileTestClient(t)).Set(context.Background(), PagefileInput{
		Volumes: []PagefileVolumeInput{{DriveLetter: "C:", NoPagefile: true}},
	})
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if st.Changed {
		t.Error("idempotent all-no_pagefile Set must report Changed=false")
	}
	found := false
	for _, w := range st.Warnings {
		if strings.Contains(w, "no permanent pagefile") {
			found = true
		}
	}
	if !found {
		t.Errorf("idempotent all-no_pagefile Set must warn about the missing permanent pagefile, got %v", st.Warnings)
	}
	// No sized volumes: only the pre-set read, no preflight or write.
	if len(calls) != 1 || pfIsPreflightScript(calls[0].script) {
		t.Errorf("all-no_pagefile idempotent Set calls = %d, want exactly the pre-set read", len(calls))
	}
}

// pfSetStub returns a runner that answers the pre-set read with before and
// the Set script with after.
func pfSetStub(t *testing.T, before, after map[string]any) func(string) (string, string, error) {
	t.Helper()
	return func(script string) (string, string, error) {
		if pfIsSetScript(script) {
			return pfOK(t, after), "", nil
		}
		return pfOK(t, before), "", nil
	}
}

func TestPagefileSet_AppliesCustomWithFlagBeforeRegistry(t *testing.T) {
	var calls []pfCall
	before := pfPayload(nil)
	after := pfPayload(map[string]any{
		"paging_files": []string{`C:\pagefile.sys 2048 4096`, `D:\pagefile.sys 512 1024`},
		"active_volumes": []map[string]any{
			pfActive(`C:\pagefile.sys`, 1500, false),
			pfActive(`D:\pagefile.sys`, 512, false),
		},
		"warnings": []string{"maximum_size_mb 4096 for drive C: exceeds the currently free space"},
	})
	defer stubPagefileRun(&calls, pfSetStub(t, before, after))()

	st, err := NewPagefileClient(newPagefileTestClient(t)).Set(context.Background(), PagefileInput{
		Volumes: []PagefileVolumeInput{
			{DriveLetter: "d", InitialSizeMB: 512, MaximumSizeMB: 1024},
			{DriveLetter: "C:", InitialSizeMB: 2048, MaximumSizeMB: 4096},
		},
	})
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if !st.Changed {
		t.Error("a changing Set must report Changed=true")
	}
	// Changed by this call forces reboot reporting even though the active
	// allocations now fall inside the new pending ranges.
	if !st.RebootRequired {
		t.Error("a changing Set must report RebootRequired=true")
	}
	if len(st.Warnings) != 1 {
		t.Errorf("transient warnings must propagate, got %v", st.Warnings)
	}
	if len(calls) != 2 {
		t.Fatalf("expected pre-set read + set, got %d calls", len(calls))
	}
	setScript := calls[1].script
	if !pfIsSetScript(setScript) {
		t.Fatal("second call must be the set script")
	}
	// Flag write strictly before the registry write on the wire.
	flagIdx := strings.Index(setScript, "Set-CimInstance")
	regIdx := strings.Index(setScript, "Set-ItemProperty")
	if flagIdx < 0 || regIdx < 0 || flagIdx > regIdx {
		t.Errorf("wire write order violated: flag at %d, registry at %d", flagIdx, regIdx)
	}
	for _, want := range []string{
		"Get-Volume",                  // host-side pre-flight
		"$false",                      // desired automatic flag (custom mode)
		`'C:\pagefile.sys 2048 4096'`, // entries via psQuoteList, sorted
		`'D:\pagefile.sys 512 1024'`,
		`'C'`, `'C:'`, `'D'`, `'D:'`, // preflight literals via psQuote
		"1024", // D maximum in preflight
	} {
		if !strings.Contains(setScript, want) {
			t.Errorf("set script missing %q", want)
		}
	}
	if strings.Index(setScript, `'C:\pagefile.sys 2048 4096'`) > strings.Index(setScript, `'D:\pagefile.sys 512 1024'`) {
		t.Error("registry entries must be formatted in canonical sorted order")
	}
	if strings.Contains(setScript, "@@") {
		t.Error("set script must not leak @@ placeholders")
	}
	if pfExitRe.MatchString(setScript) {
		t.Error("set script must not contain an exit statement (shared session)")
	}
}

func TestPagefileSet_AppliesAutomatic(t *testing.T) {
	var calls []pfCall
	before := pfPayload(nil)
	after := pfPayload(map[string]any{
		"automatic_managed": true,
		"paging_files":      []string{},
	})
	defer stubPagefileRun(&calls, pfSetStub(t, before, after))()

	st, err := NewPagefileClient(newPagefileTestClient(t)).Set(context.Background(), PagefileInput{AutomaticManaged: true})
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if !st.Changed || !st.AutomaticManaged {
		t.Errorf("Changed=%v AutomaticManaged=%v, want true/true", st.Changed, st.AutomaticManaged)
	}
	if len(calls) != 2 || !strings.Contains(calls[1].script, "$true") {
		t.Errorf("automatic set script must render $true, calls=%d", len(calls))
	}
	// In automatic mode the registry value is left to Windows: the script
	// must not clear it unconditionally (guarded by -not $DesiredAuto).
	if !strings.Contains(calls[1].script, "if (-not $DesiredAuto)") {
		t.Error("registry write must be guarded to custom mode")
	}
}

func TestPagefileSet_AllNoPagefileWarns(t *testing.T) {
	var calls []pfCall
	before := pfPayload(nil)
	after := pfPayload(map[string]any{
		"paging_files":   []string{},
		"active_volumes": []map[string]any{pfActive(`C:\pagefile.sys`, 1024, true)},
		// No warnings from the host script: the Go layer must inject the
		// no-permanent-pagefile warning for an all-no_pagefile config.
		"warnings": []string{},
	})
	defer stubPagefileRun(&calls, pfSetStub(t, before, after))()

	st, err := NewPagefileClient(newPagefileTestClient(t)).Set(context.Background(), PagefileInput{
		Volumes: []PagefileVolumeInput{{DriveLetter: "C:", NoPagefile: true}},
	})
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	found := false
	for _, w := range st.Warnings {
		if strings.Contains(w, "no permanent pagefile") {
			found = true
		}
	}
	if !found {
		t.Errorf("all-no_pagefile Set must warn about the missing permanent pagefile, got %v", st.Warnings)
	}
}

func TestPagefileSet_VerificationMismatchIsWMIError(t *testing.T) {
	var calls []pfCall
	before := pfPayload(nil)
	// The host script claims success but the observed pending config does
	// not match the desired one.
	after := pfPayload(nil)
	defer stubPagefileRun(&calls, pfSetStub(t, before, after))()

	_, err := NewPagefileClient(newPagefileTestClient(t)).Set(context.Background(), PagefileInput{
		Volumes: []PagefileVolumeInput{{DriveLetter: "C:", InitialSizeMB: 2048, MaximumSizeMB: 4096}},
	})
	if !errors.Is(err, ErrPagefileWMI) {
		t.Errorf("expected ErrPagefileWMI on verification mismatch, got %v", err)
	}
}

func TestPagefileSet_RejectsInvalidInputClientSide(t *testing.T) {
	var calls []pfCall
	defer stubPagefileRun(&calls, func(string) (string, string, error) {
		return pfOK(t, pfPayload(nil)), "", nil
	})()

	client := NewPagefileClient(newPagefileTestClient(t))
	for _, tc := range []struct {
		name  string
		input PagefileInput
		want  error
	}{
		{"automatic conflict", PagefileInput{AutomaticManaged: true, Volumes: []PagefileVolumeInput{{DriveLetter: "C:", InitialSizeMB: 1, MaximumSizeMB: 1}}}, ErrPagefileAutomaticManagedConflict},
		{"empty custom", PagefileInput{}, ErrPagefileAutomaticManagedConflict},
		{"duplicate letter", PagefileInput{Volumes: []PagefileVolumeInput{
			{DriveLetter: "C", InitialSizeMB: 1024, MaximumSizeMB: 2048},
			{DriveLetter: "c:", InitialSizeMB: 512, MaximumSizeMB: 512},
		}}, ErrPagefileDuplicateDriveLetter},
		{"mixed zero", PagefileInput{Volumes: []PagefileVolumeInput{{DriveLetter: "C:", InitialSizeMB: 0, MaximumSizeMB: 2048}}}, ErrPagefileInvalidSize},
		{"bad letter", PagefileInput{Volumes: []PagefileVolumeInput{{DriveLetter: "CC", InitialSizeMB: 1024, MaximumSizeMB: 2048}}}, ErrPagefileDriveLetterInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := client.Set(context.Background(), tc.input); !errors.Is(err, tc.want) {
				t.Errorf("expected %v, got %v", tc.want, err)
			}
		})
	}
	if len(calls) != 0 {
		t.Errorf("client-side validation must not reach the host, got %d calls", len(calls))
	}
}

func TestPagefileSet_RemoteKindMapping(t *testing.T) {
	for _, tc := range []struct {
		kind string
		want *PagefileError
	}{
		{"volume_not_found", ErrPagefileVolumeNotFound},
		{"size_exceeds_volume", ErrPagefileSizeExceedsVolume},
		{"access_denied", ErrPagefileAccessDenied},
		{"wmi_error", ErrPagefileWMI},
		{"invalid_size", ErrPagefileInvalidSize},
	} {
		var calls []pfCall
		restore := stubPagefileRun(&calls, func(script string) (string, string, error) {
			if pfIsSetScript(script) {
				return pfErr(t, tc.kind, "remote set failure", nil), "", nil
			}
			return pfOK(t, pfPayload(nil)), "", nil
		})
		_, err := NewPagefileClient(newPagefileTestClient(t)).Set(context.Background(), PagefileInput{
			Volumes: []PagefileVolumeInput{{DriveLetter: "C:", InitialSizeMB: 2048, MaximumSizeMB: 4096}},
		})
		restore()
		if !errors.Is(err, tc.want) {
			t.Errorf("kind %q: expected %v, got %v", tc.kind, tc.want, err)
		}
	}
}

func TestPagefileSet_PreReadFailurePropagates(t *testing.T) {
	var calls []pfCall
	defer stubPagefileRun(&calls, func(string) (string, string, error) {
		return "", "", fmt.Errorf("dial tcp: connection refused")
	})()

	_, err := NewPagefileClient(newPagefileTestClient(t)).Set(context.Background(), PagefileInput{
		Volumes: []PagefileVolumeInput{{DriveLetter: "C:", InitialSizeMB: 2048, MaximumSizeMB: 4096}},
	})
	if !errors.Is(err, ErrPagefileUnknown) {
		t.Fatalf("expected ErrPagefileUnknown, got %v", err)
	}
	if len(calls) != 1 {
		t.Errorf("failed pre-set read must not be followed by a set, got %d calls", len(calls))
	}
}

func TestPagefileSet_MalformedSetResponse(t *testing.T) {
	var calls []pfCall
	defer stubPagefileRun(&calls, func(script string) (string, string, error) {
		if pfIsSetScript(script) {
			return "garbage-not-json\n", "", nil
		}
		return pfOK(t, pfPayload(nil)), "", nil
	})()

	_, err := NewPagefileClient(newPagefileTestClient(t)).Set(context.Background(), PagefileInput{
		Volumes: []PagefileVolumeInput{{DriveLetter: "C:", InitialSizeMB: 2048, MaximumSizeMB: 4096}},
	})
	if !errors.Is(err, ErrPagefileUnknown) {
		t.Errorf("expected ErrPagefileUnknown on malformed set response, got %v", err)
	}
}

func TestNewWindowsPagefileClientAlias(t *testing.T) {
	c := newPagefileTestClient(t)
	if NewWindowsPagefileClient(c) == nil || NewPagefileClient(c) == nil {
		t.Fatal("constructors must return a client")
	}
	var _ PagefileClient = NewPagefileClient(c)
}
