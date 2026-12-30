// Package provider — unit tests for readLocalSource size bounding (#635).
//
// C1: a sparse file larger than winclient.FileMaxContentBytes is rejected
// with the over-limit error without being read into memory (Stat-before-Open
// plus an io.LimitReader cap of FileMaxContentBytes+1; the construction pin
// below is a regression guard only — the behavioural sparse-file tests are
// the proof).
// C2: exactly FileMaxContentBytes is accepted, FileMaxContentBytes+1 is
// rejected, and missing/unreadable paths keep the
// `cannot read source file %q` error shape.
// C3: the plan path (planContentSHA256 -> resolveInlineBytes ->
// readLocalSource) fails with the limit diagnostic instead of hashing an
// oversized source; a small source resolves unchanged at plan and apply.
// C4: the existing file_content / windows_file suites (run alongside these
// tests) cover the unchanged behaviour.
package provider

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// makeSparseFile635 creates a file of exactly size bytes via Truncate, so
// no payload bytes are ever written or allocated for oversized fixtures.
func makeSparseFile635(t *testing.T, size int64) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), fmt.Sprintf("sparse-%d.bin", size))
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create sparse fixture: %v", err)
	}
	if err := f.Truncate(size); err != nil {
		_ = f.Close()
		t.Fatalf("truncate sparse fixture to %d bytes: %v", size, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close sparse fixture: %v", err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat sparse fixture: %v", err)
	}
	if info.Size() != size {
		t.Fatalf("sparse fixture size = %d, want %d", info.Size(), size)
	}
	return p
}

// readLocalSourceWithTimeout635 calls readLocalSource and fails the test if
// it does not return promptly, so a regression that blocks on Open (FIFO,
// device) or streams an unbounded file cannot hang the suite.
func readLocalSourceWithTimeout635(t *testing.T, p string) ([]byte, error) {
	t.Helper()
	type result635 struct {
		b   []byte
		err error
	}
	done := make(chan result635, 1)
	go func() {
		b, err := readLocalSource(p)
		done <- result635{b: b, err: err}
	}()
	select {
	case r := <-done:
		return r.b, r.err
	case <-time.After(10 * time.Second):
		t.Fatalf("readLocalSource(%q) did not return within 10s (blocked or unbounded read)", p)
		return nil, nil
	}
}

func assertOverLimitError635(t *testing.T, p string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("readLocalSource(%q): expected over-limit error, got nil", p)
	}
	want := fmt.Sprintf("%q is larger than the %d byte limit of windows_file", p, winclient.FileMaxContentBytes)
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error = %q, want substring %q", err.Error(), want)
	}
}

// C1: a sparse file far larger than the cap is rejected with the over-limit
// error mentioning the path and the limit, returning no bytes. The fixture
// is created with Truncate (sparse), never by writing payload bytes; a
// whole-file read of this fixture would allocate hundreds of MiB, so the
// prompt error return is the behavioural proof of the early Stat reject.
func TestReadLocalSource635_SparseOversizeRejected(t *testing.T) {
	p := makeSparseFile635(t, winclient.FileMaxContentBytes+(512<<20))
	b, err := readLocalSourceWithTimeout635(t, p)
	assertOverLimitError635(t, p, err)
	if b != nil {
		t.Errorf("bytes = %d bytes, want nil on over-limit rejection", len(b))
	}
}

// C1 construction pin (regression guard only, never sole proof): the
// readLocalSource body must Stat before Open, reject oversized/non-regular
// files from the Stat result, and cap the actual read with
// io.LimitReader(f, FileMaxContentBytes+1) for files that grow after Stat.
func TestReadLocalSource635_BoundedConstruction(t *testing.T) {
	src, err := os.ReadFile("file_content.go")
	if err != nil {
		t.Fatalf("read file_content.go: %v", err)
	}
	body := string(src)
	start := strings.Index(body, "func readLocalSource")
	if start < 0 {
		t.Fatal("readLocalSource not found in file_content.go")
	}
	body = body[start:]
	if end := strings.Index(body, "// downloadSource"); end >= 0 {
		body = body[:end]
	}

	statIdx := strings.Index(body, "os.Stat(path)")
	sizeIdx := strings.Index(body, "if info.Size() > winclient.FileMaxContentBytes")
	openIdx := strings.Index(body, "os.Open(path)")
	limitIdx := strings.Index(body, "io.LimitReader(f, winclient.FileMaxContentBytes+1)")
	for name, idx := range map[string]int{
		"os.Stat(path)": statIdx,
		"info.Size() > winclient.FileMaxContentBytes": sizeIdx,
		"os.Open(path)": openIdx,
		"io.LimitReader(f, winclient.FileMaxContentBytes+1)": limitIdx,
		"!info.Mode().IsRegular()":                           strings.Index(body, "!info.Mode().IsRegular()"),
	} {
		if idx < 0 {
			t.Errorf("readLocalSource body missing %q (bounded-read construction regressed)", name)
		}
	}
	if statIdx >= 0 && sizeIdx >= 0 && openIdx >= 0 && (statIdx >= sizeIdx || sizeIdx >= openIdx) {
		t.Errorf("readLocalSource must Stat and size-check before Open (stat=%d size=%d open=%d)", statIdx, sizeIdx, openIdx)
	}
	if limitIdx >= 0 && openIdx >= 0 && limitIdx < openIdx {
		t.Errorf("LimitReader cap must be applied to the opened file (limit=%d open=%d)", limitIdx, openIdx)
	}
}

// C2: boundary behaviour around FileMaxContentBytes.
func TestReadLocalSource635_Boundary(t *testing.T) {
	t.Run("exactly_limit_accepted", func(t *testing.T) {
		p := makeSparseFile635(t, winclient.FileMaxContentBytes)
		b, err := readLocalSource(p)
		if err != nil {
			t.Fatalf("exactly-limit file rejected: %v", err)
		}
		if int64(len(b)) != winclient.FileMaxContentBytes {
			t.Fatalf("len = %d, want %d", len(b), winclient.FileMaxContentBytes)
		}
		if b[0] != 0 || b[len(b)-1] != 0 {
			t.Errorf("sparse fixture content altered: first=%d last=%d, want zero bytes", b[0], b[len(b)-1])
		}
	})

	t.Run("limit_plus_one_rejected", func(t *testing.T) {
		p := makeSparseFile635(t, winclient.FileMaxContentBytes+1)
		b, err := readLocalSource(p)
		assertOverLimitError635(t, p, err)
		if b != nil {
			t.Errorf("bytes = %d bytes, want nil on rejection", len(b))
		}
	})

	t.Run("small_file_content_preserved", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "small.txt")
		want := []byte("hello windows_file\n")
		if err := os.WriteFile(p, want, 0o600); err != nil {
			t.Fatalf("write small fixture: %v", err)
		}
		b, err := readLocalSource(p)
		if err != nil {
			t.Fatalf("small file rejected: %v", err)
		}
		if string(b) != string(want) {
			t.Errorf("bytes = %q, want %q", b, want)
		}
	})
}

// C2: a missing path keeps the existing `cannot read source file %q`
// error shape. The unreadable-path case lives in the unix-only companion
// file (POSIX permission bits / os.Geteuid do not compile on Windows).
func TestReadLocalSource635_Missing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "does-not-exist.bin")
	b, err := readLocalSource(p)
	if err == nil {
		t.Fatalf("missing path: expected error, got bytes=%v", b)
	}
	want := fmt.Sprintf("cannot read source file %q", p)
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error = %q, want substring %q", err.Error(), want)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("error %v does not wrap os.ErrNotExist", err)
	}
	if b != nil {
		t.Errorf("bytes = %v, want nil", b)
	}
}

// Non-regular sources are rejected promptly (Stat-before-Open) instead of
// blocking or streaming: directories here, FIFOs in the unix-only companion
// file, and /dev/null where available.
func TestReadLocalSource635_NonRegularRejected(t *testing.T) {
	t.Run("directory", func(t *testing.T) {
		p := t.TempDir()
		b, err := readLocalSourceWithTimeout635(t, p)
		if err == nil {
			t.Fatalf("directory source: expected error, got %d bytes", len(b))
		}
		want := fmt.Sprintf("cannot read source file %q: not a regular file", p)
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want substring %q", err.Error(), want)
		}
		if b != nil {
			t.Errorf("bytes = %v, want nil", b)
		}
	})

	t.Run("dev_null", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("/dev/null does not exist on Windows")
		}
		if _, err := os.Stat("/dev/null"); err != nil {
			t.Skipf("/dev/null unavailable: %v", err)
		}
		b, err := readLocalSourceWithTimeout635(t, "/dev/null")
		if err == nil {
			t.Fatalf("/dev/null source: expected error, got %d bytes", len(b))
		}
		want := fmt.Sprintf("cannot read source file %q: not a regular file", "/dev/null")
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want substring %q", err.Error(), want)
		}
		if b != nil {
			t.Errorf("bytes = %v, want nil", b)
		}
	})
}

func fileModelWithSource635(p string) *windowsFileModel {
	return &windowsFileModel{
		Content:         types.StringNull(),
		ContentBase64:   types.StringNull(),
		Source:          types.StringValue(p),
		SourceURL:       types.StringNull(),
		SourceURLSHA256: types.StringNull(),
		Encoding:        types.StringNull(),
	}
}

// C3: the plan path fails with the limit diagnostic (on the `source`
// attribute) instead of hashing an oversized source, while a small source
// still resolves to its exact bytes/hash at plan and via the shared
// apply-time resolver (resolveApplyBytes -> resolveInlineBytes). No lab or
// Windows-host proof is claimed: this is provider-local file handling.
func TestPlanSource635_OversizedFailsAndSmallUnchanged(t *testing.T) {
	t.Run("oversized_plan_fails_with_limit_diagnostic", func(t *testing.T) {
		p := makeSparseFile635(t, winclient.FileMaxContentBytes+(64<<20))
		m := fileModelWithSource635(p)
		var diags diag.Diagnostics
		sha, ok := planContentSHA256(m, &diags)
		if ok || sha != "" {
			t.Errorf("planContentSHA256 = %q, %v; want empty/false (must not hash oversized source)", sha, ok)
		}
		if !diags.HasError() {
			t.Fatalf("expected limit diagnostic, got none: %v", diags)
		}
		errs := diags.Errors()
		if len(errs) != 1 {
			t.Fatalf("got %d diagnostics, want 1: %v", len(errs), diags)
		}
		if errs[0].Summary() != "Cannot read source file" {
			t.Errorf("summary = %q, want %q", errs[0].Summary(), "Cannot read source file")
		}
		wantDetail := fmt.Sprintf("%q is larger than the %d byte limit of windows_file", p, winclient.FileMaxContentBytes)
		if !strings.Contains(errs[0].Detail(), wantDetail) {
			t.Errorf("detail = %q, want substring %q", errs[0].Detail(), wantDetail)
		}
		wp, isPathDiag := errs[0].(diag.DiagnosticWithPath)
		if !isPathDiag {
			t.Fatalf("diagnostic is %T, want path diagnostic on source", errs[0])
		}
		if got, want := wp.Path().String(), path.Root("source").String(); got != want {
			t.Errorf("diagnostic path = %q, want %q", got, want)
		}
	})

	t.Run("oversized_apply_resolver_fails_with_limit_diagnostic", func(t *testing.T) {
		p := makeSparseFile635(t, winclient.FileMaxContentBytes+1)
		m := fileModelWithSource635(p)
		var diags diag.Diagnostics
		b, ok := resolveApplyBytes(m, m, &diags)
		if ok || b != nil {
			t.Errorf("resolveApplyBytes = %d bytes, %v; want nil/false", len(b), ok)
		}
		if !diags.HasError() || !strings.Contains(diags.Errors()[0].Detail(),
			fmt.Sprintf("is larger than the %d byte limit", winclient.FileMaxContentBytes)) {
			t.Errorf("expected over-limit diagnostic, got %v", diags)
		}
	})

	t.Run("small_source_plan_and_apply_unchanged", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "small-source.bin")
		want := []byte("small source payload for windows_file\n")
		if err := os.WriteFile(p, want, 0o600); err != nil {
			t.Fatalf("write small source: %v", err)
		}
		m := fileModelWithSource635(p)

		var diags diag.Diagnostics
		sha, ok := planContentSHA256(m, &diags)
		if !ok || sha != sha256Hex(want) || diags.HasError() {
			t.Errorf("planContentSHA256 = %q, %v, diags=%v; want %q, true, no diags", sha, ok, diags, sha256Hex(want))
		}

		diags = nil
		b, ok := resolveApplyBytes(m, m, &diags)
		if !ok || string(b) != string(want) || diags.HasError() {
			t.Errorf("resolveApplyBytes = %q, %v, diags=%v; want exact small-file bytes", b, ok, diags)
		}
	})
}
