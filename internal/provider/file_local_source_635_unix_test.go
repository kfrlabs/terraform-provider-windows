//go:build linux || darwin

// Package provider — FIFO companion to file_local_source_635_test.go (#635).
// A FIFO with no writer blocks forever on Open; readLocalSource must reject
// it promptly via the pre-Open Stat instead. Split into a unix-only file so
// syscall.Mkfifo never needs to compile on Windows.
package provider

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestReadLocalSource635_FIFONotRegularRejectedPromptly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "source.fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatalf("mkfifo fixture: %v", err)
	}
	b, err := readLocalSourceWithTimeout635(t, p)
	if err == nil {
		t.Fatalf("FIFO source: expected not-a-regular-file error, got %d bytes", len(b))
	}
	want := fmt.Sprintf("cannot read source file %q: not a regular file", p)
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error = %q, want substring %q", err.Error(), want)
	}
	if b != nil {
		t.Errorf("bytes = %v, want nil", b)
	}
}

// C2: an unreadable regular file keeps the `cannot read source file %q`
// error shape. Skipped when running as root (permission bits bypassed).
func TestReadLocalSource635_Unreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: permission bits are bypassed")
	}
	p := filepath.Join(t.TempDir(), "unreadable.bin")
	if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	if err := os.Chmod(p, 0o000); err != nil {
		t.Fatalf("chmod fixture: %v", err)
	}
	defer func() { _ = os.Chmod(p, 0o600) }()
	b, err := readLocalSource(p)
	if err == nil {
		t.Fatalf("unreadable path: expected error, got %d bytes", len(b))
	}
	want := fmt.Sprintf("cannot read source file %q", p)
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error = %q, want substring %q", err.Error(), want)
	}
}
