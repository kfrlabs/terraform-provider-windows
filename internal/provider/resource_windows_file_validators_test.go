// Package provider — regression tests for fileNoTraversalValidator (campaign).
//
// The traversal check must catch ".." segments regardless of separator:
// Windows accepts both `\` and `/`, so `C:/temp/../../evil` must fail
// exactly like its backslash spelling. Wildcards and trailing-separator
// behaviour are unchanged.
package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	schemavalidator "github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func validateFilePath(t *testing.T, p string) bool {
	t.Helper()
	v := fileNoTraversalValidator{}
	req := schemavalidator.StringRequest{
		Path:        path.Root("path"),
		ConfigValue: types.StringValue(p),
	}
	resp := &schemavalidator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	return resp.Diagnostics.HasError()
}

func TestFileNoTraversalValidator_RejectsForwardSlashTraversal(t *testing.T) {
	for _, bad := range []string{
		`C:/temp/../../evil`,
		`C:/temp/../evil.txt`,
		`//server/share/../evil.txt`,
		`C:\temp/../../evil.txt`,
		`C:/temp\..\evil.txt`,
	} {
		if !validateFilePath(t, bad) {
			t.Errorf("%q should be rejected (.. traversal)", bad)
		}
	}
}

func TestFileNoTraversalValidator_RejectsBackslashTraversal(t *testing.T) {
	for _, bad := range []string{
		`C:\temp\..\evil.txt`,
		`C:\temp\..\..\evil.txt`,
		`\\server\share\..\evil.txt`,
	} {
		if !validateFilePath(t, bad) {
			t.Errorf("%q should be rejected (.. traversal)", bad)
		}
	}
}

func TestFileNoTraversalValidator_AcceptsCleanPaths(t *testing.T) {
	for _, ok := range []string{
		`C:\temp\file.txt`,
		`C:/temp/file.txt`,
		`\\server\share\file.txt`,
		`C:\temp\sub.dir\file.txt`,
		`C:\temp\...txt`,
	} {
		if validateFilePath(t, ok) {
			t.Errorf("%q should be accepted", ok)
		}
	}
}

func TestFileNoTraversalValidator_NullSkipped(t *testing.T) {
	v := fileNoTraversalValidator{}
	req := schemavalidator.StringRequest{
		Path:        path.Root("path"),
		ConfigValue: types.StringNull(),
	}
	resp := &schemavalidator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("null value should be skipped without error")
	}
}

// #518: an unknown source_url_sha256 (var/local/ternary-derived at validate
// time) must defer CV-4 and the #204 HTTP gate to plan, where the value is
// known. Known null/empty digests still error. Warnings (e.g. unpinned URL)
// may still appear when the digest is unknown, so these cases assert on
// error count and exact error summaries, not on total diagnostics.
func TestFileSourceValidator_UnknownDigestDefersToPlan(t *testing.T) {
	const (
		httpsURL    = "https://mirror.internal/file.bin"
		httpURL     = "http://mirror.internal/file.bin"
		cv4Summary  = "source_url_sha256 is required"
		httpSummary = "source_url_sha256 is required for http:// source_url"
		target      = fileDownloadOnTarget
		terraformDL = fileDownloadOnTerraform
	)
	cases := []struct {
		name          string
		sourceURL     string
		sha256        fileStringState
		downloadOn    fileStringState
		wantErrors    int
		wantSummary   string // exact error summary that must be present, if set
		forbidSummary string // exact error summary that must be absent, if set
	}{
		// a: the #518 bug — known target + unknown digest must not trip CV-4.
		{"target with unknown digest defers CV-4", httpsURL, fileStringUnknown(), fileStringKnown(target), 0, "", cv4Summary},
		// b: known-empty digest is decidable at validate and still fails CV-4.
		{"target with known-empty digest still fails CV-4", httpsURL, fileStringKnown(""), fileStringKnown(target), 1, cv4Summary, ""},
		// c: null digest still fails CV-4.
		{"target with null digest still fails CV-4", httpsURL, fileStringNull(), fileStringKnown(target), 1, cv4Summary, ""},
		// d: terraform download never trips CV-4; a warning may still appear.
		{"terraform with unknown digest has no CV-4 error", httpsURL, fileStringUnknown(), fileStringKnown(terraformDL), 0, "", cv4Summary},
		// e: unknown download_on is undecidable at validate; defer to plan.
		{"unknown download_on with known-empty digest has no CV-4 error", httpsURL, fileStringKnown(""), fileStringUnknown(), 0, "", cv4Summary},
		// f: known http URL + unknown digest defers the HTTP gate to plan.
		{"http with unknown digest has no HTTP integrity error", httpURL, fileStringUnknown(), fileStringNull(), 0, "", httpSummary},
		// g: known http URL + known-empty/null digest still fails the HTTP gate.
		{"http with known-empty digest still fails HTTP gate", httpURL, fileStringKnown(""), fileStringNull(), 1, httpSummary, ""},
		{"http with null digest still fails HTTP gate", httpURL, fileStringNull(), fileStringNull(), 1, httpSummary, ""},
		// Composed: http + target + unknown digest defers both gates (errors==0 covers both summaries).
		{"http target with unknown digest defers CV-4 and HTTP gate", httpURL, fileStringUnknown(), fileStringKnown(target), 0, "", cv4Summary},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diags := fileSourceValidatorDiagsWithStates(t, tc.sourceURL, tc.sha256, tc.downloadOn, false)
			gotErr, _ := fileDiagCounts(diags)
			if gotErr != tc.wantErrors {
				t.Errorf("errors=%d, want %d (diags: %v)", gotErr, tc.wantErrors, diags)
			}
			for _, want := range []struct {
				summary  string
				required bool
			}{
				{tc.wantSummary, tc.wantSummary != ""},
				{tc.forbidSummary, false},
			} {
				if want.summary == "" {
					continue
				}
				found := false
				for _, d := range diags {
					if d.Summary() == want.summary {
						found = true
						break
					}
				}
				if want.required && !found {
					t.Errorf("expected error summary %q, got: %v", want.summary, diags)
				}
				if !want.required && found {
					t.Errorf("unexpected error summary %q in: %v", want.summary, diags)
				}
			}
		})
	}
}
