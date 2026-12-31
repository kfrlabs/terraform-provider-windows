// Package provider — pure classification for the windows_ad_group
// acceptance-test AD probe, plus its unit test.
//
// This file intentionally carries no `acceptance` build tag: the
// classification logic must be testable in the default short build
// (no TF_ACC, no Windows host), while the acceptance suite
// (resource_windows_ad_group_acc_test.go, acceptance tag) calls the same
// function from its PreCheck. Test-only code is fine for both callers —
// no production binary ever links this file.
package provider

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// adGroupProbeVerdict is the outcome of classifying one AD probe result
// (winclient ActiveDirectory Ping: Get-Module check for the
// ActiveDirectory module plus Get-ADDomain under the shared
// -Server/-Credential splat).
type adGroupProbeVerdict string

const (
	// adGroupProbeOK: module present and a domain answered. Run the
	// acceptance tests normally (LAB-AD-01 must land here).
	adGroupProbeOK adGroupProbeVerdict = "ok"
	// adGroupProbeSkip: the host is demonstrably not an AD host
	// (RSAT ActiveDirectory module missing, or no domain controller
	// reachable). The acceptance tests skip with a clear message —
	// this is the GitHub windows-latest situation.
	adGroupProbeSkip adGroupProbeVerdict = "skip"
	// adGroupProbeInconclusive: the probe itself could not decide
	// (transport/auth/permission failure, empty or garbage output).
	// The acceptance tests must NOT skip: they run and fail loudly,
	// exactly as before, so a genuine breakage is never hidden.
	adGroupProbeInconclusive adGroupProbeVerdict = "inconclusive"
)

// classifyADGroupProbe maps one probe outcome to a verdict. It is a pure
// function of (info, err): no env, no clock, no I/O, so it is unit
// tested below without TF_ACC.
//
// Rules, in order:
//
//   - err == nil with a non-empty domain identity (DNSRoot +
//     DistinguishedName from Get-ADDomain) -> ok. A nil error with
//     empty info is inconclusive, never ok.
//   - typed module_missing / server_unreachable errors, and the same
//     conditions surfacing as raw marker text in a plain error
//     ("__AD_MODULE_MISSING__", "[module_missing]", "server
//     unreachable" / "unable to contact" / "domain controller not
//     found" style DC-discovery failures) -> skip.
//   - typed authentication_failed / permission_denied (checked before
//     the generic domain phrases so a rejected credential is never
//     re-labelled "no domain") -> inconclusive.
//   - everything else (transport/dial failures, context errors,
//     malformed or garbage output) -> inconclusive.
func classifyADGroupProbe(info *winclient.ActiveDirectoryDomainInfo, err error) (adGroupProbeVerdict, string) {
	if err == nil {
		if info != nil && strings.TrimSpace(info.DNSRoot) != "" && strings.TrimSpace(info.DistinguishedName) != "" {
			return adGroupProbeOK, ""
		}
		return adGroupProbeInconclusive, "probe returned no error but empty domain info (missing DNSRoot/DistinguishedName)"
	}

	if errors.Is(err, winclient.ErrActiveDirectoryModuleMissing) {
		return adGroupProbeSkip, err.Error()
	}
	if errors.Is(err, winclient.ErrActiveDirectoryServerUnreachable) {
		return adGroupProbeSkip, err.Error()
	}

	lower := strings.ToLower(err.Error())

	// Auth/permission failures are inconclusive (do not skip) and must
	// be checked before the generic domain-unreachable phrases: a
	// rejected second-hop credential can surface with wording that
	// also mentions the server.
	if errors.Is(err, winclient.ErrActiveDirectoryAuthentication) ||
		errors.Is(err, winclient.ErrActiveDirectoryPermission) ||
		strings.Contains(lower, "authentication_failed") ||
		strings.Contains(lower, "permission_denied") {
		return adGroupProbeInconclusive, err.Error()
	}

	// Raw marker fallback: covers plain (untyped) errors carrying the
	// prelude marker or the wire kind, e.g. if the probe ever moves
	// to a raw PowerShell call.
	if strings.Contains(lower, "__ad_module_missing__") ||
		strings.Contains(lower, "module_missing") ||
		(strings.Contains(lower, "activedirectory") && strings.Contains(lower, "not installed")) {
		return adGroupProbeSkip, err.Error()
	}

	domainMarkers := []string{
		"server_unreachable",
		"unable to contact",
		"server is not operational",
		"not operational",
		"cannot find a domain controller",
		"cannot find the domain controller",
		"cannot find an active directory domain controller",
		"domain controller not found",
		"no such host",
		"rpc server is unavailable",
		"name resolution",
		"error 1355",
		"0x8007054b",
	}
	for _, m := range domainMarkers {
		if strings.Contains(lower, m) {
			return adGroupProbeSkip, err.Error()
		}
	}
	if strings.Contains(lower, "domain controller") &&
		(strings.Contains(lower, "not found") || strings.Contains(lower, "unreachable") || strings.Contains(lower, "cannot")) {
		return adGroupProbeSkip, err.Error()
	}

	return adGroupProbeInconclusive, err.Error()
}

// TestADGroupAccProbeClassification pins the pure probe classification:
// module-missing and domain-unreachable markers skip, a successful
// Get-ADDomain is ok, and empty/garbage/auth/transport outcomes are
// inconclusive (never skip, so real failures stay loud).
func TestADGroupAccProbeClassification(t *testing.T) {
	okInfo := &winclient.ActiveDirectoryDomainInfo{
		DomainName:        "LAB",
		DNSRoot:           "lab.priv",
		DistinguishedName: "DC=lab,DC=priv",
		NetBIOSName:       "LAB",
		Forest:            "lab.priv",
		PDCEmulator:       "LAB-AD-01.lab.priv",
	}

	cases := []struct {
		name string
		info *winclient.ActiveDirectoryDomainInfo
		err  error
		want adGroupProbeVerdict
	}{
		{
			name: "ok: Get-ADDomain answered with domain identity",
			info: okInfo,
			err:  nil,
			want: adGroupProbeOK,
		},
		{
			name: "module-missing marker: typed error",
			info: nil,
			err: winclient.NewActiveDirectoryError(
				winclient.ActiveDirectoryErrorModuleMissing,
				"__AD_MODULE_MISSING__: the ActiveDirectory PowerShell module (RSAT-AD-PowerShell) is not installed on this host",
				nil, nil),
			want: adGroupProbeSkip,
		},
		{
			name: "module-missing marker: plain error text",
			info: nil,
			err:  errors.New("__AD_MODULE_MISSING__: the ActiveDirectory PowerShell module (RSAT-AD-PowerShell) is not installed on this host"),
			want: adGroupProbeSkip,
		},
		{
			name: "module-missing marker: wire kind in plain text",
			info: nil,
			err:  fmt.Errorf("active_directory [module_missing]: RSAT not installed"),
			want: adGroupProbeSkip,
		},
		{
			name: "domain-fail marker: typed server_unreachable",
			info: nil,
			err: winclient.NewActiveDirectoryError(
				winclient.ActiveDirectoryErrorServerUnreachable,
				"unable to contact the server: no domain controller could be located",
				nil, nil),
			want: adGroupProbeSkip,
		},
		{
			name: "domain-fail marker: plain DC discovery failure",
			info: nil,
			err:  errors.New("Get-ADDomain: the server is not operational (domain controller not found, error 1355)"),
			want: adGroupProbeSkip,
		},
		{
			name: "empty output: no info and no error",
			info: nil,
			err:  nil,
			want: adGroupProbeInconclusive,
		},
		{
			name: "empty output: info with no domain identity",
			info: &winclient.ActiveDirectoryDomainInfo{},
			err:  nil,
			want: adGroupProbeInconclusive,
		},
		{
			name: "garbage output: unrecognised error text",
			info: nil,
			err:  errors.New("totally unexpected garbage !!!"),
			want: adGroupProbeInconclusive,
		},
		{
			name: "auth failure is inconclusive, not skip",
			info: nil,
			err: winclient.NewActiveDirectoryError(
				winclient.ActiveDirectoryErrorAuthentication,
				"the server rejected the client credentials (logon failure)",
				nil, nil),
			want: adGroupProbeInconclusive,
		},
		{
			name: "transport failure is inconclusive, not skip",
			info: nil,
			err:  errors.New("dial tcp 127.0.0.1:22: connect: connection refused"),
			want: adGroupProbeInconclusive,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := classifyADGroupProbe(tc.info, tc.err)
			if got != tc.want {
				t.Fatalf("classifyADGroupProbe(info=%+v, err=%v) = (%q, %q), want verdict %q", tc.info, tc.err, got, reason, tc.want)
			}
			if got != adGroupProbeOK && strings.TrimSpace(reason) == "" {
				t.Fatalf("verdict %q must carry a non-empty reason (used in the skip/log message)", got)
			}
		})
	}
}
