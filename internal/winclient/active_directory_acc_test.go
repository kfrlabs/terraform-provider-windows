//go:build acceptance

// Package winclient — live acceptance test for the Active Directory
// foundation probe (issue #531).
//
// It constructs a real SSH client from the WINDOWS_* and WINDOWS_AD_*
// environment (the same fallbacks the provider block uses), runs
// Get-ADDomain through the shared AD prelude on the target host and
// asserts the domain identity came back. This exercises the RSAT
// module check, the -Server pin and — when WINDOWS_AD_USERNAME /
// WINDOWS_AD_PASSWORD are set — the second-hop PSCredential built
// from the stdin password. Nothing is created or modified.
//
// Run with: TF_ACC=1 go test -tags acceptance ./internal/winclient/
// -run TestActiveDirectoryPing_Acceptance -v
// Set WINDOWS_AD_EXPECTED_DNS_ROOT to also assert the DNS root
// (e.g. lab.priv on LAB-AD-01).
package winclient

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestActiveDirectoryPing_Acceptance(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set; skipping Active Directory acceptance test")
	}
	cfg := Config{}
	// WINDOWS_INSECURE_IGNORE_HOST_KEY is honoured when explicitly
	// set, mirroring the provider acceptance helpers; otherwise the
	// client fails closed on host key verification as usual.
	if raw, ok := os.LookupEnv(EnvInsecureIgnoreHostKey); ok && raw != "" {
		if v, err := strconv.ParseBool(raw); err == nil && v {
			cfg.InsecureIgnoreHostKey = BoolPtr(true)
		}
	}
	if err := ResolveFromEnv(&cfg, nil); err != nil {
		t.Fatalf("ResolveFromEnv: %v", err)
	}
	if cfg.Host == "" {
		t.Skip("WINDOWS_HOST not set; skipping Active Directory acceptance test")
	}
	if err := cfg.ActiveDirectory.Validate(); err != nil {
		t.Fatalf("invalid AD configuration from environment: %v", err)
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New client: %v", err)
	}
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	info, err := NewActiveDirectoryClient(client).Ping(ctx)
	if err != nil {
		t.Fatalf("Ping (host=%s ad_server=%q credential=%v): %v",
			cfg.Host, cfg.ActiveDirectory.Server, cfg.ActiveDirectory.Username != "", err)
	}
	if info.DistinguishedName == "" || info.DNSRoot == "" {
		t.Fatalf("Ping returned incomplete domain info: %+v", info)
	}
	if want := os.Getenv("WINDOWS_AD_EXPECTED_DNS_ROOT"); want != "" && info.DNSRoot != want {
		t.Errorf("DNSRoot = %q, want %q", info.DNSRoot, want)
	}
	t.Logf("AD ping ok: domain=%s dns_root=%s dn=%s pdc=%s",
		info.DomainName, info.DNSRoot, info.DistinguishedName, info.PDCEmulator)
}
