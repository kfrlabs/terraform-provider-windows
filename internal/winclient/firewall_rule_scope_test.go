package winclient

import (
	"context"
	"strings"
	"testing"
)

func frScopePrior() map[string]any {
	m := frPriorAllowJSON("22")
	m["profile"] = []string{"Any"}
	m["remote_port"] = []string{"Any"}
	m["local_address"] = []string{"Any"}
	m["remote_address"] = []string{"Any"}
	m["program"] = "Any"
	m["service"] = "Any"
	m["interface_type"] = "Any"
	return m
}

// testManagementPath: client 172.31.248.83:49890, server 172.18.122.203:22.
func TestFirewallUpdate_GuardScopeNarrowing(t *testing.T) {
	for _, tc := range []struct {
		name     string
		prior    func(map[string]any)
		profile  string
		sshdPath string
		edit     func(*FirewallRuleInput)
		refused  string
	}{
		{name: "remote_address excluding client", edit: func(i *FirewallRuleInput) { i.RemoteAddress = []string{"203.0.113.0/24"} }, refused: "remote_address"},
		{name: "remote_address keyword", edit: func(i *FirewallRuleInput) { i.RemoteAddress = []string{"LocalSubnet"} }, refused: "remote_address"},
		{name: "local_address excluding server", edit: func(i *FirewallRuleInput) { i.LocalAddress = []string{"10.0.0.1"} }, refused: "local_address"},
		{name: "remote_port single client port", edit: func(i *FirewallRuleInput) { i.RemotePort = []string{"49890"} }, refused: "remote_port"},
		{name: "remote_port narrow range around client port", edit: func(i *FirewallRuleInput) { i.RemotePort = []string{"49152-65535"} }, refused: "remote_port"},
		{name: "program", edit: func(i *FirewallRuleInput) { i.Program = `C:\Other\other.exe` }, refused: "program"},
		{name: "service", edit: func(i *FirewallRuleInput) { i.Service = "W32Time" }, refused: "service"},
		{name: "interface_type", edit: func(i *FirewallRuleInput) { i.InterfaceType = "Wireless" }, refused: "interface_type"},
		{name: "profile excluding session", profile: "Public", edit: func(i *FirewallRuleInput) { i.Profile = []string{"Domain"} }, refused: "profile"},
		{name: "profile with unknown session", edit: func(i *FirewallRuleInput) { i.Profile = []string{"Domain"} }, refused: "profile"},
		{name: "profile containing session", profile: "Domain", edit: func(i *FirewallRuleInput) { i.Profile = []string{"Domain", "Private"} }},
		{name: "remote_address containing client", edit: func(i *FirewallRuleInput) { i.RemoteAddress = []string{"172.31.248.0/255.255.255.0"} }},
		{name: "remote_address range containing client", edit: func(i *FirewallRuleInput) { i.RemoteAddress = []string{"172.31.248.1-172.31.248.100"} }},
		{name: "local_address server", edit: func(i *FirewallRuleInput) { i.LocalAddress = []string{"172.18.122.203"} }},
		{name: "remote_port all non-privileged ports", edit: func(i *FirewallRuleInput) { i.RemotePort = []string{"1024-65535"} }},
		{name: "program sshd", edit: func(i *FirewallRuleInput) { i.Program = `C:\Windows\System32\OpenSSH\sshd.exe` }},
		{name: "program sshd via SystemRoot", edit: func(i *FirewallRuleInput) { i.Program = `%systemroot%\system32\OpenSSH\sshd.exe` }},
		{name: "program sshd at another path", edit: func(i *FirewallRuleInput) { i.Program = `C:\Temp\sshd.exe` }, refused: "program"},
		{name: "service sshd", edit: func(i *FirewallRuleInput) { i.Service = "sshd" }},
		{
			name:  "unchanged keyword scope",
			prior: func(m map[string]any) { m["remote_address"] = []string{"LocalSubnet"} },
			edit:  func(i *FirewallRuleInput) { i.RemoteAddress = []string{"localsubnet"}; i.Description = "new" },
		},
		{
			name:  "prior scope already excludes session",
			prior: func(m map[string]any) { m["program"] = `C:\app.exe` },
			edit:  func(i *FirewallRuleInput) { i.RemoteAddress = []string{"203.0.113.1"} },
		},
		{
			// A renamed sshd binary must not let the prior gate conclude
			// exclusion by leaf name: the probed path is authoritative.
			name:     "prior program is the renamed running sshd",
			prior:    func(m map[string]any) { m["program"] = `C:\OpenSSH\OpenSSHd.exe` },
			sshdPath: `C:\OpenSSH\OpenSSHd.exe`,
			edit:     func(i *FirewallRuleInput) { i.RemoteAddress = []string{"203.0.113.1"} },
			refused:  "remote_address",
		},
		{
			// A sshd served by a non-conventional service name may still
			// admit the session; the prior service never proves exclusion.
			name:    "prior service is a renamed sshd service",
			prior:   func(m map[string]any) { m["service"] = "sshd2" },
			edit:    func(i *FirewallRuleInput) { i.RemoteAddress = []string{"203.0.113.1"} },
			refused: "remote_address",
		},
		{
			// An IPv4-mapped prior prefix still covers the unmapped
			// client IP, so the narrowing check must run.
			name:    "prior remote prefix is IPv4-mapped",
			prior:   func(m map[string]any) { m["remote_address"] = []string{"::ffff:172.31.248.0/120"} },
			edit:    func(i *FirewallRuleInput) { i.RemoteAddress = []string{"203.0.113.1"} },
			refused: "remote_address",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := frScopePrior()
			if tc.prior != nil {
				tc.prior(prior)
			}
			fw := frNewClient(t)
			runs := 0
			defer frStubCountingRun([]frResponse{{stdout: frOK(t, prior)}}, &runs)()
			mp := testManagementPath()
			mp.NetworkProfile = tc.profile
			mp.SSHDPath = `C:\Windows\System32\OpenSSH\sshd.exe`
			if tc.sshdPath != "" {
				mp.SSHDPath = tc.sshdPath
			}
			mp.SystemRoot = `C:\Windows`
			defer frStubManagementPath(mp, nil, nil)()

			input := FirewallRuleInput{
				Name: "SSH-ALLOW", DisplayName: "SSH Allow", PolicyStore: "PersistentStore",
				Direction: "Inbound", Action: "Allow", Protocol: "TCP", LocalPort: []string{"22"},
			}
			tc.edit(&input)
			_, err := fw.Update(context.Background(), "SSH-ALLOW", "PersistentStore", input)
			if tc.refused == "" {
				if err != nil {
					t.Fatalf("expected update to proceed, got %v", err)
				}
				return
			}
			if !IsFirewallRuleError(err, FirewallRuleErrorMgmtAtRisk) || !strings.Contains(err.Error(), tc.refused) {
				t.Fatalf("expected management_path_at_risk naming %s, got %v", tc.refused, err)
			}
			if runs != 1 {
				t.Errorf("only the prior read may run, got %d dispatches", runs)
			}
		})
	}
}
