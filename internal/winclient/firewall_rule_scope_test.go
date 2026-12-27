package winclient

import (
	"context"
	"slices"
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
		{
			// #684 companion: Allow -> Block on a covering rule is a
			// narrowing like every other axis.
			name:    "edge_traversal_policy Allow to Block",
			prior:   func(m map[string]any) { m["edge_traversal_policy"] = "Allow" },
			edit:    func(i *FirewallRuleInput) { i.EdgeTraversalPolicy = "Block" },
			refused: "edge_traversal_policy",
		},
		{
			name:  "edge_traversal_policy Allow unchanged",
			prior: func(m map[string]any) { m["edge_traversal_policy"] = "Allow" },
			edit:  func(i *FirewallRuleInput) { i.EdgeTraversalPolicy = "allow" },
		},
		{
			name: "edge_traversal_policy Block to Allow widening",
			edit: func(i *FirewallRuleInput) { i.EdgeTraversalPolicy = "Allow" },
		},
		{
			// Deferring policies decide outside this rule, so they do
			// not provably admit either.
			name:    "edge_traversal_policy Allow to DeferToUser",
			prior:   func(m map[string]any) { m["edge_traversal_policy"] = "Allow" },
			edit:    func(i *FirewallRuleInput) { i.EdgeTraversalPolicy = "DeferToUser" },
			refused: "edge_traversal_policy",
		},
		{name: "profile excluding session", profile: "Public", edit: func(i *FirewallRuleInput) { i.Profile = []string{"Domain"} }, refused: "profile"},
		{name: "profile with unknown session", edit: func(i *FirewallRuleInput) { i.Profile = []string{"Domain"} }, refused: "profile"},
		{name: "profile containing session", profile: "Domain", edit: func(i *FirewallRuleInput) { i.Profile = []string{"Domain", "Private"} }},
		{name: "remote_address containing client", edit: func(i *FirewallRuleInput) { i.RemoteAddress = []string{"172.31.248.0/255.255.255.0"} }},
		{name: "remote_address range containing client", edit: func(i *FirewallRuleInput) { i.RemoteAddress = []string{"172.31.248.1-172.31.248.100"} }},
		{name: "local_address server", edit: func(i *FirewallRuleInput) { i.LocalAddress = []string{"172.18.122.203"} }},
		{name: "remote_port all non-privileged ports", edit: func(i *FirewallRuleInput) { i.RemotePort = []string{"1024-65535"} }},
		{name: "program sshd", edit: func(i *FirewallRuleInput) { i.Program = `C:\Windows\System32\OpenSSH\sshd.exe` }},
		{name: "program sshd via SystemRoot", edit: func(i *FirewallRuleInput) { i.Program = `%systemroot%\system32\OpenSSH\sshd.exe` }},
		{name: "program sshd forward-slash spelling", edit: func(i *FirewallRuleInput) { i.Program = `C:/Windows/System32/OpenSSH/sshd.exe` }},
		// No extended-length (\\?\) proposed-side case here: '?' is a
		// rejected wildcard in a declared program (ValidateFirewallProgram),
		// so such a spelling can only appear in a host-read prior rule —
		// covered by the prior-side cases below and the direct
		// firewallProgramProvablyAdmits lexical test.
		{
			// 8.3 identity can only be resolved host-side; Go-side
			// spelling equality cannot prove it, so the proposed side
			// refuses fail-closed (the prior side counts it may-admit).
			name:    "program sshd 8.3 spelling not provable Go-side",
			edit:    func(i *FirewallRuleInput) { i.Program = `C:\Windows\System32\OPENSH~1\sshd.exe` },
			refused: "program",
		},
		{name: "program sshd at another path", edit: func(i *FirewallRuleInput) { i.Program = `C:\Temp\sshd.exe` }, refused: "program"},
		{name: "service sshd", edit: func(i *FirewallRuleInput) { i.Service = "sshd" }},
		{
			name:  "unchanged keyword scope",
			prior: func(m map[string]any) { m["remote_address"] = []string{"LocalSubnet"} },
			edit:  func(i *FirewallRuleInput) { i.RemoteAddress = []string{"localsubnet"}; i.Description = "new" },
		},
		{
			// #684: a genuinely different program spelling still counts
			// as may-admit (fail closed). Go-side string inequality
			// cannot prove C:\app.exe is not a hardlink/symlink/junction
			// alias of the running sshd on the remote filesystem, so
			// narrowing this rule's remote_address is refused; the
			// documented escape hatch is unsafe_skip_management_check.
			name:    "prior program genuinely different fails closed",
			prior:   func(m map[string]any) { m["program"] = `C:\app.exe` },
			edit:    func(i *FirewallRuleInput) { i.RemoteAddress = []string{"203.0.113.1"} },
			refused: "remote_address",
		},
		{
			// #684: a junction-style alias of the probed sshd path must
			// count as may-admit, not as proven exclusion.
			name:    "prior program junction alias of sshd",
			prior:   func(m map[string]any) { m["program"] = `C:\Links\sshd.exe` },
			edit:    func(i *FirewallRuleInput) { i.RemoteAddress = []string{"203.0.113.1"} },
			refused: "remote_address",
		},
		{
			name:    "prior program 8.3 alias of sshd",
			prior:   func(m map[string]any) { m["program"] = `C:\Windows\System32\OPENSH~1\sshd.exe` },
			edit:    func(i *FirewallRuleInput) { i.RemoteAddress = []string{"203.0.113.1"} },
			refused: "remote_address",
		},
		{
			name:    "prior program forward-slash alias of sshd",
			prior:   func(m map[string]any) { m["program"] = `C:/Windows/System32/OpenSSH/sshd.exe` },
			edit:    func(i *FirewallRuleInput) { i.RemoteAddress = []string{"203.0.113.1"} },
			refused: "remote_address",
		},
		{
			name:    "prior program extended-length alias of sshd",
			prior:   func(m map[string]any) { m["program"] = `\\?\C:\Windows\System32\OpenSSH\sshd.exe` },
			edit:    func(i *FirewallRuleInput) { i.RemoteAddress = []string{"203.0.113.1"} },
			refused: "remote_address",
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

// #684: on the prior side, no program spelling proves exclusion. Identity
// (junction/reparse, 8.3, hardlink, slash or \\?\ aliases) can only be
// resolved on the remote filesystem, so every spelling — including a
// genuinely different program — counts as may-admit, mirroring the
// service axis.
func TestFirewallProgramMayAdmitNeverProvesExclusionBySpelling(t *testing.T) {
	mp := testManagementPath()
	mp.SSHDPath = `C:\Windows\System32\OpenSSH\sshd.exe`
	mp.SystemRoot = `C:\Windows`
	for _, program := range []string{
		"Any",
		"*",
		"",
		`C:\Windows\System32\OpenSSH\sshd.exe`,
		`C:\Links\sshd.exe`,                      // junction-style alias
		`C:\Windows\System32\OPENSH~1\sshd.exe`,  // 8.3 directory
		`C:\Windows\System32\OpenSSH\SSHD~1.EXE`, // 8.3 leaf
		`C:/Windows/System32/OpenSSH/sshd.exe`,   // forward slashes
		`\\?\C:\Windows\System32\OpenSSH\sshd.exe`, // extended-length prefix
		`%SystemRoot%\System32\OpenSSH\sshd.exe`,
		`%UnknownVar%\sshd.exe`,
		`sshd.exe`,
		`C:\Other\other.exe`, // genuinely different: still fail-closed may-admit
		`C:\app.exe`,
	} {
		if !firewallProgramMayAdmit(program, mp) {
			t.Errorf("firewallProgramMayAdmit(%q) = false, want true (spelling inequality never proves exclusion)", program)
		}
	}
}

// Positive proof on the proposed side is lexical only: exact, slash-,
// prefix- and duplicate-separator variants of the probed path (and the
// %SystemRoot% expansion) prove admission; junction/8.3 aliases and
// genuinely different paths do not (they refuse fail-closed there).
func TestFirewallProgramProvablyAdmitsLexicalSpellings(t *testing.T) {
	mp := testManagementPath()
	mp.SSHDPath = `C:\Windows\System32\OpenSSH\sshd.exe`
	mp.SystemRoot = `C:\Windows`
	cases := []struct {
		program string
		want    bool
	}{
		{"Any", true},
		{"*", true},
		{`C:\Windows\System32\OpenSSH\sshd.exe`, true},
		{`c:/windows/system32/openssh/sshd.exe`, true},
		{`\\?\C:\Windows\System32\OpenSSH\sshd.exe`, true},
		{`\\.\C:\Windows\System32\OpenSSH\sshd.exe`, true},
		{`C:\\Windows\\System32\\OpenSSH\\sshd.exe`, true},
		{`%SystemRoot%\System32\OpenSSH\sshd.exe`, true},
		{`%windir%\System32\OpenSSH\sshd.exe`, true},
		{`C:\Links\sshd.exe`, false}, // junction: needs host-side resolution
		{`C:\Windows\System32\OPENSH~1\sshd.exe`, false},
		{`C:\Windows\System32\OpenSSH\SSHD~1.EXE`, false},
		{`C:\Other\other.exe`, false},
		{`C:\Temp\sshd.exe`, false},
		{`sshd.exe`, false},
		{``, false},
	}
	for _, tc := range cases {
		if got := firewallProgramProvablyAdmits(tc.program, mp); got != tc.want {
			t.Errorf("firewallProgramProvablyAdmits(%q) = %v, want %v", tc.program, got, tc.want)
		}
	}
}

func TestFirewallEdgeTraversalProvablyAdmits(t *testing.T) {
	cases := []struct {
		policy string
		want   bool
	}{
		{"Allow", true},
		{"allow", true},
		{" Allow ", true},
		{"Block", false},
		{"DeferToUser", false},
		{"DeferToApp", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := firewallEdgeTraversalProvablyAdmits(tc.policy); got != tc.want {
			t.Errorf("firewallEdgeTraversalProvablyAdmits(%q) = %v, want %v", tc.policy, got, tc.want)
		}
	}
}

// Issue #684 criterion C1 (named pin): every alias spelling of the probed
// sshd path — junction-style, 8.3, forward-slash and \\?\ — counts as
// may-admit on the prior side, and so does a genuinely different program
// (documented fail-closed rule: spelling inequality never proves a
// different file on the remote host, so narrowing such a rule is refused
// unless unsafe_skip_management_check is set). The proposed side is the
// mirror image: only lexical spellings provably admit; junction/8.3 and
// genuinely different paths do not (fail-closed there too).
func TestFirewall_Issue684_C1_ProgramAliasSpellingsMayAdmit(t *testing.T) {
	mp := testManagementPath()
	mp.SSHDPath = `C:\Windows\System32\OpenSSH\sshd.exe`
	mp.SystemRoot = `C:\Windows`

	cases := []struct {
		label    string
		program  string
		provable bool // firewallProgramProvablyAdmits (proposed side)
	}{
		{label: "exact probed path", program: `C:\Windows\System32\OpenSSH\sshd.exe`, provable: true},
		{label: "forward-slash alias", program: `C:/Windows/System32/OpenSSH/sshd.exe`, provable: true},
		{label: "extended-length alias", program: `\\?\C:\Windows\System32\OpenSSH\sshd.exe`, provable: true},
		{label: "device-namespace alias", program: `\\.\C:\Windows\System32\OpenSSH\sshd.exe`, provable: true},
		{label: "duplicate-separator alias", program: `C:\\Windows\\System32\\OpenSSH\\sshd.exe`, provable: true},
		{label: "junction-style alias", program: `C:\Links\sshd.exe`, provable: false},
		{label: "8.3 directory alias", program: `C:\Windows\System32\OPENSH~1\sshd.exe`, provable: false},
		{label: "8.3 leaf alias", program: `C:\Windows\System32\OpenSSH\SSHD~1.EXE`, provable: false},
		{label: "hardlink-style alias", program: `C:\app.exe`, provable: false},
		{label: "genuinely different program", program: `C:\Other\other.exe`, provable: false},
		{label: "bare leaf name", program: `sshd.exe`, provable: false},
		{label: "unknown environment variable", program: `%UnknownVar%\sshd.exe`, provable: false},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			if !firewallProgramMayAdmit(tc.program, mp) {
				t.Errorf("firewallProgramMayAdmit(%q) = false, want true: spelling inequality never proves exclusion (#684 C1)", tc.program)
			}
			prior := &FirewallRuleState{
				Program:       tc.program,
				RemoteAddress: []string{"Any"},
				LocalAddress:  []string{"Any"},
			}
			if !firewallPriorScopeMayAdmit(prior, mp) {
				t.Errorf("firewallPriorScopeMayAdmit(program=%q) = false, want true (#684 C1)", tc.program)
			}
			if got := firewallProgramProvablyAdmits(tc.program, mp); got != tc.provable {
				t.Errorf("firewallProgramProvablyAdmits(%q) = %v, want %v (lexical positive proof only, #684 C1)", tc.program, got, tc.provable)
			}
		})
	}
}

// Issue #684 criterion C2 (named pin): edge_traversal_policy Allow->Block
// on a covering rule is a narrowing like every other guarded axis and
// must be refused by firewallNarrowedScope; deferring policies do not
// provably admit either. Unchanged (including case-only) values, an empty
// input (retained host-side) and the Block->Allow widening are not
// narrowing. The end-to-end refusal through Update is pinned by
// TestFirewallUpdate_GuardScopeNarrowing/edge_traversal_policy_Allow_to_Block.
func TestFirewall_Issue684_C2_EdgeTraversalPolicyAllowToBlockRefused(t *testing.T) {
	mp := testManagementPath()
	mp.SSHDPath = `C:\Windows\System32\OpenSSH\sshd.exe`
	mp.SystemRoot = `C:\Windows`

	cases := []struct {
		label string
		prior string
		input string
		want  []string // exact firewallNarrowedScope result
	}{
		{label: "Allow to Block refused", prior: "Allow", input: "Block", want: []string{"edge_traversal_policy"}},
		{label: "Allow to DeferToUser refused", prior: "Allow", input: "DeferToUser", want: []string{"edge_traversal_policy"}},
		{label: "Allow to DeferToApp refused", prior: "Allow", input: "DeferToApp", want: []string{"edge_traversal_policy"}},
		{label: "Allow unchanged", prior: "Allow", input: "Allow"},
		{label: "Allow case-only change unchanged", prior: "Allow", input: "allow"},
		{label: "Allow empty input retained host-side", prior: "Allow", input: ""},
		{label: "Block unchanged", prior: "Block", input: "Block"},
		{label: "Block to Allow widening", prior: "Block", input: "Allow"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			prior := &FirewallRuleState{EdgeTraversalPolicy: tc.prior}
			input := FirewallRuleInput{EdgeTraversalPolicy: tc.input}
			got := firewallNarrowedScope(prior, input, mp)
			if !slices.Equal(got, tc.want) {
				t.Errorf("firewallNarrowedScope(prior=%q, input=%q) = %v, want %v (#684 C2)", tc.prior, tc.input, got, tc.want)
			}
		})
	}
}
