// Scope-aware part of the windows_firewall_rule anti-lockout guard (#648):
// narrowing a covering Allow by address, remote port, program, service,
// profile, interface type or edge traversal policy cuts the SSH session
// just like deleting it.
package winclient

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// firewallPriorScopeMayAdmit reports whether the observed rule's scope may
// admit the probed session. Only a scope that provably excludes it returns
// false; keywords and unparseable tokens count as admitting. The service
// axis never proves exclusion here: the running sshd may be served by a
// service other than the conventional "sshd" name, so it stays admissible
// and the new value is still judged provably in firewallNarrowedScope. The
// program axis likewise never proves exclusion (#684: spelling is not
// identity — see firewallProgramMayAdmit). The address axes can prove
// exclusion because their tokens are parsed semantically (literal IPs,
// CIDRs and ranges), not compared as spellings.
func firewallPriorScopeMayAdmit(prior *FirewallRuleState, mp *ManagementPath) bool {
	return (prior.Program == "" || firewallProgramMayAdmit(prior.Program, mp)) &&
		!firewallAddressesExclude(prior.RemoteAddress, mp.ClientIP) &&
		!firewallAddressesExclude(prior.LocalAddress, mp.ServerIP)
}

// firewallNarrowedScope lists the scope attributes that input changes into a
// value which does not provably admit the probed session. An attribute left
// empty in input is retained host-side and therefore unchanged.
func firewallNarrowedScope(prior *FirewallRuleState, input FirewallRuleInput, mp *ManagementPath) []string {
	var out []string
	add := func(name string, changed, admits bool) {
		if changed && !admits {
			out = append(out, name)
		}
	}
	add("remote_address",
		firewallListChanged(prior.RemoteAddress, input.RemoteAddress, canonicalFirewallScopeAddress),
		firewallAddressesProvablyAdmit(input.RemoteAddress, mp.ClientIP))
	add("local_address",
		firewallListChanged(prior.LocalAddress, input.LocalAddress, canonicalFirewallScopeAddress),
		firewallAddressesProvablyAdmit(input.LocalAddress, mp.ServerIP))
	add("remote_port",
		firewallListChanged(prior.RemotePort, input.RemotePort, CanonicalFirewallPort),
		firewallRemotePortsProvablyAdmit(input.RemotePort))
	add("profile",
		firewallListChanged(prior.Profile, input.Profile, strings.ToLower),
		firewallProfilesProvablyAdmit(input.Profile, mp.NetworkProfile))
	add("program",
		input.Program != "" && !strings.EqualFold(input.Program, prior.Program),
		firewallProgramProvablyAdmits(input.Program, mp))
	add("service",
		input.Service != "" && !strings.EqualFold(input.Service, prior.Service),
		firewallServiceAdmitsSSHD(input.Service))
	add("interface_type",
		input.InterfaceType != "" && !strings.EqualFold(input.InterfaceType, prior.InterfaceType),
		strings.EqualFold(input.InterfaceType, "Any"))
	// Edge traversal (#684): Allow -> Block (or to a deferring policy,
	// whose decision is made outside this rule) cannot be proven to
	// still admit the session, so it is a narrowing like every other
	// axis. An empty input is retained host-side and unchanged. The
	// reverse (Block -> Allow) widens and is not flagged.
	add("edge_traversal_policy",
		input.EdgeTraversalPolicy != "" &&
			!strings.EqualFold(strings.TrimSpace(input.EdgeTraversalPolicy), strings.TrimSpace(prior.EdgeTraversalPolicy)),
		firewallEdgeTraversalProvablyAdmits(input.EdgeTraversalPolicy))
	return out
}

// firewallEdgeTraversalProvablyAdmits reports whether an edge traversal
// policy provably admits edge-traversal traffic: only Allow does. Block
// explicitly rejects it, and DeferToUser/DeferToApp defer the decision to
// the user/application outside this rule, so neither proves the session
// still gets through.
func firewallEdgeTraversalProvablyAdmits(policy string) bool {
	return strings.EqualFold(strings.TrimSpace(policy), "Allow")
}

func canonicalFirewallScopeAddress(v string) string {
	return CanonicalFirewallAddress(normaliseFirewallAddress(strings.TrimSpace(v)))
}

func firewallListChanged(prior, input []string, canonicalise func(string) string) bool {
	return len(input) > 0 &&
		!slices.Equal(canonicalFirewallList(prior, canonicalise), canonicalFirewallList(input, canonicalise))
}

// firewallProgramMayAdmit is the conservative counterpart of
// firewallProgramProvablyAdmits for the observed prior rule (#684).
//
// Identity is not spelling. The management-path probe reports the sshd
// path as a process-path spelling (the listener's (Get-Process).Path in
// mgmtpath.go); a rule's program value is just another spelling stored
// host-side. Two different spellings can name the same file: a junction
// or other reparse directory (C:\Link\sshd.exe -> the real sshd
// directory), a symlink or hard link (C:\app.exe hard-linked to sshd.exe),
// 8.3 short names (OPENSH~1, SSHD~1.EXE), forward slashes, \\?\ extended
// prefixes, or drive/volume mount points. String inequality therefore
// proves nothing about identity on the remote host.
//
// Proving a genuinely different program would require resolving both
// files host-side (final-path / reparse resolution, e.g.
// GetFinalPathNameByHandle, plus 8.3 expansion) where the filesystem
// actually lives, falling back to may-admit on any resolution failure.
// The shared probe does no such final-path resolution for arbitrary rule
// programs, and this provider process does not run on that filesystem, so
// no Go-side spelling comparison can disprove identity. Until a host-side
// canonicaliser exists, every program counts as may-admit on the prior
// side — mirroring the service axis, which likewise never proves
// exclusion from a different name. The documented consequence (the
// fail-closed trade-off of this tier-A guard): narrowing even a genuinely
// different program's rule (e.g. remote_address on C:\Other\other.exe) is
// refused when its ports cover the SSH port, unless
// unsafe_skip_management_check is set. That over-refusal is safe; the
// previous behaviour let an alias-spelled sshd rule be narrowed past the
// guard and cut the session.
func firewallProgramMayAdmit(program string, mp *ManagementPath) bool { //nolint:unparam // always true by design (#684): no spelling proves exclusion until host-side final-path resolution exists; tests pin this contract
	if strings.EqualFold(program, "Any") || program == "*" {
		return true
	}
	if firewallProgramProvablyAdmits(program, mp) {
		return true
	}
	// #684: fall through to may-admit. Inequality against the probed
	// sshd spelling does NOT prove a different file (junction / 8.3 /
	// slash / \\?\ aliases may still be the sshd binary), so exclusion
	// is never proven here.
	return true
}

// firewallProgramProvablyAdmits accepts Any or a spelling that is
// lexically the full path of the sshd serving the session; another file
// merely named sshd.exe proves nothing. Only lexical normalisations that
// Windows treats as the same spelling (see
// canonicalFirewallProgramSpelling) are applied, plus expansion of the
// known %SystemRoot%/%windir%/%ProgramFiles% prefixes from the probe.
// Positive proof only: equality after those normalisations proves the
// same path, but inequality proves nothing — junction/8.3/hardlink
// aliases of sshd do not admit provably here and are refused fail-closed
// on the proposed side, while counting as may-admit on the prior side
// (firewallProgramMayAdmit).
func firewallProgramProvablyAdmits(program string, mp *ManagementPath) bool {
	if strings.EqualFold(program, "Any") || program == "*" {
		return true
	}
	for _, v := range [][2]string{
		{"%SystemRoot%", mp.SystemRoot}, {"%windir%", mp.SystemRoot}, {"%ProgramFiles%", mp.ProgramFiles},
	} {
		if name, value := v[0], v[1]; value != "" && len(program) >= len(name) && strings.EqualFold(program[:len(name)], name) {
			program = value + program[len(name):]
			break
		}
	}
	return mp.SSHDPath != "" &&
		strings.EqualFold(canonicalFirewallProgramSpelling(program), canonicalFirewallProgramSpelling(mp.SSHDPath))
}

// canonicalFirewallProgramSpelling normalises only lexical spellings
// Windows treats as the same path: forward slashes become backslashes,
// the \\?\ and \\.\ extended-length prefixes (and \\?\UNC\) are stripped,
// duplicate separators collapse, and a trailing separator is dropped.
// It deliberately does NOT resolve junctions/reparse points, 8.3 short
// names, symlinks/hardlinks or "." / ".." segments ('..' through a
// junction resolves to the target's parent, not the lexical parent, so
// lexical cleaning there would be unsound) — those need host-side
// final-path resolution, and inequality after this normalisation proves
// nothing about identity (#684).
func canonicalFirewallProgramSpelling(p string) string {
	p = strings.ReplaceAll(p, "/", `\`)
	switch {
	case strings.HasPrefix(p, `\\?\UNC\`):
		p = `\\` + p[len(`\\?\UNC\`):]
	case strings.HasPrefix(p, `\\?\`):
		p = p[len(`\\?\`):]
	case strings.HasPrefix(p, `\\.\`):
		p = p[len(`\\.\`):]
	}
	var b strings.Builder
	b.Grow(len(p))
	prevSlash := false
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '\\' {
			if prevSlash && (b.Len() != 1 || i != 1) {
				continue // duplicate separator; the i==1 case keeps a leading UNC "\\"
			}
			prevSlash = true
		} else {
			prevSlash = false
		}
		b.WriteByte(c)
	}
	p = b.String()
	for len(p) > 1 && strings.HasSuffix(p, `\`) {
		if len(p) == 3 && p[1] == ':' {
			break // drive root, e.g. C:\
		}
		if p == `\\` {
			break
		}
		p = p[:len(p)-1]
	}
	return p
}

func firewallServiceAdmitsSSHD(service string) bool {
	return strings.EqualFold(service, "Any") || service == "*" || strings.EqualFold(service, "sshd")
}

// firewallAddressToken reports whether an address token is a literal (IP,
// CIDR or IP-IP range) and, if so, whether it contains ip.
func firewallAddressToken(token string, ip netip.Addr) (literal, contains bool) {
	v := canonicalFirewallScopeAddress(token)
	ip = ip.WithZone("").Unmap()
	if lo, hi, ok := strings.Cut(v, "-"); ok {
		loIP, loErr := netip.ParseAddr(lo)
		hiIP, hiErr := netip.ParseAddr(hi)
		if loErr != nil || hiErr != nil {
			return false, false
		}
		loIP = loIP.WithZone("").Unmap()
		hiIP = hiIP.WithZone("").Unmap()
		return true, loIP.BitLen() == ip.BitLen() && loIP.Compare(ip) <= 0 && ip.Compare(hiIP) <= 0
	}
	if prefix, err := netip.ParsePrefix(v); err == nil {
		// An IPv4-mapped token (::ffff:a.b.c.d/120) still describes the
		// IPv4 space the unmapped session IP lives in; compare in that
		// space (bits above the 96-bit mapping prefix shift down).
		if prefix.Addr().Is4In6() {
			if prefix.Bits() >= 96 {
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			} else {
				return true, prefix.Contains(netip.AddrFrom16(ip.As16()))
			}
		}
		return true, prefix.Contains(ip)
	}
	if addr, err := netip.ParseAddr(v); err == nil {
		return true, addr.WithZone("").Unmap() == ip
	}
	return false, false
}

func firewallAddressesProvablyAdmit(tokens []string, ip netip.Addr) bool {
	for _, tok := range tokens {
		if strings.EqualFold(strings.TrimSpace(tok), "Any") {
			return true
		}
		if _, contains := firewallAddressToken(tok, ip); contains {
			return true
		}
	}
	return false
}

func firewallAddressesExclude(tokens []string, ip netip.Addr) bool {
	for _, tok := range tokens {
		if literal, contains := firewallAddressToken(tok, ip); !literal || contains {
			return false
		}
	}
	return len(tokens) > 0
}

// firewallRemotePortsProvablyAdmit accepts Any or a range covering every
// non-privileged port. The client source port is ephemeral, so a range that
// only contains the current one could refuse the next connection.
func firewallRemotePortsProvablyAdmit(tokens []string) bool {
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if strings.EqualFold(tok, "Any") {
			return true
		}
		lo, hi, ok := strings.Cut(tok, "-")
		if !ok {
			continue
		}
		loN, loErr := strconv.Atoi(strings.TrimSpace(lo))
		hiN, hiErr := strconv.Atoi(strings.TrimSpace(hi))
		if loErr == nil && hiErr == nil && loN <= 1024 && hiN >= 65535 {
			return true
		}
	}
	return false
}

// firewallProfilesProvablyAdmit accepts Any, all three profiles, or a list
// containing the session profile. An unknown session profile ("") only
// qualifies through the first two.
func firewallProfilesProvablyAdmit(profiles []string, session string) bool {
	has := func(name string) bool {
		return slices.ContainsFunc(profiles, func(p string) bool { return strings.EqualFold(strings.TrimSpace(p), name) })
	}
	return has("Any") || (has("Domain") && has("Private") && has("Public")) || (session != "" && has(session))
}
