// Scope-aware part of the windows_firewall_rule anti-lockout guard (#648):
// narrowing a covering Allow by address, remote port, program, service,
// profile or interface type cuts the SSH session just like deleting it.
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
// and the new value is still judged provably in firewallNarrowedScope.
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
	return out
}

func canonicalFirewallScopeAddress(v string) string {
	return CanonicalFirewallAddress(normaliseFirewallAddress(strings.TrimSpace(v)))
}

func firewallListChanged(prior, input []string, canonicalise func(string) string) bool {
	return len(input) > 0 &&
		!slices.Equal(canonicalFirewallList(prior, canonicalise), canonicalFirewallList(input, canonicalise))
}

// firewallProgramMayAdmit is the conservative counterpart of
// firewallProgramProvablyAdmits for the observed prior rule: exclusion is
// only proven when the probed sshd path is known and the program is a
// concrete path different from it. A missing probe, an unexpanded
// %VAR% token, or a bare file name proves nothing (the running binary
// may have been renamed), so those count as admitting.
func firewallProgramMayAdmit(program string, mp *ManagementPath) bool {
	if strings.EqualFold(program, "Any") || program == "*" {
		return true
	}
	if firewallProgramProvablyAdmits(program, mp) {
		return true
	}
	if mp.SSHDPath == "" || strings.Contains(program, "%") ||
		!strings.ContainsAny(program, `\/`) {
		return true
	}
	return false
}

// firewallProgramProvablyAdmits accepts Any or the full path of the sshd
// serving the session; another file merely named sshd.exe proves nothing.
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
	return mp.SSHDPath != "" && strings.EqualFold(program, mp.SSHDPath)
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
