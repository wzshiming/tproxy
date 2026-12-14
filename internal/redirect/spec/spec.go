// Package spec carries the arguments of a redirection between the redirect package and the backends that implement it, a package of its own keeps the backends from importing the package that drives them.
package spec

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/wzshiming/netflow/netset"
)

// The networks a Rule may match.
const (
	TCP = "tcp"
	UDP = "udp"
)

// Networks are the networks a Rule may match, in the order the backends handle them.
var Networks = []string{TCP, UDP}

// PortRange is the range of ports from First to Last, both included.
type PortRange = netset.PortRange

// Rule decides what becomes of the outgoing traffic it matches: the traffic of Network to a destination of Destinations, or of the machine itself with Local, and to a destination port of Ports, from a source of Sources and from a source port of SourcePorts.
type Rule struct {
	// Network is TCP or UDP.
	Network string
	// Ports are the destination ports the rule matches, empty matches every port.
	Ports []PortRange
	// Destinations are the networks of the family of the Redirector the rule matches, valid and masked. Without them and without Local the rule matches every destination.
	Destinations []netip.Prefix
	// Local matches the addresses of the machine itself as well.
	Local bool
	// SourcePorts are the source ports the rule matches, empty matches every port.
	SourcePorts []PortRange
	// Sources are the networks of the family of the Redirector the rule matches the sources of, valid and masked. Without them the rule matches every source.
	Sources []netip.Prefix
	// To is the local port the traffic the rule matches is redirected to, 0 lets it reach its destination, or refuses it with Reject.
	To int
	// Reject refuses the traffic the rule matches instead of letting it reach its destination, To is 0 then: the system answers the packet that opens a flow, TCP and UDP alike, as a port no socket listens on.
	Reject bool
}

// AnyDestination reports whether the rule matches every destination.
func (r Rule) AnyDestination() bool {
	return len(r.Destinations) == 0 && !r.Local
}

// AnySource reports whether the rule matches every source address.
func (r Rule) AnySource() bool {
	return len(r.Sources) == 0
}

// Matches reports whether the rule matches the traffic of network from src to dst, local telling whether dst is an address of the machine itself.
func (r Rule) Matches(network string, src, dst netip.AddrPort, local bool) bool {
	if r.Network != network || !matchesPort(r.Ports, dst.Port()) || !matchesPort(r.SourcePorts, src.Port()) {
		return false
	}
	if !r.AnySource() && !contains(r.Sources, src.Addr()) {
		return false
	}
	return r.AnyDestination() || r.Local && local || contains(r.Destinations, dst.Addr())
}

// matchesPort reports whether port is one of ports, every port when there is none.
func matchesPort(ports []PortRange, port uint16) bool {
	return len(ports) == 0 || slices.ContainsFunc(ports, func(p PortRange) bool { return p.Contains(port) })
}

// contains reports whether addr is in one of networks.
func contains(networks []netip.Prefix, addr netip.Addr) bool {
	addr = addr.Unmap()
	return slices.ContainsFunc(networks, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// HasSource reports whether the rule matches the traffic by its source, its address or its port.
func (r Rule) HasSource() bool {
	return !r.AnySource() || len(r.SourcePorts) != 0
}

// Single returns the port of a rule that matches one port and nothing else, 0 for any other rule. A datagram that was redirected by such a rule is known to have been sent to that port even where the system cannot tell where it was sent.
func (r Rule) Single() uint16 {
	if len(r.Ports) == 0 {
		return 0
	}
	port := r.Ports[0].First
	for _, p := range r.Ports {
		if p.First != port || p.Last != port {
			return 0
		}
	}
	return port
}

func (r Rule) String() string {
	var b strings.Builder
	switch {
	case r.Reject:
		b.WriteString("reject ")
	case r.To == 0:
		b.WriteString("pass ")
	default:
		b.WriteString("redirect ")
	}
	b.WriteString(r.Network)
	var dsts []string
	for _, p := range r.Destinations {
		dsts = append(dsts, p.String())
	}
	if r.Local {
		dsts = append(dsts, "local")
	}
	if len(dsts) != 0 {
		b.WriteString(" to " + strings.Join(dsts, ","))
	}
	if len(r.Ports) != 0 {
		b.WriteString(" port " + portsString(r.Ports))
	}
	if len(r.Sources) != 0 {
		srcs := make([]string, len(r.Sources))
		for i, p := range r.Sources {
			srcs[i] = p.String()
		}
		b.WriteString(" from " + strings.Join(srcs, ","))
	}
	if len(r.SourcePorts) != 0 {
		b.WriteString(" sport " + portsString(r.SourcePorts))
	}
	if r.To != 0 {
		b.WriteString(" -> " + strconv.Itoa(r.To))
	}
	return b.String()
}

// portsString returns the ports separated by ",", a range with ".." between its first and its last port, as the rules write them.
func portsString(ranges []PortRange) string {
	ports := make([]string, len(ranges))
	for i, p := range ranges {
		ports[i] = strconv.Itoa(int(p.First))
		if p.Last != p.First {
			ports[i] += ".." + strconv.Itoa(int(p.Last))
		}
	}
	return strings.Join(ports, ",")
}

// Rules are the rules of a redirection, evaluated in order: the first rule that matches the traffic decides what becomes of it, the traffic no rule matches reaches its destination.
type Rules []Rule

// Of returns the rules of network, in order.
func (rs Rules) Of(network string) Rules {
	var kept Rules
	for _, r := range rs {
		if r.Network == network {
			kept = append(kept, r)
		}
	}
	return kept
}

// Redirects reports whether a rule redirects traffic of network.
func (rs Rules) Redirects(network string) bool {
	return slices.ContainsFunc(rs, func(r Rule) bool { return r.Network == network && r.To != 0 })
}

// Rejects reports whether a rule rejects traffic of network.
func (rs Rules) Rejects(network string) bool {
	return slices.ContainsFunc(rs, func(r Rule) bool { return r.Network == network && r.Reject })
}

// Decides reports whether a rule redirects or rejects traffic of network: the rules of other networks let it all through.
func (rs Rules) Decides(network string) bool {
	return rs.Redirects(network) || rs.Rejects(network)
}

// Ports returns the local ports the rules redirect the traffic of network to, sorted and free of duplicates.
func (rs Rules) Ports(network string) []int {
	var ports []int
	for _, r := range rs {
		if r.Network == network && r.To != 0 {
			ports = append(ports, r.To)
		}
	}
	slices.Sort(ports)
	return slices.Compact(ports)
}

// Decide returns the local port the traffic of network from src to dst is redirected to, 0 when it reaches its destination or is rejected, which reject reports. local tells whether dst is an address of the machine itself.
func (rs Rules) Decide(network string, src, dst netip.AddrPort, local bool) (to int, reject bool) {
	for _, r := range rs {
		if r.Matches(network, src, dst, local) {
			return r.To, r.Reject
		}
	}
	return 0, false
}

// Relays reports whether port is a local port the rules redirect the traffic of network to.
func (rs Rules) Relays(network string, port uint16) bool {
	return port != 0 && slices.ContainsFunc(rs, func(r Rule) bool { return r.Network == network && r.To == int(port) })
}

// Trim returns the rules that decide anything, in order: the rules that let traffic through after the last rule of their network that redirects or rejects it change nothing, the traffic no rule matches reaches its destination as well.
func (rs Rules) Trim() Rules {
	last := map[string]int{}
	for i, r := range rs {
		if r.To != 0 || r.Reject {
			last[r.Network] = i
		}
	}
	var kept Rules
	for i, r := range rs {
		if l, ok := last[r.Network]; ok && i <= l {
			kept = append(kept, r)
		}
	}
	return kept
}

// Family is the address family a Redirector redirects the traffic of, each family has a Redirector of its own.
type Family int

const (
	IPv4 Family = iota
	IPv6
)

func (f Family) String() string {
	if f == IPv6 {
		return "IPv6"
	}
	return "IPv4"
}

// Part is one piece of what a backend installs for its rules: Text, which Command takes on its standard input, or as its argument where Command says so. See the Render of each backend.
type Part struct {
	// Command is the command, or the call, that installs Text.
	Command string
	// Text is what Command installs.
	Text string
}
