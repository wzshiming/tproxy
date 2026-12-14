package divert

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// addrRange is a range of addresses of one family, both ends included.
type addrRange struct {
	first, last netip.Addr
}

// rangesOf returns the addresses of set as few ranges as possible, in order: the prefixes of its simplest form, those next to one another joined.
func rangesOf(set netset.Prefixes) []addrRange {
	ranges := []addrRange{}
	for _, p := range set.Prefixes() {
		first := p.Addr()
		raw := first.AsSlice()
		for bit := p.Bits(); bit < len(raw)*8; bit++ {
			raw[bit/8] |= 0x80 >> (bit % 8)
		}
		last, _ := netip.AddrFromSlice(raw)
		if n := len(ranges) - 1; n >= 0 && ranges[n].last.Next() == first {
			ranges[n].last = last
			continue
		}
		ranges = append(ranges, addrRange{first, last})
	}
	return ranges
}

// ruleSet are the rules of a Redirector, with the destinations and the sources of every rule as sets and as ranges of addresses, see Redirector.filter.
type ruleSet struct {
	rules spec.Rules
	// sets are the destinations of every rule and srcSets its sources, the decisions of the loop look in them.
	sets, srcSets []netset.Prefixes
	// ports are the ports of every rule and srcPorts its source ports, merged once: the loop decides for every packet.
	ports, srcPorts []netset.Ports
	// dsts are the destinations of every rule as ranges, which the filter names, nil for a rule of every destination. A rule of the addresses of the machine alone has none: that traffic is loopback traffic for WinDivert, which never sees it.
	dsts [][]addrRange
	// srcs are the sources of every rule as ranges, which the filter names, nil for a rule of every source.
	srcs [][]addrRange
}

// newRuleSet merges the destinations, the sources and the ports of the rules.
func newRuleSet(rules spec.Rules) ruleSet {
	set := ruleSet{
		rules:    rules,
		sets:     make([]netset.Prefixes, len(rules)),
		srcSets:  make([]netset.Prefixes, len(rules)),
		ports:    make([]netset.Ports, len(rules)),
		srcPorts: make([]netset.Ports, len(rules)),
		dsts:     make([][]addrRange, len(rules)),
		srcs:     make([][]addrRange, len(rules)),
	}
	for i, r := range rules {
		set.ports[i] = netset.PortsOf(r.Ports...)
		set.srcPorts[i] = netset.PortsOf(r.SourcePorts...)
		if !r.AnyDestination() {
			set.sets[i] = netset.PrefixesOf(r.Destinations...)
			set.dsts[i] = rangesOf(set.sets[i])
		}
		if !r.AnySource() {
			set.srcSets[i] = netset.PrefixesOf(r.Sources...)
			set.srcs[i] = rangesOf(set.srcSets[i])
		}
	}
	return set
}

// decide returns the local port the traffic of network from srcPort of src to port of dst is redirected to, 0 when it is let through or rejected, which reject reports, like spec.Rules.Decide does for the traffic WinDivert sees.
func (s ruleSet) decide(network string, src netip.Addr, srcPort uint16, dst netip.Addr, port uint16) (to int, reject bool) {
	for i, r := range s.rules {
		if r.Network != network || len(r.Ports) != 0 && !s.ports[i].Contains(port) || len(r.SourcePorts) != 0 && !s.srcPorts[i].Contains(srcPort) {
			continue
		}
		if !r.AnySource() && !s.srcSets[i].Contains(src) {
			continue
		}
		if r.AnyDestination() || s.sets[i].Contains(dst) {
			return r.To, r.Reject
		}
	}
	return 0, false
}

// addresses reports whether a rule of s matches the traffic by its addresses, its destinations or its sources, which the filter may have to leave out, see Redirector.open.
func (s ruleSet) addresses() bool {
	return slices.ContainsFunc(s.rules, func(r spec.Rule) bool { return !r.AnyDestination() || !r.AnySource() })
}

// packetFields are the fields of the filter a rule is matched against: the address and the port of the destination and of the source.
type packetFields struct {
	dst, port, src, srcPort string
}

// filter is the WinDivert filter of the packets of the family of w the reflection loop has to see, the traffic that does not match it keeps flowing as usual. Without withDsts the filter names no address: it is the filter of the rules as if they had no destinations and no sources, which takes more than the rules redirect, and the loop has to let what they do not through itself.
func filterOf(ipv6 bool, m mark.Mark, rules ruleSet, withDsts bool) string {
	addr := "ip."
	if ipv6 {
		addr = "ipv6."
	}
	var outbound []string
	for _, network := range spec.Networks {
		if !rules.rules.Decides(network) {
			continue
		}
		// The answers of the relays, they are reflected again so the client sees them coming from the address it asked for.
		for _, port := range rules.rules.Ports(network) {
			outbound = append(outbound, fmt.Sprintf("(%s and %s.SrcPort == %d)", network, network, port))
		}
		// The traffic of a client. The connections and the datagrams the proxy sends on behalf of a client leave from one of the reserved ports of m, they must never be redirected again.
		outbound = append(outbound, clause(network, notReservedPort(m, network, "Src"), redirectedExpr(network, rules, packetFields{addr + "DstAddr", network + ".DstPort", addr + "SrcAddr", network + ".SrcPort"}, withDsts)))
	}
	var inbound string
	if rules.rules.Redirects(spec.UDP) {
		// A datagram tells nothing about who started the conversation it belongs to. The ones another machine sends are looked at as well, so what this machine answers is not taken for the flow of a client. Only those whose answer the rules would redirect are: the ones from an address and a port the rules redirect the datagrams to, to an address and a port the rules redirect the datagrams from. The sockets of the proxy are left out, what they receive is the traffic of the relay and there is a lot of it.
		inbound = clause("udp", notReservedPort(m, "udp", "Dst"), redirectedExpr(spec.UDP, rules, packetFields{addr + "SrcAddr", "udp.SrcPort", addr + "DstAddr", "udp.DstPort"}, withDsts))
	}

	directions := "(outbound and (" + strings.Join(outbound, " or ") + "))"
	if inbound != "" {
		directions = "(" + directions + " or (inbound and " + inbound + "))"
	}
	if ipv6 {
		return "ipv6 and !loopback and " + directions
	}
	return "ip and !loopback and " + directions
}

// clause joins the tests of a clause of the filter, those that always hold are left out.
func clause(tests ...string) string {
	kept := tests[:0:0]
	for _, test := range tests {
		if test != "true" {
			kept = append(kept, test)
		}
	}
	return "(" + strings.Join(kept, " and ") + ")"
}

// redirectedExpr is the test that holds for the traffic of network that rules, evaluated in order, redirect or reject: the traffic of a rule that redirects or rejects and of no rule that lets it through before it. fields are those of a packet the rules decide by, see Redirector.filter for withDsts.
func redirectedExpr(network string, rules ruleSet, fields packetFields, withDsts bool) string {
	var alternatives, passed []string
	for i, r := range rules.rules {
		if r.Network != network {
			continue
		}
		dsts, srcs := rules.dsts[i], rules.srcs[i]
		if dsts != nil && len(dsts) == 0 {
			// The rule matches nothing WinDivert sees.
			continue
		}
		if r.To == 0 && !r.Reject {
			if dsts == nil && srcs == nil && len(r.Ports) == 0 && len(r.SourcePorts) == 0 {
				// Nothing after it is redirected.
				break
			}
			if (dsts != nil || srcs != nil) && !withDsts {
				// The traffic the rule lets through cannot be told apart, the loop lets it through.
				continue
			}
			var unmatched []string
			if len(r.Ports) != 0 {
				unmatched = append(unmatched, notPortsExpr(fields.port, r.Ports))
			}
			if len(r.SourcePorts) != 0 {
				unmatched = append(unmatched, notPortsExpr(fields.srcPort, r.SourcePorts))
			}
			if dsts != nil {
				unmatched = append(unmatched, outsideExpr(fields.dst, dsts))
			}
			if srcs != nil {
				unmatched = append(unmatched, outsideExpr(fields.src, srcs))
			}
			passed = append(passed, either(unmatched, "false"))
			continue
		}
		var tests []string
		if len(r.Ports) != 0 {
			tests = append(tests, portsExpr(fields.port, r.Ports))
		}
		if len(r.SourcePorts) != 0 {
			tests = append(tests, portsExpr(fields.srcPort, r.SourcePorts))
		}
		if dsts != nil && withDsts {
			tests = append(tests, insideExpr(fields.dst, dsts))
		}
		if srcs != nil && withDsts {
			tests = append(tests, insideExpr(fields.src, srcs))
		}
		tests = append(tests, passed...)
		var test string
		switch len(tests) {
		case 0:
			// Everything the rules before let through is redirected.
			return either(alternatives, "true")
		case 1:
			test = tests[0]
		default:
			test = "(" + strings.Join(tests, " and ") + ")"
		}
		// Without their destinations two rules may take the same traffic.
		if !slices.Contains(alternatives, test) {
			alternatives = append(alternatives, test)
		}
	}
	return either(alternatives, "false")
}

// either is the test that holds when one of alternatives does, or last does.
func either(alternatives []string, last string) string {
	if last == "true" {
		return "true"
	}
	switch len(alternatives) {
	case 0:
		return last
	case 1:
		return alternatives[0]
	}
	return "(" + strings.Join(alternatives, " or ") + ")"
}

// portsExpr is the test that holds for the ports of field in ports, every port when there is none.
func portsExpr(field string, ports []spec.PortRange) string {
	if len(ports) == 0 {
		return "true"
	}
	tests := make([]string, 0, len(ports))
	for _, p := range ports {
		if p.First == p.Last {
			tests = append(tests, fmt.Sprintf("%s == %d", field, p.First))
		} else {
			tests = append(tests, fmt.Sprintf("(%s >= %d and %s <= %d)", field, p.First, field, p.Last))
		}
	}
	if len(tests) == 1 {
		return tests[0]
	}
	return "(" + strings.Join(tests, " or ") + ")"
}

// notPortsExpr is the test that fails for the ports of field in ports, which are not empty. The filter language can only negate a single test, so every range is turned into a pair of tests.
func notPortsExpr(field string, ports []spec.PortRange) string {
	tests := make([]string, 0, len(ports))
	for _, p := range ports {
		if p.First == p.Last {
			tests = append(tests, fmt.Sprintf("%s != %d", field, p.First))
		} else {
			tests = append(tests, fmt.Sprintf("(%s < %d or %s > %d)", field, p.First, field, p.Last))
		}
	}
	if len(tests) == 1 {
		return tests[0]
	}
	return "(" + strings.Join(tests, " and ") + ")"
}

// insideExpr is the test that holds for the addresses in ranges, field is the address of the packet it looks at. The filter language has no notion of a network, so the networks come merged into as few ranges of addresses as possible.
func insideExpr(field string, ranges []addrRange) string {
	tests := make([]string, 0, len(ranges))
	for _, r := range ranges {
		if r.first == r.last {
			tests = append(tests, fmt.Sprintf("%s == %s", field, r.first))
		} else {
			tests = append(tests, fmt.Sprintf("(%s >= %s and %s <= %s)", field, r.first, field, r.last))
		}
	}
	return either(tests, "false")
}

// outsideExpr is the test that fails for the addresses in ranges, see insideExpr. It can only negate a single test, so every range is turned into a pair of tests.
func outsideExpr(field string, ranges []addrRange) string {
	tests := make([]string, 0, len(ranges))
	for _, r := range ranges {
		if r.first == r.last {
			tests = append(tests, fmt.Sprintf("%s != %s", field, r.first))
		} else {
			tests = append(tests, fmt.Sprintf("(%s < %s or %s > %s)", field, r.first, field, r.last))
		}
	}
	switch len(tests) {
	case 0:
		return "true"
	case 1:
		return tests[0]
	}
	return "(" + strings.Join(tests, " and ") + ")"
}

// notReservedPort is the test that fails for the reserved ports of m, the ones the proxy binds its own sockets to, end is the end of the packet the port is looked for, Src or Dst.
func notReservedPort(m mark.Mark, proto, end string) string {
	ports := m.OrDefault().Ports
	return fmt.Sprintf("(%s.%sPort < %d or %s.%sPort > %d)",
		proto, end, ports.First, proto, end, ports.Last)
}

// Render returns what Redirect opens for the rules of family, the traffic of the proxy told apart by m: the filter of the WinDivert handle at the network layer, which takes the packets the reflection loop has to see, the loop decides with the rules in its turn. A filter the driver refuses as too long is opened again without the addresses of the rules, see Redirector.open.
func Render(family spec.Family, m mark.Mark, rules spec.Rules) []spec.Part {
	return []spec.Part{{Command: "WinDivertOpen(filter, WINDIVERT_LAYER_NETWORK, priority, 0)", Text: filterOf(family == spec.IPv6, m, newRuleSet(rules), true) + "\n"}}
}
