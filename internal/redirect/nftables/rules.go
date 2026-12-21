package nftables

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

const (
	// tableName is the table of this package in the family of its rules, it holds nothing else. tproxy alone is a keyword of nft.
	tableName = "tproxy_nat"
	// chainName is the chain of the table that is hooked into the nat output hook.
	chainName = "output"
	// natPriority is the priority of the chain, the one the nat OUTPUT chain of iptables has.
	natPriority = -100
	// rejectChainName is the chain of the table that refuses what the rules reject, hooked into the filter output hook: a chain of the nat type cannot reject.
	rejectChainName = "rejects"
	// filterPriority is the priority of the reject chain, the one the filter OUTPUT chain of iptables has.
	filterPriority = 0
	// rejectMark is the bit of the mark of a connection the chain of the rules sets on the flows they reject, the one the iptables backend sets.
	rejectMark = "0x20000000"
)

// markReject marks the connection of the packet as one the rules reject and leaves the chain.
const markReject = "ct mark set ct mark | " + rejectMark + " return"

// rejectRules refuse the packet that opens a connection marked by markReject. A TCP connection is rejected with a reset, as a port no socket listens on, which tells the client at once, IPv6 alike: the port unreachable message of ICMPv6 reaches the socket while its connect still locks it, the kernel takes it as a soft error and refuses the connection only when it sends the SYN again, a second later. A datagram is dropped: an unconnected socket, which most of them are, ignores the message anyway. The reset belongs to the connection too, it is not new.
var rejectRules = []string{
	"meta l4proto tcp ct state new ct mark & " + rejectMark + " == " + rejectMark + " reject with tcp reset",
	"meta l4proto udp ct state new ct mark & " + rejectMark + " == " + rejectMark + " drop",
}

// family is one address family of the rules: the family of the table, the matches of the destination and the source addresses and the address a redirect statement sends its traffic to.
type family struct {
	// name is the family of the table of nft, ip or ip6.
	name string
	// daddr matches the destination address of a packet of the family, saddr its source address.
	daddr, saddr string
	// relayHost is where a redirect statement sends what the machine itself sends, the loopback address of the family.
	relayHost netip.Addr
}

var (
	ipv4 = &family{name: "ip", daddr: "ip daddr", saddr: "ip saddr", relayHost: netip.AddrFrom4([4]byte{127, 0, 0, 1})}
	ipv6 = &family{name: "ip6", daddr: "ip6 daddr", saddr: "ip6 saddr", relayHost: netip.IPv6Loopback()}
)

// localMatch matches what the machine sends to an address of its own. It is not built into every kernel.
const localMatch = "fib daddr type local"

// synMatch matches the packet that opens a TCP connection, the --syn of iptables.
const synMatch = "tcp flags & (fin | syn | rst | ack) == syn"

// deleteTable is the script of nft that deletes the table of the family, whether it is there or not: declaring it first creates it when it is not.
func deleteTable(f *family) string {
	return "table " + f.name + " " + tableName + "\ndelete table " + f.name + " " + tableName + "\n"
}

// replaceTable is the script of nft that replaces the table of the family with one of the rules, see chainRules.
func replaceTable(f *family, m mark.Mark, rules spec.Rules, local bool) string {
	var b strings.Builder
	b.WriteString(deleteTable(f))
	fmt.Fprintf(&b, "table %s %s {\n\tchain %s {\n\t\ttype nat hook output priority %d; policy accept;\n", f.name, tableName, chainName, natPriority)
	for _, rule := range chainRules(f, m, rules, local) {
		b.WriteString("\t\t" + rule + "\n")
	}
	b.WriteString("\t}\n")
	if rules.Rejects(spec.TCP) || rules.Rejects(spec.UDP) {
		fmt.Fprintf(&b, "\tchain %s {\n\t\ttype filter hook output priority %d; policy accept;\n", rejectChainName, filterPriority)
		for _, rule := range rejectRules {
			b.WriteString("\t\t" + rule + "\n")
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// chainRules returns the rules of the chain, in the order they are evaluated in: the rule that lets the traffic of the proxy through, marked with m, then those of every rule. local leaves the matches of the addresses of the machine out when it is not set.
func chainRules(f *family, m mark.Mark, rules spec.Rules, local bool) []string {
	// Without this rule the outgoing connections of the proxy would be redirected to the proxy again.
	chain := []string{fmt.Sprintf("meta mark 0x%x return", m.OrDefault().Value)}
	for _, r := range rules {
		chain = append(chain, matchRules(f, r, local)...)
	}
	return chain
}

// matchRules returns the nft rules of a rule: one for its destinations and one for the addresses of the machine, when local is set and it matches them, each matching its sources and its source ports as well, which jump to its target: a rule that rejects marks the connection with rejectMark, the reject chain rejects it. A rule whose destinations none of them is left matches nothing. A rule that redirects or rejects TCP only starts with the packet that opens a connection.
func matchRules(f *family, r spec.Rule, local bool) []string {
	var protos []string
	if len(r.SourcePorts) != 0 {
		protos = append(protos, r.Network+" sport "+set(portRanges(r.SourcePorts)))
	}
	if len(r.Ports) != 0 {
		protos = append(protos, r.Network+" dport "+set(portRanges(r.Ports)))
	}
	if len(protos) == 0 {
		protos = append(protos, "meta l4proto "+r.Network)
	}
	proto := strings.Join(protos, " ")
	src := ""
	if !r.AnySource() {
		src = f.saddr + " " + set(prefixes(r.Sources)) + " "
	}
	target := "return"
	if r.To != 0 || r.Reject {
		target = markReject
		if r.To != 0 {
			target = "redirect to :" + strconv.Itoa(r.To)
		}
		if r.Network == spec.TCP {
			// Only the packet that opens a connection starts a redirection or a rejection, see the TCP rules of the iptables backend: the middle of a connection that was open before would reach the proxy otherwise, which could only reset it.
			target = synMatch + " " + target
		}
	}

	var dsts []string
	if r.AnyDestination() {
		dsts = append(dsts, "")
	}
	if len(r.Destinations) != 0 {
		dsts = append(dsts, f.daddr+" "+set(prefixes(r.Destinations))+" ")
	}
	if r.Local && local {
		dsts = append(dsts, localMatch+" ")
	}
	rules := make([]string, 0, len(dsts))
	for _, dst := range dsts {
		rules = append(rules, src+dst+proto+" "+target)
	}
	return rules
}

// set returns the elements as a single one, or as an anonymous set of them.
func set(elements []string) string {
	if len(elements) == 1 {
		return elements[0]
	}
	return "{ " + strings.Join(elements, ", ") + " }"
}

// portRanges returns the elements of a set of the ports of ranges: nft refuses a set whose intervals overlap, the ranges that overlap or touch are joined.
func portRanges(ranges []spec.PortRange) []string {
	sorted := slices.SortedFunc(slices.Values(ranges), func(a, b spec.PortRange) int { return cmp.Compare(a.First, b.First) })
	var joined []spec.PortRange
	for _, p := range sorted {
		if n := len(joined); n != 0 && uint32(p.First) <= uint32(joined[n-1].Last)+1 {
			joined[n-1].Last = max(joined[n-1].Last, p.Last)
			continue
		}
		joined = append(joined, p)
	}
	elements := make([]string, len(joined))
	for i, p := range joined {
		elements[i] = strconv.Itoa(int(p.First))
		if p.Last != p.First {
			elements[i] += "-" + strconv.Itoa(int(p.Last))
		}
	}
	return elements
}

// prefixes returns the elements of a set of the networks: nft refuses a set whose intervals overlap, a network within another one is left out. Two networks either do not overlap or one holds the other.
func prefixes(networks []netip.Prefix) []string {
	sorted := slices.SortedFunc(slices.Values(networks), func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return cmp.Compare(a.Bits(), b.Bits())
	})
	var elements []string
	var last netip.Prefix
	for _, p := range sorted {
		// The sorted networks start with the widest of those at the same address, a network within the one before comes right after it or after others within it.
		if last.IsValid() && last.Overlaps(p) {
			continue
		}
		last = p
		elements = append(elements, p.String())
	}
	return elements
}

// Render returns what Redirect installs for the rules of family, the traffic of the proxy told apart by m: the script of nft that replaces the table of the family, as it installs it on a kernel that has the fib expression.
func Render(family spec.Family, m mark.Mark, rules spec.Rules) []spec.Part {
	f := ipv4
	if family == spec.IPv6 {
		f = ipv6
	}
	return []spec.Part{{Command: command + " -f -", Text: replaceTable(f, m, rules, true)}}
}

// command is the command that installs the rules.
const command = "nft"
