package iptables

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

const (
	chainName   = "TPROXY_OUTPUT"
	ruleComment = "tproxy"
)

// family is one address family of the rules: its command, the set of its bypassed networks and the address a REDIRECT rule sends its traffic to.
type family struct {
	command string
	// restoreCommand installs a batch of rules of the family at once.
	restoreCommand string
	// addrFamily is the address family of the connection tracking, syscall.AF_INET or syscall.AF_INET6.
	addrFamily uint8
	// setPrefix starts the names of the ipsets of the destinations and the sources of the rules of the family, a number follows it, and setFamily is the family of the sets. legacySetNames are the sets of the networks the versions before bypassed.
	setPrefix, setFamily string
	legacySetNames       []string
	// relayHost is where a REDIRECT rule sends what the machine itself sends, the loopback address of the family.
	relayHost netip.Addr
}

var (
	ipv4 = &family{
		command:        "iptables",
		restoreCommand: "iptables-restore",
		addrFamily:     syscall.AF_INET,
		setPrefix:      "TPROXY_DST",
		legacySetNames: []string{"TPROXY_BYPASS", "BYPASS_SNET"},
		setFamily:      "inet",
		relayHost:      netip.AddrFrom4([4]byte{127, 0, 0, 1}),
	}
	ipv6Family = &family{
		command:        "ip6tables",
		restoreCommand: "ip6tables-restore",
		addrFamily:     syscall.AF_INET6,
		setPrefix:      "TPROXY6_DST",
		legacySetNames: []string{"TPROXY_BYPASS6", "BYPASS_SNET6"},
		setFamily:      "inet6",
		relayHost:      netip.IPv6Loopback(),
	}
)

// The rules that send the traffic of the nat OUTPUT chain into the chain of this package.
var (
	jumpTCP, jumpUDP, _ = jumpsTo(chainName)
)

// jumpsTo returns the rules of the TCP, the UDP and the DNS traffic that jump to chain, every rule jumpRules may return for it.
func jumpsTo(chain string) (tcp, udp, dns []string) {
	return []string{"-p", "tcp", "-j", chain}, []string{"-p", "udp", "-j", chain}, []string{"-p", "udp", "--dport", "53", "-j", chain}
}

// jumpRules are the rules that send the traffic of the networks the rules redirect or reject into the chain of this package, the traffic of the other networks never enters it.
func jumpRules(rules spec.Rules) [][]string {
	var jumps [][]string
	if rules.Decides(spec.TCP) {
		jumps = append(jumps, jumpTCP)
	}
	if rules.Decides(spec.UDP) {
		jumps = append(jumps, jumpUDP)
	}
	return jumps
}

// rejectMark is the bit of the mark of the connection tracking that the chain of this package sets on a flow the rules reject, for rejectRules to refuse it: the nat table cannot reject a packet, the filter table, which sees it after, can. The other bits of the mark are left alone.
const rejectMark = "0x20000000/0x20000000"

// rejectRules refuse in the filter OUTPUT chain what the chain of this package marked with rejectMark, the packet that opens a flow. A TCP connection is rejected with a reset, as a port no socket listens on: the client is refused at once, IPv6 alike. The port unreachable message of ICMPv6 would not do: the kernel handles it while the socket that sends the SYN is still locked by its connect, takes it as a soft error and refuses the connection only when it sends the SYN again, a second later; a reset waits in the backlog of the socket instead. A datagram is dropped: an unconnected socket, which most of them are, ignores the message anyway. The packet is dropped before its flow is tracked, so the next packet of the flow goes through the nat table again. The reset belongs to the flow, it is not new, and is not refused again on its way back to an address of the machine.
var rejectRules = [][]string{
	{"-p", "tcp", "-m", "conntrack", "--ctstate", "NEW", "-m", "connmark", "--mark", rejectMark, "-j", "REJECT", "--reject-with", "tcp-reset"},
	{"-p", "udp", "-m", "conntrack", "--ctstate", "NEW", "-m", "connmark", "--mark", rejectMark, "-j", "DROP"},
}

// localMatch matches what the machine sends to an address of its own. It is not built into every kernel.
var localMatch = []string{"-m", "addrtype", "--dst-type", "LOCAL"}

// destinationMatches returns the matches of the destinations of a rule, the rule matches what one of them does: none for a rule of every destination, the set of its destinations when set names one and a match for every destination otherwise, and localMatch for Local when local is set. A rule whose destinations none of the matches is left matches nothing.
func destinationMatches(r spec.Rule, set string, local bool) [][]string {
	if r.AnyDestination() {
		return [][]string{nil}
	}
	var matches [][]string
	if set != "" {
		matches = append(matches, []string{"-m", "set", "--match-set", set, "dst"})
	} else {
		for _, p := range r.Destinations {
			matches = append(matches, []string{"-d", p.String()})
		}
	}
	if r.Local && local {
		matches = append(matches, localMatch)
	}
	return matches
}

// sourceMatches returns the matches of the sources of a rule, the rule matches what one of them does: none for a rule of every source, the set of its sources when set names one and a match for every source otherwise.
func sourceMatches(r spec.Rule, set string) [][]string {
	if r.AnySource() {
		return [][]string{nil}
	}
	if set != "" {
		return [][]string{{"-m", "set", "--match-set", set, "src"}}
	}
	matches := make([][]string, 0, len(r.Sources))
	for _, p := range r.Sources {
		matches = append(matches, []string{"-s", p.String()})
	}
	return matches
}

// portMatches returns the matches of ports, flag being --dport or --sport: one for every range, none for every port.
func portMatches(flag string, ranges []spec.PortRange) [][]string {
	if len(ranges) == 0 {
		return [][]string{nil}
	}
	matches := make([][]string, 0, len(ranges))
	for _, p := range ranges {
		port := strconv.Itoa(int(p.First))
		if p.Last != p.First {
			port += ":" + strconv.Itoa(int(p.Last))
		}
		matches = append(matches, []string{flag, port})
	}
	return matches
}

// matchRules returns the iptables rules of a rule: one for every match of srcs, every match of dsts, every range of its source ports and every range of its ports, which jump to its target, two for a rule that rejects, which marks the flow with rejectMark and returns. A rule that redirects or rejects TCP only starts the redirection or the rejection of a connection with the packet that opens it.
func matchRules(r spec.Rule, dsts, srcs [][]string) [][]string {
	targets := [][]string{{"-j", "RETURN"}}
	switch {
	case r.Reject:
		targets = [][]string{{"-j", "CONNMARK", "--set-xmark", rejectMark}, {"-j", "RETURN"}}
	case r.To != 0:
		targets = [][]string{{"-j", "REDIRECT", "--to-ports", strconv.Itoa(r.To)}}
	}
	if r.Network == spec.TCP && (r.Reject || r.To != 0) {
		// Only the packet that opens a connection starts a redirection. The kernel keeps track of the connections for as long as a rule asks for it, on a machine without a firewall it starts with these rules, and takes the next packet of a connection that was open before for a new flow. Redirecting it would hand the proxy the middle of a connection, which it could only reset, and rejecting it would break a connection that was let through.
		for i, target := range targets {
			targets[i] = append([]string{"--syn"}, target...)
		}
	}
	ports, srcPorts := portMatches("--dport", r.Ports), portMatches("--sport", r.SourcePorts)
	var rules [][]string
	for _, src := range srcs {
		for _, dst := range dsts {
			for _, srcPort := range srcPorts {
				for _, port := range ports {
					for _, target := range targets {
						rules = append(rules, slices.Concat([]string{"-p", r.Network}, src, dst, srcPort, port, target))
					}
				}
			}
		}
	}
	return rules
}

// markRule lets the traffic of the proxy through: it marks its own traffic with m, without this rule its outgoing connections would be redirected to the proxy again. It comes before every other rule.
func markRule(m mark.Mark) []string {
	return []string{"-m", "mark", "--mark", fmt.Sprintf("0x%x", m.OrDefault().Value), "-j", "RETURN"}
}

// chainRules returns the rules of the chain of this package, in the order they are evaluated in: markRule of m, then those of every rule. sets names the ipsets of the destinations and of the sources of the rules, by the index of the rule, a rule without one has a match for every destination or source; local leaves the matches of the addresses of the machine out when it is not set.
func chainRules(m mark.Mark, rules spec.Rules, sets ruleSets, local bool) [][]string {
	chain := [][]string{markRule(m)}
	for i, r := range rules {
		chain = append(chain, matchRules(r, destinationMatches(r, sets.dst[i], local), sourceMatches(r, sets.src[i]))...)
	}
	return chain
}

// ruleSets name the ipsets of the destinations and of the sources of the rules, by the index of the rule. The zero ruleSets names none.
type ruleSets struct {
	dst, src map[int]string
}

// rule tags an iptables rule with the comment of this package so that it can be found and removed again.
func rule(prefix []string, spec []string) []string {
	args := make([]string, 0, len(prefix)+len(spec)+4)
	args = append(args, prefix...)
	args = append(args, spec...)
	return append(args, "-m", "comment", "--comment", ruleComment)
}

// batch is the input of iptables-restore that creates the chain of this package with rules in it, and hooks it into the nat OUTPUT chain with jumps; with reject, it adds rejectRules to the filter OUTPUT chain first, so that it is there before a flow is marked. Every rule carries the comment of this package, see rule.
func batch(rules, jumps [][]string, reject bool) string {
	var b strings.Builder
	if reject {
		b.WriteString("*filter\n")
		for _, args := range rejectRules {
			b.WriteString(strings.Join(rule([]string{"-A", "OUTPUT"}, args), " ") + "\n")
		}
		b.WriteString("COMMIT\n")
	}
	b.WriteString("*nat\n:" + chainName + " - [0:0]\n")
	for _, args := range rules {
		b.WriteString(strings.Join(rule([]string{"-A", chainName}, args), " ") + "\n")
	}
	for _, args := range jumps {
		b.WriteString(strings.Join(rule([]string{"-A", "OUTPUT"}, args), " ") + "\n")
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// Render returns what Redirect installs for the rules of family, the traffic of the proxy told apart by m: the input of iptables-restore, or of ip6tables-restore, as it installs it on a kernel that has every match the rules need and without ipset, which keeps the destinations and the sources of a rule in a set of its own where it is installed. Redirect removes the rules of an earlier run first.
func Render(family spec.Family, m mark.Mark, rules spec.Rules) []spec.Part {
	f := ipv4
	if family == spec.IPv6 {
		f = ipv6Family
	}
	return []spec.Part{{
		Command: f.restoreCommand + " -w --noflush",
		Text:    batch(chainRules(m, rules, ruleSets{}, true), jumpRules(rules), rejects(rules)),
	}}
}

// rejects reports whether a rule rejects traffic, which rejectRules refuse.
func rejects(rules spec.Rules) bool {
	return rules.Rejects(spec.TCP) || rules.Rejects(spec.UDP)
}
