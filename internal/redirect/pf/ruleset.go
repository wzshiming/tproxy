package pf

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

const (
	// anchorName and anchorName6 hold the rules of the IPv4 and of the IPv6 traffic.
	anchorName  = "tproxy"
	anchorName6 = "tproxy6"
	// inboundAnchorName and inboundAnchorName6 hold the rule that keeps track of the UDP flows other machines open, they are hooked in before every other filter rule.
	inboundAnchorName  = "tproxy-inbound"
	inboundAnchorName6 = "tproxy6-inbound"
	pfConfPath         = "/etc/pf.conf"
	loopbackDev        = "lo0"
	localHost          = "127.0.0.1"
	localHost6         = "::1"

	// flowSources are the addresses the UDP flows seem to come from, a redirected datagram reaches the relay from one of them. They are on the loopback network, what the relay answers stays on lo0 where pf translates it back, and no interface has one of them: the network and broadcast addresses of 127.0.0.0/8 and 127.0.0.1 itself are left out.
	flowSources = "127.64.0.0/10"
)

// family is one address family of the rules: what is redirected to the relays on localHost, and how the traffic of the proxy is told apart.
type family struct {
	// af is the address family of the rules.
	af string
	// anchor holds the rules of the family, inboundAnchor the rule that keeps track of the UDP flows other machines open.
	anchor, inboundAnchor string
	// tablePrefix starts the names of the tables of the destinations of the rules, a number follows it.
	tablePrefix string
	// localHost is the loopback address the relays listen on.
	localHost netip.Addr
	// flowSourceHosts and flowSourcePool are the translation that gives every UDP flow a source of its own on lo0: the addresses and how one is picked among them.
	flowSourceHosts, flowSourcePool string
}

// proxy matches the traffic of the proxy, marked with m. The proxy sets the TOS value of its IPv4 traffic, pf matches no TOS on the IPv6 traffic, which the proxy sends from one of the reserved ports instead.
func (f *family) proxy(m mark.Mark) string {
	if f == ipv6Family {
		return "from any port " + relayPorts(m) + " to any"
	}
	return fmt.Sprintf("from any to any tos 0x%02x", m.OrDefault().Value)
}

var (
	ipv4 = &family{
		af:              "inet",
		anchor:          anchorName,
		inboundAnchor:   inboundAnchorName,
		tablePrefix:     "TPROXY_DST",
		localHost:       netip.MustParseAddr(localHost),
		flowSourceHosts: flowSources,
		flowSourcePool:  " random",
	}
	// Every flow comes from ::1 with a port of its own, which pf picks, there is no other address on lo0 to give it.
	ipv6Family = &family{
		af:              "inet6",
		anchor:          anchorName6,
		inboundAnchor:   inboundAnchorName6,
		tablePrefix:     "TPROXY6_DST",
		localHost:       netip.MustParseAddr(localHost6),
		flowSourceHosts: localHost6,
	}
)

// families are the families in the order their anchors are hooked.
var families = []*family{ipv4, ipv6Family}

// anchorRuleset returns the rules of the anchor of the family f, the traffic of the proxy told apart by m.
//
// pf evaluates the translation rules and the quick filter rules in their order, the first one that matches decides, so every rule of rules becomes rules of both kinds in the order of rules. A rule of the destinations of rules matches them with a table of its own, which the rules of the same destinations share, and the addresses of the machine with self. A rule of sources matches them with a table as well, which it shares with the rules of the same networks, destinations or sources.
func anchorRuleset(f *family, m mark.Mark, rules spec.Rules) string {
	buf := &strings.Builder{}
	tables := map[string]string{}
	table := func(networks []netip.Prefix) string {
		list := make([]string, 0, len(networks))
		for _, p := range networks {
			list = append(list, p.String())
		}
		key := strings.Join(list, " ")
		name, ok := tables[key]
		if !ok {
			name = f.tablePrefix + strconv.Itoa(len(tables))
			tables[key] = name
			fmt.Fprintf(buf, "table <%s> { %s }\n", name, key)
		}
		return "<" + name + ">"
	}
	dsts := make([][]string, len(rules))
	srcs := make([]string, len(rules))
	for i, r := range rules {
		srcs[i] = "any"
		if !r.AnySource() {
			srcs[i] = table(r.Sources)
		}
		if len(r.SourcePorts) != 0 {
			srcs[i] += " port " + ports(r.SourcePorts)
		}
		if r.AnyDestination() {
			dsts[i] = []string{"any"}
			continue
		}
		if len(r.Destinations) != 0 {
			dsts[i] = append(dsts[i], table(r.Destinations))
		}
		if r.Local {
			dsts[i] = append(dsts[i], "self")
		}
	}
	fmt.Fprintf(buf, "lo = %q\n", loopbackDev)

	s := ruleset{f: f, m: m, rules: rules, dsts: dsts, srcs: srcs, translatedFrom: translatedFrom(rules)}
	// Translation rules have to be declared before any filter rule.
	s.translationRules(buf)
	s.filterRules(buf)
	return buf.String()
}

// ruleset are the rules of an anchor of the family f, the traffic of the proxy told apart by m, in pf syntax: dsts are the destinations of every rule, the rule matches what one of them does, and srcs its sources, with their ports.
type ruleset struct {
	f     *family
	m     mark.Mark
	rules spec.Rules
	dsts  [][]string
	srcs  []string
	// translatedFrom is the first UDP rule that matches the sources, len(rules) when none does, see translatedFrom.
	translatedFrom int
}

// translatedFrom returns the index of the first UDP rule of rules that matches the traffic by its source, len(rules) when none does.
//
// The nat rule gives a datagram the source of its flow on its way out of lo0, see translationRules, and the rules that come after it see that source, not the one of the client: the rdr rules and the filter rules of lo0. So the rules of the sources decide by the nat rules alone. A datagram that reaches lo0 with the source of a flow was sent there by a rule that redirects it, and one with a source of its own by a rule that lets it through, or by none: from the first UDP rule of sources on, the rdr rules and the filter rules of lo0 that redirect match the datagrams of the sources of the flows alone, and those that let them through are left out of the rdr rules, and come last among the filter rules of lo0, after every rule that redirects.
// No interface has a source of the flows of IPv4. The source of the flows of IPv6 is ::1, and a datagram the machine sends from ::1 with one of queryPorts to an address of its own, that these rules let through, would be redirected.
func translatedFrom(rules spec.Rules) int {
	for i, r := range rules {
		if r.Network == spec.UDP && r.HasSource() {
			return i
		}
	}
	return len(rules)
}

// translated reports whether the source of the datagrams the rule i matches is the source of their flows on lo0, see translatedFrom.
func (s ruleset) translated(i int) bool {
	return s.rules[i].Network == spec.UDP && i >= s.translatedFrom
}

// flowSources are the sources the datagrams of the flows have on lo0, those that the nat rule gives them.
func (s ruleset) flowSources() string {
	return s.f.flowSourceHosts + " port " + queryPorts(s.m)
}

// relayPorts are the source ports of the sockets of the proxy, the reserved ports of m, what the relays send on to a server of the machine itself comes from one of them and must reach it untouched.
func relayPorts(m mark.Mark) string {
	ports := m.OrDefault().Ports
	return fmt.Sprintf("%d:%d", ports.First, ports.Last)
}

// queryPorts are the source ports the nat rule gives the datagrams on their way to the relay. They are above relayPorts: pf picks a port of any range otherwise, and a datagram given one of relayPorts would be taken for one of the relay and never reach it.
func queryPorts(m mark.Mark) string {
	return fmt.Sprintf("%d:65535", m.OrDefault().Ports.Last+1)
}

// translationRules writes the translation rules of the family.
//
// Every rule is bound to its family. Without it the route-to rules below would send the traffic of the other family to lo0 as well, where no rdr rule can pick it up. What the relays send on to a server of the machine itself keeps its source and its destination.
func (s ruleset) translationRules(buf *strings.Builder) {
	f, m := s.f, s.m
	// A datagram gets a source of its own on its way to lo0, an address and a port no other flow has. pf knows a translated flow by the two ends the relay sees, the socket of the relay and the source of the datagram, and a socket that talks to two destinations would be one source for both: the rdr rule could not translate the second one, and its datagrams would be dropped. The answers find their way back through the same state.
	if s.rules.Redirects(spec.UDP) {
		for i, r := range s.rules {
			if r.Network != spec.UDP {
				continue
			}
			ports := portList(r)
			for _, dst := range s.dsts[i] {
				if r.To == 0 {
					fmt.Fprintf(buf, "no nat on $lo %s proto udp from %s to %s port %s\n", f.af, s.srcs[i], dst, ports)
					continue
				}
				fmt.Fprintf(buf, "no nat on $lo %s proto udp from any port %s to %s port %s\n", f.af, relayPorts(m), dst, ports)
				fmt.Fprintf(buf, "nat on $lo %s proto udp from %s to %s port %s -> %s port %s%s\n", f.af, s.srcs[i], dst, ports, f.flowSourceHosts, queryPorts(m), f.flowSourcePool)
			}
		}
	}
	for i, r := range s.rules {
		ports := portList(r)
		src := s.srcs[i]
		if s.translated(i) {
			if r.To == 0 {
				// The datagram was not given the source of a flow, nothing redirects it.
				continue
			}
			src = s.flowSources()
		}
		for _, dst := range s.dsts[i] {
			if r.To == 0 {
				fmt.Fprintf(buf, "no rdr on $lo %s proto %s from %s to %s port %s\n", f.af, r.Network, src, dst, ports)
				continue
			}
			fmt.Fprintf(buf, "no rdr on $lo %s proto %s from any port %s to %s port %s\n", f.af, r.Network, relayPorts(m), dst, ports)
			fmt.Fprintf(buf, "rdr on $lo %s proto %s from %s to %s port %s -> %s port %d\n", f.af, r.Network, src, dst, ports, f.localHost, r.To)
		}
	}
}

// filterRules writes the filter rules of the family. Every rule is quick, the first one that matches decides, in the order of translationRules.
//
// The traffic is redirected whatever interface it leaves through: the server of a VPN is reached through an interface of its own, not that of the default route, such as the DNS server 100.100.100.100 of Tailscale through its utun. The traffic between the addresses of the machine reaches lo0 without ever leaving through another interface, the rdr rules pick it up there unless a rule lets it through.
func (s ruleset) filterRules(buf *strings.Builder) {
	f := s.f
	// The traffic of the proxy has to leave the machine directly or it would be redirected to the proxy again.
	fmt.Fprintf(buf, "pass out quick on ! $lo %s proto { tcp, udp } %s\n", f.af, f.proxy(s.m))
	// passed are the rules of lo0 that let the datagrams of the rules of sources through or reject them, they come after every rule that redirects, see translatedFrom.
	var passed []string
	// lastTCPReject is the last rule that rejects TCP, -1 when none does. The TCP traffic to the addresses of the machine leaves through lo0 alone, and pf lets it through there unless a rule blocks it: the TCP rules before it let what they match through lo0 again, the rule that rejects would decide otherwise, with no state, which is what pf does with it when nothing matches.
	lastTCPReject := -1
	for i, r := range s.rules {
		if r.Reject && r.Network == spec.TCP {
			lastTCPReject = i
		}
	}
	for i, r := range s.rules {
		ports := portList(r)
		src := s.srcs[i]
		for _, dst := range s.dsts[i] {
			if r.Network == spec.TCP && !r.Reject && i < lastTCPReject {
				fmt.Fprintf(buf, "pass out quick on $lo %s proto tcp from %s to %s port %s no state\n", f.af, src, dst, ports)
			}
			switch {
			case r.Reject:
				// The traffic the rule rejects is blocked wherever it leaves through. A TCP connection is refused at once with a reset, only from the packet that opens it on, like the rules that redirect. A datagram is dropped: an unconnected socket, which most of them are, ignores a port unreachable message of ICMP anyway. A datagram the rule rejects keeps its source on lo0, the rule of lo0 comes after every rule that redirects with the rules that let them through, see translatedFrom.
				block, flags := "block drop", ""
				if r.Network == spec.TCP {
					block, flags = "block return", " flags S/SA"
				}
				fmt.Fprintf(buf, "%s out quick on ! $lo %s proto %s from %s to %s port %s%s\n", block, f.af, r.Network, src, dst, ports, flags)
				rule := fmt.Sprintf("%s out quick on $lo %s proto %s from %s to %s port %s%s\n", block, f.af, r.Network, src, dst, ports, flags)
				if s.translated(i) {
					passed = append(passed, rule)
				} else {
					buf.WriteString(rule)
				}
			case r.To == 0:
				fmt.Fprintf(buf, "pass out quick on ! $lo %s proto %s from %s to %s port %s\n", f.af, r.Network, src, dst, ports)
				if r.Network == spec.UDP {
					// A datagram the rule lets through on lo0 gets no state there, see the UDP rules below.
					rule := fmt.Sprintf("pass out quick on $lo %s proto udp from %s to %s port %s no state\n", f.af, src, dst, ports)
					if s.translated(i) {
						passed = append(passed, rule)
					} else {
						buf.WriteString(rule)
					}
				}
			case r.Network == spec.TCP:
				// Only the packet that opens a connection starts a redirection, the rest of the connection follows the state it creates. What the machine answers to a connection another machine opened, and the packets of a connection that is older than these rules, match no state and leave the way they are, sending them to the proxy would cut the connection off.
				fmt.Fprintf(buf, "pass out quick on ! $lo route-to $lo %s proto tcp from %s to %s port %s flags S/SA keep state\n", f.af, src, dst, ports)
			default:
				// A datagram is sent to lo0 without a state, the state of its flow is the one the nat rule creates there. Both would be known by the socket of the client and the destination, pf keeps only one of them. That state is bound to lo0: a state follows its flow on every interface otherwise, and the next datagram would be translated on its way out and never reach lo0.
				fmt.Fprintf(buf, "pass out quick on ! $lo route-to $lo %s proto udp from %s to %s port %s no state\n", f.af, src, dst, ports)
				lo := src
				if s.translated(i) {
					lo = s.flowSources()
				}
				fmt.Fprintf(buf, "pass out quick on $lo %s proto udp from %s to %s port %s keep state (if-bound)\n", f.af, lo, dst, ports)
			}
		}
	}
	for _, rule := range passed {
		buf.WriteString(rule)
	}
}

// inboundRuleset returns the rules of the anchor that is hooked in before every other filter rule.
//
// A datagram has no flags that tell the first one of a flow apart, the rules of anchorRuleset send every datagram of the machine to lo0 that no state lets out. What a UDP server of the machine answers to a client on the network would be sent to the relay, and reach the client from another address. So the datagrams that come in on an interface create a state, the answers follow it and leave the way they are.
//
// The rule creates the state and decides nothing else: it is the first filter rule pf sees and it is not quick, so the last rule that matches a datagram still decides what becomes of it, and passes it with a state of its own or none. Only a datagram no other rule matches is passed with this state instead of without one, which is what pf does with it otherwise. The datagrams are those of every interface the rules redirect on, and only those to an address of the machine are kept track of, a broadcast is nobody's flow.
func inboundRuleset(f *family, rules spec.Rules) string {
	buf := &strings.Builder{}
	fmt.Fprintf(buf, "lo = %q\n", loopbackDev)
	if rules.Redirects(spec.UDP) {
		fmt.Fprintf(buf, "pass in on ! $lo %s proto udp from any to self keep state\n", f.af)
	}
	return buf.String()
}

// portList formats the ports of a rule as a pf port list, every port when it has none.
func portList(r spec.Rule) string {
	if len(r.Ports) == 0 {
		return "1:65535"
	}
	return ports(r.Ports)
}

// ports formats ranges, which are not empty, as a pf port list.
func ports(ranges []spec.PortRange) string {
	ports := make([]string, 0, len(ranges))
	for _, p := range ranges {
		port := strconv.Itoa(int(p.First))
		if p.Last != p.First {
			port += ":" + strconv.Itoa(int(p.Last))
		}
		ports = append(ports, port)
	}
	if len(ports) == 1 {
		return ports[0]
	}
	return "{ " + strings.Join(ports, ", ") + " }"
}

// mainRuleset returns the ruleset shipped by the system with the hooks of the tproxy anchors of both families added to it.
func mainRuleset() (string, error) {
	base, err := os.ReadFile(pfConfPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("failed to read %s: %w", pfConfPath, err)
	}
	return insertAnchors(string(base)), nil
}

// insertAnchors hooks the anchors of tproxy, those of both families, into the given main ruleset, pf wants the translation anchors to come after the other translation rules and before the first filter rule. The filter rules of the inbound anchors come before every other filter rule, and the ones of the tproxy anchors after them.
func insertAnchors(base string) string {
	var translationLines, anchorLines, inboundLines []string
	for _, f := range families {
		translationLines = append(translationLines, fmt.Sprintf("nat-anchor %q", f.anchor), fmt.Sprintf("rdr-anchor %q", f.anchor))
		anchorLines = append(anchorLines, fmt.Sprintf("anchor %q", f.anchor))
		inboundLines = append(inboundLines, fmt.Sprintf("anchor %q", f.inboundAnchor))
	}
	hookLines := slices.Concat(translationLines, anchorLines, inboundLines)

	lines := []string{}
	for line := range strings.SplitSeq(base, "\n") {
		if slices.Contains(hookLines, strings.TrimSpace(line)) {
			continue
		}
		lines = append(lines, line)
	}

	rdrAt, filterAt, loadAt := -1, -1, -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case hasAnyPrefix(trimmed, "rdr", "nat", "binat"):
			rdrAt = i + 1
		case hasAnyPrefix(trimmed, "anchor", "pass", "block", "match", "antispoof"):
			if filterAt < 0 {
				filterAt = i
			}
		case hasAnyPrefix(trimmed, "load"):
			if loadAt < 0 {
				loadAt = i
			}
		}
	}

	// The hooks go before the line a ruleset that ends with a newline ends with, pfctl refuses a last line without one.
	anchorPos := len(lines)
	if lines[len(lines)-1] == "" {
		anchorPos--
	}
	if loadAt >= 0 {
		anchorPos = loadAt
	}
	inboundPos := anchorPos
	if filterAt >= 0 {
		inboundPos = min(filterAt, anchorPos)
	}
	rdrPos := inboundPos
	if rdrAt >= 0 {
		rdrPos = min(rdrAt, inboundPos)
	}

	// From the last line to the first, a line inserted at the position of an earlier one goes before it.
	lines = slices.Insert(lines, anchorPos, anchorLines...)
	lines = slices.Insert(lines, inboundPos, inboundLines...)
	lines = slices.Insert(lines, rdrPos, translationLines...)
	if lines[len(lines)-1] != "" {
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n")
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// Render returns what Redirect loads for the rules of family, the traffic of the proxy told apart by m: the main ruleset with the hooks of the anchors, which are added to the ruleset of the system, /etc/pf.conf, shown here added to none; the rules of the anchor of the family; and those of its inbound anchor.
func Render(family spec.Family, m mark.Mark, rules spec.Rules) []spec.Part {
	f := ipv4
	if family == spec.IPv6 {
		f = ipv6Family
	}
	return []spec.Part{
		{Command: "pfctl -f -", Text: insertAnchors("")},
		{Command: "pfctl -a " + f.anchor + " -f -", Text: anchorRuleset(f, m, rules)},
		{Command: "pfctl -a " + f.inboundAnchor + " -f -", Text: inboundRuleset(f, rules)},
	}
}
