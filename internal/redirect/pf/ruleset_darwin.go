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

// anchorRuleset returns the rules of the anchor of the family.
//
// pf evaluates the translation rules and the quick filter rules in their order, the first one that matches decides, so every rule of rules becomes rules of both kinds in the order of rules. A rule of the destinations of rules matches them with a table of its own, which the rules of the same destinations share, and the addresses of the machine with self.
func (pf *Redirector) anchorRuleset(rules spec.Rules) string {
	buf := &strings.Builder{}
	f := pf.f
	tables := map[string]string{}
	dsts := make([][]string, len(rules))
	for i, r := range rules {
		if r.AnyDestination() {
			dsts[i] = []string{"any"}
			continue
		}
		if len(r.Destinations) != 0 {
			list := make([]string, 0, len(r.Destinations))
			for _, p := range r.Destinations {
				list = append(list, p.String())
			}
			key := strings.Join(list, " ")
			name, ok := tables[key]
			if !ok {
				name = f.tablePrefix + strconv.Itoa(len(tables))
				tables[key] = name
				fmt.Fprintf(buf, "table <%s> { %s }\n", name, key)
			}
			dsts[i] = append(dsts[i], "<"+name+">")
		}
		if r.Local {
			dsts[i] = append(dsts[i], "self")
		}
	}
	fmt.Fprintf(buf, "lo = %q\n", loopbackDev)

	// Translation rules have to be declared before any filter rule.
	translationRules(buf, f, pf.mark, rules, dsts)
	filterRules(buf, f, pf.mark, rules, dsts)
	return buf.String()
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

// translationRules writes the translation rules of a family, dsts are the destinations of every rule in pf syntax, the rule matches what one of them does.
//
// Every rule is bound to its family. Without it the route-to rules below would send the traffic of the other family to lo0 as well, where no rdr rule can pick it up. What the relays send on to a server of the machine itself keeps its source and its destination.
func translationRules(buf *strings.Builder, f *family, m mark.Mark, rules spec.Rules, dsts [][]string) {
	// A datagram gets a source of its own on its way to lo0, an address and a port no other flow has. pf knows a translated flow by the two ends the relay sees, the socket of the relay and the source of the datagram, and a socket that talks to two destinations would be one source for both: the rdr rule could not translate the second one, and its datagrams would be dropped. The answers find their way back through the same state.
	if rules.Redirects(spec.UDP) {
		for i, r := range rules {
			if r.Network != spec.UDP {
				continue
			}
			ports := portList(r)
			for _, dst := range dsts[i] {
				if r.To == 0 {
					fmt.Fprintf(buf, "no nat on $lo %s proto udp from any to %s port %s\n", f.af, dst, ports)
					continue
				}
				fmt.Fprintf(buf, "no nat on $lo %s proto udp from any port %s to %s port %s\n", f.af, relayPorts(m), dst, ports)
				fmt.Fprintf(buf, "nat on $lo %s proto udp from any to %s port %s -> %s port %s%s\n", f.af, dst, ports, f.flowSourceHosts, queryPorts(m), f.flowSourcePool)
			}
		}
	}
	for i, r := range rules {
		ports := portList(r)
		for _, dst := range dsts[i] {
			if r.To == 0 {
				fmt.Fprintf(buf, "no rdr on $lo %s proto %s from any to %s port %s\n", f.af, r.Network, dst, ports)
				continue
			}
			fmt.Fprintf(buf, "no rdr on $lo %s proto %s from any port %s to %s port %s\n", f.af, r.Network, relayPorts(m), dst, ports)
			fmt.Fprintf(buf, "rdr on $lo %s proto %s from any to %s port %s -> %s port %d\n", f.af, r.Network, dst, ports, f.localHost, r.To)
		}
	}
}

// filterRules writes the filter rules of a family. Every rule is quick, the first one that matches decides, in the order of translationRules.
//
// The traffic is redirected whatever interface it leaves through: the server of a VPN is reached through an interface of its own, not that of the default route, such as the DNS server 100.100.100.100 of Tailscale through its utun. The traffic between the addresses of the machine reaches lo0 without ever leaving through another interface, the rdr rules pick it up there unless a rule lets it through.
func filterRules(buf *strings.Builder, f *family, m mark.Mark, rules spec.Rules, dsts [][]string) {
	// The traffic of the proxy has to leave the machine directly or it would be redirected to the proxy again.
	fmt.Fprintf(buf, "pass out quick on ! $lo %s proto { tcp, udp } %s\n", f.af, f.proxy(m))
	for i, r := range rules {
		ports := portList(r)
		for _, dst := range dsts[i] {
			switch {
			case r.To == 0:
				fmt.Fprintf(buf, "pass out quick on ! $lo %s proto %s from any to %s port %s\n", f.af, r.Network, dst, ports)
				if r.Network == spec.UDP {
					// A datagram the rule lets through on lo0 gets no state there, see the UDP rules below.
					fmt.Fprintf(buf, "pass out quick on $lo %s proto udp from any to %s port %s no state\n", f.af, dst, ports)
				}
			case r.Network == spec.TCP:
				// Only the packet that opens a connection starts a redirection, the rest of the connection follows the state it creates. What the machine answers to a connection another machine opened, and the packets of a connection that is older than these rules, match no state and leave the way they are, sending them to the proxy would cut the connection off.
				fmt.Fprintf(buf, "pass out quick on ! $lo route-to $lo %s proto tcp from any to %s port %s flags S/SA keep state\n", f.af, dst, ports)
			default:
				// A datagram is sent to lo0 without a state, the state of its flow is the one the nat rule creates there. Both would be known by the socket of the client and the destination, pf keeps only one of them. That state is bound to lo0: a state follows its flow on every interface otherwise, and the next datagram would be translated on its way out and never reach lo0.
				fmt.Fprintf(buf, "pass out quick on ! $lo route-to $lo %s proto udp from any to %s port %s no state\n", f.af, dst, ports)
				fmt.Fprintf(buf, "pass out quick on $lo %s proto udp from any to %s port %s keep state (if-bound)\n", f.af, dst, ports)
			}
		}
	}
}

// inboundRuleset returns the rules of the anchor that is hooked in before every other filter rule.
//
// A datagram has no flags that tell the first one of a flow apart, the rules of anchorRuleset send every datagram of the machine to lo0 that no state lets out. What a UDP server of the machine answers to a client on the network would be sent to the relay, and reach the client from another address. So the datagrams that come in on an interface create a state, the answers follow it and leave the way they are.
//
// The rule creates the state and decides nothing else: it is the first filter rule pf sees and it is not quick, so the last rule that matches a datagram still decides what becomes of it, and passes it with a state of its own or none. Only a datagram no other rule matches is passed with this state instead of without one, which is what pf does with it otherwise. The datagrams are those of every interface the rules redirect on, and only those to an address of the machine are kept track of, a broadcast is nobody's flow.
func (pf *Redirector) inboundRuleset(rules spec.Rules) string {
	buf := &strings.Builder{}
	fmt.Fprintf(buf, "lo = %q\n", loopbackDev)
	if rules.Redirects(spec.UDP) {
		fmt.Fprintf(buf, "pass in on ! $lo %s proto udp from any to self keep state\n", pf.f.af)
	}
	return buf.String()
}

// portList formats the ports of a rule as a pf port list, every port when it has none.
func portList(r spec.Rule) string {
	if len(r.Ports) == 0 {
		return "1:65535"
	}
	ports := make([]string, 0, len(r.Ports))
	for _, p := range r.Ports {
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
