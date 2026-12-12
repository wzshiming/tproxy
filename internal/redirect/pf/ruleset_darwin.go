package pf

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// family is one address family of the rules: what is redirected to the relays on localHost, and how the traffic of the proxy is told apart.
type family struct {
	// af is the address family of the rules.
	af string
	// anchor holds the rules of the family, inboundAnchor the rule that keeps track of the UDP flows other machines open.
	anchor, inboundAnchor string
	// table holds the bypassed networks of the family.
	table string
	// localHost is the loopback address the relays listen on.
	localHost netip.Addr
	// flowSourceHosts and flowSourcePool are the translation that gives every UDP flow a source of its own on lo0: the addresses and how one is picked among them.
	flowSourceHosts, flowSourcePool string
	// proxy matches the traffic of the proxy, and proxyDNS the DNS queries among it.
	proxy, proxyDNS string
	// networks keeps the networks of the family.
	networks func([]string) []string
}

var (
	ipv4 = &family{
		af:              "inet",
		anchor:          anchorName,
		inboundAnchor:   inboundAnchorName,
		table:           bypassTableName,
		localHost:       netip.MustParseAddr(localHost),
		flowSourceHosts: flowSources,
		flowSourcePool:  " random",
		// The proxy marks its own traffic with a TOS value.
		proxy:    fmt.Sprintf("from any to any tos 0x%02x", mark.TOS),
		proxyDNS: fmt.Sprintf("from any to any port 53 tos 0x%02x", mark.TOS),
		networks: cidr.IPv4Only,
	}
	// pf matches no TOS on the IPv6 traffic, the proxy sends it from a port of a reserved range instead. Every flow comes from ::1 with a port of its own, which pf picks, there is no other address on lo0 to give it.
	ipv6Family = &family{
		af:              "inet6",
		anchor:          anchorName6,
		inboundAnchor:   inboundAnchorName6,
		table:           bypassTableName6,
		localHost:       netip.MustParseAddr(localHost6),
		flowSourceHosts: localHost6,
		proxy:           fmt.Sprintf("from any port %d:%d to any", mark.ReservedPortLow, mark.ReservedPortHigh),
		proxyDNS:        fmt.Sprintf("from any port %d:%d to any port 53", mark.ReservedPortLow, mark.ReservedPortHigh),
		networks:        cidr.IPv6Only,
	}
)

// families are the families in the order their anchors are hooked.
var families = []*family{ipv4, ipv6Family}

func (pf *Redirector) anchorRuleset(ports spec.Ports) string {
	buf := &strings.Builder{}
	f := pf.f
	fmt.Fprintf(buf, "table <%s> { %s }\n", f.table, strings.Join(f.networks(pf.bypassCidrs), " "))
	fmt.Fprintf(buf, "lo = %q\n", loopbackDev)
	fmt.Fprintf(buf, "dev = %q\n", pf.eni)

	// Translation rules have to be declared before any filter rule.
	pf.translationRules(buf, f, ports)
	pf.filterRules(buf, f, ports)
	return buf.String()
}

// relayPorts are the source ports of the sockets of the proxy, the queries the DNS relay sends on to a server of the machine itself come from one of them and must reach it untouched.
var relayPorts = fmt.Sprintf("%d:%d", mark.ReservedPortLow, mark.ReservedPortHigh)

// queryPorts are the source ports the nat rule gives the DNS queries on their way to the relay. They are above relayPorts: pf picks a port of any range otherwise, and a query given one of relayPorts would be taken for one of the relay and never reach it.
var queryPorts = fmt.Sprintf("%d:65535", mark.ReservedPortHigh+1)

// translationRules writes the translation rules of a family.
//
// Every rule is bound to its family. Without it the route-to rules below would send the traffic of the other family to lo0 as well, where no rdr rule can pick it up.
//
// The first matching translation rule wins, so the exceptions come first. Traffic between local addresses reaches lo0 without ever passing through the physical interface, without these rules it would be redirected too. The DNS queries come before them: they are captured whatever server they are sent to, the usual one is on the local network or on the machine itself, in the bypassed networks.
func (pf *Redirector) translationRules(buf *strings.Builder, f *family, ports spec.Ports) {
	bypassPorts := pf.bypassPortList()
	// A datagram gets a source of its own on its way to lo0, an address and a port no other flow has. pf knows a translated flow by the two ends the relay sees, the socket of the relay and the source of the datagram, and a socket that talks to two destinations would be one source for both: the rdr rule could not translate the second one, and its datagrams would be dropped. The answers find their way back through the same state.
	if ports.DNS != 0 {
		fmt.Fprintf(buf, "no nat on $lo %s proto udp from any port %s to any port 53\n", f.af, relayPorts)
		fmt.Fprintf(buf, "nat on $lo %s proto udp from any to any port 53 -> %s port %s%s\n", f.af, f.flowSourceHosts, queryPorts, f.flowSourcePool)
	}
	if ports.UDP != 0 {
		fmt.Fprintf(buf, "no nat on $lo %s proto udp from any to <%s>\n", f.af, f.table)
		if bypassPorts != "" {
			fmt.Fprintf(buf, "no nat on $lo %s proto udp from any to any port %s\n", f.af, bypassPorts)
		}
		fmt.Fprintf(buf, "nat on $lo %s proto udp from any to any port 1:65535 -> %s%s\n", f.af, f.flowSourceHosts, f.flowSourcePool)
	}
	if ports.DNS != 0 {
		fmt.Fprintf(buf, "no rdr on $lo %s proto udp from any port %s to any port 53\n", f.af, relayPorts)
		fmt.Fprintf(buf, "rdr on $lo %s proto udp from any to any port 53 -> %s port %d\n", f.af, f.localHost, ports.DNS)
	}
	fmt.Fprintf(buf, "no rdr on $lo %s proto { tcp, udp } from any to <%s>\n", f.af, f.table)
	if ports.UDP != 0 && bypassPorts != "" {
		fmt.Fprintf(buf, "no rdr on $lo %s proto udp from any to any port %s\n", f.af, bypassPorts)
	}
	if ports.TCP != 0 {
		fmt.Fprintf(buf, "rdr on $lo %s proto tcp from any to any port 1:65535 -> %s port %d\n", f.af, f.localHost, ports.TCP)
	}
	if ports.UDP != 0 {
		fmt.Fprintf(buf, "rdr on $lo %s proto udp from any to any port 1:65535 -> %s port %d\n", f.af, f.localHost, ports.UDP)
	}
}

// filterRules writes the filter rules of a family.
func (pf *Redirector) filterRules(buf *strings.Builder, f *family, ports spec.Ports) {
	bypassPorts := pf.bypassPortList()

	// The traffic of the proxy has to leave the machine directly or it would be redirected to the proxy again.
	fmt.Fprintf(buf, "pass out quick on $dev %s proto { tcp, udp } %s\n", f.af, f.proxy)
	if ports.DNS != 0 {
		// The DNS queries are sent to lo0 whatever server they are sent to, even one of the bypassed networks, and whatever interface they leave through: the server of a VPN is reached through an interface of its own, not that of the default route, such as the 100.100.100.100 of Tailscale through its utun. The queries the proxy sends on leave that way as well, they must not come back to it. A datagram is sent to lo0 without a state, the state of its flow is the one the nat rule creates there, bound to lo0, see the UDP rules below.
		fmt.Fprintf(buf, "pass out quick on ! $lo %s proto udp %s\n", f.af, f.proxyDNS)
		fmt.Fprintf(buf, "pass out quick on ! $lo route-to $lo %s proto udp from any to any port 53 no state\n", f.af)
		fmt.Fprintf(buf, "pass out quick on $lo %s proto udp from any to any port 53 keep state (if-bound)\n", f.af)
	}
	fmt.Fprintf(buf, "pass out quick on $dev %s proto { tcp, udp } from any to <%s>\n", f.af, f.table)
	if ports.UDP != 0 && bypassPorts != "" {
		// The bypassed ports carry the traffic the machine needs to find its way around the local network, it has to leave directly.
		fmt.Fprintf(buf, "pass out quick on $dev %s proto udp from any to any port %s\n", f.af, bypassPorts)
	}

	// Everything else is sent to the loopback interface where the rdr rules above pick it up.
	//
	// Only the packet that opens a connection starts a redirection, the rest of the connection follows the state it creates. What the machine answers to a connection another machine opened, and the packets of a connection that is older than these rules, match no state and leave the way they are, sending them to the proxy would cut the connection off.
	if ports.TCP != 0 {
		fmt.Fprintf(buf, "pass out on $dev route-to $lo %s proto tcp from any to any port 1:65535 flags S/SA keep state\n", f.af)
	}
	if ports.UDP != 0 {
		// A datagram is sent to lo0 without a state, the state of its flow is the one the nat rule creates there. Both would be known by the socket of the client and the destination, pf keeps only one of them. That state is bound to lo0: a state follows its flow on every interface otherwise, and the next datagram would be translated on its way out of $dev and never reach lo0.
		fmt.Fprintf(buf, "pass out on $dev route-to $lo %s proto udp from any to any port 1:65535 no state\n", f.af)
		fmt.Fprintf(buf, "pass out quick on $lo %s proto udp from any to ! <%s> port 1:65535 keep state (if-bound)\n", f.af, f.table)
	}
}

// inboundRuleset returns the rules of the anchor that is hooked in before every other filter rule.
//
// A datagram has no flags that tell the first one of a flow apart, the rules of anchorRuleset send every datagram of the machine to lo0 that no state lets out. What a UDP server of the machine answers to a client on the network would be sent to the relay, and reach the client from another address. So the datagrams that come in on the interface create a state, the answers follow it and leave the way they are.
//
// The rule creates the state and decides nothing else: it is the first filter rule pf sees and it is not quick, so the last rule that matches a datagram still decides what becomes of it, and passes it with a state of its own or none. Only a datagram no other rule matches is passed with this state instead of without one, which is what pf does with it otherwise. Only the datagrams to an address of the interface are kept track of, a broadcast is nobody's flow.
func (pf *Redirector) inboundRuleset(ports spec.Ports) string {
	buf := &strings.Builder{}
	fmt.Fprintf(buf, "dev = %q\n", pf.eni)
	if ports.UDP != 0 {
		fmt.Fprintf(buf, "pass in on $dev %s proto udp from any to ($dev) keep state\n", pf.f.af)
	}
	return buf.String()
}

// bypassPortList formats the bypassed ports as a pf port list, it is empty when there is nothing to bypass.
func (pf *Redirector) bypassPortList() string {
	if len(pf.bypassPorts) == 0 {
		return ""
	}
	ports := make([]string, 0, len(pf.bypassPorts))
	for _, port := range pf.bypassPorts {
		ports = append(ports, strconv.Itoa(port))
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
