package pf

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

func (pf *Redirector) anchorRuleset(ports spec.Ports) string {
	buf := &strings.Builder{}
	fmt.Fprintf(buf, "table <%s> { %s }\n", bypassTableName, strings.Join(cidr.IPv4Only(pf.bypassCidrs), " "))
	fmt.Fprintf(buf, "lo = %q\n", loopbackDev)
	fmt.Fprintf(buf, "dev = %q\n", pf.eni)

	// Every rule is bound to inet, only IPv4 is redirected. Without it the
	// route-to rules below would send IPv6 traffic to lo0 as well, where no rdr
	// rule can pick it up because the proxy listens on an IPv4 address.
	//
	// Translation rules have to be declared before any filter rule, and the
	// first matching one wins, so the exceptions come first.
	// Traffic between local addresses reaches lo0 without ever passing through
	// the physical interface, without these rules it would be redirected too.
	bypassPorts := pf.bypassPortList()
	udpPorts := ""
	switch {
	case ports.UDP != 0:
		// The whole UDP range covers the DNS relay as well.
		udpPorts = "1:65535"
	case ports.DNS != 0:
		udpPorts = "53"
	}
	if udpPorts != "" {
		// A datagram gets a source of its own on its way to lo0, an address
		// and a port no other flow has. pf knows a translated flow by the two
		// ends the relay sees, the socket of the relay and the source of the
		// datagram, and a socket that talks to two destinations would be one
		// source for both: the rdr rule could not translate the second one,
		// and its datagrams would be dropped. The answers find their way back
		// through the same state.
		fmt.Fprintf(buf, "no nat on $lo inet proto udp from any to <%s>\n", bypassTableName)
		if ports.UDP != 0 && bypassPorts != "" {
			fmt.Fprintf(buf, "no nat on $lo inet proto udp from any to any port %s\n", bypassPorts)
		}
		fmt.Fprintf(buf, "nat on $lo inet proto udp from any to any port %s -> %s random\n", udpPorts, flowSources)
	}
	fmt.Fprintf(buf, "no rdr on $lo inet proto { tcp, udp } from any to <%s>\n", bypassTableName)
	if ports.UDP != 0 && bypassPorts != "" {
		fmt.Fprintf(buf, "no rdr on $lo inet proto udp from any to any port %s\n", bypassPorts)
	}
	if ports.TCP != 0 {
		fmt.Fprintf(buf, "rdr on $lo inet proto tcp from any to any port 1:65535 -> %s port %d\n", localHost, ports.TCP)
	}
	if ports.DNS != 0 {
		fmt.Fprintf(buf, "rdr on $lo inet proto udp from any to any port 53 -> %s port %d\n", localHost, ports.DNS)
	}
	if ports.UDP != 0 {
		fmt.Fprintf(buf, "rdr on $lo inet proto udp from any to any port 1:65535 -> %s port %d\n", localHost, ports.UDP)
	}

	// The proxy marks its own traffic with a TOS value, that traffic has to
	// leave the machine directly or it would be redirected to the proxy again.
	fmt.Fprintf(buf, "pass out quick on $dev inet proto { tcp, udp } from any to any tos 0x%02x\n", mark.TOS)
	fmt.Fprintf(buf, "pass out quick on $dev inet proto { tcp, udp } from any to <%s>\n", bypassTableName)
	if ports.UDP != 0 && bypassPorts != "" {
		// The bypassed ports carry the traffic the machine needs to find its
		// way around the local network, it has to leave directly.
		fmt.Fprintf(buf, "pass out quick on $dev inet proto udp from any to any port %s\n", bypassPorts)
	}

	// Everything else is sent to the loopback interface where the rdr rules
	// above pick it up.
	//
	// Only the packet that opens a connection starts a redirection, the rest
	// of the connection follows the state it creates. What the machine answers
	// to a connection another machine opened, and the packets of a connection
	// that is older than these rules, match no state and leave the way they
	// are, sending them to the proxy would cut the connection off.
	if ports.TCP != 0 {
		fmt.Fprintf(buf, "pass out on $dev route-to $lo inet proto tcp from any to any port 1:65535 flags S/SA keep state\n")
	}
	if udpPorts != "" {
		// A datagram is sent to lo0 without a state, the state of its flow is
		// the one the nat rule creates there. Both would be known by the
		// socket of the client and the destination, pf keeps only one of
		// them. That state is bound to lo0: a state follows its flow on every
		// interface otherwise, and the next datagram would be translated on
		// its way out of $dev and never reach lo0.
		fmt.Fprintf(buf, "pass out on $dev route-to $lo inet proto udp from any to any port %s no state\n", udpPorts)
		fmt.Fprintf(buf, "pass out quick on $lo inet proto udp from any to ! <%s> port %s keep state (if-bound)\n", bypassTableName, udpPorts)
	}
	return buf.String()
}

// bypassPortList formats the bypassed ports as a pf port list, it is empty when
// there is nothing to bypass.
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

// mainRuleset returns the ruleset shipped by the system with the hooks of the
// tproxy anchor added to it.
func mainRuleset() (string, error) {
	base, err := os.ReadFile(pfConfPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("failed to read %s: %w", pfConfPath, err)
	}
	return insertAnchors(string(base)), nil
}

// insertAnchors hooks the tproxy anchor into the given main ruleset, pf wants
// the translation anchors to come after the other translation rules and before
// the first filter rule.
func insertAnchors(base string) string {
	natLine := fmt.Sprintf("nat-anchor %q", anchorName)
	rdrLine := fmt.Sprintf("rdr-anchor %q", anchorName)
	anchorLine := fmt.Sprintf("anchor %q", anchorName)

	lines := []string{}
	for line := range strings.SplitSeq(base, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == natLine || trimmed == rdrLine || trimmed == anchorLine {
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

	anchorPos := len(lines)
	if loadAt >= 0 {
		anchorPos = loadAt
	}
	rdrPos := anchorPos
	if rdrAt >= 0 {
		rdrPos = min(rdrAt, anchorPos)
	} else if filterAt >= 0 {
		rdrPos = min(filterAt, anchorPos)
	}

	lines = slices.Insert(lines, anchorPos, anchorLine)
	lines = slices.Insert(lines, rdrPos, natLine, rdrLine)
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
