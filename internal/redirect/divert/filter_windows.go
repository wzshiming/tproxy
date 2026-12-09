package divert

import (
	"fmt"
	"strings"

	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

const dnsPortNumber = 53

// filter is the WinDivert filter of the packets the reflection loop has to
// see, the traffic that does not match it keeps flowing as usual. bypass are
// the networks that are never redirected, without them the loop has to leave
// their traffic alone itself.
func (w *Redirector) filter(ports spec.Ports, bypass []cidr.Range) string {
	var outbound []string
	if ports.TCP != 0 {
		outbound = append(outbound,
			// The answers of the proxy, they are reflected again so the client
			// sees them coming from the address it asked for.
			fmt.Sprintf("(tcp and tcp.SrcPort == %d)", ports.TCP),
			// The traffic of a client. The connections the proxy opens on
			// behalf of a client leave from a port of the reserved range, see
			// the bypass package, they must never be redirected again.
			fmt.Sprintf("(tcp and %s and %s)", notReservedPort("tcp", "Src"), bypassExpr("ip.DstAddr", bypass)),
		)
	}
	if ports.DNS != 0 {
		outbound = append(outbound, fmt.Sprintf("(udp and udp.SrcPort == %d)", ports.DNS))
	}
	var inbound string
	switch {
	case ports.UDP != 0:
		// The whole UDP range covers the queries of the DNS relay as well.
		outbound = append(outbound,
			fmt.Sprintf("(udp and udp.SrcPort == %d)", ports.UDP),
			fmt.Sprintf("(udp and %s and %s and %s)",
				notReservedPort("udp", "Src"), bypassExpr("ip.DstAddr", bypass), notBypassPort(w.bypassPorts)),
		)
		// A datagram tells nothing about who started the conversation it
		// belongs to. The ones another machine sends are looked at as well, so
		// what this machine answers is not taken for the flow of a client. The
		// sockets of the proxy are left out, what they receive is the traffic
		// of the relay and there is a lot of it.
		inbound = fmt.Sprintf("(udp and %s and %s)",
			notReservedPort("udp", "Dst"), bypassExpr("ip.SrcAddr", bypass))
	case ports.DNS != 0:
		outbound = append(outbound,
			fmt.Sprintf("(udp and udp.DstPort == %d and %s and %s)",
				dnsPortNumber, notReservedPort("udp", "Src"), bypassExpr("ip.DstAddr", bypass)),
		)
	}

	directions := "(outbound and (" + strings.Join(outbound, " or ") + "))"
	if inbound != "" {
		directions = "(" + directions + " or (inbound and " + inbound + "))"
	}
	return "ip and !loopback and " + directions
}

// bypassExpr is the test that fails for the addresses that are never
// redirected, field is the address of the packet it looks at. The filter
// language has no notion of a network, and it can only negate a single test,
// so the networks come merged into as few ranges of addresses as possible and
// every range is turned into a pair of tests.
func bypassExpr(field string, ranges []cidr.Range) string {
	if len(ranges) == 0 {
		return "true"
	}

	tests := make([]string, 0, len(ranges))
	for _, r := range ranges {
		tests = append(tests, fmt.Sprintf("(%s < %s or %s > %s)", field, cidr.AddrString(r.First), field, cidr.AddrString(r.Last)))
	}
	return strings.Join(tests, " and ")
}

// notReservedPort is the test that fails for the ports the proxy binds its own
// sockets to, end is the end of the packet the port is looked for, Src or Dst.
func notReservedPort(proto, end string) string {
	return fmt.Sprintf("(%s.%sPort < %d or %s.%sPort > %d)",
		proto, end, mark.ReservedPortLow, proto, end, mark.ReservedPortHigh)
}

// notBypassPort is the test that fails for the UDP ports that are never
// redirected.
func notBypassPort(ports []int) string {
	if len(ports) == 0 {
		return "true"
	}
	tests := make([]string, 0, len(ports))
	for _, port := range ports {
		tests = append(tests, fmt.Sprintf("udp.DstPort != %d", port))
	}
	return "(" + strings.Join(tests, " and ") + ")"
}
