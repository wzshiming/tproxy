package divert

import (
	"fmt"
	"net"
	"strings"

	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

const dnsPortNumber = 53

// filter is the WinDivert filter of the packets that have to be reflected, the
// traffic that does not match it keeps flowing as usual.
func (w *Redirector) filter(ports spec.Ports) (string, error) {
	bypass, err := bypassExpr(w.bypassCidrs)
	if err != nil {
		return "", err
	}

	terms := []string{
		// The answers of the proxy, they are reflected again so the client
		// sees them coming from the address it asked for.
		fmt.Sprintf("(tcp and tcp.SrcPort == %d)", ports.TCP),
		// The traffic of a client. The connections the proxy opens on behalf
		// of a client leave from a port of the reserved range, see the dialer
		// package, they must never be redirected again, and neither is the
		// traffic to the upstream DNS server.
		fmt.Sprintf("(tcp and %s and %s and %s)", notReservedPort("tcp"), notAddr(ports.DNSHost), bypass),
	}
	if ports.DNS != 0 {
		terms = append(terms, fmt.Sprintf("(udp and udp.SrcPort == %d)", ports.DNS))
	}
	switch {
	case ports.UDP != 0:
		// The whole UDP range covers the queries of the DNS relay as well.
		terms = append(terms,
			fmt.Sprintf("(udp and udp.SrcPort == %d)", ports.UDP),
			fmt.Sprintf("(udp and %s and %s and %s and %s)",
				notReservedPort("udp"), notAddr(ports.DNSHost), bypass, notBypassPort(w.bypassPorts)),
		)
	case ports.DNS != 0:
		terms = append(terms,
			fmt.Sprintf("(udp and udp.DstPort == %d and %s and %s and %s)",
				dnsPortNumber, notReservedPort("udp"), notAddr(ports.DNSHost), bypass),
		)
	}
	return "outbound and ip and !loopback and (" + strings.Join(terms, " or ") + ")", nil
}

// bypassExpr is the test that fails for the destinations that are never
// redirected. The filter language has no notion of a CIDR, and it can only
// negate a single test, so the networks are merged into as few ranges of
// addresses as possible and every range is turned into a pair of tests.
func bypassExpr(cidrs []string) (string, error) {
	ranges, err := cidr.Merge(cidrs)
	if err != nil {
		return "", err
	}
	if len(ranges) == 0 {
		return "true", nil
	}

	tests := make([]string, 0, len(ranges))
	for _, r := range ranges {
		tests = append(tests, fmt.Sprintf("(ip.DstAddr < %s or ip.DstAddr > %s)", cidr.AddrString(r.First), cidr.AddrString(r.Last)))
	}
	return strings.Join(tests, " and "), nil
}

func notReservedPort(proto string) string {
	return fmt.Sprintf("(%s.SrcPort < %d or %s.SrcPort > %d)",
		proto, mark.ReservedPortLow, proto, mark.ReservedPortHigh)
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

func notAddr(host string) string {
	if ip := net.ParseIP(host); ip == nil || ip.To4() == nil {
		return "true"
	}
	return fmt.Sprintf("ip.DstAddr != %s", host)
}
