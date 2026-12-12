package divert

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
	"github.com/wzshiming/tproxy/internal/reserved"
)

// testDestination is the only address the filter tests redirect.
const testDestination = "1.2.3.4"

func TestBypassExpr(t *testing.T) {
	for _, test := range []struct {
		name  string
		cidrs []string
		want  string
	}{
		{
			name:  "overlapping and following networks are merged",
			cidrs: []string{"10.0.0.0/8", "1.2.3.4/32", "fd00::/8", "10.1.0.0/16", "11.0.0.0/8"},
			want: "(ip.DstAddr < 1.2.3.4 or ip.DstAddr > 1.2.3.4) and " +
				"(ip.DstAddr < 10.0.0.0 or ip.DstAddr > 11.255.255.255)",
		},
		{
			name:  "everything but one address",
			cidrs: append(bypassAllExcept(t, testDestination), cidr.Strings(reserved.Prefixes())...),
			want: "(ip.DstAddr < 0.0.0.0 or ip.DstAddr > 1.2.3.3) and " +
				"(ip.DstAddr < 1.2.3.5 or ip.DstAddr > 255.255.255.255)",
		},
		{
			name:  "nothing to bypass",
			cidrs: []string{"fd00::/8"},
			want:  "true",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			ranges, err := cidr.Merge(test.cidrs)
			if err != nil {
				t.Fatalf("Merge: %v", err)
			}
			if got := bypassExpr("ip.DstAddr", ranges); got != test.want {
				t.Fatalf("bypassExpr = %q, want %q", got, test.want)
			}
		})
	}
}

func TestFilter(t *testing.T) {
	w := &Redirector{bypassPorts: []int{67, 68, 5353}}
	bypass, err := cidr.Merge(cidr.Strings(reserved.Prefixes()))
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}

	tcpOnly := w.filter(spec.Ports{TCP: 1080}, bypassRanges{v4: bypass})
	if strings.Contains(tcpOnly, "udp") {
		t.Fatalf("the filter should not mention udp without a dns relay:\n%s", tcpOnly)
	}
	if strings.Contains(tcpOnly, "inbound") {
		t.Fatalf("the filter should not capture anything that comes in without a UDP relay:\n%s", tcpOnly)
	}

	withDNS := w.filter(spec.Ports{TCP: 1080, DNS: 1053}, bypassRanges{v4: bypass})
	for _, want := range []string{"tcp.SrcPort == 1080", "udp.SrcPort == 1053", "udp.DstPort == 53"} {
		if !strings.Contains(withDNS, want) {
			t.Fatalf("the filter is missing %s:\n%s", want, withDNS)
		}
	}
	// The queries of the relay leave from a port of the reserved range like the rest of the traffic of the proxy, no single server is left out of the redirection.
	if strings.Contains(withDNS, "ip.DstAddr !=") {
		t.Fatalf("the filter leaves a single address out of the redirection:\n%s", withDNS)
	}
	if got := strings.Count(withDNS, "udp.SrcPort < 40000 or udp.SrcPort > 44999"); got != 1 {
		t.Fatalf("the filter lets the queries of the relay out %d times, want 1:\n%s", got, withDNS)
	}
	if strings.Contains(withDNS, "inbound") {
		t.Fatalf("the filter should not capture anything that comes in without a UDP relay:\n%s", withDNS)
	}
	// The queries are captured whatever server they are sent to, even one of the networks that are never redirected otherwise.
	query := "(udp and udp.DstPort == 53 and (udp.SrcPort < 40000 or udp.SrcPort > 44999))"
	if !strings.Contains(withDNS, query) {
		t.Fatalf("the filter leaves the queries to some servers alone, want %s:\n%s", query, withDNS)
	}

	withUDP := w.filter(spec.Ports{TCP: 1080, UDP: 1081, DNS: 1053}, bypassRanges{v4: bypass})
	for _, want := range []string{
		"udp.SrcPort == 1053",
		"udp.SrcPort == 1081",
		"udp.DstPort != 67 and udp.DstPort != 68 and udp.DstPort != 5353",
		// The datagrams of another machine are looked at, but for the ones the sockets of the proxy receive and the ones of a bypassed network.
		"(inbound and (udp and (udp.DstPort < 40000 or udp.DstPort > 44999) and (ip.SrcAddr < 0.0.0.0 or ip.SrcAddr > 0.255.255.255) and ",
	} {
		if !strings.Contains(withUDP, want) {
			t.Fatalf("the filter is missing %s:\n%s", want, withUDP)
		}
	}
	// The queries are captured on their own as well, the rest of the UDP traffic leaves the bypassed networks alone.
	if !strings.Contains(withUDP, query) {
		t.Fatalf("the filter leaves the queries to some servers alone, want %s:\n%s", query, withUDP)
	}

	// Without a proxy for it the TCP traffic of the machine is left alone.
	udpOnly := w.filter(spec.Ports{UDP: 1081}, bypassRanges{v4: bypass})
	if strings.Contains(udpOnly, "tcp") {
		t.Fatalf("the filter captures TCP without a proxy for it:\n%s", udpOnly)
	}
	for _, want := range []string{"udp.SrcPort == 1081", "(inbound and (udp and "} {
		if !strings.Contains(udpOnly, want) {
			t.Fatalf("the filter is missing %s:\n%s", want, udpOnly)
		}
	}

	// Without the networks the filter names no address at all, the loop leaves their traffic alone itself.
	plain := w.filter(spec.Ports{TCP: 1080, UDP: 1081, DNS: 1053}, bypassRanges{})
	if strings.Contains(plain, "Addr") {
		t.Fatalf("the filter without networks still names an address:\n%s", plain)
	}
	if want := "ip and !loopback and ((outbound and ("; !strings.HasPrefix(plain, want) {
		t.Fatalf("the filter does not start with %q:\n%s", want, plain)
	}
}

// bypassAllExcept returns the routes that cover every IPv4 address but the given one, they are the sibling network of the address at every prefix length.
func bypassAllExcept(t *testing.T, address string) []string {
	t.Helper()
	ip := net.ParseIP(address).To4()
	if ip == nil {
		t.Fatalf("%q is not an IPv4 address", address)
	}

	value := binary.BigEndian.Uint32(ip)
	routes := make([]string, 0, 32)
	for bits := 1; bits <= 32; bits++ {
		flipped := uint32(1) << (32 - bits)
		network := make(net.IP, net.IPv4len)
		binary.BigEndian.PutUint32(network, (value^flipped)&^(flipped-1))
		routes = append(routes, fmt.Sprintf("%s/%d", network, bits))
	}
	return routes
}

// TestFilterIPv6 checks the filter of the IPv6 traffic: the IPv6 packets alone, tested with the IPv6 networks.
func TestFilterIPv6(t *testing.T) {
	w := &Redirector{bypassPorts: []int{67, 68, 5353}, ipv6: true}
	bypass6, err := cidr.Merge6(cidr.Strings(reserved.Prefixes()))
	if err != nil {
		t.Fatalf("Merge6: %v", err)
	}
	filter := w.filter(spec.Ports{TCP: 1080, UDP: 1081, DNS: 1053}, bypassRanges{v6: bypass6})
	for _, want := range []string{
		"ipv6 and !loopback and ",
		"(ipv6.DstAddr < :: or ipv6.DstAddr > ::1) and ",
		"(ipv6.DstAddr < fc00:: or ipv6.DstAddr > fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff)",
		"(ipv6.SrcAddr < :: or ipv6.SrcAddr > ::1) and ",
	} {
		if !strings.Contains(filter, want) {
			t.Errorf("the filter is missing %s:\n%s", want, filter)
		}
	}
	if strings.Contains(filter, "ip.") || strings.Contains(filter, "ip and") {
		t.Errorf("the IPv6 filter tests the IPv4 packets:\n%s", filter)
	}
}
