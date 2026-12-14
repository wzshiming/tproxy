package divert

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// testDestination is the only address the filter tests redirect.
const testDestination = "1.2.3.4"

// testRules returns the rules that redirect the TCP traffic to tcp, the UDP traffic to udp and the DNS queries, whatever server they are sent to, to dns, a port of 0 redirecting nothing, and that let the UDP traffic to the ports of passed through, in the order the backends get them.
func testRules(tcp, udp, dns int, passed ...int) spec.Rules {
	var rules spec.Rules
	if dns != 0 {
		rules = append(rules, spec.Rule{Network: spec.UDP, Ports: []spec.PortRange{{First: 53, Last: 53}}, To: dns})
	}
	if len(passed) != 0 {
		rule := spec.Rule{Network: spec.UDP}
		for _, port := range passed {
			rule.Ports = append(rule.Ports, spec.PortRange{First: uint16(port), Last: uint16(port)})
		}
		rules = append(rules, rule)
	}
	if tcp != 0 {
		rules = append(rules, spec.Rule{Network: spec.TCP, To: tcp})
	}
	if udp != 0 {
		rules = append(rules, spec.Rule{Network: spec.UDP, To: udp})
	}
	return rules.Trim()
}

// bypassed returns rules with the rules that let the traffic of both networks to the addresses of the machine and to cidrs through, after the rule of the DNS queries and before the others.
func bypassed(cidrs []string, rules spec.Rules) spec.Rules {
	var dsts []netip.Prefix
	for _, c := range cidrs {
		dsts = append(dsts, netip.MustParsePrefix(c))
	}
	at := 0
	for at < len(rules) && rules[at].To != 0 && rules[at].Single() == 53 {
		at++
	}
	var pass spec.Rules
	for _, network := range spec.Networks {
		pass = append(pass, spec.Rule{Network: network, Destinations: dsts, Local: true})
	}
	return slices.Concat(rules[:at], pass, rules[at:]).Trim()
}

// reservedOf returns the reserved networks of a family.
func reservedOf(ipv6 bool) []string {
	var cidrs []string
	for _, p := range rule.ReservedPrefixes() {
		if p.Addr().Is6() == ipv6 {
			cidrs = append(cidrs, p.String())
		}
	}
	return cidrs
}

func TestRangeExprs(t *testing.T) {
	for _, test := range []struct {
		name            string
		cidrs           []string
		inside, outside string
	}{
		{
			name:    "overlapping and following networks are merged",
			cidrs:   []string{"10.0.0.0/8", "1.2.3.4/32", "10.1.0.0/16", "11.0.0.0/8"},
			inside:  "(ip.DstAddr == 1.2.3.4 or (ip.DstAddr >= 10.0.0.0 and ip.DstAddr <= 11.255.255.255))",
			outside: "(ip.DstAddr != 1.2.3.4 and (ip.DstAddr < 10.0.0.0 or ip.DstAddr > 11.255.255.255))",
		},
		{
			name:    "everything but one address",
			cidrs:   append(bypassAllExcept(t, testDestination), reservedOf(false)...),
			inside:  "((ip.DstAddr >= 0.0.0.0 and ip.DstAddr <= 1.2.3.3) or (ip.DstAddr >= 1.2.3.5 and ip.DstAddr <= 255.255.255.255))",
			outside: "((ip.DstAddr < 0.0.0.0 or ip.DstAddr > 1.2.3.3) and (ip.DstAddr < 1.2.3.5 or ip.DstAddr > 255.255.255.255))",
		},
		{
			name:    "one network",
			cidrs:   []string{"fd00::/8"},
			inside:  "(ip.DstAddr >= fd00:: and ip.DstAddr <= fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff)",
			outside: "(ip.DstAddr < fd00:: or ip.DstAddr > fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff)",
		},
		{
			name:    "nothing",
			inside:  "false",
			outside: "true",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var prefixes []netip.Prefix
			for _, c := range test.cidrs {
				prefixes = append(prefixes, netip.MustParsePrefix(c))
			}
			set := netset.PrefixesOf(prefixes...)
			ranges := rangesOf(set)
			if got := insideExpr("ip.DstAddr", ranges); got != test.inside {
				t.Errorf("insideExpr = %q, want %q", got, test.inside)
			}
			if got := outsideExpr("ip.DstAddr", ranges); got != test.outside {
				t.Errorf("outsideExpr = %q, want %q", got, test.outside)
			}
			for _, p := range prefixes {
				if !set.Contains(p.Addr()) {
					t.Errorf("%s is not in the set %v", p.Addr(), set)
				}
			}
			if len(test.cidrs) != 0 && test.cidrs[0] == "10.0.0.0/8" {
				for addr, want := range map[string]bool{"1.2.3.3": false, "1.2.3.5": false, "9.255.255.255": false, "11.1.2.3": true, "12.0.0.0": false} {
					if got := set.Contains(netip.MustParseAddr(addr)); got != want {
						t.Errorf("Contains(%s) = %v, want %v", addr, got, want)
					}
				}
			}
		})
	}
}

func TestFilter(t *testing.T) {
	passed := []int{67, 68, 5353}
	w := &testRedirector{}
	rules := func(tcp, udp, dns int) ruleSet {
		return newRuleSet(bypassed(reservedOf(false), testRules(tcp, udp, dns, passed...)))
	}

	tcpOnly := filterOf(w.ipv6, w.mark, rules(1080, 0, 0), true)
	if strings.Contains(tcpOnly, "udp") {
		t.Fatalf("the filter should not mention udp without a dns relay:\n%s", tcpOnly)
	}
	if strings.Contains(tcpOnly, "inbound") {
		t.Fatalf("the filter should not capture anything that comes in without a UDP relay:\n%s", tcpOnly)
	}

	withDNS := filterOf(w.ipv6, w.mark, rules(1080, 0, 1053), true)
	for _, want := range []string{"tcp.SrcPort == 1080", "udp.SrcPort == 1053", "udp.DstPort == 53"} {
		if !strings.Contains(withDNS, want) {
			t.Fatalf("the filter is missing %s:\n%s", want, withDNS)
		}
	}
	if got := strings.Count(withDNS, "udp.SrcPort < 40000 or udp.SrcPort > 44999"); got != 1 {
		t.Fatalf("the filter lets the queries of the relay out %d times, want 1:\n%s", got, withDNS)
	}
	// The queries are captured whatever server they are sent to, their rule comes before the one that lets the reserved networks through.
	query := "(udp and (udp.SrcPort < 40000 or udp.SrcPort > 44999) and udp.DstPort == 53)"
	if !strings.Contains(withDNS, query) {
		t.Fatalf("the filter leaves the queries to some servers alone, want %s:\n%s", query, withDNS)
	}
	// The TCP traffic to the reserved networks is let through.
	if !strings.Contains(withDNS, "(tcp and (tcp.SrcPort < 40000 or tcp.SrcPort > 44999) and ((ip.DstAddr < 0.0.0.0 or ip.DstAddr > 0.255.255.255) and ") {
		t.Fatalf("the filter redirects the TCP traffic to the reserved networks:\n%s", withDNS)
	}
	// Only the datagrams from port 53 are looked at as they come in, an answer to the rest is never redirected.
	if inbound := "(inbound and (udp and (udp.DstPort < 40000 or udp.DstPort > 44999) and udp.SrcPort == 53)))"; !strings.HasSuffix(withDNS, inbound) {
		t.Errorf("the filter looks at more datagrams that come in than those from port 53, want %s:\n%s", inbound, withDNS)
	}
	// The rest of the UDP traffic is never redirected, the rules that let it through are left out.
	if strings.Contains(withDNS, "udp.DstPort != 67") || strings.Contains(withDNS, "udp and (udp.SrcPort < 40000 or udp.SrcPort > 44999) and ((ip.DstAddr") {
		t.Fatalf("the filter looks at more UDP traffic than the queries:\n%s", withDNS)
	}

	withUDP := filterOf(w.ipv6, w.mark, rules(1080, 1081, 1053), true)
	for _, want := range []string{
		"udp.SrcPort == 1053",
		"udp.SrcPort == 1081",
		"udp.DstPort != 67 and udp.DstPort != 68 and udp.DstPort != 5353",
		// The datagrams of another machine are looked at, but for the ones the sockets of the proxy receive, and those whose answer would not be redirected: an answer to port 53 is, wherever it goes, the rest only away from the reserved networks and the ports that are let through.
		"(inbound and (udp and (udp.DstPort < 40000 or udp.DstPort > 44999) and (udp.SrcPort == 53 or (((ip.SrcAddr < 0.0.0.0 or ip.SrcAddr > 0.255.255.255) and ",
		"and (udp.SrcPort != 67 and udp.SrcPort != 68 and udp.SrcPort != 5353))))))",
		// The queries are redirected wherever they go, before the rule that lets the reserved networks through.
		"(udp and (udp.SrcPort < 40000 or udp.SrcPort > 44999) and (udp.DstPort == 53 or (((ip.DstAddr < 0.0.0.0 ",
	} {
		if !strings.Contains(withUDP, want) {
			t.Fatalf("the filter is missing %s:\n%s", want, withUDP)
		}
	}

	// Without a proxy for it the TCP traffic of the machine is left alone.
	udpOnly := filterOf(w.ipv6, w.mark, rules(0, 1081, 0), true)
	if strings.Contains(udpOnly, "tcp") {
		t.Fatalf("the filter captures TCP without a proxy for it:\n%s", udpOnly)
	}
	// Nothing is redirected to the reserved networks, the datagrams they send are none of the business of the loop.
	for _, want := range []string{"udp.SrcPort == 1081", "(inbound and (udp and (udp.DstPort < 40000 or udp.DstPort > 44999) and (((ip.SrcAddr < 0.0.0.0 or ip.SrcAddr > 0.255.255.255) and "} {
		if !strings.Contains(udpOnly, want) {
			t.Fatalf("the filter is missing %s:\n%s", want, udpOnly)
		}
	}

	// Without the destinations the filter names no address at all, the loop leaves their traffic alone itself.
	plain := filterOf(w.ipv6, w.mark, rules(1080, 1081, 1053), false)
	if strings.Contains(plain, "Addr") {
		t.Fatalf("the filter without destinations still names an address:\n%s", plain)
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

// TestFilterRuleOrder checks that the filter takes the traffic the rules redirect, evaluated in order: what a rule lets through is left out of every rule after it.
func TestFilterRuleOrder(t *testing.T) {
	w := &testRedirector{}
	lan := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.0.0/16")}
	rules := newRuleSet(spec.Rules{
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 22, Last: 22}}},
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 443, Last: 443}}, Destinations: lan},
		{Network: spec.TCP, Local: true},
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 80, Last: 80}, {First: 8000, Last: 8999}}, To: 1080},
		{Network: spec.TCP, Destinations: lan[1:], To: 1082},
		{Network: spec.TCP, To: 1081},
	})
	notPassed := "tcp.DstPort != 22 and (tcp.DstPort != 443 or ((ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) and (ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255)))"
	want := "ip and !loopback and (outbound and ((tcp and tcp.SrcPort == 1080) or (tcp and tcp.SrcPort == 1081) or (tcp and tcp.SrcPort == 1082) or " +
		"(tcp and (tcp.SrcPort < 40000 or tcp.SrcPort > 44999) and (((tcp.DstPort == 80 or (tcp.DstPort >= 8000 and tcp.DstPort <= 8999)) and " + notPassed + ") or " +
		"((ip.DstAddr >= 192.168.0.0 and ip.DstAddr <= 192.168.255.255) and " + notPassed + ") or " +
		"(" + notPassed + ")))))"
	if got := filterOf(w.ipv6, w.mark, rules, true); got != want {
		t.Errorf("the filter is\n%s\nwant\n%s", got, want)
	}
	// Without the destinations the rule that lets some of them through is left to the loop.
	want = "ip and !loopback and (outbound and ((tcp and tcp.SrcPort == 1080) or (tcp and tcp.SrcPort == 1081) or (tcp and tcp.SrcPort == 1082) or " +
		"(tcp and (tcp.SrcPort < 40000 or tcp.SrcPort > 44999) and (((tcp.DstPort == 80 or (tcp.DstPort >= 8000 and tcp.DstPort <= 8999)) and tcp.DstPort != 22) or tcp.DstPort != 22))))"
	if got := filterOf(w.ipv6, w.mark, rules, false); got != want {
		t.Errorf("the filter without destinations is\n%s\nwant\n%s", got, want)
	}

	for _, test := range []struct {
		dst  string
		port uint16
		want int
	}{
		{"1.2.3.4", 22, 0},
		{"10.1.2.3", 443, 0},
		{"1.2.3.4", 443, 1081},
		{"10.1.2.3", 8080, 1080},
		{"192.168.1.1", 444, 1082},
		{"1.2.3.4", 444, 1081},
	} {
		if got, _ := rules.decide(spec.TCP, netip.MustParseAddr("192.0.2.1"), 50000, netip.MustParseAddr(test.dst), test.port); got != test.want {
			t.Errorf("the traffic to %s port %d goes to %d, want %d", test.dst, test.port, got, test.want)
		}
	}
	// The loop decides for every packet, it must not allocate.
	if n := testing.AllocsPerRun(100, func() {
		rules.decide(spec.TCP, netip.MustParseAddr("192.0.2.1"), 50000, netip.MustParseAddr("1.2.3.4"), 444)
	}); n != 0 {
		t.Errorf("decide allocates %v times, want 0", n)
	}
}

// TestFilterSources checks the filter and the decisions of the rules of sources: a packet a client sends is tested by its source, and a datagram another machine sends, whose answer the rules would redirect, by its destination, where the answer would come from.
func TestFilterSources(t *testing.T) {
	w := &testRedirector{}
	rules := newRuleSet(spec.Rules{
		{Network: spec.UDP, SourcePorts: []spec.PortRange{{First: 68, Last: 68}}},
		{Network: spec.UDP, Sources: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, To: 1081},
		{Network: spec.TCP, Sources: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, SourcePorts: []spec.PortRange{{First: 5000, Last: 5999}}},
		{Network: spec.TCP, To: 1080},
	})
	notPassed := "((tcp.SrcPort < 5000 or tcp.SrcPort > 5999) or (ip.SrcAddr < 10.0.0.0 or ip.SrcAddr > 10.255.255.255))"
	want := "ip and !loopback and ((outbound and ((tcp and tcp.SrcPort == 1080) or (tcp and (tcp.SrcPort < 40000 or tcp.SrcPort > 44999) and " + notPassed + ") or " +
		"(udp and udp.SrcPort == 1081) or (udp and (udp.SrcPort < 40000 or udp.SrcPort > 44999) and ((ip.SrcAddr >= 192.168.1.0 and ip.SrcAddr <= 192.168.1.255) and udp.SrcPort != 68)))) or " +
		"(inbound and (udp and (udp.DstPort < 40000 or udp.DstPort > 44999) and ((ip.DstAddr >= 192.168.1.0 and ip.DstAddr <= 192.168.1.255) and udp.DstPort != 68))))"
	if got := filterOf(w.ipv6, w.mark, rules, true); got != want {
		t.Errorf("the filter is\n%s\nwant\n%s", got, want)
	}
	// Without the addresses the rules of sources are left to the loop, their ports are not.
	want = "ip and !loopback and ((outbound and ((tcp and tcp.SrcPort == 1080) or (tcp and (tcp.SrcPort < 40000 or tcp.SrcPort > 44999)) or " +
		"(udp and udp.SrcPort == 1081) or (udp and (udp.SrcPort < 40000 or udp.SrcPort > 44999) and udp.SrcPort != 68))) or " +
		"(inbound and (udp and (udp.DstPort < 40000 or udp.DstPort > 44999) and udp.DstPort != 68)))"
	if got := filterOf(w.ipv6, w.mark, rules, false); got != want {
		t.Errorf("the filter without addresses is\n%s\nwant\n%s", got, want)
	}
	if !rules.addresses() {
		t.Error("the rules of sources are taken for rules without addresses")
	}

	for _, test := range []struct {
		network string
		src     string
		srcPort uint16
		dstPort uint16
		want    int
	}{
		{spec.UDP, "192.168.1.2", 40000, 443, 1081},
		{spec.UDP, "192.168.1.2", 68, 67, 0},
		{spec.UDP, "192.168.2.2", 40000, 443, 0},
		{spec.TCP, "10.1.2.3", 5000, 443, 0},
		{spec.TCP, "10.1.2.3", 6000, 443, 1080},
		{spec.TCP, "192.168.1.2", 5000, 443, 1080},
	} {
		if got, _ := rules.decide(test.network, netip.MustParseAddr(test.src), test.srcPort, netip.MustParseAddr("1.2.3.4"), test.dstPort); got != test.want {
			t.Errorf("the %s traffic from %s port %d to port %d goes to %d, want %d", test.network, test.src, test.srcPort, test.dstPort, got, test.want)
		}
	}
}

// TestFilterIPv6 checks the filter of the IPv6 traffic: the IPv6 packets alone, tested with the IPv6 networks.
func TestFilterIPv6(t *testing.T) {
	passed := []int{67, 68, 5353}
	w := &testRedirector{ipv6: true}
	filter := filterOf(w.ipv6, w.mark, newRuleSet(bypassed(reservedOf(true), testRules(1080, 1081, 0, passed...))), true)
	for _, want := range []string{
		"ipv6 and !loopback and ",
		"(ipv6.DstAddr < :: or ipv6.DstAddr > ::1) and ",
		"(ipv6.DstAddr < fc00:: or ipv6.DstAddr > fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff)",
		"((ipv6.SrcAddr < :: or ipv6.SrcAddr > ::1) and ",
	} {
		if !strings.Contains(filter, want) {
			t.Errorf("the filter is missing %s:\n%s", want, filter)
		}
	}
	if strings.Contains(filter, "ip.") || strings.Contains(filter, "ip and") {
		t.Errorf("the IPv6 filter tests the IPv4 packets:\n%s", filter)
	}
}

// TestFilterMark checks that the filter leaves out the reserved ports of the Mark of the Redirector.
func TestFilterMark(t *testing.T) {
	w := &testRedirector{mark: mark.Mark{Ports: netset.PortRange{First: 30000, Last: 30999}}}
	filter := filterOf(w.ipv6, w.mark, newRuleSet(testRules(1080, 1081, 0)), true)
	for _, want := range []string{"(tcp.SrcPort < 30000 or tcp.SrcPort > 30999)", "(udp.DstPort < 30000 or udp.DstPort > 30999)"} {
		if !strings.Contains(filter, want) {
			t.Errorf("the filter does not have %q:\n%s", want, filter)
		}
	}
	if strings.Contains(filter, "40000") {
		t.Errorf("the filter has the default reserved ports:\n%s", filter)
	}
}

// TestFilterReject checks that the filter takes the traffic the rules reject, as it takes the traffic they redirect, even of a network no rule redirects, and that decide tells it apart.
func TestFilterReject(t *testing.T) {
	w := &testRedirector{}
	rules := newRuleSet(spec.Rules{
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 22, Last: 22}}},
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 81, Last: 81}}, Reject: true},
		{Network: spec.UDP, Ports: []spec.PortRange{{First: 443, Last: 443}}, Reject: true},
		{Network: spec.TCP, To: 1080},
	})
	want := "ip and !loopback and (outbound and ((tcp and tcp.SrcPort == 1080) or " +
		"(tcp and (tcp.SrcPort < 40000 or tcp.SrcPort > 44999) and ((tcp.DstPort == 81 and tcp.DstPort != 22) or tcp.DstPort != 22)) or " +
		"(udp and (udp.SrcPort < 40000 or udp.SrcPort > 44999) and udp.DstPort == 443)))"
	if got := filterOf(w.ipv6, w.mark, rules, true); got != want {
		t.Errorf("the filter is\n%s\nwant\n%s", got, want)
	}
	for _, test := range []struct {
		network string
		port    uint16
		to      int
		reject  bool
	}{
		{spec.TCP, 22, 0, false},
		{spec.TCP, 81, 0, true},
		{spec.TCP, 443, 1080, false},
		{spec.UDP, 443, 0, true},
		{spec.UDP, 53, 0, false},
	} {
		to, reject := rules.decide(test.network, netip.MustParseAddr("192.0.2.1"), 50000, netip.MustParseAddr("1.2.3.4"), test.port)
		if to != test.to || reject != test.reject {
			t.Errorf("decide(%s, %d) = %d, %v; want %d, %v", test.network, test.port, to, reject, test.to, test.reject)
		}
	}
}

// testRedirector holds what the filter of a Redirector is made of: its family and its mark.
type testRedirector struct {
	ipv6 bool
	mark mark.Mark
}
