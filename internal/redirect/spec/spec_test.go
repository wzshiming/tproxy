package spec

import (
	"net/netip"
	"slices"
	"testing"
)

func ports(ranges ...[2]uint16) []PortRange {
	var out []PortRange
	for _, r := range ranges {
		out = append(out, PortRange{First: r[0], Last: r[1]})
	}
	return out
}

func TestSingle(t *testing.T) {
	for _, test := range []struct {
		ports []PortRange
		want  uint16
	}{
		{nil, 0},
		{ports([2]uint16{53, 53}), 53},
		{ports([2]uint16{53, 53}, [2]uint16{53, 53}), 53},
		{ports([2]uint16{53, 54}), 0},
		{ports([2]uint16{53, 53}, [2]uint16{853, 853}), 0},
	} {
		if got := (Rule{Network: UDP, Ports: test.ports}).Single(); got != test.want {
			t.Errorf("Single of %v = %d, want %d", test.ports, got, test.want)
		}
	}
}

func prefixes(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

// TestDecide checks that the rules are evaluated in order, the first that matches the network, the destination and the port deciding.
func TestDecide(t *testing.T) {
	rules := Rules{
		{Network: UDP, Ports: ports([2]uint16{53, 53}), To: 1053},
		{Network: TCP, Sources: prefixes("192.168.1.0/24"), SourcePorts: ports([2]uint16{5000, 5999})},
		{Network: TCP, Destinations: prefixes("10.1.0.0/16"), To: 1080},
		{Network: TCP, Destinations: prefixes("10.0.0.0/8"), Local: true},
		{Network: UDP, Destinations: prefixes("10.0.0.0/8"), Local: true},
		{Network: UDP, Ports: ports([2]uint16{67, 68}, [2]uint16{5353, 5353})},
		{Network: TCP, To: 1080},
		{Network: UDP, To: 1081},
	}
	for _, test := range []struct {
		network string
		dst     string
		local   bool
		want    int
	}{
		{TCP, "1.2.3.4:443", false, 1080},
		{TCP, "10.0.0.1:443", false, 0},
		{TCP, "10.1.0.1:443", false, 1080},
		{TCP, "1.2.3.4:443", true, 0},
		{UDP, "1.2.3.4:443", false, 1081},
		{UDP, "1.2.3.4:67", false, 0},
		{UDP, "1.2.3.4:69", false, 1081},
		{UDP, "10.0.0.1:53", false, 1053},
		{UDP, "1.2.3.4:53", true, 1053},
		{UDP, "10.0.0.1:443", false, 0},
		{UDP, "[::ffff:10.0.0.1]:443", false, 0},
		{"icmp", "1.2.3.4:0", false, 0},
	} {
		if got, _ := rules.Decide(test.network, netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort(test.dst), test.local); got != test.want {
			t.Errorf("Decide(%s, %s, %v) = %d, want %d", test.network, test.dst, test.local, got, test.want)
		}
	}
	for _, test := range []struct {
		src  string
		want int
	}{
		{"192.168.1.2:5000", 0},
		{"192.168.1.2:5999", 0},
		{"[::ffff:192.168.1.2]:5999", 0},
		{"192.168.2.2:5000", 1080},
		{"192.168.1.2:6000", 1080},
	} {
		if got, _ := rules.Decide(TCP, netip.MustParseAddrPort(test.src), netip.MustParseAddrPort("1.2.3.4:443"), false); got != test.want {
			t.Errorf("Decide(%s, %s, 1.2.3.4:443) = %d, want %d", TCP, test.src, got, test.want)
		}
	}
	if !rules.Relays(UDP, 1053) || !rules.Relays(TCP, 1080) || rules.Relays(TCP, 1081) || rules.Relays(UDP, 0) {
		t.Errorf("Relays does not tell the local ports of the rules")
	}
	if got := rules.Ports(UDP); !slices.Equal(got, []int{1053, 1081}) {
		t.Errorf("Ports(UDP) = %v, want [1053 1081]", got)
	}
}

// TestTrim checks that the rules keep their order, without the rules that let traffic through after the last rule of their network that redirects it.
func TestTrim(t *testing.T) {
	pass := Rule{Network: UDP, Ports: ports([2]uint16{5353, 5353})}
	dns := Rule{Network: UDP, Ports: ports([2]uint16{53, 53}), To: 1053}
	tcp := Rule{Network: TCP, To: 1080}
	passTCP := Rule{Network: TCP, Ports: ports([2]uint16{22, 22})}
	got := Rules{dns, pass, tcp, passTCP}.Trim()
	want := Rules{dns, tcp}
	if !slices.EqualFunc(got, want, func(a, b Rule) bool { return a.String() == b.String() }) {
		t.Errorf("Trim = %v, want %v", got, want)
	}
	if got := (Rules{pass, Rule{Network: UDP, To: 1081}}).Trim(); len(got) != 2 {
		t.Errorf("Trim dropped a rule that decides: %v", got)
	}
}

// TestReject checks that a rule that rejects decides as one that redirects does, and that Trim keeps the rules before it.
func TestReject(t *testing.T) {
	pass := Rule{Network: UDP, Ports: ports([2]uint16{5353, 5353})}
	reject := Rule{Network: UDP, Ports: ports([2]uint16{443, 443}), Reject: true}
	rules := Rules{pass, reject, {Network: TCP, To: 1080}}
	if to, rejected := rules.Decide(UDP, netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("1.2.3.4:443"), false); to != 0 || !rejected {
		t.Errorf("Decide of a datagram the rules reject = %d, %v; want 0, true", to, rejected)
	}
	if to, rejected := rules.Decide(UDP, netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("1.2.3.4:5353"), false); to != 0 || rejected {
		t.Errorf("Decide of a datagram the rules let through = %d, %v; want 0, false", to, rejected)
	}
	if !rules.Rejects(UDP) || rules.Rejects(TCP) || !rules.Decides(UDP) || rules.Redirects(UDP) {
		t.Error("Rejects, Decides and Redirects do not tell the rules that reject apart")
	}
	if got := rules.Trim(); len(got) != 3 {
		t.Errorf("Trim = %v, want the rules before the reject rule kept", got)
	}
	if got := reject.String(); got != "reject udp port 443" {
		t.Errorf("String = %q", got)
	}
}
