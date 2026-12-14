package divert

import (
	"encoding/binary"
	"net/netip"
	"syscall"
	"testing"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
	"github.com/wzshiming/windivert"
)

// TestFilterMatches runs the filters of both families through WinDivert itself: a SYN of a client to the only address that is not bypassed must match the filter of its family, and neither one to a bypassed address nor a packet of the other family may.
func TestFilterMatches(t *testing.T) {
	const destination6 = "2001:db8:200::4"
	filter4 := filterOf(false, mark.Mark{}, newRuleSet(bypassed(bypassAllExcept(t, testDestination), testRules(1080, 1081, 1053))), true)
	filter6 := filterOf(true, mark.Mark{}, newRuleSet(bypassed(siblings6(t, destination6), testRules(1080, 1081, 1053))), true)

	// The connections from 192.168.1.0/24 to the test destination are captured, but those from its ports 5000 to 5999.
	sources := filterOf(false, mark.Mark{}, newRuleSet(spec.Rules{
		{Network: spec.TCP, SourcePorts: []spec.PortRange{{First: 5000, Last: 5999}}},
		{Network: spec.TCP, Sources: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, Destinations: []netip.Prefix{netip.MustParsePrefix(testDestination + "/32")}, To: 1080},
	}), true)

	local4, remote4 := [4]byte{192, 168, 1, 2}, netip.MustParseAddr(testDestination).As4()
	local6 := netip.MustParseAddr("2001:db8:100::2").As16()
	syn4 := validTCP4(tcpPacket(local4, remote4, 50000, 8080, tcpSYN))
	syn6 := validTCP6(tcp6Packet(local6, netip.MustParseAddr(destination6).As16(), 50000, 8080, tcpSYN))
	for _, test := range []struct {
		name   string
		filter string
		packet []byte
		want   bool
	}{
		{"an IPv4 SYN", filter4, syn4, true},
		{"an IPv6 SYN", filter6, syn6, true},
		{"an IPv6 SYN to the IPv4 filter", filter4, syn6, false},
		{"an IPv4 SYN to the IPv6 filter", filter6, syn4, false},
		{"an IPv6 SYN to a bypassed address", filter6, validTCP6(tcp6Packet(local6, netip.MustParseAddr("2001:db8:200::5").As16(), 50000, 8080, tcpSYN)), false},
		{"an IPv6 answer of the proxy", filter6, validTCP6(tcp6Packet(local6, netip.MustParseAddr(destination6).As16(), 1080, 50000, tcpSYN|tcpACK)), true},
		{"an IPv4 SYN from a source", sources, syn4, true},
		{"an IPv4 SYN from another source", sources, validTCP4(tcpPacket([4]byte{192, 168, 2, 2}, remote4, 50000, 8080, tcpSYN)), false},
		{"an IPv4 SYN from a source port let through", sources, validTCP4(tcpPacket(local4, remote4, 5000, 8080, tcpSYN)), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var addr windivert.Address
			addr.SetLayer(windivert.LayerNetwork)
			addr.SetOutbound(true)
			addr.SetIPv6(test.packet[0]>>4 == 6)
			got, err := windivert.HelperEvalFilter(test.filter, test.packet, &addr)
			if err != nil {
				t.Fatalf("HelperEvalFilter: %v", err)
			}
			if got != test.want {
				t.Errorf("the filter matches %v, want %v:\n%s", got, test.want, test.filter)
			}
		})
	}
}

// siblings6 is bypassAllExcept for an IPv6 address.
func siblings6(t *testing.T, address string) []string {
	t.Helper()
	addr := netip.MustParseAddr(address)
	raw := addr.As16()
	routes := make([]string, 0, 128)
	for bits := 1; bits <= 128; bits++ {
		sibling := raw
		sibling[(bits-1)/8] ^= 0x80 >> ((bits - 1) % 8)
		routes = append(routes, netip.PrefixFrom(netip.AddrFrom16(sibling), bits).Masked().String())
	}
	return routes
}

// validTCP4 fills in the lengths WinDivert checks before it looks at the TCP header of an IPv4 packet.
func validTCP4(packet []byte) []byte {
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[20+12] = 5 << 4
	return packet
}

// validTCP6 fills in the lengths WinDivert checks before it looks at the TCP header of an IPv6 packet.
func validTCP6(packet []byte) []byte {
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)-ipv6HeaderLen))
	packet[7] = 64
	packet[ipv6HeaderLen+12] = 5 << 4
	if packet[6] != syscall.IPPROTO_TCP {
		panic("not a TCP packet")
	}
	return packet
}
