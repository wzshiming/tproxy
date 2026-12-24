package divert

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
	"github.com/wzshiming/windivert"
)

var (
	testLocal  = [4]byte{192, 168, 1, 2}
	testRemote = [4]byte{93, 184, 216, 34}
)

// captured rewrites a packet the way the loop does and returns what happens to it, outbound says which way the packet was going.
func captured(s *divertSession, packet []byte, outbound bool) (action, bool) {
	addr := new(windivert.Address)
	addr.SetOutbound(outbound)
	got := s.rewrite(packet, addr, time.Now())
	return got, addr.Outbound()
}

// expectReflected checks that an outbound packet is turned around into want.
func expectReflected(t *testing.T, s *divertSession, packet, want []byte) {
	t.Helper()
	got, outbound := captured(s, packet, true)
	if got != actionReflect {
		t.Fatalf("rewrite = %v, want %v", got, actionReflect)
	}
	if !bytes.Equal(packet, want) {
		t.Fatalf("the packet was not reflected the right way:\n%v\n%v", packet, want)
	}
	if outbound {
		t.Fatal("the reflected packet should be inbound")
	}
}

// expectPassed checks that a packet is left the way it was captured.
func expectPassed(t *testing.T, s *divertSession, packet []byte, outbound bool) {
	t.Helper()
	want := bytes.Clone(packet)
	got, direction := captured(s, packet, outbound)
	if got != actionPass {
		t.Fatalf("rewrite = %v, want %v", got, actionPass)
	}
	if !bytes.Equal(packet, want) {
		t.Fatal("rewrite changed a packet it should pass")
	}
	if direction != outbound {
		t.Fatal("rewrite changed the direction of a packet it should pass")
	}
}

func TestRewrite(t *testing.T) {
	defer redirected.reset()
	session := &divertSession{rules: newRuleSet(testRules(1080, 0, 0))}

	// A client opens a connection, it is reflected to the proxy from its first packet on.
	expectReflected(t, session,
		tcpPacket(testLocal, testRemote, 50000, 443, tcpSYN),
		tcpPacket(testRemote, testLocal, 50000, 1080, tcpSYN))
	// The proxy answers, the client sees the address it asked for.
	expectReflected(t, session,
		tcpPacket(testLocal, testRemote, 1080, 50000, tcpSYN|tcpACK),
		tcpPacket(testRemote, testLocal, 443, 50000, tcpSYN|tcpACK))
	expectReflected(t, session,
		tcpPacket(testLocal, testRemote, 50000, 443, tcpACK),
		tcpPacket(testRemote, testLocal, 50000, 1080, tcpACK))

	unknown := tcpPacket(testLocal, testRemote, 1080, 50001, tcpACK)
	if got, _ := captured(session, unknown, true); got != actionDrop {
		t.Fatalf("rewrite of an answer to a connection that was not redirected = %v, want %v", got, actionDrop)
	}
}

// TestRewriteWhileReplaced checks the moment a loop is replaced, see Redirector.Redirect. The two loops run at once then, the new one below the old one: what the old one injects or lets through comes by the new one, and the flows the old one opened go on with the new one when it is gone.
func TestRewriteWhileReplaced(t *testing.T) {
	defer redirected.reset()
	old := &divertSession{rules: newRuleSet(testRules(1080, 0, 0))}
	replacement := &divertSession{rules: newRuleSet(testRules(1080, 1081, 0))}

	// The old loop opens a connection. The new loop does not capture what is reflected, the packets of a connection only match its filter on their way out.
	expectReflected(t, old,
		tcpPacket(testLocal, testRemote, 50000, 443, tcpSYN),
		tcpPacket(testRemote, testLocal, 50000, 1080, tcpSYN))
	expectReflected(t, old,
		tcpPacket(testLocal, testRemote, 1080, 50000, tcpSYN|tcpACK),
		tcpPacket(testRemote, testLocal, 443, 50000, tcpSYN|tcpACK))

	// What the old loop lets through, the new one lets through as well.
	for _, loop := range []*divertSession{old, replacement} {
		expectPassed(t, loop, tcpPacket(testLocal, testRemote, 3389, 61000, tcpSYN|tcpACK), true)
		expectPassed(t, loop, tcpPacket(testLocal, testRemote, 50001, 443, tcpACK), true)
	}

	// The old loop is gone, the connection goes on with the new one.
	expectReflected(t, replacement,
		tcpPacket(testLocal, testRemote, 50000, 443, tcpACK),
		tcpPacket(testRemote, testLocal, 50000, 1080, tcpACK))
	expectReflected(t, replacement,
		tcpPacket(testLocal, testRemote, 1080, 50000, tcpACK),
		tcpPacket(testRemote, testLocal, 443, 50000, tcpACK))

	// The other way around the old loop relays the datagrams as well, and the new loop looks at the datagrams that come in. The ones the old loop reflects are among them, they must not be taken for the datagrams of another machine the flow of the client only answers.
	old, replacement = replacement, &divertSession{rules: newRuleSet(testRules(0, 1081, 0))}
	expectReflected(t, old,
		udpPacket(testLocal, testRemote, 50002, 443),
		udpPacket(testRemote, testLocal, 50002, 1081))
	expectPassed(t, replacement, udpPacket(testRemote, testLocal, 50002, 1081), false)
	expectReflected(t, old,
		udpPacket(testLocal, testRemote, 1081, 50002),
		udpPacket(testRemote, testLocal, 443, 50002))
	expectPassed(t, replacement, udpPacket(testRemote, testLocal, 443, 50002), false)

	for _, loop := range []*divertSession{old, replacement} {
		expectPassed(t, loop, udpPacket(testRemote, testLocal, 61000, 51820), false)
		expectPassed(t, loop, udpPacket(testLocal, testRemote, 51820, 61000), true)
	}

	expectReflected(t, replacement,
		udpPacket(testLocal, testRemote, 50002, 443),
		udpPacket(testRemote, testLocal, 50002, 1081))
	expectReflected(t, replacement,
		udpPacket(testLocal, testRemote, 1081, 50002),
		udpPacket(testRemote, testLocal, 443, 50002))
}

// TestRewriteLeavesInboundConnections checks that only the connections a client of this machine opens are sent to the proxy. What the machine answers to a connection another machine opened, and the packets of a connection that is older than the redirection, have to leave the way they are, the other end never asked for the proxy and would see its connection cut off.
func TestRewriteLeavesInboundConnections(t *testing.T) {
	defer redirected.reset()
	session := &divertSession{rules: newRuleSet(testRules(1080, 0, 0))}

	// A server on port 3389 of this machine answers a client on the internet.
	expectPassed(t, session, tcpPacket(testLocal, testRemote, 3389, 61000, tcpSYN|tcpACK), true)
	expectPassed(t, session, tcpPacket(testLocal, testRemote, 3389, 61000, tcpACK), true)
	expectPassed(t, session, tcpPacket(testLocal, testRemote, 3389, 61000, tcpFIN|tcpACK), true)
	if _, _, ok := redirected.lookup(syscall.IPPROTO_TCP, testRemote[:], 3389); ok {
		t.Fatal("the answer to an inbound connection was recorded as the flow of a client")
	}

	// A connection that was open before the redirection started.
	expectPassed(t, session, tcpPacket(testLocal, testRemote, 50000, 443, tcpACK), true)

	// The same port, used by a client for a connection of its own later on.
	expectReflected(t, session,
		tcpPacket(testLocal, testRemote, 50000, 443, tcpSYN),
		tcpPacket(testRemote, testLocal, 50000, 1080, tcpSYN))
	expectReflected(t, session,
		tcpPacket(testLocal, testRemote, 50000, 443, tcpACK),
		tcpPacket(testRemote, testLocal, 50000, 1080, tcpACK))
	// A packet from that port to another port is not part of it.
	expectPassed(t, session, tcpPacket(testLocal, testRemote, 50000, 8443, tcpACK), true)
}

func TestRewriteUDP(t *testing.T) {
	defer redirected.reset()

	session := &divertSession{rules: newRuleSet(testRules(0, 0, 1053))}
	server := [4]byte{8, 8, 8, 8}
	expectReflected(t, session,
		udpPacket(testLocal, server, 53000, 53),
		udpPacket(server, testLocal, 53000, 1053))
	expectReflected(t, session,
		udpPacket(testLocal, server, 1053, 53000),
		udpPacket(server, testLocal, 53, 53000))

	withoutDNS := &divertSession{rules: newRuleSet(testRules(1080, 0, 0))}
	expectPassed(t, withoutDNS, udpPacket(testLocal, server, 53001, 53), true)
}

// TestRewriteUDPRelay checks that the DNS relay keeps port 53 while everything else goes to the UDP relay.
func TestRewriteUDPRelay(t *testing.T) {
	defer redirected.reset()

	session := &divertSession{rules: newRuleSet(testRules(1080, 1081, 1053))}
	expectReflected(t, session,
		udpPacket(testLocal, testRemote, 50000, 443),
		udpPacket(testRemote, testLocal, 50000, 1081))
	expectReflected(t, session,
		udpPacket(testLocal, testRemote, 1081, 50000),
		udpPacket(testRemote, testLocal, 443, 50000))

	// The DNS relay still takes port 53 over the UDP relay.
	expectReflected(t, session,
		udpPacket(testLocal, testRemote, 50001, 53),
		udpPacket(testRemote, testLocal, 50001, 1053))

	// Without a DNS relay port 53 belongs to the UDP relay.
	noDNS := &divertSession{rules: newRuleSet(testRules(1080, 1081, 0))}
	expectReflected(t, noDNS,
		udpPacket(testLocal, testRemote, 50002, 53),
		udpPacket(testRemote, testLocal, 50002, 1081))
}

// TestRewriteUDPRelayAnswersTheBoundClient checks a client bound to the address of one interface, as WebRTC binds a
// socket to each, while the routes take the destination through another, such as a TUN: the relay answers from the
// address and through the interface of those routes, and the answer has to go back to the address and arrive on the
// interface the client sent from.
func TestRewriteUDPRelayAnswersTheBoundClient(t *testing.T) {
	defer redirected.reset()

	session := &divertSession{rules: newRuleSet(testRules(1080, 1081, 1053))}
	tunAddr := [4]byte{198, 18, 0, 1}
	const ethernet, tun = 7, 42

	packet := udpPacket(testLocal, testRemote, 50000, 443)
	addr := new(windivert.Address)
	addr.SetOutbound(true)
	addr.Network().IfIdx, addr.Network().SubIfIdx = ethernet, 1
	if got := session.rewrite(packet, addr, time.Now()); got != actionReflect {
		t.Fatalf("rewrite of the client's datagram = %v, want %v", got, actionReflect)
	}

	answer := udpPacket(tunAddr, testRemote, 1081, 50000)
	addr = new(windivert.Address)
	addr.SetOutbound(true)
	addr.Network().IfIdx = tun
	if got := session.rewrite(answer, addr, time.Now()); got != actionReaddress {
		t.Fatalf("rewrite of the relay's answer = %v, want %v", got, actionReaddress)
	}
	if want := udpPacket(testRemote, testLocal, 443, 50000); !bytes.Equal(answer, want) {
		t.Fatalf("the answer was not readdressed to the client:\n%v\n%v", answer, want)
	}
	if addr.Outbound() || addr.Network().IfIdx != ethernet || addr.Network().SubIfIdx != 1 {
		t.Fatalf("the answer goes outbound=%v through interface %d.%d, want inbound on %d.1", addr.Outbound(), addr.Network().IfIdx, addr.Network().SubIfIdx, ethernet)
	}

	// An answer from the client's own address, through its interface, is only reflected.
	answer = udpPacket(testLocal, testRemote, 1081, 50000)
	addr = new(windivert.Address)
	addr.SetOutbound(true)
	addr.Network().IfIdx, addr.Network().SubIfIdx = ethernet, 1
	if got := session.rewrite(answer, addr, time.Now()); got != actionReflect {
		t.Fatalf("rewrite of an answer from the client's address = %v, want %v", got, actionReflect)
	}
}

// TestRewriteUDPSeveralPorts checks a socket that talks to two ports of one address at once. Both flows reach the relay from the address of the destination, they have to come from different ports there, and what the relay answers has to go back to the one socket from the port it belongs to.
func TestRewriteUDPSeveralPorts(t *testing.T) {
	defer redirected.reset()
	session := &divertSession{rules: newRuleSet(testRules(1080, 1081, 0))}

	expectReflected(t, session,
		udpPacket(testLocal, testRemote, 50000, 3478),
		udpPacket(testRemote, testLocal, 50000, 1081))

	second := udpPacket(testLocal, testRemote, 50000, 3479)
	if got, outbound := captured(session, second, true); got != actionReflect || outbound {
		t.Fatalf("rewrite of the second flow = %v, outbound %v, want it reflected", got, outbound)
	}
	seen := binary.BigEndian.Uint16(second[20:22])
	if seen == 50000 {
		t.Fatal("the two flows reach the relay from the same address and port")
	}
	if want := udpPacket(testRemote, testLocal, seen, 1081); !bytes.Equal(second, want) {
		t.Fatalf("the second flow was not reflected the right way:\n%v\n%v", second, want)
	}

	// The answers of the relay, to the address and the port it saw each flow come from.
	expectReflected(t, session,
		udpPacket(testLocal, testRemote, 1081, 50000),
		udpPacket(testRemote, testLocal, 3478, 50000))
	expectReflected(t, session,
		udpPacket(testLocal, testRemote, 1081, seen),
		udpPacket(testRemote, testLocal, 3479, 50000))

	// The flows stay what they are, in whatever order the socket sends.
	for range 2 {
		expectReflected(t, session,
			udpPacket(testLocal, testRemote, 50000, 3479),
			udpPacket(testRemote, testLocal, seen, 1081))
		expectReflected(t, session,
			udpPacket(testLocal, testRemote, 50000, 3478),
			udpPacket(testRemote, testLocal, 50000, 1081))
	}
	for port, want := range map[uint16]uint16{50000: 3478, seen: 3479} {
		if got, client, ok := redirected.lookup(syscall.IPPROTO_UDP, testRemote[:], port); !ok || got != want || client != 50000 {
			t.Fatalf("the flow from port %d was meant for port %d and sent from port %d, %v, want %d and 50000", port, got, client, ok, want)
		}
	}
}

// TestRewriteLeavesAnswersToReceivedDatagrams checks that what the machine answers to a datagram another machine sent is not taken for the flow of a client, a server on this machine would answer from the socket of the relay otherwise, and its client would not know the answer.
func TestRewriteLeavesAnswersToReceivedDatagrams(t *testing.T) {
	defer redirected.reset()
	session := &divertSession{rules: newRuleSet(testRules(1080, 1081, 0))}

	// A client on the internet talks to a server on port 51820 of this machine.
	expectPassed(t, session, udpPacket(testRemote, testLocal, 61000, 51820), false)
	expectPassed(t, session, udpPacket(testLocal, testRemote, 51820, 61000), true)
	expectPassed(t, session, udpPacket(testLocal, testRemote, 51820, 61000), true)

	// What the same socket sends to anyone else is the flow of a client.
	expectReflected(t, session,
		udpPacket(testLocal, testRemote, 51820, 61001),
		udpPacket(testRemote, testLocal, 51820, 1081))

	// The flow a client opened stays redirected when its destination sends a datagram straight to its port.
	expectReflected(t, session,
		udpPacket(testLocal, testRemote, 50000, 443),
		udpPacket(testRemote, testLocal, 50000, 1081))
	expectPassed(t, session, udpPacket(testRemote, testLocal, 443, 50000), false)
	expectReflected(t, session,
		udpPacket(testLocal, testRemote, 50000, 443),
		udpPacket(testRemote, testLocal, 50000, 1081))
}

// TestRewriteBypass checks the destinations the loop leaves alone itself, when they did not fit into the filter of the handle.
func TestRewriteBypass(t *testing.T) {
	defer redirected.reset()

	session := &divertSession{rules: newRuleSet(bypassed([]string{"93.184.216.0/24"}, testRules(1080, 1081, 0)))}
	other := [4]byte{1, 2, 3, 4}

	expectPassed(t, session, tcpPacket(testLocal, testRemote, 50000, 443, tcpSYN), true)
	expectPassed(t, session, udpPacket(testLocal, testRemote, 50000, 443), true)
	expectReflected(t, session,
		tcpPacket(testLocal, other, 50000, 443, tcpSYN),
		tcpPacket(other, testLocal, 50000, 1080, tcpSYN))

	// A datagram from a bypassed network is none of the business of the table.
	expectPassed(t, session, udpPacket(testRemote, testLocal, 61000, 51820), false)
	if redirected.answersReceived(testRemote[:], 61000, 51820, time.Now()) {
		t.Fatal("a datagram from a bypassed network was recorded")
	}
}

// TestRewriteSources checks that the loop decides by the source of a packet a client sends, and records a datagram another machine sends by where the answer would come from: its destination.
func TestRewriteSources(t *testing.T) {
	defer redirected.reset()

	session := &divertSession{rules: newRuleSet(spec.Rules{
		{Network: spec.TCP, SourcePorts: []spec.PortRange{{First: 5000, Last: 5999}}},
		{Network: spec.TCP, Sources: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, To: 1080},
		{Network: spec.UDP, Sources: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, To: 1081},
	})}
	other := [4]byte{10, 0, 0, 2}

	expectReflected(t, session,
		tcpPacket(testLocal, testRemote, 50000, 443, tcpSYN),
		tcpPacket(testRemote, testLocal, 50000, 1080, tcpSYN))
	expectPassed(t, session, tcpPacket(testLocal, testRemote, 5000, 443, tcpSYN), true)
	expectPassed(t, session, tcpPacket(other, testRemote, 50001, 443, tcpSYN), true)
	if src, ok := (&Redirector{}).FlowSource(spec.TCP, netip.AddrPortFrom(netip.AddrFrom4(testRemote), 50000), netip.AddrPortFrom(netip.AddrFrom4(testRemote), 443)); !ok || src != netip.AddrPortFrom(netip.AddrFrom4(testLocal), 50000) {
		t.Errorf("the source of the connection is %s, %v, want %s:50000", src, ok, netip.AddrFrom4(testLocal))
	}

	expectReflected(t, session,
		udpPacket(testLocal, testRemote, 50002, 53),
		udpPacket(testRemote, testLocal, 50002, 1081))
	expectPassed(t, session, udpPacket(other, testRemote, 50003, 53), true)
	if src, ok := (&Redirector{}).FlowSource(spec.UDP, netip.AddrPortFrom(netip.IPv4Unspecified(), 50002), netip.AddrPortFrom(netip.AddrFrom4(testRemote), 53)); !ok || src != netip.AddrPortFrom(netip.AddrFrom4(testLocal), 50002) {
		t.Errorf("the source of the UDP flow is %s, %v, want %s:50002", src, ok, netip.AddrFrom4(testLocal))
	}

	// What the machine answers from 192.168.1.0/24 would be redirected, what it answers from another address would not.
	expectPassed(t, session, udpPacket(testRemote, testLocal, 61000, 51820), false)
	if !redirected.answersReceived(testRemote[:], 61000, 51820, time.Now()) {
		t.Fatal("a datagram to an address whose answer would be redirected was not recorded")
	}
	expectPassed(t, session, udpPacket(testRemote, other, 61001, 51821), false)
	if redirected.answersReceived(testRemote[:], 61001, 51821, time.Now()) {
		t.Fatal("a datagram to an address whose answer is never redirected was recorded")
	}
}

// TestRewriteRecordsOnlyRedirectedAnswers checks that a datagram another machine sends is recorded only when the rules would redirect what this machine answers to it.
func TestRewriteRecordsOnlyRedirectedAnswers(t *testing.T) {
	defer redirected.reset()

	session := &divertSession{rules: newRuleSet(testRules(1080, 0, 1053))}
	expectPassed(t, session, udpPacket(testRemote, testLocal, 443, 51820), false)
	if redirected.answersReceived(testRemote[:], 443, 51820, time.Now()) {
		t.Fatal("a datagram from port 443, whose answer is never redirected, was recorded")
	}
	expectPassed(t, session, udpPacket(testRemote, testLocal, 53, 51821), false)
	if !redirected.answersReceived(testRemote[:], 53, 51821, time.Now()) {
		t.Fatal("a datagram from port 53, whose answer would be redirected, was not recorded")
	}
}

// TestRewriteBypassDNS checks that a DNS query is redirected by a rule before the one that lets the rest of the traffic to its server through.
func TestRewriteBypassDNS(t *testing.T) {
	defer redirected.reset()

	session := &divertSession{rules: newRuleSet(bypassed([]string{"93.184.216.0/24"}, testRules(1080, 1081, 1053)))}

	expectReflected(t, session,
		udpPacket(testLocal, testRemote, 50000, 53),
		udpPacket(testRemote, testLocal, 50000, 1053))
	expectReflected(t, session,
		udpPacket(testLocal, testRemote, 1053, 50000),
		udpPacket(testRemote, testLocal, 53, 50000))
	expectPassed(t, session, udpPacket(testLocal, testRemote, 50001, 443), true)
	expectPassed(t, session, tcpPacket(testLocal, testRemote, 50002, 53, tcpSYN), true)

	// Without a DNS relay port 53 is left alone like the rest.
	withoutDNS := &divertSession{rules: newRuleSet(bypassed([]string{"93.184.216.0/24"}, testRules(1080, 1081, 0)))}
	expectPassed(t, withoutDNS, udpPacket(testLocal, testRemote, 50003, 53), true)
}

func TestRewritePassesMalformedAndUnsupportedPackets(t *testing.T) {
	session := &divertSession{rules: newRuleSet(testRules(1080, 0, 1053))}
	tcp := tcpPacket([4]byte{1, 2, 3, 4}, [4]byte{5, 6, 7, 8}, 1234, 80, tcpSYN)
	unsupported := bytes.Clone(tcp)
	unsupported[9] = 1
	badHeader := bytes.Clone(tcp)
	badHeader[0] = 4<<4 | 4
	truncatedOptions := bytes.Clone(tcp[:24])
	truncatedOptions[0] = 4<<4 | 6

	for _, test := range []struct {
		name   string
		packet []byte
	}{
		{name: "empty"},
		{name: "short IPv4", packet: make([]byte, 19)},
		{name: "IPv6", packet: append([]byte{6 << 4}, make([]byte, 39)...)},
		{name: "short header length", packet: badHeader},
		{name: "truncated options", packet: truncatedOptions},
		{name: "truncated TCP header", packet: tcp[:32]},
		{name: "unsupported protocol", packet: unsupported},
	} {
		t.Run(test.name, func(t *testing.T) {
			expectPassed(t, session, test.packet, true)
		})
	}
}

// tcpPacket builds the headers of an IPv4 TCP packet, the fields the rewriting does not look at are left at zero.
func tcpPacket(src, dst [4]byte, srcPort, dstPort uint16, flags uint8) []byte {
	packet := make([]byte, 40)
	packet[0] = 4<<4 | 5
	packet[9] = syscall.IPPROTO_TCP
	copy(packet[12:16], src[:])
	copy(packet[16:20], dst[:])
	binary.BigEndian.PutUint16(packet[20:22], srcPort)
	binary.BigEndian.PutUint16(packet[22:24], dstPort)
	packet[33] = flags
	return packet
}

func udpPacket(src, dst [4]byte, srcPort, dstPort uint16) []byte {
	packet := make([]byte, 28)
	packet[0] = 4<<4 | 5
	packet[9] = syscall.IPPROTO_UDP
	copy(packet[12:16], src[:])
	copy(packet[16:20], dst[:])
	binary.BigEndian.PutUint16(packet[20:22], srcPort)
	binary.BigEndian.PutUint16(packet[22:24], dstPort)
	return packet
}

var (
	testLocal6  = [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 2}
	testRemote6 = [16]byte{0x26, 0x06, 0x28, 0x00, 15: 0x34}
)

// TestRewriteIPv6 checks that the IPv6 connections and datagrams of a client are reflected like the IPv4 ones, that an IPv6 flow and an IPv4 flow from the same port are told apart, each by the loop of its family, and that the loop of a family leaves the other alone.
func TestRewriteIPv6(t *testing.T) {
	defer redirected.reset()
	session := &divertSession{rules: newRuleSet(testRules(1080, 1081, 0)), ipv6: true}

	expectReflected(t, session,
		tcp6Packet(testLocal6, testRemote6, 50000, 443, tcpSYN),
		tcp6Packet(testRemote6, testLocal6, 50000, 1080, tcpSYN))
	expectReflected(t, session,
		tcp6Packet(testLocal6, testRemote6, 1080, 50000, tcpSYN|tcpACK),
		tcp6Packet(testRemote6, testLocal6, 443, 50000, tcpSYN|tcpACK))
	if port, _, ok := redirected.lookup(syscall.IPPROTO_TCP, testRemote6[:], 50000); !ok || port != 443 {
		t.Fatalf("the IPv6 connection was looked up at %d, %v, want 443", port, ok)
	}

	// The same port to an IPv4 destination is another flow, of the loop of the IPv4 traffic.
	expectPassed(t, session, tcpPacket(testLocal, testRemote, 50000, 80, tcpSYN), true)
	expectReflected(t, &divertSession{rules: newRuleSet(testRules(1080, 1081, 0))},
		tcpPacket(testLocal, testRemote, 50000, 80, tcpSYN),
		tcpPacket(testRemote, testLocal, 50000, 1080, tcpSYN))
	if port, _, ok := redirected.lookup(syscall.IPPROTO_TCP, testRemote6[:], 50000); !ok || port != 443 {
		t.Fatalf("the IPv4 connection took the place of the IPv6 one: %d, %v", port, ok)
	}

	expectReflected(t, session,
		udp6Packet(testLocal6, testRemote6, 50002, 443),
		udp6Packet(testRemote6, testLocal6, 50002, 1081))
	expectReflected(t, session,
		udp6Packet(testLocal6, testRemote6, 1081, 50002),
		udp6Packet(testRemote6, testLocal6, 443, 50002))

	// A datagram another machine sends first is answered directly.
	expectPassed(t, session, udp6Packet(testRemote6, testLocal6, 61000, 51820), false)
	expectPassed(t, session, udp6Packet(testLocal6, testRemote6, 51820, 61000), true)

	// The loop of the IPv4 traffic does not look at the IPv6 traffic.
	expectPassed(t, &divertSession{rules: newRuleSet(testRules(1080, 0, 0))}, tcp6Packet(testLocal6, testRemote6, 50003, 443, tcpSYN), true)

	// The options for the hops and the destination are kept, the ports behind them are rewritten.
	options := extensionHeader(extensionHeader(nil, ipv6HopByHop, 0), ipv6DestinationOptions, 1)
	expectReflected(t, session,
		withExtensions(tcp6Packet(testLocal6, testRemote6, 50004, 443, tcpSYN), options),
		withExtensions(tcp6Packet(testRemote6, testLocal6, 50004, 1080, tcpSYN), options))
	expectReflected(t, session,
		withExtensions(udp6Packet(testLocal6, testRemote6, 50006, 443), options),
		withExtensions(udp6Packet(testRemote6, testLocal6, 50006, 1081), options))

	// A routing header changes the destination the checksum covers, the packet is left alone.
	expectPassed(t, session, withExtensions(tcp6Packet(testLocal6, testRemote6, 50007, 443, tcpSYN), extensionHeader(nil, 43, 0)), true)
	expectPassed(t, session, tcp6Packet(testLocal6, testRemote6, 50005, 443, tcpSYN)[:44], true)
}

// TestForgetFamily checks that the flows of one family are forgotten while those of the other stay.
func TestForgetFamily(t *testing.T) {
	defer redirected.reset()
	now := time.Now()
	redirected.open(syscall.IPPROTO_TCP, testRemote[:], nil, 50000, 443, 0, now)
	redirected.open(syscall.IPPROTO_TCP, testRemote6[:], nil, 50000, 443, 0, now)

	redirected.forget(true)
	if _, _, ok := redirected.lookup(syscall.IPPROTO_TCP, testRemote6[:], 50000); ok {
		t.Error("the IPv6 flow was not forgotten")
	}
	if _, _, ok := redirected.lookup(syscall.IPPROTO_TCP, testRemote[:], 50000); !ok {
		t.Error("the IPv4 flow was forgotten with the IPv6 ones")
	}
	redirected.forget(false)
	if _, _, ok := redirected.lookup(syscall.IPPROTO_TCP, testRemote[:], 50000); ok {
		t.Error("the IPv4 flow was not forgotten")
	}
}

// TestRewriteBypassIPv6 checks the IPv6 destinations the loop has to leave alone itself.
func TestRewriteBypassIPv6(t *testing.T) {
	defer redirected.reset()
	session := &divertSession{rules: newRuleSet(bypassed([]string{"2606:2800::/32"}, testRules(1080, 0, 0))), ipv6: true}
	expectPassed(t, session, tcp6Packet(testLocal6, testRemote6, 50000, 443, tcpSYN), true)
	other := testRemote6
	other[3] = 1
	expectReflected(t, session,
		tcp6Packet(testLocal6, other, 50000, 443, tcpSYN),
		tcp6Packet(other, testLocal6, 50000, 1080, tcpSYN))
}

// tcp6Packet builds the headers of an IPv6 TCP packet, the fields the rewriting does not look at are left at zero.
func tcp6Packet(src, dst [16]byte, srcPort, dstPort uint16, flags uint8) []byte {
	packet := make([]byte, 60)
	packet[0] = 6 << 4
	packet[6] = syscall.IPPROTO_TCP
	copy(packet[8:24], src[:])
	copy(packet[24:40], dst[:])
	binary.BigEndian.PutUint16(packet[40:42], srcPort)
	binary.BigEndian.PutUint16(packet[42:44], dstPort)
	packet[53] = flags
	return packet
}

// withExtensions puts the IPv6 extension headers of extensionHeader between the IPv6 header of packet and its TCP or UDP header.
func withExtensions(packet, extensions []byte) []byte {
	proto := packet[6]
	b := append(append(bytes.Clone(packet[:ipv6HeaderLen]), extensions...), packet[ipv6HeaderLen:]...)
	return chain(b[:ipv6HeaderLen+len(extensions)], proto)[:len(b)]
}

func udp6Packet(src, dst [16]byte, srcPort, dstPort uint16) []byte {
	packet := make([]byte, 48)
	packet[0] = 6 << 4
	packet[6] = syscall.IPPROTO_UDP
	copy(packet[8:24], src[:])
	copy(packet[24:40], dst[:])
	binary.BigEndian.PutUint16(packet[40:42], srcPort)
	binary.BigEndian.PutUint16(packet[42:44], dstPort)
	return packet
}

// TestHandlePacketChecksums checks that a reflected packet leaves with a checksum the stack accepts: adjusted for the new ports where the captured one was valid, left to the driver where the network adapter was to compute it. The IPv4 header of the packet has no checksum though the address tells it is valid, as for a datagram the stack still has to split up, it gets one.
func TestHandlePacketChecksums(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	for _, test := range []struct {
		name  string
		proto uint8
		ipv6  bool
		valid bool
	}{
		{"TCP", syscall.IPPROTO_TCP, false, true},
		{"TCP left to the adapter", syscall.IPPROTO_TCP, false, false},
		{"UDP", syscall.IPPROTO_UDP, false, true},
		{"UDP left to the adapter", syscall.IPPROTO_UDP, false, false},
		{"TCP over IPv6", syscall.IPPROTO_TCP, true, true},
		{"UDP over IPv6", syscall.IPPROTO_UDP, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			defer redirected.reset()
			session := &divertSession{rules: newRuleSet(testRules(1080, 1053, 0)), ipv6: test.ipv6}
			packet := randomPacket(r, test.proto, test.ipv6)
			_, _, _, header, _ := transport(packet, test.ipv6)
			binary.BigEndian.PutUint16(header[0:2], 50000)
			binary.BigEndian.PutUint16(header[2:4], 443)
			if test.proto == syscall.IPPROTO_TCP {
				header[13] = tcpSYN
			}
			if test.ipv6 {
				packet[8], packet[24] = 0x20, 0x26
			} else {
				copy(packet[12:16], testLocal[:])
				copy(packet[16:20], testRemote[:])
			}
			sum := fullChecksum(packet, test.ipv6)
			if !test.valid {
				// What the adapter is to compute is not there yet.
				sum ^= 0x5a5a
			}
			binary.BigEndian.PutUint16(header[checksumOffset(test.proto):], sum)

			addr := new(windivert.Address)
			addr.SetOutbound(true)
			addr.SetIPChecksum(test.valid)
			addr.SetTCPChecksum(test.valid && test.proto == syscall.IPPROTO_TCP)
			addr.SetUDPChecksum(test.valid && test.proto == syscall.IPPROTO_UDP)
			if !session.handlePacket(packet, addr, time.Now()) {
				t.Fatal("the packet of a client was not sent on")
			}
			if addr.Outbound() {
				t.Fatal("the packet of a client was not reflected")
			}
			if !test.valid {
				if addr.IPChecksum() || addr.TCPChecksum() || addr.UDPChecksum() {
					t.Fatal("the address tells that the checksums are valid, the driver would not compute them")
				}
				return
			}
			got := binary.BigEndian.Uint16(header[checksumOffset(test.proto):])
			want := fullChecksum(packet, test.ipv6)
			if got != want && !(got == 0xffff && want == 0) && !(got == 0 && want == 0xffff) {
				t.Fatalf("the checksum is %#04x, want %#04x", got, want)
			}
			if !test.ipv6 && (!ipv4HeaderValid(packet) || !addr.IPChecksum()) {
				t.Fatalf("the IPv4 header has no valid checksum: %#04x, the address tells %v", binary.BigEndian.Uint16(packet[10:12]), addr.IPChecksum())
			}
		})
	}
}

// TestRewriteDraining checks a loop that drains, see Redirector.Redirect: it reflects the packets of the flows that were redirected and that the latest rules do not redirect, to the relay they were redirected to, and lets the rest through to the loop of the latest rules below it.
func TestRewriteDraining(t *testing.T) {
	defer redirected.reset()
	var latest atomic.Pointer[ruleSet]
	old := &divertSession{rules: newRuleSet(testRules(1080, 1081, 0)), latest: &latest}
	expectReflected(t, old,
		tcpPacket(testLocal, testRemote, 50000, 443, tcpSYN),
		tcpPacket(testRemote, testLocal, 50000, 1080, tcpSYN))
	expectReflected(t, old,
		udpPacket(testLocal, testRemote, 50002, 443),
		udpPacket(testRemote, testLocal, 50002, 1081))

	// The new rules only redirect the connections to 192.0.2.0/24, to a relay of their own.
	other := [4]byte{192, 0, 2, 1}
	set := newRuleSet(spec.Rules{{Network: spec.TCP, Destinations: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, To: 2080}})
	latest.Store(&set)
	old.draining.Store(true)
	replacement := &divertSession{rules: set, latest: &latest}

	// The flows that were redirected go on to their relays.
	expectReflected(t, old,
		tcpPacket(testLocal, testRemote, 50000, 443, tcpACK),
		tcpPacket(testRemote, testLocal, 50000, 1080, tcpACK))
	expectReflected(t, old,
		tcpPacket(testLocal, testRemote, 1080, 50000, tcpACK),
		tcpPacket(testRemote, testLocal, 443, 50000, tcpACK))
	expectReflected(t, old,
		udpPacket(testLocal, testRemote, 50002, 443),
		udpPacket(testRemote, testLocal, 50002, 1081))
	expectReflected(t, old,
		udpPacket(testLocal, testRemote, 1081, 50002),
		udpPacket(testRemote, testLocal, 443, 50002))

	// A new flow to the destination is not redirected any more, by either loop.
	for _, loop := range []*divertSession{old, replacement} {
		expectPassed(t, loop, tcpPacket(testLocal, testRemote, 50001, 443, tcpSYN), true)
		expectPassed(t, loop, udpPacket(testLocal, testRemote, 50003, 443), true)
	}

	// What the new rules redirect, the loop that drains leaves to the new one.
	expectPassed(t, old, tcpPacket(testLocal, other, 50004, 443, tcpSYN), true)
	expectReflected(t, replacement,
		tcpPacket(testLocal, other, 50004, 443, tcpSYN),
		tcpPacket(other, testLocal, 50004, 2080, tcpSYN))
	expectPassed(t, old, tcpPacket(testLocal, other, 50004, 443, tcpACK), true)
}

// TestRewriteReject checks that the packet that opens a connection the rules reject is turned into the reset of its destination, reflected back to the client, that the rest of such a connection is let through, and that a datagram the rules reject is thrown away.
func TestRewriteReject(t *testing.T) {
	defer redirected.reset()
	session := &divertSession{rules: newRuleSet(spec.Rules{
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 81, Last: 81}}, Reject: true},
		{Network: spec.UDP, Ports: []spec.PortRange{{First: 443, Last: 443}}, Reject: true},
		{Network: spec.TCP, To: 1080},
	})}

	syn := tcpPacket(testLocal, testRemote, 50000, 81, tcpSYN)
	binary.BigEndian.PutUint32(syn[24:28], 0x01020304)
	binary.BigEndian.PutUint16(syn[34:36], 64240)
	got, outbound := captured(session, syn, true)
	if got != actionRefuse || outbound {
		t.Fatalf("rewrite of a SYN the rules reject = %v, outbound %v; want %v, inbound", got, outbound, actionRefuse)
	}
	want := tcpPacket(testRemote, testLocal, 81, 50000, tcpRST|tcpACK)
	binary.BigEndian.PutUint32(want[28:32], 0x01020305)
	if !bytes.Equal(syn, want) {
		t.Fatalf("the reset is\n%v\nwant\n%v", syn, want)
	}

	expectPassed(t, session, tcpPacket(testLocal, testRemote, 50000, 81, tcpACK), true)
	if got, _ := captured(session, udpPacket(testLocal, testRemote, 50000, 443), true); got != actionDrop {
		t.Fatalf("rewrite of a datagram the rules reject = %v, want %v", got, actionDrop)
	}
	// What no rule rejects is still redirected.
	expectReflected(t, session,
		tcpPacket(testLocal, testRemote, 50001, 443, tcpSYN),
		tcpPacket(testRemote, testLocal, 50001, 1080, tcpSYN))
}
