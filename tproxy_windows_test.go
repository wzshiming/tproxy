package tproxy

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// TestDivertAddressSize guards the layout of WINDIVERT_ADDRESS, the driver
// fills it in and reads it back.
func TestDivertAddressSize(t *testing.T) {
	if got := unsafe.Sizeof(divertAddress{}); got != 80 {
		t.Fatalf("divertAddress is %d bytes, want 80", got)
	}
}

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
			cidrs: append(bypassAllExcept(t, testDestination), whitelistCIDR...),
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
			got, err := bypassExpr(test.cidrs)
			if err != nil {
				t.Fatalf("bypassExpr: %v", err)
			}
			if got != test.want {
				t.Fatalf("bypassExpr = %q, want %q", got, test.want)
			}
		})
	}

	if _, err := bypassExpr([]string{"not a cidr"}); err == nil {
		t.Fatal("bypassExpr should have failed")
	}
}

func TestFilter(t *testing.T) {
	w := &winDivert{bypassCidrs: whitelistCIDR}

	tcpOnly, err := w.filter(1080, 0, "")
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if strings.Contains(tcpOnly, "udp") {
		t.Fatalf("the filter should not mention udp without a dns relay:\n%s", tcpOnly)
	}

	withDNS, err := w.filter(1080, 1053, "8.8.8.8")
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	for _, want := range []string{"tcp.SrcPort == 1080", "udp.SrcPort == 1053", "udp.DstPort == 53"} {
		if !strings.Contains(withDNS, want) {
			t.Fatalf("the filter is missing %s:\n%s", want, withDNS)
		}
	}
	// The upstream DNS server is left alone for TCP as well, not only for the
	// queries of the relay.
	if got := strings.Count(withDNS, "ip.DstAddr != 8.8.8.8"); got != 2 {
		t.Fatalf("the filter excludes the dns host %d times, want 2:\n%s", got, withDNS)
	}
}

func TestRewrite(t *testing.T) {
	defer redirected.reset()

	session := &divertSession{snetPort: 1080}
	client, server := [4]byte{192, 168, 1, 2}, [4]byte{93, 184, 216, 34}

	packet := tcpPacket(client, server, 40000, 443)
	addr := new(divertAddress)
	addr.setOutbound(true)
	if got := session.rewrite(packet, addr); got != actionReflect {
		t.Fatalf("rewrite of a client packet = %v, want %v", got, actionReflect)
	}
	if want := tcpPacket(server, client, 40000, 1080); string(packet) != string(want) {
		t.Fatalf("the client packet was not reflected to the proxy:\n%v\n%v", packet, want)
	}
	if addr.Flags&divertFlagOutbound != 0 {
		t.Fatal("the reflected packet should be inbound")
	}

	answer := tcpPacket(client, server, 1080, 40000)
	if got := session.rewrite(answer, addr); got != actionReflect {
		t.Fatalf("rewrite of an answer of the proxy = %v, want %v", got, actionReflect)
	}
	if want := tcpPacket(server, client, 443, 40000); string(answer) != string(want) {
		t.Fatalf("the answer of the proxy was not reflected to the client:\n%v\n%v", answer, want)
	}

	unknown := tcpPacket(client, server, 1080, 40001)
	if got := session.rewrite(unknown, addr); got != actionDrop {
		t.Fatalf("rewrite of an answer to a connection that was not redirected = %v, want %v", got, actionDrop)
	}
}

func TestRewriteUDP(t *testing.T) {
	defer redirected.reset()

	session := &divertSession{dnsPort: 1053}
	client, server := [4]byte{192, 168, 1, 2}, [4]byte{8, 8, 8, 8}
	query := udpPacket(client, server, 53000, 53)
	addr := new(divertAddress)
	addr.setOutbound(true)
	if got := session.rewrite(query, addr); got != actionReflect {
		t.Fatalf("rewrite of a DNS query = %v, want %v", got, actionReflect)
	}
	if want := udpPacket(server, client, 53000, 1053); !bytes.Equal(query, want) {
		t.Fatalf("the DNS query was not reflected to the relay:\n%v\n%v", query, want)
	}

	answer := udpPacket(client, server, 1053, 53000)
	if got := session.rewrite(answer, addr); got != actionReflect {
		t.Fatalf("rewrite of a DNS answer = %v, want %v", got, actionReflect)
	}
	if want := udpPacket(server, client, 53, 53000); !bytes.Equal(answer, want) {
		t.Fatalf("the DNS answer was not reflected to the client:\n%v\n%v", answer, want)
	}

	withoutDNS := &divertSession{snetPort: 1080}
	packet := udpPacket(client, server, 53001, 53)
	want := append([]byte(nil), packet...)
	if got := withoutDNS.rewrite(packet, addr); got != actionPass {
		t.Fatalf("rewrite without a DNS relay = %v, want %v", got, actionPass)
	}
	if !bytes.Equal(packet, want) {
		t.Fatal("a UDP packet was changed without a DNS relay")
	}
}

func TestRewritePassesMalformedAndUnsupportedPackets(t *testing.T) {
	session := &divertSession{snetPort: 1080, dnsPort: 1053}
	tcp := tcpPacket([4]byte{1, 2, 3, 4}, [4]byte{5, 6, 7, 8}, 1234, 80)
	unsupported := append([]byte(nil), tcp...)
	unsupported[9] = 1
	badHeader := append([]byte(nil), tcp...)
	badHeader[0] = 4<<4 | 4
	truncatedOptions := append([]byte(nil), tcp[:24]...)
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
		{name: "unsupported protocol", packet: unsupported},
	} {
		t.Run(test.name, func(t *testing.T) {
			want := append([]byte(nil), test.packet...)
			addr := new(divertAddress)
			addr.setOutbound(true)
			if got := session.rewrite(test.packet, addr); got != actionPass {
				t.Fatalf("rewrite = %v, want %v", got, actionPass)
			}
			if !bytes.Equal(test.packet, want) {
				t.Fatal("rewrite changed a packet it should pass")
			}
			if addr.Flags&divertFlagOutbound == 0 {
				t.Fatal("rewrite changed the direction of a packet it should pass")
			}
		})
	}
}

func TestRedirectTable(t *testing.T) {
	now := time.Now()
	oldAddr := []byte{1, 1, 1, 1}
	newAddr := []byte{8, 8, 8, 8}
	table := &redirectTable{
		entries: map[redirectKey]redirectEntry{
			key(syscall.IPPROTO_TCP, oldAddr, 40000): {
				port: 80,
				seen: now.Add(-redirectTTL - time.Second),
			},
		},
		swept: now.Add(-redirectTTL - time.Second),
	}

	table.add(syscall.IPPROTO_TCP, newAddr, 40001, 443)
	if _, ok := table.lookup(syscall.IPPROTO_TCP, oldAddr, 40000); ok {
		t.Fatal("an expired redirect entry was not removed")
	}
	if port, ok := table.lookup(syscall.IPPROTO_TCP, newAddr, 40001); !ok || port != 443 {
		t.Fatalf("lookup = %d, %v, want 443, true", port, ok)
	}
	if _, ok := table.lookup(syscall.IPPROTO_UDP, newAddr, 40001); ok {
		t.Fatal("a TCP redirect entry was returned for UDP")
	}

	table.reset()
	if _, ok := table.lookup(syscall.IPPROTO_TCP, newAddr, 40001); ok {
		t.Fatal("reset left a redirect entry behind")
	}
}

func TestOriginalDestinationFromRedirectTable(t *testing.T) {
	defer redirected.reset()

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer conn.Close()
	tcpConn := conn.(*net.TCPConn)

	if _, err := originalDestination(tcpConn); err == nil {
		t.Fatal("originalDestination should reject a connection that was not redirected")
	}
	remote := tcpConn.RemoteAddr().(*net.TCPAddr)
	redirected.add(syscall.IPPROTO_TCP, remote.IP.To4(), uint16(remote.Port), 443)
	destination, err := originalDestination(tcpConn)
	if err != nil {
		t.Fatalf("originalDestination: %v", err)
	}
	want := (&net.TCPAddr{IP: remote.IP.To4(), Port: 443}).String()
	if destination.String() != want {
		t.Fatalf("originalDestination = %s, want %s", destination, want)
	}
}

// tcpPacket builds the header of an IPv4 TCP packet, the fields the rewriting
// does not touch are left at zero.
func tcpPacket(src, dst [4]byte, srcPort, dstPort uint16) []byte {
	packet := make([]byte, 40)
	packet[0] = 4<<4 | 5
	packet[9] = syscall.IPPROTO_TCP
	copy(packet[12:16], src[:])
	copy(packet[16:20], dst[:])
	binary.BigEndian.PutUint16(packet[20:22], srcPort)
	binary.BigEndian.PutUint16(packet[22:24], dstPort)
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
