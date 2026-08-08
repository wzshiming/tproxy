package divert

import (
	"bytes"
	"encoding/binary"
	"syscall"
	"testing"

	"github.com/wzshiming/tproxy/internal/windivert"
)

func TestRewrite(t *testing.T) {
	defer redirected.reset()

	session := &divertSession{snetPort: 1080}
	client, server := [4]byte{192, 168, 1, 2}, [4]byte{93, 184, 216, 34}

	packet := tcpPacket(client, server, 40000, 443)
	addr := new(windivert.Address)
	addr.SetOutbound(true)
	if got := session.rewrite(packet, addr); got != actionReflect {
		t.Fatalf("rewrite of a client packet = %v, want %v", got, actionReflect)
	}
	if want := tcpPacket(server, client, 40000, 1080); string(packet) != string(want) {
		t.Fatalf("the client packet was not reflected to the proxy:\n%v\n%v", packet, want)
	}
	if addr.Outbound() {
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
	addr := new(windivert.Address)
	addr.SetOutbound(true)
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

// TestRewriteUDPRelay checks that the DNS relay keeps port 53 while everything
// else goes to the UDP relay.
func TestRewriteUDPRelay(t *testing.T) {
	defer redirected.reset()

	session := &divertSession{snetPort: 1080, udpPort: 1081, dnsPort: 1053}
	client, server := [4]byte{192, 168, 1, 2}, [4]byte{93, 184, 216, 34}
	addr := new(windivert.Address)
	addr.SetOutbound(true)

	packet := udpPacket(client, server, 40000, 443)
	if got := session.rewrite(packet, addr); got != actionReflect {
		t.Fatalf("rewrite of a client datagram = %v, want %v", got, actionReflect)
	}
	if want := udpPacket(server, client, 40000, 1081); !bytes.Equal(packet, want) {
		t.Fatalf("the datagram was not reflected to the UDP relay:\n%v\n%v", packet, want)
	}

	answer := udpPacket(client, server, 1081, 40000)
	if got := session.rewrite(answer, addr); got != actionReflect {
		t.Fatalf("rewrite of an answer of the UDP relay = %v, want %v", got, actionReflect)
	}
	if want := udpPacket(server, client, 443, 40000); !bytes.Equal(answer, want) {
		t.Fatalf("the answer was not reflected to the client:\n%v\n%v", answer, want)
	}

	// The DNS relay still takes port 53 over the UDP relay.
	query := udpPacket(client, server, 40001, 53)
	if got := session.rewrite(query, addr); got != actionReflect {
		t.Fatalf("rewrite of a DNS query = %v, want %v", got, actionReflect)
	}
	if want := udpPacket(server, client, 40001, 1053); !bytes.Equal(query, want) {
		t.Fatalf("the DNS query was not reflected to the DNS relay:\n%v\n%v", query, want)
	}

	// Without a DNS relay port 53 belongs to the UDP relay.
	noDNS := &divertSession{snetPort: 1080, udpPort: 1081}
	plain := udpPacket(client, server, 40002, 53)
	if got := noDNS.rewrite(plain, addr); got != actionReflect {
		t.Fatalf("rewrite of a DNS query without a DNS relay = %v, want %v", got, actionReflect)
	}
	if want := udpPacket(server, client, 40002, 1081); !bytes.Equal(plain, want) {
		t.Fatalf("the DNS query was not reflected to the UDP relay:\n%v\n%v", plain, want)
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
			addr := new(windivert.Address)
			addr.SetOutbound(true)
			if got := session.rewrite(test.packet, addr); got != actionPass {
				t.Fatalf("rewrite = %v, want %v", got, actionPass)
			}
			if !bytes.Equal(test.packet, want) {
				t.Fatal("rewrite changed a packet it should pass")
			}
			if !addr.Outbound() {
				t.Fatal("rewrite changed the direction of a packet it should pass")
			}
		})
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
