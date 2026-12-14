package divert

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"syscall"
	"testing"
)

// fullChecksum is the checksum of a TCP or UDP header and its payload, the IP header of packet gives the pseudo header, computed from scratch as the stack checks it.
func fullChecksum(packet []byte, ipv6 bool) uint16 {
	proto, src, dst, header, ok := transport(packet, ipv6)
	if !ok {
		panic("not a TCP or UDP packet")
	}
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(src)
	add(dst)
	sum += uint32(proto) + uint32(len(header))
	at := checksumOffset(proto)
	saved := binary.BigEndian.Uint16(header[at:])
	binary.BigEndian.PutUint16(header[at:], 0)
	add(header)
	binary.BigEndian.PutUint16(header[at:], saved)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// randomPacket builds a TCP or UDP packet of the family with random addresses, ports and payload, of a valid checksum. An IPv6 packet comes with up to two extension headers.
func randomPacket(r *rand.Rand, proto uint8, ipv6 bool) []byte {
	headerLen := 8
	if proto == syscall.IPPROTO_TCP {
		headerLen = 20
	}
	payload := r.IntN(64)
	var packet []byte
	if ipv6 {
		var extensions []byte
		for range r.IntN(3) {
			extensions = extensionHeader(extensions, []uint8{ipv6HopByHop, ipv6DestinationOptions}[r.IntN(2)], r.IntN(3))
		}
		packet = make([]byte, ipv6HeaderLen, ipv6HeaderLen+len(extensions)+headerLen+payload)
		packet[0] = 6 << 4
		for i := 8; i < 40; i++ {
			packet[i] = byte(r.Uint32())
		}
		packet = chain(append(packet, extensions...), proto)
		packet = packet[:cap(packet)]
		binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)-ipv6HeaderLen))
	} else {
		packet = make([]byte, 20+headerLen+payload)
		packet[0] = 4<<4 | 5
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		packet[9] = proto
		for i := 12; i < 20; i++ {
			packet[i] = byte(r.Uint32())
		}
	}
	_, _, _, header, _ := transport(packet, ipv6)
	for i := range header {
		header[i] = byte(r.Uint32())
	}
	if proto == syscall.IPPROTO_TCP {
		header[12] = 5 << 4
	} else {
		binary.BigEndian.PutUint16(header[4:6], uint16(len(header)))
	}
	binary.BigEndian.PutUint16(header[checksumOffset(proto):], fullChecksum(packet, ipv6))
	return packet
}

// extensionHeader appends an IPv6 extension header of the type to the ones of b, of 8 bytes and n times 8 more. The next header of each is filled in by chain.
func extensionHeader(b []byte, typ uint8, n int) []byte {
	header := make([]byte, (n+1)*8)
	header[0] = typ
	header[1] = uint8(n)
	return append(b, header...)
}

// chain links the IPv6 header of packet and the extension headers behind it, every header carries the type of the next one, the last one proto. The type of each extension header is where extensionHeader left it, in its next header field.
func chain(packet []byte, proto uint8) []byte {
	next := 6
	for at := ipv6HeaderLen; at < len(packet); at += (int(packet[at+1]) + 1) * 8 {
		packet[next], packet[at] = packet[at], 0
		next = at
	}
	packet[next] = proto
	return packet
}

// TestTransportIPv6 checks the IPv6 extension headers transport walks past, and the packets it leaves to another protocol.
func TestTransportIPv6(t *testing.T) {
	packet := func(proto uint8, extensions []byte, tail int) []byte {
		b := make([]byte, ipv6HeaderLen)
		b[0] = 6 << 4
		b = chain(append(b, extensions...), proto)
		b = append(b, make([]byte, tail)...)
		binary.BigEndian.PutUint16(b[4:6], uint16(len(b)-ipv6HeaderLen))
		return b
	}
	options := extensionHeader(extensionHeader(nil, ipv6HopByHop, 0), ipv6DestinationOptions, 2)
	for _, test := range []struct {
		name   string
		packet []byte
		at     int
	}{
		{"no extension header", packet(syscall.IPPROTO_TCP, nil, 20), ipv6HeaderLen},
		{"options", packet(syscall.IPPROTO_UDP, options, 8), ipv6HeaderLen + len(options)},
		{"options of a short UDP header", packet(syscall.IPPROTO_UDP, options, 7), 0},
		{"truncated options", packet(syscall.IPPROTO_TCP, options, 20)[:ipv6HeaderLen+12], 0},
		{"a routing header", packet(syscall.IPPROTO_TCP, extensionHeader(nil, 43, 2), 20), 0},
		{"a fragment", packet(syscall.IPPROTO_TCP, extensionHeader(nil, 44, 0), 20), 0},
		{"options and a fragment", packet(syscall.IPPROTO_UDP, extensionHeader(options, 44, 0), 8), 0},
		{"no next header", packet(59, options, 20), 0},
		{"too many options", packet(syscall.IPPROTO_TCP, bytes.Repeat(extensionHeader(nil, ipv6DestinationOptions, 0), maxExtensionHeaders+1), 20), 0},
		{"as many options as walked", packet(syscall.IPPROTO_TCP, bytes.Repeat(extensionHeader(nil, ipv6DestinationOptions, 0), maxExtensionHeaders), 20), ipv6HeaderLen + maxExtensionHeaders*8},
	} {
		t.Run(test.name, func(t *testing.T) {
			proto, src, dst, header, ok := transport(test.packet, true)
			if test.at == 0 {
				if ok {
					t.Fatalf("transport found a header of protocol %d at %d, want none", proto, len(test.packet)-len(header))
				}
				return
			}
			if !ok {
				t.Fatal("transport found no header")
			}
			if got := len(test.packet) - len(header); got != test.at {
				t.Errorf("the header is at %d, want %d", got, test.at)
			}
			if &src[0] != &test.packet[8] || &dst[0] != &test.packet[24] || len(src) != 16 || len(dst) != 16 {
				t.Error("the addresses are not those of the IPv6 header")
			}
		})
	}
}

// TestAdjustPorts checks that the checksum adjusted for a reflection, the addresses swapped and the ports rewritten, is the one computed from scratch.
func TestAdjustPorts(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for _, proto := range []uint8{syscall.IPPROTO_TCP, syscall.IPPROTO_UDP} {
		for _, ipv6 := range []bool{false, true} {
			for range 2000 {
				packet := randomPacket(r, proto, ipv6)
				_, src, dst, header, _ := transport(packet, ipv6)
				var old [4]byte
				copy(old[:], header[:4])
				swapAddrs(src, dst)
				binary.BigEndian.PutUint16(header[0:2], uint16(r.Uint32()))
				binary.BigEndian.PutUint16(header[2:4], uint16(r.Uint32()))
				adjustPorts(proto, header, old)

				got := binary.BigEndian.Uint16(header[checksumOffset(proto):])
				want := fullChecksum(packet, ipv6)
				if proto == syscall.IPPROTO_UDP && want == 0 {
					want = 0xffff
				}
				// 0 and 0xffff are the same sum, in one's complement.
				if got != want && !(proto == syscall.IPPROTO_TCP && got^want == 0xffff && (got == 0 || want == 0)) {
					t.Fatalf("proto %d, IPv6 %v: the adjusted checksum is %#04x, want %#04x\n% x", proto, ipv6, got, want, packet)
				}
			}
		}
	}
}

// swapAddrs swaps the addresses of a packet, as the reflection does.
func swapAddrs(src, dst []byte) {
	var tmp [16]byte
	n := copy(tmp[:], dst)
	copy(dst, src)
	copy(src, tmp[:n])
}

// TestAdjustPortsWithoutUDPChecksum checks that an IPv4 datagram without a checksum is left without one.
func TestAdjustPortsWithoutUDPChecksum(t *testing.T) {
	header := make([]byte, 8)
	binary.BigEndian.PutUint16(header[0:2], 1234)
	binary.BigEndian.PutUint16(header[2:4], 53)
	var old [4]byte
	copy(old[:], header[:4])
	binary.BigEndian.PutUint16(header[0:2], 4321)
	adjustPorts(syscall.IPPROTO_UDP, header, old)
	if got := binary.BigEndian.Uint16(header[6:8]); got != 0 {
		t.Fatalf("the checksum is %#04x, want it left at 0", got)
	}
}

// ipv4HeaderValid reports whether the checksum of the IPv4 header of packet is right: the header sums to all ones.
func ipv4HeaderValid(packet []byte) bool {
	var sum uint32
	for i := 0; i < int(packet[0]&0x0f)*4; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(packet[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return sum == 0xffff
}

// TestSetIPv4Checksum checks the checksum of IPv4 headers with and without options, over one left at zero or another value.
func TestSetIPv4Checksum(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for _, words := range []int{5, 6, 15} {
		for range 500 {
			packet := make([]byte, words*4+8)
			for i := range packet {
				packet[i] = byte(r.Uint32())
			}
			packet[0] = 4<<4 | byte(words)
			if r.IntN(2) == 0 {
				packet[10], packet[11] = 0, 0
			}
			setIPv4Checksum(packet)
			if !ipv4HeaderValid(packet) {
				t.Fatalf("the checksum of the header of %d words is not right:\n% x", words, packet)
			}
		}
	}
}

func TestPacketLen(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	v4 := randomPacket(r, syscall.IPPROTO_TCP, false)
	v6 := randomPacket(r, syscall.IPPROTO_UDP, true)
	batch := append(append([]byte(nil), v4...), v6...)
	if got := packetLen(batch); got != len(v4) {
		t.Fatalf("packetLen of an IPv4 packet followed by another = %d, want %d", got, len(v4))
	}
	if got := packetLen(batch[len(v4):]); got != len(v6) {
		t.Fatalf("packetLen of an IPv6 packet = %d, want %d", got, len(v6))
	}
	for name, b := range map[string][]byte{
		"empty":          nil,
		"cut short":      v4[:len(v4)-1],
		"short header":   v6[:20],
		"another family": append([]byte{5 << 4}, v4[1:]...),
	} {
		if got := packetLen(b); got != 0 {
			t.Errorf("packetLen(%s) = %d, want 0", name, got)
		}
	}
}

// TestUnreachable checks the ICMP and ICMPv6 port unreachable messages that answer a datagram: from its destination to its source, quoting it as far as the message may, with valid checksums.
func TestUnreachable(t *testing.T) {
	datagram := make([]byte, 28+100)
	datagram[0] = 4<<4 | 5
	binary.BigEndian.PutUint16(datagram[2:4], uint16(len(datagram)))
	datagram[9] = syscall.IPPROTO_UDP
	copy(datagram[12:16], []byte{192, 168, 1, 2})
	copy(datagram[16:20], []byte{93, 184, 216, 34})
	binary.BigEndian.PutUint16(datagram[20:22], 50000)
	binary.BigEndian.PutUint16(datagram[22:24], 443)
	_, _, _, header, _ := transport(datagram, false)
	msg := unreachable(datagram, header, false)
	if len(msg) != 20+8+28 || packetLen(msg) != len(msg) || msg[9] != protoICMP {
		t.Fatalf("the ICMP message is %v", msg)
	}
	if !bytes.Equal(msg[12:16], datagram[16:20]) || !bytes.Equal(msg[16:20], datagram[12:16]) {
		t.Fatal("the ICMP message does not go from the destination of the datagram to its source")
	}
	if !ipv4HeaderValid(msg) {
		t.Fatal("the IPv4 header of the ICMP message has no valid checksum")
	}
	if msg[20] != 3 || msg[21] != 3 || !bytes.Equal(msg[28:], datagram[:28]) || onesSum(0, msg[20:]) != 0xffff {
		t.Fatalf("the ICMP port unreachable message is %v", msg[20:])
	}

	datagram6 := make([]byte, 2000)
	datagram6[0] = 6 << 4
	binary.BigEndian.PutUint16(datagram6[4:6], uint16(len(datagram6)-ipv6HeaderLen))
	datagram6[6] = syscall.IPPROTO_UDP
	datagram6[8], datagram6[23] = 0x20, 2
	datagram6[24], datagram6[39] = 0x26, 0x34
	_, _, _, header, _ = transport(datagram6, true)
	msg = unreachable(datagram6, header, true)
	if len(msg) != ipv6MinMTU || packetLen(msg) != len(msg) || msg[6] != protoICMPv6 {
		t.Fatalf("the ICMPv6 message is %d bytes, %v", len(msg), msg[:ipv6HeaderLen])
	}
	if !bytes.Equal(msg[8:24], datagram6[24:40]) || !bytes.Equal(msg[24:40], datagram6[8:24]) {
		t.Fatal("the ICMPv6 message does not go from the destination of the datagram to its source")
	}
	icmp := msg[ipv6HeaderLen:]
	var pseudo [8]byte
	binary.BigEndian.PutUint32(pseudo[0:4], uint32(len(icmp)))
	pseudo[7] = protoICMPv6
	if icmp[0] != 1 || icmp[1] != 4 || !bytes.Equal(icmp[8:], datagram6[:len(icmp)-8]) || onesSum(onesSum(onesSum(0, msg[8:40]), pseudo[:]), icmp) != 0xffff {
		t.Fatalf("the ICMPv6 port unreachable message is %v", icmp[:16])
	}
}
