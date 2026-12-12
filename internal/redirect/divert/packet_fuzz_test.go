package divert

import (
	"encoding/binary"
	"math/rand/v2"
	"syscall"
	"testing"
)

// fuzzSeeds adds packets of every kind transport takes to the corpus of f, and some it does not.
func fuzzSeeds(f *testing.F) {
	r := rand.New(rand.NewPCG(1, 2))
	for _, ipv6 := range []bool{false, true} {
		for _, proto := range []uint8{syscall.IPPROTO_TCP, syscall.IPPROTO_UDP} {
			f.Add(randomPacket(r, proto, ipv6), ipv6)
		}
		f.Add([]byte{}, ipv6)
	}
	f.Add([]byte{4<<4 | 15, 0, 0, 20}, false)
	f.Add(append([]byte{6 << 4, 0, 0, 0, 0, 8, ipv6HopByHop}, make([]byte, 33+8)...), true)
}

// FuzzTransport checks that transport takes any packet the driver could hand over without a panic, and that what it finds lies within the packet.
func FuzzTransport(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, packet []byte, ipv6 bool) {
		proto, src, dst, header, ok := transport(packet, ipv6)
		if !ok {
			return
		}
		if proto != syscall.IPPROTO_TCP && proto != syscall.IPPROTO_UDP {
			t.Fatalf("transport took a packet of protocol %d", proto)
		}
		size := 4
		if ipv6 {
			size = 16
		}
		if len(src) != size || len(dst) != size {
			t.Fatalf("transport found addresses of %d and %d bytes, want %d", len(src), len(dst), size)
		}
		if len(header) < 8 || len(header) > len(packet) {
			t.Fatalf("transport found a header of %d bytes in a packet of %d", len(header), len(packet))
		}
	})
}

// FuzzPacketLen checks that packetLen never tells a length the batch does not hold.
func FuzzPacketLen(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte, _ bool) {
		if n := packetLen(b); n < 0 || n > len(b) {
			t.Fatalf("packetLen = %d for %d bytes", n, len(b))
		}
	})
}

// FuzzAdjustPorts checks that the checksum adjusted for new ports is the one computed from scratch, whatever the rest of the packet.
func FuzzAdjustPorts(f *testing.F) {
	r := rand.New(rand.NewPCG(3, 4))
	for _, ipv6 := range []bool{false, true} {
		for _, proto := range []uint8{syscall.IPPROTO_TCP, syscall.IPPROTO_UDP} {
			f.Add(randomPacket(r, proto, ipv6), ipv6, uint16(1080), uint16(40000))
		}
	}
	f.Fuzz(func(t *testing.T, packet []byte, ipv6 bool, srcPort, dstPort uint16) {
		proto, _, _, header, ok := transport(packet, ipv6)
		if !ok || len(header) < checksumOffset(proto)+2 {
			return
		}
		at := checksumOffset(proto)
		// The packet starts out with a valid checksum, a UDP one of 0 is written 0xffff.
		binary.BigEndian.PutUint16(header[at:], normalSum(fullChecksum(packet, ipv6)))

		var old [4]byte
		copy(old[:], header[:4])
		binary.BigEndian.PutUint16(header[0:2], srcPort)
		binary.BigEndian.PutUint16(header[2:4], dstPort)
		adjustPorts(proto, header, old)

		got, want := binary.BigEndian.Uint16(header[at:]), fullChecksum(packet, ipv6)
		if normalSum(got) != normalSum(want) {
			t.Fatalf("the adjusted checksum is %#04x, want %#04x", got, want)
		}
	})
}

// normalSum returns a checksum with 0 written 0xffff, the two are the same number in the one's complement of the Internet checksum, and a UDP checksum of 0 means none.
func normalSum(sum uint16) uint16 {
	if sum == 0 {
		return 0xffff
	}
	return sum
}

// FuzzSetIPv4Checksum checks that the checksum setIPv4Checksum computes makes the header add up, and that it takes any packet without a panic.
func FuzzSetIPv4Checksum(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, packet []byte, _ bool) {
		if len(packet) == 0 {
			return
		}
		setIPv4Checksum(packet)
		headerLen := int(packet[0]&0x0f) * 4
		if headerLen < 20 || len(packet) < headerLen {
			return
		}
		var sum uint32
		for i := 0; i < headerLen; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(packet[i:]))
		}
		for sum>>16 != 0 {
			sum = sum&0xffff + sum>>16
		}
		if sum != 0xffff {
			t.Fatalf("the header with its checksum adds up to %#04x, want 0xffff", sum)
		}
	})
}
