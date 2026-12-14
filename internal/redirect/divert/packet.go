package divert

import (
	"encoding/binary"
	"syscall"
)

// ipv6HeaderLen is the length of the fixed IPv6 header.
const ipv6HeaderLen = 40

// The IPv6 extension headers transport walks past, the options for the hops on the way and for the destination. They leave the addresses of the packet and its pseudo header alone, a routing header does not: the destination of its pseudo header is the last address of the route, and a packet with one is of another protocol to the reflection, as is a fragment, whose datagram is only whole at the destination.
const (
	ipv6HopByHop           = 0
	ipv6DestinationOptions = 60
)

// maxExtensionHeaders bounds the extension headers transport walks past, the stack sends one or two of them at most.
const maxExtensionHeaders = 8

// transport finds the TCP or UDP header of a packet of the family, IPv6 or IPv4, and its addresses, of 4 or 16 bytes. ok is false for a packet of another family or another protocol, or one too short for the 8 bytes of a UDP header, whose ports the TCP one starts with as well. The TCP or UDP header of an IPv6 packet may come behind the options for the hops and the destination, see ipv6HopByHop.
func transport(packet []byte, ipv6 bool) (proto uint8, src, dst, header []byte, ok bool) {
	switch {
	case !ipv6 && len(packet) >= 20 && packet[0]>>4 == 4:
		headerLen := int(packet[0]&0x0f) * 4
		if headerLen < 20 || len(packet) < headerLen+8 {
			return 0, nil, nil, nil, false
		}
		proto, src, dst, header = packet[9], packet[12:16], packet[16:20], packet[headerLen:]
	case ipv6 && len(packet) >= ipv6HeaderLen+8 && packet[0]>>4 == 6:
		proto, src, dst = packet[6], packet[8:24], packet[24:40]
		at := ipv6HeaderLen
		for i := 0; proto == ipv6HopByHop || proto == ipv6DestinationOptions; i++ {
			// An extension header is 8 bytes long at least, the next header and the length in units of 8 bytes after the first 8 come first.
			if i == maxExtensionHeaders || len(packet) < at+8 {
				return 0, nil, nil, nil, false
			}
			proto, at = packet[at], at+(int(packet[at+1])+1)*8
		}
		if len(packet) < at+8 {
			return 0, nil, nil, nil, false
		}
		header = packet[at:]
	default:
		return 0, nil, nil, nil, false
	}
	if proto != syscall.IPPROTO_TCP && proto != syscall.IPPROTO_UDP {
		return 0, nil, nil, nil, false
	}
	return proto, src, dst, header, true
}

// packetLen returns the length of the IP packet b starts with, as its header tells, 0 when b does not hold all of it.
func packetLen(b []byte) int {
	var n int
	switch {
	case len(b) >= 20 && b[0]>>4 == 4:
		n = int(binary.BigEndian.Uint16(b[2:4]))
	case len(b) >= ipv6HeaderLen && b[0]>>4 == 6:
		n = ipv6HeaderLen + int(binary.BigEndian.Uint16(b[4:6]))
	}
	if n == 0 || n > len(b) {
		return 0
	}
	return n
}

// checksumOffset is where the checksum of a TCP or UDP header is.
func checksumOffset(proto uint8) int {
	if proto == syscall.IPPROTO_TCP {
		return 16
	}
	return 6
}

// adjustChecksum returns the Internet checksum sum once a 16-bit word of what it covers changed from old to new, RFC 1624 equation 3.
func adjustChecksum(sum, old, new uint16) uint16 {
	s := uint32(^sum) + uint32(^old) + uint32(new)
	s = s&0xffff + s>>16
	s = s&0xffff + s>>16
	return ^uint16(s)
}

// setIPv4Checksum computes the checksum of the IPv4 header packet starts with from scratch.
func setIPv4Checksum(packet []byte) {
	headerLen := int(packet[0]&0x0f) * 4
	if headerLen < 20 || len(packet) < headerLen {
		return
	}
	binary.BigEndian.PutUint16(packet[10:12], 0)
	var sum uint32
	for i := 0; i < headerLen; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(packet[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(packet[10:12], ^uint16(sum))
}

// adjustPorts updates the checksum of the TCP or UDP header for the ports it starts with, which were the ports of old. The checksum covers the addresses of the IP header as well, a pseudo header: their swap leaves it as it was, the sum of words is the same in any order. A UDP checksum of 0 tells that an IPv4 datagram has none, it stays so.
func adjustPorts(proto uint8, header []byte, old [4]byte) {
	at := checksumOffset(proto)
	if len(header) < at+2 {
		return
	}
	sum := binary.BigEndian.Uint16(header[at:])
	if proto == syscall.IPPROTO_UDP && sum == 0 {
		return
	}
	for i := 0; i < 4; i += 2 {
		sum = adjustChecksum(sum, binary.BigEndian.Uint16(old[i:]), binary.BigEndian.Uint16(header[i:]))
	}
	// 0 is no checksum for UDP, the same sum is written 0xffff.
	if proto == syscall.IPPROTO_UDP && sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(header[at:], sum)
}

const (
	// icmpUnreachableLen is the length of the header of an ICMP or ICMPv6 destination unreachable message, the packet it answers comes after it.
	icmpUnreachableLen = 8
	// ipv6MinMTU is the size an ICMPv6 error message keeps within, RFC 4443 2.4 (c).
	ipv6MinMTU = 1280
	// unreachableHopLimit is the TTL or the hop limit of the messages unreachable builds.
	unreachableHopLimit = 64
	// protoICMP and protoICMPv6 are the protocols of ICMP and ICMPv6, not every syscall package names them.
	protoICMP   = 1
	protoICMPv6 = 58
)

// unreachable returns the ICMP port unreachable message, or the ICMPv6 one, that the destination of the datagram of packet would answer it with, with every checksum computed: from the destination of the datagram to its source, quoting its IP header and the first 8 bytes after it, RFC 792, or as much of it as fits into the minimum MTU of IPv6, RFC 4443. header is the UDP header of packet, as transport finds it.
func unreachable(packet, header []byte, ipv6 bool) []byte {
	if ipv6 {
		quoted := packet[:min(len(packet), ipv6MinMTU-ipv6HeaderLen-icmpUnreachableLen)]
		msg := make([]byte, ipv6HeaderLen+icmpUnreachableLen+len(quoted))
		msg[0] = 6 << 4
		binary.BigEndian.PutUint16(msg[4:6], uint16(len(msg)-ipv6HeaderLen))
		msg[6] = protoICMPv6
		msg[7] = unreachableHopLimit
		copy(msg[8:24], packet[24:40])
		copy(msg[24:40], packet[8:24])
		icmp := msg[ipv6HeaderLen:]
		// Destination unreachable, port unreachable.
		icmp[0], icmp[1] = 1, 4
		copy(icmp[icmpUnreachableLen:], quoted)
		// The checksum of ICMPv6 covers a pseudo header: the addresses, the length and the next header.
		var pseudo [8]byte
		binary.BigEndian.PutUint32(pseudo[0:4], uint32(len(icmp)))
		pseudo[7] = protoICMPv6
		binary.BigEndian.PutUint16(icmp[2:4], ^onesSum(onesSum(onesSum(0, msg[8:40]), pseudo[:]), icmp))
		return msg
	}
	quoted := packet[:len(packet)-len(header)+8]
	msg := make([]byte, 20+icmpUnreachableLen+len(quoted))
	msg[0] = 4<<4 | 5
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(msg)))
	msg[8] = unreachableHopLimit
	msg[9] = protoICMP
	copy(msg[12:16], packet[16:20])
	copy(msg[16:20], packet[12:16])
	setIPv4Checksum(msg)
	icmp := msg[20:]
	// Destination unreachable, port unreachable.
	icmp[0], icmp[1] = 3, 3
	copy(icmp[icmpUnreachableLen:], quoted)
	binary.BigEndian.PutUint16(icmp[2:4], ^onesSum(0, icmp))
	return msg
}

// onesSum adds the 16-bit words of b to the ones' complement sum sum, an odd last byte padded with a zero.
func onesSum(sum uint16, b []byte) uint16 {
	s := uint32(sum)
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}
