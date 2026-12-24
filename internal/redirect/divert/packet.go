package divert

import (
	"encoding/binary"
	"syscall"
)

const (
	// batchSize is how many packets the loop receives at once: every receive is a trip into the driver. The driver hands over what is queued, a packet never waits for the batch to fill. The more there are, the more segments of a stream can be joined, see batch.fill.
	batchSize = 128

	// bufferSize is the room for the packets of a batch, enough for batchSize of them on an Ethernet and for the longest packet there is. The driver keeps a packet that does not fit in after others for the next batch, and it maps all of the buffer for every receive, a larger one costs more than it brings.
	bufferSize = 256 << 10
)

// The flags of a TCP header the reflection looks at.
const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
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
