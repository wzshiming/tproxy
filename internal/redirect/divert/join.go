package divert

import (
	"bytes"
	"encoding/binary"
	"math"
	"syscall"

	"github.com/wzshiming/windivert"
)

// capture is a captured packet that is to be sent on, rewritten already.
type capture struct {
	packet []byte
	addr   windivert.Address

	// stream is what tells the TCP packets of one way of a connection apart from every other packet, the zero stream is that of a packet of no use to join.
	stream stream
	// plain is set for a TCP segment that carries data and nothing else, tcp and data are where its header and its data start then, and seq is its place in the stream.
	plain     bool
	tcp, data int
	seq       uint32
	// joined is set once the data of the packet was joined to that of one before it.
	joined bool
}

// stream names one way of a TCP connection, by the addresses and the ports of its packets.
type stream struct {
	src, dst [16]byte
	ports    [4]byte
}

// parse fills in what tells whether the packet can be joined with others. Only a packet that goes into the inbound path is: this machine receives it, while one that leaves the machine must not outgrow what the network carries.
func (c *capture) parse(ipv6 bool) {
	c.stream, c.plain, c.joined = stream{}, false, false
	if c.addr.Outbound() {
		return
	}
	proto, src, dst, header, ok := transport(c.packet, ipv6)
	if !ok || proto != syscall.IPPROTO_TCP {
		return
	}
	copy(c.stream.src[:], src)
	copy(c.stream.dst[:], dst)
	copy(c.stream.ports[:], header)

	c.tcp = len(c.packet) - len(header)
	if ipv6 {
		// No options in front of the TCP header.
		if c.tcp != ipv6HeaderLen {
			return
		}
	} else if c.tcp != 20 || binary.BigEndian.Uint16(c.packet[6:8])&0x3fff != 0 {
		// Neither options nor a fragment.
		return
	}
	// Any other flag, such as the ones that open and end a connection, stands for a place in the stream that a longer segment would not tell.
	if len(header) < 20 || header[13]&^tcpPSH != tcpACK {
		return
	}
	headerLen := int(header[12]>>4) * 4
	if headerLen < 20 || headerLen >= len(header) {
		return
	}
	c.data = c.tcp + headerLen
	c.seq = binary.BigEndian.Uint32(header[4:8])
	c.plain = true
}

// end is the place in the stream right after the data of a plain segment.
func (c *capture) end() uint32 {
	return c.seq + uint32(len(c.packet)-c.data)
}

// sameHeaders reports whether the headers of two plain segments of a stream only differ in what joining them accounts for: their place in the stream, their length, their checksums, the identification of the IPv4 packet and whether the data is to be pushed. Whatever else the header of one says, about the other way of the connection or in an option, would be lost if it was joined.
func (c *capture) sameHeaders(other *capture, ipv6 bool) bool {
	if c.data != other.data || *c.addr.Network() != *other.addr.Network() {
		return false
	}
	a, b := c.packet, other.packet
	if ipv6 {
		// The traffic class and the flow label, the hop limit.
		if !bytes.Equal(a[:4], b[:4]) || a[7] != b[7] {
			return false
		}
	} else if a[1] != b[1] || !bytes.Equal(a[6:9], b[6:9]) {
		// The type of service, the flags and the time to live.
		return false
	}
	a, b = a[c.tcp:c.data], b[c.tcp:c.data]
	// The acknowledgment and the reserved bits, the window, the options.
	return bytes.Equal(a[8:13], b[8:13]) && bytes.Equal(a[14:16], b[14:16]) && bytes.Equal(a[18:], b[18:])
}

// batch holds packets that are sent at once: they follow each other in packets, addrs are their addresses.
type batch struct {
	packets []byte
	addrs   []windivert.Address
}

func newBatch() *batch {
	return &batch{packets: make([]byte, 0, bufferSize), addrs: make([]windivert.Address, 0, batchSize)}
}

// fill replaces the packets of the batch with those of captures, the segments of a TCP stream that follow each other joined into one packet, as the receive offload of a network adapter does.
//
// What a packet costs is its way through the driver and the stack rather than its bytes, and the stack hands over a stream in packets of the size the network carries, each of which would take that way twice. The packets of other streams in between do not matter, the order within a stream is kept.
//
// The last segment that could be joined is left on its own. The stack acknowledges every second packet at once, a single one only when a timer fires: when all a sender may send at a time was joined into one packet, it would wait for that timer over and over.
func (b *batch) fill(captures []capture, ipv6 bool) {
	b.packets, b.addrs = b.packets[:0], b.addrs[:0]
	for i := range captures {
		captures[i].parse(ipv6)
	}
	for i := range captures {
		first := &captures[i]
		if first.joined {
			continue
		}
		start := len(b.packets)
		b.packets = append(b.packets, first.packet...)
		b.addrs = append(b.addrs, first.addr)
		if !first.plain {
			continue
		}

		size, end := len(first.packet), first.end()
		// last is the last segment that follows, it is only joined when there is another after it.
		var last *capture
		for j := i + 1; j < len(captures); j++ {
			next := &captures[j]
			if next.stream != first.stream {
				continue
			}
			if !next.plain || next.seq != end || !first.sameHeaders(next, ipv6) {
				break
			}
			size += len(next.packet) - next.data
			if size > maxPacketLen {
				break
			}
			if last != nil {
				b.packets = append(b.packets, last.packet[last.data:]...)
				b.packets[start+first.tcp+13] |= last.packet[last.tcp+13]
				last.joined = true
			}
			last, end = next, next.end()
		}
		if packet := b.packets[start:]; len(packet) != len(first.packet) {
			setPacketLen(packet, ipv6)
			leaveChecksums(&b.addrs[len(b.addrs)-1])
		}
	}
}

// maxPacketLen is the length of the longest packet fill joins, what the length field of an IPv4 header has room for.
const maxPacketLen = math.MaxUint16

// setPacketLen writes the length of a packet of the family into its IP header.
func setPacketLen(packet []byte, ipv6 bool) {
	if ipv6 {
		binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)-ipv6HeaderLen))
		return
	}
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
}

// leaveChecksums leaves the checksums of a packet to the driver, which computes those the address does not tell to be valid before it injects the packet.
func leaveChecksums(addr *windivert.Address) {
	addr.SetIPChecksum(false)
	addr.SetTCPChecksum(false)
	addr.SetUDPChecksum(false)
}
