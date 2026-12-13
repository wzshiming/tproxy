package netfilter

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
)

// The messages and the attributes of the connection tracking of the kernel, see linux/netfilter/nfnetlink.h and linux/netfilter/nfnetlink_conntrack.h.
const (
	nfnlSubsysConntrack = 1

	conntrackGet    = 1
	conntrackDelete = 2

	ctaTupleOrig  = 1
	ctaTupleReply = 2

	ctaTupleIP    = 1
	ctaTupleProto = 2

	ctaIPv4Src = 1
	ctaIPv4Dst = 2
	ctaIPv6Src = 3
	ctaIPv6Dst = 4

	ctaProtoNum     = 1
	ctaProtoSrcPort = 2
	ctaProtoDstPort = 3

	nlaNested   = 0x8000
	nlaTypeMask = 0x3fff

	nlmsgHeaderLen = 16
	// nfgenmsgLen is the header every netfilter message starts with: the address family, the version and a resource id.
	nfgenmsgLen = 4

	// conntrackTimeout is how long an answer of the kernel is waited for. It answers while the request is sent, the timeout only keeps a relay from waiting forever on a kernel that does not.
	conntrackTimeout = 2
)

// host is the byte order of the netlink headers, the addresses and the ports inside the attributes are in network order.
var host = binary.NativeEndian

// Tuple is one direction of a flow the kernel tracks: its protocol, syscall.IPPROTO_UDP or syscall.IPPROTO_TCP, its source and its destination.
type Tuple struct {
	Proto    uint8
	Src, Dst netip.AddrPort
}

// Kernel is the connection tracking of the kernel, see conntrack.
type Kernel interface {
	// Original returns the flow as it was before the kernel translated it, reply is the flow as its destination answers it: for a redirected datagram, from the socket it was delivered to, to the address it was received from. A flow the kernel does not know fails with syscall.ENOENT.
	Original(reply Tuple) (Tuple, error)
	// Forget makes the kernel forget a flow, reply is the flow as its destination answers it. The next packet of the flow starts a new one, which is translated by the rules that are installed then.
	Forget(reply Tuple) error
	// Flows calls yield for every flow of the address family af, syscall.AF_INET or syscall.AF_INET6, the kernel tracks, with both of its directions.
	Flows(af uint8, yield func(orig, reply Tuple)) error
	// Close closes the connection to the kernel, what is asked after that fails.
	Close() error
}

// conntrack asks the connection tracking of the kernel for the flows it tracks, over a netlink socket. A REDIRECT rule rewrites the destination of a datagram and the kernel remembers the one it had, this is the only way to read it back: unlike a connection, a datagram comes out of a socket that receives from everyone, there is no socket option to ask.
type conntrack struct {
	mut sync.Mutex
	// fd is -1 once the socket is closed.
	fd  int
	seq uint32
	buf []byte
}

// openConntrack opens the netlink socket, in the network namespace of the caller.
func openConntrack() (*conntrack, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return nil, fmt.Errorf("failed to open a netfilter netlink socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("failed to bind the netfilter netlink socket: %w", err)
	}
	timeout := syscall.Timeval{Sec: conntrackTimeout}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("failed to set the timeout of the netfilter netlink socket: %w", err)
	}
	// A dump comes in pieces of up to 32 KiB.
	return &conntrack{fd: fd, buf: make([]byte, 64<<10)}, nil
}

// Close closes the socket, what is asked after that fails with net.ErrClosed.
func (c *conntrack) Close() error {
	c.mut.Lock()
	defer c.mut.Unlock()

	if c.fd < 0 {
		return nil
	}
	fd := c.fd
	c.fd = -1
	return syscall.Close(fd)
}

// Original returns the flow as it was before the kernel translated it, reply is the flow as its destination answers it: for a redirected datagram, from the socket it was delivered to, to the address it was received from. A flow the kernel does not know fails with syscall.ENOENT.
func (c *conntrack) Original(reply Tuple) (Tuple, error) {
	var orig Tuple
	found := false
	err := c.request(conntrackGet, syscall.NLM_F_REQUEST, addrFamily(reply), tupleAttr(ctaTupleReply, reply), func(payload []byte) {
		if tuple, ok := parseTuple(parseAttrs(payload)[ctaTupleOrig]); ok {
			orig, found = tuple, true
		}
	})
	if err != nil {
		return Tuple{}, err
	}
	if !found {
		return Tuple{}, errors.New("the kernel answered without the flow")
	}
	return orig, nil
}

// Forget makes the kernel forget a flow, reply is the flow as its destination answers it. The next packet of the flow starts a new one, which is translated by the rules that are installed then.
func (c *conntrack) Forget(reply Tuple) error {
	// The request always carries a flow, without one it would empty the table of the kernel.
	return c.request(conntrackDelete, syscall.NLM_F_REQUEST|syscall.NLM_F_ACK, addrFamily(reply), tupleAttr(ctaTupleReply, reply), nil)
}

// Flows calls yield for every flow of the address family af, syscall.AF_INET or syscall.AF_INET6, the kernel tracks, with both of its directions.
func (c *conntrack) Flows(af uint8, yield func(orig, reply Tuple)) error {
	return c.request(conntrackGet, syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP, af, nil, func(payload []byte) {
		attrs := parseAttrs(payload)
		orig, ok := parseTuple(attrs[ctaTupleOrig])
		if !ok {
			return
		}
		reply, ok := parseTuple(attrs[ctaTupleReply])
		if !ok {
			return
		}
		yield(orig, reply)
	})
}

// request sends one message to the connection tracking and reads the answer, yield is called with the attributes of every flow it carries.
func (c *conntrack) request(message, flags uint16, af uint8, attrs []byte, yield func(payload []byte)) error {
	c.mut.Lock()
	defer c.mut.Unlock()

	if c.fd < 0 {
		return net.ErrClosed
	}

	c.seq++
	seq := c.seq
	msg := make([]byte, nlmsgHeaderLen+nfgenmsgLen, nlmsgHeaderLen+nfgenmsgLen+len(attrs))
	host.PutUint16(msg[4:6], nfnlSubsysConntrack<<8|message)
	host.PutUint16(msg[6:8], flags)
	host.PutUint32(msg[8:12], seq)
	msg[nlmsgHeaderLen] = af
	msg = append(msg, attrs...)
	host.PutUint32(msg[0:4], uint32(len(msg)))

	// A netlink socket sends to the kernel unless it is told otherwise.
	for {
		_, err := syscall.Write(c.fd, msg)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("failed to ask the connection tracking: %w", err)
		}
		break
	}

	// A message with an answer of its own is answered once, a dump ends with a message that says so, and an error ends both.
	multi := flags&syscall.NLM_F_DUMP == syscall.NLM_F_DUMP
	ack := flags&syscall.NLM_F_ACK != 0
	for {
		n, err := syscall.Read(c.fd, c.buf)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("the connection tracking did not answer: %w", err)
		}

		for data := c.buf[:n]; len(data) >= nlmsgHeaderLen; {
			length := int(host.Uint32(data[0:4]))
			if length < nlmsgHeaderLen || length > len(data) {
				return errors.New("the connection tracking sent a message that is cut short")
			}
			typ := host.Uint16(data[4:6])
			answers := host.Uint32(data[8:12]) == seq
			payload := data[nlmsgHeaderLen:length]
			data = data[min((length+3)&^3, len(data)):]

			if !answers {
				// What is left of a request that was given up on.
				continue
			}
			switch typ {
			case syscall.NLMSG_ERROR:
				if len(payload) < 4 {
					return errors.New("the connection tracking sent a message that is cut short")
				}
				if errno := -int32(host.Uint32(payload[0:4])); errno != 0 {
					return syscall.Errno(errno)
				}
				return nil
			case syscall.NLMSG_DONE:
				return nil
			case syscall.NLMSG_NOOP:
			default:
				if len(payload) >= nfgenmsgLen && yield != nil {
					yield(payload[nfgenmsgLen:])
				}
				if !multi && !ack {
					return nil
				}
			}
		}
	}
}

// addrFamily returns the address family of a flow, the one its source has.
func addrFamily(tuple Tuple) uint8 {
	if tuple.Src.Addr().Is4() {
		return syscall.AF_INET
	}
	return syscall.AF_INET6
}

// tupleAttr encodes one direction of a flow as the attribute typ, an IPv4 flow with IPv4 addresses and any other with IPv6 addresses.
func tupleAttr(typ uint16, tuple Tuple) []byte {
	var ip []byte
	if addrFamily(tuple) == syscall.AF_INET {
		src, dst := tuple.Src.Addr().As4(), tuple.Dst.Addr().As4()
		ip = nestedAttr(ctaTupleIP, attr(ctaIPv4Src, src[:]), attr(ctaIPv4Dst, dst[:]))
	} else {
		src, dst := tuple.Src.Addr().As16(), tuple.Dst.Addr().As16()
		ip = nestedAttr(ctaTupleIP, attr(ctaIPv6Src, src[:]), attr(ctaIPv6Dst, dst[:]))
	}
	return nestedAttr(typ,
		ip,
		nestedAttr(ctaTupleProto,
			attr(ctaProtoNum, []byte{tuple.Proto}),
			attr(ctaProtoSrcPort, binary.BigEndian.AppendUint16(nil, tuple.Src.Port())),
			attr(ctaProtoDstPort, binary.BigEndian.AppendUint16(nil, tuple.Dst.Port())),
		),
	)
}

// attr encodes a netlink attribute, padded to the four bytes the next one starts on.
func attr(typ uint16, payload []byte) []byte {
	length := 4 + len(payload)
	out := make([]byte, (length+3)&^3)
	host.PutUint16(out[0:2], uint16(length))
	host.PutUint16(out[2:4], typ)
	copy(out[4:], payload)
	return out
}

// nestedAttr encodes an attribute that holds other attributes.
func nestedAttr(typ uint16, attrs ...[]byte) []byte {
	var payload []byte
	for _, attr := range attrs {
		payload = append(payload, attr...)
	}
	return attr(typ|nlaNested, payload)
}

// parseAttrs splits a list of netlink attributes up by type, it stops at the first one that does not fit.
func parseAttrs(data []byte) map[uint16][]byte {
	attrs := map[uint16][]byte{}
	for len(data) >= 4 {
		length := int(host.Uint16(data[0:2]))
		if length < 4 || length > len(data) {
			break
		}
		attrs[host.Uint16(data[2:4])&nlaTypeMask] = data[4:length]
		data = data[min((length+3)&^3, len(data)):]
	}
	return attrs
}

// parseTuple decodes one direction of an IPv4 or IPv6 flow with ports, anything else is not ok.
func parseTuple(data []byte) (Tuple, bool) {
	attrs := parseAttrs(data)
	ip := parseAttrs(attrs[ctaTupleIP])
	proto := parseAttrs(attrs[ctaTupleProto])

	src, dst := ip[ctaIPv4Src], ip[ctaIPv4Dst]
	size := 4
	if src == nil && dst == nil {
		src, dst, size = ip[ctaIPv6Src], ip[ctaIPv6Dst], 16
	}
	num, srcPort, dstPort := proto[ctaProtoNum], proto[ctaProtoSrcPort], proto[ctaProtoDstPort]
	if len(src) != size || len(dst) != size || len(num) != 1 || len(srcPort) != 2 || len(dstPort) != 2 {
		return Tuple{}, false
	}
	srcAddr, _ := netip.AddrFromSlice(src)
	dstAddr, _ := netip.AddrFromSlice(dst)
	return Tuple{
		Proto: num[0],
		Src:   netip.AddrPortFrom(srcAddr, binary.BigEndian.Uint16(srcPort)),
		Dst:   netip.AddrPortFrom(dstAddr, binary.BigEndian.Uint16(dstPort)),
	}, true
}
