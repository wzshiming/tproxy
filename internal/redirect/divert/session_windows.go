package divert

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
	"github.com/wzshiming/windivert"
	"golang.org/x/sys/windows"
)

// divertSession is a single run of the reflection loop, it owns the WinDivert handle that feeds it.
type divertSession struct {
	handle *windivert.Handle
	// priority is the priority of the handle, the loop that replaces this one starts right below it, see Redirector.Redirect.
	priority int16

	// rules decide which flows are reflected, and to which relay. The loop decides with all of them, the filter of the handle may take more than they redirect, see Redirector.open.
	rules ruleSet
	// ipv6 reflects the IPv6 traffic, the IPv4 traffic otherwise.
	ipv6 bool
	// draining is set once a loop with other rules replaced this one while flows it redirected were going on that the rules of the new loop do not redirect: the loop only reflects those flows then, until they are over, see Redirector.Redirect. latest are the rules of the loop that replaced it, or of the one after.
	draining atomic.Bool
	latest   *atomic.Pointer[ruleSet]

	wg     sync.WaitGroup
	mut    sync.Mutex
	closed bool
}

func (s *divertSession) close() {
	s.mut.Lock()
	if !s.closed {
		_ = s.handle.Shutdown(windivert.ShutdownBoth)
	}
	s.mut.Unlock()

	s.wg.Wait()
	s.closeHandle()
}

func (s *divertSession) closeHandle() {
	s.mut.Lock()
	defer s.mut.Unlock()

	if s.closed {
		return
	}
	s.closed = true
	_ = s.handle.Close()
}

// addressSize is the size of the address of a packet, in which RecvEx tells how many it received.
const addressSize = uint32(unsafe.Sizeof(windivert.Address{}))

const (
	// sendBatches is how many batches the loop has to fill: while one is being sent it gets the next ready.
	sendBatches = 2

	// directPackets is how many packets the loop still sends itself when nothing is being sent, to hand them over would only delay them.
	directPackets = 2
)

// serve receives, rewrites and sends until the handle is shut down. To receive and to send are both trips into the driver that take most of the time of the loop, so the batches are sent by a goroutine of their own, in order, while the next one is received.
func (s *divertSession) serve() {
	defer s.wg.Done()

	free := make(chan *batch, sendBatches)
	for range sendBatches {
		free <- newBatch()
	}
	ready := make(chan *batch, sendBatches)
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for b := range ready {
			s.send(b.packets, b.addrs)
			free <- b
		}
	}()

	s.receive(free, ready)
	close(ready)
	<-sent
	// The handle was shut down, or it broke down, either way it has to be closed so the traffic flows again.
	s.closeHandle()
}

// receive fills the batches of free with the packets to send on and passes them to ready, until the handle does not receive any more.
func (s *divertSession) receive(free, ready chan *batch) {
	packets := make([]byte, bufferSize)
	addrs := make([]windivert.Address, batchSize)
	captures := make([]capture, 0, batchSize)
	for {
		var recvLen, addrLen uint32
		if err := s.handle.RecvEx(packets, &recvLen, 0, addrs, &addrLen, nil); err != nil {
			if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
				continue
			}
			return
		}

		// The packets of a batch follow each other, where one ends its header tells.
		now := time.Now()
		rest := packets[:min(int(recvLen), len(packets))]
		captures = captures[:0]
		for i := range min(int(addrLen/addressSize), len(addrs)) {
			n := packetLen(rest)
			if n == 0 {
				break
			}
			packet := rest[:n]
			rest = rest[n:]
			if s.handlePacket(packet, &addrs[i], now) {
				captures = append(captures, capture{packet: packet, addr: addrs[i]})
			}
		}
		if len(captures) == 0 {
			continue
		}

		b := <-free
		b.fill(captures, s.ipv6)
		// With every other batch back nothing is being sent, what is sent here cannot overtake anything.
		if len(b.addrs) <= directPackets && len(free) == sendBatches-1 {
			s.send(b.packets, b.addrs)
			free <- b
			continue
		}
		ready <- b
	}
}

// send injects the packets of a batch, which follow each other in packets, with their addresses: every send is a trip into the driver, as every receive is.
//
// A packet the driver refuses fails the whole batch, and the packets of the batch are sent again one by one then, so that it takes no other with it. Those the driver had injected before it arrive twice, which TCP takes for a retransmission and UDP allows for.
func (s *divertSession) send(packets []byte, addrs []windivert.Address) {
	if len(addrs) == 0 {
		return
	}
	if s.handle.SendEx(packets, nil, 0, addrs, nil) == nil || len(addrs) == 1 {
		return
	}
	for i := range addrs {
		n := packetLen(packets)
		if n == 0 {
			return
		}
		_, _ = s.handle.Send(packets[:n], &addrs[i])
		packets = packets[n:]
	}
}

// handlePacket rewrites a captured packet and reports whether it is to be sent on.
func (s *divertSession) handlePacket(packet []byte, addr *windivert.Address, now time.Time) bool {
	// The packet is parsed once, for the rewrite and for its checksums.
	proto, src, dst, header, ok := transport(packet, s.ipv6)
	if !ok {
		return true
	}
	var ports [4]byte
	copy(ports[:], header[:4])
	switch s.rewriteTransport(proto, src, dst, header, addr, now) {
	case actionDrop:
		return false
	case actionRefuse, actionReaddress:
		// More than the ports changed.
		leaveChecksums(addr)
	case actionReflect:
		// The checksum of a TCP or UDP header may be left to the network adapter, the address tells whether it was computed. Only one that was can be adjusted for the new ports.
		valid := addr.TCPChecksum()
		if proto == syscall.IPPROTO_UDP {
			valid = addr.UDPChecksum()
		}
		if !valid {
			leaveChecksums(addr)
			return true
		}
		adjustPorts(proto, header, ports)
		// The IPv4 header of a datagram the stack still has to split up has no checksum yet, though the address tells it is valid: the fragments get theirs. A header is a few words, its checksum is computed anyway.
		if !s.ipv6 {
			setIPv4Checksum(packet)
			addr.SetIPChecksum(true)
		}
	}
	return true
}

type action int

const (
	// actionPass re-injects the packet the way it was captured.
	actionPass action = iota
	// actionReflect injects the rewritten packet into the inbound path.
	actionReflect
	// actionDrop throws the packet away.
	actionDrop
	// actionRefuse injects the packet, which was rewritten into the reset that refuses the connection it opens, into the inbound path.
	actionRefuse
	// actionReaddress injects the answer of a relay into the inbound path, readdressed to the client and the interface it sent from.
	actionReaddress
)

// rewrite decides what happens to a captured packet. A packet of a flow a client of this machine opened is reflected: its addresses are swapped and one of its ports is replaced, so it arrives at the proxy, or back at the client, with the addresses both ends expect. Everything else the filter let through is left the way it is, see flowTable.
func (s *divertSession) rewrite(packet []byte, addr *windivert.Address, now time.Time) action {
	proto, src, dst, header, ok := transport(packet, s.ipv6)
	if !ok {
		return actionPass
	}
	return s.rewriteTransport(proto, src, dst, header, addr, now)
}

// rewriteTransport is rewrite of a packet transport parsed already: its protocol, its addresses and its TCP or UDP header, which are rewritten in place.
func (s *divertSession) rewriteTransport(proto uint8, src, dst, header []byte, addr *windivert.Address, now time.Time) action {
	srcPort := binary.BigEndian.Uint16(header[0:2])
	dstPort := binary.BigEndian.Uint16(header[2:4])

	var flags uint8
	switch proto {
	case syscall.IPPROTO_TCP:
		if len(header) < 20 {
			return actionPass
		}
		flags = header[13]
	}

	if !addr.Outbound() {
		// The filter only lets the datagrams in that another machine sent, to tell what this machine answers apart from what its clients start. Only those whose answer the rules redirect matter, the filter may take more when it could not test the addresses.
		// The answer would go from where the datagram was sent to where it came from.
		if proto == syscall.IPPROTO_UDP && s.rules.redirects(spec.UDP, addrOf(dst), dstPort, addrOf(src), srcPort) {
			redirected.receive(src, srcPort, dstPort, now)
		}
		return actionPass
	}

	if s.isAnswer(proto, srcPort) {
		// An answer of the proxy, the client is waiting for it on the address it asked for in the first place.
		port, client, ok := redirected.answer(proto, dst, dstPort, flags, now)
		if !ok {
			// Nothing was redirected to this address, the connection was not opened by a client of the proxy.
			return actionDrop
		}
		from, ifIdx, subIfIdx, known := redirected.client(proto, dst, dstPort, now)
		reflect(src, dst, addr)
		binary.BigEndian.PutUint16(header[0:2], port)
		binary.BigEndian.PutUint16(header[2:4], client)
		// The relay answers from the address the routes give it, which is not that of the client when the client's
		// socket is bound to another interface, as one of WebRTC is to each, while the routes take the destination
		// elsewhere, such as into a TUN: the answer goes to the address and arrives on the interface the client sent
		// from, or the client would never get it.
		if known && (addrOf(dst) != from || addr.Network().IfIdx != ifIdx || addr.Network().SubIfIdx != subIfIdx) && len(from.AsSlice()) == len(dst) {
			copy(dst, from.AsSlice())
			addr.Network().IfIdx, addr.Network().SubIfIdx = ifIdx, subIfIdx
			return actionReaddress
		}
		return actionReflect
	}

	if s.draining.Load() {
		return s.rewriteKept(proto, src, dst, header, srcPort, dstPort, flags, addr, now)
	}

	localPort, reject := s.localPort(proto, src, srcPort, dst, dstPort)
	if reject {
		return refuse(proto, src, dst, header, flags, addr)
	}
	if localPort == 0 {
		return actionPass
	}

	// seen is the port the relay sees the flow come from, the port of the client unless the table had to give the flow another one.
	var seen uint16
	if proto == syscall.IPPROTO_TCP && flags&(tcpSYN|tcpACK) == tcpSYN {
		// A client opens a connection, this is where its redirection starts.
		seen = redirected.open(proto, dst, src, srcPort, dstPort, localPort, now)
	} else if port, ok := redirected.forward(proto, dst, srcPort, dstPort, flags, localPort, now); ok {
		seen = port
	} else if proto == syscall.IPPROTO_TCP {
		// The connection was not opened by a client while the redirection was active. The packet answers a connection another machine opened to this one, or it belongs to a connection that is older than the redirection.
		return actionPass
	} else if redirected.answersReceived(dst, dstPort, srcPort, now) {
		// The datagram answers one another machine sent first.
		return actionPass
	} else {
		// The first datagram of a flow of a client.
		seen = redirected.open(proto, dst, src, srcPort, dstPort, localPort, now)
	}

	redirected.via(proto, dst, seen, addr.Network().IfIdx, addr.Network().SubIfIdx)
	// The destination the client asked for is kept so the proxy can read it back, only the port has to be remembered, the table does that.
	reflect(src, dst, addr)
	binary.BigEndian.PutUint16(header[0:2], seen)
	binary.BigEndian.PutUint16(header[2:4], localPort)
	return actionReflect
}

// rewriteKept is rewriteTransport of a packet a client sends for a loop that is draining: it reflects the packets of the flows that were redirected and that the latest rules do not redirect, to the relay they were redirected to, and lets the rest through, to the loop of the latest rules below.
func (s *divertSession) rewriteKept(proto uint8, src, dst, header []byte, srcPort, dstPort uint16, flags uint8, addr *windivert.Address, now time.Time) action {
	network := networkOf(proto)
	if network == "" {
		return actionPass
	}
	if latest := s.latest.Load(); latest != nil && latest.redirects(network, addrOf(src), srcPort, addrOf(dst), dstPort) {
		return actionPass
	}
	seen, relay, ok := redirected.forwardKept(proto, dst, srcPort, dstPort, flags, now)
	if !ok {
		return actionPass
	}
	reflect(src, dst, addr)
	binary.BigEndian.PutUint16(header[0:2], seen)
	binary.BigEndian.PutUint16(header[2:4], relay)
	return actionReflect
}

// addrOf returns the address of 4 or 16 bytes.
func addrOf(addr []byte) netip.Addr {
	if len(addr) == net.IPv6len {
		return netip.AddrFrom16([16]byte(addr))
	}
	return netip.AddrFrom4([4]byte(addr))
}

// isAnswer reports whether the packet was sent by one of the local relays.
func (s *divertSession) isAnswer(proto uint8, srcPort uint16) bool {
	network := networkOf(proto)
	return network != "" && s.rules.rules.Relays(network, srcPort)
}

// localPort is the relay a packet of a client from src and srcPort to dst and dstPort has to be reflected to, 0 when the rules let it through or reject it, which reject reports.
func (s *divertSession) localPort(proto uint8, src []byte, srcPort uint16, dst []byte, dstPort uint16) (port uint16, reject bool) {
	network := networkOf(proto)
	if network == "" {
		return 0, false
	}
	to, reject := s.rules.decide(network, addrOf(src), srcPort, addrOf(dst), dstPort)
	return uint16(to), reject
}

// refuse rewrites the packet of a client the rules reject. The packet that opens a TCP connection becomes the reset of its destination, reflected back to the client, which is told at once that the connection is refused; the rest of a connection is let through, like the other backends do, since only the opening packet decides. A datagram is thrown away, like the other backends do: an unconnected socket, which most of them are, ignores a port unreachable message of ICMP anyway.
func refuse(proto uint8, src, dst, header []byte, flags uint8, addr *windivert.Address) action {
	if proto != syscall.IPPROTO_TCP {
		return actionDrop
	}
	if flags&(tcpSYN|tcpACK) != tcpSYN {
		return actionPass
	}
	seq := binary.BigEndian.Uint32(header[4:8])
	var ports [4]byte
	copy(ports[:], header[:4])
	copy(header[0:2], ports[2:4])
	copy(header[2:4], ports[0:2])
	// A reset in answer to a SYN acknowledges it and has no sequence number of its own, RFC 9293 3.10.7.1.
	binary.BigEndian.PutUint32(header[4:8], 0)
	binary.BigEndian.PutUint32(header[8:12], seq+1)
	header[13] = tcpRST | tcpACK
	binary.BigEndian.PutUint16(header[14:16], 0)
	binary.BigEndian.PutUint16(header[18:20], 0)
	reflect(src, dst, addr)
	return actionRefuse
}

// networkOf returns the network of the rules of a protocol, empty for one no rule matches.
func networkOf(proto uint8) string {
	switch proto {
	case syscall.IPPROTO_TCP:
		return spec.TCP
	case syscall.IPPROTO_UDP:
		return spec.UDP
	}
	return ""
}

// reflect swaps the addresses of a packet and turns it into an inbound one, so the machine receives what it was about to send.
func reflect(src, dst []byte, addr *windivert.Address) {
	var tmp [net.IPv6len]byte
	n := copy(tmp[:], dst)
	copy(dst, src)
	copy(src, tmp[:n])
	addr.SetOutbound(false)
}

// redirects reports whether s redirects the traffic of network from srcPort of src to port of dst.
func (s ruleSet) redirects(network string, src netip.Addr, srcPort uint16, dst netip.Addr, port uint16) bool {
	to, _ := s.decide(network, src, srcPort, dst, port)
	return to != 0
}
