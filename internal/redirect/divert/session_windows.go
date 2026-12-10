package divert

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/windivert"
	"golang.org/x/sys/windows"
)

// divertSession is a single run of the reflection loop, it owns the WinDivert handle that feeds it.
type divertSession struct {
	handle *windivert.Handle
	// priority is the priority of the handle, the loop that replaces this one starts right below it, see Redirector.Redirect.
	priority int16

	snetPort uint16
	udpPort  uint16
	dnsPort  uint16

	// bypass are the networks that are never redirected when the loop has to tell them apart itself, empty when the filter of the handle does, see Redirector.open.
	bypass bypassRanges
	// ipv6 reflects the IPv6 traffic, the IPv4 traffic otherwise.
	ipv6 bool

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

func (s *divertSession) serve() {
	defer s.wg.Done()

	packet := make([]byte, windivert.MTUMax)
	addr := new(windivert.Address)
	for {
		n, err := s.handle.Recv(packet, addr)
		if err != nil {
			if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
				continue
			}
			// The handle was shut down, or it broke down, either way it has to be closed so the traffic flows again.
			s.closeHandle()
			return
		}

		switch s.rewrite(packet[:n], addr, time.Now()) {
		case actionDrop:
			continue
		case actionReflect:
			if err := windivert.HelperCalcChecksums(packet[:n], addr, 0); err != nil {
				continue
			}
		}
		_, _ = s.handle.Send(packet[:n], addr)
	}
}

type action int

const (
	// actionPass re-injects the packet the way it was captured.
	actionPass action = iota
	// actionReflect injects the rewritten packet into the inbound path.
	actionReflect
	// actionDrop throws the packet away.
	actionDrop
)

// rewrite decides what happens to a captured packet. A packet of a flow a client of this machine opened is reflected: its addresses are swapped and one of its ports is replaced, so it arrives at the proxy, or back at the client, with the addresses both ends expect. Everything else the filter let through is left the way it is, see flowTable.
func (s *divertSession) rewrite(packet []byte, addr *windivert.Address, now time.Time) action {
	var proto uint8
	var src, dst, header []byte
	switch {
	case !s.ipv6 && len(packet) >= 20 && packet[0]>>4 == 4:
		headerLen := int(packet[0]&0x0f) * 4
		if headerLen < 20 || len(packet) < headerLen+8 {
			return actionPass
		}
		proto = packet[9]
		src, dst = packet[12:16], packet[16:20]
		header = packet[headerLen:]
	case s.ipv6 && len(packet) >= ipv6HeaderLen+8 && packet[0]>>4 == 6:
		// Only a TCP or UDP header right behind the IPv6 header is looked at, a packet with extension headers goes its way.
		proto = packet[6]
		src, dst = packet[8:24], packet[24:40]
		header = packet[ipv6HeaderLen:]
	default:
		return actionPass
	}

	srcPort := binary.BigEndian.Uint16(header[0:2])
	dstPort := binary.BigEndian.Uint16(header[2:4])

	var flags uint8
	switch proto {
	case syscall.IPPROTO_TCP:
		if len(header) < 20 {
			return actionPass
		}
		flags = header[13]
	case syscall.IPPROTO_UDP:
	default:
		return actionPass
	}

	if !addr.Outbound() {
		// The filter only lets the datagrams in that another machine sent, to tell what this machine answers apart from what its clients start.
		if proto == syscall.IPPROTO_UDP && !s.bypassed(src) {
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
		reflect(src, dst, addr)
		binary.BigEndian.PutUint16(header[0:2], port)
		binary.BigEndian.PutUint16(header[2:4], client)
		return actionReflect
	}

	localPort := s.localPort(proto, dstPort)
	if localPort == 0 || s.bypassed(dst) {
		return actionPass
	}

	// seen is the port the relay sees the flow come from, the port of the client unless the table had to give the flow another one.
	var seen uint16
	if proto == syscall.IPPROTO_TCP && flags&(tcpSYN|tcpACK) == tcpSYN {
		// A client opens a connection, this is where its redirection starts.
		seen = redirected.open(proto, dst, srcPort, dstPort, now)
	} else if port, ok := redirected.forward(proto, dst, srcPort, dstPort, flags, now); ok {
		seen = port
	} else if proto == syscall.IPPROTO_TCP {
		// The connection was not opened by a client while the redirection was active. The packet answers a connection another machine opened to this one, or it belongs to a connection that is older than the redirection.
		return actionPass
	} else if redirected.answersReceived(dst, dstPort, srcPort, now) {
		// The datagram answers one another machine sent first.
		return actionPass
	} else {
		// The first datagram of a flow of a client.
		seen = redirected.open(proto, dst, srcPort, dstPort, now)
	}

	// The destination the client asked for is kept so the proxy can read it back, only the port has to be remembered, the table does that.
	reflect(src, dst, addr)
	binary.BigEndian.PutUint16(header[0:2], seen)
	binary.BigEndian.PutUint16(header[2:4], localPort)
	return actionReflect
}

// ipv6HeaderLen is the length of the fixed IPv6 header.
const ipv6HeaderLen = 40

// bypassed reports whether the address, of 4 or 16 bytes, is in one of the networks the loop has to leave alone itself.
func (s *divertSession) bypassed(addr []byte) bool {
	if len(addr) == net.IPv6len {
		return s.bypass.v6 != nil && cidr.Contains6(s.bypass.v6, netip.AddrFrom16([16]byte(addr)))
	}
	return s.bypass.v4 != nil && cidr.Contains(s.bypass.v4, binary.BigEndian.Uint32(addr))
}

// isAnswer reports whether the packet was sent by one of the local relays.
func (s *divertSession) isAnswer(proto uint8, srcPort uint16) bool {
	switch proto {
	case syscall.IPPROTO_TCP:
		return srcPort != 0 && srcPort == s.snetPort
	case syscall.IPPROTO_UDP:
		return srcPort != 0 && (srcPort == s.udpPort || srcPort == s.dnsPort)
	}
	return false
}

// localPort is the relay a packet of a client has to be reflected to, 0 when the protocol is not redirected.
func (s *divertSession) localPort(proto uint8, dstPort uint16) uint16 {
	switch proto {
	case syscall.IPPROTO_TCP:
		return s.snetPort
	case syscall.IPPROTO_UDP:
		if dstPort == dnsPortNumber && s.dnsPort != 0 {
			return s.dnsPort
		}
		return s.udpPort
	}
	return 0
}

// reflect swaps the addresses of a packet and turns it into an inbound one, so the machine receives what it was about to send.
func reflect(src, dst []byte, addr *windivert.Address) {
	var tmp [net.IPv6len]byte
	n := copy(tmp[:], dst)
	copy(dst, src)
	copy(src, tmp[:n])
	addr.SetOutbound(false)
}
