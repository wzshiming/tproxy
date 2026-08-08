package redirect

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"syscall"

	"github.com/wzshiming/tproxy/internal/windivert"
)

// divertSession is a single run of the reflection loop, it owns the WinDivert
// handle that feeds it.
type divertSession struct {
	handle   syscall.Handle
	snetPort uint16
	dnsPort  uint16

	wg     sync.WaitGroup
	mut    sync.Mutex
	closed bool
}

func (s *divertSession) close() {
	s.mut.Lock()
	if !s.closed {
		_ = windivert.Shutdown(s.handle)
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
	_ = windivert.Close(s.handle)
}

func (s *divertSession) serve() {
	defer s.wg.Done()

	packet := make([]byte, windivert.MaxPacketSize)
	addr := new(windivert.Address)
	for {
		n, err := windivert.Recv(s.handle, packet, addr)
		if err != nil {
			if errors.Is(err, windivert.ErrInsufficientBuffer) {
				continue
			}
			// The handle was shut down, or it broke down, either way it has to
			// be closed so the traffic flows again.
			s.closeHandle()
			return
		}

		switch s.rewrite(packet[:n], addr) {
		case actionDrop:
			continue
		case actionReflect:
			if err := windivert.CalcChecksums(packet[:n], addr); err != nil {
				continue
			}
		}
		_ = windivert.Send(s.handle, packet[:n], addr)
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

// rewrite reflects a captured packet, the addresses are swapped and one of the
// ports is replaced, so the packet arrives at the proxy, or at the client,
// with the addresses both ends expect.
func (s *divertSession) rewrite(packet []byte, addr *windivert.Address) action {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return actionPass
	}
	headerLen := int(packet[0]&0x0f) * 4
	if headerLen < 20 || len(packet) < headerLen+8 {
		return actionPass
	}

	proto := packet[9]
	src, dst := packet[12:16], packet[16:20]
	header := packet[headerLen:]
	srcPort := binary.BigEndian.Uint16(header[0:2])
	dstPort := binary.BigEndian.Uint16(header[2:4])

	var localPort uint16
	switch proto {
	case syscall.IPPROTO_TCP:
		localPort = s.snetPort
	case syscall.IPPROTO_UDP:
		localPort = s.dnsPort
	default:
		return actionPass
	}
	if localPort == 0 {
		return actionPass
	}

	if srcPort == localPort {
		// An answer of the proxy, the client is waiting for it on the address
		// it asked for in the first place.
		port, ok := redirected.lookup(proto, dst, dstPort)
		if !ok {
			// Nothing was redirected to this address, the connection was not
			// opened by a client of the proxy.
			return actionDrop
		}
		reflect(src, dst, addr)
		binary.BigEndian.PutUint16(header[0:2], port)
		return actionReflect
	}

	// A packet of a client, the destination it asked for is kept so the proxy
	// can read it back, only the port has to be remembered.
	redirected.add(proto, dst, srcPort, dstPort)
	reflect(src, dst, addr)
	binary.BigEndian.PutUint16(header[2:4], localPort)
	return actionReflect
}

// reflect swaps the addresses of a packet and turns it into an inbound one, so
// the machine receives what it was about to send.
func reflect(src, dst []byte, addr *windivert.Address) {
	var tmp [net.IPv4len]byte
	copy(tmp[:], dst)
	copy(dst, src)
	copy(src, tmp[:])
	addr.SetOutbound(false)
}
