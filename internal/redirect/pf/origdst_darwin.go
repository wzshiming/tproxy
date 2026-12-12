package pf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const (
	// https://github.com/apple/darwin-xnu/blob/master/bsd/net/pfvar.h#L158
	_PF_IN  = 1
	_PF_OUT = 2
	// https://github.com/apple/darwin-xnu/blob/master/bsd/net/pfvar.h#L2096
	_DIOCNATLOOK = 3226747927

	// The UDP states of pf are keyed by how strictly they filter the external address, see pf_state_compare_lan_ext.
	_PF_EXTFILTER_APD = 1
	_PF_EXTFILTER_AD  = 2
	_PF_EXTFILTER_EI  = 3
)

// udpExtFilters are the variants a UDP lookup has to try, the rule that created the state picked one and it cannot be read back, pf_test_state_udp tries them all the same way.
var udpExtFilters = [...]uint8{_PF_EXTFILTER_APD, _PF_EXTFILTER_AD, _PF_EXTFILTER_EI}

// OriginalDestination implements the backend interface of the redirect package.
func (pf *Redirector) OriginalDestination(conn *net.TCPConn) (net.Addr, error) {
	return originalDestination(conn)
}

// PacketFlow implements the backend interface of the redirect package, pf keeps the state of a translated UDP flow just like a TCP one. A datagram has two of them: the nat rule gave it the source the relay sees, and the rdr rule sent it to the relay.
func (pf *Redirector) PacketFlow(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
	from := addrPort(remote.IP, remote.Port)
	if !from.IsValid() {
		return client, dst, fmt.Errorf("the datagram from %s has no IP address and port", remote)
	}
	if from.Addr().Is6() != (pf.f == ipv6Family) {
		return client, dst, fmt.Errorf("the datagram from %s is not of the family the rules redirect", remote)
	}
	// The rdr rules translate to the loopback address of the family whatever address the relay is bound to, the address of a wildcard socket would find no state.
	relay := netip.AddrPortFrom(pf.f.localHost, uint16(local.Port))

	// The state of the rdr rule is known by the two ends the relay sees, and tells the destination that was translated away.
	found := false
	for _, variant := range udpExtFilters {
		var look natLookup
		look, err = natLook(_PF_OUT, syscall.IPPROTO_UDP, variant, from, relay)
		if err == nil {
			dst, found = look.dst, true
			break
		}
	}
	if !found {
		return client, dst, fmt.Errorf("pf has no state for the datagram from %s: %w", remote, err)
	}

	// The state of the nat rule is known by the source it gave the flow and the destination, and tells the socket the flow really comes from.
	for _, variant := range udpExtFilters {
		look, err := natLook(_PF_IN, syscall.IPPROTO_UDP, variant, from, dst)
		if err == nil && look.src.IsValid() {
			return look.src, dst, nil
		}
	}
	// A flow whose source was not translated comes from where the relay sees it come from. Should pf not find the state of one that was, every flow of the socket is taken for a socket of its own.
	return from, dst, nil
}

// originalDestination reads the address back from the state pf keeps for the translated connection.
func originalDestination(conn *net.TCPConn) (net.Addr, error) {
	ra, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("failed to get client address")
	}
	la, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("failed to get local address")
	}

	src, dst := addrPort(ra.IP, ra.Port), addrPort(la.IP, la.Port)
	if !src.IsValid() || !dst.IsValid() {
		return nil, fmt.Errorf("the connection from %s to %s has no IP addresses and ports", ra, la)
	}
	if src.Addr().Is4() != dst.Addr().Is4() {
		return nil, fmt.Errorf("the connection from %s to %s crossed address families, no rule redirects it", ra, la)
	}
	look, err := natLook(_PF_OUT, syscall.IPPROTO_TCP, 0, src, dst)
	if err != nil {
		return nil, err
	}
	return net.TCPAddrFromAddrPort(look.dst), nil
}

// natLookup is what pf answers about a translated flow: the source and the destination it had on the other side of the translation.
type natLookup struct {
	src, dst netip.AddrPort
}

// natLook asks pf for the state of the flow from src to dst, as a packet of the given direction carries them once it is translated: _PF_OUT finds the state by the two ends a redirected flow has behind the translation and returns the destination it was translated away from, _PF_IN finds it by the source a nat rule gave the flow and returns the source it had before. variant only matters for UDP, it selects the state to look for.
func natLook(direction, proto, variant uint8, src, dst netip.AddrPort) (natLookup, error) {
	f, err := pfDev()
	if err != nil {
		return natLookup{}, err
	}
	fd := f.Fd()

	pnl := new(pfioc_natlook)
	pnl.direction = direction
	pnl.proto = proto
	pnl.proto_variant = variant
	if src.Addr().Is4() {
		pnl.af = syscall.AF_INET
		saddr, daddr := src.Addr().As4(), dst.Addr().As4()
		copy(pnl.saddr[:4], saddr[:])
		copy(pnl.daddr[:4], daddr[:])
	} else {
		pnl.af = syscall.AF_INET6
		pnl.saddr, pnl.daddr = src.Addr().As16(), dst.Addr().As16()
	}
	binary.BigEndian.PutUint16(pnl.sxport[:2], src.Port())
	binary.BigEndian.PutUint16(pnl.dxport[:2], dst.Port())

	if err := ioctl(fd, _DIOCNATLOOK, unsafe.Pointer(pnl)); err != nil {
		return natLookup{}, err
	}
	rsaddr, rdaddr := netip.AddrFrom16(pnl.rsaddr), netip.AddrFrom16(pnl.rdaddr)
	if pnl.af == syscall.AF_INET {
		rsaddr, rdaddr = netip.AddrFrom4([4]byte(pnl.rsaddr[:4])), netip.AddrFrom4([4]byte(pnl.rdaddr[:4]))
	}
	return natLookup{
		src: netip.AddrPortFrom(rsaddr, binary.BigEndian.Uint16(pnl.rsxport[:2])),
		dst: netip.AddrPortFrom(rdaddr, binary.BigEndian.Uint16(pnl.rdxport[:2])),
	}, nil
}

// addrPort returns the IP address, an IPv4 address unmapped, and the port of a socket address, the result is not valid for anything else.
func addrPort(ip net.IP, port int) netip.AddrPort {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok || port <= 0 || port > 65535 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port))
}

// pfDev returns /dev/pf, which the first lookup opens; every lookup shares it and it stays open for the life of the process. A failure to open it is not kept, the next lookup tries again.
func pfDev() (*os.File, error) {
	if f := pfDevFile.Load(); f != nil {
		return f, nil
	}
	pfDevMu.Lock()
	defer pfDevMu.Unlock()
	if f := pfDevFile.Load(); f != nil {
		return f, nil
	}
	f, err := os.OpenFile("/dev/pf", os.O_RDWR, 0644)
	if err != nil {
		return nil, err
	}
	pfDevFile.Store(f)
	return f, nil
}

var (
	pfDevFile atomic.Pointer[os.File]
	// pfDevMu keeps two first lookups from opening it twice.
	pfDevMu sync.Mutex
)

// https://github.com/apple/darwin-xnu/blob/master/bsd/net/pfvar.h#L1773
type pfioc_natlook struct {
	saddr, daddr, rsaddr, rdaddr        [16]byte
	sxport, dxport, rsxport, rdxport    [4]byte
	af, proto, proto_variant, direction uint8
}

func ioctl(fd uintptr, cmd uintptr, ptr unsafe.Pointer) error {
	if _, _, err := syscall.Syscall(syscall.SYS_IOCTL, fd, cmd, uintptr(ptr)); err != 0 {
		return err
	}
	return nil
}
