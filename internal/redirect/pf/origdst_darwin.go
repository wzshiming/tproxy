package pf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"unsafe"
)

const (
	// https://github.com/apple/darwin-xnu/blob/master/bsd/net/pfvar.h#L158
	_PF_OUT = 2
	// https://github.com/apple/darwin-xnu/blob/master/bsd/net/pfvar.h#L2096
	_DIOCNATLOOK = 3226747927

	// The UDP states of pf are keyed by how strictly they filter the external
	// address, see pf_state_compare_lan_ext.
	_PF_EXTFILTER_APD = 1
	_PF_EXTFILTER_AD  = 2
	_PF_EXTFILTER_EI  = 3
)

// udpExtFilters are the variants a UDP lookup has to try, the rule that created
// the state picked one and it cannot be read back, pf_test_state_udp tries them
// all the same way.
var udpExtFilters = [...]uint8{_PF_EXTFILTER_APD, _PF_EXTFILTER_AD, _PF_EXTFILTER_EI}

// OriginalDestination implements the backend interface of the redirect package.
func (pf *Redirector) OriginalDestination(conn *net.TCPConn) (net.Addr, error) {
	return originalDestination(conn)
}

// OriginalPacketDestination implements the backend interface of the redirect
// package, pf keeps the state of a translated UDP flow just like a TCP one.
func (pf *Redirector) OriginalPacketDestination(local, remote *net.UDPAddr) (*net.UDPAddr, error) {
	// The rdr rules translate to localHost whatever address the relay is bound
	// to, the address of a wildcard socket would find no state.
	dst := net.ParseIP(localHost)

	var err error
	for _, variant := range udpExtFilters {
		var ip net.IP
		var port int
		ip, port, err = natLook(syscall.IPPROTO_UDP, variant, remote.IP, remote.Port, dst, local.Port)
		if err == nil {
			return &net.UDPAddr{IP: ip, Port: port}, nil
		}
	}
	return nil, fmt.Errorf("pf has no state for the datagram from %s: %w", remote, err)
}

// originalDestination reads the address back from the state pf keeps for the
// translated connection.
func originalDestination(conn *net.TCPConn) (net.Addr, error) {
	ra, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("failed to get client address")
	}
	la, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("failed to get local address")
	}

	ip, port, err := natLook(syscall.IPPROTO_TCP, 0, ra.IP, ra.Port, la.IP, la.Port)
	if err != nil {
		return nil, err
	}
	return &net.TCPAddr{IP: ip, Port: port}, nil
}

// natLook asks pf which address the flow from src to dst was translated away
// from. variant only matters for UDP, it selects the state to look for.
func natLook(proto, variant uint8, srcIP net.IP, srcPort int, dstIP net.IP, dstPort int) (net.IP, int, error) {
	f, err := getDevFd()
	if err != nil {
		return nil, 0, err
	}
	fd := f.Fd()

	pnl := new(pfioc_natlook)
	pnl.direction = _PF_OUT
	pnl.proto = proto
	pnl.proto_variant = variant

	if srcIP.To4() != nil {
		copy(pnl.saddr[:4], srcIP.To4())
		copy(pnl.daddr[:4], dstIP.To4())
		pnl.af = syscall.AF_INET
	} else if srcIP.To16() != nil {
		copy(pnl.saddr[:], srcIP)
		copy(pnl.daddr[:], dstIP)
		pnl.af = syscall.AF_INET6
	} else {
		return nil, 0, fmt.Errorf("the traffic from %s has no known address family", srcIP)
	}

	binary.BigEndian.PutUint16(pnl.sxport[:2], uint16(srcPort))
	binary.BigEndian.PutUint16(pnl.dxport[:2], uint16(dstPort))

	if err := ioctl(fd, _DIOCNATLOOK, unsafe.Pointer(pnl)); err != nil {
		return nil, 0, err
	}

	var ip net.IP
	if pnl.af == syscall.AF_INET {
		ip = make(net.IP, net.IPv4len)
		copy(ip, pnl.rdaddr[:4])
	} else {
		ip = make(net.IP, net.IPv6len)
		copy(ip, pnl.rdaddr[:])
	}
	return ip, int(binary.BigEndian.Uint16(pnl.rdxport[:2])), nil
}

// pfDev is the opened /dev/pf, it is shared by every lookup and stays open
// for the life of the process.
var (
	pfDev   *os.File
	pfDevMu sync.Mutex
)

func getDevFd() (*os.File, error) {
	const pfDevPath = "/dev/pf"
	pfDevMu.Lock()
	defer pfDevMu.Unlock()
	if pfDev == nil {
		f, err := os.OpenFile(pfDevPath, os.O_RDWR, 0644)
		if err != nil {
			return nil, err
		}
		pfDev = f
	}
	return pfDev, nil
}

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
