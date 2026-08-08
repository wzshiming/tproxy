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
)

// OriginalDestination implements the backend interface of the redirect package.
func (pf *Redirector) OriginalDestination(conn *net.TCPConn) (net.Addr, error) {
	return OriginalDestination(conn)
}

// OriginalDestination reads the address back from the state pf keeps for the
// translated connection.
func OriginalDestination(conn *net.TCPConn) (net.Addr, error) {
	ra, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("failed to get client address")
	}
	la, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("failed to get local address")
	}

	f, err := getDevFd()
	if err != nil {
		return nil, err
	}
	fd := f.Fd()

	pnl := new(pfioc_natlook)
	pnl.direction = _PF_OUT
	pnl.proto = syscall.IPPROTO_TCP

	if ra.IP.To4() != nil {
		copy(pnl.saddr[:4], ra.IP.To4())
		copy(pnl.daddr[:4], la.IP.To4())
		pnl.af = syscall.AF_INET
	} else if ra.IP.To16() != nil {
		copy(pnl.saddr[:], ra.IP)
		copy(pnl.daddr[:], la.IP)
		pnl.af = syscall.AF_INET6
	} else {
		return nil, fmt.Errorf("the connection from %s has no known address family", ra)
	}

	binary.BigEndian.PutUint16(pnl.sxport[:2], uint16(ra.Port))
	binary.BigEndian.PutUint16(pnl.dxport[:2], uint16(la.Port))

	if err := ioctl(fd, _DIOCNATLOOK, unsafe.Pointer(pnl)); err != nil {
		return nil, err
	}

	od := &net.TCPAddr{Port: int(binary.BigEndian.Uint16(pnl.rdxport[:2]))}
	if pnl.af == syscall.AF_INET {
		od.IP = make(net.IP, net.IPv4len)
		copy(od.IP, pnl.rdaddr[:4])
	} else {
		od.IP = make(net.IP, net.IPv6len)
		copy(od.IP, pnl.rdaddr[:])
	}

	return od, nil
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
