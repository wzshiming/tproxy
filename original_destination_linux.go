package tproxy

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

const (
	ip4tSoOriginalDst   = 0x50
	ip6tSoOriginalDst   = 0x50
	sizeofSockaddrInet  = 0x10
	sizeofSockaddrInet6 = 0x1c

	// proxyMark marks the traffic of the proxy itself so iptables can let it pass.
	proxyMark = 0x2e
)

// control marks the traffic of the proxy itself, the iptables rules installed
// by TProxy let marked traffic out instead of redirecting it to the proxy
// again.
func control(network, address string, c syscall.RawConn) error {
	var err error
	if cerr := c.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, proxyMark)
	}); cerr != nil {
		return cerr
	}
	return err
}

// originalDestination returns the address the client wanted to reach before the
// connection was redirected to the proxy.
func originalDestination(conn *net.TCPConn) (net.Addr, error) {
	la, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("failed to get local address")
	}

	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}

	var addr net.Addr
	var opErr error
	if cerr := raw.Control(func(fd uintptr) {
		addr, opErr = originalDst(fd, la)
	}); cerr != nil {
		return nil, cerr
	}
	return addr, opErr
}

func originalDst(fd uintptr, la *net.TCPAddr) (net.Addr, error) {
	var level, name int
	var b []byte
	if la.IP.To4() != nil {
		level = syscall.IPPROTO_IP
		name = ip4tSoOriginalDst
		b = make([]byte, sizeofSockaddrInet)
	} else if la.IP.To16() != nil {
		level = syscall.IPPROTO_IPV6
		name = ip6tSoOriginalDst
		b = make([]byte, sizeofSockaddrInet6)
	} else {
		return nil, fmt.Errorf("the connection to %s has no known address family", la)
	}

	l := uint32(len(b))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, uintptr(level), uintptr(name),
		uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&l)), 0)
	if errno != 0 {
		return nil, errno
	}

	od := new(net.TCPAddr)
	switch len(b) {
	case sizeofSockaddrInet:
		od.IP = make(net.IP, net.IPv4len)
		copy(od.IP, b[4:8])
		od.Port = int(b[2])<<8 + int(b[3])
	case sizeofSockaddrInet6:
		od.IP = make(net.IP, net.IPv6len)
		copy(od.IP, b[8:24])
		od.Port = int(b[2])<<8 + int(b[3])
	default:
		return nil, errors.New("invalid address length")
	}

	return od, nil
}
