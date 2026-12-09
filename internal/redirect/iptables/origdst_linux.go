package iptables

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
)

// OriginalDestination implements the backend interface of the redirect package.
func (r *Redirector) OriginalDestination(conn *net.TCPConn) (net.Addr, error) {
	return originalDestination(conn)
}

// OriginalPacketDestination implements the backend interface of the redirect
// package, this backend never redirects UDP so it is never called.
func (r *Redirector) OriginalPacketDestination(local, remote *net.UDPAddr) (*net.UDPAddr, error) {
	return nil, errors.ErrUnsupported
}

// originalDestination reads the address the connection was meant to reach
// back with the SO_ORIGINAL_DST socket option.
func originalDestination(conn *net.TCPConn) (net.Addr, error) {
	la, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("failed to get local address")
	}

	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}

	var addr *net.TCPAddr
	var opErr error
	if cerr := raw.Control(func(fd uintptr) {
		addr, opErr = originalDst(fd, la)
	}); cerr != nil {
		return nil, cerr
	}
	if opErr != nil {
		return nil, opErr
	}
	// The kernel answers for every connection it tracks, a connection that
	// was made to the proxy itself gets the address of the proxy back.
	// Forwarding it would connect the proxy to itself, over and over.
	if addr.Port == la.Port && addr.IP.Equal(la.IP) {
		return nil, fmt.Errorf("the connection to %s was not redirected", la)
	}
	return addr, nil
}

func originalDst(fd uintptr, la *net.TCPAddr) (*net.TCPAddr, error) {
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
