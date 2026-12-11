package iptables

import (
	"errors"
	"fmt"
	"net"
	"slices"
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

// originalDestination reads the address the connection was meant to reach back with the SO_ORIGINAL_DST socket option.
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
	// The kernel answers for every connection it tracks, a connection that was made to the proxy itself gets the address of the proxy back. Forwarding it would connect the proxy to itself, over and over.
	if addr.Port == la.Port && addr.IP.Equal(la.IP) {
		return nil, fmt.Errorf("the connection to %s was not redirected", la)
	}
	return addr, nil
}

// originalDst reads the address a connection of the socket fd, whose local address is la, was meant to reach. The kernel writes it as a struct sockaddr_in or sockaddr_in6 into a buffer of the size the caller gives, at least the size of the address. The syscall package reads no option of those types, it reads one into a struct as large or larger: getsockopt is no system call of its own on every architecture, linux/386 makes it with socketcall, which a call by its number cannot.
func originalDst(fd uintptr, la *net.TCPAddr) (*net.TCPAddr, error) {
	var b []byte
	od := new(net.TCPAddr)
	switch {
	case la.IP.To4() != nil:
		// A struct ipv6_mreq starts with the 16 bytes of a struct sockaddr_in.
		mreq, err := syscall.GetsockoptIPv6Mreq(int(fd), syscall.IPPROTO_IP, ip4tSoOriginalDst)
		if err != nil {
			return nil, err
		}
		b = mreq.Multiaddr[:sizeofSockaddrInet]
		od.IP = net.IP(slices.Clone(b[4:8]))
	case la.IP.To16() != nil:
		// A struct ip6_mtuinfo starts with a struct sockaddr_in6.
		info, err := syscall.GetsockoptIPv6MTUInfo(int(fd), syscall.IPPROTO_IPV6, ip6tSoOriginalDst)
		if err != nil {
			return nil, err
		}
		b = unsafe.Slice((*byte)(unsafe.Pointer(&info.Addr)), sizeofSockaddrInet6)
		od.IP = net.IP(slices.Clone(b[8:24]))
	default:
		return nil, fmt.Errorf("the connection to %s has no known address family", la)
	}
	// The port is in network byte order behind the family.
	od.Port = int(b[2])<<8 + int(b[3])
	return od, nil
}
