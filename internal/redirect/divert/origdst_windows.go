package divert

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// OriginalDestination implements the backend interface of the redirect package.
func (w *Redirector) OriginalDestination(conn *net.TCPConn) (net.Addr, error) {
	return originalDestination(conn)
}

// PacketFlow implements the backend interface of the redirect package, local
// is not needed because the reflection keeps the address of the destination
// as the address the flow comes from. The socket of the client is known by its
// port, the address it sends from is not kept.
func (w *Redirector) PacketFlow(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
	ip, ok := netip.AddrFromSlice(remote.IP.To4())
	if !ok {
		return client, dst, fmt.Errorf("the datagram from %s is not IPv4", remote)
	}
	addr := ip.As4()
	port, from, ok := redirected.lookup(syscall.IPPROTO_UDP, addr[:], uint16(remote.Port))
	if !ok {
		return client, dst, fmt.Errorf("the datagram from %s was not redirected", remote)
	}
	return netip.AddrPortFrom(netip.IPv4Unspecified(), from), netip.AddrPortFrom(ip, port), nil
}

// originalDestination looks the port up in the table the reflection fills, the
// redirection keeps the address of the destination as the address of the client.
// A connection that is not in the table was not redirected, it was made to
// the proxy itself.
func originalDestination(conn *net.TCPConn) (net.Addr, error) {
	ra, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("failed to get client address")
	}
	ip := ra.IP.To4()
	if ip == nil {
		return nil, fmt.Errorf("the connection from %s is not IPv4", ra)
	}
	port, _, ok := redirected.lookup(syscall.IPPROTO_TCP, ip, uint16(ra.Port))
	if !ok {
		return nil, fmt.Errorf("the connection from %s was not redirected", ra)
	}
	return &net.TCPAddr{IP: ip, Port: int(port)}, nil
}
