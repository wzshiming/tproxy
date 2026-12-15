package divert

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// OriginalDestination implements the backend interface of the redirect package.
func (w *Redirector) OriginalDestination(conn *net.TCPConn) (net.Addr, error) {
	return originalDestination(conn)
}

// PacketFlow implements the backend interface of the redirect package, local is not needed because the reflection keeps the address of the destination as the address the flow comes from. The socket of the client is known by its port alone, whatever address it sends from: the table keeps that address for FlowSource.
func (w *Redirector) PacketFlow(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
	ip, ok := netip.AddrFromSlice(remote.IP)
	if !ok {
		return client, dst, fmt.Errorf("the datagram from %s has no IP address", remote)
	}
	ip = ip.Unmap()
	port, from, ok := redirected.lookup(syscall.IPPROTO_UDP, ip.AsSlice(), uint16(remote.Port))
	if !ok {
		return client, dst, fmt.Errorf("the datagram from %s was not redirected", remote)
	}
	unspecified := netip.IPv4Unspecified()
	if ip.Is6() {
		unspecified = netip.IPv6Unspecified()
	}
	return netip.AddrPortFrom(unspecified, from), netip.AddrPortFrom(ip, port), nil
}

// originalDestination looks the port up in the table the reflection fills, the redirection keeps the address of the destination as the address of the client. A connection that is not in the table was not redirected, it was made to the proxy itself.
func originalDestination(conn *net.TCPConn) (net.Addr, error) {
	ra, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("failed to get client address")
	}
	addr, ok := netip.AddrFromSlice(ra.IP)
	if !ok {
		return nil, fmt.Errorf("the connection from %s has no IP address", ra)
	}
	addr = addr.Unmap()
	port, _, ok := redirected.lookup(syscall.IPPROTO_TCP, addr.AsSlice(), uint16(ra.Port))
	if !ok {
		return nil, fmt.Errorf("the connection from %s was not redirected", ra)
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(addr, port)), nil
}

// FlowSource tells the source of a flow, as the Redirector of the redirect package does. The reflection keeps the address of the destination as the address a flow comes from, the table knows the source of the client: that of the connection by the port the relay sees it come from, and that of a UDP flow by the port of its client and its destination.
func (w *Redirector) FlowSource(network string, client, target netip.AddrPort) (netip.AddrPort, bool) {
	switch network {
	case spec.TCP:
		return redirected.source(syscall.IPPROTO_TCP, client.Addr().Unmap().AsSlice(), client.Port(), 0)
	case spec.UDP:
		return redirected.source(syscall.IPPROTO_UDP, target.Addr().Unmap().AsSlice(), client.Port(), target.Port())
	}
	return netip.AddrPort{}, false
}
