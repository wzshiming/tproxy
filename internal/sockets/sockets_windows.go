//go:build windows

package sockets

import (
	"context"
	"errors"
	"net"
	"syscall"
	"time"

	"github.com/wzshiming/tproxy/internal/mark"
)

// wsaeAddrInUse is WSAEADDRINUSE, the error a bind fails with when the port is already taken, package syscall does not define it.
const wsaeAddrInUse = syscall.Errno(10048)

// portTaken reports a bind that failed because the port is taken, or belongs to a range Windows keeps for itself.
func portTaken(err error) bool {
	return errors.Is(err, wsaeAddrInUse) || errors.Is(err, syscall.WSAEACCES)
}

// Dial connects to the address on the named network, "tcp" or "udp" with or without a family, waiting at most timeout for it when timeout is not zero, from a port of the reserved ports of m. The redirection leaves the traffic that leaves from one of them alone.
func Dial(ctx context.Context, m mark.Mark, timeout time.Duration, network, address string) (net.Conn, error) {
	return dialReserved(ctx, m, net.Dialer{Timeout: timeout, Resolver: resolver(m)}, network, address)
}

// resolver returns the resolver of the names Dial is asked to connect to, its queries leave from a port of the reserved ports of m like the rest of the traffic.
//
// Only the resolver of Go opens its sockets through Dial, the one of the system cannot be bound to a port.
func resolver(m mark.Mark) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			// The address is the one of a DNS server, it is never a name.
			return dialReserved(ctx, m, net.Dialer{}, network, address)
		},
	}
}

// ListenPacket opens a packet socket on the named network and address. Port 0 asks for any port and gets one of the reserved ports of m, the redirection leaves what the socket sends alone then. A socket on a port the caller picked is only left alone when that port is one of the range.
func ListenPacket(ctx context.Context, m mark.Mark, network, address string) (net.PacketConn, error) {
	return listenReserved(ctx, m, net.ListenConfig{}, network, address)
}
