package sockets

import (
	"context"
	"errors"
	"net"
	"syscall"
	"time"

	"github.com/wzshiming/tproxy/internal/mark"
)

// portTaken reports a bind that failed because the port is taken.
func portTaken(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.EACCES)
}

// Dial connects to the address on the named network, "tcp" or "udp" with or without a family, waiting at most timeout for it when timeout is not zero. The traffic of the connection carries the TOS value of m and leaves from a port of its reserved ports, the redirection rules let the first out for IPv4 and the second for IPv6, pf matches no TOS there.
func Dial(ctx context.Context, m mark.Mark, timeout time.Duration, network, address string) (net.Conn, error) {
	return dialReserved(ctx, m, net.Dialer{Timeout: timeout, Control: m.Control, Resolver: resolver(m)}, network, address)
}

// resolver returns the resolver of the names Dial is asked to connect to, its queries are marked with m like the rest of the traffic.
//
// Only the resolver of Go opens its sockets through Dial, the one of the system cannot be marked.
func resolver(m mark.Mark) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			// The address is the one of a DNS server, it is never a name.
			return dialReserved(ctx, m, net.Dialer{Control: m.Control}, network, address)
		},
	}
}

// ListenPacket opens a packet socket on the named network and address, what it sends is marked with m like the traffic of a connection of Dial. Port 0 asks for any port and gets one of the reserved ports of m.
//
// A "udp" socket is opened as "udp4", a socket of both families would send its IPv4 datagrams without the mark.
func ListenPacket(ctx context.Context, m mark.Mark, network, address string) (net.PacketConn, error) {
	if network == "udp" {
		network = "udp4"
	}
	return listenReserved(ctx, m, net.ListenConfig{Control: m.Control}, network, address)
}
