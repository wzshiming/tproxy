//go:build !windows && !darwin

package sockets

import (
	"context"
	"net"
	"time"

	"github.com/wzshiming/tproxy/internal/mark"
)

// Dial connects to the address on the named network, "tcp" or "udp" with or without a family, waiting at most timeout for it when timeout is not zero. The traffic of the connection is marked with m, the redirection rules let marked traffic out instead of sending it to the proxy.
func Dial(ctx context.Context, m mark.Mark, timeout time.Duration, network, address string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: timeout, Control: m.Control, Resolver: resolver(m)}
	return dialer.DialContext(ctx, network, address)
}

// resolver returns the resolver of the names Dial is asked to connect to, its queries are marked with m like the rest of the traffic.
//
// Only the resolver of Go opens its sockets through Dial, the one of the system cannot be marked.
func resolver(m mark.Mark) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			// The address is the one of a DNS server, it is never a name.
			dialer := net.Dialer{Control: m.Control}
			return dialer.DialContext(ctx, network, address)
		},
	}
}

// ListenPacket opens a packet socket on the named network and address, what it sends is marked with m like the traffic of a connection of Dial.
//
// A "udp" socket is opened as "udp4", a socket of both families would send its IPv4 datagrams without the mark on some platforms.
func ListenPacket(ctx context.Context, m mark.Mark, network, address string) (net.PacketConn, error) {
	if network == "udp" {
		network = "udp4"
	}
	config := net.ListenConfig{Control: m.Control}
	return config.ListenPacket(ctx, network, address)
}
