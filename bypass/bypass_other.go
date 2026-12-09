//go:build !windows

package bypass

import (
	"context"
	"net"

	"github.com/wzshiming/tproxy/internal/mark"
)

// DialContext connects to the address on the named network, "tcp" or "udp"
// with or without a family. The traffic of the connection is marked, the
// redirection rules let marked traffic out instead of sending it to the proxy.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: d.Timeout, Control: mark.Control, Resolver: resolver}
	return dialer.DialContext(ctx, network, address)
}

// resolver looks up the names a Dialer is asked to connect to, its queries are
// marked like the rest of the traffic.
//
// Only the resolver of Go opens its sockets through Dial, the one of the
// system cannot be marked.
var resolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		// The address is the one of a DNS server, it is never a name.
		dialer := net.Dialer{Control: mark.Control}
		return dialer.DialContext(ctx, network, address)
	},
}

// ListenPacket opens a packet socket on the named network and address, what it
// sends is marked like the traffic of a connection of DialContext.
//
// A "udp" socket is opened as "udp4", a socket of both families would send
// its IPv4 datagrams without the mark on some platforms.
func (c *ListenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	if network == "udp" {
		network = "udp4"
	}
	config := net.ListenConfig{Control: mark.Control}
	return config.ListenPacket(ctx, network, address)
}
