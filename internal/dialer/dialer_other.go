//go:build !windows

package dialer

import (
	"context"
	"net"

	"github.com/wzshiming/tproxy/internal/mark"
)

// DialContext connects to the address on the named network. The traffic of the
// connection is marked, the redirection rules let marked traffic out instead of
// sending it to the proxy again.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: d.Timeout, Control: mark.Control, Resolver: resolver}
	return dialer.DialContext(ctx, network, address)
}

// resolver looks up the names the proxy itself has to resolve, the one of the
// upstream proxy for one. Its queries are marked like the rest of the traffic
// of the proxy. A query that was redirected to the DNS relay would be sent on
// through the upstream proxy, whose name is the one being looked up.
//
// Only the resolver of Go opens its sockets through Dial, the one of the
// system cannot be marked.
var resolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		dialer := net.Dialer{Control: mark.Control}
		return dialer.DialContext(ctx, network, address)
	},
}

// ListenPacket opens a packet connection on the named network, its traffic is
// marked like the one of DialContext.
func (d *Dialer) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	// A network without a family gives a socket of both families, and the mark
	// of such a socket never reaches the IPv4 header of what it sends.
	if network == "udp" {
		network = "udp4"
	}
	config := net.ListenConfig{Control: mark.Control}
	return config.ListenPacket(ctx, network, address)
}
