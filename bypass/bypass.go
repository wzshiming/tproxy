// Package bypass opens the sockets of the program that serves the redirected traffic, and keeps them out of the redirection. A socket that is opened any other way while the traffic of the machine is redirected is captured like the socket of any other program, and what the proxy sends on behalf of a client would come back to the proxy, over and over.
//
// How a socket is told apart is its Mark, and depends on the platform: Linux sets the value of the Mark as the mark of the socket, macOS sets it as a byte of the IP header of what it sends and binds the socket to a port of the reserved ports of the Mark, which is what tells its IPv6 traffic apart, and Windows, which has no mark, binds it to such a port alone. The redirection has to be installed with the same Mark, see tproxy.Config.
//
// A socket of this package stays out of the redirection of both address families.
package bypass

import (
	"context"
	"net"
	"time"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/sockets"
)

// Mark is how the sockets of this package are told apart from the traffic that is redirected, the zero Mark is DefaultMark.
type Mark = mark.Mark

// DefaultMark is the Mark of the zero Mark: the value 0x2e and the reserved ports 40000 to 44999.
var DefaultMark = mark.Default

// Dialer dials the connections the redirection leaves alone.
//
// A name is looked up with the resolver of Go over sockets that are left alone as well, the queries of the resolver of the system could be redirected to the DNS relay, which may be waiting for this very connection.
type Dialer struct {
	// Timeout is the longest a connection may take to be established, zero waits as long as the operating system does.
	Timeout time.Duration
	// Mark tells the connections apart, it has to be the Mark of the redirection.
	Mark Mark
}

// NewDialer returns a Dialer without a timeout.
func NewDialer() *Dialer {
	return &Dialer{}
}

// DialContext connects to the address on the named network, "tcp" or "udp" with or without a family, with a socket the redirection leaves alone.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return sockets.Dial(ctx, d.Mark, d.Timeout, network, address)
}

// ListenConfig opens the packet sockets the redirection leaves alone.
type ListenConfig struct {
	// Mark tells the sockets apart, it has to be the Mark of the redirection.
	Mark Mark
}

// NewListenConfig returns a ListenConfig.
func NewListenConfig() *ListenConfig {
	return &ListenConfig{}
}

// ListenPacket opens a packet socket on the named network and address whose datagrams the redirection leaves alone. A "udp" socket is opened as "udp4" on Linux and macOS, a socket of both families would send its IPv4 datagrams without the mark on some platforms. On macOS and Windows port 0 asks for any port and gets one of the reserved ports of the Mark; a socket on a port the caller picked is only left alone there when that port is one of them.
func (c *ListenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return sockets.ListenPacket(ctx, c.Mark, network, address)
}
