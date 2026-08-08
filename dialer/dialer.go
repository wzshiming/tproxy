// Package dialer opens the connections the proxy makes on behalf of a client
// and keeps their traffic out of the redirection. Without it the proxy would
// send its own connections back to itself.
package dialer

import (
	"context"
	"net"
	"time"
)

// ContextDialer opens the connection to the destination a client asked for.
type ContextDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Dialer opens the connections the proxy makes on behalf of a client.
type Dialer struct {
	// Timeout is the longest a connection may take to be established, zero
	// waits as long as the operating system does.
	Timeout time.Duration
}

// Dial connects to the address on the named network.
func (d *Dialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}
