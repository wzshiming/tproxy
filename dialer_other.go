//go:build !windows

package tproxy

import (
	"context"
	"net"
)

// DialContext connects to the address on the named network. The traffic of the
// connection is marked, the rules installed by TProxy let marked traffic out
// instead of redirecting it to the proxy again.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: d.Timeout, Control: control}
	return dialer.DialContext(ctx, network, address)
}
