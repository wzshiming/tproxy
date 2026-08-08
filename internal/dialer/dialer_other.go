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
	dialer := net.Dialer{Timeout: d.Timeout, Control: mark.Control}
	return dialer.DialContext(ctx, network, address)
}
