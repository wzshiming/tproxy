package flowrelay

import (
	"context"
	"net"
)

// loopbackAttempts is how many times dialLoopback connects before it gives up on a port taken.
const loopbackAttempts = 8

// dialTCP is the connect of dialLoopback, which a test replaces.
var dialTCP = (&net.Dialer{}).DialContext

// dialLoopback connects over TCP to address, the helper or the process on loopback. A connect that fails because its
// port is taken connects again, from another port: on loopback both ends of a connection share the table of
// connections, and Windows hands out a port whose connection to address is still in TIME_WAIT on the side of
// address, which closed it first, and fails the connect with WSAEADDRINUSE instead of picking another port.
func dialLoopback(ctx context.Context, address string) (conn net.Conn, err error) {
	for range loopbackAttempts {
		conn, err = dialTCP(ctx, "tcp", address)
		if err == nil || !addrInUse(err) || ctx.Err() != nil {
			return conn, err
		}
	}
	return nil, err
}
