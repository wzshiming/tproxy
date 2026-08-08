package redirect

import (
	"net"

	"github.com/wzshiming/tproxy/internal/redirect/iptables"
)

// The rules are managed with iptables(8) on Linux.

func newRedirector(bypassRoutes []string) (Redirector, error) {
	return iptables.New(bypassRoutes)
}

func originalDestination(conn *net.TCPConn) (net.Addr, error) {
	return iptables.OriginalDestination(conn)
}
