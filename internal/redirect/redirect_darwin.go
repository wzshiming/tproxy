package redirect

import (
	"net"

	"github.com/wzshiming/tproxy/internal/redirect/pf"
)

// The rules are managed with the pf(4) packet filter on macOS.

func newRedirector(bypassRoutes []string) (Redirector, error) {
	return pf.New(bypassRoutes)
}

func originalDestination(conn *net.TCPConn) (net.Addr, error) {
	return pf.OriginalDestination(conn)
}
