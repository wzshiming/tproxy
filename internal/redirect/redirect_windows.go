package redirect

import (
	"net"

	"github.com/wzshiming/tproxy/internal/redirect/divert"
)

// The traffic is reflected with the WinDivert library on Windows.

func newRedirector(bypassRoutes []string) (Redirector, error) {
	return divert.New(bypassRoutes)
}

func originalDestination(conn *net.TCPConn) (net.Addr, error) {
	return divert.OriginalDestination(conn)
}
