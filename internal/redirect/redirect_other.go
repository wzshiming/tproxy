//go:build !linux && !darwin && !windows

package redirect

import (
	"fmt"
	"net"
)

func newRedirector(bypassRoutes []string) (Redirector, error) {
	return nil, fmt.Errorf("unsupported yet")
}

func originalDestination(conn *net.TCPConn) (net.Addr, error) {
	return nil, fmt.Errorf("unsupported yet")
}
