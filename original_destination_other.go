//go:build !linux && !darwin && !windows

package tproxy

import (
	"fmt"
	"net"
	"syscall"
)

// control does nothing on this platform.
func control(network, address string, c syscall.RawConn) error {
	return nil
}

// originalDestination is not supported on this platform.
func originalDestination(conn *net.TCPConn) (net.Addr, error) {
	return nil, fmt.Errorf("unsupported yet")
}
