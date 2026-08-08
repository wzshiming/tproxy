package divert

import (
	"errors"
	"fmt"
	"net"
	"syscall"
)

// OriginalDestination implements the backend interface of the redirect package.
func (w *Redirector) OriginalDestination(conn *net.TCPConn) (net.Addr, error) {
	return originalDestination(conn)
}

// originalDestination looks the port up in the table the reflection fills, the
// redirection keeps the address of the destination as the address of the client.
func originalDestination(conn *net.TCPConn) (net.Addr, error) {
	ra, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("failed to get client address")
	}
	ip := ra.IP.To4()
	if ip == nil {
		return nil, fmt.Errorf("the connection from %s is not IPv4", ra)
	}
	port, ok := redirected.lookup(syscall.IPPROTO_TCP, ip, uint16(ra.Port))
	if !ok {
		return nil, fmt.Errorf("the connection from %s was not redirected", ra)
	}
	return &net.TCPAddr{IP: ip, Port: int(port)}, nil
}
