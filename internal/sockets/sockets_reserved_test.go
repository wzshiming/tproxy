//go:build windows || darwin

package sockets

import (
	"net"
	"testing"

	"github.com/wzshiming/tproxy/internal/mark"
)

func requireMark(*testing.T) {}

// left checks that the socket of conn is bound to a port of the reserved range, which the rules let out.
func left(t *testing.T, conn any) {
	t.Helper()
	addr := conn.(interface{ LocalAddr() net.Addr }).LocalAddr()
	var port int
	switch addr := addr.(type) {
	case *net.TCPAddr:
		port = addr.Port
	case *net.UDPAddr:
		port = addr.Port
	}
	if !mark.Default.Ports.Contains(uint16(port)) {
		t.Fatalf("the socket is on %v, want a port of %v", addr, mark.Default.Ports)
	}
}
