//go:build windows || darwin

package bypass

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
	if port < mark.ReservedPortLow || port > mark.ReservedPortHigh {
		t.Fatalf("the socket is on %v, want a port from %d to %d", addr, mark.ReservedPortLow, mark.ReservedPortHigh)
	}
}
