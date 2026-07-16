//go:build windows

package tproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
)

const (
	// reservedPortLow and reservedPortHigh bound the local ports the proxy
	// binds its own connections to. Windows has no mark that could be set on a
	// socket, so the port is what tells the traffic of the proxy apart from
	// the traffic of a client, see the filter in tproxy_windows.go. The range
	// is below the ports Windows hands out on its own, 49152 and above, so it
	// never holds the port of a client.
	reservedPortLow  = 40000
	reservedPortHigh = 44999

	// bindAttempts is how often another port is tried when the one that was
	// picked cannot be bound.
	bindAttempts = 128

	// wsaeAddrInUse is WSAEADDRINUSE, the error a bind fails with when the
	// port is already taken, package syscall does not define it.
	wsaeAddrInUse = syscall.Errno(10048)
)

// DialContext connects to the address on the named network from a port of the
// reserved range, the rules installed by TProxy leave the traffic that leaves
// from one of them alone.
//
// The port cannot be bound from the Control of a net.Dialer, ConnectEx needs a
// socket that is already bound so the standard library binds one itself as soon
// as the dialer has no local address, and a socket can only be bound once.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: d.Timeout}

	var err error
	for range bindAttempts {
		dialer.LocalAddr = reservedAddr(network)

		var conn net.Conn
		conn, err = dialer.DialContext(ctx, network, address)
		if err == nil {
			return conn, nil
		}
		// The port is held by another connection, or it belongs to a range
		// Windows keeps for itself, another one may still be free.
		if !errors.Is(err, wsaeAddrInUse) && !errors.Is(err, syscall.WSAEACCES) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("failed to bind a local port between %d and %d: %w", reservedPortLow, reservedPortHigh, err)
}

// reservedAddr returns the next local address of the reserved range, a network
// without ports needs no address of its own.
func reservedAddr(network string) net.Addr {
	switch network {
	case "tcp", "tcp4", "tcp6":
		return &net.TCPAddr{Port: nextReservedPort()}
	case "udp", "udp4", "udp6":
		return &net.UDPAddr{Port: nextReservedPort()}
	}
	return nil
}

var reservedPortSeq atomic.Uint32

func nextReservedPort() int {
	const size = reservedPortHigh - reservedPortLow + 1
	return reservedPortLow + int(reservedPortSeq.Add(1)%size)
}
