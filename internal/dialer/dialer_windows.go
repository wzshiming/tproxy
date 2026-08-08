//go:build windows

package dialer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"syscall"

	"github.com/wzshiming/tproxy/internal/mark"
)

const (
	// bindAttempts is how often another port is tried when the one that was
	// picked cannot be bound.
	bindAttempts = 128

	// wsaeAddrInUse is WSAEADDRINUSE, the error a bind fails with when the
	// port is already taken, package syscall does not define it.
	wsaeAddrInUse = syscall.Errno(10048)
)

// DialContext connects to the address on the named network from a port of the
// reserved range, the redirection rules leave the traffic that leaves from one
// of them alone.
//
// The port cannot be bound from the Control of a net.Dialer, ConnectEx needs a
// socket that is already bound so the standard library binds one itself as soon
// as the dialer has no local address, and a socket can only be bound once.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: d.Timeout}

	var err error
	for range bindAttempts {
		dialer.LocalAddr = mark.LocalAddr(network)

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
	return nil, fmt.Errorf("failed to bind a local port between %d and %d: %w", mark.ReservedPortLow, mark.ReservedPortHigh, err)
}

// ListenPacket opens a packet connection on a port of the reserved range, the
// caller asks for any port and gets one the redirection rules leave alone.
func (d *Dialer) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if port != "" && port != "0" {
		// The caller wants a port of its own, it is not the proxy asking for one
		// of the reserved range.
		var config net.ListenConfig
		return config.ListenPacket(ctx, network, address)
	}

	var config net.ListenConfig
	for range bindAttempts {
		local := mark.LocalAddr(network)
		if local == nil {
			return config.ListenPacket(ctx, network, address)
		}

		var conn net.PacketConn
		conn, err = config.ListenPacket(ctx, network, net.JoinHostPort(host, strconv.Itoa(portOf(local))))
		if err == nil {
			return conn, nil
		}
		if !errors.Is(err, wsaeAddrInUse) && !errors.Is(err, syscall.WSAEACCES) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("failed to bind a local port between %d and %d: %w", mark.ReservedPortLow, mark.ReservedPortHigh, err)
}

func portOf(addr net.Addr) int {
	if udp, ok := addr.(*net.UDPAddr); ok {
		return udp.Port
	}
	return 0
}
