//go:build windows

package bypass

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

// DialContext connects to the address on the named network, "tcp" or "udp"
// with or without a family, from a port of the reserved range. The redirection
// leaves the traffic that leaves from one of them alone.
//
// The port cannot be bound from the Control of a net.Dialer, ConnectEx needs a
// socket that is already bound so the standard library binds one itself as soon
// as the dialer has no local address, and a socket can only be bound once.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return dialReserved(ctx, net.Dialer{Timeout: d.Timeout, Resolver: resolver}, network, address)
}

// dialReserved connects with the dialer from a port of the reserved range.
func dialReserved(ctx context.Context, dialer net.Dialer, network, address string) (net.Conn, error) {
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

// resolver looks up the names a Dialer is asked to connect to, its queries
// leave from a port of the reserved range like the rest of the traffic.
//
// Only the resolver of Go opens its sockets through Dial, the one of the
// system cannot be bound to a port.
var resolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		// The address is the one of a DNS server, it is never a name.
		return dialReserved(ctx, net.Dialer{}, network, address)
	},
}

// ListenPacket opens a packet socket on the named network and address. Port 0
// asks for any port and gets one of the reserved range, the redirection leaves
// what the socket sends alone then. A socket on a port the caller picked is
// only left alone when that port is one of the range.
func (c *ListenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	var config net.ListenConfig
	if port != "" && port != "0" {
		return config.ListenPacket(ctx, network, address)
	}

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
