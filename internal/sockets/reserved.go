//go:build windows || darwin

package sockets

import (
	"context"
	"fmt"
	"net"
	"strconv"

	"github.com/wzshiming/tproxy/internal/mark"
)

// bindAttempts is how often another port is tried when the one that was picked cannot be bound.
const bindAttempts = 128

// dialReserved connects with the dialer from a port of the reserved range.
//
// The port cannot be bound from the Control of a net.Dialer: on Windows ConnectEx needs a socket that is already bound, so the standard library binds one itself as soon as the dialer has no local address, and a socket can only be bound once.
func dialReserved(ctx context.Context, dialer net.Dialer, network, address string) (net.Conn, error) {
	var err error
	for range bindAttempts {
		dialer.LocalAddr = mark.LocalAddr(network)

		var conn net.Conn
		conn, err = dialer.DialContext(ctx, network, address)
		if err == nil {
			return conn, nil
		}
		// The port is held by another connection, or it belongs to a range the system keeps for itself, another one may still be free.
		if !portTaken(err) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("bypass: bind a local port between %d and %d: %w", mark.ReservedPortLow, mark.ReservedPortHigh, err)
}

// listenReserved opens a packet socket with config on the named network and address. Port 0 asks for any port and gets one of the reserved range, the redirection leaves what the socket sends alone then. A socket on a port the caller picked is only left alone when that port is one of the range.
func listenReserved(ctx context.Context, config net.ListenConfig, network, address string) (net.PacketConn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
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
		if !portTaken(err) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("bypass: bind a local port between %d and %d: %w", mark.ReservedPortLow, mark.ReservedPortHigh, err)
}

func portOf(addr net.Addr) int {
	if udp, ok := addr.(*net.UDPAddr); ok {
		return udp.Port
	}
	return 0
}
