// Package proxy reaches a destination through an upstream SOCKS5 or HTTP
// proxy.
package proxy

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/wzshiming/socks5"
)

// dialTimeout is how long a connection may take to be established when the
// caller does not set a deadline of its own.
const dialTimeout = 30 * time.Second

// Dialer opens the connection to the destination a client asked for. A "udp"
// network gives back a connection that carries datagrams, one write is one
// datagram.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// PacketDialer opens the packet connections a dialer needs of its own, the
// SOCKS5 dialer sends the datagrams of a UDP association over one.
type PacketDialer interface {
	ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error)
}

// NewDialer returns the dialer that reaches its destination through the
// upstream proxy at rawURL, socks5://host:port or http://host:port, the
// credentials may be given as socks5://user:password@host:port. The port
// defaults to 1080 for a SOCKS5 proxy and to 80 for a HTTP proxy.
// A HTTP proxy is spoken to in the clear, https:// is refused instead of
// sending the credentials unencrypted to a proxy that expects TLS.
// forward opens the connections to the proxy itself, an empty rawURL returns
// forward unchanged.
// Only a SOCKS5 proxy carries UDP, it does so with a UDP association.
func NewDialer(rawURL string, forward Dialer) (Dialer, error) {
	if rawURL == "" {
		return forward, nil
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy %q: %w", rawURL, err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("invalid proxy %q: no host", rawURL)
	}

	switch u.Scheme {
	case "socks5", "socks5h":
		dialer, err := socks5.NewDialer(rawURL)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy %q: %w", rawURL, err)
		}
		dialer.Timeout = dialTimeout
		dialer.ProxyDial = forward.DialContext
		if packet, ok := forward.(PacketDialer); ok {
			dialer.ProxyPacketDial = packet.ListenPacket
		}
		return dialer, nil
	case "http":
		return newHTTPDialer(u, forward), nil
	default:
		return nil, fmt.Errorf("invalid proxy %q: unsupported scheme %q", rawURL, u.Scheme)
	}
}

// SupportsUDP reports whether the upstream proxy at rawURL carries UDP, an
// empty rawURL connects directly and always does.
func SupportsUDP(rawURL string) bool {
	if rawURL == "" {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return u.Scheme == "socks5" || u.Scheme == "socks5h"
}
