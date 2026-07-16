// Package proxy reaches a destination through an upstream SOCKS5 or HTTP
// proxy.
package proxy

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// dialTimeout is how long a connection may take to be established when the
// caller does not set a deadline of its own.
const dialTimeout = 30 * time.Second

// Dialer opens the connection to the destination a client asked for.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// NewDialer returns the dialer that reaches its destination through the
// upstream proxy at rawURL, socks5://host:port or http://host:port, the
// credentials may be given as socks5://user:password@host:port.
// forward opens the connections to the proxy itself, a nil forward dials them
// directly, and an empty rawURL returns forward unchanged.
func NewDialer(rawURL string, forward Dialer) (Dialer, error) {
	if forward == nil {
		forward = &net.Dialer{Timeout: dialTimeout}
	}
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

	dialer, err := xproxy.FromURL(u, forwardDialer{forward})
	if err != nil {
		return nil, fmt.Errorf("invalid proxy %q: %w", rawURL, err)
	}
	contextDialer, ok := dialer.(Dialer)
	if !ok {
		return nil, fmt.Errorf("the proxy %q does not support contexts", rawURL)
	}
	return contextDialer, nil
}

// forwardDialer adds the Dial method golang.org/x/net/proxy asks for.
type forwardDialer struct {
	Dialer
}

func (d forwardDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}
