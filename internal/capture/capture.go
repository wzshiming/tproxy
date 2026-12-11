// Package capture is the left side of the proxy: it turns the connections and the datagrams the packet filter redirected to a local listener and socket into the flows of package netflow, and serves every one with a netflow.Handler, the right side.
package capture

import (
	"context"
	"log"
	"net"
	"net/netip"
	"time"
)

const (
	// defaultAnswerTimeout is how long a handler may leave a TCP flow unanswered.
	defaultAnswerTimeout = 30 * time.Second

	// maxRetryDelay is the longest a capture waits before it accepts or reads again after a failure.
	maxRetryDelay = time.Second
)

// retry waits before a capture tries again after a failure that is not the end of its listener or socket, longer after every failure in a row. It reports false when ctx is done first.
func retry(ctx context.Context, logger *log.Logger, delay *time.Duration, what string, err error) bool {
	*delay = min(max(2**delay, 5*time.Millisecond), maxRetryDelay)
	logf(logger, "failed to %s: %v, retrying in %s", what, err, *delay)
	select {
	case <-time.After(*delay):
		return true
	case <-ctx.Done():
		return false
	}
}

func logf(logger *log.Logger, format string, args ...any) {
	if logger != nil {
		logger.Printf(format, args...)
	}
}

// unmap returns an IPv4 address that is written as an IPv6 address as the IPv4 address it is, the same address has to name the same flow.
func unmap(addr netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

// addrPortOf returns addr as an AddrPort, the zero AddrPort for an address that is no IP address and port.
func addrPortOf(addr net.Addr) netip.AddrPort {
	switch addr := addr.(type) {
	case *net.TCPAddr:
		return unmap(addr.AddrPort())
	case *net.UDPAddr:
		return unmap(addr.AddrPort())
	case nil:
		return netip.AddrPort{}
	}
	from, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}
	}
	return unmap(from)
}
