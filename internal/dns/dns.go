// Package dns forwards the DNS queries that were redirected to a local relay
// to an upstream server.
package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"time"
)

const (
	bufferSize  = 4096
	timeout     = 10 * time.Second
	maxInFlight = 256

	// maxReadDelay is the longest the relay waits before it reads again after
	// a failure.
	maxReadDelay = time.Second
)

// Dialer opens the connection to the upstream server.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Server answers the DNS queries that were redirected to it by forwarding them
// to the upstream server.
type Server struct {
	// Upstream is the address of the DNS server, host:port.
	Upstream string

	// Dialer opens the connection to the upstream server, it has to keep the
	// traffic of the proxy out of the redirection, as a bypass.Dialer does, so
	// the queries are not redirected back to the relay.
	Dialer Dialer

	// OverTCP forwards the queries over TCP instead of UDP, use it when the
	// dialer goes through a proxy, which may not carry UDP at all.
	OverTCP bool

	// Logger reports the queries that could not be answered, it may be nil.
	Logger *log.Logger
}

// Serve answers the queries received on pc until the context is done, it
// returns nil then, and the error that closed pc otherwise.
func (r *Server) Serve(ctx context.Context, pc net.PacketConn) error {
	stop := context.AfterFunc(ctx, func() { pc.Close() })
	defer stop()

	tokens := make(chan struct{}, maxInFlight)
	buf := make([]byte, bufferSize)
	var delay time.Duration
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Anything else passes, the queries of the machine keep being
			// redirected to this relay, giving up would leave them unanswered.
			delay = min(max(2*delay, 5*time.Millisecond), maxReadDelay)
			r.logf("failed to read a DNS query: %v, retrying in %s", err, delay)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return nil
			}
			continue
		}
		delay = 0

		select {
		case tokens <- struct{}{}:
		default:
			// Too many queries in flight, the client retries on its own.
			continue
		}

		query := make([]byte, n)
		copy(query, buf[:n])

		go func() {
			defer func() { <-tokens }()

			response, err := r.Exchange(ctx, query)
			if err != nil {
				if ctx.Err() == nil {
					r.logf("failed to forward a DNS query: %v", err)
				}
				return
			}
			if _, err := pc.WriteTo(fit(query, response), addr); err != nil && ctx.Err() == nil {
				r.logf("failed to answer a DNS query: %v", err)
			}
		}()
	}
}

// Exchange sends a single query to the upstream server and returns its answer.
func (r *Server) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if r.OverTCP {
		return r.exchangeTCP(ctx, query)
	}
	return r.exchangeUDP(ctx, query)
}

func (r *Server) exchangeUDP(ctx context.Context, query []byte) ([]byte, error) {
	conn, err := r.Dialer.DialContext(ctx, "udp", r.Upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := setDeadline(ctx, conn); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}

	// One byte more than the client takes, so an answer that is too large is
	// seen as such instead of being cut short by the read.
	buf := make([]byte, udpSize(query)+1)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// exchangeTCP speaks DNS over TCP, RFC 1035, every message is prefixed with
// its length.
func (r *Server) exchangeTCP(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) > 65535 {
		return nil, fmt.Errorf("the DNS query is too large")
	}

	conn, err := r.Dialer.DialContext(ctx, "tcp", r.Upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := setDeadline(ctx, conn); err != nil {
		return nil, err
	}

	request := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(request, uint16(len(query)))
	copy(request[2:], query)
	if _, err := conn.Write(request); err != nil {
		return nil, err
	}

	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	response := make([]byte, binary.BigEndian.Uint16(header))
	if _, err := io.ReadFull(conn, response); err != nil {
		return nil, err
	}
	return response, nil
}

// ParseAddr returns the address to reach a DNS server at, the port defaults to
// 53. The server has to be given by its IP, its name could only be looked up
// with the queries the relay answers.
func ParseAddr(s string) (addr string, err error) {
	host, port, splitErr := net.SplitHostPort(s)
	if splitErr != nil {
		host, port = s, "53"
	}
	if net.ParseIP(host) == nil {
		return "", fmt.Errorf("the DNS server %q has to be an IP address", s)
	}
	return net.JoinHostPort(host, port), nil
}

func (r *Server) logf(format string, args ...any) {
	if r.Logger != nil {
		r.Logger.Printf(format, args...)
	}
}

func setDeadline(ctx context.Context, conn net.Conn) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(timeout)
	}
	return conn.SetDeadline(deadline)
}
