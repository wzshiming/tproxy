// Package dns forwards the DNS queries that were redirected to a local relay
// to an upstream server.
package dns

import (
	"context"
	"encoding/binary"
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

	// Dialer opens the connection to the upstream server, it has to mark the
	// traffic of the proxy so the queries are not redirected back to the relay.
	Dialer Dialer

	// OverTCP forwards the queries over TCP instead of UDP, use it when the
	// dialer goes through a proxy so the queries cannot be tampered with on
	// the way.
	OverTCP bool

	// Logger reports the queries that could not be answered, it may be nil.
	Logger *log.Logger
}

// Serve answers the queries received on pc until the context is done.
func (r *Server) Serve(ctx context.Context, pc net.PacketConn) {
	go func() {
		<-ctx.Done()
		pc.Close()
	}()

	tokens := make(chan struct{}, maxInFlight)
	buf := make([]byte, bufferSize)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() == nil {
				r.logf("failed to read a DNS query: %v", err)
			}
			return
		}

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
			if _, err := pc.WriteTo(response, addr); err != nil && ctx.Err() == nil {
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

	buf := make([]byte, bufferSize)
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

// ParseAddr returns the IP of a DNS server and the address to reach it, the
// port defaults to 53. The IP is needed to keep the relay from redirecting its
// own queries.
func ParseAddr(s string) (host string, addr string, err error) {
	host, port, splitErr := net.SplitHostPort(s)
	if splitErr != nil {
		host, port = s, "53"
	}
	if net.ParseIP(host) == nil {
		return "", "", fmt.Errorf("the DNS server %q has to be an IP address", s)
	}
	return host, net.JoinHostPort(host, port), nil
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
