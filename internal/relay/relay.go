// Package relay forwards the connections that were redirected to the proxy to
// the address the client originally asked for.
package relay

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"time"
)

// maxAcceptDelay is the longest the server waits before it accepts again after
// a failure.
const maxAcceptDelay = time.Second

// Dialer opens the connection to the original destination.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Server forwards the connections that were redirected to it to the address
// the client originally asked for.
type Server struct {
	// Dialer opens the connection to the original destination, it has to keep
	// the traffic of the proxy out of the redirection, as a bypass.Dialer does.
	Dialer Dialer

	// OriginalDestination reports the address a redirected connection was
	// meant to reach, the Redirector of the redirect package does it for the
	// platform.
	OriginalDestination func(conn *net.TCPConn) (net.Addr, error)

	// Logger reports the connections that could not be forwarded, it may be nil.
	Logger *log.Logger

	// Verbose logs every connection.
	Verbose bool
}

// Serve forwards the connections received on ln until the context is done, it
// returns nil then, and the error that closed the listener otherwise.
func (p *Server) Serve(ctx context.Context, ln net.Listener) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()

	var delay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Anything else passes, the process running out of file
			// descriptors for one. The traffic of the machine keeps being
			// redirected to this listener, giving up would cut it off.
			delay = min(max(2*delay, 5*time.Millisecond), maxAcceptDelay)
			p.logf("failed to accept: %v, retrying in %s", err, delay)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return nil
			}
			continue
		}
		delay = 0
		go p.handle(ctx, conn)
	}
}

func (p *Server) handle(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}

	dst, err := p.OriginalDestination(tcpConn)
	if err != nil {
		p.logf("%s: failed to get the original destination: %v", conn.RemoteAddr(), err)
		return
	}

	upstream, err := p.Dialer.DialContext(ctx, "tcp", dst.String())
	if err != nil {
		p.logf("%s -> %s: %v", conn.RemoteAddr(), dst, err)
		return
	}
	defer upstream.Close()

	if p.Verbose {
		p.logf("%s -> %s", conn.RemoteAddr(), dst)
	}

	if err := tunnel(ctx, conn, upstream); err != nil && p.Verbose {
		p.logf("%s -> %s: %v", conn.RemoteAddr(), dst, err)
	}
}

func (p *Server) logf(format string, args ...any) {
	if p.Logger != nil {
		p.Logger.Printf(format, args...)
	}
}

// tunnel copies the data of two connections in both directions until both of
// them are done, or one of them fails.
//
// A side that is done sending may still be waiting for an answer, a client that
// shuts its half of the connection down after its request for one, so the end
// of one direction is passed on as it is and the other direction keeps going.
func tunnel(ctx context.Context, c1, c2 net.Conn) error {
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()

	errCh := make(chan error, 2)
	go func() { errCh <- pipe(c1, c2) }()
	go func() { errCh <- pipe(c2, c1) }()

	for range 2 {
		select {
		case err := <-errCh:
			if errors.Is(err, errNoHalfClose) {
				return nil
			}
			if err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// errNoHalfClose ends a tunnel whose connection cannot shut down one direction
// alone. The end of the data cannot be passed on, and the other side may be
// waiting for it before it answers, so the whole tunnel is closed instead.
var errNoHalfClose = errors.New("the connection cannot be half closed")

// pipe copies src to dst until src is done sending, then it shuts down the
// sending half of dst.
func pipe(dst, src net.Conn) error {
	if _, err := io.Copy(dst, src); err != nil {
		return err
	}
	half, ok := dst.(interface{ CloseWrite() error })
	if !ok {
		return errNoHalfClose
	}
	return half.CloseWrite()
}
