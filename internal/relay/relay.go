// Package relay forwards the connections that were redirected to the proxy to
// the address the client originally asked for.
package relay

import (
	"context"
	"errors"
	"fmt"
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
//
// The listener has to accept TCP connections. It may wrap them, a program that
// keeps track of its connections does, as long as the wrapper hands out what
// it wraps with a NetConn method, the way tls.Conn does. The original
// destination is read from the TCP connection, a listener that accepts
// anything else ends Serve with an error.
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

		tcpConn := tcpConnOf(conn)
		if tcpConn == nil {
			// No connection of this listener can be forwarded, and the traffic
			// of the machine keeps being redirected to it.
			conn.Close()
			return fmt.Errorf("the listener accepted a %T, want a TCP connection or one that hands it out with NetConn", conn)
		}
		go p.handle(ctx, conn, tcpConn)
	}
}

// maxWrappers bounds how many wrappers are looked through for the TCP
// connection, a wrapper that hands out itself must not hang the relay.
const maxWrappers = 16

// tcpConnOf returns the TCP connection conn is, or the one it wraps, nil when
// there is none to be found.
func tcpConnOf(conn net.Conn) *net.TCPConn {
	for range maxWrappers {
		switch c := conn.(type) {
		case *net.TCPConn:
			return c
		case interface{ NetConn() net.Conn }:
			conn = c.NetConn()
		default:
			return nil
		}
	}
	return nil
}

// halfClosing is a wrapped connection that shuts down its sending half with
// the TCP connection it wraps.
type halfClosing struct {
	net.Conn
	tcp *net.TCPConn
}

func (c halfClosing) CloseWrite() error { return c.tcp.CloseWrite() }

// withHalfClose returns conn in a form the tunnel can pass the end of a
// direction on to. A wrapper that cannot shut down its sending half on its own
// does it with the TCP connection it wraps, tcpConn.
func withHalfClose(conn net.Conn, tcpConn *net.TCPConn) net.Conn {
	if _, ok := conn.(interface{ CloseWrite() error }); ok {
		return conn
	}
	return halfClosing{Conn: conn, tcp: tcpConn}
}

// handle forwards conn, tcpConn is the TCP connection it is or wraps.
func (p *Server) handle(ctx context.Context, conn net.Conn, tcpConn *net.TCPConn) {
	defer conn.Close()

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

	if err := tunnel(ctx, withHalfClose(conn, tcpConn), upstream); err != nil && p.Verbose {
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
