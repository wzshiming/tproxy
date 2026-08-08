// Package relay forwards the connections that were redirected to the proxy to
// the address the client originally asked for.
package relay

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
)

// Dialer opens the connection to the original destination.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Server forwards the connections that were redirected to it to the address
// the client originally asked for.
type Server struct {
	// Dialer opens the connection to the original destination, it has to keep
	// the traffic of the proxy out of the redirection, as *dialer.Dialer does.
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

// Serve forwards the connections received on ln until the context is done.
func (p *Server) Serve(ctx context.Context, ln net.Listener) {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				p.logf("failed to accept: %v", err)
			}
			return
		}
		go p.handle(ctx, conn)
	}
}

func (p *Server) handle(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}

	dst, err := p.originalDestination(tcpConn)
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

func (p *Server) originalDestination(conn *net.TCPConn) (net.Addr, error) {
	if p.OriginalDestination == nil {
		return nil, errors.New("no OriginalDestination is set")
	}
	return p.OriginalDestination(conn)
}

func (p *Server) logf(format string, args ...any) {
	if p.Logger != nil {
		p.Logger.Printf(format, args...)
	}
}

// tunnel copies the data of two connections in both directions until one of
// them is done.
func tunnel(ctx context.Context, c1, c2 io.ReadWriteCloser) error {
	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(c1, c2)
		errCh <- err
	}()
	go func() {
		_, err := io.Copy(c2, c1)
		errCh <- err
	}()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
