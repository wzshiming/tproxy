package capture

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/capture"
	"github.com/wzshiming/netflow/flowlog"
)

// TCP turns the connections redirected to a listener into "tcp" flows.
type TCP struct {
	// Handler serves every flow.
	Handler netflow.Handler

	// OriginalDestination reports the address a redirected connection was meant to reach, the Redirector of the redirect package does it for the platform.
	OriginalDestination func(conn *net.TCPConn) (net.Addr, error)

	// AnswerTimeout is how long the handler may leave a flow neither accepted nor rejected before it is rejected and its ctx ended; 0 means 30s.
	AnswerTimeout time.Duration

	// KeepAliveIdle is how long a client may stay silent before it is sent keepalive probes; 0 means 60s, a negative value leaves the system's.
	KeepAliveIdle time.Duration
	// KeepAliveInterval is the time between those probes, of which 9 in a row go unanswered before a Read blocked on the conn fails; 0 means 15s, a negative value leaves the system's.
	KeepAliveInterval time.Duration

	// Logger reports the connections that could not be captured, it may be nil.
	Logger flowlog.Logger
}

// Serve captures the connections received on ln until the context is done, it returns nil then, and the error that closed the listener otherwise. It returns once the handler is done with every flow, and ctx ends theirs.
//
// The connection is already established when its flow is served: Accept hands it out, and Reject resets it.
//
// The listener has to accept TCP connections. It may wrap them, a program that keeps track of its connections does, as long as the wrapper hands out what it wraps with a NetConn method, the way tls.Conn does. The original destination is read from the TCP connection, a listener that accepts anything else ends Serve with an error.
func (p *TCP) Serve(ctx context.Context, ln net.Listener) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	var g sync.WaitGroup
	defer g.Wait()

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
			// Anything else passes, the process running out of file descriptors for one. The traffic of the machine keeps being redirected to this listener, giving up would cut it off.
			if !retry(ctx, p.Logger, &delay, "accept", err) {
				return nil
			}
			continue
		}
		delay = 0

		tcpConn := tcpConnOf(conn)
		if tcpConn == nil {
			// No connection of this listener can be captured, and the traffic of the machine keeps being redirected to it.
			conn.Close()
			return fmt.Errorf("the listener accepted a %T, want a TCP connection or one that hands it out with NetConn", conn)
		}
		p.capture(ctx, &g, conn, tcpConn)
	}
}

// capture serves the flow of conn, tcpConn is the TCP connection it is or wraps.
func (p *TCP) capture(ctx context.Context, g *sync.WaitGroup, conn net.Conn, tcpConn *net.TCPConn) {
	dst, err := p.OriginalDestination(tcpConn)
	if err != nil {
		logf(p.Logger, "%s: failed to get the original destination: %v", conn.RemoteAddr(), err)
		conn.Close()
		return
	}
	keepAlive := net.KeepAliveConfig{Enable: true, Idle: cmp.Or(p.KeepAliveIdle, defaultKeepAliveIdle), Interval: cmp.Or(p.KeepAliveInterval, defaultKeepAliveInterval)}
	if err := tcpConn.SetKeepAliveConfig(keepAlive); err != nil {
		// The connection is served all the same, with the probes the system sends.
		logf(p.Logger, "%s: failed to set the keepalive probes: %v", conn.RemoteAddr(), err)
	}
	f := capture.NewFlow("tcp", capture.AddrPortOf(dst), capture.AddrPortOf(tcpConn.RemoteAddr()),
		func() (net.Conn, error) { return withHalfClose(conn, tcpConn), nil },
		func() {
			// The client learns of it the way it would from the destination.
			_ = tcpConn.SetLinger(0)
			conn.Close()
		})
	g.Go(func() { capture.Serve(ctx, p.Handler, f, p.answerTimeout(), p.Logger) })
}

func (p *TCP) answerTimeout() time.Duration {
	if p.AnswerTimeout > 0 {
		return p.AnswerTimeout
	}
	return defaultAnswerTimeout
}

// maxWrappers bounds how many wrappers are looked through for the TCP connection, a wrapper that hands out itself must not hang the capture.
const maxWrappers = 16

// tcpConnOf returns the TCP connection conn is, or the one it wraps, nil when there is none to be found.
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

// halfClosing is a wrapped connection that shuts down its sending half with the TCP connection it wraps.
type halfClosing struct {
	net.Conn
	tcp *net.TCPConn
}

func (c halfClosing) CloseWrite() error { return c.tcp.CloseWrite() }

// withHalfClose returns conn in a form a handler can pass the end of a direction on to, as the conn of a "tcp" flow has to. A wrapper that cannot shut down its sending half on its own does it with the TCP connection it wraps, tcpConn.
func withHalfClose(conn net.Conn, tcpConn *net.TCPConn) net.Conn {
	if _, ok := conn.(interface{ CloseWrite() error }); ok {
		return conn
	}
	return halfClosing{Conn: conn, tcp: tcpConn}
}
