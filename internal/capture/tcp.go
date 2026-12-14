package capture

import (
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

	// Logger reports the connections that could not be captured and those left unanswered; nil, a nil *log.Logger included, logs with log.Default, as in package flowlog.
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
			if !retry(ctx, flowlog.OrDefault(p.Logger), &delay, "accept", err) {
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
		flowlog.OrDefault(p.Logger).Println(fmt.Sprintf("%s: failed to get the original destination: %v", conn.RemoteAddr(), err))
		conn.Close()
		return
	}
	f := capture.NewFlow("tcp", capture.AddrPortOf(dst), capture.AddrPortOf(tcpConn.RemoteAddr()),
		func() (net.Conn, error) { return flowConnOf(conn, tcpConn), nil },
		capture.Refuse{Reject: func() { reset(conn, tcpConn) }})
	g.Go(func() { capture.Serve(ctx, p.Handler, f, p.answerTimeout(), flowlog.OrDefault(p.Logger)) })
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

// reset closes conn, which is or wraps tcpConn, with a reset, the way the client would learn from the destination that it refuses the connection.
func reset(conn net.Conn, tcpConn *net.TCPConn) error {
	_ = tcpConn.SetLinger(0)
	return conn.Close()
}

// flowConn is a wrapped connection, the conn of a "tcp" flow, that shuts down its sending half and resets with the TCP connection it wraps.
type flowConn struct {
	net.Conn
	tcp *net.TCPConn
}

var _ netflow.TCPConn = flowConn{}

// CloseWrite shuts down the sending half with the wrapper's own CloseWrite, if it has one, or else with the TCP connection.
func (c flowConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.tcp.CloseWrite()
}

// Reset closes the connection with a reset.
func (c flowConn) Reset() error { return reset(c.Conn, c.tcp) }

// flowConnOf returns conn, which is or wraps tcpConn, as the conn of a "tcp" flow, one a handler can end a direction of and reset: tcpConn itself, which can, or else conn with both done with tcpConn.
func flowConnOf(conn net.Conn, tcpConn *net.TCPConn) net.Conn {
	if conn == net.Conn(tcpConn) {
		return tcpConn
	}
	return flowConn{Conn: conn, tcp: tcpConn}
}
