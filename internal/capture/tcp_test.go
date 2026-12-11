package capture

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/tproxy/flow"
	"github.com/wzshiming/tproxy/handler/tcp"
)

// TestServerKeepsAccepting checks that a failing Accept does not end the server, the rules of the system keep sending the traffic to it.
func TestServerKeepsAccepting(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ln := &flakyListener{Listener: inner, failures: 3}

	destination, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer destination.Close()
	go func() {
		for {
			conn, err := destination.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	proxy := &TCP{
		Handler: &tcp.Handler{Dialer: &net.Dialer{}},
		OriginalDestination: func(*net.TCPConn) (net.Addr, error) {
			return destination.Addr(), nil
		},
		Logger: log.New(io.Discard, "", 0),
	}
	go func() { done <- proxy.Serve(ctx, ln) }()

	conn, err := net.DialTimeout("tcp", inner.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	assertTransferred(t, conn, conn, "after the failures")

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v after cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not stop after cancellation")
	}
}

// TestServerReportsClosedListener checks that Serve says so when the listener goes away under it, the caller has to take the rules down then.
func TestServerReportsClosedListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	done := make(chan error, 1)
	proxy := &TCP{Handler: flow.RejectHandler(), Logger: log.New(io.Discard, "", 0)}
	go func() { done <- proxy.Serve(context.Background(), ln) }()

	ln.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve returned %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not stop after the listener was closed")
	}
}

// TestServerLooksThroughWrappers checks a listener that wraps its connections, the way a program that keeps track of them does. The original destination is read from the TCP connection underneath, and the end of what the destination sends is passed on to the client although the wrapper cannot shut down its sending half: the client is still sending, the tunnel must not be closed over it.
func TestServerLooksThroughWrappers(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ln := &wrappingListener{Listener: inner, wrap: func(conn net.Conn) net.Conn {
		// Two wrappers, the capture has to look through all of them.
		return &wrappedConn{Conn: &wrappedConn{Conn: conn}}
	}}

	destination, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer destination.Close()
	// The destination is done sending before the client starts.
	received := make(chan string, 1)
	go func() {
		conn, err := destination.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "greeting"); err != nil {
			return
		}
		if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
			return
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		request, _ := io.ReadAll(conn)
		received <- string(request)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clients := make(chan net.Addr, 1)
	proxy := &TCP{
		Handler: &tcp.Handler{Dialer: &net.Dialer{}},
		OriginalDestination: func(conn *net.TCPConn) (net.Addr, error) {
			clients <- conn.RemoteAddr()
			return destination.Addr(), nil
		},
		Logger: log.New(io.Discard, "", 0),
	}
	done := make(chan error, 1)
	go func() { done <- proxy.Serve(ctx, ln) }()

	conn, err := net.DialTimeout("tcp", inner.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	greeting, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("the end of what the destination sent did not reach the client: %v", err)
	}
	if string(greeting) != "greeting" {
		t.Fatalf("the client received %q, want the greeting of the destination", greeting)
	}
	if client := <-clients; client.String() != conn.LocalAddr().String() {
		t.Fatalf("the original destination was asked for the connection of %s, want %s", client, conn.LocalAddr())
	}

	if _, err := io.WriteString(conn, "request"); err != nil {
		t.Fatalf("WriteString: %v", err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	select {
	case got := <-received:
		if got != "request" {
			t.Fatalf("the destination received %q, want the request the client sent after the greeting", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the destination did not see the end of the request")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v after cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not stop after cancellation")
	}
}

// TestServerRefusesOpaqueConnections checks that a listener whose connections keep the TCP connection to themselves ends Serve. None of them could be forwarded, and the rules of the system would keep sending the traffic of the machine to it.
func TestServerRefusesOpaqueConnections(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer inner.Close()
	ln := &wrappingListener{Listener: inner, wrap: func(conn net.Conn) net.Conn {
		return opaqueConn{conn}
	}}

	done := make(chan error, 1)
	proxy := &TCP{Handler: flow.RejectHandler(), Logger: log.New(io.Discard, "", 0)}
	go func() { done <- proxy.Serve(context.Background(), ln) }()

	conn, err := net.DialTimeout("tcp", inner.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	select {
	case err := <-done:
		if err == nil || errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve returned %v, want it to say what the listener accepted", err)
		}
		t.Logf("Serve: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("Serve kept running on a listener it cannot serve")
	}
	// The connection was not left open.
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the connection that could not be forwarded was left open: %v", err)
	}
}

func TestTCPConnOf(t *testing.T) {
	_, conn := tcpPair(t)

	if got := tcpConnOf(conn); got != conn {
		t.Fatalf("tcpConnOf of a TCP connection returned %v", got)
	}
	if got := tcpConnOf(&wrappedConn{Conn: conn}); got != conn {
		t.Fatalf("tcpConnOf of a wrapper returned %v", got)
	}
	if got := tcpConnOf(opaqueConn{conn}); got != nil {
		t.Fatalf("tcpConnOf of a wrapper that hands nothing out returned %v", got)
	}
	if got := tcpConnOf(&wrappedConn{}); got != nil {
		t.Fatalf("tcpConnOf of a wrapper of nothing returned %v", got)
	}
	// A wrapper that hands out itself must not hang the capture.
	loop := &wrappedConn{}
	loop.Conn = loop
	if got := tcpConnOf(loop); got != nil {
		t.Fatalf("tcpConnOf of a wrapper of itself returned %v", got)
	}
}

// wrappingListener wraps the connections it accepts.
type wrappingListener struct {
	net.Listener
	wrap func(net.Conn) net.Conn
}

func (l *wrappingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.wrap(conn), nil
}

// wrappedConn only has the methods of net.Conn, and hands out what it wraps.
type wrappedConn struct {
	net.Conn
}

func (c *wrappedConn) NetConn() net.Conn { return c.Conn }

// opaqueConn keeps what it wraps to itself.
type opaqueConn struct {
	net.Conn
}

// flakyListener fails its first accepts the way a process that ran out of file descriptors does.
type flakyListener struct {
	net.Listener
	failures int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failures > 0 {
		l.failures--
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}
	}
	return l.Listener.Accept()
}

// tcpPair returns both ends of a TCP connection over the loopback interface.
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- conn
	}()

	dialed, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { dialed.Close() })
	conn, ok := <-accepted
	if !ok {
		t.Fatal("Accept failed")
	}
	t.Cleanup(func() { conn.Close() })
	return dialed.(*net.TCPConn), conn.(*net.TCPConn)
}

func TestServerStopsWithContext(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	proxy := &TCP{Handler: flow.RejectHandler(), Logger: log.New(io.Discard, "", 0)}
	go func() {
		proxy.Serve(ctx, listener)
		close(done)
	}()

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not stop after cancellation")
	}
}

func assertTransferred(t *testing.T, src net.Conn, dst net.Conn, message string) {
	t.Helper()
	writeErr := make(chan error, 1)
	go func() {
		_, err := io.WriteString(src, message)
		writeErr <- err
	}()

	got := make([]byte, len(message))
	if _, err := io.ReadFull(dst, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(got) != message {
		t.Fatalf("transferred %q, want %q", got, message)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("WriteString: %v", err)
	}
}

// serveTCP serves a TCP capture of h on a listener of its own, whose connections are taken for connections to dst.
func serveTCP(t *testing.T, h flow.Handler, dst net.Addr, answerTimeout time.Duration) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	capture := &TCP{
		Handler:             h,
		OriginalDestination: func(*net.TCPConn) (net.Addr, error) { return dst, nil },
		AnswerTimeout:       answerTimeout,
		Logger:              log.New(io.Discard, "", 0),
	}
	go func() {
		defer close(done)
		capture.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return ln
}

// TestTCPFlow checks what a handler is told about a captured connection, and that the conn it accepts is the connection of the client.
func TestTCPFlow(t *testing.T) {
	dst := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 443}
	type seen struct{ network, target, client string }
	flows := make(chan seen, 1)
	ln := serveTCP(t, flow.HandlerFunc(func(ctx context.Context, f flow.Flow) {
		flows <- seen{f.Network(), f.Target().String(), f.Client().String()}
		conn, err := f.Accept()
		if err != nil {
			return
		}
		if _, ok := conn.(interface{ CloseWrite() error }); !ok {
			t.Errorf("the conn of a tcp flow has no CloseWrite")
		}
		io.Copy(conn, conn)
	}), dst, 0)

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		// The reset may come before the dial returns.
		if !isReset(err) {
			t.Fatalf("Dial: %v, want it to succeed or the connection reset", err)
		}
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	assertTransferred(t, conn, conn, "echoed by the handler")

	got := <-flows
	want := seen{"tcp", dst.String(), conn.LocalAddr().String()}
	if got != want {
		t.Fatalf("the handler was served %+v, want %+v", got, want)
	}
}

// TestTCPReject checks that a rejected flow resets the client.
func TestTCPReject(t *testing.T) {
	ln := serveTCP(t, flow.RejectHandler(), &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 80}, 0)
	assertReset(t, ln)
}

// TestTCPAnswerTimeout checks that a flow the handler leaves unanswered is rejected, and the ctx of the handler ended.
func TestTCPAnswerTimeout(t *testing.T) {
	ended := make(chan struct{})
	ln := serveTCP(t, flow.HandlerFunc(func(ctx context.Context, f flow.Flow) {
		<-ctx.Done()
		close(ended)
		if _, err := f.Accept(); err == nil {
			t.Errorf("a flow that timed out was accepted")
		}
	}), &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 80}, 100*time.Millisecond)
	assertReset(t, ln)
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the ctx of the handler did not end")
	}
}

// assertReset dials ln and checks that the connection is reset.
func assertReset(t *testing.T, ln net.Listener) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		// The reset may come before the dial returns.
		if !isReset(err) {
			t.Fatalf("Dial: %v, want it to succeed or the connection reset", err)
		}
		return
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Read(make([]byte, 1))
	if !isReset(err) {
		t.Fatalf("Read returned %v, want the connection reset", err)
	}
}

// TestTCPHandlerPanics checks that a handler that panics resets its client and leaves the capture serving the next connections: a panic that ended the process would leave the rules of the machine behind.
func TestTCPHandlerPanics(t *testing.T) {
	dst := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 80}
	var served atomic.Int32
	ln := serveTCP(t, flow.HandlerFunc(func(ctx context.Context, f flow.Flow) {
		if served.Add(1) == 1 {
			panic("the handler gave up")
		}
		conn, err := f.Accept()
		if err != nil {
			return
		}
		io.Copy(conn, conn)
	}), dst, 0)

	assertReset(t, ln)

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial after the panic: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	assertTransferred(t, conn, conn, "after the panic")
}

// TestTCPHandlerPanicsAfterAccept checks that the conn a handler accepted before it panicked is closed.
func TestTCPHandlerPanicsAfterAccept(t *testing.T) {
	dst := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 80}
	ln := serveTCP(t, flow.HandlerFunc(func(ctx context.Context, f flow.Flow) {
		if _, err := f.Accept(); err != nil {
			return
		}
		panic("the handler gave up")
	}), dst, 0)

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("Read returned %v, want io.EOF once the conn is closed", err)
	}
}
