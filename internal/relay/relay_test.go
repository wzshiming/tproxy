package relay

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestTunnel(t *testing.T) {
	leftClient, leftTunnel := net.Pipe()
	rightTunnel, rightClient := net.Pipe()
	defer leftClient.Close()
	defer rightClient.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tunnel(ctx, leftTunnel, rightTunnel) }()

	assertTransferred(t, leftClient, rightClient, "left to right")
	assertTransferred(t, rightClient, leftClient, "right to left")

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("tunnel returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tunnel did not stop after cancellation")
	}
}

// TestTunnelHalfClose checks that a side that is done sending still receives
// the answer, the end of its data is passed on without closing the tunnel.
func TestTunnelHalfClose(t *testing.T) {
	client, clientSide := tcpPair(t)
	serverSide, server := tcpPair(t)

	done := make(chan error, 1)
	go func() { done <- tunnel(context.Background(), clientSide, serverSide) }()

	// The server only answers once it has seen the end of the request.
	answered := make(chan error, 1)
	go func() {
		request, err := io.ReadAll(server)
		if err != nil {
			answered <- err
			return
		}
		_, err = server.Write(append([]byte("answer to "), request...))
		server.Close()
		answered <- err
	}()

	if _, err := io.WriteString(client, "request"); err != nil {
		t.Fatalf("WriteString: %v", err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "answer to request" {
		t.Fatalf("the client received %q, want the answer of the server", got)
	}
	if err := <-answered; err != nil {
		t.Fatalf("the server failed: %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("tunnel returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tunnel did not stop after both sides were done")
	}
}

// TestTunnelWithoutHalfClose checks that a connection that cannot shut down a
// single direction still ends the tunnel when the other side is done.
func TestTunnelWithoutHalfClose(t *testing.T) {
	leftClient, leftTunnel := net.Pipe()
	rightTunnel, rightClient := net.Pipe()
	defer rightClient.Close()

	done := make(chan error, 1)
	go func() { done <- tunnel(context.Background(), leftTunnel, rightTunnel) }()

	leftClient.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("tunnel returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tunnel did not stop after one side was closed")
	}
}

// TestServerKeepsAccepting checks that a failing Accept does not end the
// server, the rules of the system keep sending the traffic to it.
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
	proxy := &Server{
		Dialer: &net.Dialer{},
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

// TestServerReportsClosedListener checks that Serve says so when the listener
// goes away under it, the caller has to take the rules down then.
func TestServerReportsClosedListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	done := make(chan error, 1)
	proxy := &Server{Logger: log.New(io.Discard, "", 0)}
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

// flakyListener fails its first accepts the way a process that ran out of file
// descriptors does.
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
	proxy := &Server{Logger: log.New(io.Discard, "", 0)}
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
