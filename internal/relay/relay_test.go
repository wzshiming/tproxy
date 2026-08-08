package relay

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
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

func TestServerWithoutOriginalDestination(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()

	proxy := &Server{Logger: log.New(io.Discard, "", 0)}
	if _, err := proxy.originalDestination(nil); err == nil {
		t.Fatal("a Server without OriginalDestination should fail")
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
