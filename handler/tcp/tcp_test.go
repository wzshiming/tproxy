package tcp

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/wzshiming/tproxy/internal/flowtest"
)

// TestHandler checks that a flow is relayed to its target, both ways, and that the half-close of the client reaches it.
func TestHandler(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Everything the client sends, until it half-closes, goes back.
		io.Copy(conn, conn)
	}()

	client, server := net.Pipe()
	defer client.Close()
	target := l.Addr().(*net.TCPAddr).AddrPort()
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("10.0.0.2:40000"), target, server)
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Handler{Dialer: &net.Dialer{}}).ServeFlow(context.Background(), f)
	}()

	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(client, got); err != nil || string(got) != "hello" {
		t.Fatalf("read %q, %v, want hello back", got, err)
	}
	client.Close()
	<-done
	if !f.Accepted() {
		t.Error("the flow was not accepted")
	}
}

// TestHandlerRejectsWhatCannotBeDialled checks that a flow whose target cannot be dialled is rejected, so its client gets a reset.
func TestHandlerRejectsWhatCannotBeDialled(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := l.Addr().(*net.TCPAddr).AddrPort()
	l.Close()

	_, server := net.Pipe()
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("10.0.0.2:40000"), target, server)
	(&Handler{Dialer: &net.Dialer{}}).ServeFlow(context.Background(), f)
	if !f.Rejected() || f.Accepted() {
		t.Fatalf("the flow was accepted %v and rejected %v, want it rejected", f.Accepted(), f.Rejected())
	}
}
