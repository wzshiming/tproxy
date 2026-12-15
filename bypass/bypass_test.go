package bypass

import (
	"context"
	"net"
	"os"
	"runtime"
	"testing"
)

// The sockets themselves are tested in package sockets; these tests check that the Dialer and the ListenConfig open them.

func requireSockets(t *testing.T) {
	if runtime.GOOS == "linux" && os.Geteuid() != 0 {
		t.Skip("marking a socket takes root")
	}
}

func TestDialerDials(t *testing.T) {
	requireSockets(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	conn, err := NewDialer().DialContext(context.Background(), "tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	conn.Close()
}

func TestListenConfigListens(t *testing.T) {
	requireSockets(t)
	pc, err := NewListenConfig().ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	pc.Close()
}
