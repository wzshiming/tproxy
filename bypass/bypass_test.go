package bypass

import (
	"context"
	"io"
	"net"
	"testing"
)

// echo serves a TCP listener on the loopback address that sends back what it gets, and returns its address.
func echo(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return l.Addr().String()
}

// TestDialer checks that a connection of the Dialer carries what it is sent, and that it is told apart from the traffic of the machine, see left.
func TestDialer(t *testing.T) {
	requireMark(t)
	conn, err := NewDialer().DialContext(context.Background(), "tcp", echo(t))
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "hello" {
		t.Fatalf("read %q, %v, want hello back", got, err)
	}
	left(t, conn)
}

// TestListenConfig checks that a packet socket of the ListenConfig is told apart from the traffic of the machine, see left, and that "udp" opens an IPv4 one where the family of a socket matters.
func TestListenConfig(t *testing.T) {
	requireMark(t)
	pc, err := NewListenConfig().ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	if addr := pc.LocalAddr().(*net.UDPAddr); addr.IP.To4() == nil {
		t.Errorf("the socket is on %v, want an IPv4 address", addr)
	}
	left(t, pc.(*net.UDPConn))
}
