package sockets

import (
	"context"
	"io"
	"net"
	"testing"

	"github.com/wzshiming/tproxy/internal/mark"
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

// TestDial checks that a connection of Dial carries what it is sent, and that it is told apart from the traffic of the machine, see left.
func TestDial(t *testing.T) {
	requireMark(t)
	conn, err := Dial(context.Background(), mark.Mark{}, 0, "tcp", echo(t))
	if err != nil {
		t.Fatalf("Dial: %v", err)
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

// TestListenPacket checks that a packet socket of ListenPacket is told apart from the traffic of the machine, see left, and that "udp" opens an IPv4 one where the family of a socket matters.
func TestListenPacket(t *testing.T) {
	requireMark(t)
	pc, err := ListenPacket(context.Background(), mark.Mark{}, "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	if addr := pc.LocalAddr().(*net.UDPAddr); addr.IP.To4() == nil {
		t.Errorf("the socket is on %v, want an IPv4 address", addr)
	}
	left(t, pc.(*net.UDPConn))
}
