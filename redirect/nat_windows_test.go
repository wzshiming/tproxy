package redirect

import (
	"net"
	"syscall"
	"testing"
	"time"
)

func TestRedirectTable(t *testing.T) {
	now := time.Now()
	oldAddr := []byte{1, 1, 1, 1}
	newAddr := []byte{8, 8, 8, 8}
	table := &redirectTable{
		entries: map[redirectKey]redirectEntry{
			key(syscall.IPPROTO_TCP, oldAddr, 40000): {
				port: 80,
				seen: now.Add(-redirectTTL - time.Second),
			},
		},
		swept: now.Add(-redirectTTL - time.Second),
	}

	table.add(syscall.IPPROTO_TCP, newAddr, 40001, 443)
	if _, ok := table.lookup(syscall.IPPROTO_TCP, oldAddr, 40000); ok {
		t.Fatal("an expired redirect entry was not removed")
	}
	if port, ok := table.lookup(syscall.IPPROTO_TCP, newAddr, 40001); !ok || port != 443 {
		t.Fatalf("lookup = %d, %v, want 443, true", port, ok)
	}
	if _, ok := table.lookup(syscall.IPPROTO_UDP, newAddr, 40001); ok {
		t.Fatal("a TCP redirect entry was returned for UDP")
	}

	table.reset()
	if _, ok := table.lookup(syscall.IPPROTO_TCP, newAddr, 40001); ok {
		t.Fatal("reset left a redirect entry behind")
	}
}

func TestOriginalDestinationFromRedirectTable(t *testing.T) {
	defer redirected.reset()

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer conn.Close()
	tcpConn := conn.(*net.TCPConn)

	if _, err := OriginalDestination(tcpConn); err == nil {
		t.Fatal("OriginalDestination should reject a connection that was not redirected")
	}
	remote := tcpConn.RemoteAddr().(*net.TCPAddr)
	redirected.add(syscall.IPPROTO_TCP, remote.IP.To4(), uint16(remote.Port), 443)
	destination, err := OriginalDestination(tcpConn)
	if err != nil {
		t.Fatalf("OriginalDestination: %v", err)
	}
	want := (&net.TCPAddr{IP: remote.IP.To4(), Port: 443}).String()
	if destination.String() != want {
		t.Fatalf("OriginalDestination = %s, want %s", destination, want)
	}
}
