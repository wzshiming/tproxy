package capture

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// TestPacketServerLocal checks the relay of a socket bound to every address, as that of a gateway, see LocalPacketConn: the flow of a datagram is asked by the address it was received at, and the answer leaves from that address, whichever address of the machine it is. Every address of 127.0.0.0/8 is one of the loopback interface of Linux.
func TestPacketServerLocal(t *testing.T) {
	echo := startEcho(t, "echo:")

	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	lpc, err := NewLocalPacketConn(pc)
	if err != nil {
		t.Fatalf("NewLocalPacketConn: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port

	var mu sync.Mutex
	var locals []netip.AddrPort
	server := &PacketServer{Flow: func(local, remote *net.UDPAddr) (netip.AddrPort, netip.AddrPort, error) {
		mu.Lock()
		locals = append(locals, local.AddrPort())
		mu.Unlock()
		return remote.AddrPort(), echo.AddrPort(), nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, lpc) }()

	for _, at := range []string{"127.0.0.2", "127.0.0.3"} {
		client := newClient(t)
		relay := &net.UDPAddr{IP: net.ParseIP(at), Port: port}
		if _, err := client.WriteToUDP([]byte("hello"), relay); err != nil {
			t.Fatalf("WriteToUDP: %v", err)
		}
		client.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 2048)
		n, from, err := client.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("no answer from %s: %v", relay, err)
		}
		if got := string(buf[:n]); got != "echo:hello" {
			t.Errorf("the answer from %s is %q, want %q", relay, got, "echo:hello")
		}
		if !from.IP.Equal(relay.IP) || from.Port != port {
			t.Errorf("the answer to the datagram sent to %s came from %s", relay, from)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	want := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.2:0"), netip.MustParseAddrPort("127.0.0.3:0")}
	for i := range want {
		want[i] = netip.AddrPortFrom(want[i].Addr(), uint16(port))
	}
	for _, w := range want {
		found := false
		for _, l := range locals {
			found = found || l == w
		}
		if !found {
			t.Errorf("the flows were asked at %v, want at %v as well", locals, w)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Serve: %v", err)
	}
}
