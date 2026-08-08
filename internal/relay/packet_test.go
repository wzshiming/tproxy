package relay

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// startPacketServer runs a relay in front of two fake destinations, it reports
// the address of the relay and the destination every session was opened for.
func startPacketServer(t *testing.T, server *PacketServer) (*net.UDPConn, chan string) {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	conn := pc.(*net.UDPConn)
	t.Cleanup(func() { conn.Close() })

	dialed := make(chan string, 8)
	server.Dialer = dialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "udp" {
			return nil, errors.New("unexpected network " + network)
		}
		dialed <- address
		return net.Dial(network, address)
	})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go server.Serve(ctx, conn)
	return conn, dialed
}

// startEcho answers every datagram with the payload it received, prefixed with
// a tag so the answers of two destinations can be told apart.
func startEcho(t *testing.T, tag string) *net.UDPAddr {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	t.Cleanup(func() { pc.Close() })

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := pc.WriteTo(append([]byte(tag), buf[:n]...), addr); err != nil {
				return
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

func roundTripPacket(t *testing.T, client *net.UDPConn, relay *net.UDPConn, payload string) string {
	t.Helper()

	if _, err := client.WriteToUDP([]byte(payload), relay.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("WriteToUDP: %v", err)
	}
	if err := client.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 2048)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	return string(buf[:n])
}

func newClient(t *testing.T) *net.UDPConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc.(*net.UDPConn)
}

// TestPacketServer checks that a datagram reaches the destination the client
// originally asked for and that the answer finds its way back.
func TestPacketServer(t *testing.T) {
	first := startEcho(t, "first:")
	second := startEcho(t, "second:")

	// The destination alternates so the relay has to key its sessions by both
	// the client and the destination.
	var mut sync.Mutex
	next := 0
	server := &PacketServer{
		OriginalDestination: func(local, remote *net.UDPAddr) (*net.UDPAddr, error) {
			mut.Lock()
			defer mut.Unlock()
			next++
			if next%2 == 1 {
				return first, nil
			}
			return second, nil
		},
	}
	relay, dialed := startPacketServer(t, server)
	client := newClient(t)

	if got := roundTripPacket(t, client, relay, "one"); got != "first:one" {
		t.Fatalf("the answer is %q, want %q", got, "first:one")
	}
	if got := roundTripPacket(t, client, relay, "two"); got != "second:two" {
		t.Fatalf("the answer is %q, want %q", got, "second:two")
	}

	// One session per destination, the third datagram reuses the first one.
	if got := roundTripPacket(t, client, relay, "three"); got != "first:three" {
		t.Fatalf("the answer is %q, want %q", got, "first:three")
	}
	if got := len(dialed); got != 2 {
		t.Fatalf("the relay opened %d sessions, want 2", got)
	}
}

// TestPacketServerIdle checks that a session without traffic is closed and the
// next datagram of the same flow opens a new one.
func TestPacketServerIdle(t *testing.T) {
	echo := startEcho(t, "echo:")
	server := &PacketServer{
		IdleTimeout: 50 * time.Millisecond,
		OriginalDestination: func(local, remote *net.UDPAddr) (*net.UDPAddr, error) {
			return echo, nil
		},
	}
	relay, dialed := startPacketServer(t, server)
	client := newClient(t)

	if got := roundTripPacket(t, client, relay, "one"); got != "echo:one" {
		t.Fatalf("the answer is %q, want %q", got, "echo:one")
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		server.mut.Lock()
		open := len(server.sessions)
		server.mut.Unlock()
		if open == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the idle session was not closed")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if got := roundTripPacket(t, client, relay, "two"); got != "echo:two" {
		t.Fatalf("the answer is %q, want %q", got, "echo:two")
	}
	if got := len(dialed); got != 2 {
		t.Fatalf("the relay opened %d sessions, want 2", got)
	}
}

// TestPacketServerWithoutOriginalDestination checks that a datagram nobody can
// place is dropped instead of crashing the relay.
func TestPacketServerWithoutOriginalDestination(t *testing.T) {
	echo := startEcho(t, "echo:")
	failed := true
	server := &PacketServer{
		OriginalDestination: func(local, remote *net.UDPAddr) (*net.UDPAddr, error) {
			if failed {
				failed = false
				return nil, errors.New("not redirected")
			}
			return echo, nil
		},
	}
	relay, _ := startPacketServer(t, server)
	client := newClient(t)

	if _, err := client.WriteToUDP([]byte("dropped"), relay.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("WriteToUDP: %v", err)
	}
	// The relay keeps serving, the next datagram is answered.
	if got := roundTripPacket(t, client, relay, "kept"); got != "echo:kept" {
		t.Fatalf("the answer is %q, want %q", got, "echo:kept")
	}
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f dialFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}
