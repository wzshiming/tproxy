package relay

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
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

// TestPacketServerLostFlow checks the answer of a destination that comes after
// the packet filter forgot the flow. The address the client was seen at means
// nothing then, or it is the address of another flow: the answer is dropped
// and the session ends. An answer that is merely late still arrives.
func TestPacketServerLostFlow(t *testing.T) {
	for _, test := range []struct {
		name string
		// lost is what the packet filter says once the flow is quiet.
		lost func(dst *net.UDPAddr) (*net.UDPAddr, error)
		// arrives says whether the late answer reaches the client.
		arrives bool
	}{
		{
			name:    "the flow is still known",
			lost:    func(dst *net.UDPAddr) (*net.UDPAddr, error) { return dst, nil },
			arrives: true,
		},
		{
			name: "the flow is forgotten",
			lost: func(dst *net.UDPAddr) (*net.UDPAddr, error) { return nil, errors.New("no such flow") },
		},
		{
			name: "the address belongs to another flow",
			lost: func(dst *net.UDPAddr) (*net.UDPAddr, error) {
				return &net.UDPAddr{IP: dst.IP, Port: dst.Port + 1}, nil
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The destination answers when the test says so.
			upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("ListenPacket: %v", err)
			}
			defer upstream.Close()
			dst := upstream.LocalAddr().(*net.UDPAddr)

			var quiet atomic.Bool
			server := &PacketServer{
				flowCheck: 20 * time.Millisecond,
				OriginalDestination: func(local, remote *net.UDPAddr) (*net.UDPAddr, error) {
					if quiet.Load() {
						return test.lost(dst)
					}
					return dst, nil
				},
			}
			relay, dialed := startPacketServer(t, server)
			client := newClient(t)

			if _, err := client.WriteToUDP([]byte("one"), relay.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatalf("WriteToUDP: %v", err)
			}
			buf := make([]byte, 2048)
			upstream.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, from, err := upstream.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "one" {
				t.Fatalf("the destination received %q, %v", buf[:n], err)
			}

			quiet.Store(true)
			time.Sleep(60 * time.Millisecond)
			if _, err := upstream.WriteTo([]byte("late"), from); err != nil {
				t.Fatalf("WriteTo: %v", err)
			}

			client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			n, err = client.Read(buf)
			if test.arrives {
				if err != nil || string(buf[:n]) != "late" {
					t.Fatalf("the client received %q, %v, want the late answer", buf[:n], err)
				}
				return
			}
			if err == nil {
				t.Fatalf("the client received %q for a flow that is gone", buf[:n])
			}
			server.mut.Lock()
			open := len(server.sessions)
			server.mut.Unlock()
			if open != 0 {
				t.Fatalf("%d sessions are open, the one without a flow should have ended", open)
			}

			// The client is heard again as soon as it sends.
			quiet.Store(false)
			go func() {
				n, from, err := upstream.ReadFrom(buf)
				if err == nil {
					upstream.WriteTo(append([]byte("again:"), buf[:n]...), from)
				}
			}()
			if got := roundTripPacket(t, client, relay, "two"); got != "again:two" {
				t.Fatalf("the answer is %q, want %q", got, "again:two")
			}
			if got := len(dialed); got != 2 {
				t.Fatalf("the relay opened %d sessions, want 2", got)
			}
		})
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

// TestPacketServerSlowDial checks that a session whose connection takes its
// time to open does not hold up the datagrams of the other flows, and that the
// datagrams it received in the meantime are sent once it is open.
func TestPacketServerSlowDial(t *testing.T) {
	slow := startEcho(t, "slow:")
	fast := startEcho(t, "fast:")

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	relay := pc.(*net.UDPConn)

	release := make(chan struct{})
	dialing := make(chan struct{}, 1)
	slowClient, fastClient := newClient(t), newClient(t)
	server := &PacketServer{
		OriginalDestination: func(local, remote *net.UDPAddr) (*net.UDPAddr, error) {
			if remote.Port == slowClient.LocalAddr().(*net.UDPAddr).Port {
				return slow, nil
			}
			return fast, nil
		},
		// The handshake with an upstream proxy, it only ends when the test
		// says so.
		Dialer: dialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			if address == slow.String() {
				dialing <- struct{}{}
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return net.Dial(network, address)
		}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, relay) }()

	for _, payload := range []string{"one", "two"} {
		if _, err := slowClient.WriteToUDP([]byte(payload), relay.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatalf("WriteToUDP: %v", err)
		}
	}
	select {
	case <-dialing:
	case <-time.After(5 * time.Second):
		t.Fatal("the slow session was not opened")
	}

	if got := roundTripPacket(t, fastClient, relay, "three"); got != "fast:three" {
		t.Fatalf("the answer is %q, want %q", got, "fast:three")
	}

	close(release)
	for _, want := range []string{"slow:one", "slow:two"} {
		slowClient.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 2048)
		n, err := slowClient.Read(buf)
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		if got := string(buf[:n]); got != want {
			t.Fatalf("the answer is %q, want %q", got, want)
		}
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

// TestPacketServerEvicts checks that a new flow is served when the table of
// sessions is full, the flow that was quiet for the longest time makes room.
func TestPacketServerEvicts(t *testing.T) {
	echo := startEcho(t, "echo:")

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	relay := pc.(*net.UDPConn)

	// Every datagram is meant for another destination, they are all answered
	// by the same echo server.
	var mut sync.Mutex
	next := 0
	var first net.Conn
	server := &PacketServer{
		OriginalDestination: func(local, remote *net.UDPAddr) (*net.UDPAddr, error) {
			mut.Lock()
			defer mut.Unlock()
			next++
			return &net.UDPAddr{IP: net.IPv4(1, 2, byte(next>>8), byte(next)), Port: 9000}, nil
		},
		Dialer: dialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := net.Dial(network, echo.String())
			mut.Lock()
			if first == nil {
				first = conn
			}
			mut.Unlock()
			return conn, err
		}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.Serve(ctx, relay)

	client := newClient(t)
	for i := range maxSessions + 20 {
		if got := roundTripPacket(t, client, relay, "ping"); got != "echo:ping" {
			t.Fatalf("flow %d: the answer is %q, want %q", i, got, "echo:ping")
		}
	}

	server.mut.Lock()
	open := len(server.sessions)
	server.mut.Unlock()
	if open != maxSessions {
		t.Fatalf("%d sessions are open, want the %d the table holds", open, maxSessions)
	}
	// The first flow was the quietest one, its connection is closed.
	mut.Lock()
	conn := first
	mut.Unlock()
	if _, err := conn.Write([]byte("late")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("writing to the evicted session returned %v, want net.ErrClosed", err)
	}
}

// TestPacketServerReportsClosedConn checks that Serve says so when its socket
// goes away under it, the caller has to take the rules down then.
func TestPacketServerReportsClosedConn(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	done := make(chan error, 1)
	server := &PacketServer{}
	go func() { done <- server.Serve(context.Background(), pc.(*net.UDPConn)) }()

	pc.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve returned %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not stop after its socket was closed")
	}
}
