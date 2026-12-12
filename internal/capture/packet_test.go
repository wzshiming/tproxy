package capture

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/handler/udp"
)

// PacketServer is a UDP capture served by the UDP handler, the way the command assembles them: the handler forwards the datagrams through Dialer, every destination over a connection of its own, or through one socket of ListenConfig for every session.
type PacketServer struct {
	Packet
	Dialer       netflow.Dialer
	ListenConfig netflow.PacketListener
	Flow         func(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error)
	IdleTimeout  time.Duration
	flowCheck    time.Duration
	// placeFor is how long what Flow told stands: a Flow that tells the same client another destination every time needs it negative, see Packet.placeFor.
	placeFor time.Duration
}

// dialOf returns the function d dials with, nil for no Dialer, which leaves a handler to its default.
func dialOf(d netflow.Dialer) netflow.DialFunc {
	if d == nil {
		return nil
	}
	return d.DialContext
}

// listenOf returns the function l listens with, nil for no PacketListener, which leaves a handler to its default.
func listenOf(l netflow.PacketListener) netflow.ListenPacketFunc {
	if l == nil {
		return nil
	}
	return l.ListenPacket
}

func (s *PacketServer) Serve(ctx context.Context, pc net.PacketConn) error {
	s.Packet.Handler = &udp.Handler{DialContext: dialOf(s.Dialer), ListenPacket: listenOf(s.ListenConfig), IdleTimeout: s.IdleTimeout}
	s.Packet.Flow = s.Flow
	s.Packet.flowCheck = s.flowCheck
	s.Packet.placeFor = s.placeFor
	return s.Packet.Serve(ctx, pc)
}

// startPacketServer runs a relay in front of two fake destinations, it reports the address of the relay and the destination every session was opened for.
func startPacketServer(t *testing.T, server *PacketServer) (*net.UDPConn, chan string) {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	conn := pc.(*net.UDPConn)
	t.Cleanup(func() { conn.Close() })

	dialed := make(chan string, 8)
	server.Dialer = netflow.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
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

// startEcho answers every datagram with the payload it received, prefixed with a tag so the answers of two destinations can be told apart.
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

// flowTo places every datagram: it comes from the socket the relay received it from and was meant for dst.
func flowTo(dst *net.UDPAddr) func(local, remote *net.UDPAddr) (netip.AddrPort, netip.AddrPort, error) {
	return func(local, remote *net.UDPAddr) (netip.AddrPort, netip.AddrPort, error) {
		return remote.AddrPort(), dst.AddrPort(), nil
	}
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

// TestPacketServer checks that a datagram reaches the destination the client originally asked for and that the answer finds its way back.
func TestPacketServer(t *testing.T) {
	first := startEcho(t, "first:")
	second := startEcho(t, "second:")

	// The destination alternates so the relay has to key its sessions by both the client and the destination.
	var mut sync.Mutex
	next := 0
	server := &PacketServer{
		placeFor: -1,
		Flow: func(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
			mut.Lock()
			defer mut.Unlock()
			next++
			if next%2 == 1 {
				return remote.AddrPort(), first.AddrPort(), nil
			}
			return remote.AddrPort(), second.AddrPort(), nil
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

// TestPacketServerIdle checks that a session without traffic is closed and the next datagram of the same flow opens a new one.
func TestPacketServerIdle(t *testing.T) {
	echo := startEcho(t, "echo:")
	server := &PacketServer{
		IdleTimeout: 50 * time.Millisecond,
		Flow:        flowTo(echo),
	}
	relay, dialed := startPacketServer(t, server)
	client := newClient(t)

	if got := roundTripPacket(t, client, relay, "one"); got != "echo:one" {
		t.Fatalf("the answer is %q, want %q", got, "echo:one")
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		open := server.sessions.Len()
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

// TestPacketServerLostFlow checks the answer of a destination that comes after the packet filter forgot the flow. The address the client was seen at means nothing then, or it is the address of another flow: the answer is dropped and the session forgets the destination. An answer that is merely late still arrives.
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
				Flow: func(local, remote *net.UDPAddr) (client, to netip.AddrPort, err error) {
					if !quiet.Load() {
						return remote.AddrPort(), dst.AddrPort(), nil
					}
					lost, err := test.lost(dst)
					if err != nil {
						return netip.AddrPort{}, netip.AddrPort{}, err
					}
					return remote.AddrPort(), lost.AddrPort(), nil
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
			// The session of the client carries its other destinations on, it only forgot this one.
			for _, ts := range server.sessions.All() {
				if _, _, ok := ts.lookup(dst.AddrPort()); ok {
					t.Errorf("the session still answers from %s, a flow that is gone", dst)
				}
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

// TestPacketServerWithoutOriginalDestination checks that a datagram nobody can place is dropped instead of crashing the relay.
func TestPacketServerWithoutOriginalDestination(t *testing.T) {
	echo := startEcho(t, "echo:")
	failed := true
	server := &PacketServer{
		Flow: func(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
			if failed {
				failed = false
				return netip.AddrPort{}, netip.AddrPort{}, errors.New("not redirected")
			}
			return remote.AddrPort(), echo.AddrPort(), nil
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

// TestPacketServerSlowDial checks that a session whose connection takes its time to open does not hold up the datagrams of the other flows, and that the datagrams it received in the meantime are sent once it is open.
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
		Flow: func(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
			if remote.Port == slowClient.LocalAddr().(*net.UDPAddr).Port {
				return remote.AddrPort(), slow.AddrPort(), nil
			}
			return remote.AddrPort(), fast.AddrPort(), nil
		},
		// The handshake with an upstream proxy, it only ends when the test says so.
		Dialer: netflow.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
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

// TestPacketServerEvicts checks that a new client is served when the table of sessions is full, the session that was quiet for the longest time makes room and its handler sees its conn closed.
func TestPacketServerEvicts(t *testing.T) {
	echo := startEcho(t, "echo:")

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	relay := pc.(*net.UDPConn)

	const limit = 4
	var mut sync.Mutex
	var first net.Conn
	server := &PacketServer{
		Packet: Packet{MaxSessions: limit},
		Flow:   flowTo(echo),
		Dialer: netflow.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := net.Dial(network, address)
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

	for i := range limit + 3 {
		client := newClient(t)
		if got := roundTripPacket(t, client, relay, "ping"); got != "echo:ping" {
			t.Fatalf("client %d: the answer is %q, want %q", i, got, "echo:ping")
		}
	}

	open := server.sessions.Len()
	if open != limit {
		t.Fatalf("%d sessions are open, want the %d the table holds", open, limit)
	}
	// The first session was the quietest one, its handler closed what it dialled.
	mut.Lock()
	conn := first
	mut.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := conn.Write([]byte("late"))
		if errors.Is(err, net.ErrClosed) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("writing to the evicted session returned %v, want net.ErrClosed", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestPacketServerReportsClosedConn checks that Serve says so when its socket goes away under it, the caller has to take the rules down then.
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

// TestPacketServesOneSocketAtATime checks that a Packet refuses a second socket while it serves one, the sessions of the two would get mixed up, and serves another once the first is done.
func TestPacketServesOneSocketAtATime(t *testing.T) {
	listen := func() net.PacketConn {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket: %v", err)
		}
		t.Cleanup(func() { pc.Close() })
		return pc
	}
	p := &Packet{Flow: func(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
		return client, dst, errors.New("no flow")
	}}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Serve(ctx, listen()) }()
	for deadline := time.Now().Add(2 * time.Second); !p.serving.Load(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("Serve did not start")
		}
	}

	second := listen()
	if err := p.Serve(context.Background(), second); err == nil {
		t.Fatal("a second Serve of a Packet that is serving succeeded")
	}
	// The socket of the refused Serve is left open.
	if err := second.SetDeadline(time.Time{}); err != nil {
		t.Fatalf("the socket of the refused Serve was closed: %v", err)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("the first Serve returned %v, want nil", err)
	}

	// Once it is done, the Packet serves another socket.
	ctx, cancel = context.WithCancel(context.Background())
	go func() { done <- p.Serve(ctx, second) }()
	for deadline := time.Now().Add(2 * time.Second); !p.serving.Load(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the Serve of another socket did not start")
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("the Serve of another socket returned %v, want nil", err)
	}
}

// recordingListen opens the sockets a relay forwards through and keeps them, a test tells from them how many there were.
type recordingListen struct {
	mut   sync.Mutex
	conns []net.PacketConn
	asked []string
}

func (r *recordingListen) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	// The destinations of the tests are on the loopback interface.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	r.mut.Lock()
	r.conns = append(r.conns, pc)
	r.asked = append(r.asked, network+" "+address)
	r.mut.Unlock()
	return pc, nil
}

// opened returns the sockets that were opened so far.
func (r *recordingListen) opened() []net.PacketConn {
	r.mut.Lock()
	defer r.mut.Unlock()
	return append([]net.PacketConn(nil), r.conns...)
}

// startListenServer runs a relay that forwards through one socket for every client, it returns the socket of the relay and the sockets it opens.
func startListenServer(t *testing.T, server *PacketServer) (*net.UDPConn, *recordingListen) {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	conn := pc.(*net.UDPConn)
	t.Cleanup(func() { conn.Close() })

	listen := &recordingListen{}
	server.ListenConfig = listen
	// A relay with sockets of its own never dials.
	server.Dialer = netflow.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, errors.New("the relay dialled " + address)
	})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go server.Serve(ctx, conn)
	return conn, listen
}

// startWhoami answers every datagram with the address it came from.
func startWhoami(t *testing.T) *net.UDPAddr {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	t.Cleanup(func() { pc.Close() })

	go func() {
		buf := make([]byte, 2048)
		for {
			_, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := pc.WriteTo([]byte(addr.String()), addr); err != nil {
				return
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

// destinations places the datagrams of a test: the payload names the destination, and every datagram comes from the same socket of a client whichever address the relay received it from.
type destinations struct {
	mut  sync.Mutex
	next netip.AddrPort
	// lost are the destinations the packet filter no longer has a flow for.
	lost map[netip.AddrPort]bool
	// asked counts the lookups.
	asked int
}

var theClient = netip.MustParseAddrPort("192.168.1.5:40000")

func (d *destinations) flow(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
	d.mut.Lock()
	defer d.mut.Unlock()
	d.asked++
	if d.lost[d.next] {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("no such flow")
	}
	return theClient, d.next, nil
}

// sendTo makes the next datagrams of the client ones for dst.
func (d *destinations) sendTo(dst *net.UDPAddr) {
	d.mut.Lock()
	defer d.mut.Unlock()
	d.next = dst.AddrPort()
}

func (d *destinations) lose(dst *net.UDPAddr, lost bool) {
	d.mut.Lock()
	defer d.mut.Unlock()
	if d.lost == nil {
		d.lost = map[netip.AddrPort]bool{}
	}
	d.lost[dst.AddrPort()] = lost
}

// noPacket fails the test when the client receives a datagram.
func noPacket(t *testing.T, client *net.UDPConn, why string) {
	t.Helper()
	client.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 2048)
	if n, err := client.Read(buf); err == nil {
		t.Fatalf("the client received %q, %s", buf[:n], why)
	}
}

// TestPacketServerListen checks the relay with a ListenConfig: whatever a socket of a client sends leaves through one socket, every destination sees the client behind the same address, and each answer finds its way back.
func TestPacketServerListen(t *testing.T) {
	first, second := startWhoami(t), startWhoami(t)
	echo := startEcho(t, "echo:")

	var to destinations
	server := &PacketServer{Flow: to.flow, placeFor: -1}
	relay, listen := startListenServer(t, server)
	client := newClient(t)

	to.sendTo(first)
	seenByFirst := roundTripPacket(t, client, relay, "who")
	to.sendTo(second)
	seenBySecond := roundTripPacket(t, client, relay, "who")
	to.sendTo(echo)
	if got := roundTripPacket(t, client, relay, "three"); got != "echo:three" {
		t.Fatalf("the answer is %q, want %q", got, "echo:three")
	}

	conns := listen.opened()
	if len(conns) != 1 {
		t.Fatalf("the relay opened %d sockets for one client, want 1", len(conns))
	}
	if got := listen.asked[0]; got != "udp4 :0" {
		t.Fatalf("the relay asked for a socket on %q, want %q", got, "udp4 :0")
	}
	want := conns[0].LocalAddr().String()
	if seenByFirst != want || seenBySecond != want {
		t.Fatalf("the destinations saw the client at %s and %s, want both at %s", seenByFirst, seenBySecond, want)
	}

	open := server.sessions.Len()
	if open != 1 {
		t.Fatalf("%d sessions are open, want 1", open)
	}
}

// TestPacketServerListenClients checks that every socket of a client gets a socket of its own.
func TestPacketServerListenClients(t *testing.T) {
	whoami := startWhoami(t)
	server := &PacketServer{Flow: flowTo(whoami)}
	relay, listen := startListenServer(t, server)

	one, two := newClient(t), newClient(t)
	seenOne := roundTripPacket(t, one, relay, "who")
	seenTwo := roundTripPacket(t, two, relay, "who")
	if seenOne == seenTwo {
		t.Fatalf("two clients were both seen at %s", seenOne)
	}
	if got := len(listen.opened()); got != 2 {
		t.Fatalf("the relay opened %d sockets for two clients, want 2", got)
	}
	// And keeps it.
	if again := roundTripPacket(t, one, relay, "who"); again != seenOne {
		t.Fatalf("the first client was seen at %s, then at %s", seenOne, again)
	}
}

// TestPacketServerListenUnsolicited checks what the socket of a client receives from an address the client never sent to: nothing in the packet filter would carry it back, it is dropped. It arrives once the client sent there.
func TestPacketServerListenUnsolicited(t *testing.T) {
	whoami := startWhoami(t)
	stranger := newClient(t)

	var to destinations
	server := &PacketServer{Flow: to.flow, placeFor: -1}
	relay, listen := startListenServer(t, server)
	client := newClient(t)

	to.sendTo(whoami)
	roundTripPacket(t, client, relay, "who")
	socket := listen.opened()[0].LocalAddr()

	if _, err := stranger.WriteTo([]byte("unsolicited"), socket); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	noPacket(t, client, "from an address it never sent to")

	// The client sends there, the stranger is a destination of its own now.
	to.sendTo(stranger.LocalAddr().(*net.UDPAddr))
	if _, err := client.WriteToUDP([]byte("hello"), relay.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("WriteToUDP: %v", err)
	}
	buf := make([]byte, 2048)
	stranger.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, from, err := stranger.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("the destination received %q, %v", buf[:n], err)
	}
	if from.String() != socket.String() {
		t.Fatalf("the destination heard from %s, want the socket of the client %s", from, socket)
	}
	if _, err := stranger.WriteTo([]byte("solicited"), socket); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err = client.Read(buf)
	if err != nil || string(buf[:n]) != "solicited" {
		t.Fatalf("the client received %q, %v, want the datagram of the destination it sent to", buf[:n], err)
	}
}

// TestPacketServerListenFlows checks that the answer of a destination goes to the address the datagrams for that destination came from. The packet filter may show every flow of one socket at another address, an answer sent to the address of another flow would reach the client as one of the wrong destination.
func TestPacketServerListenFlows(t *testing.T) {
	first, second := startEcho(t, "first:"), startEcho(t, "second:")

	var to destinations
	server := &PacketServer{Flow: to.flow}
	relay, listen := startListenServer(t, server)
	// The two flows of the one client, the way the relay sees them.
	flowFirst, flowSecond := newClient(t), newClient(t)

	to.sendTo(first)
	if got := roundTripPacket(t, flowFirst, relay, "one"); got != "first:one" {
		t.Fatalf("the answer is %q, want %q", got, "first:one")
	}
	to.sendTo(second)
	if got := roundTripPacket(t, flowSecond, relay, "two"); got != "second:two" {
		t.Fatalf("the answer is %q, want %q", got, "second:two")
	}
	to.sendTo(first)
	if got := roundTripPacket(t, flowFirst, relay, "three"); got != "first:three" {
		t.Fatalf("the answer is %q, want %q", got, "first:three")
	}
	noPacket(t, flowSecond, "the answer of another flow")
	if got := len(listen.opened()); got != 1 {
		t.Fatalf("the relay opened %d sockets for one client, want 1", got)
	}

	// The packet filter forgot the first flow and knows it by another address now, the answers follow.
	moved := newClient(t)
	if got := roundTripPacket(t, moved, relay, "four"); got != "first:four" {
		t.Fatalf("the answer is %q, want %q", got, "first:four")
	}
	noPacket(t, flowFirst, "at the address the flow had before")
}

// TestPacketServerListenLostFlow checks the answer of a destination that comes after the packet filter forgot the flow: it is dropped, and the socket of the client goes on with its other destinations.
func TestPacketServerListenLostFlow(t *testing.T) {
	echo := startEcho(t, "echo:")
	// The destination answers when the test says so.
	late := newClient(t)
	lateAddr := late.LocalAddr().(*net.UDPAddr)

	var to destinations
	server := &PacketServer{Flow: to.flow, flowCheck: 20 * time.Millisecond, placeFor: -1}
	relay, listen := startListenServer(t, server)
	client := newClient(t)

	to.sendTo(lateAddr)
	if _, err := client.WriteToUDP([]byte("one"), relay.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("WriteToUDP: %v", err)
	}
	buf := make([]byte, 2048)
	late.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, socket, err := late.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "one" {
		t.Fatalf("the destination received %q, %v", buf[:n], err)
	}

	// An answer that is merely late arrives, the flow is looked up again.
	time.Sleep(60 * time.Millisecond)
	if _, err := late.WriteTo([]byte("late"), socket); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err = client.Read(buf); err != nil || string(buf[:n]) != "late" {
		t.Fatalf("the client received %q, %v, want the late answer", buf[:n], err)
	}

	to.lose(lateAddr, true)
	time.Sleep(60 * time.Millisecond)
	if _, err := late.WriteTo([]byte("lost"), socket); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	noPacket(t, client, "for a flow that is gone")
	// Nothing is known about the flow any more, the next answer is not even looked up.
	to.mut.Lock()
	asked := to.asked
	to.mut.Unlock()
	if _, err := late.WriteTo([]byte("lost again"), socket); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	noPacket(t, client, "for a flow that is gone")
	to.mut.Lock()
	if to.asked != asked {
		t.Fatalf("the flow that is gone was looked up %d more times", to.asked-asked)
	}
	to.mut.Unlock()

	// The socket goes on with another destination.
	to.sendTo(echo)
	if got := roundTripPacket(t, client, relay, "two"); got != "echo:two" {
		t.Fatalf("the answer is %q, want %q", got, "echo:two")
	}
	// And the destination is heard again as soon as the client sends there.
	to.lose(lateAddr, false)
	to.sendTo(lateAddr)
	go func() {
		buf := make([]byte, 2048)
		n, from, err := late.ReadFrom(buf)
		if err == nil {
			late.WriteTo(append([]byte("again:"), buf[:n]...), from)
		}
	}()
	late.SetReadDeadline(time.Now().Add(5 * time.Second))
	if got := roundTripPacket(t, client, relay, "three"); got != "again:three" {
		t.Fatalf("the answer is %q, want %q", got, "again:three")
	}
	if got := len(listen.opened()); got != 1 {
		t.Fatalf("the relay opened %d sockets for one client, want 1", got)
	}
}

// TestPacketServerListenIdle checks that the socket of a client is closed once nothing went through it for a while, and that the client gets a new one when it sends again.
func TestPacketServerListenIdle(t *testing.T) {
	echo := startEcho(t, "echo:")
	server := &PacketServer{IdleTimeout: 50 * time.Millisecond, Flow: flowTo(echo)}
	relay, listen := startListenServer(t, server)
	client := newClient(t)

	// The session is not over while there is traffic.
	for range 5 {
		if got := roundTripPacket(t, client, relay, "one"); got != "echo:one" {
			t.Fatalf("the answer is %q, want %q", got, "echo:one")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := len(listen.opened()); got != 1 {
		t.Fatalf("the relay opened %d sockets while the client kept sending, want 1", got)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		open := server.sessions.Len()
		if open == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the idle session was not closed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := listen.opened()[0].WriteTo([]byte("late"), echo); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("writing to the socket of the idle session returned %v, want net.ErrClosed", err)
	}

	if got := roundTripPacket(t, client, relay, "two"); got != "echo:two" {
		t.Fatalf("the answer is %q, want %q", got, "echo:two")
	}
	if got := len(listen.opened()); got != 2 {
		t.Fatalf("the relay opened %d sockets, want 2", got)
	}
}

// TestPacketServerListenFails checks that a client whose socket cannot be opened is served again once it can.
func TestPacketServerListenFails(t *testing.T) {
	echo := startEcho(t, "echo:")

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	relay := pc.(*net.UDPConn)

	var failed atomic.Bool
	failed.Store(true)
	tried := make(chan struct{}, 8)
	server := &PacketServer{
		Flow: flowTo(echo),
		ListenConfig: netflow.ListenPacketFunc(func(ctx context.Context, network, address string) (net.PacketConn, error) {
			tried <- struct{}{}
			if failed.Load() {
				return nil, errors.New("no socket")
			}
			return net.ListenPacket("udp4", "127.0.0.1:0")
		}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.Serve(ctx, relay)

	client := newClient(t)
	if _, err := client.WriteToUDP([]byte("dropped"), relay.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("WriteToUDP: %v", err)
	}
	select {
	case <-tried:
	case <-time.After(5 * time.Second):
		t.Fatal("the relay did not open a socket")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		open := server.sessions.Len()
		if open == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the session without a socket was kept")
		}
		time.Sleep(10 * time.Millisecond)
	}

	failed.Store(false)
	if got := roundTripPacket(t, client, relay, "kept"); got != "echo:kept" {
		t.Fatalf("the answer is %q, want %q", got, "echo:kept")
	}
}

// TestPacketServerStream checks that a session is not over while its destination keeps sending, a client that only listens after its first datagram hears all of it.
func TestPacketServerStream(t *testing.T) {
	for _, test := range []struct {
		name  string
		start func(t *testing.T, server *PacketServer) *net.UDPConn
	}{
		{"a connection for every flow", func(t *testing.T, server *PacketServer) *net.UDPConn {
			relay, _ := startPacketServer(t, server)
			return relay
		}},
		{"a socket for every client", func(t *testing.T, server *PacketServer) *net.UDPConn {
			relay, _ := startListenServer(t, server)
			return relay
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := newClient(t)
			server := &PacketServer{
				IdleTimeout: 80 * time.Millisecond,
				Flow:        flowTo(source.LocalAddr().(*net.UDPAddr)),
			}
			relay := test.start(t, server)
			client := newClient(t)

			if _, err := client.WriteToUDP([]byte("start"), relay.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatalf("WriteToUDP: %v", err)
			}
			buf := make([]byte, 2048)
			source.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, to, err := source.ReadFrom(buf)
			if err != nil {
				t.Fatalf("the destination received nothing: %v", err)
			}

			// Four times as long as a session without traffic lasts.
			for i := range 16 {
				want := "part " + strconv.Itoa(i)
				if _, err := source.WriteTo([]byte(want), to); err != nil {
					t.Fatalf("WriteTo: %v", err)
				}
				client.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, err := client.Read(buf)
				if err != nil || string(buf[:n]) != want {
					t.Fatalf("the client received %q, %v, want %q", buf[:n], err, want)
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
}

// TestPacketFlowPlaced checks that the packet filter is asked about the flow of an address once for the datagrams that follow within flowCheck, and again after that.
func TestPacketFlowPlaced(t *testing.T) {
	echo := startEcho(t, "echo:")
	var asked atomic.Int32
	server := &PacketServer{
		flowCheck: 300 * time.Millisecond,
		Flow: func(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
			asked.Add(1)
			return remote.AddrPort(), echo.AddrPort(), nil
		},
	}
	relay, _ := startPacketServer(t, server)
	client := newClient(t)

	for i := range 10 {
		payload := strconv.Itoa(i)
		if got := roundTripPacket(t, client, relay, payload); got != "echo:"+payload {
			t.Fatalf("the answer is %q, want %q", got, "echo:"+payload)
		}
	}
	if got := asked.Load(); got != 1 {
		t.Fatalf("the flow was asked about %d times for 10 datagrams in a row, want 1", got)
	}

	// Another address is another flow.
	other := newClient(t)
	roundTripPacket(t, other, relay, "other")
	if got := asked.Load(); got != 2 {
		t.Fatalf("the flow was asked about %d times after another client, want 2", got)
	}

	time.Sleep(400 * time.Millisecond)
	roundTripPacket(t, client, relay, "later")
	if got := asked.Load(); got != 3 {
		t.Fatalf("the flow was asked about %d times after flowCheck passed, want 3", got)
	}
}

// TestPacketFlowNotPlaced checks that a datagram whose flow the packet filter could not tell leaves nothing behind, the next one asks again.
func TestPacketFlowNotPlaced(t *testing.T) {
	var asked atomic.Int32
	p := &Packet{Flow: func(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
		asked.Add(1)
		return client, dst, errors.New("unknown flow")
	}}
	p.placed = map[netip.AddrPort]placement{}
	remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5000}
	for range 3 {
		if _, _, _, err := p.flow(remote, remote); err == nil {
			t.Fatal("flow placed a datagram Flow could not tell")
		}
	}
	if got := asked.Load(); got != 3 {
		t.Fatalf("Flow was asked %d times, want 3", got)
	}
}
