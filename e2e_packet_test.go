package tproxy_test

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/tproxy"
)

// TestE2EServePacket checks ServePacket, the UDP relay on a socket of the
// caller, on its own: the datagrams of the machine are redirected to the
// socket and the connections are left alone. The socket is wrapped, the way a
// program that keeps track of its sockets does.
func TestE2EServePacket(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	inner := listenPacket(t)
	pc := &trackingPacketConn{PacketConn: inner}

	fwd := startForwarder(t)
	stop := startTProxy(t, tproxy.Options{Dialer: fwd, Verbose: true}, func(ctx context.Context, opts tproxy.Options) error {
		return tproxy.ServePacket(ctx, pc, opts)
	})
	requireRedirectionInstalled(t)

	answer := roundTripUDP(t, testDestinationUDP, []byte("hello-serve-packet"))
	if !bytes.Equal(answer, []byte("hello-serve-packet")) {
		t.Fatalf("the answer is %q, want the echoed datagram", answer)
	}
	expectDestination(t, fwd.destinations, testDestinationUDP)
	if got := pc.received.Load(); got < 1 {
		t.Fatalf("the socket of the caller received %d datagrams, want the one of the test at least", got)
	}

	// A datagram of the size a QUIC connection sends, on a flow of its own.
	large := bytes.Repeat([]byte("0123456789abcdef"), 75) // 1200 bytes
	if answer := roundTripUDP(t, testDestinationUDP, large); !bytes.Equal(answer, large) {
		t.Fatalf("the answer to the large datagram has %d bytes, want the %d that were sent", len(answer), len(large))
	}
	expectDestination(t, fwd.destinations, testDestinationUDP)

	expectNotRedirectedTCP(t, fwd)

	// ServePacket is done with the socket when it returns, and has closed it.
	stop()
	if _, _, err := inner.ReadFrom(make([]byte, 16)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ReadFrom after ServePacket returned: %v, want net.ErrClosed", err)
	}
}

// TestE2EServeAndServePacket runs Serve and ServePacket at the same time with
// the same options, the way a program does that serves the connections and the
// datagrams of a server separately. The two calls share the rules of the
// machine, and the one that is left keeps its traffic when the other stops,
// the flows that are open included.
func TestE2EServeAndServePacket(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	// The address is never really dialed, the echo of the forwarder answers.
	const dnsUpstream = "127.0.0.1:15353"

	type calls struct {
		fwd            *forwarder
		stream, packet *call
	}
	// launch starts the two calls, in the given order when one is first.
	launch := func(t *testing.T, first string) calls {
		t.Helper()
		ln, err := net.Listen("tcp", tproxy.ListenAddr)
		if err != nil {
			t.Fatalf("failed to listen on %s: %v", tproxy.ListenAddr, err)
		}
		pc := listenPacket(t)

		fwd := startForwarder(t)
		opts := tproxy.Options{Dialer: fwd, DNS: dnsUpstream, Verbose: true}
		stream := func() *call {
			return launchCall(t, opts, func(ctx context.Context, opts tproxy.Options) error {
				return tproxy.Serve(ctx, ln, opts)
			})
		}
		packet := func() *call {
			return launchCall(t, opts, func(ctx context.Context, opts tproxy.Options) error {
				return tproxy.ServePacket(ctx, pc, opts)
			})
		}

		c := calls{fwd: fwd}
		switch first {
		case "stream":
			c.stream = stream()
			c.stream.waitReady()
			c.packet = packet()
			c.packet.waitReady()
		case "packet":
			c.packet = packet()
			c.packet.waitReady()
			c.stream = stream()
			c.stream.waitReady()
		default:
			// Both at once, the way the two halves of a server start.
			c.stream, c.packet = stream(), packet()
			c.stream.waitReady()
			c.packet.waitReady()
		}
		requireRedirectionInstalled(t)
		return c
	}

	// everything checks the three kinds of traffic the two calls serve, and
	// returns a connection and a socket that stay open.
	everything := func(t *testing.T, c calls) (net.Conn, net.Conn) {
		t.Helper()
		conn := dialDestination(t, testDestinationAddr)
		roundTrip(t, conn, []byte("hello-stream"))
		expectDestination(t, c.fwd.destinations, testDestinationAddr)

		socket, err := net.Dial("udp", testDestinationUDP)
		if err != nil {
			t.Fatalf("failed to dial the redirected %s: %v", testDestinationUDP, err)
		}
		t.Cleanup(func() { socket.Close() })
		roundTripPacket(t, socket, []byte("hello-packet"))
		expectDestination(t, c.fwd.destinations, testDestinationUDP)

		query := []byte("who-is-example-shared")
		if answer := queryDNS(t, query); !bytes.Equal(answer, query) {
			t.Fatalf("the DNS answer is %q, want the echoed query %q", answer, query)
		}
		expectDestination(t, c.fwd.destinations, dnsUpstream)
		// A query that was sent twice was relayed twice, what comes next
		// starts with nothing left over.
		drainDestinations(c.fwd)
		return conn, socket
	}

	t.Run("the listener is left", func(t *testing.T) {
		c := launch(t, "")
		conn, _ := everything(t, c)

		if !c.packet.stop() {
			t.Fatal("ServePacket did not return")
		}
		// The rules are still there for the connections, the one that is open
		// goes on and new ones are redirected.
		requireRedirectionInstalled(t)
		roundTrip(t, conn, []byte("hello-again"))
		expectNoDestination(t, c.fwd.destinations, 0)
		roundTrip(t, dialDestination(t, testDestinationAddr), []byte("hello-new-connection"))
		expectDestination(t, c.fwd.destinations, testDestinationAddr)

		// The datagrams are no longer redirected, nothing answers them.
		expectNotRedirectedUDP(t, c.fwd)

		if !c.stream.stop() {
			t.Fatal("Serve did not return")
		}
		requireSystemRestored(t)
	})

	t.Run("the socket is left", func(t *testing.T) {
		// ServePacket starts first, the DNS relay is its own and stays with it.
		c := launch(t, "packet")
		_, socket := everything(t, c)

		if !c.stream.stop() {
			t.Fatal("Serve did not return")
		}
		// The rules are still there for the datagrams, the flow that is open
		// goes on and new ones are redirected.
		requireRedirectionInstalled(t)
		roundTripPacket(t, socket, []byte("hello-again"))
		expectNoDestination(t, c.fwd.destinations, 0)
		if answer := roundTripUDP(t, testDestinationUDP, []byte("hello-new-flow")); !bytes.Equal(answer, []byte("hello-new-flow")) {
			t.Fatalf("the answer is %q, want the echoed datagram", answer)
		}
		expectDestination(t, c.fwd.destinations, testDestinationUDP)

		query := []byte("who-is-example-left")
		if answer := queryDNS(t, query); !bytes.Equal(answer, query) {
			t.Fatalf("the DNS answer is %q, want the echoed query %q", answer, query)
		}
		expectDestination(t, c.fwd.destinations, dnsUpstream)

		expectNotRedirectedTCP(t, c.fwd)

		if !c.packet.stop() {
			t.Fatal("ServePacket did not return")
		}
		requireSystemRestored(t)
	})

	t.Run("the DNS relay stops with its call", func(t *testing.T) {
		// Serve starts first, the DNS relay is its own and stops with it. The
		// queries are datagrams like any other then.
		c := launch(t, "stream")
		everything(t, c)

		if !c.stream.stop() {
			t.Fatal("Serve did not return")
		}
		query := []byte("who-is-example-datagram")
		if answer := queryDNS(t, query); !bytes.Equal(answer, query) {
			t.Fatalf("the answer is %q, want the echoed datagram %q", answer, query)
		}
		expectDestination(t, c.fwd.destinations, testDestinationDNS)

		if !c.packet.stop() {
			t.Fatal("ServePacket did not return")
		}
		requireSystemRestored(t)
	})
}

// TestE2EServePacketNextToOthers checks the calls that cannot run next to a
// ServePacket, the machine has one set of rules. They are refused, they close
// what they were given, and the call that runs keeps its traffic.
func TestE2EServePacketNextToOthers(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	fwd := startForwarder(t)
	opts := tproxy.Options{Dialer: fwd, Bypass: bypassAllExcept(t, testDestination)}
	running := listenPacket(t)
	startTProxy(t, opts, func(ctx context.Context, opts tproxy.Options) error {
		return tproxy.ServePacket(ctx, running, opts)
	})
	opts.Logger = testLogger(t)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	for _, test := range []struct {
		name string
		opts func(tproxy.Options) tproxy.Options
		// stream runs Serve, ServePacket otherwise.
		stream bool
	}{
		{name: "a second socket", opts: func(o tproxy.Options) tproxy.Options { return o }},
		{name: "a listener with a socket of its own", stream: true, opts: func(o tproxy.Options) tproxy.Options {
			o.UDP = true
			return o
		}},
		{name: "another bypass list", stream: true, opts: func(o tproxy.Options) tproxy.Options {
			o.Bypass = o.Bypass[1:]
			return o
		}},
		{name: "other bypass ports", stream: true, opts: func(o tproxy.Options) tproxy.Options {
			o.UDPBypassPorts = []int{4500}
			return o
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var err error
			if test.stream {
				ln, listenErr := net.Listen("tcp", tproxy.ListenAddr)
				if listenErr != nil {
					t.Fatalf("failed to listen on %s: %v", tproxy.ListenAddr, listenErr)
				}
				err = tproxy.Serve(ctx, ln, test.opts(opts))
				if conn, acceptErr := ln.Accept(); acceptErr == nil {
					conn.Close()
					t.Error("Serve left the listener open")
				}
			} else {
				pc := listenPacket(t)
				err = tproxy.ServePacket(ctx, pc, test.opts(opts))
				if _, _, readErr := pc.ReadFrom(make([]byte, 16)); !errors.Is(readErr, net.ErrClosed) {
					t.Errorf("ReadFrom after ServePacket returned: %v, want net.ErrClosed", readErr)
				}
			}
			if err == nil || ctx.Err() != nil {
				t.Fatalf("the call returned %v, want it to be refused", err)
			}
			t.Logf("the call returned %v", err)

			// The call that runs is not disturbed.
			requireRedirectionInstalled(t)
			if answer := roundTripUDP(t, testDestinationUDP, []byte("hello-still")); !bytes.Equal(answer, []byte("hello-still")) {
				t.Fatalf("the answer is %q, want the echoed datagram", answer)
			}
			expectDestination(t, fwd.destinations, testDestinationUDP)
		})
	}
}

// TestE2EServePacketClosedSocket checks that ServePacket takes the rules down
// when the socket is closed under it. The datagrams of the machine would be
// sent to a port nothing reads otherwise.
func TestE2EServePacketClosedSocket(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	pc := listenPacket(t)
	watcher := &logWatcher{t: t, marker: redirectedMarker, ready: make(chan struct{})}
	opts := tproxy.Options{
		Logger: log.New(watcher, "[e2e] ", log.LstdFlags),
		Bypass: bypassAllExcept(t, testDestination),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tproxy.ServePacket(ctx, pc, opts) }()
	// Whatever happens, the rules do not outlive the test.
	finished := false
	t.Cleanup(func() {
		cancel()
		if !finished {
			<-done
		}
		watcher.mute()
	})

	select {
	case <-watcher.ready:
	case err := <-done:
		finished = true
		t.Fatalf("ServePacket returned before the redirection was installed: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the redirection was not installed in time")
	}

	pc.Close()
	select {
	case err := <-done:
		finished = true
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("ServePacket returned %v, want an error that wraps net.ErrClosed", err)
		}
		t.Logf("ServePacket: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("ServePacket kept running without its socket")
	}
	requireSystemRestored(t)
}

// TestE2EServePacketErrors checks the sockets ServePacket cannot work with, it
// has to say so, close them and leave the system the way it was.
func TestE2EServePacketErrors(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	// The datagrams never reach a socket on this address, or its answers do
	// not leave from the address the clients sent to.
	unreachable := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 1}
	if runtime.GOOS != "windows" {
		unreachable = &net.UDPAddr{IP: net.IPv4zero.To4(), Port: 1}
	}

	for _, test := range []struct {
		name string
		addr net.Addr
	}{
		{"unreachable socket", unreachable},
		{"not a UDP socket", &net.UnixAddr{Name: "relay.sock", Net: "unixgram"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			pc := &fakePacketConn{addr: test.addr, closed: make(chan struct{})}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			err := tproxy.ServePacket(ctx, pc, tproxy.Options{Logger: testLogger(t)})
			if err == nil || ctx.Err() != nil {
				t.Fatalf("ServePacket returned %v, want it to refuse the socket", err)
			}
			t.Logf("ServePacket: %v", err)
			select {
			case <-pc.closed:
			default:
				t.Fatal("ServePacket left the socket open")
			}
			requireSystemRestored(t)
		})
	}
}

// listenPacket opens a socket the redirected datagrams reach, the way the
// caller of ServePacket does.
func listenPacket(t *testing.T) net.PacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", tproxy.ListenAddr)
	if err != nil {
		t.Fatalf("failed to listen for UDP on %s: %v", tproxy.ListenAddr, err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc
}

// roundTripPacket sends a datagram on a socket that stays open and waits for
// its echo. A datagram may be lost, it is sent again like a client would, and
// the echo of an earlier attempt is as good as the one of the last.
func roundTripPacket(t *testing.T, socket net.Conn, payload []byte) {
	t.Helper()
	buf := make([]byte, 65535)
	for range 3 {
		if _, err := socket.Write(payload); err != nil {
			t.Fatalf("failed to send the datagram: %v", err)
		}
		socket.SetReadDeadline(time.Now().Add(4 * time.Second))
		for {
			n, err := socket.Read(buf)
			if err != nil {
				if !isTimeout(err) {
					t.Fatalf("failed to read the answer: %v", err)
				}
				break
			}
			if bytes.Equal(buf[:n], payload) {
				return
			}
		}
	}
	t.Fatalf("no answer to the datagram sent to %s", socket.RemoteAddr())
}

// drainDestinations forgets what the dialer was asked for so far.
func drainDestinations(fwd *forwarder) {
	for {
		select {
		case <-fwd.destinations:
		default:
			return
		}
	}
}

// expectNotRedirectedTCP checks that a connection to the test destination is
// left alone. Nothing listens there, the connection is not established.
func expectNotRedirectedTCP(t *testing.T, fwd *forwarder) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", testDestinationAddr, 3*time.Second)
	if err == nil {
		conn.Close()
		t.Fatalf("a connection to %s was established, the TCP traffic is redirected", testDestinationAddr)
	}
	expectNoDestination(t, fwd.destinations, 0)
}

// expectNotRedirectedUDP checks that a datagram to the test destination is
// left alone. Nothing answers there, and the dialer never hears of it.
func expectNotRedirectedUDP(t *testing.T, fwd *forwarder) {
	t.Helper()
	conn, err := net.Dial("udp", testDestinationUDP)
	if err != nil {
		t.Fatalf("failed to dial %s: %v", testDestinationUDP, err)
	}
	defer conn.Close()
	// The network may refuse the datagram, that is as good as no answer.
	_, _ = conn.Write([]byte("hello-nobody"))
	expectNoDestination(t, fwd.destinations, 2*time.Second)
}

// trackingPacketConn is a socket of a program that keeps track of the
// datagrams it receives, it wraps the socket of the system.
type trackingPacketConn struct {
	net.PacketConn
	received atomic.Int64
}

func (c *trackingPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil {
		c.received.Add(1)
	}
	return n, addr, err
}

// fakePacketConn is a socket that only has an address.
type fakePacketConn struct {
	net.PacketConn
	addr   net.Addr
	closed chan struct{}
	once   sync.Once
}

func (c *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}

func (c *fakePacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *fakePacketConn) LocalAddr() net.Addr { return c.addr }
