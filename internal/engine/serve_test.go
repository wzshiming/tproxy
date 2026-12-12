package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/handler/udp"
	"github.com/wzshiming/tproxy/internal/redirect"
)

// The tests of this file run the calls of the proxy on rules that are not real, on every platform and without privileges. Nothing is redirected, the clients of the tests send straight to the sockets of the relays, and the rules tell the relays a destination of their own. What the packet filter of the system does with real rules is checked by the end to end tests.

const (
	fakeDestination       = "1.2.3.4:8080"
	fakePacketDestination = "1.2.3.4:9053"
	// fakeDNSTarget is the target of the queries the DNS capture cannot place, the fake rules know nothing about them.
	fakeDNSTarget = "0.0.0.0:53"
)

func (f *fakeRules) OriginalDestination(conn *net.TCPConn) (net.Addr, error) {
	return net.ResolveTCPAddr("tcp", fakeDestination)
}

// PacketFlow tells the capture that every datagram was meant for the same destination, the client is the socket the datagram was received from. It cannot tell where the datagrams of the DNS capture were meant to go, like a Linux kernel without nf_conntrack_netlink.
func (f *fakeRules) PacketFlow(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
	f.mut.Lock()
	var dns int
	if len(f.redirects) != 0 {
		dns = f.redirects[len(f.redirects)-1].DNS
	}
	f.mut.Unlock()
	if dns != 0 && local.Port == dns {
		return client, dst, errors.New("the fake rules cannot place a DNS query")
	}
	return remote.AddrPort(), netip.MustParseAddrPort(fakePacketDestination), nil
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

// testHandler serves the flows of the tests the way the command does: the connections and the datagrams through dialer, and the datagrams through listen too when it is set. The DNS flows are echoed, and their targets sent to dns.
func testHandler(dialer netflow.Dialer, listen netflow.PacketListener, dns chan<- string) netflow.Handler {
	m := netflow.NewServeMux()
	m.Handle("tcp", "", &tcp.Handler{DialContext: dialOf(dialer)})
	m.Handle("udp", "", &udp.Handler{DialContext: dialOf(dialer), ListenPacket: listenOf(listen)})
	m.Handle("udp", ":53", netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		dns <- "dns " + f.Target().String()
		conn, err := f.Accept()
		if err != nil {
			return
		}
		pc := conn.(net.PacketConn)
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], from)
		}
	}))
	return m
}

// waitRedirects returns the ports of the n-th call of Redirect of the last rules of the IPv4 traffic, once it was made.
func (f *fakeMachine) waitRedirects(t *testing.T, n int) redirect.Ports {
	t.Helper()
	return f.waitRedirectsOf(t, redirect.IPv4, n)
}

// waitRedirectsOf is waitRedirects for the rules of family.
func (f *fakeMachine) waitRedirectsOf(t *testing.T, family redirect.Family, n int) redirect.Ports {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		f.createdMut.Lock()
		created := f.created
		if family == redirect.IPv6 {
			created = f.created6
		}
		var rules *fakeRules
		if len(created) != 0 {
			rules = created[len(created)-1]
		}
		f.createdMut.Unlock()
		if rules != nil {
			rules.mut.Lock()
			redirects := rules.redirects
			rules.mut.Unlock()
			if len(redirects) >= n {
				return redirects[n-1]
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the rules were not changed %d times", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// useFakeMachine puts rules that are not real in the place of the rules of the machine for the time of a test.
func useFakeMachine(t *testing.T) *fakeMachine {
	t.Helper()
	fake := newFakeMachine()
	real := machine
	machine = fake.redirection
	t.Cleanup(func() { machine = real })
	return fake
}

// echoDialer connects every flow to an echo on the loopback interface, and records what it was asked for.
type echoDialer struct {
	stream, packet string
	asked          chan string
}

func startEchoDialer(t *testing.T) *echoDialer {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], from)
		}
	}()

	return &echoDialer{stream: ln.Addr().String(), packet: pc.LocalAddr().String(), asked: make(chan string, 64)}
}

func (d *echoDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.asked <- network + " " + address
	target := d.stream
	if network == "udp" {
		target = d.packet
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, target)
}

func (d *echoDialer) expect(t *testing.T, want string) {
	t.Helper()
	select {
	case got := <-d.asked:
		if got != want {
			t.Fatalf("the dialer was asked for %q, want %q", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the dialer was not asked for %q", want)
	}
}

// echoed sends a payload on a socket or a connection and waits for its echo.
func echoed(t *testing.T, conn net.Conn, payload string) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !bytes.Equal(buf, []byte(payload)) {
		t.Fatalf("the echo is %q, want %q", buf, payload)
	}
}

func dialLoopback(t *testing.T, network string, port int) net.Conn {
	t.Helper()
	conn, err := net.Dial(network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Logf("%s", bytes.TrimRight(p, "\n"))
	return len(p), nil
}

// served is a Serve that runs in the background of a test, on a Capture of fake rules.
type served struct {
	capture *Capture
	cancel  context.CancelFunc
	done    chan error
}

func startServe(t *testing.T, h netflow.Handler, cfg Config, opts Options) *served {
	t.Helper()
	c, err := open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &served{capture: c, cancel: cancel, done: make(chan error, 1)}
	go func() { s.done <- Serve(ctx, c, h, opts) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-s.done:
			s.done <- err
		case <-time.After(10 * time.Second):
			t.Error("Serve did not return at the end of the test")
		}
	})
	return s
}

func (s *served) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-s.done:
		s.done <- err
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return")
		return nil
	}
}

func testOptions(t *testing.T) Options {
	return Options{Logger: log.New(testWriter{t}, "", 0)}
}

// TestServe checks that the connections and the DNS queries reach the handler, and that Serve removes the rules and closes the listener once ctx ends, returning ctx.Err().
func TestServe(t *testing.T) {
	fake := useFakeMachine(t)
	dialer := startEchoDialer(t)
	call := startServe(t, testHandler(dialer, nil, dialer.asked), Config{DNS: true}, testOptions(t))
	ports := fake.waitRedirects(t, 1)
	if ports.TCP == 0 || ports.UDP != 0 || ports.DNS == 0 {
		t.Fatalf("the rules redirect to %+v, want the listener and a DNS relay", ports)
	}

	echoed(t, dialLoopback(t, "tcp", ports.TCP), "hello-stream")
	dialer.expect(t, "tcp "+fakeDestination)
	echoed(t, dialLoopback(t, "udp", ports.DNS), "who-is-example")
	dialer.expect(t, "dns "+fakeDNSTarget)

	call.cancel()
	if err := call.wait(t); !errors.Is(err, context.Canceled) {
		t.Fatalf("Serve returned %v, want context.Canceled", err)
	}
	fake.rulesCreated(t, 1).expect(t, 1, ports)
	if conn, err := call.capture.v4.ln.Accept(); err == nil {
		conn.Close()
		t.Fatal("the listener is still open after Serve returned")
	}
}

// TestServeClosed checks that Serve stops, with an error that wraps net.ErrClosed, when its Capture is closed under it, and removes the rules once.
func TestServeClosed(t *testing.T) {
	fake := useFakeMachine(t)
	dialer := startEchoDialer(t)
	call := startServe(t, testHandler(dialer, nil, dialer.asked), Config{UDP: true}, testOptions(t))
	ports := fake.waitRedirects(t, 1)

	if err := call.capture.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := call.wait(t); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve returned %v, want an error that wraps net.ErrClosed", err)
	}
	fake.rulesCreated(t, 1).expect(t, 1, ports)
}

// TestServeNilHandler checks that a nil handler refuses the connections.
func TestServeNilHandler(t *testing.T) {
	fake := useFakeMachine(t)
	startServe(t, nil, Config{}, testOptions(t))
	ports := fake.waitRedirects(t, 1)

	// The reset may come before the dial returns, as on macOS, or after.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(ports.TCP)), 10*time.Second)
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Dial of a refused connection: %v, want it to be reset", err)
		}
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Read of a refused connection: %v, want it to fail at once", err)
	}
}

// TestServeOnce checks that a Capture is served once: a second Serve fails and leaves the first one running.
func TestServeOnce(t *testing.T) {
	fake := useFakeMachine(t)
	dialer := startEchoDialer(t)
	h := testHandler(dialer, nil, dialer.asked)
	call := startServe(t, h, Config{}, testOptions(t))
	ports := fake.waitRedirects(t, 1)

	// The first Serve serves once a connection gets through.
	echoed(t, dialLoopback(t, "tcp", ports.TCP), "hello-stream")
	dialer.expect(t, "tcp "+fakeDestination)
	if err := Serve(context.Background(), call.capture, h, testOptions(t)); err == nil {
		t.Fatal("a second Serve of the Capture succeeded")
	}
	echoed(t, dialLoopback(t, "tcp", ports.TCP), "hello-again")
	dialer.expect(t, "tcp "+fakeDestination)
	fake.rulesCreated(t, 1).expect(t, 0, ports)
}

// TestOpenOneAtATime checks that a machine has one Capture open at a time, and that closing it lets another open.
func TestOpenOneAtATime(t *testing.T) {
	fake := useFakeMachine(t)
	first, err := open(context.Background(), Config{})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if second, err := open(context.Background(), Config{UDP: true}); err == nil {
		second.Close()
		t.Fatal("a second Capture opened while the first one is open")
	}
	fake.rulesCreated(t, 1)
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close again: %v", err)
	}
	fake.rulesCreated(t, 1).expect(t, 1, redirect.Ports{TCP: portOf(first.v4.ln.Addr())})

	again, err := open(context.Background(), Config{})
	if err != nil {
		t.Fatalf("open after Close: %v", err)
	}
	again.Close()
}

// TestOpenFails checks that an Open whose rules cannot redirect removes them, closes its sockets and leaves the machine free.
func TestOpenFails(t *testing.T) {
	fake := useFakeMachine(t)
	failed := errors.New("the packet filter said no")
	fake.next = &fakeRules{failures: []error{failed}}
	if c, err := open(context.Background(), Config{UDP: true}); !errors.Is(err, failed) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("open returned %v, want the error of the rules", err)
	}
	rules := fake.rulesCreated(t, 1)
	rules.mut.Lock()
	tried := rules.redirects[0]
	closed := rules.closed
	rules.mut.Unlock()
	if closed != 1 {
		t.Fatalf("the rules were removed %d times, want 1", closed)
	}
	// The sockets are closed: their ports can be bound again.
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tried.TCP)))
	if err != nil {
		t.Fatalf("the listener of the failed Open is still open: %v", err)
	}
	ln.Close()

	c, err := open(context.Background(), Config{})
	if err != nil {
		t.Fatalf("open after the failure: %v", err)
	}
	c.Close()
}

// TestOpenBypass checks that the rules are created with the bypass lists of the Config.
func TestOpenBypass(t *testing.T) {
	fake := useFakeMachine(t)
	cfg := Config{Backend: "other", Bypass: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("1.2.3.4/32")}, UDPBypassPorts: []int{4500}}
	c, err := open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer c.Close()
	if want := []string{"10.0.0.0/8", "1.2.3.4/32"}; !slices.Equal(fake.bypassRoutes, want) || !slices.Equal(fake.bypassPorts, cfg.UDPBypassPorts) {
		t.Fatalf("the rules were created with %v and %v, want %v and %v", fake.bypassRoutes, fake.bypassPorts, want, cfg.UDPBypassPorts)
	}
	if c.Backend != "other" {
		t.Fatalf("Backend = %q, want other", c.Backend)
	}
}

// TestOpenInclude checks that the rules are created to bypass Bypass less Include, and that a prefix of either that is not valid still reaches the backend, which refuses it.
func TestOpenInclude(t *testing.T) {
	fake := useFakeMachine(t)
	prefixes := func(s ...string) []netip.Prefix {
		out := make([]netip.Prefix, len(s))
		for i, p := range s {
			out[i] = netip.MustParsePrefix(p)
		}
		return out
	}
	cfg := Config{Backend: "other", Bypass: prefixes("10.0.0.0/8", "fc00::/7", "192.0.2.0/24"), Include: prefixes("10.128.0.0/9", "fd00::/8", "198.51.100.0/24")}
	c, err := open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer c.Close()
	if want := []string{"10.0.0.0/9", "192.0.2.0/24", "fc00::/8"}; !slices.Equal(fake.bypassRoutes, want) {
		t.Fatalf("the rules were created to bypass %v, want %v: Bypass less Include", fake.bypassRoutes, want)
	}

	for _, cfg := range []Config{
		{Bypass: []netip.Prefix{{}}, Include: prefixes("10.0.0.0/8")},
		{Bypass: prefixes("10.0.0.0/8"), Include: []netip.Prefix{{}}},
	} {
		if routes := cfg.bypassRoutes(); !slices.Contains(routes, netip.Prefix{}.String()) {
			t.Errorf("the bypass routes of Bypass %v and Include %v are %v, want the invalid prefix kept for the backend to refuse", cfg.Bypass, cfg.Include, routes)
		}
	}
}

// TestZeroConfigBypassesNothing checks that the bypass lists are all a Config leaves alone: a zero Config bypasses nothing.
func TestZeroConfigBypassesNothing(t *testing.T) {
	fake := useFakeMachine(t)
	c, err := open(context.Background(), Config{Backend: "other"})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer c.Close()
	if len(fake.bypassRoutes) != 0 || len(fake.bypassPorts) != 0 {
		t.Fatalf("the rules of a zero Config were created with %v and %v, want nothing bypassed", fake.bypassRoutes, fake.bypassPorts)
	}
}

// echoListen is a ListenConfig whose sockets are on no network, every destination answers with the datagram it was sent. It records what it was asked for and where its sockets sent to.
type echoListen struct {
	asked chan string
}

func (l *echoListen) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	l.asked <- "listen " + network + " " + address
	return &echoSocket{asked: l.asked, inbox: make(chan echoPacket, 16), done: make(chan struct{})}, nil
}

func (l *echoListen) expect(t *testing.T, want string) {
	t.Helper()
	select {
	case got := <-l.asked:
		if got != want {
			t.Fatalf("the ListenConfig saw %q, want %q", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the ListenConfig did not see %q", want)
	}
}

type echoPacket struct {
	payload []byte
	from    net.Addr
}

type echoSocket struct {
	asked chan string
	inbox chan echoPacket
	done  chan struct{}
	once  sync.Once
}

func (s *echoSocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	s.asked <- "send " + addr.String()
	s.inbox <- echoPacket{payload: bytes.Clone(p), from: addr}
	return len(p), nil
}

func (s *echoSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case packet := <-s.inbox:
		return copy(p, packet.payload), packet.from, nil
	case <-s.done:
		return 0, nil, net.ErrClosed
	}
}

func (s *echoSocket) Close() error {
	s.once.Do(func() { close(s.done) })
	return nil
}

func (s *echoSocket) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4zero} }
func (s *echoSocket) SetDeadline(t time.Time) error      { return nil }
func (s *echoSocket) SetReadDeadline(t time.Time) error  { return nil }
func (s *echoSocket) SetWriteDeadline(t time.Time) error { return nil }

// TestServeListenConfig checks which way the datagrams go when the handler has a ListenConfig: through a socket of it for every client, while the connections keep going through the Dialer, and the DNS queries through a capture of their own.
func TestServeListenConfig(t *testing.T) {
	fake := useFakeMachine(t)
	dialer := startEchoDialer(t)
	listen := &echoListen{asked: make(chan string, 64)}
	call := startServe(t, testHandler(dialer, listen, dialer.asked), Config{UDP: true, DNS: true}, testOptions(t))
	ports := fake.waitRedirects(t, 1)

	socket := dialLoopback(t, "udp", ports.UDP)
	echoed(t, socket, "hello-packet")
	listen.expect(t, "listen udp4 :0")
	listen.expect(t, "send "+fakePacketDestination)
	// The socket is kept for the client.
	echoed(t, socket, "hello-again")
	listen.expect(t, "send "+fakePacketDestination)
	// Another client gets another one.
	echoed(t, dialLoopback(t, "udp", ports.UDP), "hello-other")
	listen.expect(t, "listen udp4 :0")
	listen.expect(t, "send "+fakePacketDestination)

	echoed(t, dialLoopback(t, "tcp", ports.TCP), "hello-stream")
	dialer.expect(t, "tcp "+fakeDestination)
	// The DNS queries have a capture of their own with the rest of the datagrams as well, the rules send to it the queries to every server, even one of the bypassed networks.
	if ports.DNS == 0 || ports.DNS == ports.UDP {
		t.Fatalf("a Capture of the datagrams and the DNS queries redirects to %+v, want a DNS relay of its own", ports)
	}
	echoed(t, dialLoopback(t, "udp", ports.DNS), "who-is-example")
	dialer.expect(t, "dns "+fakeDNSTarget)

	call.cancel()
	if err := call.wait(t); !errors.Is(err, context.Canceled) {
		t.Fatalf("Serve returned %v, want context.Canceled", err)
	}
	select {
	case got := <-dialer.asked:
		t.Fatalf("the dialer was asked for %q as well", got)
	case got := <-listen.asked:
		t.Fatalf("the ListenConfig saw %q as well", got)
	default:
	}
}

// hasIPv6 reports whether the machine can open a socket on the IPv6 loopback address.
func hasIPv6() bool {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

// TestServeIPv6 checks that the IPv6 traffic is captured by default: it reaches the handler through sockets of its own on ::1, which rules of its own redirect it to, and that the DNS queries it cannot place are taken for queries to [::]:53.
func TestServeIPv6(t *testing.T) {
	if !hasIPv6() {
		t.Skip("no IPv6 loopback address")
	}
	for _, cfg := range []Config{{DNS: true}, {UDP: true}} {
		fake := useFakeMachine(t)
		dialer := startEchoDialer(t)
		call := startServe(t, testHandler(dialer, nil, dialer.asked), cfg, testOptions(t))
		ports := fake.waitRedirects(t, 1)
		ports6 := fake.waitRedirectsOf(t, redirect.IPv6, 1)
		c := call.capture
		if c.v6 == nil || portOf(c.v6.ln.Addr()) != ports6.TCP {
			t.Fatalf("the IPv6 capture is %v, want a listener on the port %d", c.v6, ports6.TCP)
		}
		dial6 := func(network string, port int) net.Conn {
			conn, err := net.Dial(network, net.JoinHostPort("::1", strconv.Itoa(port)))
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			t.Cleanup(func() { conn.Close() })
			return conn
		}

		echoed(t, dial6("tcp6", ports6.TCP), "hello-stream-6")
		dialer.expect(t, "tcp "+fakeDestination)
		// The IPv4 listener still serves the IPv4 traffic.
		echoed(t, dialLoopback(t, "tcp", ports.TCP), "hello-stream-4")
		dialer.expect(t, "tcp "+fakeDestination)
		if cfg.DNS {
			echoed(t, dial6("udp6", ports6.DNS), "who-is-example")
			dialer.expect(t, "dns [::]:53")
		} else {
			echoed(t, dial6("udp6", ports6.UDP), "hello-packet-6")
			dialer.expect(t, "udp "+fakePacketDestination)
		}

		call.cancel()
		if err := call.wait(t); !errors.Is(err, context.Canceled) {
			t.Fatalf("Serve returned %v, want context.Canceled", err)
		}
		fake.createdMut.Lock()
		rules6 := fake.created6[0]
		fake.createdMut.Unlock()
		rules6.expect(t, 1, ports6)
		if conn, err := c.v6.ln.Accept(); err == nil {
			conn.Close()
			t.Fatal("the IPv6 listener is still open after Serve returned")
		}
	}
}

// TestFamilyAddr checks where the sockets of each family are opened.
func TestFamilyAddr(t *testing.T) {
	v4, v6 := &familyCapture{family: redirect.IPv4}, &familyCapture{family: redirect.IPv6}
	for addr, want := range map[string]string{
		"127.0.0.1:1080": "[::1]:1080",
		"0.0.0.0:0":      "[::]:0",
		":1080":          "[::]:1080",
		"10.0.0.1:1081":  "[::1]:1081",
	} {
		if got := v6.addr(addr); got != want {
			t.Errorf("the IPv6 address for %s is %s, want %s", addr, got, want)
		}
		if got := v4.addr(addr); got != addr {
			t.Errorf("the IPv4 address for %s is %s, want it unchanged", addr, got)
		}
	}
}

// TestOpenIPv6Unsupported checks that only the IPv4 traffic is captured, and that Serve says so, where the backend cannot redirect the IPv6 traffic.
func TestOpenIPv6Unsupported(t *testing.T) {
	if !hasIPv6() {
		t.Skip("no IPv6 loopback address")
	}
	fake := useFakeMachine(t)
	newRules := fake.newRedirector
	var asked []redirect.Family
	fake.newRedirector = func(backend string, family redirect.Family, bypassRoutes []string, bypassPorts []int) (redirect.Redirector, error) {
		asked = append(asked, family)
		if family == redirect.IPv6 {
			return nil, fmt.Errorf("no IPv6 here: %w", errors.ErrUnsupported)
		}
		return newRules(backend, family, bypassRoutes, bypassPorts)
	}
	logged := &syncBuffer{}
	call := startServe(t, nil, Config{UDP: true}, Options{Logger: log.New(logged, "", 0)})
	fake.waitRedirects(t, 1)
	if !slices.Equal(asked, []redirect.Family{redirect.IPv4, redirect.IPv6}) {
		t.Fatalf("the rules were asked for %v, want [IPv4 IPv6]", asked)
	}
	if call.capture.v6 != nil {
		t.Fatal("the IPv6 traffic is captured, nothing is redirected to it")
	}
	call.cancel()
	call.wait(t)
	if !strings.Contains(logged.String(), "only the IPv4 traffic is captured") {
		t.Fatalf("Serve did not say the IPv6 traffic is not captured:\n%s", logged.String())
	}
}

// TestOpenIPv6Fails checks that Open fails, and removes the IPv4 rules it installed, when the IPv6 traffic could be captured but its rules fail.
func TestOpenIPv6Fails(t *testing.T) {
	if !hasIPv6() {
		t.Skip("no IPv6 loopback address")
	}
	fake := useFakeMachine(t)
	newRules := fake.newRedirector
	fake.newRedirector = func(backend string, family redirect.Family, bypassRoutes []string, bypassPorts []int) (redirect.Redirector, error) {
		if family == redirect.IPv6 {
			return nil, errors.New("broken")
		}
		return newRules(backend, family, bypassRoutes, bypassPorts)
	}
	if c, err := open(context.Background(), Config{}); err == nil {
		c.Close()
		t.Fatal("open succeeded with broken IPv6 rules")
	}
	fake.rulesCreated(t, 1).expect(t, 1, fake.waitRedirects(t, 1))
	if _, err := open(context.Background(), Config{}); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("open = %v, want the error of the IPv6 rules again, not rules left behind", err)
	}
}

// TestOpenWithoutIPv6 checks that a machine without IPv6 captures its IPv4 traffic, and that Serve says so.
func TestOpenWithoutIPv6(t *testing.T) {
	if hasIPv6() {
		t.Skip("the machine has IPv6")
	}
	fake := useFakeMachine(t)
	logged := &syncBuffer{}
	call := startServe(t, nil, Config{}, Options{Logger: log.New(logged, "", 0)})
	fake.waitRedirects(t, 1)
	if call.capture.v6 != nil {
		t.Fatal("the IPv6 traffic is captured on a machine without IPv6")
	}
	call.cancel()
	call.wait(t)
	if !strings.Contains(logged.String(), "only the IPv4 traffic is captured") {
		t.Fatalf("Serve did not say the IPv6 traffic is not captured:\n%s", logged.String())
	}
}

// syncBuffer is a log the goroutines of Serve write to at once.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestOptionsLogfTakesAnyLogger(t *testing.T) {
	var lines []string
	Options{Logger: flowlog.LoggerFunc(func(v ...any) { lines = append(lines, fmt.Sprint(v...)) })}.logf("%d flows", 3)
	if len(lines) != 1 || lines[0] != "3 flows" {
		t.Fatalf("a LoggerFunc got %q, want [\"3 flows\"]", lines)
	}
}

func TestOptionsLogfOfANilLoggerIsLogDefault(t *testing.T) {
	var captured bytes.Buffer
	defer func(w io.Writer, flags int) {
		log.SetOutput(w)
		log.SetFlags(flags)
	}(log.Writer(), log.Flags())
	log.SetOutput(&captured)
	log.SetFlags(0)
	// Neither a nil Logger nor a nil *log.Logger, which would panic if called, is called: log.Default logs in their place, as in package flowlog.
	for _, logger := range []flowlog.Logger{nil, (*log.Logger)(nil)} {
		captured.Reset()
		Options{Logger: logger}.logf("%d flows", 3)
		if got := captured.String(); got != "3 flows\n" {
			t.Errorf("Options{Logger: %#v}.logf logged %q to log.Default, want \"3 flows\\n\"", logger, got)
		}
	}
}
