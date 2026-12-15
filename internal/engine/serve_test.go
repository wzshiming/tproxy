package engine

import (
	"bytes"
	"context"
	"crypto/tls"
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
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/handler/udp"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy/internal/mark"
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

// FlowSource tells that the client of every flow is its source, as a backend that keeps the source of what it redirects does.
func (f *fakeRules) FlowSource(_ string, client, _ netip.AddrPort) (netip.AddrPort, bool) {
	return client, true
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
		conn, err := netflow.Accept(f)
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
func (f *fakeMachine) waitRedirects(t *testing.T, n int) testPorts {
	t.Helper()
	return f.waitRedirectsOf(t, redirect.IPv4, n)
}

// waitRedirectsOf is waitRedirects for the rules of family.
func (f *fakeMachine) waitRedirectsOf(t *testing.T, family redirect.Family, n int) testPorts {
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
	call := startServe(t, testHandler(dialer, nil, dialer.asked), Config{Rules: testRules(false, true)}, testOptions(t))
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
	if conn, err := call.capture.byFamily[redirect.IPv4].ln.Accept(); err == nil {
		conn.Close()
		t.Fatal("the listener is still open after Serve returned")
	}
}

// TestServeClosed checks that Serve stops, with an error that wraps net.ErrClosed, when its Capture is closed under it, and removes the rules once.
func TestServeClosed(t *testing.T) {
	fake := useFakeMachine(t)
	dialer := startEchoDialer(t)
	call := startServe(t, testHandler(dialer, nil, dialer.asked), Config{Rules: testRules(true, false)}, testOptions(t))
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
	startServe(t, nil, Config{Rules: testRules(false, false)}, testOptions(t))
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
	call := startServe(t, h, Config{Rules: testRules(false, false)}, testOptions(t))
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
	first, err := open(context.Background(), Config{Rules: testRules(false, false)})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if second, err := open(context.Background(), Config{Rules: testRules(true, false)}); err == nil {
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
	fake.rulesCreated(t, 1).expect(t, 1, testPorts{TCP: portOf(first.byFamily[redirect.IPv4].ln.Addr())})

	again, err := open(context.Background(), Config{Rules: testRules(false, false)})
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
	if c, err := open(context.Background(), Config{Rules: testRules(true, false)}); !errors.Is(err, failed) {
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

	c, err := open(context.Background(), Config{Rules: testRules(false, false)})
	if err != nil {
		t.Fatalf("open after the failure: %v", err)
	}
	c.Close()
}

// TestOpenSniffed checks the rules of the backends for rules that sniff, see kernel: those that capture or reject without their protocol, and without their destinations where they have domains, those that let the traffic through left out; and that the rules are kept for the flows, which are sniffed.
func TestOpenSniffed(t *testing.T) {
	useFakeMachine(t)
	rules := mustParse(t, "pass->@reserved", "pass:tls->example.com", "reject:quic->*.ads.example", "tls->10.0.0.0/8:443,example.net:443", "tcp->22")
	c, err := open(context.Background(), Config{Rules: rules})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer c.Close()
	if len(c.byFamily[redirect.IPv4].installed) == 0 || len(c.byFamily[redirect.IPv4].installed[0].Destinations) == 0 {
		t.Fatalf("the rules of the backend are %v, want the reserved networks let through first", c.byFamily[redirect.IPv4].installed)
	}
	var got []string
	for _, r := range c.byFamily[redirect.IPv4].installed {
		got = append(got, fmt.Sprintf("%s %v %v to=%v", r.Network, r.Ports, r.Destinations, r.To != 0))
	}
	want := []string{
		fmt.Sprintf("tcp [] %v to=false", c.byFamily[redirect.IPv4].installed[0].Destinations),
		fmt.Sprintf("udp [] %v to=false", c.byFamily[redirect.IPv4].installed[0].Destinations),
		"udp [] [] to=true",
		"tcp [443] [] to=true",
		"tcp [22] [] to=true",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the rules of the backend are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if c.byFamily[redirect.IPv4].matcher.Load() == nil || c.byFamily[redirect.IPv6] != nil && c.byFamily[redirect.IPv6].matcher.Load() == nil {
		t.Error("the rules that sniff are not kept for the flows")
	}
}

// TestOpenDestinations checks the rules of the backends of each family: a rule of both networks becomes one of each, the destinations of a rule are those of the family in the simplest form, sorted, those of IPv4 mapped into IPv6 taken for IPv4, and a rule of destinations of the other family alone is left out.
func TestOpenDestinations(t *testing.T) {
	useFakeMachine(t)
	prefixes := func(s ...string) []netip.Prefix {
		out := make([]netip.Prefix, len(s))
		for i, p := range s {
			out[i] = netip.MustParsePrefix(p)
		}
		return out
	}
	cfg := Config{Backend: "other", Rules: []rule.Rule{
		{Destinations: prefixes("10.1.2.3/8", "fc00::/7", "::ffff:192.0.2.0/120", "::/64"), Local: true, Action: rule.Pass},
		{Network: rule.TCP, Destinations: prefixes("2001:db8::/32"), Action: rule.Pass},
		{Network: rule.TCP},
	}}
	c, err := open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer c.Close()
	if c.Backend != "other" {
		t.Fatalf("Backend = %q, want other", c.Backend)
	}
	to := portOf(c.byFamily[redirect.IPv4].ln.Addr())
	want := redirect.Rules{
		{Network: redirect.TCP, Destinations: prefixes("10.0.0.0/8"), Local: true},
		{Network: redirect.UDP, Destinations: prefixes("10.0.0.0/8"), Local: true},
		{Network: redirect.TCP, To: to},
	}
	if got := c.byFamily[redirect.IPv4].installed; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("the IPv4 rules of the backend are\n%v\nwant\n%v", got, want)
	}
	want = redirect.Rules{
		{Network: redirect.TCP, Destinations: prefixes("fc00::/7"), Local: true},
		{Network: redirect.UDP, Destinations: prefixes("fc00::/7"), Local: true},
		{Network: redirect.TCP, Destinations: prefixes("2001:db8::/32")},
		{Network: redirect.TCP, To: to},
	}
	if got := c.byFamily[redirect.IPv4].sockets.redirectRules(cfg, redirect.IPv6); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("the IPv6 rules of the backend are\n%v\nwant\n%v", got, want)
	}

	// A rule of both networks that captures opens the sockets of both.
	both := Config{Rules: []rule.Rule{{Ports: []rule.PortRange{{First: 443, Last: 443}}}}}
	if !both.captures(rule.TCP) || !both.captures(rule.UDP) || !slices.Equal(both.packetTargets(), []uint16{443}) {
		t.Fatalf("a rule of both networks captures TCP %v, UDP %v to %v", both.captures(rule.TCP), both.captures(rule.UDP), both.packetTargets())
	}
}

// TestOpenOneFamily checks that the family no rule captures the traffic of is left alone: no socket is opened for it and no rule installed, whether the rules capture the traffic to destinations of the other family alone or let it through.
func TestOpenOneFamily(t *testing.T) {
	useFakeMachine(t)
	for _, test := range []struct {
		name   string
		rules  []rule.Rule
		v4, v6 bool
	}{
		{"IPv4 destinations", []rule.Rule{{Network: rule.TCP, Destinations: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}}, true, false},
		{"IPv6 destinations", []rule.Rule{{Network: rule.UDP, Destinations: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}}}, false, true},
		{"IPv6 let through", []rule.Rule{{Destinations: []netip.Prefix{netip.MustParsePrefix("::/0")}, Action: rule.Pass}, {Network: rule.TCP}}, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if !test.v4 {
				ln, err := net.Listen("tcp6", "[::1]:0")
				if err != nil {
					t.Skipf("skipping, the machine has no IPv6: %v", err)
				}
				ln.Close()
			}
			c, err := open(context.Background(), Config{Rules: test.rules})
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer c.Close()
			if (c.byFamily[redirect.IPv4] != nil) != test.v4 || (c.byFamily[redirect.IPv6] != nil) != test.v6 {
				t.Fatalf("IPv4 captured %v, IPv6 %v, want %v and %v", c.byFamily[redirect.IPv4] != nil, c.byFamily[redirect.IPv6] != nil, test.v4, test.v6)
			}
			if c.noIPv6 {
				t.Fatal("the IPv6 traffic that no rule captures is taken for a machine without IPv6")
			}
		})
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
	call := startServe(t, testHandler(dialer, listen, dialer.asked), Config{Rules: testRules(true, true)}, testOptions(t))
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
	for _, dns := range []bool{true, false} {
		cfg := Config{Rules: testRules(!dns, dns)}
		fake := useFakeMachine(t)
		dialer := startEchoDialer(t)
		call := startServe(t, testHandler(dialer, nil, dialer.asked), cfg, testOptions(t))
		ports := fake.waitRedirects(t, 1)
		ports6 := fake.waitRedirectsOf(t, redirect.IPv6, 1)
		c := call.capture
		if c.byFamily[redirect.IPv6] == nil || portOf(c.byFamily[redirect.IPv6].ln.Addr()) != ports6.TCP {
			t.Fatalf("the IPv6 capture is %v, want a listener on the port %d", c.byFamily[redirect.IPv6], ports6.TCP)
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
		if dns {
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
		if conn, err := c.byFamily[redirect.IPv6].ln.Accept(); err == nil {
			conn.Close()
			t.Fatal("the IPv6 listener is still open after Serve returned")
		}
	}
}

// TestFamilyAddr checks where the sockets of each family are opened.
func TestFamilyAddr(t *testing.T) {
	for addr, want := range map[string]string{
		"127.0.0.1:1080": "[::1]:1080",
		"0.0.0.0:0":      "[::]:0",
		":1080":          "[::]:1080",
		"10.0.0.1:1081":  "[::1]:1081",
	} {
		if got := familyAddr(redirect.IPv6, addr); got != want {
			t.Errorf("the IPv6 address for %s is %s, want %s", addr, got, want)
		}
		if got := familyAddr(redirect.IPv4, addr); got != addr {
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
	fake.newRedirector = func(backend string, family redirect.Family, m mark.Mark, gateway bool) (redirect.Redirector, error) {
		asked = append(asked, family)
		if family == redirect.IPv6 {
			return nil, fmt.Errorf("no IPv6 here: %w", errors.ErrUnsupported)
		}
		return newRules(backend, family, m, gateway)
	}
	logged := &syncBuffer{}
	call := startServe(t, nil, Config{Rules: testRules(true, false)}, Options{Logger: log.New(logged, "", 0)})
	fake.waitRedirects(t, 1)
	if !slices.Equal(asked, []redirect.Family{redirect.IPv4, redirect.IPv6}) {
		t.Fatalf("the rules were asked for %v, want [IPv4 IPv6]", asked)
	}
	if call.capture.byFamily[redirect.IPv6] != nil {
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
	fake.newRedirector = func(backend string, family redirect.Family, m mark.Mark, gateway bool) (redirect.Redirector, error) {
		if family == redirect.IPv6 {
			return nil, errors.New("broken")
		}
		return newRules(backend, family, m, gateway)
	}
	if c, err := open(context.Background(), Config{Rules: testRules(false, false)}); err == nil {
		c.Close()
		t.Fatal("open succeeded with broken IPv6 rules")
	}
	fake.rulesCreated(t, 1).expect(t, 1, fake.waitRedirects(t, 1))
	if _, err := open(context.Background(), Config{Rules: testRules(false, false)}); err == nil || !strings.Contains(err.Error(), "broken") {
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
	call := startServe(t, nil, Config{Rules: testRules(false, false)}, Options{Logger: log.New(logged, "", 0)})
	fake.waitRedirects(t, 1)
	if call.capture.byFamily[redirect.IPv6] != nil {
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

// TestOpenChecksTheRules checks that a Config whose rules capture nothing, or that names what no backend matches, opens nothing.
func TestOpenChecksTheRules(t *testing.T) {
	fake := useFakeMachine(t)
	for _, rules := range [][]rule.Rule{
		nil,
		{{Network: rule.TCP, Action: rule.Pass}},
		{{Network: "icmp"}},
		{{Network: rule.TCP, Destinations: []netip.Prefix{{}}}},
		{{Network: rule.TCP, Ports: []rule.PortRange{{First: 0, Last: 80}}}},
		{{Network: rule.TCP, Ports: []rule.PortRange{{First: 443, Last: 80}}}},
	} {
		if c, err := open(context.Background(), Config{Rules: rules}); err == nil {
			c.Close()
			t.Errorf("open of the rules %+v succeeded, want it refused", rules)
		}
	}
	fake.createdMut.Lock()
	defer fake.createdMut.Unlock()
	if len(fake.created) != 0 {
		t.Fatalf("rules were created for a Config that was refused")
	}
}

// TestOpenRules checks the listener and the sockets the rules get: a listener only with a rule that captures TCP, a socket for the datagrams to a single port of their own, shared by the rules of that port, and one for the rest, and the local ports the rules of the backend redirect to.
func TestOpenRules(t *testing.T) {
	useFakeMachine(t)
	single := func(port uint16) []rule.PortRange { return []rule.PortRange{{First: port, Last: port}} }
	cfg := Config{Rules: []rule.Rule{
		{Network: rule.UDP, Ports: single(53), Destinations: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}},
		{Network: rule.UDP, Ports: single(5353), Action: rule.Pass},
		{Network: rule.UDP, Ports: []rule.PortRange{{First: 8000, Last: 8999}}},
		{Network: rule.UDP, Ports: single(53)},
		// The backends reject the traffic of a reject rule that sniffs nothing themselves: it needs no socket.
		{Network: rule.UDP, Ports: single(443), Action: rule.Reject},
		// That of a reject rule that sniffs is redirected, for the capture to reject it once it knows its protocol.
		{Network: rule.UDP, Protocol: rule.QUIC, Ports: single(9443), Action: rule.Reject},
	}}
	c, err := open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer c.Close()
	f := c.byFamily[redirect.IPv4]
	if f.ln != nil {
		t.Fatalf("a Config without a TCP rule listens on %s", f.ln.Addr())
	}
	var targets []uint16
	for _, s := range f.packets {
		targets = append(targets, s.target)
	}
	if want := []uint16{0, 53, 9443}; !slices.Equal(targets, want) {
		t.Fatalf("the sockets are for the ports %v, want %v", targets, want)
	}
	port := func(i int) int { return portOf(f.packets[i].pc.LocalAddr()) }
	want := redirect.Rules{
		{Network: redirect.UDP, Ports: single(53), Destinations: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, To: port(1)},
		{Network: redirect.UDP, Ports: single(5353)},
		{Network: redirect.UDP, Ports: []redirect.PortRange{{First: 8000, Last: 8999}}, To: port(0)},
		{Network: redirect.UDP, Ports: single(53), To: port(1)},
		{Network: redirect.UDP, Ports: single(443), Reject: true},
		{Network: redirect.UDP, Ports: single(9443), To: port(2)},
	}
	if got := f.installed; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("the rules of the backend are %v, want %v", got, want)
	}
}

// flowRule returns the rule of f that captured flow, as serveRules finds it without sniffing, and whether it knows one.
func flowRule(f *familyCapture, flow netflow.Flow) (rule.Rule, bool) {
	r, ok, _ := f.serveRules(nil, 0).RuleOf(flow)
	return r, ok
}

// targetFlow is a flow of a network from a client to a target, it serves nothing else.
type targetFlow struct {
	netflow.Flow
	network string
	target  netip.AddrPort
	client  netip.AddrPort
}

func (f targetFlow) Network() string        { return f.network }
func (f targetFlow) Target() netip.AddrPort { return f.target }
func (f targetFlow) Client() netip.AddrPort { return f.client }

// TestRuleName checks the name of the rule a flow is told it was captured by: the first rule that matches its target, the addresses of the machine included, none for a rule without a name, and for a target the backend could not tell the first rule of its port.
func TestRuleName(t *testing.T) {
	f := &familyCapture{family: redirect.IPv4, rules: &fakeRules{}, isLocal: func(addr netip.Addr) bool { return addr == netip.MustParseAddr("192.168.1.5") }}
	f.setMatcher(ofFamily(mustParse(t, "mdns-dns=udp->53<-172.16.0.0/12:5353", "vpn-dns=udp->198.51.100.0/24:53", "dns=udp->53", "pass->10.0.0.0/8", "self=tcp->@local:8080", "office=tcp->192.0.2.0/24", "wifi=tcp<-172.16.0.0/12", "game=tcp<-6000..6999", "tcp"), false))
	for _, test := range []struct {
		network, target, want string
		client                string
	}{
		{"udp", "1.1.1.1:53", "mdns-dns", "172.16.0.2:5353"},
		{"udp", "1.1.1.1:53", "dns", "172.16.0.2:5354"},
		{"udp", "0.0.0.0:53", "mdns-dns", "172.16.0.2:5353"},
		{"tcp", "1.2.3.4:443", "wifi", "172.16.0.2:40000"},
		{"tcp", "1.2.3.4:443", "game", "192.168.1.5:6000"},
		{"tcp", "192.0.2.7:443", "office", "172.16.0.2:40000"},
		{"udp", "198.51.100.1:53", "vpn-dns", ""},
		{"udp", "1.1.1.1:53", "dns", ""},
		{"udp", "0.0.0.0:53", "vpn-dns", ""},
		{"tcp", "192.168.1.5:8080", "self", ""},
		{"tcp", "192.168.1.6:8080", "", ""},
		{"tcp", "192.0.2.7:443", "office", ""},
		{"tcp", "[::ffff:192.0.2.7]:443", "office", ""},
		{"tcp", "10.1.2.3:443", "", ""},
		{"tcp", "1.2.3.4:443", "", ""},
	} {
		if test.client == "" {
			test.client = "192.168.1.5:40000"
		}
		flow := targetFlow{network: test.network, target: netip.MustParseAddrPort(test.target), client: netip.MustParseAddrPort(test.client)}
		if r, _ := flowRule(f, flow); r.Name != test.want {
			t.Errorf("the rule of %s %s is named %q, want %q", test.network, test.target, r.Name, test.want)
		}
	}

	var got string
	h := f.serveRules(netflow.HandlerFunc(func(ctx context.Context, _ netflow.Flow) { got = rule.NameOf(ctx) }), 0)
	h.ServeFlow(context.Background(), targetFlow{network: "tcp", target: netip.MustParseAddrPort("192.0.2.7:443")})
	if got != "office" {
		t.Errorf("the handler was told the rule %q, want office", got)
	}
}

// rejectFlow is a targetFlow that remembers whether it was rejected.
type rejectFlow struct {
	targetFlow
	rejected *bool
}

func (f rejectFlow) Reject() { *f.rejected = true }

// TestServeRulesReject checks that the flows of a reject rule are rejected and never reach the handler, that the others do, and that a flow whose target the backend could not tell is rejected only when no capture rule of its port may have taken it, see ofPort.
func TestServeRulesReject(t *testing.T) {
	// The backends reject what these rules reject themselves; the capture matches them all the same once one has a name, for a flow the backend let through to it, as one it could not tell the target of.
	rules := mustParse(t, "reject:udp->443", "reject:udp->192.0.2.0/24:53", "dns=udp->53", "reject:tcp->198.51.100.0/24", "reject:udp->853", "tcp")
	f := &familyCapture{family: redirect.IPv4, rules: &fakeRules{}}
	f.setMatcher(ofFamily(rules, false))
	for _, test := range []struct {
		network, target string
		rejected        bool
	}{
		{"udp", "1.1.1.1:443", true},
		{"udp", "0.0.0.0:443", true},
		{"udp", "192.0.2.1:53", true},
		{"udp", "1.1.1.1:53", false},
		{"udp", "0.0.0.0:53", false},
		{"udp", "0.0.0.0:853", true},
		{"tcp", "198.51.100.7:443", true},
		{"tcp", "1.2.3.4:443", false},
	} {
		var rejected, served bool
		h := f.serveRules(netflow.HandlerFunc(func(context.Context, netflow.Flow) { served = true }), 0)
		flow := rejectFlow{targetFlow{network: test.network, target: netip.MustParseAddrPort(test.target), client: netip.MustParseAddrPort("192.168.1.5:40000")}, &rejected}
		h.ServeFlow(context.Background(), flow)
		if rejected != test.rejected || served == test.rejected {
			t.Errorf("the flow of %s to %s was rejected %v and served %v, want rejected %v", test.network, test.target, rejected, served, test.rejected)
		}
	}

	f.setMatcher(ofFamily(mustParse(t, "reject:udp->443", "udp->53", "tcp"), false))
	if f.matcher.Load() != nil {
		t.Error("the rules without a name and without a rule that sniffs are kept for the flows, which the backends decide alone")
	}
}

// TestServeRulesSniff checks that the flows whose rule depends on their protocol or their domain are sniffed and served as that rule says: rejected, handed to the handler with their name and their domain, or relayed to their target where the rules let them through; the others are not sniffed.
func TestServeRulesSniff(t *testing.T) {
	rules := mustParse(t, "reject:tls->*.ads.example", "pass:ssh", "web=http->*.example.com", "pass->example.org", "strange=tcp:unknown->443", "tcp")
	type served struct{ by, name, domain string }
	got := make(chan served, 1)
	handler := func(by string) netflow.Handler {
		return netflow.HandlerFunc(func(ctx context.Context, flow netflow.Flow) {
			got <- served{by, rule.NameOf(ctx), netflow.Domain(ctx)}
			if conn, err := netflow.Accept(flow); err == nil {
				conn.Close()
			}
		})
	}
	f := &familyCapture{family: redirect.IPv4, rules: &fakeRules{}, direct: handler("direct")}
	f.setMatcher(ofFamily(rules, false))
	h := f.serveRules(handler("handler"), 200*time.Millisecond)

	hello := func(name string) func(net.Conn) {
		return func(c net.Conn) { tls.Client(c, &tls.Config{ServerName: name}).Handshake() }
	}
	write := func(s string) func(net.Conn) { return func(c net.Conn) { c.Write([]byte(s)) } }
	type sniffTest struct {
		name string
		send func(net.Conn)
		want served
	}
	tests := []sniffTest{
		{"tls of a domain the rules reject", hello("x.ads.example"), served{}},
		{"tls of another domain", hello("www.example.net"), served{"handler", "", "www.example.net"}},
		{"ssh", write("SSH-2.0-test\r\n"), served{"direct", "", ""}},
		{"http of a domain the rules name", write("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"), served{"handler", "web", "www.example.com"}},
		{"http of a domain the rules let through", write("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"), served{"direct", "", "example.org"}},
		{"another protocol", write("hello"), served{"handler", "strange", ""}},
		{"a client that sends nothing", func(net.Conn) {}, served{"handler", "strange", ""}},
	}
	// A flow whose target the backend could not tell is matched by its port and what sniffing finds as well, and what the rules let through goes to the handler, which the target cannot be relayed to.
	for _, target := range []string{"1.2.3.4:443", "0.0.0.0:443"} {
		for _, test := range tests {
			if test.want.by == "direct" && target == "0.0.0.0:443" {
				test.want.by = "handler"
			}
			t.Run(target+" "+test.name, func(t *testing.T) {
				conn, client := net.Pipe()
				defer client.Close()
				go test.send(client)
				flow := flowtest.NewFlow("tcp", netip.MustParseAddrPort(target), netip.MustParseAddrPort("192.168.1.5:40000"), conn)
				h.ServeFlow(t.Context(), flow)
				select {
				case s := <-got:
					if s != test.want {
						t.Errorf("the flow was served %+v, want %+v", s, test.want)
					}
				default:
					if test.want != (served{}) {
						t.Errorf("the flow was not served, want %+v", test.want)
					}
				}
			})
		}
	}

	// A flow whose rule needs no sniffing is handed over as it is.
	f.setMatcher(ofFamily(rules[:3], false))
	flow := flowtest.NewFlow("tcp", netip.MustParseAddrPort("1.2.3.4:443"), netip.MustParseAddrPort("192.168.1.5:40000"), nil)
	direct := netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) { got <- served{by: "handler"}; f.Reject() })
	f.serveRules(direct, 0).ServeFlow(t.Context(), targetFlow{Flow: flow, network: "udp", target: netip.MustParseAddrPort("1.2.3.4:443")})
	if s := <-got; s.by != "handler" || flow.Accepted() {
		t.Errorf("a flow no rule sniffs was served %+v, accepted %v, want handed over unaccepted", s, flow.Accepted())
	}
}

// sourcer is the rules of a backend whose flows do not come from their source, see redirect.Redirector.FlowSource: it knows the source of the flows to the targets of sources alone.
type sourcer struct {
	redirect.Redirector
	sources map[netip.AddrPort]netip.AddrPort
}

func (s sourcer) FlowSource(network string, client, target netip.AddrPort) (netip.AddrPort, bool) {
	src, ok := s.sources[target]
	return src, ok
}

// TestRuleNameSource checks that the rules of sources are matched with the source of a flow the backend tells, which its client is not where the backend does not keep it, and match no flow whose source the backend does not know.
func TestRuleNameSource(t *testing.T) {
	r, err := rule.Parse("lan=tcp<-192.168.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	f := &familyCapture{family: redirect.IPv4, rules: sourcer{sources: map[netip.AddrPort]netip.AddrPort{
		netip.MustParseAddrPort("1.2.3.4:443"): netip.MustParseAddrPort("192.168.1.5:50000"),
		netip.MustParseAddrPort("1.2.3.5:443"): netip.MustParseAddrPort("10.0.0.5:50000"),
	}}}
	f.setMatcher(ofFamily([]rule.Rule{r}, false))
	for _, test := range []struct{ target, want string }{
		{"1.2.3.4:443", "lan"},
		{"1.2.3.5:443", ""},
		{"1.2.3.6:443", ""},
	} {
		// The client is the one the reflection of Windows hands out: the address of the destination.
		target := netip.MustParseAddrPort(test.target)
		flow := targetFlow{network: "tcp", target: target, client: netip.AddrPortFrom(target.Addr(), 50000)}
		if r, _ := flowRule(f, flow); r.Name != test.want {
			t.Errorf("the rule of the flow to %s is named %q, want %q", test.target, r.Name, test.want)
		}
	}
}

// TestOpenMark checks that the rules are installed with the Mark of the Config, and that a Mark the platform cannot use is refused before any rule is.
func TestOpenMark(t *testing.T) {
	fake := useFakeMachine(t)
	newRules := fake.newRedirector
	var got []mark.Mark
	fake.newRedirector = func(backend string, family redirect.Family, m mark.Mark, gateway bool) (redirect.Redirector, error) {
		got = append(got, m)
		return newRules(backend, family, m, gateway)
	}
	want := mark.Mark{Value: 0x10, Ports: netset.PortRange{First: 30000, Last: 30999}}
	c, err := open(context.Background(), Config{Rules: testRules(false, false), Mark: want})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if len(got) == 0 || slices.ContainsFunc(got, func(m mark.Mark) bool { return m != want }) {
		t.Fatalf("the rules were installed with %+v, want %+v", got, want)
	}

	got = nil
	if c, err := open(context.Background(), Config{Rules: testRules(false, false), Mark: mark.Mark{Ports: netset.PortRange{First: 50000, Last: 50100}}}); err == nil {
		c.Close()
		t.Fatal("open accepted reserved ports among the ephemeral ports")
	}
	if len(got) != 0 {
		t.Fatalf("rules were installed for a Mark that was refused: %+v", got)
	}
}

// mustParse returns the rules of texts, see rule.Parse, and fails t when one is no rule.
func mustParse(t *testing.T, texts ...string) []rule.Rule {
	t.Helper()
	rules := make([]rule.Rule, len(texts))
	for i, text := range texts {
		r, err := rule.Parse(text)
		if err != nil {
			t.Fatalf("Parse(%q): %v", text, err)
		}
		rules[i] = r
	}
	return rules
}

// TestOpenRejectOnly checks that rules that only reject what the backend can match open no socket, and have the backend reject that traffic.
func TestOpenRejectOnly(t *testing.T) {
	useFakeMachine(t)
	c, err := open(context.Background(), Config{Rules: mustParse(t, "reject:udp->443")})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer c.Close()
	f := c.byFamily[redirect.IPv4]
	if f == nil {
		t.Fatal("no rules were installed for rules that reject the IPv4 traffic")
	}
	if f.ln != nil || len(f.packets) != 0 {
		t.Fatalf("rules that only reject opened a listener %v and %d sockets", f.ln, len(f.packets))
	}
	want := redirect.Rules{{Network: redirect.UDP, Ports: []redirect.PortRange{{First: 443, Last: 443}}, Reject: true}}
	if got := f.installed; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("the rules of the backend are %v, want %v", got, want)
	}
}

// TestServeRulesNarrowPass checks that a flow the backend captured because its destination is too narrow for it, which a rule lets through, is relayed directly and never reaches the handler, while the other flows do, those to a wide destination the same rule lets through as well, which the backend would not have captured.
func TestServeRulesNarrowPass(t *testing.T) {
	f := &familyCapture{family: redirect.IPv4, rules: &fakeRules{}}
	f.setMatcher(ofFamily(mustParse(t, "pass->10.0.0.0/8,192.0.2.7", "tcp"), false))
	var direct, handled []string
	f.direct = netflow.HandlerFunc(func(_ context.Context, flow netflow.Flow) { direct = append(direct, flow.Target().String()) })
	h := f.serveRules(netflow.HandlerFunc(func(_ context.Context, flow netflow.Flow) { handled = append(handled, flow.Target().String()) }), 0)
	for _, target := range []string{"192.0.2.7:443", "192.0.2.8:443", "[::ffff:192.0.2.7]:80"} {
		h.ServeFlow(context.Background(), targetFlow{network: "tcp", target: netip.MustParseAddrPort(target), client: netip.MustParseAddrPort("192.168.1.5:40000")})
	}
	if want := []string{"192.0.2.7:443", "[::ffff:192.0.2.7]:80"}; !slices.Equal(direct, want) {
		t.Errorf("relayed directly %q, want %q", direct, want)
	}
	if want := []string{"192.0.2.8:443"}; !slices.Equal(handled, want) {
		t.Errorf("handled %q, want %q", handled, want)
	}
}
