package tproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/tproxy/flow"
	"github.com/wzshiming/tproxy/handler/tcp"
	"github.com/wzshiming/tproxy/handler/udp"
	"github.com/wzshiming/tproxy/internal/redirect"
)

// The tests of this file run the calls of the proxy on rules that are not
// real, on every platform and without privileges. Nothing is redirected, the
// clients of the tests send straight to the sockets of the relays, and the
// rules tell the relays a destination of their own. What the packet filter of
// the system does with real rules is checked by the end to end tests.

const (
	fakeDestination       = "1.2.3.4:8080"
	fakePacketDestination = "1.2.3.4:9053"
	// fakeDNSTarget is the target of the queries the DNS capture cannot place,
	// the fake rules know nothing about them.
	fakeDNSTarget = "0.0.0.0:53"
)

func (f *fakeRules) OriginalDestination(conn *net.TCPConn) (net.Addr, error) {
	return net.ResolveTCPAddr("tcp", fakeDestination)
}

// PacketFlow tells the capture that every datagram was meant for the same
// destination, the client is the socket the datagram was received from. It
// cannot tell where the datagrams of the DNS capture were meant to go, like
// a Linux kernel without nf_conntrack_netlink.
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

// testHandler serves the flows of the tests the way the command does: the
// connections and the datagrams through dialer, and the datagrams through
// listen too when it is set. The DNS flows are echoed, and their targets sent
// to dns.
func testHandler(dialer flow.Dialer, listen flow.ListenConfig, dns chan<- string) flow.Handler {
	m := flow.NewMux()
	m.Handle("tcp", "", &tcp.Handler{Dialer: dialer})
	m.Handle("udp", "", &udp.Handler{Dialer: dialer, ListenConfig: listen})
	m.Handle("udp", ":53", flow.HandlerFunc(func(ctx context.Context, f flow.Flow) {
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

// waitRedirects returns the ports of the n-th call of Redirect, once it was
// made.
func (f *fakeMachine) waitRedirects(t *testing.T, n int) redirect.Ports {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		f.createdMut.Lock()
		var rules *fakeRules
		if len(f.created) != 0 {
			rules = f.created[len(f.created)-1]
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

// useFakeMachine puts rules that are not real in the place of the rules of
// the machine for the time of a test.
func useFakeMachine(t *testing.T) *fakeMachine {
	t.Helper()
	fake := newFakeMachine()
	real := machine
	machine = fake.redirection
	t.Cleanup(func() { machine = real })
	return fake
}

// echoDialer connects every flow to an echo on the loopback interface, and
// records what it was asked for.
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

// served is a call of serve that runs in the background of a test.
type served struct {
	cancel context.CancelFunc
	done   chan error
}

func startServe(t *testing.T, h flow.Handler, opts Options, ln net.Listener, pc net.PacketConn) *served {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := &served{cancel: cancel, done: make(chan error, 1)}
	go func() { s.done <- serve(ctx, h, opts, ln, pc) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-s.done:
			s.done <- err
		case <-time.After(10 * time.Second):
			t.Error("the call did not return at the end of the test")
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
		t.Fatal("the call did not return")
		return nil
	}
}

func listenBoth(t *testing.T) (net.Listener, net.PacketConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		ln.Close()
		t.Fatalf("ListenPacket: %v", err)
	}
	t.Cleanup(func() {
		ln.Close()
		pc.Close()
	})
	return ln, pc
}

// TestServeSharesTheRules runs the call for the connections and the call for
// the datagrams side by side, the way Serve and ServePacket run them, and
// checks that every relay gets its traffic, that the rules follow the calls
// as they come and go, and that the one that is left keeps running.
func TestServeSharesTheRules(t *testing.T) {
	fake := useFakeMachine(t)
	dialer := startEchoDialer(t)
	ln, pc := listenBoth(t)
	h := testHandler(dialer, nil, dialer.asked)
	opts := Options{DNS: true, Logger: log.New(testWriter{t}, "", 0)}

	stream := startServe(t, h, opts, ln, nil)
	first := fake.waitRedirects(t, 1)
	if first.TCP != portOf(ln.Addr()) || first.UDP != 0 || first.DNS == 0 {
		t.Fatalf("the rules redirect to %+v, want the listener and a DNS relay", first)
	}

	packet := startServe(t, h, opts, nil, pc)
	merged := fake.waitRedirects(t, 2)
	if want := (redirect.Ports{TCP: first.TCP, UDP: portOf(pc.LocalAddr()), DNS: first.DNS}); merged != want {
		t.Fatalf("the rules redirect to %+v, want %+v", merged, want)
	}

	conn := dialLoopback(t, "tcp", merged.TCP)
	echoed(t, conn, "hello-stream")
	dialer.expect(t, "tcp "+fakeDestination)

	socket := dialLoopback(t, "udp", merged.UDP)
	echoed(t, socket, "hello-packet")
	dialer.expect(t, "udp "+fakePacketDestination)

	// The queries go to the capture of the call that started first.
	query := dialLoopback(t, "udp", merged.DNS)
	echoed(t, query, "who-is-example")
	dialer.expect(t, "dns "+fakeDNSTarget)

	stream.cancel()
	if err := stream.wait(t); err != nil {
		t.Fatalf("the call for the connections returned %v", err)
	}
	if left, want := fake.waitRedirects(t, 3), (redirect.Ports{UDP: merged.UDP}); left != want {
		t.Fatalf("the rules redirect to %+v after the call for the connections stopped, want %+v", left, want)
	}
	if conn, err := ln.Accept(); err == nil {
		conn.Close()
		t.Fatal("the listener is still open after its call returned")
	}

	// The call for the datagrams goes on, with the flow that is open.
	echoed(t, socket, "hello-again")
	select {
	case asked := <-dialer.asked:
		t.Fatalf("the dialer was asked for %q, the flow should still be open", asked)
	default:
	}

	packet.cancel()
	if err := packet.wait(t); err != nil {
		t.Fatalf("the call for the datagrams returned %v", err)
	}
	fake.rulesCreated(t, 1).expect(t, 1, first, merged, redirect.Ports{UDP: merged.UDP})
	if _, _, err := pc.ReadFrom(make([]byte, 16)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ReadFrom after the call returned: %v, want net.ErrClosed", err)
	}
}

// TestServeClosedSocket checks that the call for the datagrams takes its part
// of the rules out when its socket is closed under it, and says why.
func TestServeClosedSocket(t *testing.T) {
	fake := useFakeMachine(t)
	dialer := startEchoDialer(t)
	ln, pc := listenBoth(t)
	h := testHandler(dialer, nil, dialer.asked)
	opts := Options{Logger: log.New(testWriter{t}, "", 0)}

	stream := startServe(t, h, opts, ln, nil)
	first := fake.waitRedirects(t, 1)
	packet := startServe(t, h, opts, nil, pc)
	merged := fake.waitRedirects(t, 2)

	pc.Close()
	if err := packet.wait(t); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("the call for the datagrams returned %v, want an error that wraps net.ErrClosed", err)
	}
	if left := fake.waitRedirects(t, 3); left != first {
		t.Fatalf("the rules redirect to %+v, want %+v again", left, first)
	}

	// The call for the connections is not disturbed.
	echoed(t, dialLoopback(t, "tcp", first.TCP), "hello-stream")
	dialer.expect(t, "tcp "+fakeDestination)

	stream.cancel()
	if err := stream.wait(t); err != nil {
		t.Fatalf("the call for the connections returned %v", err)
	}
	fake.rulesCreated(t, 1).expect(t, 1, first, merged, first)
}

// TestServeStopsWithoutRules checks that a call stops, with an error, when
// the rules had to be removed under it: nothing is redirected to its relays
// any more, a caller that waits for it would wait for nothing.
func TestServeStopsWithoutRules(t *testing.T) {
	fake := useFakeMachine(t)
	dialer := startEchoDialer(t)
	ln, pc := listenBoth(t)
	h := testHandler(dialer, nil, dialer.asked)
	opts := Options{Logger: log.New(testWriter{t}, "", 0)}

	stream := startServe(t, h, opts, ln, nil)
	first := fake.waitRedirects(t, 1)
	packet := startServe(t, h, opts, nil, pc)
	merged := fake.waitRedirects(t, 2)

	// The rules cannot be changed when the call for the datagrams stops.
	failed := errors.New("the packet filter said no")
	rules := fake.rulesCreated(t, 1)
	rules.failNext(failed)
	packet.cancel()
	if err := packet.wait(t); err != nil {
		t.Fatalf("the call for the datagrams returned %v", err)
	}

	if err := stream.wait(t); !errors.Is(err, failed) {
		t.Fatalf("the call for the connections returned %v, want the error of the rules", err)
	}
	rules.expect(t, 1, first, merged, first)
	if conn, err := ln.Accept(); err == nil {
		conn.Close()
		t.Fatal("the listener is still open after its call returned")
	}
}

// TestServeRefused checks that a call that cannot join the rules returns
// without touching them, and leaves the relays of the call that runs alone.
func TestServeRefused(t *testing.T) {
	fake := useFakeMachine(t)
	dialer := startEchoDialer(t)
	ln, pc := listenBoth(t)
	h := testHandler(dialer, nil, dialer.asked)
	opts := Options{DNS: true, Logger: log.New(testWriter{t}, "", 0)}

	startServe(t, h, opts, nil, pc)
	first := fake.waitRedirects(t, 1)

	other, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer other.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := serve(ctx, h, opts, nil, other); err == nil || ctx.Err() != nil {
		t.Fatalf("a second call for the datagrams returned %v, want it to be refused", err)
	}

	differently := opts
	differently.Backend = "other"
	if err := serve(ctx, h, differently, ln, nil); err == nil || ctx.Err() != nil {
		t.Fatalf("a call with another backend returned %v, want it to be refused", err)
	}

	fake.rulesCreated(t, 1).expect(t, 0, first)
	echoed(t, dialLoopback(t, "udp", first.UDP), "hello-packet")
	dialer.expect(t, "udp "+fakePacketDestination)
	// The queries come with the rest of the datagrams.
	if first.DNS != 0 {
		t.Fatalf("the call for the datagrams opened a DNS capture as well: %+v", first)
	}
}

// echoListen is a ListenConfig whose sockets are on no network, every
// destination answers with the datagram it was sent. It records what it was
// asked for and where its sockets sent to.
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

// TestServeListenConfig checks which way the datagrams go when the options
// handler has a ListenConfig: through a socket of it for every client, while
// the connections keep going through the Dialer.
func TestServeListenConfig(t *testing.T) {
	fake := useFakeMachine(t)
	dialer := startEchoDialer(t)
	listen := &echoListen{asked: make(chan string, 64)}
	ln, pc := listenBoth(t)
	h := testHandler(dialer, listen, dialer.asked)
	opts := Options{DNS: true, Logger: log.New(testWriter{t}, "", 0)}

	call := startServe(t, h, opts, ln, pc)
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
	if ports.DNS != 0 {
		t.Fatalf("a call that captures the datagrams opened a DNS capture as well: %+v", ports)
	}

	call.cancel()
	if err := call.wait(t); err != nil {
		t.Fatalf("the call returned %v", err)
	}
	select {
	case got := <-dialer.asked:
		t.Fatalf("the dialer was asked for %q as well", got)
	case got := <-listen.asked:
		t.Fatalf("the ListenConfig saw %q as well", got)
	default:
	}
}
