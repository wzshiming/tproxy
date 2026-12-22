package flowrelay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/elevate"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/bypass"
)

// testWait is how long a test waits for what should come at once.
const testWait = 10 * time.Second

// testCapture stands in for the packet filter in the helper: it records what it opens and the sockets it opens out of the capture, and hands the handler of the helper to the test.
type testCapture struct {
	mu       sync.Mutex
	err      func(tproxy.Config) error
	requests []tproxy.Config
	options  []tproxy.Options
	args     [][]string
	dialed   []string
	listened []string
	handler  chan netflow.Handler
	// updateErr, unless nil, fails the updates it returns an error for.
	updateErr func(tproxy.Config) error
	updates   []tproxy.Config
}

func newTestCapture() *testCapture {
	return &testCapture{handler: make(chan netflow.Handler, 1)}
}

func (c *testCapture) relayer() Relayer {
	return Relayer{
		Open: func(ctx context.Context, cfg tproxy.Config) (*tproxy.Capture, error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.requests = append(c.requests, cfg)
			if c.err != nil {
				if err := c.err(cfg); err != nil {
					return nil, err
				}
			}
			return &tproxy.Capture{Backend: "test-pf"}, nil
		},
		Serve: func(ctx context.Context, _ *tproxy.Capture, handler netflow.Handler, opts tproxy.Options) error {
			c.mu.Lock()
			c.options = append(c.options, opts)
			c.mu.Unlock()
			c.handler <- handler
			<-ctx.Done()
			return ctx.Err()
		},
		Update: func(_ context.Context, _ *tproxy.Capture, cfg tproxy.Config) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.updates = append(c.updates, cfg)
			if c.updateErr != nil {
				return c.updateErr(cfg)
			}
			return nil
		},
		Dialer: netflow.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			c.mu.Lock()
			c.dialed = append(c.dialed, network+" "+address)
			c.mu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		}),
		PacketListener: netflow.ListenPacketFunc(func(ctx context.Context, network, address string) (net.PacketConn, error) {
			c.mu.Lock()
			c.listened = append(c.listened, network+" "+address)
			c.mu.Unlock()
			var lc net.ListenConfig
			return lc.ListenPacket(ctx, network, address)
		}),
	}
}

// run runs the helper in this process, as Run does with administrator privileges.
func (c *testCapture) run(ctx context.Context, args []string, out io.Writer) error {
	c.mu.Lock()
	c.args = append(c.args, args)
	c.mu.Unlock()
	return c.relayer().Run(ctx, args, out)
}

func (c *testCapture) recorded() (requests []tproxy.Config, dialed, listened []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.requests), slices.Clone(c.dialed), slices.Clone(c.listened)
}

// testWithin receives from ch, failing the test when nothing comes within testWait.
func testWithin[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case got := <-ch:
		return got
	case <-time.After(testWait):
		t.Fatalf("%s did not come within %v", what, testWait)
		var zero T
		return zero
	}
}

// testTCPEcho is a loopback TCP echo server.
func testTCPEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
	return ln.Addr().(*net.TCPAddr).AddrPort()
}

// testUDPEcho is a loopback UDP echo server.
func testUDPEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			conn.WriteTo(buf[:n], from)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// testHandler is the handler of the process in the tests: it relays a TCP flow to its target with dialer, refusing it as the dial fails, and echoes each datagram of a UDP flow from the target it was sent to.
func testHandler(dialer netflow.Dialer) netflow.Handler {
	return netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		if f.Network() == "udp" {
			uf, _ := netflow.AsUDP(f)
			conn, err := uf.AcceptUDP()
			if err != nil {
				return
			}
			defer conn.Close()
			context.AfterFunc(ctx, func() { conn.Close() })
			buf := make([]byte, 2048)
			for {
				n, to, err := conn.ReadFrom(buf)
				if err != nil {
					return
				}
				conn.WriteTo(buf[:n], to)
			}
		}
		out, err := dialer.DialContext(ctx, "tcp", f.Target().String())
		if err != nil {
			netflow.RefuseFor(f, err)
			return
		}
		defer out.Close()
		conn, err := netflow.Accept(f)
		if err != nil {
			return
		}
		defer conn.Close()
		go func() {
			io.Copy(out, conn)
			out.(interface{ CloseWrite() error }).CloseWrite()
		}()
		io.Copy(conn, out)
	})
}

// testServe runs Serve with capture and handler in this process until the test ends, and returns the handler of the helper once the capture is up.
func testServe(t *testing.T, capture *testCapture, handler netflow.Handler, escape *Escape, cfg tproxy.Config) (netflow.Handler, *[]string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	up := make(chan string, 1)
	done := make(chan error, 1)
	logged := &[]string{}
	var logMu sync.Mutex
	go func() {
		done <- Serve(ctx, cfg, handler, Options{
			Run:                capture.run,
			Escape:             escape,
			Up:                 func(backend string) { up <- backend },
			DropUnsupportedUDP: true,
			Log: func(line string) {
				logMu.Lock()
				*logged = append(*logged, line)
				logMu.Unlock()
			},
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := testWithin(t, done, "the return of Serve"); !errors.Is(err, context.Canceled) {
			t.Errorf("Serve = %v once its ctx ended, want context.Canceled", err)
		}
	})
	select {
	case backend := <-up:
		if backend != "test-pf" {
			t.Fatalf("Up(%q), want test-pf", backend)
		}
	case err := <-done:
		t.Fatalf("Serve = %v before the capture was up", err)
	case <-time.After(testWait):
		t.Fatalf("the capture was not up within %v", testWait)
	}
	return testWithin(t, capture.handler, "the handler of the helper"), logged
}

func testRules(t *testing.T, texts ...string) []rule.Rule {
	t.Helper()
	rules := make([]rule.Rule, len(texts))
	for i, text := range texts {
		r, err := rule.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		rules[i] = r
	}
	return rules
}

func TestRelayArgsSayTheConfigAndTheOptionsOfServe(t *testing.T) {
	for _, s := range []relaySettings{
		{flows: "127.0.0.1:9"},
		{flows: "127.0.0.1:9", cfg: tproxy.DefaultConfig()},
		{
			flows: "127.0.0.1:9",
			cfg: tproxy.Config{
				Backend: "nftables", Listen: "127.0.0.1:7000",
				Rules: testRules(t, "udp->53", "pass->@reserved,@local,@no_proxy", "pass:udp->67..68,137..138,1900,5353", "web=tcp->192.0.2.0/24:443,192.0.2.0/24:8000..8999,[2001:db8::1]:443,[2001:db8::1]:8000..8999", "reject:quic", "pass:tls->example.com,*.example.com<-@lan", "tcp", "udp"),
				Sets:  rule.Sets{"no_proxy": {netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::/32")}, "lan": {netip.MustParsePrefix("192.168.0.0/16")}, "empty": nil},
				Mark:  bypass.Mark{Value: 0x99, Ports: netset.PortRange{First: 30000, Last: 30999}},
			},
			serve:              tproxy.Options{AnswerTimeout: 40 * time.Second, MaxUDPSessions: -1, SessionQueueLen: 7, SniffTimeout: 250 * time.Millisecond},
			dropUnsupportedUDP: true,
		},
	} {
		args := relayArgs(s)
		for _, arg := range args {
			if strings.ContainsFunc(arg, func(r rune) bool { return r < ' ' }) {
				t.Fatalf("argument %q holds a control character, which a launcher may hand to a shell", arg)
			}
		}
		got, err := parseRelayArgs(args)
		if err != nil || !reflect.DeepEqual(got, s) {
			t.Fatalf("parseRelayArgs(%q) = %+v, %v; want %+v", args, got, err, s)
		}
	}
}

func TestParseRelayArgsRefusesWhatServeDoesNotSay(t *testing.T) {
	for _, args := range [][]string{nil, {"-backend=pf"}, {"-flows=127.0.0.1:9", "extra"}, {"-flows=127.0.0.1:9", "-rule=nonsense->"}, {"-flows=127.0.0.1:9", "-reserved-ports=1"}} {
		if _, err := parseRelayArgs(args); err == nil {
			t.Errorf("parseRelayArgs(%q) succeeded, want an error", args)
		}
	}
}

func TestServeHandsTheOptionsToTheHelperAndWaitsLongerThere(t *testing.T) {
	capture := newTestCapture()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, tproxy.DefaultConfig(), nil, Options{Run: capture.run, Serve: tproxy.Options{AnswerTimeout: 5 * time.Second, MaxUDPSessions: 9}})
	}()
	testWithin(t, capture.handler, "the handler of the helper")
	cancel()
	testWithin(t, done, "the return of Serve")
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if len(capture.options) != 1 || capture.options[0].AnswerTimeout != 5*time.Second+headerTimeout || capture.options[0].MaxUDPSessions != 9 || capture.options[0].Logger == nil {
		t.Fatalf("the helper served with %+v, want AnswerTimeout 5s+%v, MaxUDPSessions 9 and a Logger to the process", capture.options, headerTimeout)
	}
}

func TestServeServesTheFlowsWithTheHandlerOfTheProcess(t *testing.T) {
	handler, _ := testServe(t, newTestCapture(), testHandler(&net.Dialer{}), nil, tproxy.DefaultConfig())
	client := netip.MustParseAddrPort("192.0.2.1:40000")
	t.Run("tcp relayed", func(t *testing.T) {
		local, far := net.Pipe()
		defer far.Close()
		flow := flowtest.NewFlow("tcp", testTCPEcho(t), client, local)
		served := make(chan struct{})
		go func() {
			defer close(served)
			handler.ServeFlow(context.Background(), flow)
		}()
		far.SetDeadline(time.Now().Add(testWait))
		if _, err := io.WriteString(far, "ping"); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 4)
		if _, err := io.ReadFull(far, got); err != nil || string(got) != "ping" || !flow.Accepted() {
			t.Fatalf("echo through the relayed flow = %q, %v, accepted %v; want ping accepted", got, err, flow.Accepted())
		}
		far.Close()
		testWithin(t, served, "the end of the relayed flow after its client closed")
	})
	t.Run("tcp rejected", func(t *testing.T) {
		// Nothing listens there, so the dial of the handler is refused and it rejects the flow.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ln.Close()
		local, far := net.Pipe()
		defer far.Close()
		flow := flowtest.NewFlow("tcp", ln.Addr().(*net.TCPAddr).AddrPort(), client, local)
		handler.ServeFlow(context.Background(), flow)
		if !flow.Rejected() || flow.Accepted() || flow.Dropped() {
			t.Fatalf("flow to a closed port accepted %v, rejected %v, dropped %v; want rejected", flow.Accepted(), flow.Rejected(), flow.Dropped())
		}
	})
	t.Run("udp relayed", func(t *testing.T) {
		target := netip.MustParseAddrPort("198.51.100.7:3478")
		other := netip.MustParseAddrPort("198.51.100.8:3479")
		session := flowtest.NewSession(client, target)
		defer session.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go handler.ServeFlow(ctx, flowtest.NewFlow("udp", target, client, session))
		for _, d := range []struct {
			payload string
			to      netip.AddrPort
		}{{"first", target}, {"second", other}} {
			session.Send([]byte(d.payload), d.to)
			got, from, ok := session.NextReply(testWait)
			if !ok || string(got) != d.payload || from != d.to {
				t.Fatalf("reply = %q from %s (%v), want %q from %s", got, from, ok, d.payload, d.to)
			}
		}
	})
}

func TestServeRefusesAFlowInTheHelperAsTheHandlerRefusesIt(t *testing.T) {
	unreachable := netflow.Unreachable(netflow.HostUnreachable)
	for _, scenario := range []struct {
		name    string
		network string
		client  string
		refuse  func(netflow.Flow)
		check   func(t *testing.T, flow flowtest.Flow)
	}{
		{
			name: "drop", network: "tcp", client: "192.0.2.1:40000",
			refuse: func(f netflow.Flow) {
				tf, _ := netflow.AsTCP(f)
				tf.Drop()
			},
			check: func(t *testing.T, flow flowtest.Flow) {
				if !flow.Dropped() {
					t.Errorf("the flow was not dropped")
				}
			},
		},
		{
			name: "icmp of ipv4", network: "tcp", client: "192.0.2.1:40000",
			refuse: func(f netflow.Flow) { netflow.RejectICMP(f, unreachable) },
			check: func(t *testing.T, flow flowtest.Flow) {
				if e, ok := flow.ICMPError(); !ok || e != unreachable {
					t.Errorf("the flow was refused with the ICMP error %v (%v), want %v", e, ok, unreachable)
				}
			},
		},
		{
			name: "icmp of ipv6", network: "udp", client: "[2001:db8::1]:40000",
			refuse: func(f netflow.Flow) { netflow.RejectICMP(f, unreachable) },
			check: func(t *testing.T, flow flowtest.Flow) {
				if e, ok := flow.ICMPError(); !ok || e != unreachable {
					t.Errorf("the flow was refused with the ICMPv6 error %v (%v), want %v", e, ok, unreachable)
				}
			},
		},
		{
			name: "reject of udp", network: "udp", client: "192.0.2.1:40000",
			refuse: func(f netflow.Flow) { f.Reject() },
			check: func(t *testing.T, flow flowtest.Flow) {
				if _, ok := flow.ICMPError(); ok || !flow.Rejected() {
					t.Errorf("the flow was not rejected plainly")
				}
			},
		},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			handler, _ := testServe(t, newTestCapture(), netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) { scenario.refuse(f) }), nil, tproxy.DefaultConfig())
			client := netip.MustParseAddrPort(scenario.client)
			target := netip.AddrPortFrom(netip.MustParseAddr("198.51.100.7"), 443)
			if client.Addr().Is6() {
				target = netip.MustParseAddrPort("[2001:db8::7]:443")
			}
			var conn net.Conn
			if scenario.network == "udp" {
				session := flowtest.NewSession(client, target)
				defer session.Close()
				conn = session
			} else {
				local, far := net.Pipe()
				defer far.Close()
				conn = local
			}
			flow := flowtest.NewFlow(scenario.network, target, client, conn)
			handler.ServeFlow(context.Background(), flow)
			if flow.Accepted() || !flow.Rejected() {
				t.Fatalf("flow accepted %v, refused %v; want refused", flow.Accepted(), flow.Rejected())
			}
			scenario.check(t, flow)
		})
	}
}

// testTCPPair returns both ends of a loopback TCP connection.
func testTCPPair(t *testing.T) (a, b *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, _ := ln.Accept()
		accepted <- conn
	}()
	dialed, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	other := testWithin(t, accepted, "the accepted connection")
	if other == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() {
		dialed.Close()
		other.Close()
	})
	return dialed.(*net.TCPConn), other.(*net.TCPConn)
}

func TestServePassesAResetOnBothWays(t *testing.T) {
	testEachPassing(t, testServePassesAResetOnBothWays)
}

func testServePassesAResetOnBothWays(t *testing.T, flowConn func(*net.TCPConn) net.Conn) {
	t.Run("from the handler to the client", func(t *testing.T) {
		handler, _ := testServe(t, newTestCapture(), netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			tf, _ := netflow.AsTCP(f)
			conn, err := tf.AcceptTCP()
			if err == nil {
				conn.Reset()
			}
		}), nil, tproxy.DefaultConfig())
		local, far := testTCPPair(t)
		go handler.ServeFlow(context.Background(), flowtest.NewFlow("tcp", netip.MustParseAddrPort("198.51.100.7:443"), netip.MustParseAddrPort("192.0.2.1:40000"), flowConn(local)))
		far.SetDeadline(time.Now().Add(testWait))
		if _, err := far.Read(make([]byte, 1)); !netflow.IsReset(err) {
			t.Fatalf("the client read %v after the handler reset the flow, want a reset", err)
		}
	})
	t.Run("from the client to the handler", func(t *testing.T) {
		read := make(chan error, 1)
		handler, _ := testServe(t, newTestCapture(), netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			conn, err := netflow.Accept(f)
			if err != nil {
				read <- err
				return
			}
			conn.SetDeadline(time.Now().Add(testWait))
			_, err = conn.Read(make([]byte, 1))
			read <- err
		}), nil, tproxy.DefaultConfig())
		local, far := testTCPPair(t)
		flow := flowtest.NewFlow("tcp", netip.MustParseAddrPort("198.51.100.7:443"), netip.MustParseAddrPort("192.0.2.1:40000"), flowConn(local))
		go handler.ServeFlow(context.Background(), flow)
		for deadline := time.Now().Add(testWait); !flow.Accepted(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the flow was not accepted")
			}
		}
		far.SetLinger(0)
		far.Close()
		if err := testWithin(t, read, "the read of the handler"); !netflow.IsReset(err) {
			t.Fatalf("the handler read %v after the client reset the flow, want a reset", err)
		}
	})
}

func TestServeRefusesAFlowWithoutTheSecret(t *testing.T) {
	served := make(chan struct{}, 1)
	capture := newTestCapture()
	testServe(t, capture, netflow.HandlerFunc(func(context.Context, netflow.Flow) { served <- struct{}{} }), nil, tproxy.DefaultConfig())
	capture.mu.Lock()
	s, err := parseRelayArgs(capture.args[0])
	capture.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", s.flows)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	writeHeader(conn, newSecret(), opFlow, "tcp", "198.51.100.7:443", "192.0.2.1:40000")
	conn.SetDeadline(time.Now().Add(testWait))
	if n, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatalf("a flow with a wrong secret was answered with %d bytes", n)
	}
	select {
	case <-served:
		t.Fatal("the handler served a flow with a wrong secret")
	default:
	}
}

func TestEscapeOpensSocketsThroughTheHelperWhileItIsUp(t *testing.T) {
	t.Run("passed", testEscapeOpensSocketsThroughTheHelperWhileItIsUp)
	t.Run("over loopback", func(t *testing.T) {
		testWithoutPassing(t)
		testEscapeOpensSocketsThroughTheHelperWhileItIsUp(t)
	})
}

func testEscapeOpensSocketsThroughTheHelperWhileItIsUp(t *testing.T) {
	escape := &Escape{}
	tcpEcho, udpEcho := testTCPEcho(t), testUDPEcho(t)
	if escape.Relayed() {
		t.Fatal("a fresh Escape relays, want direct")
	}
	capture := newTestCapture()
	ctx, cancel := context.WithCancel(context.Background())
	up := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, tproxy.DefaultConfig(), nil, Options{Run: capture.run, Escape: escape, Up: func(string) { close(up) }})
	}()
	stopped := false
	defer func() {
		if !stopped {
			cancel()
			testWithin(t, done, "the return of Serve")
		}
	}()
	testWithin(t, up, "the capture up")
	if !escape.Relayed() {
		t.Fatal("Escape does not relay while the capture is up")
	}

	conn, err := escape.DialContext(context.Background(), "tcp", tcpEcho.String())
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(testWait))
	io.WriteString(conn, "tcp")
	got := make([]byte, 3)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "tcp" {
		t.Fatalf("echo over the escaped TCP = %q, %v", got, err)
	}
	if remote := conn.RemoteAddr().String(); remote != tcpEcho.String() {
		t.Fatalf("escaped TCP RemoteAddr = %s, want %s", remote, tcpEcho)
	}
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(got); err != io.EOF {
		t.Fatalf("read %d bytes, %v after a half-close the echo passes on, want io.EOF", n, err)
	}
	conn.Close()

	packet, err := escape.ListenPacket(context.Background(), "udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	packet.SetDeadline(time.Now().Add(testWait))
	buf := make([]byte, 16)
	for _, to := range []net.Addr{net.UDPAddrFromAddrPort(udpEcho), relayAddr{"udp", fmt.Sprintf("localhost:%d", udpEcho.Port())}} {
		if _, err := packet.WriteTo([]byte("udp"), to); err != nil {
			t.Fatal(err)
		}
		n, from, err := packet.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "udp" || from.String() != udpEcho.String() {
			t.Fatalf("echo over the escaped UDP to %s = %q from %v, %v; want udp from %s", to, buf[:n], from, err, udpEcho)
		}
	}

	connected, err := escape.DialContext(context.Background(), "udp4", udpEcho.String())
	if err != nil {
		t.Fatal(err)
	}
	defer connected.Close()
	connected.SetDeadline(time.Now().Add(testWait))
	connected.Write([]byte("dialed"))
	n, err := connected.Read(buf)
	if err != nil || string(buf[:n]) != "dialed" {
		t.Fatalf("echo over the escaped connected UDP = %q, %v", buf[:n], err)
	}

	if _, err := escape.DialContext(context.Background(), "tcp", "127.0.0.1:1"); err == nil {
		t.Fatal("escaped dial to a closed port succeeded")
	}

	_, dialed, listened := capture.recorded()
	// The name was resolved over the dialer of the helper, with the resolver of Go.
	dialed = slices.DeleteFunc(dialed, func(s string) bool { return strings.HasSuffix(s, ":53") })
	want := []string{"tcp " + tcpEcho.String(), "udp4 " + udpEcho.String(), "tcp 127.0.0.1:1"}
	if !reflect.DeepEqual(dialed, want) || !reflect.DeepEqual(listened, []string{"udp4 :0"}) {
		t.Fatalf("the helper dialed %q and listened %q, want %q and [udp4 :0]", dialed, listened, want)
	}

	stopped = true
	cancel()
	testWithin(t, done, "the return of Serve")
	if escape.Relayed() {
		t.Fatal("Escape still relays after the capture stopped, want direct")
	}
}

// TestEscapeOpensItsSocketsInThisProcess checks the sockets of Escape where this process opens them itself, as on Windows: with the parts of the Options, those for a destination with a PacketListenerTo, never through the helper, and they outlive it.
func TestEscapeOpensItsSocketsInThisProcess(t *testing.T) {
	opensSockets = true
	t.Cleanup(func() { opensSockets = false })
	tcpEcho, udpEcho := testTCPEcho(t), testUDPEcho(t)
	own, helper := newTestCapture(), newTestCapture()
	parts := own.relayer()
	listener := &testListenerTo{}
	escape := &Escape{}
	ctx, cancel := context.WithCancel(context.Background())
	up := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, tproxy.DefaultConfig(), nil, Options{Run: helper.run, Escape: escape, Dialer: parts.Dialer, PacketListener: listener, Up: func(string) { close(up) }})
	}()
	testWithin(t, up, "the capture up")
	if !escape.Relayed() {
		t.Error("Escape does not stay out of the capture that is up")
	}
	conn, err := escape.DialContext(context.Background(), "tcp", tcpEcho.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, ok := conn.(*net.TCPConn); !ok {
		t.Errorf("the conn is a %T, want the *net.TCPConn of the Dialer", conn)
	}
	packet, err := escape.ListenPacketTo(context.Background(), "udp4", "127.0.0.1:0", udpEcho.String())
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()

	cancel()
	testWithin(t, done, "the return of Serve")
	if escape.Relayed() {
		t.Error("Escape stays out of a capture that stopped")
	}
	conn.SetDeadline(time.Now().Add(testWait))
	io.WriteString(conn, "tcp")
	got := make([]byte, 3)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "tcp" {
		t.Errorf("echo over the TCP after the helper stopped = %q, %v", got, err)
	}
	packet.SetDeadline(time.Now().Add(testWait))
	if _, err := packet.WriteTo([]byte("udp"), relayAddr{"udp", udpEcho.String()}); err != nil {
		t.Error(err)
	}
	if n, _, err := packet.ReadFrom(got); err != nil || string(got[:n]) != "udp" {
		t.Errorf("echo over the UDP after the helper stopped = %q, %v", got[:n], err)
	}

	if _, dialed, _ := own.recorded(); !slices.Equal(dialed, []string{"tcp " + tcpEcho.String()}) {
		t.Errorf("the Dialer of the Options dialed %q", dialed)
	}
	if want := []string{"udp4 127.0.0.1:0 to " + udpEcho.String()}; !slices.Equal(listener.listenedTo, want) {
		t.Errorf("the PacketListener of the Options opened %q, want %q", listener.listenedTo, want)
	}
	if _, dialed, listened := helper.recorded(); len(dialed)+len(listened) != 0 {
		t.Errorf("the helper dialed %q and listened %q, want nothing", dialed, listened)
	}
}

func TestEscapeRefusesAWrongSecret(t *testing.T) {
	escape := &Escape{}
	capture := newTestCapture()
	testServe(t, capture, nil, escape, tproxy.DefaultConfig())
	h := escape.current()
	forged := &Escape{}
	h.secret = newSecret()
	forged.set(h)
	if conn, err := forged.DialContext(context.Background(), "tcp", testTCPEcho(t).String()); err == nil {
		conn.Close()
		t.Fatal("the helper opened a socket for a wrong secret")
	}
	if _, dialed, _ := capture.recorded(); len(dialed) != 0 {
		t.Fatalf("the helper dialed %q for a wrong secret", dialed)
	}
}

// testNoConntrack fails to open a capture of UDP to more than one port, as a backend that cannot tell where a datagram was sent does.
func testNoConntrack(cfg tproxy.Config) error {
	for _, r := range cfg.Rules {
		if r.Action == rule.Capture && r.Network != rule.TCP && !(len(r.Ports) == 1 && r.Ports[0].First == r.Ports[0].Last) {
			return fmt.Errorf("test: no conntrack: %w", errors.ErrUnsupported)
		}
	}
	return nil
}

func TestServeDropsTheUnsupportedUDPToTCPAndTheUDPOfSinglePorts(t *testing.T) {
	capture := newTestCapture()
	capture.err = testNoConntrack
	cfg := tproxy.Config{Rules: testRules(t, "udp->53", "pass->@reserved", "capture:udp->3478,3479", "tcp->192.0.2.0/24:443", "capture->198.51.100.0/24", "udp")}
	_, logged := testServe(t, capture, nil, nil, cfg)
	requests, _, _ := capture.recorded()
	want := testRules(t, "udp->53", "pass->@reserved", "tcp->192.0.2.0/24:443", "tcp->198.51.100.0/24")
	if len(requests) != 2 || !reflect.DeepEqual(requests[0], cfg) || !reflect.DeepEqual(requests[1].Rules, want) {
		t.Fatalf("opened %+v, want with every rule, then with %v", requests, want)
	}
	if len(*logged) != 1 || !strings.Contains((*logged)[0], "TCP and the UDP of single ports only") {
		t.Fatalf("logged %q, want the fallback", *logged)
	}
}

func TestServeReturnsTheUnsupportedUDPWithoutDropUnsupportedUDP(t *testing.T) {
	capture := newTestCapture()
	capture.err = testNoConntrack
	cfg := tproxy.Config{Rules: testRules(t, "udp")}
	err := Serve(context.Background(), cfg, nil, Options{Run: capture.run})
	if requests, _, _ := capture.recorded(); !errors.Is(err, errors.ErrUnsupported) || len(requests) != 1 {
		t.Fatalf("Serve = %v after %d opens, want errors.ErrUnsupported after one", err, len(requests))
	}
}

func TestServeReturnsTheOpenErrorWithoutRetryingWhatNeedsNoUDPRelay(t *testing.T) {
	capture := newTestCapture()
	unsupported := fmt.Errorf("test: no nft: %w", errors.ErrUnsupported)
	capture.err = func(tproxy.Config) error { return unsupported }
	cfg := tproxy.Config{Rules: testRules(t, "udp->53", "tcp")}
	ups := 0
	escape := &Escape{}
	err := Serve(context.Background(), cfg, nil, Options{Run: capture.run, Escape: escape, Up: func(string) { ups++ }, DropUnsupportedUDP: true})
	requests, _, _ := capture.recorded()
	if !errors.Is(err, unsupported) || len(requests) != 1 || !reflect.DeepEqual(requests[0], cfg) {
		t.Fatalf("Serve = %v after opening with %+v, want the open error after one open with %+v", err, requests, cfg)
	}
	if ups != 0 || escape.Relayed() {
		t.Fatalf("Up called %d times and Escape relays %v after a failed open, want neither", ups, escape.Relayed())
	}
}

func TestServeReportsWhyTheHelperFailed(t *testing.T) {
	for _, scenario := range []struct {
		name string
		run  func(context.Context, []string, io.Writer) error
		want func(error) bool
	}{
		{
			name: "the denied prompt",
			run:  func(context.Context, []string, io.Writer) error { return elevate.ErrDenied },
			want: func(err error) bool { return errors.Is(err, elevate.ErrDenied) },
		},
		{
			name: "what the helper said",
			run: func(_ context.Context, _ []string, out io.Writer) error {
				io.WriteString(out, "tproxy: no packet filter\n")
				return &elevate.ExitError{Code: 1}
			},
			want: func(err error) bool {
				_, exit := errors.AsType[*elevate.ExitError](err)
				return exit && strings.HasPrefix(err.Error(), "tproxy: no packet filter")
			},
		},
		{
			name: "a stop of its own",
			run:  func(context.Context, []string, io.Writer) error { return nil },
			want: func(err error) bool { return err != nil && strings.Contains(err.Error(), "stopped") },
		},
	} {
		if err := Serve(context.Background(), tproxy.Config{}, nil, Options{Run: scenario.run, Log: func(string) {}}); !scenario.want(err) {
			t.Errorf("Serve = %v, want %s", err, scenario.name)
		}
	}
}

func TestLineWriterSplitsLines(t *testing.T) {
	var lines []string
	w := &lineWriter{line: func(line string) { lines = append(lines, line) }}
	io.WriteString(w, "one\r\ntw")
	io.WriteString(w, "o\n\nthree")
	w.Flush()
	if want := []string{"one", "two", "three"}; !reflect.DeepEqual(lines, want) {
		t.Fatalf("lines = %q, want %q", lines, want)
	}
}
