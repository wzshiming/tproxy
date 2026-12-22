package flowrelay

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/tproxy"
	"golang.org/x/net/dns/dnsmessage"
)

// The tests have the helper open the sockets of Escape on every system, but for TestEscapeOpensItsSocketsInThisProcess.
func init() { opensSockets = false }

// testWithoutPassing relays the TCP over loopback for the rest of the test, as where sockets cannot pass.
func testWithoutPassing(t *testing.T) {
	saved := passSockets
	passSockets = false
	t.Cleanup(func() { passSockets = saved })
}

// testWrappedTCP is a TCP connection that is no *net.TCPConn, as one whose first bytes the capture sniffed: the helper cannot pass its socket.
type testWrappedTCP struct{ *net.TCPConn }

func (c testWrappedTCP) Reset() error {
	c.SetLinger(0)
	return c.Close()
}

// testEachPassing runs test with a TCP flow whose socket the helper passes where sockets pass, with one it relays over a loopback connection it passes, and over loopback alone.
func testEachPassing(t *testing.T, test func(t *testing.T, flowConn func(*net.TCPConn) net.Conn)) {
	t.Run("socket", func(t *testing.T) {
		test(t, func(c *net.TCPConn) net.Conn { return c })
	})
	t.Run("wrapped", func(t *testing.T) {
		test(t, func(c *net.TCPConn) net.Conn { return testWrappedTCP{c} })
	})
	t.Run("over loopback", func(t *testing.T) {
		testWithoutPassing(t)
		test(t, func(c *net.TCPConn) net.Conn { return c })
	})
}

// testServeFlowConn serves a TCP flow of conn with a handler that hands over what it accepted, and returns that.
func testServeFlowConn(t *testing.T, conn net.Conn) net.Conn {
	t.Helper()
	accepted := make(chan net.Conn, 1)
	handler, _ := testServe(t, newTestCapture(), netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		conn, err := netflow.Accept(f)
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- conn
		<-ctx.Done()
	}), nil, tproxy.DefaultConfig())
	target, client := netip.MustParseAddrPort("198.51.100.7:443"), netip.MustParseAddrPort("192.0.2.1:40000")
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		handler.ServeFlow(ctx, flowtest.NewFlow("tcp", target, client, conn))
	}()
	t.Cleanup(func() {
		cancel()
		conn.Close()
		<-served
	})
	got := testWithin(t, accepted, "the accepted flow")
	if got == nil {
		t.Fatal("the flow was not accepted")
	}
	t.Cleanup(func() { got.Close() })
	if got.LocalAddr().String() != target.String() || got.RemoteAddr().String() != client.String() {
		t.Fatalf("the flow conn is from %s to %s, want from %s to %s", got.RemoteAddr(), got.LocalAddr(), client, target)
	}
	return got
}

func TestServePassesTheSocketOfATCPFlow(t *testing.T) {
	if !canPassSockets {
		t.Skip("sockets do not pass here")
	}
	local, far := testTCPPair(t)
	conn := testServeFlowConn(t, local)
	stream, ok := conn.(*streamConn)
	if !ok {
		t.Fatalf("the flow conn is a %T, want a *streamConn", conn)
	}
	tc, ok := stream.Conn.(*net.TCPConn)
	if !ok || tc.LocalAddr().String() != local.LocalAddr().String() || tc.RemoteAddr().String() != far.LocalAddr().String() {
		t.Fatalf("the flow conn holds %T from %v to %v, want the socket of the flow from %s to %s", stream.Conn, stream.Conn.LocalAddr(), stream.Conn.RemoteAddr(), local.LocalAddr(), far.LocalAddr())
	}
	// The helper holds the socket no more: what the client sends comes here alone.
	far.SetDeadline(time.Now().Add(testWait))
	conn.SetDeadline(time.Now().Add(testWait))
	io.WriteString(far, "ping")
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
		t.Fatalf("read %q, %v from the passed socket, want ping", got, err)
	}
	io.WriteString(conn, "pong")
	if _, err := io.ReadFull(far, got); err != nil || string(got) != "pong" {
		t.Fatalf("the client read %q, %v, want pong", got, err)
	}
	conn.(interface{ CloseWrite() error }).CloseWrite()
	if n, err := far.Read(got); err != io.EOF {
		t.Fatalf("the client read %d bytes, %v after the half-close of the handler, want io.EOF", n, err)
	}
}

func TestServeRelaysATCPFlowOfNoSocketOfItsOwnOverLoopback(t *testing.T) {
	testEachPassing(t, func(t *testing.T, flowConn func(*net.TCPConn) net.Conn) {
		local, far := testTCPPair(t)
		conn := testServeFlowConn(t, flowConn(local))
		far.SetDeadline(time.Now().Add(testWait))
		conn.SetDeadline(time.Now().Add(testWait))
		io.WriteString(far, "ping")
		got := make([]byte, 4)
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
			t.Fatalf("read %q, %v from the flow, want ping", got, err)
		}
		io.WriteString(conn, "pong")
		if _, err := io.ReadFull(far, got); err != nil || string(got) != "pong" {
			t.Fatalf("the client read %q, %v, want pong", got, err)
		}
		far.CloseWrite()
		if n, err := conn.Read(got); err != io.EOF {
			t.Fatalf("read %d bytes, %v after the half-close of the client, want io.EOF", n, err)
		}
		io.WriteString(conn, "late")
		if _, err := io.ReadFull(far, got); err != nil || string(got) != "late" {
			t.Fatalf("the client read %q, %v after its half-close, want late", got, err)
		}
	})
}

func TestEscapeHandsOverTheSocketTheHelperDialed(t *testing.T) {
	if !canPassSockets {
		t.Skip("sockets do not pass here")
	}
	echo := testTCPEcho(t)
	escape := &Escape{}
	capture := newTestCapture()
	ctx, cancel := context.WithCancel(context.Background())
	up := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, tproxy.DefaultConfig(), nil, Options{Run: capture.run, Escape: escape, Up: func(string) { close(up) }})
	}()
	testWithin(t, up, "the capture up")
	conn, err := escape.DialContext(context.Background(), "tcp", echo.String())
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer conn.Close()
	if _, ok := conn.(*net.TCPConn); !ok || conn.RemoteAddr().String() != echo.String() {
		cancel()
		t.Fatalf("the escaped TCP is a %T to %v, want the *net.TCPConn the helper dialed to %s", conn, conn.RemoteAddr(), echo)
	}
	// The socket is this process's: it outlives the helper.
	cancel()
	testWithin(t, done, "the return of Serve")
	conn.SetDeadline(time.Now().Add(testWait))
	io.WriteString(conn, "tcp")
	got := make([]byte, 3)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "tcp" {
		t.Fatalf("echo over the passed socket after the helper stopped = %q, %v", got, err)
	}
}

func TestEscapeRelaysADialOfNoSocketOfItsOwnOverLoopback(t *testing.T) {
	for _, passing := range []bool{true, false} {
		t.Run(map[bool]string{true: "passed", false: "over loopback"}[passing], func(t *testing.T) {
			if !passing {
				testWithoutPassing(t)
			}
			echo := testTCPEcho(t)
			escape := &Escape{}
			capture := newTestCapture()
			relayer := capture.relayer()
			relayer.Dialer = netflow.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
				var d net.Dialer
				conn, err := d.DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return testWrappedTCP{conn.(*net.TCPConn)}, nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			up := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				done <- Serve(ctx, tproxy.DefaultConfig(), nil, Options{Run: relayer.Run, Escape: escape, Up: func(string) { close(up) }})
			}()
			defer func() {
				cancel()
				testWithin(t, done, "the return of Serve")
			}()
			testWithin(t, up, "the capture up")
			conn, err := escape.DialContext(context.Background(), "tcp", echo.String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, ok := conn.(*streamConn); !ok || conn.RemoteAddr().String() != echo.String() {
				t.Fatalf("the escaped TCP is a %T to %v, want a *streamConn to %s", conn, conn.RemoteAddr(), echo)
			}
			conn.SetDeadline(time.Now().Add(testWait))
			io.WriteString(conn, "tcp")
			got := make([]byte, 3)
			if _, err := io.ReadFull(conn, got); err != nil || string(got) != "tcp" {
				t.Fatalf("echo over the escaped TCP = %q, %v", got, err)
			}
			conn.(interface{ CloseWrite() error }).CloseWrite()
			if n, err := conn.Read(got); err != io.EOF {
				t.Fatalf("read %d bytes, %v after a half-close the echo passes on, want io.EOF", n, err)
			}
		})
	}
}

func TestEscapeHandsOverTheUDPSocketsTheHelperOpened(t *testing.T) {
	if !canPassSockets {
		t.Skip("sockets do not pass here")
	}
	echo := testUDPEcho(t)
	escape := &Escape{}
	capture := newTestCapture()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	up := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, tproxy.DefaultConfig(), nil, Options{Run: capture.run, Escape: escape, Up: func(string) { close(up) }})
	}()
	testWithin(t, up, "the capture up")
	connected, err := escape.DialContext(context.Background(), "udp4", echo.String())
	if err != nil {
		t.Fatal(err)
	}
	defer connected.Close()
	if _, ok := connected.(*net.UDPConn); !ok || connected.RemoteAddr().String() != echo.String() {
		t.Fatalf("the escaped connected UDP is a %T to %v, want the *net.UDPConn the helper dialed to %s", connected, connected.RemoteAddr(), echo)
	}
	listened, err := escape.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listened.Close()
	named, ok := listened.(*namedPacketConn)
	if !ok {
		t.Fatalf("the escaped UDP socket is a %T, want a *namedPacketConn", listened)
	}
	_, _, opened := capture.recorded()
	if named.LocalAddr().(*net.UDPAddr).Port == 0 || !slices.Equal(opened, []string{"udp4 127.0.0.1:0"}) {
		t.Fatalf("the escaped UDP socket is on %v after the helper listened on %q, want the socket the helper opened", named.LocalAddr(), opened)
	}
	// The sockets are this process's: they outlive the helper.
	cancel()
	testWithin(t, done, "the return of Serve")
	buf := make([]byte, 16)
	connected.SetDeadline(time.Now().Add(testWait))
	connected.Write([]byte("dialed"))
	if n, err := connected.Read(buf); err != nil || string(buf[:n]) != "dialed" {
		t.Fatalf("echo over the passed connected UDP after the helper stopped = %q, %v", buf[:n], err)
	}
	listened.SetDeadline(time.Now().Add(testWait))
	if _, err := listened.WriteTo([]byte("listened"), net.UDPAddrFromAddrPort(echo)); err != nil {
		t.Fatal(err)
	}
	if n, from, err := listened.ReadFrom(buf); err != nil || string(buf[:n]) != "listened" || from.String() != echo.String() {
		t.Fatalf("echo over the passed UDP socket after the helper stopped = %q from %v, %v; want listened from %s", buf[:n], from, err, echo)
	}
}

func TestEscapeRelaysUDPOfNoSocketOfItsOwnOverLoopback(t *testing.T) {
	for _, passing := range []bool{true, false} {
		t.Run(map[bool]string{true: "passed", false: "over loopback"}[passing], func(t *testing.T) {
			if !passing {
				testWithoutPassing(t)
			}
			echo := testUDPEcho(t)
			escape := &Escape{}
			capture := newTestCapture()
			relayer := capture.relayer()
			relayer.Dialer = netflow.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
				var d net.Dialer
				conn, err := d.DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return testWrappedUDP{conn.(*net.UDPConn)}, nil
			})
			relayer.PacketListener = netflow.ListenPacketFunc(func(ctx context.Context, network, address string) (net.PacketConn, error) {
				var lc net.ListenConfig
				conn, err := lc.ListenPacket(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return testWrappedUDP{conn.(*net.UDPConn)}, nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			up := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				done <- Serve(ctx, tproxy.DefaultConfig(), nil, Options{Run: relayer.Run, Escape: escape, Up: func(string) { close(up) }})
			}()
			defer func() {
				cancel()
				testWithin(t, done, "the return of Serve")
			}()
			testWithin(t, up, "the capture up")
			buf := make([]byte, 16)
			connected, err := escape.DialContext(context.Background(), "udp4", echo.String())
			if err != nil {
				t.Fatal(err)
			}
			defer connected.Close()
			if _, ok := connected.(*frameConn); !ok || connected.RemoteAddr().String() != echo.String() {
				t.Fatalf("the escaped connected UDP is a %T to %v, want a *frameConn to %s", connected, connected.RemoteAddr(), echo)
			}
			connected.SetDeadline(time.Now().Add(testWait))
			connected.Write([]byte("dialed"))
			if n, err := connected.Read(buf); err != nil || string(buf[:n]) != "dialed" {
				t.Fatalf("echo over the escaped connected UDP = %q, %v", buf[:n], err)
			}
			listened, err := escape.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listened.Close()
			if _, ok := listened.(*frameConn); !ok {
				t.Fatalf("the escaped UDP socket is a %T, want a *frameConn", listened)
			}
			listened.SetDeadline(time.Now().Add(testWait))
			listened.WriteTo([]byte("listened"), net.UDPAddrFromAddrPort(echo))
			if n, from, err := listened.ReadFrom(buf); err != nil || string(buf[:n]) != "listened" || from.String() != echo.String() {
				t.Fatalf("echo over the escaped UDP socket = %q from %v, %v; want listened from %s", buf[:n], from, err, echo)
			}
		})
	}
}

// testListenerTo is a PacketListenerTo that says the destination each socket was opened for.
type testListenerTo struct {
	mu         sync.Mutex
	listened   []string
	listenedTo []string
}

func (l *testListenerTo) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	l.mu.Lock()
	l.listened = append(l.listened, network+" "+address)
	l.mu.Unlock()
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, network, address)
}

func (l *testListenerTo) ListenPacketTo(ctx context.Context, network, address, destination string) (net.PacketConn, error) {
	l.mu.Lock()
	l.listenedTo = append(l.listenedTo, network+" "+address+" to "+destination)
	l.mu.Unlock()
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, network, address)
}

func TestEscapeListensForADestinationWithAPacketListenerTo(t *testing.T) {
	t.Run("passed", testEscapeListensForADestinationWithAPacketListenerTo)
	t.Run("over loopback", func(t *testing.T) {
		testWithoutPassing(t)
		testEscapeListensForADestinationWithAPacketListenerTo(t)
	})
}

func testEscapeListensForADestinationWithAPacketListenerTo(t *testing.T) {
	echo := testUDPEcho(t)
	escape := &Escape{}
	listener := &testListenerTo{}
	relayer := newTestCapture().relayer()
	relayer.PacketListener = listener
	ctx, cancel := context.WithCancel(context.Background())
	up := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, tproxy.DefaultConfig(), nil, Options{Run: relayer.Run, Escape: escape, Up: func(string) { close(up) }})
	}()
	defer func() {
		cancel()
		testWithin(t, done, "the return of Serve")
	}()
	testWithin(t, up, "the capture up")
	to, err := escape.ListenPacketTo(context.Background(), "udp4", "127.0.0.1:0", echo.String())
	if err != nil {
		t.Fatal(err)
	}
	defer to.Close()
	plain, err := escape.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	buf := make([]byte, 16)
	for _, conn := range []net.PacketConn{to, plain} {
		conn.SetDeadline(time.Now().Add(testWait))
		if _, err := conn.WriteTo([]byte("udp"), net.UDPAddrFromAddrPort(echo)); err != nil {
			t.Fatal(err)
		}
		if n, from, err := conn.ReadFrom(buf); err != nil || string(buf[:n]) != "udp" || from.String() != echo.String() {
			t.Fatalf("echo over the escaped UDP = %q from %v, %v; want udp from %s", buf[:n], from, err, echo)
		}
	}
	listener.mu.Lock()
	defer listener.mu.Unlock()
	wantTo := []string{"udp4 127.0.0.1:0 to " + echo.String()}
	if !slices.Equal(listener.listenedTo, wantTo) || !slices.Equal(listener.listened, []string{"udp4 127.0.0.1:0"}) {
		t.Fatalf("the helper listened %q and for destinations %q, want [udp4 127.0.0.1:0] and %q", listener.listened, listener.listenedTo, wantTo)
	}
}

// testWrappedUDP is a UDP socket that is no *net.UDPConn: the helper cannot pass its socket.
type testWrappedUDP struct{ *net.UDPConn }

// testDNS is a DNS server on loopback that answers echo.test with 127.0.0.1, and any other name with NXDOMAIN.
func testDNS(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			header, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			question, err := p.Question()
			if err != nil {
				continue
			}
			header.Response, header.Authoritative = true, true
			b := dnsmessage.NewBuilder(nil, header)
			b.EnableCompression()
			b.StartQuestions()
			b.Question(question)
			b.StartAnswers()
			switch {
			case question.Name.String() != "echo.test.":
				header.RCode = dnsmessage.RCodeNameError
				b = dnsmessage.NewBuilder(nil, header)
				b.StartQuestions()
				b.Question(question)
			case question.Type == dnsmessage.TypeA:
				b.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}})
			}
			if msg, err := b.Finish(); err == nil {
				conn.WriteTo(msg, from)
			}
		}
	}()
	return conn.LocalAddr().String()
}

func TestNamedPacketConnResolvesANameOverTheEscape(t *testing.T) {
	echo := testUDPEcho(t)
	dns := testDNS(t)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu       sync.Mutex
		resolved int
	)
	// The dial of the resolver is that of the escape, here one that reaches the DNS server of the test.
	named := &namedPacketConn{UDPConn: conn, network: "udp4", resolver: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		mu.Lock()
		resolved++
		mu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, network, dns)
	}}}
	defer named.Close()
	named.SetDeadline(time.Now().Add(testWait))
	buf := make([]byte, 16)
	for _, to := range []net.Addr{relayAddr{"udp", fmt.Sprintf("echo.test:%d", echo.Port())}, relayAddr{"udp", echo.String()}, net.UDPAddrFromAddrPort(echo)} {
		if _, err := named.WriteTo([]byte("udp"), to); err != nil {
			t.Fatal(err)
		}
		if n, from, err := named.ReadFrom(buf); err != nil || string(buf[:n]) != "udp" || from.String() != echo.String() {
			t.Fatalf("echo to %s = %q from %v, %v; want udp from %s", to, buf[:n], from, err, echo)
		}
	}
	mu.Lock()
	if resolved == 0 {
		t.Error("echo.test was resolved without the dial of the resolver, want over it")
	}
	mu.Unlock()
	if _, err := named.WriteTo([]byte("udp"), relayAddr{"udp", "unknown.test:53"}); err == nil {
		t.Fatal("a send to an unknown name succeeded, want the error of its lookup")
	}
}

func TestTheHelperRemovesTheDirectoryOfItsUnixSocket(t *testing.T) {
	if !canPassSockets {
		t.Skip("sockets do not pass here")
	}
	escape := &Escape{}
	ctx, cancel := context.WithCancel(context.Background())
	up := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, tproxy.DefaultConfig(), nil, Options{Run: newTestCapture().run, Escape: escape, Up: func(string) { close(up) }})
	}()
	testWithin(t, up, "the capture up")
	path := escape.current().unix
	dir := filepath.Dir(path)
	if path == "" || filepath.Dir(dir) != "/tmp" {
		cancel()
		t.Fatalf("the Unix socket of the helper is %q, want one in a directory of /tmp", path)
	}
	dirInfo, err1 := os.Stat(dir)
	info, err2 := os.Stat(path)
	if err1 != nil || err2 != nil || dirInfo.Mode().Perm() != 0o711 || info.Mode().Perm() != 0o666 || info.Mode().Type() != os.ModeSocket {
		cancel()
		t.Fatalf("the directory of the helper is %v, %v and its socket %v, %v; want 0711 and a socket of 0666", dirInfo, err1, info, err2)
	}
	cancel()
	testWithin(t, done, "the return of Serve")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the directory of the Unix socket is left after the helper stopped: %v", err)
	}
}

func TestTheHelperPassesFlowsOnlyOverAChannelWithTheSecret(t *testing.T) {
	if !canPassSockets {
		t.Skip("sockets do not pass here")
	}
	escape := &Escape{}
	served := make(chan struct{}, 1)
	handler, _ := testServe(t, newTestCapture(), netflow.HandlerFunc(func(context.Context, netflow.Flow) { served <- struct{}{} }), escape, tproxy.DefaultConfig())
	conn, err := net.Dial("unix", escape.current().unix)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	writeHeader(conn, newSecret(), opFlows)
	conn.SetDeadline(time.Now().Add(testWait))
	if n, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatalf("a channel with a wrong secret was answered with %d bytes", n)
	}
	// The channel of the process is still the one the flows go over.
	local, _ := testTCPPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go handler.ServeFlow(ctx, flowtest.NewFlow("tcp", netip.MustParseAddrPort("198.51.100.7:443"), netip.MustParseAddrPort("192.0.2.1:40000"), local))
	testWithin(t, served, "the flow served by the handler")
}

func TestPassKeepsTheSocketUntilTheOtherEndHasIt(t *testing.T) {
	if !canPassSockets {
		t.Skip("sockets do not pass here")
	}
	near, farFile, err := socketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer near.Close()
	farConn, err := net.FileConn(farFile)
	farFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	far := farConn.(*net.UnixConn)
	local, client := testTCPPair(t)
	passed := make(chan error, 1)
	go func() { passed <- pass(near, passedSocket, local) }()
	select {
	case err := <-passed:
		t.Fatalf("pass returned %v before the other end had the socket", err)
	case <-time.After(50 * time.Millisecond):
	}
	kind, tc, err := receiveTCP(far)
	if err != nil || kind != passedSocket {
		t.Fatalf("receiveTCP = %q, %v", kind, err)
	}
	defer tc.Close()
	if err := testWithin(t, passed, "the return of pass"); err != nil {
		t.Fatalf("pass = %v once the socket was received, want nil", err)
	}
	local.Close()
	client.SetDeadline(time.Now().Add(testWait))
	io.WriteString(client, "ping")
	tc.SetDeadline(time.Now().Add(testWait))
	got := make([]byte, 4)
	if _, err := io.ReadFull(tc, got); err != nil || string(got) != "ping" {
		t.Fatalf("read %q, %v from the passed socket, want ping", got, err)
	}
}
