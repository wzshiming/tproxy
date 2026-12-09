// End to end tests. They run tproxy.Run against fake upstream servers and
// drive real traffic through the rules of the operating system, so they need
// root privileges and are skipped without them.
//
// The rules of the system are global, the tests of this module cannot run in
// parallel with each other: sudo go test -p 1 ./...
//
// Every test bypasses every address but testDestination, the traffic of the
// machine keeps flowing while they run. Nothing listens on the test
// destination, a connection to it only succeeds when it is redirected, and the
// fake upstream proxy answers the tunnel itself by echoing, so no connection
// ever has to leave the machine.
package tproxy_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/internal/redirect"
)

const (
	// testDestination is the only address the tests redirect. Nothing listens
	// on it, so a connection to it only succeeds when it is redirected.
	testDestination     = "1.2.3.4"
	testDestinationAddr = "1.2.3.4:8080"
	testDestinationDNS  = "1.2.3.4:53"
	testDestinationUDP  = "1.2.3.4:9053"

	// testDestinationHalfClose is the destination the fake upstream proxy only
	// answers once the client is done sending, see upstream.handle.
	testDestinationHalfClose = "1.2.3.4:7001"
	halfCloseAnswerPrefix    = "answer:"

	socks5Connect   = 1
	socks5Associate = 3
)

// TestE2ESOCKS5 sends a redirected connection through a SOCKS5 upstream and
// checks that the address the client asked for arrives at the proxy.
func TestE2ESOCKS5(t *testing.T) {
	requirePrivileges(t)

	up := startUpstream(t, "socks5", "", "")
	stop := runTProxy(t, tproxy.Options{Upstream: up.URL(), Verbose: true})
	requireRedirectionInstalled(t)

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("hello-tproxy"))
	expectDestination(t, up.destinations, testDestinationAddr)

	// Stopping removes the rules again, stop fails the test when it does not.
	stop()
}

// TestE2ESOCKS5Auth is the same round trip with credentials in the proxy URL.
func TestE2ESOCKS5Auth(t *testing.T) {
	requirePrivileges(t)

	up := startUpstream(t, "socks5", "user", "secret")
	runTProxy(t, tproxy.Options{Upstream: up.URL()})

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("hello-auth"))
	expectDestination(t, up.destinations, testDestinationAddr)
}

// TestE2EHTTP sends a redirected connection through a HTTP CONNECT upstream,
// with a payload larger than the buffers of the path.
func TestE2EHTTP(t *testing.T) {
	requirePrivileges(t)

	up := startUpstream(t, "http", "", "")
	runTProxy(t, tproxy.Options{Upstream: up.URL()})

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, bytes.Repeat([]byte("0123456789abcdef"), 16*1024)) // 256 KiB
	expectDestination(t, up.destinations, testDestinationAddr)
}

// TestE2EHTTPAuth is the same round trip with credentials in the proxy URL.
func TestE2EHTTPAuth(t *testing.T) {
	requirePrivileges(t)

	up := startUpstream(t, "http", "user", "secret")
	runTProxy(t, tproxy.Options{Upstream: up.URL()})

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("hello-http-auth"))
	expectDestination(t, up.destinations, testDestinationAddr)
}

// TestE2EHalfClose checks that a client that shuts down its half of the
// connection after its request still receives the answer. The destination only
// answers once it has seen the end of the request, so the end has to be passed
// on through the proxy without closing the connection.
func TestE2EHalfClose(t *testing.T) {
	requirePrivileges(t)

	for _, scheme := range []string{"socks5", "http"} {
		t.Run(scheme, func(t *testing.T) {
			up := startUpstream(t, scheme, "", "")
			stop := runTProxy(t, tproxy.Options{Upstream: up.URL()})
			defer stop()

			conn := dialDestination(t, testDestinationHalfClose)
			if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
				t.Fatalf("SetDeadline: %v", err)
			}
			request := bytes.Repeat([]byte("request "), 1024)
			if _, err := conn.Write(request); err != nil {
				t.Fatalf("failed to send the request: %v", err)
			}
			if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatalf("failed to shut down the sending half: %v", err)
			}
			answer, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("failed to read the answer: %v", err)
			}
			if want := append([]byte(halfCloseAnswerPrefix), request...); !bytes.Equal(answer, want) {
				t.Fatalf("the answer is %d bytes, want the %d bytes of the request behind %q", len(answer), len(request), halfCloseAnswerPrefix)
			}
			expectDestination(t, up.destinations, testDestinationHalfClose)
		})
	}
}

// TestE2ENotRedirected checks that a connection that was made to the
// transparent proxy itself, instead of being redirected to it, is refused. It
// has no original destination, forwarding it would connect the proxy to itself
// over and over.
func TestE2ENotRedirected(t *testing.T) {
	requirePrivileges(t)

	// The port has to be known to connect to it, the address is the one the
	// platform listens on.
	host, _, err := net.SplitHostPort(redirect.ListenAddr)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	probe, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatalf("failed to pick a port: %v", err)
	}
	port := strconv.Itoa(portOf(t, probe.Addr()))
	probe.Close()

	up := startUpstream(t, "socks5", "", "")
	runTProxy(t, tproxy.Options{Upstream: up.URL(), Listen: net.JoinHostPort(host, port)})

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 10*time.Second)
	if err != nil {
		t.Fatalf("failed to dial the transparent proxy: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	conn.Write([]byte("hello-proxy"))
	if n, err := conn.Read(make([]byte, 64)); err == nil {
		t.Fatalf("the connection that was not redirected was answered with %d bytes", n)
	}
	select {
	case dst := <-up.destinations:
		t.Fatalf("the connection that was not redirected was forwarded to %s", dst)
	case <-time.After(time.Second):
	}

	// The proxy still serves the connections that are redirected.
	redirected := dialDestination(t, testDestinationAddr)
	roundTrip(t, redirected, []byte("hello-redirected"))
	expectDestination(t, up.destinations, testDestinationAddr)
}

// TestE2EConcurrent opens several redirected connections at once, every one to
// a different port, and checks that no connection loses its destination.
func TestE2EConcurrent(t *testing.T) {
	requirePrivileges(t)

	up := startUpstream(t, "socks5", "", "")
	runTProxy(t, tproxy.Options{Upstream: up.URL()})

	const conns = 8
	var wg sync.WaitGroup
	for i := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			address := net.JoinHostPort(testDestination, strconv.Itoa(9000+i))
			conn, err := net.DialTimeout("tcp", address, 10*time.Second)
			if err != nil {
				t.Errorf("failed to dial %s: %v", address, err)
				return
			}
			defer conn.Close()
			for j := range 3 {
				if err := echo(conn, fmt.Appendf(nil, "hello-%d-%d", i, j)); err != nil {
					t.Errorf("connection to %s: %v", address, err)
					return
				}
			}
		}()
	}
	wg.Wait()

	got := map[string]bool{}
	for range conns {
		select {
		case dst := <-up.destinations:
			got[dst] = true
		case <-time.After(10 * time.Second):
			t.Fatal("the upstream proxy did not see every connection")
		}
	}
	for i := range conns {
		address := net.JoinHostPort(testDestination, strconv.Itoa(9000+i))
		if !got[address] {
			t.Errorf("the upstream proxy was not asked for %s", address)
		}
	}
}

// TestE2EUDP sends a redirected datagram through the UDP association of a
// SOCKS5 upstream and checks that the address the client asked for arrives at
// the proxy and that the answer finds its way back.
func TestE2EUDP(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	up := startUpstream(t, "socks5", "", "")
	runTProxy(t, tproxy.Options{Upstream: up.URL(), UDP: true, Verbose: true})

	answer := roundTripUDP(t, testDestinationUDP, []byte("hello-udp"))
	if !bytes.Equal(answer, []byte("hello-udp")) {
		t.Fatalf("the answer is %q, want the echoed datagram", answer)
	}
	expectDestination(t, up.destinations, testDestinationUDP)
}

// TestE2EUDPBypassPort checks that the ports the machine needs to find its way
// around the local network are left alone, nothing answers the datagram
// because it is not redirected.
func TestE2EUDPBypassPort(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	up := startUpstream(t, "socks5", "", "")
	runTProxy(t, tproxy.Options{Upstream: up.URL(), UDP: true})

	conn, err := net.Dial("udp", net.JoinHostPort(testDestination, "5353"))
	if err != nil {
		t.Fatalf("failed to dial the bypassed mDNS port: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello-mdns")); err != nil {
		t.Fatalf("failed to send the datagram: %v", err)
	}

	select {
	case dst := <-up.destinations:
		t.Fatalf("the bypassed datagram to %s was redirected", dst)
	case <-time.After(2 * time.Second):
	}
}

// requireUDPSupport skips the test on the platforms whose redirect backend
// cannot redirect UDP yet.
func requireUDPSupport(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "linux" {
		t.Skip("skipping, the iptables backend does not redirect UDP yet")
	}
}

// roundTripUDP sends a datagram to an address that only answers when the
// redirection is active and returns the answer. A datagram may be lost, it is
// retried like a client would.
func roundTripUDP(t *testing.T, address string, payload []byte) []byte {
	t.Helper()
	conn, err := net.Dial("udp", address)
	if err != nil {
		t.Fatalf("failed to dial the redirected %s: %v", address, err)
	}
	defer conn.Close()

	buf := make([]byte, 65535)
	for range 3 {
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("failed to send the datagram: %v", err)
		}
		conn.SetReadDeadline(time.Now().Add(4 * time.Second))
		n, err := conn.Read(buf)
		if err == nil {
			return buf[:n]
		}
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("failed to read the answer: %v", err)
		}
	}
	t.Fatalf("no answer to the datagram sent to %s", address)
	return nil
}

// TestE2EDNSDirect runs the DNS relay without an upstream proxy, a redirected
// UDP query is forwarded over UDP to the upstream DNS server, a fake on the
// loopback interface. It also covers the direct mode of the proxy, the relay
// reaches the upstream server through the marked dialer.
func TestE2EDNSDirect(t *testing.T) {
	requirePrivileges(t)

	dnsAddr := startDNSUpstream(t)
	runTProxy(t, tproxy.Options{DNS: dnsAddr})

	query := []byte("who-is-example")
	answer := queryDNS(t, query)
	want := append([]byte(dnsAnswerPrefix), query...)
	if !bytes.Equal(answer, want) {
		t.Fatalf("the DNS answer is %q, want %q", answer, want)
	}
}

// TestE2EDNSOverProxy runs the DNS relay with a SOCKS5 upstream, a redirected
// UDP query is forwarded over TCP through the proxy. The fake proxy echoes the
// tunnel instead of connecting anywhere, the answer that comes back is the
// query itself, and the proxy has to be asked for the upstream DNS server.
func TestE2EDNSOverProxy(t *testing.T) {
	requirePrivileges(t)

	up := startUpstream(t, "socks5", "", "")
	// The address is never really dialed, the echo of the fake proxy answers.
	const dnsUpstream = "127.0.0.1:15353"
	runTProxy(t, tproxy.Options{Upstream: up.URL(), DNS: dnsUpstream})

	query := []byte("who-is-example-tcp")
	answer := queryDNS(t, query)
	if !bytes.Equal(answer, query) {
		t.Fatalf("the DNS answer is %q, want the echoed query %q", answer, query)
	}
	expectDestination(t, up.destinations, dnsUpstream)
}

// TestE2EDNSToUpstreamServer checks that a query a client sends to the
// upstream DNS server itself is relayed like the query to any other server,
// a machine is often configured with the very server its relay forwards to.
// Only the queries of the relay leave untouched, they are marked.
func TestE2EDNSToUpstreamServer(t *testing.T) {
	requirePrivileges(t)

	up := startUpstream(t, "socks5", "", "")
	runTProxy(t, tproxy.Options{Upstream: up.URL(), DNS: testDestinationDNS})

	query := []byte("who-is-example-upstream")
	answer := queryDNS(t, query)
	if !bytes.Equal(answer, query) {
		t.Fatalf("the DNS answer is %q, want the echoed query %q", answer, query)
	}
	expectDestination(t, up.destinations, testDestinationDNS)

	// The server is not left out of the TCP redirection either.
	conn := dialDestination(t, testDestinationDNS)
	roundTrip(t, conn, []byte("hello-dns-over-tcp"))
	expectDestination(t, up.destinations, testDestinationDNS)
}

// TestE2EBypass checks that the traffic to a bypassed address, the loopback
// interface in this case, and the IPv6 traffic of the machine are left alone
// while everything else is redirected.
func TestE2EBypass(t *testing.T) {
	requirePrivileges(t)

	up := startUpstream(t, "socks5", "", "")
	runTProxy(t, tproxy.Options{Upstream: up.URL()})

	// The loopback network is one of the reserved ranges, it is never redirected.
	ln := startEchoServer(t, "tcp", "127.0.0.1:0")
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 10*time.Second)
	if err != nil {
		t.Fatalf("failed to dial the bypassed %s: %v", ln.Addr(), err)
	}
	defer conn.Close()
	roundTrip(t, conn, []byte("hello-loopback"))

	// Only IPv4 is redirected, IPv6 keeps its normal path.
	if ln6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		defer ln6.Close()
		go serveEcho(ln6)
		conn6, err := net.DialTimeout("tcp", ln6.Addr().String(), 10*time.Second)
		if err != nil {
			t.Fatalf("failed to dial the IPv6 %s: %v", ln6.Addr(), err)
		}
		defer conn6.Close()
		roundTrip(t, conn6, []byte("hello-ipv6"))
	}

	select {
	case dst := <-up.destinations:
		t.Fatalf("the bypassed connection to %s was redirected", dst)
	default:
	}

	// The redirection was active the whole time, a redirected connection still
	// arrives at the proxy.
	redirected := dialDestination(t, testDestinationAddr)
	roundTrip(t, redirected, []byte("hello-redirected"))
	expectDestination(t, up.destinations, testDestinationAddr)
}

// TestE2EClean simulates a run that did not shut down cleanly, the rules are
// installed and never removed, and checks that Clean removes them.
func TestE2EClean(t *testing.T) {
	requirePrivileges(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer ln.Close()

	r, err := redirect.New(bypassAllExcept(t, testDestination), nil)
	if err != nil {
		t.Fatalf("redirect.New: %v", err)
	}
	if err := r.Redirect(redirect.Ports{TCP: portOf(t, ln.Addr())}); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	// Clean cannot give back the reference on pf another process took, the
	// leftover redirector returns its own at the end of the test.
	t.Cleanup(func() { _ = r.Close() })

	requireRedirectionInstalled(t)

	opts := tproxy.Options{Logger: testLogger(t)}
	if err := tproxy.Clean(opts); err != nil {
		t.Fatalf("Clean: %v", err)
	}
	requireSystemRestored(t)

	// Clean without leftovers is fine too, it is idempotent.
	if err := tproxy.Clean(opts); err != nil {
		t.Fatalf("Clean without leftovers: %v", err)
	}
}

// TestE2ERunErrors checks that Run fails on invalid options and leaves the
// system alone when it does.
func TestE2ERunErrors(t *testing.T) {
	requirePrivileges(t)

	for _, test := range []struct {
		name string
		opts tproxy.Options
	}{
		{"invalid upstream", tproxy.Options{Upstream: "://"}},
		{"unknown upstream scheme", tproxy.Options{Upstream: "foo://127.0.0.1:1"}},
		{"invalid listen address", tproxy.Options{Listen: "127.0.0.1:-1"}},
		{"invalid dns server", tproxy.Options{DNS: "dns.example.com"}},
		{"invalid bypass route", tproxy.Options{Bypass: []string{"not-a-route"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			test.opts.Logger = testLogger(t)
			err := tproxy.Run(ctx, test.opts)
			if err == nil {
				t.Fatal("Run should fail")
			}
			t.Logf("Run: %v", err)
			requireSystemRestored(t)
		})
	}
}

// requirePrivileges skips the test when the rules of the system cannot be
// changed, either because the privileges are missing or because the platform
// support is not installed.
func requirePrivileges(t *testing.T) {
	t.Helper()
	if err := redirect.CheckPrivileges(); err != nil {
		t.Skipf("skipping, %v", err)
	}
}

// runTProxy starts tproxy.Run and returns once the redirection is installed.
// The bypass of the test destination is always added, the traffic of the
// machine keeps flowing while the test runs. Stopping shuts the proxy down and
// fails the test when Run errors or leaves rules behind, it runs at the end of
// the test at the latest.
func runTProxy(t *testing.T, opts tproxy.Options) (stop func()) {
	t.Helper()

	watcher := &logWatcher{t: t, marker: "all traffic is redirected to", ready: make(chan struct{})}
	opts.Logger = log.New(watcher, "[e2e] ", log.LstdFlags)
	opts.Bypass = append(bypassAllExcept(t, testDestination), opts.Bypass...)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tproxy.Run(ctx, opts) }()

	select {
	case <-watcher.ready:
	case err := <-done:
		cancel()
		t.Fatalf("Run returned before the redirection was installed: %v", err)
	case <-time.After(30 * time.Second):
		cancel()
		<-done
		t.Fatal("the redirection was not installed in time")
	}

	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				watcher.mute()
				if err != nil {
					t.Errorf("Run: %v", err)
				}
			case <-time.After(30 * time.Second):
				t.Errorf("Run did not return after the context was canceled")
				return
			}
			requireSystemRestored(t)
		})
	}
	t.Cleanup(stop)
	return stop
}

// logWatcher forwards the log of the proxy to the test and closes ready when
// the line that reports the redirection shows up.
type logWatcher struct {
	t      *testing.T
	marker string
	ready  chan struct{}
	once   sync.Once
	muted  atomic.Bool
}

func (w *logWatcher) Write(p []byte) (int, error) {
	if !w.muted.Load() {
		w.t.Logf("%s", bytes.TrimRight(p, "\n"))
		if w.ready != nil && bytes.Contains(p, []byte(w.marker)) {
			w.once.Do(func() { close(w.ready) })
		}
	}
	return len(p), nil
}

// mute drops everything that is logged after the test is done with the proxy,
// a goroutine that is still draining must not log to a finished test.
func (w *logWatcher) mute() { w.muted.Store(true) }

func testLogger(t *testing.T) *log.Logger {
	return log.New(&logWatcher{t: t}, "[e2e] ", log.LstdFlags)
}

// bypassAllExcept returns the routes that cover every IPv4 address but the
// given one, they are the sibling network of the address at every prefix
// length.
func bypassAllExcept(t *testing.T, address string) []string {
	t.Helper()
	ip := net.ParseIP(address).To4()
	if ip == nil {
		t.Fatalf("%q is not an IPv4 address", address)
	}

	value := binary.BigEndian.Uint32(ip)
	routes := make([]string, 0, 32)
	for bits := 1; bits <= 32; bits++ {
		flipped := uint32(1) << (32 - bits)
		network := make(net.IP, net.IPv4len)
		binary.BigEndian.PutUint32(network, (value^flipped)&^(flipped-1))
		routes = append(routes, fmt.Sprintf("%s/%d", network, bits))
	}
	return routes
}

// upstream is the proxy server of the tests. It records the destination of
// every request and answers the tunnel itself by echoing whatever it receives,
// so the destination does not have to exist.
type upstream struct {
	t            *testing.T
	scheme       string
	ln           net.Listener
	destinations chan string
	user, pass   string // empty runs without authentication
}

// startUpstream starts a fake proxy server on the loopback interface, which is
// in the reserved ranges, so the real proxy can reach it while everything else
// is redirected. scheme is socks5 or http.
func startUpstream(t *testing.T, scheme, user, pass string) *upstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start the %s upstream: %v", scheme, err)
	}
	t.Cleanup(func() { ln.Close() })

	u := &upstream{
		t:            t,
		scheme:       scheme,
		ln:           ln,
		destinations: make(chan string, 64),
		user:         user,
		pass:         pass,
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go u.handle(conn)
		}
	}()
	return u
}

func (u *upstream) URL() string {
	proxyURL := url.URL{Scheme: u.scheme, Host: u.ln.Addr().String()}
	if u.user != "" {
		proxyURL.User = url.UserPassword(u.user, u.pass)
	}
	return proxyURL.String()
}

func (u *upstream) handle(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Minute))

	var dst string
	var err error
	var buffered io.Reader = conn
	switch u.scheme {
	case "socks5":
		var command byte
		command, dst, err = u.handshakeSOCKS5(conn)
		if err == nil && command == socks5Associate {
			u.associate(conn)
			return
		}
	case "http":
		dst, buffered, err = u.handshakeHTTP(conn)
	}
	if err != nil {
		u.t.Errorf("the %s upstream rejected a connection: %v", u.scheme, err)
		return
	}
	u.destinations <- dst
	if dst == testDestinationHalfClose {
		// This destination answers once the client is done sending, the proxy
		// has to pass the end of the request on to get an answer at all.
		request, err := io.ReadAll(buffered)
		if err != nil {
			u.t.Errorf("the %s upstream failed to read the request: %v", u.scheme, err)
			return
		}
		conn.Write(append([]byte(halfCloseAnswerPrefix), request...))
		return
	}
	io.Copy(conn, buffered)
}

// associate answers the datagrams of a UDP association by echoing them, the
// destination of every datagram is recorded like the one of a connection. The
// association lives as long as the connection that opened it.
func (u *upstream) associate(conn net.Conn) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		u.t.Errorf("the socks5 upstream failed to open an association: %v", err)
		return
	}
	defer pc.Close()

	bind := pc.LocalAddr().(*net.UDPAddr)
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(reply[8:], uint16(bind.Port))
	if _, err := conn.Write(reply); err != nil {
		u.t.Errorf("the socks5 upstream failed to answer an association: %v", err)
		return
	}
	// The client closes the connection when it is done with the association.
	go func() {
		io.Copy(io.Discard, conn)
		pc.Close()
	}()

	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		dst, err := parseUDPRequest(buf[:n])
		if err != nil {
			u.t.Errorf("the socks5 upstream received a bad datagram: %v", err)
			return
		}
		u.destinations <- dst
		// The datagram is echoed with its header, the client reads the payload
		// back as if the destination had answered.
		if _, err := pc.WriteTo(buf[:n], from); err != nil {
			return
		}
	}
}

// parseUDPRequest returns the destination of a datagram of a UDP association,
// RFC 1928 section 7.
func parseUDPRequest(datagram []byte) (string, error) {
	if len(datagram) < 4 {
		return "", errors.New("the datagram is too short")
	}
	if datagram[2] != 0 {
		return "", errors.New("the datagram is a fragment")
	}
	rest := datagram[4:]
	var host string
	switch datagram[3] {
	case 1:
		if len(rest) < net.IPv4len+2 {
			return "", errors.New("the datagram is too short")
		}
		host = net.IP(rest[:net.IPv4len]).String()
		rest = rest[net.IPv4len:]
	case 4:
		if len(rest) < net.IPv6len+2 {
			return "", errors.New("the datagram is too short")
		}
		host = net.IP(rest[:net.IPv6len]).String()
		rest = rest[net.IPv6len:]
	case 3:
		if len(rest) < 1 || len(rest) < 1+int(rest[0])+2 {
			return "", errors.New("the datagram is too short")
		}
		host = string(rest[1 : 1+rest[0]])
		rest = rest[1+rest[0]:]
	default:
		return "", fmt.Errorf("unexpected address type %d", datagram[3])
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(rest[:2])))), nil
}

// handshakeSOCKS5 runs the server side of RFC 1928, with the username and
// password of RFC 1929 when they are configured, and returns the command and
// the destination of the request.
func (u *upstream) handshakeSOCKS5(conn net.Conn) (byte, string, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return 0, "", err
	}
	if head[0] != 5 {
		return 0, "", fmt.Errorf("unexpected version %d", head[0])
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return 0, "", err
	}

	if u.user != "" {
		if !bytes.Contains(methods, []byte{2}) {
			return 0, "", errors.New("the client does not offer username/password authentication")
		}
		if _, err := conn.Write([]byte{5, 2}); err != nil {
			return 0, "", err
		}
		if err := u.checkCredentials(conn); err != nil {
			return 0, "", err
		}
	} else {
		if !bytes.Contains(methods, []byte{0}) {
			return 0, "", errors.New("the client does not offer the no-authentication method")
		}
		if _, err := conn.Write([]byte{5, 0}); err != nil {
			return 0, "", err
		}
	}

	request := make([]byte, 4)
	if _, err := io.ReadFull(conn, request); err != nil {
		return 0, "", err
	}
	if request[0] != 5 || (request[1] != socks5Connect && request[1] != socks5Associate) {
		return 0, "", fmt.Errorf("unexpected request %v", request[:2])
	}
	var addr []byte
	switch request[3] {
	case 1:
		addr = make([]byte, net.IPv4len)
	case 4:
		addr = make([]byte, net.IPv6len)
	case 3:
		length := make([]byte, 1)
		if _, err := io.ReadFull(conn, length); err != nil {
			return 0, "", err
		}
		addr = make([]byte, length[0])
	default:
		return 0, "", fmt.Errorf("unexpected address type %d", request[3])
	}
	if _, err := io.ReadFull(conn, addr); err != nil {
		return 0, "", err
	}
	host := string(addr)
	if request[3] != 3 {
		host = net.IP(addr).String()
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(conn, port); err != nil {
		return 0, "", err
	}

	dst := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port))))
	if request[1] == socks5Associate {
		// The association answers with the address of its relay, see associate.
		return socks5Associate, dst, nil
	}
	if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return 0, "", err
	}
	return socks5Connect, dst, nil
}

func (u *upstream) checkCredentials(conn net.Conn) error {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return err
	}
	if head[0] != 1 {
		return fmt.Errorf("unexpected authentication version %d", head[0])
	}
	user := make([]byte, head[1])
	if _, err := io.ReadFull(conn, user); err != nil {
		return err
	}
	length := make([]byte, 1)
	if _, err := io.ReadFull(conn, length); err != nil {
		return err
	}
	pass := make([]byte, length[0])
	if _, err := io.ReadFull(conn, pass); err != nil {
		return err
	}
	if string(user) != u.user || string(pass) != u.pass {
		conn.Write([]byte{1, 1})
		return fmt.Errorf("wrong credentials %q:%q", user, pass)
	}
	_, err := conn.Write([]byte{1, 0})
	return err
}

// handshakeHTTP answers a CONNECT request and returns its destination, and the
// reader that holds what the client may have sent right behind the request.
func (u *upstream) handshakeHTTP(conn net.Conn) (string, io.Reader, error) {
	br := bufio.NewReader(conn)
	request, err := http.ReadRequest(br)
	if err != nil {
		return "", nil, err
	}
	if request.Method != http.MethodConnect {
		return "", nil, fmt.Errorf("unexpected method %s", request.Method)
	}
	if u.user != "" {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte(u.user+":"+u.pass))
		if got := request.Header.Get("Proxy-Authorization"); got != want {
			io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
			return "", nil, errors.New("wrong or missing proxy credentials")
		}
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return "", nil, err
	}
	return request.Host, br, nil
}

// dnsAnswerPrefix marks the answers of the fake upstream DNS server, the relay
// treats queries and answers as opaque bytes.
const dnsAnswerPrefix = "answer:"

// startDNSUpstream starts the fake upstream DNS server on the loopback
// interface and returns its address.
func startDNSUpstream(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start the DNS upstream: %v", err)
	}
	t.Cleanup(func() { pc.Close() })

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(append([]byte(dnsAnswerPrefix), buf[:n]...), addr)
		}
	}()
	return pc.LocalAddr().String()
}

// queryDNS sends a UDP query to the redirected DNS destination and returns the
// answer. A datagram may be lost, the query is retried like a resolver would.
func queryDNS(t *testing.T, query []byte) []byte {
	t.Helper()
	conn, err := net.Dial("udp", testDestinationDNS)
	if err != nil {
		t.Fatalf("failed to dial %s: %v", testDestinationDNS, err)
	}
	defer conn.Close()

	buf := make([]byte, 4096)
	for range 3 {
		if _, err := conn.Write(query); err != nil {
			t.Fatalf("failed to send the DNS query: %v", err)
		}
		conn.SetReadDeadline(time.Now().Add(4 * time.Second))
		n, err := conn.Read(buf)
		if err == nil {
			return buf[:n]
		}
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("failed to read the DNS answer: %v", err)
		}
	}
	t.Fatal("no answer to the DNS query")
	return nil
}

// startEchoServer serves connections that send back everything they receive.
func startEchoServer(t *testing.T, network, address string) net.Listener {
	t.Helper()
	ln, err := net.Listen(network, address)
	if err != nil {
		t.Fatalf("failed to start the echo server on %s: %v", address, err)
	}
	t.Cleanup(func() { ln.Close() })
	go serveEcho(ln)
	return ln
}

func serveEcho(ln net.Listener) {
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
}

// dialDestination connects to an address that only answers when the
// redirection is active, nothing listens on it for real.
func dialDestination(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 10*time.Second)
	if err != nil {
		t.Fatalf("failed to dial the redirected %s: %v", address, err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func roundTrip(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	if err := echo(conn, payload); err != nil {
		t.Fatal(err)
	}
}

// echo writes the payload and expects to read it back. The write runs
// concurrently, a payload may be larger than the buffers of the path.
func echo(conn net.Conn, payload []byte) error {
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		writeErr <- err
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		return fmt.Errorf("failed to read the echo: %w", err)
	}
	if err := <-writeErr; err != nil {
		return fmt.Errorf("failed to write: %w", err)
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("the echo returned %d unexpected bytes", len(got))
	}
	return nil
}

func expectDestination(t *testing.T, destinations <-chan string, want string) {
	t.Helper()
	select {
	case got := <-destinations:
		if got != want {
			t.Fatalf("the upstream proxy was asked for %q, want %q", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the upstream proxy was not asked for the destination")
	}
}

func portOf(t *testing.T, addr net.Addr) int {
	t.Helper()
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		t.Fatalf("%s is not a TCP address", addr)
	}
	return tcpAddr.Port
}

// requireRedirectionInstalled fails the test when the packet filter of the
// system shows no trace of tproxy. On Windows nothing is written to the
// configuration of the system, there is nothing to look at.
func requireRedirectionInstalled(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return
	}
	if len(installedRules(t)) == 0 {
		t.Fatal("no redirection rules are installed")
	}
}

// requireSystemRestored fails the test when the packet filter of the system
// still shows a trace of tproxy.
func requireSystemRestored(t *testing.T) {
	t.Helper()
	if leftovers := installedRules(t); len(leftovers) != 0 {
		t.Errorf("the system was not restored, leftover rules:\n%s", strings.Join(leftovers, "\n"))
	}
}

// installedRules returns the traces of tproxy in the packet filter of the
// system.
func installedRules(t *testing.T) []string {
	t.Helper()
	var rules []string
	switch runtime.GOOS {
	case "darwin":
		// The anchor holds the rdr and route-to rules of tproxy, and the main
		// ruleset holds the two hooks of the anchor.
		for _, args := range [][]string{
			{"-a", "tproxy", "-s", "rules"},
			{"-a", "tproxy", "-s", "nat"},
		} {
			rules = append(rules, matchingLines(t, exec.Command("pfctl", args...), "route-to", "rdr")...)
		}
		for _, args := range [][]string{
			{"-s", "rules"},
			{"-s", "nat"},
		} {
			rules = append(rules, matchingLines(t, exec.Command("pfctl", args...), `"tproxy"`)...)
		}
	case "linux":
		rules = matchingLines(t, exec.Command("iptables", "-t", "nat", "-S"), "SNET")
	}
	return rules
}

// matchingLines returns the lines of the output of the command that contain
// one of the markers. The command may fail, pfctl does when an anchor does not
// exist, that counts as no rules.
func matchingLines(t *testing.T, cmd *exec.Cmd, markers ...string) []string {
	t.Helper()
	out, _ := cmd.Output()
	var lines []string
	for line := range strings.SplitSeq(string(out), "\n") {
		for _, marker := range markers {
			if strings.Contains(line, marker) {
				lines = append(lines, line)
				break
			}
		}
	}
	return lines
}
