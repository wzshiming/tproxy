// End to end tests. They run tproxy.Run with a Dialer that records where every
// flow was meant to go, and drive real traffic through the rules of the
// operating system, so they need root privileges and are skipped without them.
//
// The rules of the system are global, the tests of this module cannot run in
// parallel with each other: sudo go test -p 1 ./...
//
// Every test bypasses every address but testDestination, the traffic of the
// machine keeps flowing while they run. Nothing listens on the test
// destination, a connection to it only succeeds when it is redirected, and the
// Dialer of the tests connects every flow to a server on the loopback interface
// instead, so no connection ever has to leave the machine.
package tproxy_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/bypass"
	"github.com/wzshiming/tproxy/internal/redirect"
)

const (
	// testDestination is the only address the tests redirect. Nothing listens
	// on it, so a connection to it only succeeds when it is redirected.
	testDestination     = "1.2.3.4"
	testDestinationAddr = "1.2.3.4:8080"
	testDestinationDNS  = "1.2.3.4:53"
	testDestinationUDP  = "1.2.3.4:9053"

	// testDestinationHalfClose is the destination that only answers once the
	// client is done sending, see forwarder.
	testDestinationHalfClose = "1.2.3.4:7001"
	halfCloseAnswerPrefix    = "answer:"

	// testDestinationRefused is the destination the Dialer of the tests fails
	// to connect to.
	testDestinationRefused = "1.2.3.4:7002"
)

// TestE2ETCP sends a redirected connection through the proxy and checks that
// the Dialer is asked for the address the client wanted to reach, with a
// payload larger than the buffers of the path.
func TestE2ETCP(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	stop := runTProxy(t, tproxy.Options{Dialer: fwd, Verbose: true})
	requireRedirectionInstalled(t)

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("hello-tproxy"))
	expectDestination(t, fwd.destinations, testDestinationAddr)
	roundTrip(t, conn, bytes.Repeat([]byte("0123456789abcdef"), 16*1024)) // 256 KiB

	// Stopping removes the rules again, stop fails the test when it does not.
	stop()
}

// TestE2EHalfClose checks that a client that shuts down its half of the
// connection after its request still receives the answer. The destination only
// answers once it has seen the end of the request, so the end has to be passed
// on through the proxy without closing the connection.
func TestE2EHalfClose(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, tproxy.Options{Dialer: fwd})

	halfCloseRoundTrip(t)
	expectDestination(t, fwd.destinations, testDestinationHalfClose)
}

// halfCloseRoundTrip sends a request to the destination that only answers
// once the client is done sending, and expects the answer.
func halfCloseRoundTrip(t *testing.T) {
	t.Helper()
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
}

// TestE2EDialerFails checks that a flow whose destination cannot be reached is
// closed, and that the proxy keeps serving the others.
func TestE2EDialerFails(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, tproxy.Options{Dialer: fwd})

	conn := dialDestination(t, testDestinationRefused)
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if n, err := conn.Read(make([]byte, 64)); err == nil {
		t.Fatalf("the connection that could not be forwarded was answered with %d bytes", n)
	} else if isTimeout(err) {
		t.Fatal("the connection that could not be forwarded was left open")
	}
	expectDestination(t, fwd.destinations, testDestinationRefused)

	redirected := dialDestination(t, testDestinationAddr)
	roundTrip(t, redirected, []byte("hello-redirected"))
	expectDestination(t, fwd.destinations, testDestinationAddr)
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

	fwd := startForwarder(t)
	runTProxy(t, tproxy.Options{Dialer: fwd, Listen: net.JoinHostPort(host, port)})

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
	expectNoDestination(t, fwd.destinations, time.Second)

	// The proxy still serves the connections that are redirected.
	redirected := dialDestination(t, testDestinationAddr)
	roundTrip(t, redirected, []byte("hello-redirected"))
	expectDestination(t, fwd.destinations, testDestinationAddr)
}

// TestE2EConcurrent opens several redirected connections at once, every one to
// a different port, and checks that no connection loses its destination.
func TestE2EConcurrent(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, tproxy.Options{Dialer: fwd})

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
		case dst := <-fwd.destinations:
			got[dst] = true
		case <-time.After(10 * time.Second):
			t.Fatal("the dialer did not see every connection")
		}
	}
	for i := range conns {
		address := net.JoinHostPort(testDestination, strconv.Itoa(9000+i))
		if !got[address] {
			t.Errorf("the dialer was not asked for %s", address)
		}
	}
}

// TestE2EUDP sends a redirected datagram through the UDP relay and checks that
// the Dialer is asked for the address the client wanted to reach and that the
// answer finds its way back.
func TestE2EUDP(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	fwd := startForwarder(t)
	runTProxy(t, tproxy.Options{Dialer: fwd, UDP: true, Verbose: true})

	answer := roundTripUDP(t, testDestinationUDP, []byte("hello-udp"))
	if !bytes.Equal(answer, []byte("hello-udp")) {
		t.Fatalf("the answer is %q, want the echoed datagram", answer)
	}
	expectDestination(t, fwd.destinations, testDestinationUDP)

	// A datagram that does not fit into one packet of the network. It is
	// redirected before it would be split up, and reaches the relay whole.
	large := bytes.Repeat([]byte("0123456789abcdef"), 250) // 4000 bytes
	if answer := roundTripUDP(t, testDestinationUDP, large); !bytes.Equal(answer, large) {
		t.Fatalf("the answer to the large datagram has %d bytes, want the %d that were sent", len(answer), len(large))
	}
	expectDestination(t, fwd.destinations, testDestinationUDP)
}

// TestE2EUDPBypassPort checks that the ports the machine needs to find its way
// around the local network are left alone, nothing answers the datagram
// because it is not redirected.
func TestE2EUDPBypassPort(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	fwd := startForwarder(t)
	runTProxy(t, tproxy.Options{Dialer: fwd, UDP: true})

	conn, err := net.Dial("udp", net.JoinHostPort(testDestination, "5353"))
	if err != nil {
		t.Fatalf("failed to dial the bypassed mDNS port: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello-mdns")); err != nil {
		t.Fatalf("failed to send the datagram: %v", err)
	}
	expectNoDestination(t, fwd.destinations, 2*time.Second)
}

// TestE2EUDPSeveralDestinations checks a socket that talks to several
// destinations at once, which only a UDP socket does: a STUN client asks two
// ports of its server, a resolver asks two servers. Every answer has to come
// from the address its datagram was sent to, and every destination is a flow
// of its own for the Dialer.
func TestE2EUDPSeveralDestinations(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	const (
		otherPort    = "1.2.3.4:9054"
		otherAddress = "1.2.3.5:9053"
	)
	// The address next to the test destination is redirected as well, the
	// last route is the one that would leave it alone.
	routes := bypassAllExcept(t, testDestination)
	fwd := startForwarder(t)
	runTProxy(t, tproxy.Options{Dialer: fwd, UDP: true, Verbose: true, Bypass: routes[:len(routes)-1]})

	socket := listenClientUDP(t)
	exchange := func(round string, destinations ...string) {
		t.Helper()
		exchangeUDP(t, socket, round, destinations...)
	}

	exchange("first", testDestinationUDP)
	// The first flow is still open when the socket turns to the others, they
	// share the port of the client, and the address or the port they go to.
	exchange("other port", otherPort)
	exchange("other address", otherAddress)
	exchange("all at once", testDestinationUDP, otherPort, otherAddress)
	exchange("backwards", otherAddress, otherPort, testDestinationUDP)

	// Every destination is one flow, which is found again every time.
	asked := map[string]int{}
	for more := true; more; {
		select {
		case dst := <-fwd.destinations:
			asked[dst]++
		default:
			more = false
		}
	}
	for _, dst := range []string{testDestinationUDP, otherPort, otherAddress} {
		if asked[dst] != 1 {
			t.Errorf("the dialer was asked for %s %d times, want once", dst, asked[dst])
		}
		delete(asked, dst)
	}
	if len(asked) != 0 {
		t.Errorf("the dialer was asked for other destinations: %v", asked)
	}

	if t.Failed() && runtime.GOOS == "darwin" {
		// What the packet filter made of the flows, a flow it could not keep
		// track of is counted as state-insert.
		for _, args := range [][]string{{"-v", "-s", "states"}, {"-s", "info"}} {
			out, _ := exec.Command("pfctl", args...).CombinedOutput()
			t.Logf("pfctl %s:\n%s", strings.Join(args, " "), out)
		}
	}
}

// listenClientUDP opens the socket of a client of the tests.
func listenClientUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	socket, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatalf("failed to open the socket of the client: %v", err)
	}
	t.Cleanup(func() { socket.Close() })
	return socket
}

// exchangeUDP sends a datagram from a socket to each of the destinations and
// waits for the answers. A datagram may be lost, it is sent again like a
// client would. The destinations of the tests echo, so the answer tells where
// its datagram was sent, and it has to come from that address.
func exchangeUDP(t *testing.T, socket *net.UDPConn, round string, destinations ...string) {
	t.Helper()
	pending := map[string]string{}
	for _, dst := range destinations {
		pending[dst] = round + " to " + dst
	}
	buf := make([]byte, 2048)
	for attempt := 0; attempt < 3 && len(pending) > 0; attempt++ {
		for _, dst := range destinations {
			payload, ok := pending[dst]
			if !ok {
				continue
			}
			addr, err := net.ResolveUDPAddr("udp4", dst)
			if err != nil {
				t.Fatalf("%q is not a UDP address: %v", dst, err)
			}
			if _, err := socket.WriteToUDP([]byte(payload), addr); err != nil {
				t.Errorf("%s: failed to send the datagram to %s: %v", round, dst, err)
			}
		}
		socket.SetReadDeadline(time.Now().Add(3 * time.Second))
		for len(pending) > 0 {
			n, from, err := socket.ReadFromUDP(buf)
			if err != nil {
				if !isTimeout(err) {
					t.Fatalf("%s: failed to read an answer: %v", round, err)
				}
				break
			}
			answer := string(buf[:n])
			if !strings.HasSuffix(answer, " to "+from.String()) {
				t.Errorf("%s: the answer %q came from %s", round, answer, from)
				continue
			}
			// The answer to an earlier attempt is as good as the one to
			// the last, and the one to an earlier round is late.
			if pending[from.String()] == answer {
				delete(pending, from.String())
			}
		}
	}
	for _, dst := range destinations {
		if _, ok := pending[dst]; ok {
			t.Errorf("%s: no answer from %s", round, dst)
		}
	}
}

// packetNetwork is the ListenConfig of the tests. Its sockets are on no
// network at all: a destination answers what it is sent with the same
// datagram, so it does not have to exist, and a test makes any address send to
// a socket.
type packetNetwork struct {
	mut     sync.Mutex
	asked   []string
	sockets []*packetSocket
}

func (n *packetNetwork) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	socket := &packetSocket{
		inbox:  make(chan packetFrom, 64),
		done:   make(chan struct{}),
		sentTo: map[string]int{},
	}
	n.mut.Lock()
	defer n.mut.Unlock()
	n.asked = append(n.asked, network+" "+address)
	n.sockets = append(n.sockets, socket)
	return socket, nil
}

// opened returns the sockets that were opened so far and what was asked for.
func (n *packetNetwork) opened() ([]*packetSocket, []string) {
	n.mut.Lock()
	defer n.mut.Unlock()
	return append([]*packetSocket(nil), n.sockets...), append([]string(nil), n.asked...)
}

type packetFrom struct {
	payload []byte
	from    net.Addr
}

// packetSocket is a socket of a packetNetwork.
type packetSocket struct {
	inbox chan packetFrom
	done  chan struct{}
	close sync.Once

	mut    sync.Mutex
	sentTo map[string]int
}

func (s *packetSocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	if s.closed() {
		return 0, net.ErrClosed
	}
	s.mut.Lock()
	s.sentTo[addr.String()]++
	s.mut.Unlock()
	s.deliver(p, addr)
	return len(p), nil
}

// deliver makes the socket receive a datagram from an address.
func (s *packetSocket) deliver(payload []byte, from net.Addr) {
	select {
	case s.inbox <- packetFrom{payload: bytes.Clone(payload), from: from}:
	default:
		// Lost, like a datagram that does not fit into the buffer of a socket.
	}
}

func (s *packetSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case packet := <-s.inbox:
		return copy(p, packet.payload), packet.from, nil
	case <-s.done:
		return 0, nil, net.ErrClosed
	}
}

// destinations returns the addresses the socket sent to.
func (s *packetSocket) destinations() []string {
	s.mut.Lock()
	defer s.mut.Unlock()
	var destinations []string
	for dst := range s.sentTo {
		destinations = append(destinations, dst)
	}
	slices.Sort(destinations)
	return destinations
}

func (s *packetSocket) closed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *packetSocket) Close() error {
	s.close.Do(func() { close(s.done) })
	return nil
}

func (s *packetSocket) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4zero} }
func (s *packetSocket) SetDeadline(t time.Time) error      { return nil }
func (s *packetSocket) SetReadDeadline(t time.Time) error  { return nil }
func (s *packetSocket) SetWriteDeadline(t time.Time) error { return nil }

// TestE2EUDPListenConfig checks Options.ListenConfig: whatever a socket of the
// machine sends leaves through one socket of the ListenConfig, to every
// destination, and the next socket of the machine gets another one. What such
// a socket receives reaches the client from the address that sent it, unless
// the client never sent there.
func TestE2EUDPListenConfig(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	const (
		otherPort    = "1.2.3.4:9054"
		otherAddress = "1.2.3.5:9053"
		stranger     = "1.2.3.5:9054"
	)
	routes := bypassAllExcept(t, testDestination)
	// The Dialer is there for the connections, no datagram goes through it.
	fwd := startForwarder(t)
	network := &packetNetwork{}
	stop := runTProxy(t, tproxy.Options{
		Dialer:       fwd,
		ListenConfig: network,
		UDP:          true,
		Verbose:      true,
		Bypass:       routes[:len(routes)-1],
	})

	socket := listenClientUDP(t)
	exchangeUDP(t, socket, "first", testDestinationUDP)
	exchangeUDP(t, socket, "other port", otherPort)
	exchangeUDP(t, socket, "other address", otherAddress)
	exchangeUDP(t, socket, "all at once", testDestinationUDP, otherPort, otherAddress)
	if t.Failed() {
		return
	}

	sockets, asked := network.opened()
	if len(sockets) != 1 {
		t.Fatalf("the datagrams of one socket left through %d sockets, want 1", len(sockets))
	}
	if asked[0] != "udp4 :0" {
		t.Errorf("the socket was asked for with %q, want %q", asked[0], "udp4 :0")
	}
	want := []string{testDestinationUDP, otherPort, otherAddress}
	slices.Sort(want)
	if got := sockets[0].destinations(); !slices.Equal(got, want) {
		t.Errorf("the socket sent to %v, want %v", got, want)
	}

	// A destination sends on its own, and so does an address the client never
	// sent to. The second one has nothing to carry it back and is dropped,
	// the datagrams are relayed in the order the socket received them.
	udpAddr := func(address string) *net.UDPAddr {
		addr, err := net.ResolveUDPAddr("udp4", address)
		if err != nil {
			t.Fatalf("%q is not a UDP address: %v", address, err)
		}
		return addr
	}
	buf := make([]byte, 2048)
	pushed := false
	for attempt := 0; attempt < 3 && !pushed; attempt++ {
		sockets[0].deliver([]byte("unsolicited"), udpAddr(stranger))
		sockets[0].deliver([]byte("pushed"), udpAddr(otherPort))
		socket.SetReadDeadline(time.Now().Add(3 * time.Second))
		for !pushed {
			n, from, err := socket.ReadFromUDP(buf)
			if err != nil {
				if !isTimeout(err) {
					t.Fatalf("failed to read what the destination sent: %v", err)
				}
				break
			}
			switch got := string(buf[:n]); {
			case got == "pushed" && from.String() == otherPort:
				pushed = true
			case strings.Contains(got, " to "):
				// A late echo of the rounds before.
			default:
				t.Fatalf("the client received %q from %s", got, from)
			}
		}
	}
	if !pushed {
		t.Errorf("the client did not receive what %s sent on its own", otherPort)
	}
	socket.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, from, err := socket.ReadFromUDP(buf); err == nil {
		t.Errorf("the client received %q from %s after the last datagram", buf[:n], from)
	}

	// Another socket of the machine.
	second := listenClientUDP(t)
	exchangeUDP(t, second, "second socket", testDestinationUDP, otherPort)
	sockets, _ = network.opened()
	if len(sockets) != 2 {
		t.Fatalf("the datagrams of two sockets left through %d sockets, want 2", len(sockets))
	}
	if got, want := sockets[1].destinations(), []string{testDestinationUDP, otherPort}; !slices.Equal(got, want) {
		t.Errorf("the second socket sent to %v, want %v", got, want)
	}
	expectNoDestination(t, fwd.destinations, 0)

	stop()
	for i, socket := range sockets {
		if !socket.closed() {
			t.Errorf("socket %d is still open after the proxy stopped", i)
		}
	}
}

// requireUDPSupport skips the test where the UDP traffic cannot be redirected.
// Only Linux may say so: the kernel has to tell where a redirected datagram was
// meant to go, and the module that does is not part of every kernel. The
// proxy is asked, by a call that is done before it starts.
func requireUDPSupport(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		return
	}
	pc, err := net.ListenPacket("udp", tproxy.ListenAddr)
	if err != nil {
		t.Fatalf("failed to listen for UDP on %s: %v", tproxy.ListenAddr, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = tproxy.ServePacket(ctx, pc, tproxy.Options{Bypass: bypassAllExcept(t, testDestination)})
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skipf("skipping, %v", err)
	}
	if err != nil {
		t.Fatalf("ServePacket: %v", err)
	}
	requireSystemRestored(t)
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

// TestE2EDNSDirect runs the DNS relay without a Dialer, a redirected UDP query
// is forwarded over UDP to the DNS server, a fake on the loopback interface.
// The relay reaches the server through the bypass dialer of the direct mode.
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

// TestE2EDNSOverDialer runs the DNS relay with a Dialer, a redirected UDP query
// is forwarded over TCP through it. The Dialer of the tests connects to an
// echo, the answer that comes back is the query itself, and the Dialer has to
// be asked for the DNS server.
func TestE2EDNSOverDialer(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	// The address is never really dialed, the echo of the forwarder answers.
	const dnsUpstream = "127.0.0.1:15353"
	runTProxy(t, tproxy.Options{Dialer: fwd, DNS: dnsUpstream})

	query := []byte("who-is-example-tcp")
	answer := queryDNS(t, query)
	if !bytes.Equal(answer, query) {
		t.Fatalf("the DNS answer is %q, want the echoed query %q", answer, query)
	}
	expectDestination(t, fwd.destinations, dnsUpstream)
}

// TestE2EDNSToUpstreamServer checks that a query a client sends to the DNS
// server of the relay itself is relayed like the query to any other server,
// a machine is often configured with the very server its relay forwards to.
// Only the queries of the relay leave untouched.
func TestE2EDNSToUpstreamServer(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, tproxy.Options{Dialer: fwd, DNS: testDestinationDNS})

	query := []byte("who-is-example-upstream")
	answer := queryDNS(t, query)
	if !bytes.Equal(answer, query) {
		t.Fatalf("the DNS answer is %q, want the echoed query %q", answer, query)
	}
	expectDestination(t, fwd.destinations, testDestinationDNS)

	// The server is not left out of the TCP redirection either.
	conn := dialDestination(t, testDestinationDNS)
	roundTrip(t, conn, []byte("hello-dns-over-tcp"))
	expectDestination(t, fwd.destinations, testDestinationDNS)
}

// TestE2EBypassSockets checks that the sockets of the bypass package are left
// alone by the redirection, a connection, a connected packet socket and an
// unconnected one. Nothing answers what they send to the test destination,
// what matters is that it never reaches the proxy. The packet sockets use the
// DNS port, the one UDP port every platform redirects.
func TestE2EBypassSockets(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	const dnsUpstream = "127.0.0.1:15353"
	runTProxy(t, tproxy.Options{Dialer: fwd, DNS: dnsUpstream})
	ctx := context.Background()

	dialer := &bypass.Dialer{Timeout: 3 * time.Second}
	if conn, err := dialer.DialContext(ctx, "tcp", testDestinationAddr); err == nil {
		conn.Close()
		t.Error("the connection of the bypass dialer was answered, nothing listens on its destination")
	} else if strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("failed to mark the connection: %v", err)
	}

	connected, err := dialer.DialContext(ctx, "udp", testDestinationDNS)
	if err != nil {
		t.Fatalf("failed to dial %s with the bypass dialer: %v", testDestinationDNS, err)
	}
	defer connected.Close()
	// Nothing answers, on some platforms the write fails once the network says so.
	_, _ = connected.Write([]byte("bypassed-query"))

	pc, err := bypass.NewListenConfig().ListenPacket(ctx, "udp", ":0")
	if err != nil {
		t.Fatalf("failed to listen with the bypass listen config: %v", err)
	}
	defer pc.Close()
	target, err := net.ResolveUDPAddr("udp4", testDestinationDNS)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	_, _ = pc.WriteTo([]byte("bypassed-query"), target)

	expectNoDestination(t, fwd.destinations, 2*time.Second)

	// The redirection was active the whole time, an ordinary socket is redirected.
	query := []byte("redirected-query")
	if answer := queryDNS(t, query); !bytes.Equal(answer, query) {
		t.Fatalf("the DNS answer is %q, want the echoed query %q", answer, query)
	}
	expectDestination(t, fwd.destinations, dnsUpstream)
	redirected := dialDestination(t, testDestinationAddr)
	roundTrip(t, redirected, []byte("hello-redirected"))
	expectDestination(t, fwd.destinations, testDestinationAddr)
}

// TestE2EBypass checks that the traffic to a bypassed address, the loopback
// interface in this case, and the IPv6 traffic of the machine are left alone
// while everything else is redirected.
func TestE2EBypass(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, tproxy.Options{Dialer: fwd})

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

	expectNoDestination(t, fwd.destinations, 0)

	// The redirection was active the whole time, a redirected connection still
	// arrives at the proxy.
	redirected := dialDestination(t, testDestinationAddr)
	roundTrip(t, redirected, []byte("hello-redirected"))
	expectDestination(t, fwd.destinations, testDestinationAddr)
}

// TestE2EManyBypassNetworks runs with a list of bypassed networks that cannot
// be merged into a few, hundreds of single addresses with a gap between each of
// them. A backend that keeps the networks in a structure of a limited size has
// to cope with it, the filter of WinDivert for one.
func TestE2EManyBypassNetworks(t *testing.T) {
	requirePrivileges(t)

	// Everything outside of 1.2.0.0/22 is bypassed, and every odd address
	// inside of it. The even ones are redirected, the test destination is one
	// of them, nothing of the machine talks to the others.
	block := net.IPv4(1, 2, 0, 0).To4()
	networks := bypassAllExcept(t, block.String())[:22]
	for i := 1; i < 1024; i += 2 {
		networks = append(networks, fmt.Sprintf("1.2.%d.%d/32", i/256, i%256))
	}

	fwd := startForwarder(t)
	runTProxy(t, tproxy.Options{Dialer: fwd, Bypass: networks})

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("hello-tproxy"))
	expectDestination(t, fwd.destinations, testDestinationAddr)

	// The neighbor of the test destination is one of the bypassed addresses,
	// nothing listens there and the proxy must not answer in its place.
	if bypassed, err := net.DialTimeout("tcp", "1.2.3.5:8080", 2*time.Second); err == nil {
		bypassed.Close()
		t.Error("the connection to a bypassed address was answered")
	}
	expectNoDestination(t, fwd.destinations, 0)
}

// TestE2EServe checks Serve, the proxy on a listener of the caller. The
// listener keeps track of its connections by wrapping them, the way the
// programs that open their listeners themselves do, the proxy has to look
// through the wrapper for the destination a client asked for.
func TestE2EServe(t *testing.T) {
	requirePrivileges(t)

	inner, err := net.Listen("tcp", tproxy.ListenAddr)
	if err != nil {
		t.Fatalf("failed to listen on %s: %v", tproxy.ListenAddr, err)
	}
	ln := &trackingListener{Listener: inner}

	fwd := startForwarder(t)
	stop := startTProxy(t, tproxy.Options{Dialer: fwd, Verbose: true}, func(ctx context.Context, opts tproxy.Options) error {
		return tproxy.Serve(ctx, ln, opts)
	})
	requireRedirectionInstalled(t)

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("hello-serve"))
	expectDestination(t, fwd.destinations, testDestinationAddr)
	roundTrip(t, conn, bytes.Repeat([]byte("0123456789abcdef"), 16*1024)) // 256 KiB

	halfCloseRoundTrip(t)
	expectDestination(t, fwd.destinations, testDestinationHalfClose)

	if got := ln.accepted.Load(); got < 2 {
		t.Fatalf("the listener of the caller accepted %d connections, want the 2 of the test at least", got)
	}

	// Serve is done with the listener when it returns, and has closed it.
	stop()
	if conn, err := inner.Accept(); err == nil {
		conn.Close()
		t.Fatal("the listener is still open after Serve returned")
	} else if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept: %v, want net.ErrClosed", err)
	}
}

// TestE2EServeClosedListener checks that Serve takes the rules down when the
// listener is closed under it. The traffic of the machine would be sent to a
// port nothing listens on otherwise.
func TestE2EServeClosedListener(t *testing.T) {
	requirePrivileges(t)

	ln, err := net.Listen("tcp", tproxy.ListenAddr)
	if err != nil {
		t.Fatalf("failed to listen on %s: %v", tproxy.ListenAddr, err)
	}

	watcher := &logWatcher{t: t, marker: "all traffic is redirected to", ready: make(chan struct{})}
	opts := tproxy.Options{
		Logger: log.New(watcher, "[e2e] ", log.LstdFlags),
		Bypass: bypassAllExcept(t, testDestination),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tproxy.Serve(ctx, ln, opts) }()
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
		t.Fatalf("Serve returned before the redirection was installed: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the redirection was not installed in time")
	}

	ln.Close()
	select {
	case err := <-done:
		finished = true
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve returned %v, want an error that wraps net.ErrClosed", err)
		}
		t.Logf("Serve: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("Serve kept running without its listener")
	}
	requireSystemRestored(t)
}

// TestE2EServeErrors checks the listeners Serve cannot work with, it has to say
// so, close them and leave the system the way it was.
func TestE2EServeErrors(t *testing.T) {
	requirePrivileges(t)

	// The redirected traffic never reaches a listener on this address.
	t.Run("unreachable listener", func(t *testing.T) {
		ln := &fakeListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 1}, closed: make(chan struct{})}
		if runtime.GOOS != "windows" {
			ln.addr = &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1).To4(), Port: 1}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		err := tproxy.Serve(ctx, ln, tproxy.Options{Logger: testLogger(t)})
		if err == nil {
			t.Fatal("Serve should fail")
		}
		t.Logf("Serve: %v", err)
		select {
		case <-ln.closed:
		default:
			t.Fatal("Serve left the listener open")
		}
		requireSystemRestored(t)
	})

	// The connections of this listener keep the TCP connection to themselves,
	// none of them can be forwarded. The first one ends Serve, a connection
	// that was not redirected does as well.
	t.Run("opaque connections", func(t *testing.T) {
		inner, err := net.Listen("tcp", tproxy.ListenAddr)
		if err != nil {
			t.Fatalf("failed to listen on %s: %v", tproxy.ListenAddr, err)
		}
		ln := &trackingListener{Listener: inner, opaque: true}

		watcher := &logWatcher{t: t, marker: "all traffic is redirected to", ready: make(chan struct{})}
		opts := tproxy.Options{
			Logger: log.New(watcher, "[e2e] ", log.LstdFlags),
			Bypass: bypassAllExcept(t, testDestination),
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- tproxy.Serve(ctx, ln, opts) }()
		defer watcher.mute()

		select {
		case <-watcher.ready:
		case err := <-done:
			t.Fatalf("Serve returned before the redirection was installed: %v", err)
		}

		host, _, err := net.SplitHostPort(tproxy.ListenAddr)
		if err != nil {
			t.Fatalf("SplitHostPort: %v", err)
		}
		if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
			host = "127.0.0.1"
		}
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(portOf(t, inner.Addr()))), 10*time.Second)
		if err != nil {
			t.Fatalf("failed to connect to the listener: %v", err)
		}
		defer conn.Close()

		err = <-done
		if err == nil || ctx.Err() != nil {
			t.Fatalf("Serve returned %v, want it to say what the listener accepted", err)
		}
		t.Logf("Serve: %v", err)
		requireSystemRestored(t)
	})
}

// trackingListener is a listener of a program that keeps track of the
// connections it accepts, it wraps every one of them.
type trackingListener struct {
	net.Listener
	// opaque connections do not hand out the TCP connection they wrap.
	opaque   bool
	accepted atomic.Int64
}

func (l *trackingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.accepted.Add(1)
	if l.opaque {
		return opaqueConn{conn}, nil
	}
	return &trackedConn{Conn: conn}, nil
}

// trackedConn only has the methods of net.Conn, and hands out what it wraps the
// way tls.Conn does.
type trackedConn struct {
	net.Conn
}

func (c *trackedConn) NetConn() net.Conn { return c.Conn }

type opaqueConn struct {
	net.Conn
}

// fakeListener has an address and nothing else, Accept waits for Close.
type fakeListener struct {
	addr   net.Addr
	closed chan struct{}
	once   sync.Once
}

func (l *fakeListener) Accept() (net.Conn, error) {
	<-l.closed
	return nil, net.ErrClosed
}

func (l *fakeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *fakeListener) Addr() net.Addr { return l.addr }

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
// Every address but the test destination is bypassed unless the test brings
// networks of its own, the traffic of the machine keeps flowing while the test
// runs. Stopping shuts the proxy down and fails the test when Run errors or
// leaves rules behind, it runs at the end of the test at the latest.
func runTProxy(t *testing.T, opts tproxy.Options) (stop func()) {
	t.Helper()
	return startTProxy(t, opts, tproxy.Run)
}

// startTProxy is runTProxy for any way of running the proxy, run is tproxy.Run
// or a call of tproxy.Serve or tproxy.ServePacket.
func startTProxy(t *testing.T, opts tproxy.Options, run func(context.Context, tproxy.Options) error) (stop func()) {
	t.Helper()

	c := launchCall(t, opts, run)
	c.waitReady()

	var once sync.Once
	stop = func() {
		once.Do(func() {
			if c.stop() {
				requireSystemRestored(t)
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// redirectedMarker is in the line a call logs once the traffic it serves is
// redirected to it.
const redirectedMarker = "traffic is redirected to"

// call is one call of the proxy that runs in the background of a test.
type call struct {
	t       *testing.T
	cancel  context.CancelFunc
	done    chan error
	watcher *logWatcher
	once    sync.Once
	stopped bool
}

// launchCall starts a call of the proxy without waiting for it. Every address
// but the test destination is bypassed unless the test brings networks of its
// own. The call is stopped at the end of the test at the latest.
func launchCall(t *testing.T, opts tproxy.Options, run func(context.Context, tproxy.Options) error) *call {
	t.Helper()

	watcher := &logWatcher{t: t, marker: redirectedMarker, ready: make(chan struct{})}
	opts.Logger = log.New(watcher, "[e2e] ", log.LstdFlags)
	if opts.Bypass == nil {
		opts.Bypass = bypassAllExcept(t, testDestination)
	}

	ctx, cancel := context.WithCancel(context.Background())
	c := &call{t: t, cancel: cancel, done: make(chan error, 1), watcher: watcher}
	go func() { c.done <- run(ctx, opts) }()
	t.Cleanup(func() { c.stop() })
	return c
}

// waitReady returns once the traffic is redirected to the call.
func (c *call) waitReady() {
	c.t.Helper()
	select {
	case <-c.watcher.ready:
	case err := <-c.done:
		c.done <- err
		c.t.Fatalf("the call returned before the redirection was installed: %v", err)
	case <-time.After(30 * time.Second):
		c.t.Fatal("the redirection was not installed in time")
	}
}

// stop shuts the call down and fails the test when it returns an error, it
// reports whether the call returned at all.
func (c *call) stop() bool {
	c.once.Do(func() {
		c.cancel()
		select {
		case err := <-c.done:
			c.watcher.mute()
			c.stopped = true
			if err != nil {
				c.t.Errorf("the call returned %v", err)
			}
		case <-time.After(30 * time.Second):
			c.t.Errorf("the call did not return after the context was canceled")
		}
	})
	return c.stopped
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

// forwarder is the Dialer of the tests. It records the destination of every
// flow and connects the flow to a server on the loopback interface instead, an
// echo for most of them, so the destination does not have to exist.
type forwarder struct {
	destinations chan string
	echo         string
	halfClose    string
	packetEcho   string
}

// startForwarder starts the servers the flows are connected to. They are on
// the loopback interface, which is in the reserved ranges, so an ordinary
// socket reaches them while everything else is redirected.
func startForwarder(t *testing.T) *forwarder {
	t.Helper()

	halfClose, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start the half close server: %v", err)
	}
	t.Cleanup(func() { halfClose.Close() })
	go func() {
		for {
			conn, err := halfClose.Accept()
			if err != nil {
				return
			}
			// This server answers once the client is done sending, the proxy has
			// to pass the end of the request on to get an answer at all.
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(time.Minute))
				request, err := io.ReadAll(conn)
				if err != nil {
					t.Errorf("the half close server failed to read the request: %v", err)
					return
				}
				conn.Write(append([]byte(halfCloseAnswerPrefix), request...))
			}()
		}
	}()

	packetEcho, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start the packet echo server: %v", err)
	}
	t.Cleanup(func() { packetEcho.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := packetEcho.ReadFrom(buf)
			if err != nil {
				return
			}
			packetEcho.WriteTo(buf[:n], from)
		}
	}()

	return &forwarder{
		destinations: make(chan string, 256),
		echo:         startEchoServer(t, "tcp", "127.0.0.1:0").Addr().String(),
		halfClose:    halfClose.Addr().String(),
		packetEcho:   packetEcho.LocalAddr().String(),
	}
}

func (f *forwarder) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	f.destinations <- address

	target := f.echo
	switch {
	case address == testDestinationRefused:
		return nil, errors.New("the test refuses this destination")
	case address == testDestinationHalfClose:
		target = f.halfClose
	case network == "udp":
		target = f.packetEcho
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, target)
}

// dnsAnswerPrefix marks the answers of the fake DNS server, the relay treats
// queries and answers as opaque bytes.
const dnsAnswerPrefix = "answer:"

// startDNSUpstream starts the fake DNS server on the loopback interface and
// returns its address.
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
			t.Fatalf("the dialer was asked for %q, want %q", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the dialer was not asked for the destination")
	}
}

// expectNoDestination fails the test when the dialer is asked for a destination
// before the time is up, zero only looks at what it was asked for already.
func expectNoDestination(t *testing.T, destinations <-chan string, wait time.Duration) {
	t.Helper()
	var timeout <-chan time.Time
	if wait > 0 {
		timeout = time.After(wait)
	} else {
		// Nothing to wait for, a channel that is closed is ready at once, and
		// the destination is looked at first.
		select {
		case dst := <-destinations:
			t.Fatalf("the flow to %s was redirected to the proxy", dst)
		default:
		}
		return
	}
	select {
	case dst := <-destinations:
		t.Fatalf("the flow to %s was redirected to the proxy", dst)
	case <-timeout:
	}
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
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
		// The anchors hold the nat, rdr and route-to rules of tproxy and the
		// rule that keeps track of the inbound flows, and the main ruleset
		// holds the hooks of the anchors.
		for _, args := range [][]string{
			{"-a", "tproxy", "-s", "rules"},
			{"-a", "tproxy", "-s", "nat"},
			{"-a", "tproxy-inbound", "-s", "rules"},
		} {
			rules = append(rules, matchingLines(t, exec.Command("pfctl", args...), "route-to", "rdr", "nat on", "if-bound", "pass in")...)
		}
		for _, args := range [][]string{
			{"-s", "rules"},
			{"-s", "nat"},
		} {
			rules = append(rules, matchingLines(t, exec.Command("pfctl", args...), `"tproxy"`, `"tproxy-inbound"`)...)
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
