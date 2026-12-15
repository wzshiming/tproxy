// End to end tests. They run tproxy.Serve with a handler whose Dialer that records where every flow was meant to go, and drive real traffic through the rules of the operating system, so they need root privileges and are skipped without them.
//
// The rules of the system are global, the tests of this module cannot run in parallel with each other: sudo go test -p 1 ./...
//
// Every test bypasses every address but testDestination, the traffic of the machine keeps flowing while they run. Nothing listens on the test destination, a connection to it only succeeds when it is redirected, and the Dialer of the tests connects every flow to a server on the loopback interface instead, so no connection ever has to leave the machine.
package e2e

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
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/bypass"
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect"
	"golang.org/x/net/dns/dnsmessage"
)

// testBackend is the redirect backend the tests capture the traffic with, the one TPROXY_E2E_BACKEND names, the one of the platform when it is not set.
var testBackend = os.Getenv("TPROXY_E2E_BACKEND")

const (
	// testDestination is the only address the tests redirect. Nothing listens on it, so a connection to it only succeeds when it is redirected.
	testDestination = "1.2.3.4"
	// testDestination6 is the only IPv6 address the tests redirect.
	testDestination6     = "2001:db8:200::4"
	testDestinationAddr6 = "[" + testDestination6 + "]:8080"
	testDestinationUDP6  = "[" + testDestination6 + "]:9053"
	testDestinationAddr  = "1.2.3.4:8080"
	testDestinationDNS   = "1.2.3.4:53"
	testDestinationUDP   = "1.2.3.4:9053"

	// testDestinationHalfClose is the destination that only answers once the client is done sending, see forwarder.
	testDestinationHalfClose = "1.2.3.4:7001"
	halfCloseAnswerPrefix    = "answer:"

	// testDestinationRefused is the destination the Dialer of the tests fails to connect to.
	testDestinationRefused = "1.2.3.4:7002"
)

// TestE2ETCP sends a redirected connection through the proxy and checks that the Dialer is asked for the address the client wanted to reach, with a payload larger than the buffers of the path.
func TestE2ETCP(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	stop := runTProxy(t, testOptions{Dialer: fwd, Verbose: true})
	requireRedirectionInstalled(t)

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("hello-tproxy"))
	expectDestination(t, fwd.destinations, testDestinationAddr)
	roundTrip(t, conn, bytes.Repeat([]byte("0123456789abcdef"), 16*1024)) // 256 KiB

	// Stopping removes the rules again, stop fails the test when it does not.
	stop()
}

// TestE2ERulePorts checks rules of ports on the system: a connection to a port the rules capture reaches the proxy, and one to a port a pass rule lets through first, or to a port no rule matches, never does.
func TestE2ERulePorts(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd, Rules: parseRules(
		passOutside(testDestination+"/32")+",@local",
		"pass:tcp->7000..7999",
		"tcp->7000..8999",
	)})
	requireRedirectionInstalled(t)

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("hello-rule"))
	expectDestination(t, fwd.destinations, testDestinationAddr)

	for _, address := range []string{testDestinationHalfClose, "1.2.3.4:9000"} {
		// Nothing answers the destination itself, the connection fails or never opens.
		if conn, err := net.DialTimeout("tcp", address, time.Second); err == nil {
			conn.Close()
		}
		expectNoDestination(t, fwd.destinations, 300*time.Millisecond)
	}
}

// TestE2EHalfClose checks that a client that shuts down its half of the connection after its request still receives the answer. The destination only answers once it has seen the end of the request, so the end has to be passed on through the proxy without closing the connection.
func TestE2EHalfClose(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd})

	halfCloseRoundTrip(t)
	expectDestination(t, fwd.destinations, testDestinationHalfClose)
}

// halfCloseRoundTrip sends a request to the destination that only answers once the client is done sending, and expects the answer.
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

// TestE2EDialerFails checks that a flow whose destination cannot be reached is closed, and that the proxy keeps serving the others.
func TestE2EDialerFails(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd})

	// The handler resets the client once the dial fails, which may reach the client before its own connect returns.
	conn, err := net.DialTimeout("tcp", testDestinationRefused, 10*time.Second)
	switch {
	case err == nil:
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		if n, err := conn.Read(make([]byte, 64)); err == nil {
			t.Fatalf("the connection that could not be forwarded was answered with %d bytes", n)
		} else if isTimeout(err) {
			t.Fatal("the connection that could not be forwarded was left open")
		}
	case !isReset(err):
		t.Fatalf("failed to dial the redirected %s: %v, want it reset", testDestinationRefused, err)
	}
	expectDestination(t, fwd.destinations, testDestinationRefused)

	redirected := dialDestination(t, testDestinationAddr)
	roundTrip(t, redirected, []byte("hello-redirected"))
	expectDestination(t, fwd.destinations, testDestinationAddr)
}

// TestE2ENotRedirected checks that a connection that was made to the transparent proxy itself, instead of being redirected to it, is refused. It has no original destination, forwarding it would connect the proxy to itself over and over.
func TestE2ENotRedirected(t *testing.T) {
	requirePrivileges(t)

	// The port has to be known to connect to it, the address is the one the platform listens on.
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
	runTProxy(t, testOptions{Dialer: fwd, Listen: net.JoinHostPort(host, port)})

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

// TestE2EConcurrent opens several redirected connections at once, every one to a different port, and checks that no connection loses its destination.
func TestE2EConcurrent(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd})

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

// TestE2EUDP sends a redirected datagram through the UDP relay and checks that the Dialer is asked for the address the client wanted to reach and that the answer finds its way back.
func TestE2EUDP(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd, UDP: true, Verbose: true})

	answer := roundTripUDP(t, testDestinationUDP, []byte("hello-udp"))
	if !bytes.Equal(answer, []byte("hello-udp")) {
		t.Fatalf("the answer is %q, want the echoed datagram", answer)
	}
	expectDestination(t, fwd.destinations, testDestinationUDP)

	// A datagram that does not fit into one packet of the network. It is redirected before it would be split up, and reaches the relay whole.
	large := bytes.Repeat([]byte("0123456789abcdef"), 250) // 4000 bytes
	if answer := roundTripUDP(t, testDestinationUDP, large); !bytes.Equal(answer, large) {
		t.Fatalf("the answer to the large datagram has %d bytes, want the %d that were sent", len(answer), len(large))
	}
	expectDestination(t, fwd.destinations, testDestinationUDP)
}

// TestE2EUDPBypassPort checks that the UDP ports of DefaultConfig, the ones the machine needs to find its way around the local network, are left alone, nothing answers the datagram because it is not redirected.
func TestE2EUDPBypassPort(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd, Rules: parseRules(
		passOutside(testDestination+"/32")+",@local",
		"pass:udp->67..68,137..138,1900,5353",
		"tcp",
		"udp",
	)})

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

// TestE2EUDPSeveralDestinations checks a socket that talks to several destinations at once, which only a UDP socket does: a STUN client asks two ports of its server, a resolver asks two servers. Every answer has to come from the address its datagram was sent to, and every destination is a flow of its own for the Dialer.
func TestE2EUDPSeveralDestinations(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	const (
		otherPort    = "1.2.3.4:9054"
		otherAddress = "1.2.3.5:9053"
	)
	// The address next to the test destination is redirected as well.
	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd, Verbose: true, Rules: parseRules(passOutside(testDestination+"/31")+",@local", "tcp", "udp")})

	socket := listenClientUDP(t)
	exchange := func(round string, destinations ...string) {
		t.Helper()
		exchangeUDP(t, socket, round, destinations...)
	}

	exchange("first", testDestinationUDP)
	// The first flow is still open when the socket turns to the others, they share the port of the client, and the address or the port they go to.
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
		// What the packet filter made of the flows, a flow it could not keep track of is counted as state-insert.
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

// exchangeUDP sends a datagram from a socket to each of the destinations and waits for the answers. A datagram may be lost, it is sent again like a client would. The destinations of the tests echo, so the answer tells where its datagram was sent, and it has to come from that address.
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
			// The answer to an earlier attempt is as good as the one to the last, and the one to an earlier round is late.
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

// packetNetwork is the ListenConfig of the tests. Its sockets are on no network at all: a destination answers what it is sent with the same datagram, so it does not have to exist, and a test makes any address send to a socket.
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

// TestE2EUDPListenConfig checks Options.ListenConfig: whatever a socket of the machine sends leaves through one socket of the ListenConfig, to every destination, and the next socket of the machine gets another one. What such a socket receives reaches the client from the address that sent it, unless the client never sent there.
func TestE2EUDPListenConfig(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	const (
		otherPort    = "1.2.3.4:9054"
		otherAddress = "1.2.3.5:9053"
		stranger     = "1.2.3.5:9054"
	)
	// The Dialer is there for the connections, no datagram goes through it.
	fwd := startForwarder(t)
	network := &packetNetwork{}
	stop := runTProxy(t, testOptions{
		Dialer:       fwd,
		ListenConfig: network,
		Verbose:      true,
		// The address next to the test destination is redirected as well.
		Rules: parseRules(passOutside(testDestination+"/31")+",@local", "tcp", "udp"),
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

	// A destination sends on its own, and so does an address the client never sent to. The second one has nothing to carry it back and is dropped, the datagrams are relayed in the order the socket received them.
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

// requireUDPSupport skips the test where the UDP traffic cannot be redirected. Only Linux may say so: the kernel has to tell where a redirected datagram was meant to go, and the module that does is not part of every kernel. The proxy is asked, by a call that is done before it starts.
func requireUDPSupport(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		return
	}
	c, err := (testOptions{UDP: true}).open(context.Background())
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skipf("skipping, %v", err)
	}
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	requireSystemRestored(t)
}

// roundTripUDP sends a datagram to an address that only answers when the redirection is active and returns the answer. A datagram may be lost, it is retried like a client would.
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

// TestE2EDNSDirect runs the DNS handler without a Dialer, a redirected UDP query is answered as a mirror of the DNS server, a fake on the loopback interface, which the handler asks over TCP through the bypass dialer of the direct mode.
func TestE2EDNSDirect(t *testing.T) {
	requirePrivileges(t)

	dnsAddr := startDNSUpstream(t)
	runTProxy(t, testOptions{DNS: dnsAddr})

	expectDNSAnswer(t, "direct.example.")
}

// TestE2EDNSOverDialer runs the DNS handler with a Dialer, a redirected UDP query is asked over TCP through it. The Dialer of the tests connects the queries to the fake DNS server, and has to be asked for the server of the options.
func TestE2EDNSOverDialer(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	// The address is never really dialed, the fake DNS server of the forwarder answers.
	const dnsUpstream = "127.0.0.1:15353"
	runTProxy(t, testOptions{Dialer: fwd, DNS: dnsUpstream})

	expectDNSAnswer(t, "over-dialer.example.")
	expectDestination(t, fwd.destinations, dnsUpstream)
}

// TestE2EDNSToUpstreamServer checks that a query a client sends to the DNS server of the handler itself is answered like the query to any other server, a machine is often configured with the very server its proxy asks. Only the queries of the handler leave untouched.
func TestE2EDNSToUpstreamServer(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd, DNS: testDestinationDNS})

	expectDNSAnswer(t, "upstream.example.")
	expectDestination(t, fwd.destinations, testDestinationDNS)

	// The server is not left out of the TCP redirection either, a query over TCP is answered by the handler as well.
	conn := dialDestination(t, testDestinationDNS)
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := writeDNSMessage(conn, dnsQuery(t, "upstream-tcp.example.")); err != nil {
		t.Fatalf("failed to send the DNS query over TCP: %v", err)
	}
	answer, err := readDNSMessage(conn)
	if err != nil {
		t.Fatalf("failed to read the DNS answer over TCP: %v", err)
	}
	if addr, err := dnsAnswerOf(answer); err != nil || addr != testDNSAnswer {
		t.Fatalf("the DNS answer over TCP is %s, %v, want %s", addr, err, testDNSAnswer)
	}
}

// TestE2EDNSWithUDPToBypassedServer checks that the DNS queries are captured with the rest of the UDP traffic as well, whatever server they are sent to: the server of the machine, of its network or of a VPN, such as the 100.100.100.100 of Tailscale, is in the bypassed networks. The answer has to come from the handler, which refuses a query to a bypassed server, or answers it as the mirror where the backend cannot tell the server; a network may well answer the query itself.
func TestE2EDNSWithUDPToBypassedServer(t *testing.T) {
	requirePrivileges(t)

	dnsAddr := startDNSUpstream(t)
	runTProxy(t, testOptions{UDP: true, DNS: dnsAddr})

	bypassed := netip.AddrPortFrom(netip.MustParseAddr(testDestination).Next(), 53).String()
	query := dnsQuery(t, "bypassed.example.")
	answer := queryDNSAt(t, bypassed, query)
	if len(answer) < 4 || answer[0] != query[0] || answer[1] != query[1] || answer[2]&0x80 == 0 {
		t.Fatalf("the answer of the query to %s is no answer to it: %x", bypassed, answer)
	}
	if refused := answer[3]&0x0f == byte(dnsmessage.RCodeRefused); !refused {
		if addr, err := dnsAnswerOf(answer); err != nil || addr != testDNSAnswer {
			t.Fatalf("the query to %s was not answered by the handler: %s, %v", bypassed, addr, err)
		}
	}
	// The rest of the UDP traffic goes on through the capture of its own.
	expectDNSAnswer(t, "captured.example.")
}

// TestE2EBypassSockets checks that the sockets of the bypass package are left alone by the redirection, a connection, a connected packet socket and an unconnected one. Nothing answers what they send to the test destination, what matters is that it never reaches the proxy. The packet sockets use the DNS port, the one UDP port every platform redirects.
func TestE2EBypassSockets(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	const dnsUpstream = "127.0.0.1:15353"
	runTProxy(t, testOptions{Dialer: fwd, DNS: dnsUpstream})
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
	expectDNSAnswer(t, "redirected-query.example.")
	expectDestination(t, fwd.destinations, dnsUpstream)
	redirected := dialDestination(t, testDestinationAddr)
	roundTrip(t, redirected, []byte("hello-redirected"))
	expectDestination(t, fwd.destinations, testDestinationAddr)
}

// TestE2EBypass checks that the traffic to a bypassed address, the loopback interface in this case, and the IPv6 traffic of the machine are left alone while everything else is redirected.
func TestE2EBypass(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd})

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

	// The redirection was active the whole time, a redirected connection still arrives at the proxy.
	redirected := dialDestination(t, testDestinationAddr)
	roundTrip(t, redirected, []byte("hello-redirected"))
	expectDestination(t, fwd.destinations, testDestinationAddr)
}

// TestE2EManyBypassNetworks runs with a list of bypassed networks that cannot be merged into a few, hundreds of single addresses with a gap between each of them. The backend matches none of them, they are too narrow, see kernel of the engine: the capture lets their traffic through itself, and the backend stays small.
func TestE2EManyBypassNetworks(t *testing.T) {
	requirePrivileges(t)

	// Everything outside of 1.2.0.0/22 is bypassed, and every odd address inside of it. The even ones are redirected, the test destination is one of them, nothing of the machine talks to the others.
	var odd []netip.Prefix
	for i := 1; i < 1024; i += 2 {
		odd = append(odd, netip.PrefixFrom(netip.AddrFrom4([4]byte{1, 2, byte(i / 256), byte(i % 256)}), 32))
	}

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd, Rules: parseRules(passOutside("1.2.0.0/22", odd...)+",@local", "tcp")})

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("hello-tproxy"))
	expectDestination(t, fwd.destinations, testDestinationAddr)

	// The neighbor of the test destination is one of the bypassed addresses, nothing listens there and the proxy must not answer in its place.
	// A single address is too narrow for the backend, which leaves it to the capture: the capture accepts the connection and relays it to its target directly, where nothing answers, refused or never reached depending on the network, so no byte comes back.
	if bypassed, err := net.DialTimeout("tcp", "1.2.3.5:8080", 2*time.Second); err == nil {
		bypassed.SetDeadline(time.Now().Add(2 * time.Second))
		bypassed.Write([]byte("hello"))
		if n, err := bypassed.Read(make([]byte, 1)); n != 0 {
			t.Errorf("the connection to a bypassed address was answered: %d bytes, %v", n, err)
		}
		bypassed.Close()
	}
	expectNoDestination(t, fwd.destinations, 0)
}

// TestE2ECaptureDestination captures the connections to the test destination alone: its connection is captured, as the rule asks, and its neighbor's is left alone, no rule matches it.
func TestE2ECaptureDestination(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd, Rules: parseRules("tcp->" + testDestination)})

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("hello-included"))
	expectDestination(t, fwd.destinations, testDestinationAddr)

	if bypassed, err := net.DialTimeout("tcp", "1.2.3.5:8080", 2*time.Second); err == nil {
		bypassed.Close()
		t.Error("the connection to a bypassed address was answered")
	}
	expectNoDestination(t, fwd.destinations, 0)
}

// TestE2EReject refuses the connections to a port of the test destination and captures the others: the rule that rejects tells the traffic by nothing the client sends, the system refuses its connections, which never reach the capture.
func TestE2EReject(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd, Rules: parseRules(
		passOutside(testDestination+"/32")+",@local",
		"reject:tcp->"+testDestinationHalfClose,
		"tcp",
	)})
	requireRedirectionInstalled(t)

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("hello-reject"))
	expectDestination(t, fwd.destinations, testDestinationAddr)

	// Windows sends the SYN again twice after a reset before it gives up, the connection is refused about a second later there.
	rejected, err := net.DialTimeout("tcp", testDestinationHalfClose, 10*time.Second)
	if err == nil {
		rejected.Close()
		t.Fatal("the rejected connection was established")
	}
	if !isRefused(err) {
		t.Fatalf("the rejected connection was not refused: %v", err)
	}
	expectNoDestination(t, fwd.destinations, 300*time.Millisecond)
}

// TestE2EDomains decides the connections to the test destination by the protocol and the domain their client sends first: the backend captures them all, and the capture rejects those of a domain the rules reject, hands those the rules capture to the handler, and lets the others through itself, to a destination nothing answers.
func TestE2EDomains(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd, Rules: parseRules(
		passOutside(testDestination+"/32")+",@local",
		"reject:http->blocked.example,*.blocked.example",
		"captured=tcp->*.captured.example",
		"pass:http",
		"tcp",
	)})
	requireRedirectionInstalled(t)

	request := func(host string) []byte { return []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n") }
	for _, payload := range [][]byte{request("www.captured.example"), []byte("hello-other-protocol")} {
		conn := dialDestination(t, testDestinationAddr)
		roundTrip(t, conn, payload)
		expectDestination(t, fwd.destinations, testDestinationAddr)
	}

	for _, test := range []struct {
		host     string
		rejected bool
	}{
		{"blocked.example", true},
		{"WWW.Blocked.Example", true},
		// Let through to the test destination, which nothing answers.
		{"other.example", false},
	} {
		conn := dialDestination(t, testDestinationAddr)
		if _, err := conn.Write(request(test.host)); err != nil {
			t.Fatalf("failed to send the request of %s: %v", test.host, err)
		}
		conn.SetReadDeadline(time.Now().Add(time.Second))
		n, err := conn.Read(make([]byte, 1))
		switch {
		case err == nil:
			t.Fatalf("the request of %s was answered with %d bytes", test.host, n)
		case test.rejected && errors.Is(err, os.ErrDeadlineExceeded):
			t.Fatalf("the request of %s was left open, want it reset", test.host)
		}
		expectNoDestination(t, fwd.destinations, 300*time.Millisecond)
	}
}

// TestE2ESources captures the connections to the test destination by their sources: the rules let those from a source port through, and capture those from the address of the machine the connections come from alone.
func TestE2ESources(t *testing.T) {
	requirePrivileges(t)

	src := sourceTo(t, testDestination)
	port := freePort(t)
	fwd := startForwarder(t)
	stop := runTProxy(t, testOptions{Dialer: fwd, Rules: parseRules(
		"pass:tcp<-"+strconv.Itoa(port),
		"tcp->"+testDestination+"<-"+src.String(),
	)})
	requireRedirectionInstalled(t)

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("hello-source"))
	expectDestination(t, fwd.destinations, testDestinationAddr)

	// Nothing answers the destination itself, the connection from the port the rules let through fails or never opens.
	dialer := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{Port: port}}
	if conn, err := dialer.Dial("tcp", testDestinationAddr); err == nil {
		conn.Close()
		t.Error("the connection from a source port the rules let through was answered")
	}
	expectNoDestination(t, fwd.destinations, 300*time.Millisecond)
	stop()

	// The connections from another source are left alone.
	other := netip.AddrFrom4([4]byte{192, 0, 2, 99})
	if src == other {
		other = other.Next()
	}
	runTProxy(t, testOptions{Dialer: fwd, Rules: parseRules("tcp->" + testDestination + "<-" + other.String())})
	requireRedirectionInstalled(t)
	if conn, err := net.DialTimeout("tcp", testDestinationAddr, time.Second); err == nil {
		conn.Close()
		t.Error("the connection from a source no rule captures was answered")
	}
	expectNoDestination(t, fwd.destinations, 300*time.Millisecond)
}

// TestE2EUDPSources captures the datagrams to the test destination by their sources, as TestE2ESources does the connections.
func TestE2EUDPSources(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	src := sourceTo(t, testDestination)
	port := freePort(t)
	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd, Rules: parseRules(
		"pass:udp<-"+strconv.Itoa(port),
		"udp->"+testDestination+"<-"+src.String()+":1.."+strconv.Itoa(port-1)+","+src.String()+":"+strconv.Itoa(port+1)+"..65535",
		// The tests wait for the TCP traffic to be redirected.
		"tcp->"+testDestination,
	)})
	requireRedirectionInstalled(t)

	if answer := roundTripUDP(t, testDestinationUDP, []byte("hello-udp-source")); !bytes.Equal(answer, []byte("hello-udp-source")) {
		t.Fatalf("the answer is %q, want the echoed datagram", answer)
	}
	expectDestination(t, fwd.destinations, testDestinationUDP)

	conn, err := net.DialUDP("udp", &net.UDPAddr{Port: port}, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(testDestinationUDP)))
	if err != nil {
		t.Fatalf("failed to dial %s from port %d: %v", testDestinationUDP, port, err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello-passed-source")); err != nil {
		t.Fatalf("failed to send the datagram: %v", err)
	}
	expectNoDestination(t, fwd.destinations, 2*time.Second)
}

// sourceTo returns the address of the machine its traffic to host comes from, the one the system picks for its route.
func sourceTo(t *testing.T, host string) netip.Addr {
	t.Helper()
	// Connecting a UDP socket sends nothing, it only picks the route.
	conn, err := net.Dial("udp", net.JoinHostPort(host, "9"))
	if err != nil {
		t.Skipf("no route to %s: %v", host, err)
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

// freePort returns a TCP port no socket of the machine is bound to right now.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// TestE2EUpdate checks that the rules of a Capture that is served change in place: the UDP traffic is captured once a rule captures it, the destination a set does not hold any more is let through, and a connection that was captured before goes on.
func TestE2EUpdate(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	fwd := startForwarder(t)
	watcher := &logWatcher{t: t, marker: redirectedMarker, ready: make(chan struct{})}
	target := rule.Sets{"target": {netip.MustParsePrefix(testDestination + "/32")}}
	opts := testOptions{Dialer: fwd, Rules: parseRules("tcp->@target"), Sets: target, Logger: log.New(watcher, "[e2e] ", log.LstdFlags)}
	c, err := opts.open(context.Background())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	// Whatever happens, the rules do not outlive the test.
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- opts.serve(ctx, c) }()
	defer func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("Serve returned %v, want context.Canceled", err)
		}
		requireSystemRestored(t)
	}()
	defer watcher.mute()
	select {
	case <-watcher.ready:
	case err := <-done:
		t.Fatalf("Serve returned before it served: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("Serve did not start in time")
	}

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("before"))
	expectDestination(t, fwd.destinations, testDestinationAddr)

	if err := c.Update(context.Background(), opts.config(parseRules("tcp->@target", "udp->@target"), target)); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if answer := roundTripUDP(t, testDestinationUDP, []byte("hello-udp")); string(answer) != "hello-udp" {
		t.Fatalf("the answer is %q, want the echoed datagram", answer)
	}
	expectDestination(t, fwd.destinations, testDestinationUDP)
	roundTrip(t, conn, []byte("with-udp"))

	// The set does not hold the destination any more, the connection that was captured goes on.
	elsewhere := rule.Sets{"target": {netip.MustParsePrefix("1.2.3.5/32")}}
	if err := c.Update(context.Background(), opts.config(parseRules("tcp->@target", "udp->@target"), elsewhere)); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if direct, err := net.DialTimeout("tcp", testDestinationAddr, 2*time.Second); err == nil {
		direct.Close()
		t.Error("the connection to a destination no rule captures any more was answered")
	}
	expectNoDestination(t, fwd.destinations, 0)
	roundTrip(t, conn, []byte("after"))

	if err := c.Update(context.Background(), opts.config(parseRules("pass->"+testDestination), nil)); err == nil {
		t.Error("Update succeeded with rules that capture nothing")
	}
	if err := c.Update(context.Background(), opts.config(parseRules("tcp->@target"), nil)); err == nil {
		t.Error("Update succeeded with a rule of a set it has not")
	}
	select {
	case err := <-done:
		t.Fatalf("Serve returned %v after the Updates", err)
	default:
	}
}

// TestE2EServeClosed checks that Serve takes the rules down and returns an error that wraps net.ErrClosed when its Capture is closed under it.
func TestE2EServeClosed(t *testing.T) {
	requirePrivileges(t)

	watcher := &logWatcher{t: t, marker: redirectedMarker, ready: make(chan struct{})}
	opts := testOptions{
		Logger: log.New(watcher, "[e2e] ", log.LstdFlags),
	}
	c, err := opts.open(context.Background())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	// Whatever happens, the rules do not outlive the test.
	defer c.Close()
	requireRedirectionInstalled(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- opts.serve(ctx, c) }()
	defer watcher.mute()
	select {
	case <-watcher.ready:
	case err := <-done:
		t.Fatalf("Serve returned before it served: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("Serve did not start in time")
	}

	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve returned %v, want an error that wraps net.ErrClosed", err)
		}
		t.Logf("Serve: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("Serve kept running without its Capture")
	}
	requireSystemRestored(t)
}

// TestE2EOpenTwice checks that a second Capture cannot open while one is, and that the first one keeps the machine's traffic.
func TestE2EOpenTwice(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd})
	if c, err := (testOptions{}).open(context.Background()); err == nil {
		c.Close()
		t.Fatal("a second Capture opened while the first one is open")
	} else {
		t.Logf("Open: %v", err)
	}
	roundTrip(t, dialDestination(t, testDestinationAddr), []byte("hello-first"))
	expectDestination(t, fwd.destinations, testDestinationAddr)
}

// TestE2EClean simulates a run that did not shut down cleanly, the rules are installed and never removed, and checks that Clean removes them.
func TestE2EClean(t *testing.T) {
	requirePrivileges(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer ln.Close()

	// The rules of both families are left behind, those of the IPv6 traffic where the backend can install them.
	for _, family := range []redirect.Family{redirect.IPv4, redirect.IPv6} {
		r, err := redirect.New(testBackend, family, mark.Mark{}, false)
		if family == redirect.IPv6 && errors.Is(err, errors.ErrUnsupported) {
			continue
		}
		if err != nil {
			t.Fatalf("redirect.New(%s): %v", family, err)
		}
		var routes []netip.Prefix
		if family == redirect.IPv4 {
			routes = outside(netip.MustParsePrefix(testDestination + "/32"))
		}
		rules := redirect.Rules{
			{Network: redirect.TCP, Destinations: routes, Local: true},
			{Network: redirect.TCP, To: portOf(t, ln.Addr())},
		}
		if err := r.Redirect(rules); err != nil {
			t.Fatalf("Redirect(%s): %v", family, err)
		}
		// Clean cannot give back the reference on pf another process took, the leftover redirector returns its own at the end of the test.
		t.Cleanup(func() { _ = r.Close() })
	}

	requireRedirectionInstalled(t)

	if err := tproxy.Clean(testBackend); err != nil {
		t.Fatalf("Clean: %v", err)
	}
	requireSystemRestored(t)

	// Clean without leftovers is fine too, it is idempotent.
	if err := tproxy.Clean(testBackend); err != nil {
		t.Fatalf("Clean without leftovers: %v", err)
	}
}

// TestE2ERunErrors checks that Open fails on invalid options and leaves the system alone when it does.
func TestE2ERunErrors(t *testing.T) {
	requirePrivileges(t)

	for _, test := range []struct {
		name string
		opts testOptions
	}{
		{"invalid listen address", testOptions{Listen: "127.0.0.1:-1"}},
		{"unreachable listen address", testOptions{Listen: unreachableListen(), UDP: true}},
		{"unknown backend", testOptions{Backend: "no-such-backend"}},
		{"invalid rule destination", testOptions{Rules: []rule.Rule{{Network: rule.TCP, Destinations: []netip.Prefix{{}}}}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			test.opts.Logger = testLogger(t)
			err := test.opts.run(ctx)
			if err == nil {
				t.Fatal("Run should fail")
			}
			t.Logf("Run: %v", err)
			requireSystemRestored(t)
		})
	}
}

// unreachableListen returns a listen address the redirected traffic does not reach.
func unreachableListen() string {
	if runtime.GOOS == "windows" {
		return "127.0.0.1:0"
	}
	return "0.0.0.0:0"
}

// requirePrivileges skips the test when the rules of the system cannot be changed, either because the privileges are missing or because the platform support is not installed.
func requirePrivileges(t *testing.T) {
	t.Helper()
	if err := redirect.CheckPrivileges(); err != nil {
		t.Skipf("skipping, %v", err)
	}
}

// runTProxy opens a Capture, serves it and returns once the redirection is installed. Unless the test brings rules of its own, every address but the test destination is let through, the traffic of the machine keeps flowing while the test runs. Stopping shuts the proxy down and fails the test when Run errors or leaves rules behind, it runs at the end of the test at the latest.
func runTProxy(t *testing.T, opts testOptions) (stop func()) {
	t.Helper()
	return startTProxy(t, opts, runOptions)
}

// startTProxy is runTProxy for any way of running the proxy, run is runOptions or one of its own.
func startTProxy(t *testing.T, opts testOptions, run func(context.Context, testOptions) error) (stop func()) {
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

// redirectedMarker is in the line a call logs once the traffic it serves is redirected to it.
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

// launchCall starts a call of the proxy without waiting for it. The call is stopped at the end of the test at the latest.
func launchCall(t *testing.T, opts testOptions, run func(context.Context, testOptions) error) *call {
	t.Helper()

	watcher := &logWatcher{t: t, marker: redirectedMarker, ready: make(chan struct{})}
	opts.Logger = log.New(watcher, "[e2e] ", log.LstdFlags)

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

// stop shuts the call down and fails the test when it returns an error, it reports whether the call returned at all.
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

// logWatcher forwards the log of the proxy to the test and closes ready when the line that reports the redirection shows up.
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

// mute drops everything that is logged after the test is done with the proxy, a goroutine that is still draining must not log to a finished test.
func (w *logWatcher) mute() { w.muted.Store(true) }

func testLogger(t *testing.T) *log.Logger {
	return log.New(&logWatcher{t: t}, "[e2e] ", log.LstdFlags)
}

// outside returns the networks that cover every address of the family of p but those of p.
func outside(p netip.Prefix) []netip.Prefix {
	all := netip.MustParsePrefix("::/0")
	if p.Addr().Is4() {
		all = netip.MustParsePrefix("0.0.0.0/0")
	}
	return netset.PrefixesOf(all).Difference(netset.PrefixesOf(p)).Prefixes()
}

// forwarder is the Dialer of the tests. It records the destination of every flow and connects the flow to a server on the loopback interface instead, an echo for most of them, so the destination does not have to exist.
type forwarder struct {
	destinations chan string
	// dns is the fake DNS server the connections to port 53, and to the port 15353 the tests give the DNS handler, are connected to.
	dns        string
	echo       string
	halfClose  string
	packetEcho string
}

// startForwarder starts the servers the flows are connected to. They are on the loopback interface, which is in the reserved ranges, so an ordinary socket reaches them while everything else is redirected.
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
			// This server answers once the client is done sending, the proxy has to pass the end of the request on to get an answer at all.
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
		dns:          startDNSUpstream(t),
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
	case network == "tcp" && (strings.HasSuffix(address, ":53") || strings.HasSuffix(address, ":15353")):
		target = f.dns
	case network == "udp":
		target = f.packetEcho
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, target)
}

// queryDNS sends a UDP query to the redirected DNS destination and returns the answer. A datagram may be lost, the query is retried like a resolver would.
func queryDNS(t *testing.T, query []byte) []byte {
	t.Helper()
	return queryDNSAt(t, testDestinationDNS, query)
}

// queryDNSAt is queryDNS with the query sent to server.
func queryDNSAt(t *testing.T, server string, query []byte) []byte {
	t.Helper()
	conn, err := net.Dial("udp", server)
	if err != nil {
		t.Fatalf("failed to dial %s: %v", server, err)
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

// dialDestination connects to an address that only answers when the redirection is active, nothing listens on it for real.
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

// echo writes the payload and expects to read it back. The write runs concurrently, a payload may be larger than the buffers of the path.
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

// expectNoDestination fails the test when the dialer is asked for a destination before the time is up, zero only looks at what it was asked for already.
func expectNoDestination(t *testing.T, destinations <-chan string, wait time.Duration) {
	t.Helper()
	var timeout <-chan time.Time
	if wait > 0 {
		timeout = time.After(wait)
	} else {
		// Nothing to wait for, a channel that is closed is ready at once, and the destination is looked at first.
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

// requireRedirectionInstalled fails the test when the packet filter of the system shows no trace of tproxy. On Windows nothing is written to the configuration of the system, there is nothing to look at.
func requireRedirectionInstalled(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return
	}
	if len(installedRules(t)) == 0 {
		t.Fatal("no redirection rules are installed")
	}
}

// requireSystemRestored fails the test when the packet filter of the system still shows a trace of tproxy.
func requireSystemRestored(t *testing.T) {
	t.Helper()
	if leftovers := installedRules(t); len(leftovers) != 0 {
		t.Errorf("the system was not restored, leftover rules:\n%s", strings.Join(leftovers, "\n"))
	}
}

// installedRules returns the traces of tproxy in the packet filter of the system.
func installedRules(t *testing.T) []string {
	t.Helper()
	var rules []string
	switch runtime.GOOS {
	case "darwin":
		// The anchors of each family hold the nat, rdr and route-to rules of tproxy and the rule that keeps track of the inbound flows, and the main ruleset holds the hooks of the anchors.
		for _, anchor := range []string{"tproxy", "tproxy6"} {
			for _, args := range [][]string{
				{"-a", anchor, "-s", "rules"},
				{"-a", anchor, "-s", "nat"},
				{"-a", anchor + "-inbound", "-s", "rules"},
			} {
				rules = append(rules, matchingLines(t, exec.Command("pfctl", args...), "route-to", "rdr", "nat on", "if-bound", "pass in")...)
			}
		}
		for _, args := range [][]string{
			{"-s", "rules"},
			{"-s", "nat"},
		} {
			rules = append(rules, matchingLines(t, exec.Command("pfctl", args...), `"tproxy"`, `"tproxy-inbound"`, `"tproxy6"`, `"tproxy6-inbound"`)...)
		}
	case "linux":
		// SNET is the chain of the versions before.
		rules = matchingLines(t, exec.Command("iptables", "-t", "nat", "-S"), "TPROXY_OUTPUT", "SNET")
		if _, err := exec.LookPath("ip6tables"); err == nil {
			rules = append(rules, matchingLines(t, exec.Command("ip6tables", "-t", "nat", "-S"), "TPROXY_OUTPUT", "SNET")...)
		}
		// The nftables backend keeps its rules in a table of each family.
		if _, err := exec.LookPath("nft"); err == nil {
			for _, family := range []string{"ip", "ip6"} {
				rules = append(rules, matchingLines(t, exec.Command("nft", "list", "table", family, "tproxy_nat"), "redirect", "return")...)
			}
		}
	}
	return rules
}

// matchingLines returns the lines of the output of the command that contain one of the markers. The command may fail, pfctl does when an anchor does not exist, that counts as no rules.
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
