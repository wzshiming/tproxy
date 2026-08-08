package tproxy

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wzshiming/tproxy/internal/dialer"
	"github.com/wzshiming/tproxy/internal/dns"
	"github.com/wzshiming/tproxy/internal/proxy"
	"github.com/wzshiming/tproxy/internal/redirect"
	"github.com/wzshiming/tproxy/internal/relay"
)

const (
	// testResolverAddr is the DNS server the queries of the test are sent to,
	// nothing listens on it so a query only gets an answer when it is
	// redirected to the relay.
	testResolverAddr = "1.2.3.4:53"

	// testUpstreamDNS is the server the relay forwards the queries to, it is
	// reached through the upstream proxy so nothing has to answer on it.
	testUpstreamDNS     = "8.8.8.8"
	testUpstreamDNSAddr = "8.8.8.8:53"

	testDNSName   = "example.com."
	testDNSAnswer = "93.184.216.34"
)

// TestEndToEnd walks through the whole flow: the rules of the system send the
// traffic of the machine to the transparent proxy, the proxy reads back where
// the client wanted to go and tunnels the connection through an upstream
// proxy, the DNS relay answers the queries the same way, the bypassed traffic
// is left alone, and the machine is put back the way it was.
func TestEndToEnd(t *testing.T) {
	requirePrivileges(t)

	logger := log.New(os.Stderr, "[e2e] ", log.LstdFlags)
	ctx := t.Context()

	// The servers the upstream proxy connects to on behalf of the client, they
	// stand in for the destination and for the public DNS server.
	echoServer := startEchoServer(t, "127.0.0.1:0")
	nameServer := startNameServer(t, testDNSAnswer)
	upstream := startConnectProxy(t, map[string]string{
		testDestinationAddr: echoServer.Addr().String(),
		testUpstreamDNSAddr: nameServer.Addr().String(),
	})

	forward, err := proxy.NewDialer("http://"+upstream.addr(), &dialer.Dialer{})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}

	ln, err := net.Listen("tcp", redirect.ListenAddr)
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer ln.Close()
	go (&relay.Server{
		Dialer:              forward,
		OriginalDestination: redirect.OriginalDestination,
		Logger:              logger,
		Verbose:             true,
	}).Serve(ctx, ln)

	pc, err := net.ListenPacket("udp", redirect.ListenAddr)
	if err != nil {
		t.Fatalf("failed to listen for DNS: %v", err)
	}
	defer pc.Close()
	dnsRelay := &dns.Server{
		Upstream: testUpstreamDNSAddr,
		Dialer:   forward,
		OverTCP:  true,
		Logger:   logger,
	}
	go dnsRelay.Serve(ctx, pc)

	r, err := redirect.New(bypassAllExcept(t, testDestination))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer r.Close()

	if err := r.Redirect(testPortOf(t, ln.Addr()), testPortOf(t, pc.LocalAddr()), testUpstreamDNS); err != nil {
		t.Fatalf("Redirect: %v", err)
	}

	// The connection is redirected to the proxy, which asks the upstream proxy
	// for the address the client wanted to reach.
	conn, err := net.DialTimeout("tcp", testDestinationAddr, 10*time.Second)
	if err != nil {
		t.Fatalf("failed to dial %s: %v", testDestinationAddr, err)
	}
	defer conn.Close()
	if got := echo(t, conn, "hello-tproxy"); got != "hello-tproxy" {
		t.Fatalf("the echo returned %q", got)
	}

	// The query is redirected to the relay, which forwards it over TCP through
	// the same upstream proxy.
	if got := resolve(t, testResolverAddr, testDNSName); got != testDNSAnswer {
		t.Fatalf("%s resolved to %q, want %q", testDNSName, got, testDNSAnswer)
	}

	// The traffic to a bypassed address never reaches the proxy.
	direct, err := net.DialTimeout("tcp", echoServer.Addr().String(), 10*time.Second)
	if err != nil {
		t.Fatalf("failed to dial %s: %v", echoServer.Addr(), err)
	}
	defer direct.Close()
	if got := echo(t, direct, "hello-loopback"); got != "hello-loopback" {
		t.Fatalf("the echo returned %q", got)
	}

	want := []string{testDestinationAddr, testUpstreamDNSAddr}
	targets := upstream.targets()
	slices.Sort(targets)
	if !slices.Equal(targets, want) {
		t.Fatalf("the upstream proxy was asked for %q, want %q", targets, want)
	}

	// Closing puts the traffic back on its normal path, the destination is not
	// reached through the proxy anymore. Whether it is reachable at all is up
	// to the network the test runs on, so only the proxy is looked at.
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if conn, err := net.DialTimeout("tcp", testDestinationAddr, 5*time.Second); err == nil {
		// A redirected connection answers, and by the time the round trip is
		// over the upstream proxy has recorded the destination.
		conn.SetDeadline(time.Now().Add(time.Second))
		io.WriteString(conn, "hello-closed")
		io.ReadFull(conn, make([]byte, len("hello-closed")))
		conn.Close()
	}
	targets = upstream.targets()
	slices.Sort(targets)
	if !slices.Equal(targets, want) {
		t.Fatalf("the traffic is still redirected after the rules were removed, the upstream proxy was asked for %q", targets)
	}
}

// startNameServer starts a DNS server that speaks TCP, RFC 1035, and answers
// every query with the same address.
func startNameServer(t *testing.T, answer string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start the name server: %v", err)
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

				header := make([]byte, 2)
				if _, err := io.ReadFull(conn, header); err != nil {
					return
				}
				query := make([]byte, binary.BigEndian.Uint16(header))
				if _, err := io.ReadFull(conn, query); err != nil {
					return
				}
				response, err := answerQuery(query, answer)
				if err != nil {
					return
				}
				reply := make([]byte, 2+len(response))
				binary.BigEndian.PutUint16(reply, uint16(len(response)))
				copy(reply[2:], response)
				conn.Write(reply)
			}()
		}
	}()
	return ln
}

// answerQuery answers a query with a single A record.
func answerQuery(query []byte, address string) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, err
	}
	question, err := parser.Question()
	if err != nil {
		return nil, err
	}

	ip := net.ParseIP(address).To4()
	if ip == nil {
		return nil, fmt.Errorf("%q is not an IPv4 address", address)
	}
	resource := dnsmessage.AResource{}
	copy(resource.A[:], ip)

	header.Response = true
	builder := dnsmessage.NewBuilder(nil, header)
	if err := builder.StartQuestions(); err != nil {
		return nil, err
	}
	if err := builder.Question(question); err != nil {
		return nil, err
	}
	if err := builder.StartAnswers(); err != nil {
		return nil, err
	}
	answer := dnsmessage.ResourceHeader{
		Name:  question.Name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
		TTL:   60,
	}
	if err := builder.AResource(answer, resource); err != nil {
		return nil, err
	}
	return builder.Finish()
}

// resolve asks the given server for the address of a name over UDP and returns
// the answer it got.
func resolve(t *testing.T, server string, name string) string {
	t.Helper()
	message := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName(name),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	query, err := message.Pack()
	if err != nil {
		t.Fatalf("failed to pack the query: %v", err)
	}

	conn, err := net.Dial("udp", server)
	if err != nil {
		t.Fatalf("failed to dial %s: %v", server, err)
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(query); err != nil {
		t.Fatalf("failed to send the query: %v", err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("failed to read the answer: %v", err)
	}

	var response dnsmessage.Message
	if err := response.Unpack(buf[:n]); err != nil {
		t.Fatalf("failed to unpack the answer: %v", err)
	}
	if response.Header.ID != message.Header.ID {
		t.Fatalf("the answer has the id %#x, want %#x", response.Header.ID, message.Header.ID)
	}
	if len(response.Answers) != 1 {
		t.Fatalf("the answer has %d records, want 1", len(response.Answers))
	}
	record, ok := response.Answers[0].Body.(*dnsmessage.AResource)
	if !ok {
		t.Fatalf("the answer holds a %T, want an A record", response.Answers[0].Body)
	}
	return net.IP(record.A[:]).String()
}

// connectProxy is the upstream HTTP proxy of the test, it records the address
// of every CONNECT request and sends the connection to a local server instead.
type connectProxy struct {
	ln     net.Listener
	routes map[string]string

	mut  sync.Mutex
	seen []string
}

func startConnectProxy(t *testing.T, routes map[string]string) *connectProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start the upstream proxy: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	p := &connectProxy{ln: ln, routes: routes}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handle(conn)
		}
	}()
	return p
}

func (p *connectProxy) addr() string {
	return p.ln.Addr().String()
}

// targets returns the addresses the proxy was asked to connect to.
func (p *connectProxy) targets() []string {
	p.mut.Lock()
	defer p.mut.Unlock()
	return slices.Clone(p.seen)
}

func (p *connectProxy) handle(conn net.Conn) {
	defer conn.Close()

	reader := bufio.NewReader(conn)
	request, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	if request.Method != http.MethodConnect {
		io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
		return
	}

	p.mut.Lock()
	p.seen = append(p.seen, request.Host)
	p.mut.Unlock()

	target, ok := p.routes[request.Host]
	if !ok {
		io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	upstream, err := net.Dial("tcp", target)
	if err != nil {
		io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer upstream.Close()

	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	go func() {
		defer upstream.Close()
		io.Copy(upstream, reader)
	}()
	io.Copy(conn, upstream)
}
