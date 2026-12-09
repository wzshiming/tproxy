package tproxy_test

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/bypass"
	"github.com/wzshiming/tproxy/flow"
	"github.com/wzshiming/tproxy/flow/flowlog"
	"github.com/wzshiming/tproxy/handler/dns"
	"github.com/wzshiming/tproxy/handler/tcp"
	"github.com/wzshiming/tproxy/handler/udp"
)

// testOptions are the options of a test: the left side, what tproxy captures,
// and the right side, where the flows go, which assemble turns into a
// flow.Handler the way the command does.
type testOptions struct {
	Backend        string
	Listen         string
	UDP            bool
	Bypass         []string
	UDPBypassPorts []int
	Logger         *log.Logger

	// Dialer dials every flow, nil dials directly through package bypass.
	Dialer flow.Dialer
	// ListenConfig, when set, carries the datagrams of every UDP session
	// through one socket. Without it and without Dialer they go through a
	// socket of package bypass.
	ListenConfig flow.ListenConfig
	// DNS, when set, captures the DNS queries of the machine and answers them
	// as a mirror of this server, asked over TCP through Dialer.
	DNS string
	// Verbose logs every flow.
	Verbose bool
}

// assemble returns the handler of the options and the options of tproxy;
// stop ends what the handler serves in the background.
func (o testOptions) assemble() (h flow.Handler, opts tproxy.Options, stop func()) {
	dialer := o.Dialer
	listen := o.ListenConfig
	if dialer == nil {
		dialer = &bypass.Dialer{Timeout: 30 * time.Second}
		if listen == nil {
			listen = bypass.NewListenConfig()
		}
	}
	m := flow.NewMux()
	m.Handle("tcp", "", &tcp.Handler{Dialer: dialer})
	m.Handle("udp", "", &udp.Handler{Dialer: dialer, ListenConfig: listen})
	stop = func() {}
	if o.DNS != "" {
		queries := flow.NewListener()
		m.Handle("udp", ":53", queries)
		m.Handle("tcp", ":53", queries)
		mirror := &dns.Handler{Dialer: dialer, Upstreams: []string{o.DNS}}
		go mirror.Serve(queries)
		stop = func() { queries.Close() }
	}
	h = m
	if o.Verbose {
		h = flowlog.Handler(m, o.Logger)
	}
	return h, tproxy.Options{
		Backend:        o.Backend,
		Listen:         o.Listen,
		UDP:            o.UDP,
		DNS:            o.DNS != "",
		Bypass:         o.Bypass,
		UDPBypassPorts: o.UDPBypassPorts,
		Logger:         o.Logger,
	}, stop
}

// run is tproxy.Serve with the options.
func (o testOptions) run(ctx context.Context) error {
	h, opts, stop := o.assemble()
	defer stop()
	return tproxy.Serve(ctx, h, opts)
}

// runOptions runs the options with tproxy.Serve.
func runOptions(ctx context.Context, o testOptions) error { return o.run(ctx) }

// serveListener is tproxy.ServeListener with the options.
func (o testOptions) serveListener(ctx context.Context, ln net.Listener) error {
	h, opts, stop := o.assemble()
	defer stop()
	return tproxy.ServeListener(ctx, ln, h, opts)
}

// servePacket is tproxy.ServePacket with the options.
func (o testOptions) servePacket(ctx context.Context, pc net.PacketConn) error {
	h, opts, stop := o.assemble()
	defer stop()
	return tproxy.ServePacket(ctx, pc, h, opts)
}

// testDNSAnswer is the address the fake DNS server answers every A query with.
var testDNSAnswer = netip.MustParseAddr("192.0.2.53")

// startDNSUpstream starts the fake DNS server on the loopback interface, over
// TCP the way the DNS handler asks it, and returns its address.
func startDNSUpstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start the DNS upstream: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveDNS(conn)
		}
	}()
	return ln.Addr().String()
}

// serveDNS answers the DNS queries of a TCP connection with testDNSAnswer.
func serveDNS(conn net.Conn) {
	defer conn.Close()
	for {
		query, err := readDNSMessage(conn)
		if err != nil {
			return
		}
		answer, err := answerDNS(query)
		if err != nil {
			return
		}
		if err := writeDNSMessage(conn, answer); err != nil {
			return
		}
	}
}

// answerDNS answers a query for an A record with testDNSAnswer.
func answerDNS(query []byte) ([]byte, error) {
	var p dnsmessage.Parser
	header, err := p.Start(query)
	if err != nil {
		return nil, err
	}
	question, err := p.Question()
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, RecursionDesired: header.RecursionDesired, RecursionAvailable: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(question); err != nil {
		return nil, err
	}
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}
	if question.Type == dnsmessage.TypeA {
		rh := dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}
		if err := b.AResource(rh, dnsmessage.AResource{A: testDNSAnswer.As4()}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

func readDNSMessage(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func writeDNSMessage(w io.Writer, msg []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...))
	return err
}

// dnsQuery returns a query for the A record of name.
func dnsQuery(t *testing.T, name string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: uint16(time.Now().UnixNano()), RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	query, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return query
}

// dnsAnswerOf returns the address of the A record of an answer.
func dnsAnswerOf(answer []byte) (netip.Addr, error) {
	var p dnsmessage.Parser
	header, err := p.Start(answer)
	if err != nil {
		return netip.Addr{}, err
	}
	if header.RCode != dnsmessage.RCodeSuccess {
		return netip.Addr{}, errors.New("the DNS answer is " + header.RCode.String())
	}
	if err := p.SkipAllQuestions(); err != nil {
		return netip.Addr{}, err
	}
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			return netip.Addr{}, err
		}
		if h.Type != dnsmessage.TypeA {
			if err := p.SkipAnswer(); err != nil {
				return netip.Addr{}, err
			}
			continue
		}
		a, err := p.AResource()
		if err != nil {
			return netip.Addr{}, err
		}
		return netip.AddrFrom4(a.A), nil
	}
}

// expectDNSAnswer sends a UDP query for name to the redirected DNS
// destination and checks that the fake DNS server answered it.
func expectDNSAnswer(t *testing.T, name string) {
	t.Helper()
	answer := queryDNS(t, dnsQuery(t, name))
	addr, err := dnsAnswerOf(answer)
	if err != nil {
		t.Fatalf("the DNS answer for %s: %v", name, err)
	}
	if addr != testDNSAnswer {
		t.Fatalf("the DNS answer for %s is %s, want %s", name, addr, testDNSAnswer)
	}
}
