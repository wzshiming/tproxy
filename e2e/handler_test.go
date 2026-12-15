package e2e

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/netflow/handler/dns"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/handler/udp"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/bypass"
)

// testOptions are the options of a test: the left side, what tproxy captures, and the right side, where the flows go, which assemble turns into a netflow.Handler the way the command does.
type testOptions struct {
	// Backend is the redirect backend, empty is testBackend.
	Backend string
	Listen  string
	// Rules are the rules of the capture. They come after the rule that captures the DNS queries with DNS, and the one that lets every IPv6 address but testDestination6 through: the IPv6 traffic of the machine has to keep flowing while a test runs. Without them, every address but testDestination and those of the machine are let through, and the TCP traffic to it is captured, with UDP its UDP traffic as well.
	Rules []rule.Rule
	// Sets are the sets the Rules name.
	Sets   rule.Sets
	UDP    bool
	Logger *log.Logger
	// Gateway captures the traffic the machine routes for other machines as well, see tproxy.Config.Gateway.
	Gateway bool

	// Dialer dials every flow, nil dials directly through package bypass.
	Dialer netflow.Dialer
	// ListenConfig, when set, carries the datagrams of every UDP session through one socket. Without it and without Dialer they go through a socket of package bypass.
	ListenConfig netflow.PacketListener
	// DNS, when set, captures the DNS queries of the machine and answers them as a mirror of this server, asked over TCP through Dialer.
	DNS string
	// Verbose logs every flow.
	Verbose bool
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

// assemble returns the handler of the options and the Config and Options of tproxy.
func (o testOptions) assemble() (h netflow.Handler, cfg tproxy.Config, opts tproxy.Options) {
	dialer := o.Dialer
	listen := o.ListenConfig
	if dialer == nil {
		dialer = bypass.NewDialer()
		if listen == nil {
			listen = bypass.NewListenConfig()
		}
	}
	m := netflow.NewServeMux()
	m.Handle("tcp", "", &tcp.Handler{DialContext: dialOf(dialer)})
	m.Handle("udp", "", &udp.Handler{DialContext: dialOf(dialer), ListenPacket: listenOf(listen)})
	rules := o.rules()
	cfg = tproxy.Config{
		Backend: cmp.Or(o.Backend, testBackend),
		Listen:  o.Listen,
		Rules:   rules,
		Sets:    o.Sets,
		Gateway: o.Gateway,
	}
	if o.DNS != "" {
		mirror := &dns.Handler{DialContext: dialOf(dialer), Upstreams: []string{o.DNS}, Middleware: []dns.Middleware{refusePassedQueries(rules[1:])}}
		m.Handle("udp", ":53", mirror)
		m.Handle("tcp", ":53", mirror)
	}
	h = m
	if o.Verbose {
		h = flowlog.Handler(m, o.Logger)
	}
	return h, cfg, tproxy.Options{Logger: o.Logger}
}

// rules returns the rules of the capture, see testOptions.Rules.
func (o testOptions) rules() []rule.Rule {
	var rules []rule.Rule
	if o.DNS != "" {
		// The DNS queries are captured whatever server they are sent to.
		rules = parseRules("udp->53")
	}
	rules = append(rules, parseRules(passOutside(testDestination6+"/128"))...)
	if o.Rules != nil {
		return append(rules, o.Rules...)
	}
	rules = append(rules, parseRules(passOutside(testDestination+"/32")+",@local", "tcp")...)
	if o.UDP {
		rules = append(rules, parseRules("udp")...)
	}
	return rules
}

// refusePassedQueries refuses the queries to the servers the rules let through, and leaves the rest to the mirror. The queries are captured whatever server they are sent to, those of the machine itself as well, to the servers it is configured with, while a test only sends its own to the test destination: the ones it did not send never reach the Dialer of the test, nor keep the handler busy. A query whose server the backend could not tell is the mirror's.
func refusePassedQueries(rules []rule.Rule) dns.Middleware {
	return func(next dns.Resolver) dns.Resolver {
		return dns.ResolverFunc(func(ctx context.Context, q *dns.Query) ([]byte, error) {
			server, err := netip.ParseAddrPort(q.Server)
			if err != nil || server.Addr().Unmap().IsUnspecified() {
				return next.Resolve(ctx, q)
			}
			traffic := rule.Traffic{Network: rule.UDP, Dst: server}
			i := slices.IndexFunc(rules, func(r rule.Rule) bool { return r.Matches(traffic) })
			if i < 0 || rules[i].Action != rule.Pass {
				return next.Resolve(ctx, q)
			}
			return q.Reply(dnsmessage.RCodeRefused)
		})
	}
}

// open is tproxy.Open with the options.
func (o testOptions) open(ctx context.Context) (*tproxy.Capture, error) {
	_, cfg, _ := o.assemble()
	return tproxy.Open(ctx, cfg)
}

// config is the Config of the options with rules and sets in place of their own, for Capture.Update.
func (o testOptions) config(rules []rule.Rule, sets rule.Sets) tproxy.Config {
	o.Rules, o.Sets = rules, sets
	_, cfg, _ := o.assemble()
	return cfg
}

// serve is tproxy.Serve of c with the options.
func (o testOptions) serve(ctx context.Context, c *tproxy.Capture) error {
	h, _, opts := o.assemble()
	return tproxy.Serve(ctx, c, h, opts)
}

// run is tproxy.Open and tproxy.Serve with the options, returning nil once ctx ends, as the command does.
func (o testOptions) run(ctx context.Context) error {
	c, err := o.open(ctx)
	if err != nil {
		return err
	}
	err = o.serve(ctx, c)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// runOptions runs the options with tproxy.Open and tproxy.Serve.
func runOptions(ctx context.Context, o testOptions) error { return o.run(ctx) }

// testDNSAnswer is the address the fake DNS server answers every A query with.
var testDNSAnswer = netip.MustParseAddr("192.0.2.53")

// startDNSUpstream starts the fake DNS server on the loopback interface, over TCP the way the DNS handler asks it, and returns its address.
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

// expectDNSAnswer sends a UDP query for name to the redirected DNS destination and checks that the fake DNS server answered it.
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

// parseRules returns the rules written in the form of rule.Parse, it panics on a rule it cannot read.
func parseRules(rules ...string) []rule.Rule {
	parsed := make([]rule.Rule, len(rules))
	for i, s := range rules {
		r, err := rule.Parse(s)
		if err != nil {
			panic(err)
		}
		parsed[i] = r
	}
	return parsed
}

// passOutside returns the rule, in the form of rule.Parse, that lets every address of the family of the network through but the network's own.
func passOutside(network string, more ...netip.Prefix) string {
	dsts := []string{}
	for _, p := range append(outside(netip.MustParsePrefix(network)), more...) {
		dsts = append(dsts, p.String())
	}
	return "pass->" + strings.Join(dsts, ",")
}
