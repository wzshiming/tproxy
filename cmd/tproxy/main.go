// Command tproxy captures the system's traffic with its packet filter, forwards every flow directly and logs it, and puts the system back the way it was when it stops. Flags configure both sides: what is captured, with which redirect backend, and the handlers the flows are dispatched to by network and destination.
// It serves a page saying ready over HTTP at port 80, or that of -ready-port, of the addresses of readyAddrs that are captured, by default http://192.0.0.8/ and http://[2001:2::8]/, which answers once the traffic is captured and the flows are served.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	nethttp "net/http"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/bypass"
	"github.com/wzshiming/tproxy/flow"
	"github.com/wzshiming/tproxy/flow/flowlog"
	"github.com/wzshiming/tproxy/handler/dns"
	"github.com/wzshiming/tproxy/handler/tcp"
	"github.com/wzshiming/tproxy/handler/udp"
)

// prefixes is a repeatable flag: the first value given replaces the default list, the next ones are added to it.
type prefixes struct {
	list *[]netip.Prefix
	set  bool
}

func (p *prefixes) String() string {
	if p.list == nil {
		return ""
	}
	s := make([]string, len(*p.list))
	for i, v := range *p.list {
		s[i] = v.String()
	}
	return strings.Join(s, ",")
}

// Set takes a CIDR, or an IP address for itself alone.
func (p *prefixes) Set(v string) error {
	prefix, err := netip.ParsePrefix(v)
	if err != nil {
		addr, addrErr := netip.ParseAddr(v)
		if addrErr != nil {
			return err
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	if !p.set {
		*p.list, p.set = nil, true
	}
	*p.list = append(*p.list, prefix)
	return nil
}

// ports is a repeatable flag: the first value given replaces the default list, the next ones are added to it.
type ports struct {
	list *[]int
	set  bool
}

func (p *ports) String() string {
	if p.list == nil {
		return ""
	}
	s := make([]string, len(*p.list))
	for i, v := range *p.list {
		s[i] = strconv.Itoa(v)
	}
	return strings.Join(s, ",")
}

func (p *ports) Set(v string) error {
	n, err := strconv.ParseUint(v, 10, 16)
	if err != nil || n == 0 {
		return fmt.Errorf("port %q is not a number from 1 to 65535", v)
	}
	if !p.set {
		*p.list, p.set = nil, true
	}
	*p.list = append(*p.list, int(n))
	return nil
}

// settings are what the flags set.
type settings struct {
	tproxy tproxy.Config
	serve  tproxy.Options
	// clean removes the rules of an earlier run and exits.
	clean bool
	// dnsTargets are the DNS servers mirrored, the server each query is addressed to when empty.
	dnsTargets []string
	// The idles of the handlers, their size and their lifetime, each with the handler's default when 0.
	tcpHalfCloseIdle, udpIdle, dnsIdle, dnsStale, dnsFailedFor time.Duration
	dnsCacheSize                                               int
	// readyPort is the port of the ready page, which 0 leaves unserved.
	readyPort uint
}

func main() {
	s := settings{tproxy: tproxy.DefaultConfig()}
	cfg := &s.tproxy
	flag.StringVar(&cfg.Backend, "backend", "", fmt.Sprintf("redirect backend that captures the traffic, one of %s (default %q)", strings.Join(tproxy.Backends(), ", "), tproxy.DefaultBackend))
	flag.StringVar(&cfg.Listen, "listen", "", fmt.Sprintf("address the captured traffic is redirected to (default %s)", tproxy.ListenAddr))
	flag.BoolVar(&cfg.UDP, "udp", false, "capture the UDP traffic as well")
	flag.Var(&prefixes{list: &cfg.Bypass}, "bypass", "destination CIDR or IP never captured, repeatable; given, it replaces the default list")
	flag.Var(&ports{list: &cfg.UDPBypassPorts}, "udp-bypass-port", "UDP port never captured, repeatable; given, it replaces the default list")
	flag.DurationVar(&s.serve.AnswerTimeout, "answer-timeout", 0, "how long a TCP connection may wait for its target to be dialled (0 means 30s)")
	flag.IntVar(&s.serve.MaxUDPSessions, "max-udp-sessions", 0, "most UDP sessions live at once, the idlest ending for one more (0 means 4096, negative no limit)")
	flag.BoolVar(&s.clean, "clean", false, "remove the rules left over by an earlier run and exit")
	dnsTargets := &s.dnsTargets
	flag.Func("dns", "host:port of a DNS server mirrored, over TCP, for every DNS query to port 53, repeatable: a later one is asked when the earlier ones fail; given, the DNS queries are captured even without -udp (default the server the query is addressed to)", func(v string) error {
		host, port, err := net.SplitHostPort(v)
		if err != nil {
			return err
		}
		if host == "" {
			return errors.New("missing host")
		}
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return fmt.Errorf("port %q is not a number from 1 to 65535", port)
		}
		*dnsTargets = append(*dnsTargets, v)
		return nil
	})
	flag.DurationVar(&s.dnsIdle, "dns-idle", 0, "how long a DNS flow may idle, and a DNS query wait for its answer (0 means 10s)")
	flag.IntVar(&s.dnsCacheSize, "dns-cache-size", 0, "most DNS replies kept to answer later queries (0 means 4096, negative disables the cache)")
	flag.DurationVar(&s.dnsStale, "dns-stale", 0, "how long past its lifetime a kept DNS reply still answers while the server gives no new one (0 means 24h, negative not at all)")
	flag.DurationVar(&s.dnsFailedFor, "dns-failed-for", 0, "how long a -dns server that failed to answer is asked after the others (0 means 30s, negative not at all)")
	flag.DurationVar(&s.tcpHalfCloseIdle, "tcp-half-close-idle", 0, "how long a half-closed TCP connection may idle (0 means 60s)")
	flag.DurationVar(&s.udpIdle, "udp-idle", 0, "how long a UDP session may idle (0 means 60s)")
	flag.UintVar(&s.readyPort, "ready-port", 80, "port of the ready page, 0 to serve none")
	flag.Parse()
	if s.readyPort > 65535 {
		fmt.Fprintf(os.Stderr, "tproxy: -ready-port %d is not a number from 0 to 65535\n", s.readyPort)
		os.Exit(2)
	}
	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "tproxy: unexpected argument %q\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}
	cfg.DNS = len(s.dnsTargets) != 0
	s.serve.Logger = log.Default()

	// SIGHUP is sent when the terminal goes away; a process that died of it would leave its rules behind, redirecting every connection of the machine to a proxy that is gone.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	if err := run(ctx, s); err != nil {
		fmt.Fprintln(os.Stderr, err)
		stop()
		os.Exit(1)
	}
}

func run(ctx context.Context, s settings) error {
	if s.clean {
		if err := tproxy.Clean(s.tproxy); err != nil {
			return err
		}
		log.Printf("the rules have been removed")
		return nil
	}
	c, err := tproxy.Open(ctx, s.tproxy)
	if err != nil {
		return err
	}
	log.Printf("the traffic is captured, press Ctrl-C to stop and restore the system")
	if s.readyPort != 0 {
		for _, addr := range readyAddrs(s.tproxy.Bypass) {
			log.Printf("ready page at http://%s/", readyHost(addr, uint16(s.readyPort)))
		}
	}

	listen := bypass.NewListenConfig()
	dialer := &flowlog.Dialer{Dialer: bypass.NewDialer(), ListenConfig: listen}
	err = tproxy.Serve(ctx, c, newHandler(dialer, s), s.serve)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// newHandler relays every flow through dialer, UDP full cone through its ListenPacket, and answers the DNS queries to port 53, of UDP and of TCP, as a mirror of the server they are addressed to, or of s.dnsTargets if any, which it asks over TCP.
// It logs every flow, whichever handler serves it, and through dialer each dial and listen that fails.
func newHandler(dialer *flowlog.Dialer, s settings) flow.Handler {
	m := flow.NewMux()
	m.Handle("tcp", "", &tcp.Handler{Dialer: dialer, HalfCloseIdle: s.tcpHalfCloseIdle})
	m.Handle("udp", "", &udp.Handler{Dialer: dialer, ListenConfig: dialer, Idle: s.udpIdle})
	// The servers below serve their listeners for as long as the process runs.
	mirror := &dns.Handler{Dialer: dialer, Upstreams: s.dnsTargets, FailedFor: s.dnsFailedFor, Idle: s.dnsIdle, CacheSize: s.dnsCacheSize, Stale: s.dnsStale}
	queries := flow.NewListener()
	m.Handle("udp", ":53", queries)
	m.Handle("tcp", ":53", queries)
	go mirror.Serve(queries)
	if addrs := readyAddrs(s.tproxy.Bypass); len(addrs) > 0 && s.readyPort != 0 {
		ready := flow.NewListener()
		for _, addr := range addrs {
			m.Handle("tcp", netip.AddrPortFrom(addr, uint16(s.readyPort)).String(), ready)
		}
		go (&nethttp.Server{Handler: nethttp.HandlerFunc(serveReady), ReadHeaderTimeout: 10 * time.Second}).Serve(ready)
	}
	return flowlog.Handler(m, nil)
}

// defaultReadyAddrs are the addresses of the ready page: the IPv4 dummy address of RFC 7600 and an address of the IPv6 benchmarking range of RFC 5180.
// No host answers them, and neither is in the default -bypass list, so a connection to one leaves through the default route and is captured.
var defaultReadyAddrs = []netip.Addr{netip.MustParseAddr("192.0.0.8"), netip.MustParseAddr("2001:2::8")}

// readyAddrs returns the addresses of defaultReadyAddrs that bypass leaves captured: a connection to another never reaches the handler.
func readyAddrs(bypass []netip.Prefix) []netip.Addr {
	var addrs []netip.Addr
	for _, addr := range defaultReadyAddrs {
		if !slices.ContainsFunc(bypass, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			addrs = append(addrs, addr)
		}
	}
	return addrs
}

// readyHost returns the host of the URL of the ready page at addr and port, without the port when it is 80.
func readyHost(addr netip.Addr, port uint16) string {
	if port != 80 {
		return netip.AddrPortFrom(addr, port).String()
	}
	if addr.Is6() {
		return "[" + addr.String() + "]"
	}
	return addr.String()
}

// serveReady answers a request for / with the page that says the traffic is captured and its flows served, which a client reaches only through the capture.
func serveReady(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.URL.Path != "/" {
		nethttp.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	io.WriteString(w, "ready\n")
}
