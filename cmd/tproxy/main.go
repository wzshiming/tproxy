// Command tproxy captures the system's traffic with its packet filter, forwards every flow directly and logs it, and puts the system back the way it was when it stops. Flags configure both sides: what is captured, with which redirect backend, and the handlers the flows are dispatched to by network and destination.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime/debug"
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
	// quiet logs no flow, nor a dial or listen that failed for one.
	quiet bool
	// dnsTargets are the DNS servers mirrored, the server each query is addressed to when empty.
	dnsTargets []string
	// The idles of the handlers, their size and their lifetime, each with the handler's default when 0.
	tcpHalfCloseIdle, udpIdle, dnsIdle, dnsStale, dnsFailedFor time.Duration
	dnsCacheSize                                               int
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
	flag.BoolVar(&s.quiet, "quiet", false, "log the start, the stop and the failures of the capture alone, not every flow")
	showVersion := flag.Bool("version", false, "print the version and exit")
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
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "tproxy: unexpected argument %q\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}
	if *showVersion {
		fmt.Println(version())
		return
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

	listen := bypass.NewListenConfig()
	dialer := &flowlog.Dialer{Dialer: bypass.NewDialer(), ListenConfig: listen}
	err = tproxy.Serve(ctx, c, newHandler(dialer, s), s.serve)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// newHandler relays every flow through dialer, UDP full cone through its ListenPacket, and answers the DNS queries to port 53, of UDP and of TCP, as a mirror of the server they are addressed to, or of s.dnsTargets if any, which it asks over TCP. It logs every flow, whichever handler serves it, and through dialer each dial and listen that fails, unless s.quiet.
func newHandler(logged *flowlog.Dialer, s settings) flow.Handler {
	var dialer relay = logged
	if s.quiet {
		dialer = struct {
			flow.Dialer
			flow.ListenConfig
		}{logged.Dialer, logged.ListenConfig}
	}
	m := flow.NewMux()
	m.Handle("tcp", "", &tcp.Handler{Dialer: dialer, HalfCloseIdle: s.tcpHalfCloseIdle})
	m.Handle("udp", "", &udp.Handler{Dialer: dialer, ListenConfig: dialer, Idle: s.udpIdle})
	// The server below serves its listener for as long as the process runs.
	mirror := &dns.Handler{Dialer: dialer, Upstreams: s.dnsTargets, FailedFor: s.dnsFailedFor, Idle: s.dnsIdle, CacheSize: s.dnsCacheSize, Stale: s.dnsStale}
	queries := flow.NewListener()
	m.Handle("udp", ":53", queries)
	m.Handle("tcp", ":53", queries)
	go mirror.Serve(queries)
	if s.quiet {
		return m
	}
	return flowlog.Handler(m, nil)
}

// relay dials and listens for the handlers.
type relay interface {
	flow.Dialer
	flow.ListenConfig
}

// version is the version of the module the command was built from, a pseudo-version for a build of a commit without a tag, and the version of Go that built it.
func version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "tproxy (unknown version)"
	}
	return fmt.Sprintf("tproxy %s %s", info.Main.Version, info.GoVersion)
}
