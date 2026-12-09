// Command tproxy captures the traffic of the whole machine with the packet
// filter of the system, forwards every flow directly to the destination it was
// meant for and logs it, and puts the system back the way it was when it stops.
//
// Both sides are configured with flags: the left side, what is captured and
// with which redirect backend, and the right side, the handlers the flows are
// dispatched to by network and destination.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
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

// dialTimeout is the longest a connection to a destination may take to be
// established.
const dialTimeout = 30 * time.Second

// settings are what the flags set.
type settings struct {
	// tproxy is the left side.
	tproxy tproxy.Options
	// clean removes the rules of an earlier run and exits.
	clean bool
	// dnsTargets are the DNS servers mirrored, the server each query is
	// addressed to when empty.
	dnsTargets []string
	// The idles of the handlers, their size and their lifetime, each with the
	// handler's default when 0.
	tcpHalfCloseIdle, udpIdle, dnsIdle, dnsStale, dnsFailedFor time.Duration
	dnsCacheSize                                               int
}

func main() {
	var s settings
	opts := &s.tproxy
	flag.StringVar(&opts.Backend, "backend", "", fmt.Sprintf("redirect backend that captures the traffic, one of %s (default %q)", strings.Join(tproxy.Backends(), ", "), tproxy.DefaultBackend))
	flag.StringVar(&opts.Listen, "listen", "", fmt.Sprintf("address the captured traffic is redirected to (default %s)", tproxy.ListenAddr))
	flag.BoolVar(&opts.UDP, "udp", false, "capture the UDP traffic as well")
	flag.Var((*listFlag)(&opts.Bypass), "bypass", "IP or CIDR that is never captured, repeatable or comma separated, added to the reserved ranges")
	flag.Var((*portFlag)(&opts.UDPBypassPorts), "udp-bypass-port", "UDP port that is never captured, repeatable or comma separated, added to 67, 68, 137, 138, 1900 and 5353")
	flag.DurationVar(&opts.AnswerTimeout, "answer-timeout", 0, "how long a TCP connection may wait for its target to be dialled (0 means 30s)")
	flag.IntVar(&opts.MaxUDPSessions, "max-udp-sessions", 0, "most UDP sessions live at once, the idlest ending for one more (0 means 4096, negative no limit)")
	flag.BoolVar(&s.clean, "clean", false, "remove the rules left over by an earlier run and exit")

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
		s.dnsTargets = append(s.dnsTargets, v)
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

	logger := log.New(os.Stderr, "[tproxy] ", log.LstdFlags)
	opts.Logger = logger
	opts.DNS = len(s.dnsTargets) != 0

	if err := run(logger, s); err != nil {
		logger.Fatalln(err)
	}
}

func run(logger *log.Logger, s settings) error {
	if s.clean {
		return tproxy.Clean(s.tproxy)
	}

	// SIGHUP is sent when the terminal goes away. A process that died of it
	// would leave its rules behind, and every connection of the machine would
	// be redirected to a proxy that is gone.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	listen := bypass.NewListenConfig()
	dialer := &flowlog.Dialer{Dialer: &bypass.Dialer{Timeout: dialTimeout}, ListenConfig: listen, Logger: logger}
	h, closeHandler := newHandler(dialer, logger, s)
	defer closeHandler()

	logger.Println("press Ctrl-C to stop and restore the system")
	return tproxy.Serve(ctx, h, s.tproxy)
}

// newHandler relays every flow through dialer, UDP full cone through its
// ListenPacket, and answers the DNS queries to port 53, of UDP and of TCP, as
// a mirror of the server they are addressed to, or of s.dnsTargets if any,
// which it asks over TCP. It logs every flow, whichever handler serves it, and
// through dialer each dial and listen that fails. closeHandler stops the DNS
// server.
func newHandler(dialer *flowlog.Dialer, logger *log.Logger, s settings) (h flow.Handler, closeHandler func()) {
	m := flow.NewMux()
	m.Handle("tcp", "", &tcp.Handler{Dialer: dialer, HalfCloseIdle: s.tcpHalfCloseIdle})
	m.Handle("udp", "", &udp.Handler{Dialer: dialer, ListenConfig: dialer, Idle: s.udpIdle})
	mirror := &dns.Handler{Dialer: dialer, Upstreams: s.dnsTargets, FailedFor: s.dnsFailedFor, Idle: s.dnsIdle, CacheSize: s.dnsCacheSize, Stale: s.dnsStale}
	queries := flow.NewListener()
	m.Handle("udp", ":53", queries)
	m.Handle("tcp", ":53", queries)
	go mirror.Serve(queries)
	return flowlog.Handler(m, logger), func() { queries.Close() }
}

// listFlag is a list of strings, a flag may be repeated or comma separated.
type listFlag []string

func (f *listFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *listFlag) Set(value string) error {
	for item := range strings.SplitSeq(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			*f = append(*f, item)
		}
	}
	return nil
}

// portFlag is a list of ports, a flag may be repeated or comma separated.
type portFlag []int

func (f *portFlag) String() string {
	ports := make([]string, 0, len(*f))
	for _, port := range *f {
		ports = append(ports, strconv.Itoa(port))
	}
	return strings.Join(ports, ",")
}

func (f *portFlag) Set(value string) error {
	for item := range strings.SplitSeq(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		port, err := strconv.Atoi(item)
		if err != nil {
			return fmt.Errorf("invalid port %q", item)
		}
		*f = append(*f, port)
	}
	return nil
}
