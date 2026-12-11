// Command tproxy captures the system's traffic with its packet filter, forwards every flow directly and logs it, and puts the system back the way it was when it stops. Flags configure both sides: what is captured, with which redirect backend, and the handlers the flows are dispatched to by network and destination.
// Without administrator privileges, which changing the rules of the system needs, it asks for them with the prompt of the system and runs itself with them, see runElevated.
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

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/defaultroute"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/netflow/handler/dns"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/handler/udp"
	"github.com/wzshiming/netflow/prefixes"
	"github.com/wzshiming/netflow/tracker"
	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/bypass"
)

// prefixList is a list of prefixes that defaults to defaults until a flag sets it.
// Each value is a comma-separated list of CIDR prefixes, of IP addresses, each for itself alone, or "default" for defaults; an empty value adds nothing, so that a list given only empty values is empty.
type prefixList struct {
	defaults []netip.Prefix
	list     []netip.Prefix
	set      bool
}

func (p *prefixList) String() string {
	if p == nil {
		return ""
	}
	list := p.get()
	s := make([]string, len(list))
	for i, v := range list {
		s[i] = v.String()
	}
	return strings.Join(s, ",")
}

func (p *prefixList) Set(v string) error {
	var add []netip.Prefix
	for _, item := range strings.Split(v, ",") {
		switch item = strings.TrimSpace(item); item {
		case "":
		case "default":
			add = append(add, p.defaults...)
		default:
			prefix, err := netip.ParsePrefix(item)
			if err != nil {
				addr, addrErr := netip.ParseAddr(item)
				if addrErr != nil {
					return err
				}
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			add = append(add, prefix)
		}
	}
	p.list = append(p.list, add...)
	p.set = true
	return nil
}

// get returns the list the flags gave, else defaults.
func (p *prefixList) get() []netip.Prefix {
	if !p.set {
		return slices.Clone(p.defaults)
	}
	return p.list
}

// portList is a list of ports that defaults to defaults until a flag sets it, each value a comma-separated list as that of a prefixList.
type portList struct {
	defaults []int
	list     []int
	set      bool
}

func (p *portList) String() string {
	if p == nil {
		return ""
	}
	list := p.get()
	s := make([]string, len(list))
	for i, v := range list {
		s[i] = strconv.Itoa(v)
	}
	return strings.Join(s, ",")
}

func (p *portList) Set(v string) error {
	var add []int
	for _, item := range strings.Split(v, ",") {
		switch item = strings.TrimSpace(item); item {
		case "":
		case "default":
			add = append(add, p.defaults...)
		default:
			n, err := strconv.ParseUint(item, 10, 16)
			if err != nil || n == 0 {
				return fmt.Errorf("port %q is not a number from 1 to 65535", item)
			}
			add = append(add, int(n))
		}
	}
	p.list = append(p.list, add...)
	p.set = true
	return nil
}

// get returns the list the flags gave, else defaults.
func (p *portList) get() []int {
	if !p.set {
		return slices.Clone(p.defaults)
	}
	return p.list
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
	// resetOnChange closes the relayed connections of a family when its default interface changes.
	resetOnChange bool
}

// stderr is where main reports why it failed, the connection to its parent in a child with administrator privileges.
var stderr io.Writer = os.Stderr

func main() {
	args := os.Args[1:]
	// parent is the connection of a child with administrator privileges to the process that launched it, see runElevated.
	var parent net.Conn
	if len(args) > 0 && args[0] == elevatedCommand {
		conn, rest, err := dialParent(args[1:])
		if err != nil {
			fmt.Fprintln(os.Stderr, "tproxy:", err)
			os.Exit(2)
		}
		parent, args, stderr = conn, rest, conn
		log.SetOutput(conn)
		flag.CommandLine.SetOutput(conn)
	}
	s := parseFlags(args)

	// SIGHUP is sent when the terminal goes away; a process that died of it would leave its rules behind, redirecting every connection of the machine to a proxy that is gone.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	var err error
	switch {
	case parent != nil:
		// The parent tells its child to stop by closing its side, as it also does by dying.
		go func() {
			io.Copy(io.Discard, parent)
			stop()
		}()
		err = run(ctx, s)
	case isElevated():
		err = run(ctx, s)
	default:
		err = runElevated(ctx, args, os.Stderr)
	}
	if err != nil {
		code := 1
		if exit, ok := errors.AsType[exitError](err); ok {
			// The child said why already.
			code = int(exit)
		} else {
			fmt.Fprintln(stderr, err)
		}
		stop()
		if parent != nil {
			parent.Close()
		}
		os.Exit(code)
	}
}

// parseFlags returns what args, the arguments of the command, set, and exits when they are not its flags.
func parseFlags(args []string) settings {
	s := settings{tproxy: tproxy.DefaultConfig()}
	cfg := &s.tproxy
	bypassed := &prefixList{defaults: cfg.Bypass}
	included := &prefixList{defaults: cfg.Include}
	udpBypassPorts := &portList{defaults: cfg.UDPBypassPorts}
	flag.StringVar(&cfg.Backend, "backend", "", fmt.Sprintf("redirect backend that captures the traffic, one of %s (default %q)", strings.Join(tproxy.Backends(), ", "), tproxy.DefaultBackend))
	flag.StringVar(&cfg.Listen, "listen", "", fmt.Sprintf("address the captured traffic is redirected to (default %s)", tproxy.ListenAddr))
	flag.BoolVar(&cfg.UDP, "udp", false, "capture the UDP traffic as well")
	flag.Var(bypassed, "bypass", "destination CIDRs or IPs never captured, comma-separated and repeatable; any given replace the defaults, which \"default\" names, and an empty value given alone leaves none")
	flag.Var(included, "include", "destination CIDRs or IPs within -bypass captured all the same, comma-separated and repeatable")
	flag.Var(udpBypassPorts, "udp-bypass-port", "UDP ports never captured, comma-separated and repeatable; any given replace the defaults, which \"default\" names, and an empty value given alone leaves none")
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
	flag.BoolVar(&s.resetOnChange, "reset-on-change", true, "close the TCP connections and UDP sessions of a family when its default interface changes, so that clients reconnect through the new one at once rather than hang until they time out")
	// The flag set exits on an argument that is no flag of it, and on -h.
	flag.CommandLine.Parse(args)
	if s.readyPort > 65535 {
		fmt.Fprintf(stderr, "tproxy: -ready-port %d is not a number from 0 to 65535\n", s.readyPort)
		os.Exit(2)
	}
	if flag.NArg() != 0 {
		fmt.Fprintf(stderr, "tproxy: unexpected argument %q\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}
	cfg.Bypass = bypassed.get()
	cfg.Include = included.get()
	cfg.UDPBypassPorts = udpBypassPorts.get()
	cfg.DNS = len(s.dnsTargets) != 0
	s.serve.Logger = log.Default()
	return s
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
		for _, addr := range readyAddrs(s.tproxy) {
			log.Printf("ready page at http://%s/", readyHost(addr, uint16(s.readyPort)))
		}
	}

	// The conns are those of package bypass, which stay out of the redirection; the tracker keeps them, to close them with their network, and each that fails to open is logged.
	var relayed tracker.Tracker
	dial := relayed.DialContext(flowlog.DialContext(bypass.NewDialer().DialContext, nil))
	listen := relayed.ListenPacket(flowlog.ListenPacket(bypass.NewListenConfig().ListenPacket, nil))
	watchDefaultInterface(ctx, &relayed, s.resetOnChange)
	err = tproxy.Serve(ctx, c, newHandler(dial, listen, s), s.serve)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// watchDefaultInterface logs each change of a network's default interface for as long as ctx lasts, and if reset, closes the conns of relayed of that network,
// which the old interface no longer carries.
func watchDefaultInterface(ctx context.Context, relayed *tracker.Tracker, reset bool) {
	changes, err := defaultroute.Watch(ctx)
	if err != nil {
		log.Printf("warning: not watching default interface changes: %v", err)
		return
	}
	go func() {
		for c := range changes {
			if !reset {
				log.Printf("%s", c)
				continue
			}
			n, _ := relayed.CloseNetwork(c.Network)
			log.Printf("%s: closed %d connections and sessions", c, n)
		}
	}()
}

// newHandler relays every flow through dial, UDP full cone through listen, and answers the DNS queries to port 53, of UDP and of TCP, as a mirror of the server they are addressed to, or of s.dnsTargets if any, which it asks over TCP.
// It logs every flow, whichever handler serves it; dial and listen log what they fail to open.
func newHandler(dial netflow.DialFunc, listen netflow.ListenPacketFunc, s settings) netflow.Handler {
	m := netflow.NewServeMux()
	m.Handle("tcp", "", &tcp.Handler{DialContext: dial, HalfCloseTimeout: s.tcpHalfCloseIdle})
	m.Handle("udp", "", &udp.Handler{DialContext: dial, ListenPacket: listen, IdleTimeout: s.udpIdle})
	mirror := &dns.Handler{DialContext: dial, Upstreams: s.dnsTargets, FailTimeout: s.dnsFailedFor, IdleTimeout: s.dnsIdle, CacheSize: s.dnsCacheSize, MaxStale: s.dnsStale}
	m.Handle("udp", ":53", mirror)
	m.Handle("tcp", ":53", mirror)
	// The server below serves its listener for as long as the process runs.
	if addrs := readyAddrs(s.tproxy); len(addrs) > 0 && s.readyPort != 0 {
		ready := netflow.NewListener()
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

// readyAddrs returns the addresses of defaultReadyAddrs that cfg captures, those its Bypass less its Include leaves out: a connection to another never reaches the handler.
func readyAddrs(cfg tproxy.Config) []netip.Addr {
	bypass := prefixes.Difference(cfg.Bypass, cfg.Include)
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
