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
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/wzshiming/netflow/prefixes"
	"github.com/wzshiming/netflow/relay"
	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/bypass"
)

// portList is a list of ports that defaults to defaults until a flag sets it, each value a comma-separated list as that of a relay.PrefixList.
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
	// relay is the handler the flows are served with.
	relay relay.Config
	// clean removes the rules of an earlier run and exits.
	clean bool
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
	bypassed := relay.NewPrefixList(cfg.Bypass)
	included := relay.NewPrefixList(cfg.Include)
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
	s.relay.RegisterFlags(flag.CommandLine)
	dnsFlag := flag.Lookup("dns")
	dnsFlag.Usage = strings.Replace(dnsFlag.Usage, " (default", "; given, the DNS queries are captured even without -udp (default", 1)
	// The flag set exits on an argument that is no flag of it, and on -h.
	flag.CommandLine.Parse(args)
	if flag.NArg() != 0 {
		fmt.Fprintf(stderr, "tproxy: unexpected argument %q\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}
	cfg.Bypass = bypassed.Get()
	cfg.Include = included.Get()
	cfg.UDPBypassPorts = udpBypassPorts.get()
	cfg.DNS = len(s.relay.DNS) != 0
	s.relay.ReadyAddrs = readyAddrs(*cfg)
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
	for _, url := range s.relay.ReadyURLs() {
		log.Printf("ready page at %s", url)
	}

	// The conns are those of package bypass, which stay out of the redirection.
	dial, listen := s.relay.Track(ctx, bypass.NewDialer().DialContext, bypass.NewListenConfig().ListenPacket)
	err = tproxy.Serve(ctx, c, s.relay.Handler(dial, listen), s.serve)
	if ctx.Err() != nil {
		return nil
	}
	return err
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
