// Command tproxy captures the system's traffic with its packet filter, forwards every flow directly and logs it, and puts the system back the way it was when it stops. Flags configure both sides: what is captured, with which redirect backend, and the handlers the flows are dispatched to by network and destination.
// Without administrator privileges, which changing the rules of the system needs, it asks for them with the prompt of the system and runs itself with them, see elevated.Run.
// It serves a page saying ready over HTTP at port 80, or that of -ready-port, of the addresses of readyAddrs that are captured, by default http://192.0.0.8/ and http://[2001:2::8]/, which answers once the traffic is captured and the flows are served.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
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
	"github.com/wzshiming/tproxy/elevated"
)

// newPortList returns a list of ports.
func newPortList(defaults []int) *list[int] {
	return &list[int]{defaults: slices.Clone(defaults), parse: parsePort}
}

// parsePort parses a port of -udp-bypass-port.
func parsePort(s string) (int, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("port %q is not a number from 1 to 65535", s)
	}
	return int(n), nil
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
	// SIGHUP is sent when the terminal goes away; a process that died of it would leave its rules behind, redirecting every connection of the machine to a proxy that is gone.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	if len(os.Args) > 1 && os.Args[1] == elevated.Command {
		// A child with administrator privileges, see elevated.Run: it says to its parent what it would say on its standard error.
		code := elevated.Helper(ctx, os.Args[2:], func(ctx context.Context, args []string, out io.Writer) error {
			stderr = out
			log.SetOutput(out)
			flag.CommandLine.SetOutput(out)
			return run(ctx, parseFlags(args))
		})
		stop()
		os.Exit(code)
	}

	args := os.Args[1:]
	// The flags are checked here, before any prompt; the child parses them again.
	s := parseFlags(args)
	err := elevated.Run(ctx, args, os.Stderr, func(ctx context.Context, _ []string, _ io.Writer) error {
		return run(ctx, s)
	})
	if err != nil {
		code := 1
		if exit, ok := errors.AsType[*elevated.ExitError](err); ok {
			// The child said why already.
			code = exit.Code
		} else if errors.Is(err, elevated.ErrDenied) {
			fmt.Fprintln(stderr, "tproxy: the privilege prompt was refused; accept it or run as root/administrator")
		} else {
			fmt.Fprintln(stderr, err)
		}
		stop()
		os.Exit(code)
	}
}

// parseFlags returns what args, the arguments of the command, set, and exits when they are not its flags.
func parseFlags(args []string) settings {
	s := settings{tproxy: tproxy.DefaultConfig()}
	cfg := &s.tproxy
	bypassed := newPrefixList(cfg.Bypass)
	included := newPrefixList(cfg.Include)
	udpBypassPorts := newPortList(cfg.UDPBypassPorts)
	flag.StringVar(&cfg.Backend, "backend", "", fmt.Sprintf("redirect backend that captures the traffic, one of %s (default %q)", strings.Join(tproxy.Backends(), ", "), tproxy.DefaultBackend))
	flag.StringVar(&cfg.Listen, "listen", "", fmt.Sprintf("address the captured traffic is redirected to (default %s)", tproxy.ListenAddr))
	flag.BoolVar(&cfg.UDP, "udp", false, "capture the UDP traffic as well")
	flag.Var(bypassed, "bypass", "destination CIDRs or IPs never captured, comma-separated and repeatable; any given replace the defaults, which \"default\" names, and an empty value given alone leaves none")
	flag.Var(included, "include", "destination CIDRs or IPs within -bypass captured all the same, comma-separated and repeatable")
	flag.Var(udpBypassPorts, "udp-bypass-port", "UDP ports never captured, comma-separated and repeatable; any given replace the defaults, which \"default\" names, and an empty value given alone leaves none")
	flag.DurationVar(&s.serve.AnswerTimeout, "answer-timeout", 0, "how long a TCP connection may wait for its target to be dialled (0 means 30s)")
	flag.IntVar(&s.serve.MaxUDPSessions, "max-udp-sessions", 0, "most UDP sessions live at once, the idlest ending for one more (0 means 4096, negative no limit)")
	flag.BoolVar(&s.clean, "clean", false, "remove the rules left over by an earlier run and exit")
	relayFlags(flag.CommandLine, &s.relay)
	dnsFlag := flag.Lookup("dns")
	dnsFlag.Usage = strings.Replace(dnsFlag.Usage, " (default", "; given, the DNS queries are captured whatever server they are sent to, even one of -bypass and without -udp (default", 1)
	for _, name := range []string{"dns-filter-ipv4", "dns-filter-ipv6"} {
		f := flag.Lookup(name)
		f.Usage += "; given, the DNS queries are captured whatever server they are sent to, even one of -bypass and without -udp"
	}
	// The flag set exits on an argument that is no flag of it, and on -h.
	flag.CommandLine.Parse(args)
	if flag.NArg() != 0 {
		fmt.Fprintf(stderr, "tproxy: unexpected argument %q\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}
	cfg.Bypass = bypassed.get()
	cfg.Include = included.get()
	cfg.UDPBypassPorts = udpBypassPorts.get()
	cfg.DNS = len(s.relay.DNS) != 0 || s.relay.DNSFilterA || s.relay.DNSFilterAAAA
	s.relay.ReadyAddrs = readyAddrs(*cfg)
	s.serve.Logger = log.Default()
	return s
}

func run(ctx context.Context, s settings) error {
	if s.clean {
		if err := tproxy.Clean(s.tproxy); err != nil {
			return err
		}
		log.Printf("nothing of an earlier run is left")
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
