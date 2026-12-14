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
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/wzshiming/netflow/flags"
	"github.com/wzshiming/netflow/relay"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/bypass"
	"github.com/wzshiming/tproxy/elevated"
)

// newRuleList returns the flag of the rules, which are defaults until a flag sets them.
// Each value is a rule in the form of tproxy.ParseRule, or "default" for the defaults; an empty value adds nothing, so that a list given only empty values is empty.
// A value is one rule: the ports of a rule are separated by commas already.
func newRuleList(defaults []tproxy.Rule) *flags.List[tproxy.Rule] {
	return &flags.List[tproxy.Rule]{Defaults: defaults, Parse: tproxy.ParseRule}
}

// settings are what the flags set.
type settings struct {
	tproxy tproxy.Config
	serve  tproxy.Options
	// relay is the handler the flows are served with.
	relay relay.Config
	// clean removes the rules of an earlier run and exits.
	clean bool
	// explain prints how the rules split between the system and the process and exits, see tproxy.Explain.
	explain bool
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
	if s.explain {
		// Nothing is installed, the privileges are not needed.
		if err := explain(os.Stdout, s.tproxy); err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			os.Exit(1)
		}
		return
	}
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
	rules := newRuleList(cfg.Rules)
	flag.StringVar(&cfg.Backend, "backend", "", fmt.Sprintf("redirect backend that captures the traffic, one of %s (default %q)", strings.Join(tproxy.Backends(), ", "), tproxy.DefaultBackend))
	flag.StringVar(&cfg.Listen, "listen", "", fmt.Sprintf("address the captured traffic is redirected to (default %s)", tproxy.ListenAddr))
	flag.Var(rules, "rule", "a rule of what is captured, repeatable: [NAME=][capture:|pass:|reject:][tcp|udp|PROTOCOL|tcp:unknown|udp:unknown][->DESTINATIONS][<-SOURCES], NAME of a capture rule made of lower-case letters, digits, - and _ starting with a letter, none of the words of the rules, which tells a handler of the library the rule that captured a flow, both networks without one, "+
		"PROTOCOL one of tls, http, http2, ssh, socks4 and socks5 over TCP, or quic over UDP, told by what the client sends first, or unknown for none of them, of both networks or of one, "+
		"DESTINATIONS a comma-separated list of networks, domains, ports, or networks and domains with their port, the traffic to one of the networks or the domains and to one of the ports, every destination and every port without them: "+
		"a network a CIDR or an IP of IPv4 or IPv6, without zone and IPv4 never mapped into IPv6, @NAME of a set of -set, @reserved for the blocks reserved by the IANA or @local for the addresses of the machine itself, "+
		"a domain such as example.com or localhost, in lower case, * in it matching any characters, dots included, such as *.example.com for the domains under example.com, the server name of TLS and QUIC or the Host of HTTP, "+
		"a port a number or a range such as 8000..8999, a network with its port NETWORK:PORT, [NETWORK]:PORT for IPv6, written for every network with every port, "+
		"such as 'udp->53', 'tcp->10.0.0.0/8:8000..8999', 'tcp->10.0.0.0/8:80,10.0.0.0/8:443', 'udp->[::1]:53,127.0.0.1:53' or 'tcp->::/0' for the IPv6 connections alone, "+
		"SOURCES written as DESTINATIONS, of the networks and the source ports the traffic comes from, such as 'tcp<-192.168.1.0/24' or 'pass:udp<-5000..5999'. A rule with destinations or sources is quoted for the shell, which reads > and < as redirections. "+
		"The rules are evaluated in their order, the first rule that matches decides, a pass rule letting the traffic through, a reject rule refusing it, resetting a TCP connection and dropping the UDP datagrams, such as 'reject:udp->443' for QUIC, and what no rule matches is let through. "+
		"A rule of a protocol or of domains, such as 'reject:tls->*.ads.example:443' or 'pass:ssh', has every connection to its ports captured and read for -sniff-timeout before the rules decide, what they let through then relayed directly. "+
		"Any given replace the defaults, which \"default\" names, such as -rule default -rule udp to capture the UDP traffic as well, -rule 'udp->53' -rule default to capture the DNS queries to every server, "+
		"or -rule 'tcp->10.1.0.0/16' -rule default to capture the connections to 10.1.0.0/16 within the reserved blocks the defaults let through")
	flag.Func("set", "a named set of networks the rules name among their destinations or their sources as @NAME, repeatable: NAME=DESTINATIONS, NAME made as the NAME of a rule, DESTINATIONS a comma-separated list of CIDRs and IPs of IPv4 and IPv6, "+
		"such as -set office=10.1.0.0/16,192.0.2.7 -rule 'tcp->@office' -rule default", func(value string) error {
		name, list, ok := strings.Cut(value, "=")
		if !ok {
			return errors.New("want NAME=DESTINATIONS")
		}
		if _, ok := cfg.Sets[name]; ok {
			return fmt.Errorf("the set %q is given twice", name)
		}
		var set []netip.Prefix
		for item := range strings.SplitSeq(list, ",") {
			p, err := rule.ParseNetwork(strings.TrimSpace(item))
			if err != nil {
				return err
			}
			set = append(set, p)
		}
		if err := (tproxy.Sets{name: set}).Check(); err != nil {
			return err
		}
		if cfg.Sets == nil {
			cfg.Sets = tproxy.Sets{}
		}
		cfg.Sets[name] = set
		return nil
	})
	flag.DurationVar(&s.serve.AnswerTimeout, "answer-timeout", 0, "how long a TCP connection may wait for its target to be dialled (0 means 30s)")
	flag.IntVar(&s.serve.MaxUDPSessions, "max-udp-sessions", 0, "most UDP sessions live at once, the idlest ending for one more (0 means 4096, negative no limit)")
	flag.Func("mark", "mark of the traffic of the proxy, which the rules let out instead of capturing it: the SO_MARK of its sockets on Linux, the TOS byte of its IPv4 packets on macOS, from 1 to 255 there (default 0x2e)", func(value string) error {
		n, err := strconv.ParseUint(value, 0, 32)
		if err != nil || n == 0 {
			return errors.New("want a number from 1 to 0xffffffff")
		}
		cfg.Mark.Value = uint32(n)
		return bypass.Mark{Value: cfg.Mark.Value}.Check()
	})
	flag.Func("reserved-ports", "range of local ports the sockets of the proxy are bound to on macOS and Windows, which the rules let out instead of capturing them, FIRST..LAST below 49152; no program may use them (default 40000..44999)", func(value string) error {
		ranges, err := rule.ParsePorts(value)
		if err != nil {
			return err
		}
		if len(ranges) == 1 {
			cfg.Mark.Ports = ranges[0]
			return bypass.Mark{Ports: cfg.Mark.Ports}.Check()
		}
		return errors.New("want a single range")
	})
	flag.BoolVar(&s.clean, "clean", false, "remove the rules left over by an earlier run and exit")
	flag.BoolVar(&s.explain, "explain", false, fmt.Sprintf("print what the backend would install for the rules and which rules the process would still decide, without installing anything or needing privileges, and exit; -backend may then be any of %s", strings.Join(tproxy.AllBackends(), ", ")))
	flags.Relay(flag.CommandLine, &s.relay)
	flag.Lookup("sniff-timeout").Usage = "how long -sniff, and a rule of a protocol or of domains, wait for the client to send what tells the domain and the protocol (0 means 300ms)"
	// The flag set exits on an argument that is no flag of it, and on -h.
	flag.CommandLine.Parse(args)
	if flag.NArg() != 0 {
		fmt.Fprintf(stderr, "tproxy: unexpected argument %q\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}
	cfg.Rules = rules.Values()
	if err := checkSets(*cfg); err != nil {
		fmt.Fprintf(stderr, "tproxy: %v\n", err)
		os.Exit(2)
	}
	if err := checkDNSFlags(flag.CommandLine, cfg.Rules); err != nil {
		fmt.Fprintf(stderr, "tproxy: %v\n", err)
		os.Exit(2)
	}
	s.relay.ReadyAddrs = readyAddrs(*cfg, s.relay.ReadyPort)
	s.serve.SniffTimeout = s.relay.SniffTimeout
	s.serve.Logger = log.Default()
	return s
}

// explain writes how cfg splits its rules between the system and the process to w, see tproxy.Explain.
func explain(w io.Writer, cfg tproxy.Config) error {
	e, err := tproxy.Explain(cfg)
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, e.String())
	return err
}

func run(ctx context.Context, s settings) error {
	if s.clean {
		if err := tproxy.Clean(s.tproxy.Backend); err != nil {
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

	// The conns are those of package bypass, which stay out of the redirection of the same Mark.
	dialer := &bypass.Dialer{Mark: s.tproxy.Mark}
	listenConfig := &bypass.ListenConfig{Mark: s.tproxy.Mark}
	dial, listen := s.relay.Track(ctx, dialer.DialContext, listenConfig.ListenPacket)
	err = tproxy.Serve(ctx, c, s.relay.Handler(dial, listen), s.serve)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// checkSets reports a rule that names a set no -set flag gives, and a set no rule names, before Open would refuse the first, and while the second is surely a mistake.
func checkSets(cfg tproxy.Config) error {
	named := map[string]bool{}
	for _, r := range cfg.Rules {
		for _, name := range r.Sets {
			if _, ok := cfg.Sets[name]; !ok && name != tproxy.Reserved {
				return fmt.Errorf("the rule %q names the set %q, which no -set gives", r, name)
			}
			named[name] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Sets)) {
		if !named[name] {
			return fmt.Errorf("no rule names the set %q of -set", name)
		}
	}
	return nil
}

// checkDNSFlags reports a -dns flag that fs set while no rule captures the DNS queries over UDP, those to port 53: the flags apply to the queries the rules capture, and would change nothing.
func checkDNSFlags(fs *flag.FlagSet, rules []tproxy.Rule) error {
	var set []string
	fs.Visit(func(f *flag.Flag) {
		if strings.HasPrefix(f.Name, "dns") {
			set = append(set, "-"+f.Name)
		}
	})
	if len(set) == 0 {
		return nil
	}
	captures := slices.ContainsFunc(rules, func(r tproxy.Rule) bool {
		return r.Action == tproxy.ActionCapture && r.Network.Matches(tproxy.UDP) &&
			(len(r.Ports) == 0 || slices.ContainsFunc(r.Ports, func(p tproxy.PortRange) bool { return p.Contains(53) }))
	})
	if !captures {
		return fmt.Errorf("%s apply to the DNS queries the rules capture, and no rule captures those over UDP: add -rule 'udp->53' before the others, such as -rule 'udp->53' -rule default", strings.Join(set, ", "))
	}
	return nil
}

// defaultReadyAddrs are the addresses of the ready page: the IPv4 dummy address of RFC 7600 and an address of the IPv6 benchmarking range of RFC 5180.
// No host answers them, and the default rules let neither through, so a connection to one leaves through the default route and is captured.
var defaultReadyAddrs = []netip.Addr{netip.MustParseAddr("192.0.0.8"), netip.MustParseAddr("2001:2::8")}

// readyAddrs returns the addresses of defaultReadyAddrs whose TCP port is captured by cfg: a connection to another never reaches the handler.
func readyAddrs(cfg tproxy.Config, port uint16) []netip.Addr {
	var addrs []netip.Addr
	for _, addr := range defaultReadyAddrs {
		if cfg.Decide(tproxy.Traffic{Network: tproxy.TCP, Dst: netip.AddrPortFrom(addr, port)}) == tproxy.ActionCapture {
			addrs = append(addrs, addr)
		}
	}
	return addrs
}
