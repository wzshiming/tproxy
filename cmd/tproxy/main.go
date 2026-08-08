// Command tproxy sends the traffic of the whole machine through a proxy with a
// single command and puts the system back the way it was when it stops.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/internal/redirect"
)

var (
	opts       tproxy.Options
	bypass     multiFlag
	bypassPort portFlag
	clean      bool
)

func init() {
	flag.StringVar(&opts.Listen, "l", "", "address the transparent proxy listens on")
	flag.StringVar(&opts.Upstream, "p", "", "upstream proxy, socks5://host:port or http://host:port, empty connects directly")
	flag.StringVar(&opts.DNS, "d", "", "upstream DNS server, enables the DNS relay, e.g. 8.8.8.8")
	flag.BoolVar(&opts.UDP, "udp", false, "relay the UDP traffic as well, it needs a SOCKS5 upstream or none at all")
	flag.Var(&bypassPort, "udp-bypass-port", "extra UDP port that is never redirected, may be repeated")
	flag.Var(&bypass, "b", "extra IP or CIDR that is never redirected, may be repeated")
	usage := "redirect backend, empty picks the first available one"
	if names := redirect.Backends(); len(names) > 0 {
		usage = "redirect backend, one of " + strings.Join(names, ", ") + ", empty picks the first available one"
	}
	flag.StringVar(&opts.RedirectBackend, "redirect", "", usage)
	flag.BoolVar(&clean, "clean", false, "remove the rules left over by an earlier run and exit")
	flag.BoolVar(&opts.Verbose, "v", false, "log every connection")
}

func main() {
	flag.Parse()

	logger := log.New(os.Stderr, "[tproxy] ", log.LstdFlags)
	opts.Bypass = bypass
	opts.UDPBypassPorts = bypassPort
	opts.Logger = logger

	if err := run(logger); err != nil {
		logger.Fatalln(err)
	}
}

func run(logger *log.Logger) error {
	if clean {
		return tproxy.Clean(opts)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger.Println("press Ctrl-C to stop and restore the system")
	return tproxy.Run(ctx, opts)
}

type multiFlag []string

func (f *multiFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *multiFlag) Set(value string) error {
	for item := range strings.SplitSeq(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			*f = append(*f, item)
		}
	}
	return nil
}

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
