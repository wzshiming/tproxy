// Command tproxy sends the traffic of the whole machine through a proxy with a
// single command and puts the system back the way it was when it stops.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/dns"
	"github.com/wzshiming/tproxy/proxy"
)

var (
	listen   = tproxy.ListenAddr
	dnsAddr  string
	upstream string
	bypass   multiFlag
	clean    bool
	verbose  bool
)

func init() {
	flag.StringVar(&listen, "l", listen, "address the transparent proxy listens on")
	flag.StringVar(&upstream, "p", "", "upstream proxy, socks5://host:port or http://host:port, empty connects directly")
	flag.StringVar(&dnsAddr, "d", "", "upstream DNS server, enables the DNS relay, e.g. 8.8.8.8")
	flag.Var(&bypass, "b", "extra IP or CIDR that is never redirected, may be repeated")
	flag.BoolVar(&clean, "clean", false, "remove the rules left over by an earlier run and exit")
	flag.BoolVar(&verbose, "v", false, "log every connection")
}

func main() {
	flag.Parse()

	logger := log.New(os.Stderr, "[tproxy] ", log.LstdFlags)
	if err := run(logger); err != nil {
		logger.Fatalln(err)
	}
}

func run(logger *log.Logger) error {
	if err := tproxy.CheckPrivileges(); err != nil {
		return err
	}

	tp, err := tproxy.NewTProxy(bypass)
	if err != nil {
		return err
	}

	if clean {
		if err := tp.Close(); err != nil {
			return err
		}
		logger.Println("the rules have been removed")
		return nil
	}

	// The traffic the proxy makes on behalf of a client is marked so the rules
	// do not send it back to the proxy.
	dialer, err := proxy.NewDialer(upstream, &tproxy.Dialer{Timeout: 30 * time.Second})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", listen, err)
	}
	defer ln.Close()

	tcp := &tproxy.Server{Dialer: dialer, Logger: logger, Verbose: verbose}
	go tcp.Serve(ctx, ln)

	var dnsPort int
	var dnsHost string
	if dnsAddr != "" {
		host, addr, err := dns.ParseAddr(dnsAddr)
		if err != nil {
			return err
		}
		pc, err := net.ListenPacket("udp", tproxy.ListenAddr)
		if err != nil {
			return fmt.Errorf("failed to listen for DNS: %w", err)
		}
		defer pc.Close()

		relay := &dns.Server{
			Upstream: addr,
			Dialer:   dialer,
			OverTCP:  upstream != "",
			Logger:   logger,
		}
		go relay.Serve(ctx, pc)

		dnsHost = host
		dnsPort = portOf(pc.LocalAddr())
		logger.Printf("relaying DNS to %s", addr)
	}

	if err := tp.Redirect(portOf(ln.Addr()), dnsPort, dnsHost); err != nil {
		// Rules may have been installed before the failure.
		_ = tp.Close()
		return err
	}
	defer func() {
		if err := tp.Close(); err != nil {
			logger.Println("failed to remove the rules:", err)
			logger.Println("run with -clean to remove them again")
			return
		}
		logger.Println("the rules have been removed")
	}()

	if upstream == "" {
		logger.Printf("all traffic is redirected to %s", ln.Addr())
	} else {
		logger.Printf("all traffic is redirected to %s through %s", ln.Addr(), upstream)
	}
	logger.Println("press Ctrl-C to stop and restore the system")

	<-ctx.Done()
	logger.Println("shutting down")
	return nil
}

func portOf(addr net.Addr) int {
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.Port
	case *net.UDPAddr:
		return a.Port
	}
	return 0
}

type multiFlag []string

func (f *multiFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *multiFlag) Set(value string) error {
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			*f = append(*f, item)
		}
	}
	return nil
}
