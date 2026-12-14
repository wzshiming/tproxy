package tproxy_test

import (
	"context"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/netflow/sniff"
	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/bypass"
)

// The capture decides by address and port which traffic is captured; what becomes of a captured flow is up to the handler.
// Here the connections are dispatched by the domain their client asked for, which package sniff finds in the TLS ClientHello or the HTTP request:
// those of example.com and the domains under it go out directly, the others are refused.
func Example_domains() {
	direct := &tcp.Handler{DialContext: bypass.NewDialer().DialContext}

	domains := netflow.NewDomainMux()
	domains.Handle("example.com", direct)
	domains.Handle("*.example.com", direct)

	mux := netflow.NewServeMux()
	mux.Handle("tcp", "", domains)

	c, err := tproxy.Open(context.Background(), tproxy.DefaultConfig())
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(tproxy.Serve(context.Background(), c, &sniff.Handler{Handler: mux}, tproxy.Options{}))
}

// The rules may name what they capture, and the handler serve the flows of each name in its own way, see RuleName: here a rule.Mux of netflow sends the connections to the networks of the office through a proxy of the office, the others out directly.
func Example_ruleNames() {
	var rules rule.Mux
	rules.Handle("office", &tcp.Handler{DialContext: dialOfficeProxy})
	rules.Handle("", &tcp.Handler{DialContext: bypass.NewDialer().DialContext})

	cfg := tproxy.DefaultConfig()
	officeRule, err := tproxy.ParseRule("office=tcp->10.0.0.0/8")
	if err != nil {
		log.Fatal(err)
	}
	// The rule comes first: the default rules let the reserved blocks, 10.0.0.0/8 among them, through.
	cfg.Rules = append([]tproxy.Rule{officeRule}, cfg.Rules...)

	c, err := tproxy.Open(context.Background(), cfg)
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(tproxy.Serve(context.Background(), c, &rules, tproxy.Options{}))
}

// The networks of a set may change while the Capture is served: here the rules capture the TCP connections to the set proxied, whose networks are read again from a file, one network a line, on SIGHUP.
func ExampleCapture_Update() {
	config := func() (tproxy.Config, error) {
		text, err := os.ReadFile("proxied.txt")
		if err != nil {
			return tproxy.Config{}, err
		}
		var proxied []netip.Prefix
		for line := range strings.Lines(string(text)) {
			if line = strings.TrimSpace(line); line == "" {
				continue
			}
			p, err := netip.ParsePrefix(line)
			if err != nil {
				return tproxy.Config{}, err
			}
			proxied = append(proxied, p)
		}
		rule, err := tproxy.ParseRule("tcp->@proxied")
		if err != nil {
			return tproxy.Config{}, err
		}
		return tproxy.Config{Rules: []tproxy.Rule{rule}, Sets: tproxy.Sets{"proxied": proxied}}, nil
	}

	cfg, err := config()
	if err != nil {
		log.Fatal(err)
	}
	c, err := tproxy.Open(context.Background(), cfg)
	if err != nil {
		log.Fatal(err)
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			cfg, err := config()
			if err == nil {
				err = c.Update(context.Background(), cfg)
			}
			if err != nil {
				// The networks that were captured stay.
				log.Printf("the set proxied is not changed: %v", err)
			}
		}
	}()
	direct := &tcp.Handler{DialContext: bypass.NewDialer().DialContext}
	log.Fatal(tproxy.Serve(context.Background(), c, direct, tproxy.Options{}))
}

// dialOfficeProxy dials through the proxy of the office, which the example leaves out.
func dialOfficeProxy(ctx context.Context, network, address string) (net.Conn, error) {
	return bypass.NewDialer().DialContext(ctx, network, address)
}
