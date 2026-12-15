package engine

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/wzshiming/tproxy/internal/capture"
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect"
)

// TestOpenGateway checks that a gateway has its rules installed as such, and its listener and its sockets bound to every address, the UDP ones telling the address each datagram was received at; and that Update cannot turn it into a machine that is no gateway.
func TestOpenGateway(t *testing.T) {
	fake := useFakeMachine(t)
	newRules := fake.newRedirector
	var gateways []bool
	fake.newRedirector = func(backend string, family redirect.Family, m mark.Mark, gateway bool) (redirect.Redirector, error) {
		gateways = append(gateways, gateway)
		return newRules(backend, family, m, gateway)
	}
	cfg := Config{Backend: "iptables", Rules: testRules(true, true), Gateway: true}
	c, err := open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if len(gateways) == 0 || gateways[0] != true {
		t.Fatalf("the rules were installed as those of a gateway: %v, want true", gateways)
	}

	f := c.byFamily[redirect.IPv4]
	if addr := f.ln.Addr().(*net.TCPAddr); !addr.IP.IsUnspecified() {
		t.Errorf("the listener of a gateway is on %s, want every address", addr)
	}
	if len(f.packets) != 2 {
		t.Fatalf("the gateway has %d UDP sockets, want 2", len(f.packets))
	}
	for _, p := range f.packets {
		if addr := p.pc.LocalAddr().(*net.UDPAddr); !addr.IP.IsUnspecified() {
			t.Errorf("the UDP socket of port %d of a gateway is on %s, want every address", p.target, addr)
		}
		if _, ok := p.pc.(capture.LocalPacketConn); !ok {
			t.Errorf("the UDP socket of port %d of a gateway is a %T, want a capture.LocalPacketConn", p.target, p.pc)
		}
	}

	cfg.Gateway = false
	if err := c.Update(context.Background(), cfg); err == nil {
		t.Error("Update turned a gateway into a machine that is no gateway")
	}
}

// TestOpenGatewayRefused checks that a gateway is refused before anything is installed with a backend that cannot be one, and with a Listen that the traffic it routes would not reach.
func TestOpenGatewayRefused(t *testing.T) {
	fake := useFakeMachine(t)
	newRules := fake.newRedirector
	installed := 0
	fake.newRedirector = func(backend string, family redirect.Family, m mark.Mark, gateway bool) (redirect.Redirector, error) {
		// The IPv6 rules are installed as well where the machine has IPv6.
		if family == redirect.IPv4 {
			installed++
		}
		return newRules(backend, family, m, gateway)
	}
	for _, cfg := range []Config{
		{Backend: "pf", Rules: testRules(false, false), Gateway: true},
		{Backend: "windivert", Rules: testRules(false, false), Gateway: true},
	} {
		if c, err := open(context.Background(), cfg); !errors.Is(err, errors.ErrUnsupported) {
			if c != nil {
				c.Close()
			}
			t.Errorf("open of a gateway of the %s backend: %v, want an error that wraps errors.ErrUnsupported", cfg.Backend, err)
		}
	}
	for _, listen := range []string{"127.0.0.1:0", "[::1]:0"} {
		if c, err := open(context.Background(), Config{Backend: "nftables", Listen: listen, Rules: testRules(false, false), Gateway: true}); err == nil {
			c.Close()
			t.Errorf("open of a gateway that listens on %s succeeded", listen)
		}
	}
	for _, listen := range []string{"0.0.0.0:0", ":0", "[::]:0"} {
		c, err := open(context.Background(), Config{Backend: "nftables", Listen: listen, Rules: testRules(false, false), Gateway: true})
		if err != nil {
			t.Errorf("open of a gateway that listens on %s: %v", listen, err)
			continue
		}
		c.Close()
	}
	if installed != 3 {
		t.Errorf("the IPv4 rules were installed %d times, want for the 3 gateways that listen on every address alone", installed)
	}
}
