package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect"
	"github.com/wzshiming/tproxy/internal/rule"
)

// TestUpdate checks that Update changes the rules of a Capture that is served: the sockets that stay keep their ports and their flows, the new ones are served at once, those no rule needs are closed without stopping Serve, and the TCP connections of a listener that is closed go on.
func TestUpdate(t *testing.T) {
	fake := useFakeMachine(t)
	dialer := startEchoDialer(t)
	call := startServe(t, testHandler(dialer, nil, dialer.asked), Config{Rules: testRules(false, false)}, testOptions(t))
	c := call.capture
	ports := fake.waitRedirects(t, 1)
	conn := dialLoopback(t, "tcp", ports.TCP)
	echoed(t, conn, "before")
	dialer.expect(t, "tcp "+fakeDestination)

	// The DNS queries are captured from now on, through a socket of their own.
	if err := c.Update(context.Background(), Config{Rules: testRules(false, true)}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	withDNS := fake.waitRedirects(t, 2)
	if withDNS.TCP != ports.TCP || withDNS.DNS == 0 {
		t.Fatalf("the rules redirect to %+v, want the listener of the port %d and a DNS relay", withDNS, ports.TCP)
	}
	echoed(t, dialLoopback(t, "udp", withDNS.DNS), "who-is-example")
	dialer.expect(t, "dns "+fakeDNSTarget)

	// The TCP traffic is not captured any more: the listener is closed, the connection it accepted goes on, and Serve with it.
	if err := c.Update(context.Background(), Config{Rules: []rule.Rule{ruleDNS}}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	dnsOnly := fake.waitRedirects(t, 3)
	if dnsOnly.TCP != 0 || dnsOnly.DNS != withDNS.DNS {
		t.Fatalf("the rules redirect to %+v, want the DNS relay of the port %d alone", dnsOnly, withDNS.DNS)
	}
	if c.byFamily[redirect.IPv4].ln != nil {
		t.Fatal("the listener is kept without a rule of the TCP traffic")
	}
	if conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(ports.TCP)), time.Second); err == nil {
		conn.Close()
		t.Fatal("the listener of the TCP traffic still accepts connections")
	}
	echoed(t, conn, "after")
	echoed(t, dialLoopback(t, "udp", withDNS.DNS), "who-is-example-again")
	dialer.expect(t, "dns "+fakeDNSTarget)
	select {
	case err := <-call.done:
		t.Fatalf("Serve returned %v after the listener was closed by an Update", err)
	case <-time.After(50 * time.Millisecond):
	}

	call.cancel()
	if err := call.wait(t); !errors.Is(err, context.Canceled) {
		t.Fatalf("Serve returned %v, want context.Canceled", err)
	}
	fake.rulesCreated(t, 1).expect(t, 1, ports, withDNS, dnsOnly)
}

// TestUpdateFails checks that an Update that fails changes nothing: rules Open would refuse are refused before anything else, and the rules that were installed are installed again when the backend refuses the new ones.
func TestUpdateFails(t *testing.T) {
	fake := useFakeMachine(t)
	c, err := open(context.Background(), Config{Rules: testRules(false, true)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rules := fake.rulesCreated(t, 1)
	ports := fake.waitRedirects(t, 1)

	for _, bad := range [][]rule.Rule{nil, {ruleDNS, ruleDNS}, {{Action: rule.Pass}}} {
		if err := c.Update(context.Background(), Config{Rules: bad}); err == nil {
			t.Fatalf("Update(%v) succeeded", bad)
		}
	}

	rules.mut.Lock()
	rules.failures = []error{errors.New("refused")}
	rules.mut.Unlock()
	if err := c.Update(context.Background(), Config{Rules: testRules(true, true)}); err == nil {
		t.Fatal("Update succeeded with rules the backend refuses")
	}
	refused := fake.waitRedirects(t, 2)
	if refused.UDP == 0 {
		t.Fatalf("the refused rules redirect to %+v, want a relay of the UDP traffic", refused)
	}
	rules.expect(t, 0, ports, refused, ports)
	if len(c.byFamily[redirect.IPv4].packets) != 1 || portOf(c.byFamily[redirect.IPv4].packets[0].pc.LocalAddr()) != ports.DNS {
		t.Fatalf("the sockets are %v after a failed Update, want the DNS relay of the port %d alone", c.byFamily[redirect.IPv4].packets, ports.DNS)
	}
	// The socket of the refused rules is closed again.
	if pc, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(refused.UDP))); err != nil {
		t.Errorf("the socket of the refused rules is still open: %v", err)
	} else {
		pc.Close()
	}

	c.Close()
	if err := c.Update(context.Background(), Config{Rules: testRules(false, false)}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Update of a closed Capture: %v, want an error that wraps net.ErrClosed", err)
	}
}

// TestUpdateBeforeServe checks that the sockets an Update opens before Serve are served by it.
func TestUpdateBeforeServe(t *testing.T) {
	fake := useFakeMachine(t)
	dialer := startEchoDialer(t)
	c, err := open(context.Background(), Config{Rules: testRules(false, false)})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Update(context.Background(), Config{Rules: testRules(false, true)}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	ports := fake.waitRedirects(t, 2)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, c, testHandler(dialer, nil, dialer.asked), testOptions(t)) }()
	echoed(t, dialLoopback(t, "udp", ports.DNS), "who-is-example")
	dialer.expect(t, "dns "+fakeDNSTarget)
	echoed(t, dialLoopback(t, "tcp", ports.TCP), "hello-stream")
	dialer.expect(t, "tcp "+fakeDestination)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Serve returned %v, want context.Canceled", err)
	}
}

// TestUpdateFamilies checks that an Update captures the traffic of a family no rule captured before, and lets alone the traffic of a family no rule captures any more.
func TestUpdateFamilies(t *testing.T) {
	if !hasIPv6() {
		t.Skip("no IPv6 loopback address")
	}
	fake := useFakeMachine(t)
	dialer := startEchoDialer(t)
	v4Only := []rule.Rule{{Network: rule.TCP, Destinations: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}}
	call := startServe(t, testHandler(dialer, nil, dialer.asked), Config{Rules: v4Only}, testOptions(t))
	c := call.capture
	fake.waitRedirects(t, 1)
	if c.byFamily[redirect.IPv6] != nil {
		t.Fatal("the IPv6 traffic is captured without a rule of it")
	}

	if err := c.Update(context.Background(), Config{Rules: testRules(false, false)}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	ports6 := fake.waitRedirectsOf(t, redirect.IPv6, 1)
	conn, err := net.Dial("tcp6", net.JoinHostPort("::1", strconv.Itoa(ports6.TCP)))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	echoed(t, conn, "hello-stream-6")
	dialer.expect(t, "tcp "+fakeDestination)

	if err := c.Update(context.Background(), Config{Rules: v4Only}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if c.byFamily[redirect.IPv6] != nil {
		t.Fatal("the IPv6 traffic is still captured without a rule of it")
	}
	fake.createdMut.Lock()
	rules6 := fake.created6[0]
	fake.createdMut.Unlock()
	rules6.expect(t, 1, ports6)
	// Only one Capture holds the rules of a family, the ones it gave up are free again.
	if err := c.Update(context.Background(), Config{Rules: testRules(false, false)}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if c.byFamily[redirect.IPv6] == nil {
		t.Fatal("the IPv6 traffic is not captured again")
	}
}

// TestUpdateSets checks that the rules are installed with the networks of the sets they name, that an Update replaces the networks of a set, and that it refuses an unknown set and a Config that changes what cannot change.
func TestUpdateSets(t *testing.T) {
	useFakeMachine(t)
	office := []rule.Rule{{Network: rule.TCP, Sets: []string{"office"}, Name: "office"}}
	first := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	c, err := open(context.Background(), Config{Rules: office, Sets: rule.Sets{"office": first}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	installed := func() []netip.Prefix {
		t.Helper()
		m := c.byFamily[redirect.IPv4].matcher.Load()
		if m == nil || len(m.Rules()) != 1 || m.Rules()[0].Sets != nil {
			t.Fatalf("the rules of the IPv4 traffic are %v, want the rule of the set office, resolved", m)
		}
		return m.Rules()[0].Destinations
	}
	if got := installed(); !slices.Equal(got, first) {
		t.Fatalf("the rule of the set office captures %v, want %v", got, first)
	}
	if office[0].Destinations != nil {
		t.Fatal("open changed the rules of its Config")
	}

	second := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")}
	if err := c.Update(context.Background(), Config{Rules: office, Sets: rule.Sets{"office": second}}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got := installed(); !slices.Equal(got, second) {
		t.Fatalf("the rule of the set office captures %v after the Update, want %v", got, second)
	}

	for _, bad := range []Config{
		{Rules: office},
		{Rules: office, Sets: rule.Sets{"office": nil}},
		{Rules: office, Sets: rule.Sets{"office": second, "reserved": first}},
		{Rules: office, Sets: rule.Sets{"office": second}, Listen: "127.0.0.1:1"},
		{Rules: office, Sets: rule.Sets{"office": second}, Backend: "no-such-backend"},
		{Rules: office, Sets: rule.Sets{"office": second}, Mark: mark.Mark{Value: 0x10}},
	} {
		if err := c.Update(context.Background(), bad); err == nil {
			t.Fatalf("Update(%+v) succeeded", bad)
		}
	}
	if got := installed(); !slices.Equal(got, second) {
		t.Fatalf("the rule of the set office captures %v after the refused Updates, want %v", got, second)
	}
	// The zero Mark is the default one, and the empty Backend the default backend: the Config of open again, spelled out.
	if err := c.Update(context.Background(), Config{Rules: office, Sets: rule.Sets{"office": first}, Mark: mark.Default, Backend: redirect.Name("")}); err != nil {
		t.Fatalf("Update with the defaults spelled out: %v", err)
	}
}
