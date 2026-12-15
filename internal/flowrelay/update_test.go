package flowrelay

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/bypass"
)

func (c *testCapture) recordedUpdates() []tproxy.Config {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.updates)
}

// testStart runs Start with capture in this process, and closes the Capture it returns once the test ends.
func testStart(t *testing.T, capture *testCapture, cfg tproxy.Config, opts Options) *Capture {
	t.Helper()
	opts.Run = capture.run
	if opts.Log == nil {
		opts.Log = func(string) {}
	}
	c, err := Start(t.Context(), cfg, nil, opts)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestConfigArgsSayTheConfigOfAnUpdate(t *testing.T) {
	cfg := tproxy.Config{
		Backend: "nftables",
		Listen:  "127.0.0.1:7000",
		Rules:   testRules(t, "dns=udp->53", "tcp->@office", "pass->@empty"),
		Sets:    rule.Sets{"office": {netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}, "empty": nil},
		Mark:    bypass.Mark{Value: 0x99, Ports: netset.PortRange{First: 30000, Last: 30999}},
		Gateway: true,
	}
	var buf bytes.Buffer
	secret := newSecret()
	if err := writeUpdate(&buf, secret, configArgs(cfg)); err != nil {
		t.Fatal(err)
	}
	op, err := readOp(&buf, secret)
	if err != nil || op != opUpdate {
		t.Fatalf("readOp = %q, %v; want opUpdate", op, err)
	}
	args, err := readUpdate(&buf)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseConfigArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, cfg) {
		t.Fatalf("the config of the update is %+v, want %+v", got, cfg)
	}
	if _, err := parseConfigArgs([]string{"-flows=127.0.0.1:1"}); err == nil {
		t.Fatal("parseConfigArgs took a flag of the relay alone")
	}
}

func TestResultCarriesALongError(t *testing.T) {
	var buf bytes.Buffer
	if err := writeResult(&buf, nil); err != nil {
		t.Fatal(err)
	}
	if err := readResult(&buf); err != nil {
		t.Fatalf("readResult of success = %v", err)
	}
	long := "tproxy: " + strings.Repeat("x", 1000)
	writeResult(&buf, errors.New(long))
	if err := readResult(&buf); err == nil || err.Error() != long {
		t.Fatalf("readResult = %v, want the whole error", err)
	}
}

func TestUpdateChangesTheRulesOfTheCaptureInTheHelper(t *testing.T) {
	capture := newTestCapture()
	cfg := tproxy.Config{Rules: testRules(t, "tcp->@office"), Sets: rule.Sets{"office": {netip.MustParsePrefix("10.0.0.0/8")}}}
	c := testStart(t, capture, cfg, Options{})
	if c.Backend != "test-pf" {
		t.Fatalf("Backend = %q, want test-pf", c.Backend)
	}

	next := tproxy.Config{Rules: testRules(t, "tcp->@office", "udp->@office"), Sets: rule.Sets{"office": {netip.MustParsePrefix("192.168.0.0/16")}}}
	if err := c.Update(t.Context(), next); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got := capture.recordedUpdates(); len(got) != 1 || !reflect.DeepEqual(got[0], next) {
		t.Fatalf("the helper updated with %+v, want %+v", got, next)
	}

	// An update that fails, as one of a set the config has not, changes nothing and says why; the capture is still served.
	refused := "tproxy: the rule tcp->@lab names the set lab, which Sets has not: " + strings.Repeat("and more ", 40)
	capture.mu.Lock()
	capture.updateErr = func(tproxy.Config) error { return errors.New(refused) }
	capture.mu.Unlock()
	if err := c.Update(t.Context(), tproxy.Config{Rules: testRules(t, "tcp->@lab")}); err == nil || err.Error() != refused {
		t.Fatalf("Update = %v, want the error of the helper, %q", err, refused)
	}
	select {
	case <-c.done:
		t.Fatalf("the capture stopped after a failed update: %v", c.Wait())
	default:
	}

	if err := c.Close(); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close again = %v, want nil", err)
	}
	if err := c.Wait(); err != nil {
		t.Fatalf("Wait after Close = %v, want nil", err)
	}
	if err := c.Update(t.Context(), next); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Update after Close = %v, want net.ErrClosed", err)
	}
	if got := capture.recordedUpdates(); len(got) != 2 {
		t.Fatalf("the helper got %d updates, want 2", len(got))
	}
}

func TestUpdateLeavesOutTheUDPACaptureOpenedWithout(t *testing.T) {
	capture := newTestCapture()
	capture.err = testNoConntrack
	c := testStart(t, capture, tproxy.Config{Rules: testRules(t, "udp")}, Options{DropUnsupportedUDP: true})
	// The capture was opened without the UDP of more than one port, as the updates are, without trying it first.
	if err := c.Update(t.Context(), tproxy.Config{Rules: testRules(t, "udp->53", "capture->198.51.100.0/24", "udp")}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	want := testRules(t, "udp->53", "tcp->198.51.100.0/24")
	if got := capture.recordedUpdates(); len(got) != 1 || !reflect.DeepEqual(got[0].Rules, want) {
		t.Fatalf("the helper updated with %+v, want the rules %v", got, want)
	}
}

func TestUpdateLeavesOutTheUDPTheBackendCannotUpdateTo(t *testing.T) {
	capture := newTestCapture()
	capture.updateErr = testNoConntrack
	var logged []string
	c := testStart(t, capture, tproxy.Config{Rules: testRules(t, "tcp")}, Options{DropUnsupportedUDP: true, Log: func(line string) { logged = append(logged, line) }})
	cfg := tproxy.Config{Rules: testRules(t, "capture->198.51.100.0/24")}
	if err := c.Update(t.Context(), cfg); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if err := c.Update(t.Context(), tproxy.Config{Rules: testRules(t, "udp", "tcp")}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	got := capture.recordedUpdates()
	want := [][]rule.Rule{cfg.Rules, testRules(t, "tcp->198.51.100.0/24"), testRules(t, "tcp")}
	if len(got) != len(want) {
		t.Fatalf("the helper got %d updates, want %d: with every rule, then without the UDP, then without it at once", len(got), len(want))
	}
	for i := range want {
		if !reflect.DeepEqual(got[i].Rules, want[i]) {
			t.Fatalf("update %d has the rules %v, want %v", i, got[i].Rules, want[i])
		}
	}
	c.Close()
	if !slices.ContainsFunc(logged, func(line string) bool { return strings.Contains(line, "TCP and the UDP of single ports only") }) {
		t.Fatalf("logged %q, want the fallback", logged)
	}
}

func TestUpdateFailsOnTheUnsupportedUDPWithoutDropUnsupportedUDP(t *testing.T) {
	capture := newTestCapture()
	capture.updateErr = testNoConntrack
	c := testStart(t, capture, tproxy.Config{Rules: testRules(t, "tcp")}, Options{})
	if err := c.Update(t.Context(), tproxy.Config{Rules: testRules(t, "udp")}); err == nil || !strings.Contains(err.Error(), "no conntrack") {
		t.Fatalf("Update = %v, want the error of the helper", err)
	}
	if got := capture.recordedUpdates(); len(got) != 1 {
		t.Fatalf("the helper got %d updates, want 1", len(got))
	}
}

func TestUpdateRefusesAWrongSecret(t *testing.T) {
	capture := newTestCapture()
	c := testStart(t, capture, tproxy.Config{Rules: testRules(t, "tcp")}, Options{})
	conn, err := net.Dial("tcp", c.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := writeUpdate(conn, newSecret(), configArgs(tproxy.Config{Rules: testRules(t, "udp")})); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(testWait))
	if n, err := conn.Read(make([]byte, 1)); n != 0 || err == nil || os.IsTimeout(err) {
		t.Fatalf("read %d bytes, %v after an update with a wrong secret, want the connection closed", n, err)
	}
	if got := capture.recordedUpdates(); len(got) != 0 {
		t.Fatalf("the helper updated with %+v for a wrong secret", got)
	}
}

func TestStartReturnsWhyTheCaptureDidNotOpen(t *testing.T) {
	capture := newTestCapture()
	failure := errors.New("test: no packet filter")
	capture.err = func(tproxy.Config) error { return failure }
	escape := &Escape{}
	c, err := Start(t.Context(), tproxy.Config{Rules: testRules(t, "tcp")}, nil, Options{Run: capture.run, Escape: escape, Up: func(string) { t.Error("Up called for a capture that did not open") }})
	if !errors.Is(err, failure) || c != nil || escape.Relayed() {
		t.Fatalf("Start = %v, %v, Escape relays %v; want the error of Open, no Capture and the Escape direct", c, err, escape.Relayed())
	}
}

func TestWaitReturnsTheErrOfTheCtxOfStart(t *testing.T) {
	capture := newTestCapture()
	ctx, cancel := context.WithCancel(t.Context())
	escape := &Escape{}
	c, err := Start(ctx, tproxy.Config{Rules: testRules(t, "tcp")}, nil, Options{Run: capture.run, Escape: escape})
	if err != nil {
		t.Fatal(err)
	}
	if !escape.Relayed() {
		t.Fatal("the Escape is direct while the capture is up")
	}
	cancel()
	if err := c.Wait(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait = %v once the ctx of Start ended, want context.Canceled", err)
	}
	if err := c.Close(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Close = %v after the capture stopped, want why it stopped", err)
	}
	if escape.Relayed() {
		t.Fatal("the Escape still relays after the capture stopped")
	}
	if err := c.Update(t.Context(), tproxy.Config{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Update = %v after the capture stopped, want net.ErrClosed", err)
	}
}

func TestStartNeedsRun(t *testing.T) {
	if _, err := Start(t.Context(), tproxy.Config{}, nil, Options{}); err == nil {
		t.Fatal("Start without Run = nil")
	}
}
