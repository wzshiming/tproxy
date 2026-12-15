package e2e

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy/elevated"
)

// serveElevated runs the options with elevated.Serve, its helper in this process, which has the privileges, as Run would run it: every flow is relayed from the helper to the handler over loopback, or passed as its socket where sockets pass.
// The sockets of escape, unless nil, go out of the capture through the helper. It returns nil once ctx ends, as runOptions does.
func serveElevated(escape *elevated.Escape) func(ctx context.Context, o testOptions) error {
	return func(ctx context.Context, o testOptions) error {
		h, cfg, opts := o.assemble()
		err := elevated.Serve(ctx, cfg, h, elevated.Options{
			Serve:  opts,
			Escape: escape,
			Run: func(ctx context.Context, args []string, out io.Writer, run elevated.RunFunc) error {
				return run(ctx, args, out)
			},
		})
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
}

// TestE2EElevatedServe serves the captured flows with elevated.Serve, which relays them from its helper to the handler of the process: a TCP connection with its half-close, a refused one, and a UDP session.
func TestE2EElevatedServe(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	fwd := startForwarder(t)
	startTProxy(t, testOptions{Dialer: fwd, UDP: true}, serveElevated(nil))
	requireRedirectionInstalled(t)

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, bytes.Repeat([]byte("0123456789abcdef"), 16*1024))
	expectDestination(t, fwd.destinations, testDestinationAddr)

	halfCloseRoundTrip(t)
	expectDestination(t, fwd.destinations, testDestinationHalfClose)

	// The helper resets the client once the handler refused the flow, which may reach the client before its own connect returns.
	refused, err := net.DialTimeout("tcp", testDestinationRefused, 10*time.Second)
	switch {
	case err == nil:
		defer refused.Close()
		refused.SetDeadline(time.Now().Add(10 * time.Second))
		if n, err := refused.Read(make([]byte, 1)); err == nil {
			t.Fatalf("read %d bytes of a flow the dialer refused, want it closed", n)
		}
	case !isReset(err):
		t.Fatalf("failed to dial the redirected %s: %v, want it reset", testDestinationRefused, err)
	}
	expectDestination(t, fwd.destinations, testDestinationRefused)

	if answer := roundTripUDP(t, testDestinationUDP, []byte("hello-elevated")); !bytes.Equal(answer, []byte("hello-elevated")) {
		t.Fatalf("the answer is %q, want the echoed datagram", answer)
	}
	expectDestination(t, fwd.destinations, testDestinationUDP)
}

// TestE2EElevatedEscape checks that the sockets of elevated.Escape stay out of the capture while it is up: a connection to the test destination through it is never redirected to the handler.
func TestE2EElevatedEscape(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	escape := &elevated.Escape{}
	startTProxy(t, testOptions{Dialer: fwd}, serveElevated(escape))
	if !escape.Relayed() {
		t.Fatal("the Escape does not go through the helper while the capture is up")
	}

	// Nothing listens on the test destination: a connection that is not redirected fails or never opens.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if conn, err := escape.DialContext(ctx, "tcp", testDestinationAddr); err == nil {
		conn.SetDeadline(time.Now().Add(time.Second))
		conn.Write([]byte("hello"))
		n, err := conn.Read(make([]byte, 5))
		conn.Close()
		if err == nil {
			t.Fatalf("read %d bytes from the test destination through the Escape, want nothing to answer", n)
		}
	}
	expectNoDestination(t, fwd.destinations, 300*time.Millisecond)

	// The same dial without the Escape is redirected.
	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("captured"))
	expectDestination(t, fwd.destinations, testDestinationAddr)
}

// TestE2EElevatedUpdate checks that Capture.Update of elevated.Start changes the rules of the capture in its helper in place, as TestE2EUpdate does those of a tproxy.Capture, and that one that fails leaves the capture as it was.
func TestE2EElevatedUpdate(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	fwd := startForwarder(t)
	target := rule.Sets{"target": {netip.MustParsePrefix(testDestination + "/32")}}
	o := testOptions{Dialer: fwd, Rules: parseRules("tcp->@target"), Sets: target}
	h, cfg, opts := o.assemble()
	c, err := elevated.Start(context.Background(), cfg, h, elevated.Options{
		Serve: opts,
		Run: func(ctx context.Context, args []string, out io.Writer, run elevated.RunFunc) error {
			return run(ctx, args, out)
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		if err := c.Close(); err != nil {
			t.Errorf("Close = %v, want nil", err)
		}
		requireSystemRestored(t)
	}()
	requireRedirectionInstalled(t)

	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("before"))
	expectDestination(t, fwd.destinations, testDestinationAddr)

	if err := c.Update(context.Background(), o.config(parseRules("tcp->@target", "udp->@target"), target)); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if answer := roundTripUDP(t, testDestinationUDP, []byte("hello-elevated-update")); string(answer) != "hello-elevated-update" {
		t.Fatalf("the answer is %q, want the echoed datagram", answer)
	}
	expectDestination(t, fwd.destinations, testDestinationUDP)

	// An update that fails changes nothing, one the helper refuses as one it rolls back: the connection goes on, and a new one is captured as before.
	if err := c.Update(context.Background(), o.config(parseRules("tcp->@target"), nil)); err == nil {
		t.Error("Update succeeded with a rule of a set it has not")
	}
	if err := c.Update(context.Background(), o.config(parseRules("pass->"+testDestination), nil)); err == nil {
		t.Error("Update succeeded with rules that capture nothing")
	}
	roundTrip(t, conn, []byte("after"))
	again := dialDestination(t, testDestinationAddr)
	roundTrip(t, again, []byte("again"))
	expectDestination(t, fwd.destinations, testDestinationAddr)
	// The connections are closed first: one still open holds up the stop of the helper.
	conn.Close()
	again.Close()
}
