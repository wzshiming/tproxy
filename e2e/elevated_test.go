package e2e

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/wzshiming/tproxy/elevated"
)

// serveElevated runs the options with elevated.Serve, its helper in this process, which has the privileges, as Run would run it: every flow is relayed from the helper to the handler over loopback.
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

	refused := dialDestination(t, testDestinationRefused)
	refused.SetDeadline(time.Now().Add(10 * time.Second))
	if n, err := refused.Read(make([]byte, 1)); err == nil {
		t.Fatalf("read %d bytes of a flow the dialer refused, want it closed", n)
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
