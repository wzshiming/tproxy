package elevated_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/elevated"
)

// fakeHelper is what a program outside this module fakes the helper of Serve with: a Relayer whose capture hands its flows to the test, and whose sockets it counts.
type fakeHelper struct {
	mu      sync.Mutex
	openErr error
	opened  []tproxy.Config
	dialed  []string
	handler chan netflow.Handler
}

func (h *fakeHelper) relayer() elevated.Relayer {
	return elevated.Relayer{
		Open: func(_ context.Context, cfg tproxy.Config) (*tproxy.Capture, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.opened = append(h.opened, cfg)
			if h.openErr != nil {
				return nil, h.openErr
			}
			return &tproxy.Capture{Backend: "fake"}, nil
		},
		Serve: func(ctx context.Context, _ *tproxy.Capture, handler netflow.Handler, _ tproxy.Options) error {
			h.handler <- handler
			<-ctx.Done()
			return ctx.Err()
		},
		Dialer: netflow.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			h.mu.Lock()
			h.dialed = append(h.dialed, network+" "+address)
			h.mu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		}),
	}
}

// run runs the Relayer in this process, in place of elevated.Run.
func (h *fakeHelper) run(ctx context.Context, args []string, out io.Writer, _ elevated.RunFunc) error {
	return h.relayer().Run(ctx, args, out)
}

func TestARelayerWithFakesOfAnotherPackageDrivesServe(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()

	helper := &fakeHelper{handler: make(chan netflow.Handler, 1)}
	escape := &elevated.Escape{}
	up := make(chan string, 1)
	served := make(chan netip.AddrPort, 1)
	handler := netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		served <- f.Target()
		f.Reject()
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- elevated.Serve(ctx, tproxy.DefaultConfig(), handler, elevated.Options{Run: helper.run, Escape: escape, Up: func(backend string) { up <- backend }})
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("Serve = %v once its ctx ended, want context.Canceled", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("Serve did not return within 10s of its ctx ending")
		}
		if escape.Relayed() {
			t.Error("the Escape still goes through the helper after Serve returned")
		}
	}()

	select {
	case backend := <-up:
		if backend != "fake" {
			t.Fatalf("Up(%q), want the Backend of the fake Capture", backend)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the capture was not up within 10s")
	}
	if !escape.Relayed() {
		t.Fatal("the Escape does not go through the helper while the capture is up")
	}

	// A flow of the fake capture reaches the handler of the process, and is refused in the helper as the handler refused it.
	var relay netflow.Handler
	select {
	case relay = <-helper.handler:
	case <-time.After(10 * time.Second):
		t.Fatal("the fake Serve was not called within 10s")
	}
	local, far := net.Pipe()
	defer far.Close()
	target := netip.MustParseAddrPort("198.51.100.7:443")
	flow := flowtest.NewFlow("tcp", target, netip.MustParseAddrPort("192.0.2.1:40000"), local)
	relay.ServeFlow(context.Background(), flow)
	if got := <-served; got != target || !flow.Rejected() {
		t.Fatalf("the handler served a flow to %s, rejected %v; want %s rejected", got, flow.Rejected(), target)
	}

	// A socket of the Escape is opened by the Dialer of the fake.
	conn, err := escape.DialContext(context.Background(), "tcp", echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	helper.mu.Lock()
	dialed := slices.Clone(helper.dialed)
	helper.mu.Unlock()
	if want := []string{"tcp " + echo.Addr().String()}; !slices.Equal(dialed, want) {
		t.Fatalf("the fake Dialer dialed %q, want %q", dialed, want)
	}
}

func TestARelayerWithAFakeOpenThatFailsFailsServe(t *testing.T) {
	failure := errors.New("fake: no packet filter")
	helper := &fakeHelper{openErr: failure, handler: make(chan netflow.Handler, 1)}
	escape := &elevated.Escape{}
	err := elevated.Serve(context.Background(), tproxy.DefaultConfig(), nil, elevated.Options{Run: helper.run, Escape: escape, Up: func(string) { t.Error("Up called for a capture that did not open") }})
	if !errors.Is(err, failure) || escape.Relayed() {
		t.Fatalf("Serve = %v, Escape relays %v; want the error of Open, and the Escape direct", err, escape.Relayed())
	}
}
