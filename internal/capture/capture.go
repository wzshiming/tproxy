// Package capture is the left side of the proxy: it turns the connections and the datagrams the packet filter redirected to a local listener and socket into the flows of package flow, and serves every one with a flow.Handler, the right side.
package capture

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"runtime/debug"
	"sync"
	"time"

	"github.com/wzshiming/tproxy/flow"
)

const (
	// defaultAnswerTimeout is how long a handler may leave a TCP flow unanswered.
	defaultAnswerTimeout = 30 * time.Second

	// maxRetryDelay is the longest a capture waits before it accepts or reads again after a failure.
	maxRetryDelay = time.Second
)

var (
	errAcceptTwice    = errors.New("capture: flow already accepted")
	errAcceptRejected = errors.New("capture: flow already rejected")
)

// flows runs the handler on the flows of one capture, and waits for them.
type flows struct {
	handler flow.Handler
	// logger reports the handlers that panic, it may be nil.
	logger  *log.Logger
	running sync.WaitGroup
}

// serve runs the handler on f on a goroutine of its own and ends the flow once it returns, or panics. answerTimeout, unless 0, rejects the flow and ends its ctx when the handler leaves it unanswered for that long.
func (g *flows) serve(ctx context.Context, f *capturedFlow, answerTimeout time.Duration) {
	g.running.Go(func() {
		defer f.end()
		defer g.survive(f)
		if answerTimeout != 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithCancel(ctx)
			defer cancel()
			timer := time.AfterFunc(answerTimeout, func() { f.expire(cancel) })
			defer timer.Stop()
		}
		g.handler.ServeFlow(ctx, f)
	})
}

// survive recovers from a panic of the handler of f and logs it. A panic that reached the top of its goroutine would end the process, leaving the rules of the machine behind to send every connection to a proxy that is gone; the flow ends instead, the way it does when the handler returns. It has to be deferred itself, recover only stops a panic there.
func (g *flows) survive(f *capturedFlow) {
	if r := recover(); r != nil {
		logf(g.logger, "%s -> %s %s: the handler panicked: %v\n%s", f.client, f.network, f.target, r, debug.Stack())
	}
}

// wait returns once every flow has ended.
func (g *flows) wait() { g.running.Wait() }

// capturedFlow is a flow.Flow whose protocol supplies accept and reject, each called at most once.
type capturedFlow struct {
	network        string
	target, client netip.AddrPort
	accept         func() (net.Conn, error)
	reject         func()

	mu       sync.Mutex
	answered bool
	conn     net.Conn
}

var _ flow.Flow = (*capturedFlow)(nil)

func (f *capturedFlow) Network() string        { return f.network }
func (f *capturedFlow) Target() netip.AddrPort { return f.target }
func (f *capturedFlow) Client() netip.AddrPort { return f.client }

func (f *capturedFlow) Accept() (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.answered {
		if f.conn != nil {
			return nil, errAcceptTwice
		}
		return nil, errAcceptRejected
	}
	f.answered = true
	conn, err := f.accept()
	if err != nil {
		return nil, err
	}
	f.conn = conn
	return conn, nil
}

func (f *capturedFlow) Reject() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.answered {
		f.answered = true
		f.reject()
	}
}

// expire rejects the flow unless an answer has begun, ending its ctx before the client learns of it.
func (f *capturedFlow) expire(cancel context.CancelFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.answered {
		f.answered = true
		cancel()
		f.reject()
	}
}

// end rejects the flow if unanswered and closes its accepted conn.
func (f *capturedFlow) end() {
	f.Reject()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conn != nil {
		f.conn.Close()
	}
}

// retry waits before a capture tries again after a failure that is not the end of its listener or socket, longer after every failure in a row. It reports false when ctx is done first.
func retry(ctx context.Context, logger *log.Logger, delay *time.Duration, what string, err error) bool {
	*delay = min(max(2**delay, 5*time.Millisecond), maxRetryDelay)
	logf(logger, "failed to %s: %v, retrying in %s", what, err, *delay)
	select {
	case <-time.After(*delay):
		return true
	case <-ctx.Done():
		return false
	}
}

func logf(logger *log.Logger, format string, args ...any) {
	if logger != nil {
		logger.Printf(format, args...)
	}
}

// unmap returns an IPv4 address that is written as an IPv6 address as the IPv4 address it is, the same address has to name the same flow.
func unmap(addr netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

// addrPortOf returns addr as an AddrPort, the zero AddrPort for an address that is no IP address and port.
func addrPortOf(addr net.Addr) netip.AddrPort {
	switch addr := addr.(type) {
	case *net.TCPAddr:
		return unmap(addr.AddrPort())
	case *net.UDPAddr:
		return unmap(addr.AddrPort())
	case nil:
		return netip.AddrPort{}
	}
	from, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}
	}
	return unmap(from)
}
