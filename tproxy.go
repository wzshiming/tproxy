// Package tproxy is the left side of a transparent proxy for the whole
// machine: it captures the traffic of the machine with the packet filter of
// the system, a redirect backend, and hands every connection and every UDP
// session to a flow.Handler, the right side, as the flows of package flow, and
// puts the system back the way it was when it stops.
//
// The handler decides where each flow goes, a flow.Mux dispatches them by
// network and destination to the handlers of packages handler/tcp,
// handler/udp and handler/dns, or to handlers of the caller. The connections a
// handler opens have to stay out of the redirection, package bypass opens
// them.
package tproxy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/wzshiming/tproxy/flow"
	"github.com/wzshiming/tproxy/internal/capture"
	"github.com/wzshiming/tproxy/internal/redirect"
)

// ListenAddr is the address a listener has to be opened on for the redirected
// traffic to reach it, with a port the system picks: the loopback interface,
// and every address of the machine on Windows. It is what Serve listens on when
// Options.Listen is empty, and what a listener for ServeListener is opened
// with.
const ListenAddr = redirect.ListenAddr

// Backends returns the names of the redirect backends Options.Backend may
// name, the one of the platform among them.
func Backends() []string {
	return redirect.Backends()
}

// DefaultBackend is the redirect backend of the platform, the one an empty
// Options.Backend selects: "pf" on macOS, "iptables" on Linux and
// "windivert" on Windows.
const DefaultBackend = redirect.DefaultBackend

// Options configures the capture, the left side: what is redirected and how
// the flows are handed to the handler. Where the flows go is up to the
// flow.Handler, the right side.
type Options struct {
	// Backend is the redirect backend that captures the traffic, one of
	// Backends, empty is DefaultBackend.
	Backend string

	// Listen is the address Serve listens on, and the address Serve and
	// ServeListener open the UDP socket on, empty is ListenAddr.
	// ServePacket does not use it.
	Listen string

	// UDP makes Serve and ServeListener capture the UDP traffic of the
	// machine as well, on a socket they open on Listen. It stays unset when
	// ServePacket captures the UDP traffic on a socket of the caller.
	UDP bool

	// DNS captures the DNS queries of the machine, the UDP datagrams to port
	// 53, even when the rest of the UDP traffic is not captured. They are
	// handed to the handler as "udp" flows to port 53, a flow.Mux serves them
	// with the pattern ":53". Where the backend cannot tell the server a
	// query was sent to, on a Linux kernel without nf_conntrack_netlink, the
	// target of its flow is 0.0.0.0:53 and the handler answers it from a
	// server of its own. Unused with UDP, which captures port 53 anyway.
	//
	// A ServeListener and a ServePacket that run at the same time share the
	// DNS capture, the handler of the one that started first serves it.
	DNS bool

	// UDPBypassPorts are extra UDP ports that are never redirected, they are
	// added to the ports that are always bypassed, see
	// redirect.DefaultBypassPorts.
	UDPBypassPorts []int

	// Bypass are extra IP addresses or CIDRs that are never redirected, they
	// are added to the reserved ranges that are always bypassed.
	Bypass []string

	// AnswerTimeout is how long the handler may leave a TCP flow neither
	// accepted nor rejected before it is rejected and its ctx ended; 0 means
	// 30s.
	AnswerTimeout time.Duration

	// MaxUDPSessions is how many UDP sessions, one for every socket of a
	// client, may be live at once; one more ends the session whose last
	// datagram is the oldest. 0 means 4096, a negative value no limit.
	MaxUDPSessions int

	// SessionQueueLen is how many datagrams a UDP session holds for its
	// handler; a datagram arriving at a full queue is dropped. 0 means 128.
	SessionQueueLen int

	// Logger reports what happens, it may be nil.
	Logger *log.Logger
}

func (o Options) listenAddr() string {
	if o.Listen == "" {
		return ListenAddr
	}
	return o.Listen
}

func (o Options) logf(format string, args ...any) {
	if o.Logger != nil {
		o.Logger.Printf(format, args...)
	}
}

// Clean removes the rules left over by an earlier run of Options.Backend that
// did not shut down cleanly.
func Clean(opts Options) error {
	if err := redirect.CheckPrivileges(); err != nil {
		return err
	}
	if err := redirect.Clean(opts.Backend, opts.Bypass); err != nil {
		return err
	}
	opts.logf("the rules have been removed")
	return nil
}

// Serve redirects the traffic of the machine to a listener of its own and
// hands every connection to h as a "tcp" flow, and with Options.UDP every
// socket of a client as a "udp" flow, until ctx is done; it removes the rules
// again before it returns. It also returns, with an error, when one of its
// captures stops on its own, the rules would send the traffic of the machine
// nowhere then.
//
// Serve listens on Options.Listen and serves the listener the way
// ServeListener does.
func Serve(ctx context.Context, h flow.Handler, opts Options) error {
	if err := redirect.CheckPrivileges(); err != nil {
		return err
	}
	listen := opts.listenAddr()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", listen, err)
	}
	return ServeListener(ctx, ln, h, opts)
}

// ServeListener is Serve with a listener of the caller: the TCP traffic of the
// machine is redirected to ln and handed to h from there until ctx is done. A
// program that opens and keeps track of its listeners itself runs the proxy
// this way.
//
// The redirected traffic has to reach the listener, it is opened on
// ListenAddr, or on the same address with a port of the caller.
//
// The connections ln accepts have to be TCP connections. They may be wrapped,
// as long as the wrapper hands out the connection it wraps with a NetConn
// method, the way tls.Conn does: the destination a client asked for is read
// from the TCP connection itself. A listener that accepts anything else ends
// ServeListener with an error as soon as it does.
//
// ServeListener always closes ln before it returns, and h is done with every
// flow by then. It returns nil when ctx is done. When the listener is closed
// under it, it removes the rules and returns an error that wraps
// net.ErrClosed, unless ctx is done as well.
//
// The socket of the DNS capture is opened by ServeListener, and the socket of
// the UDP capture when Options.UDP is set, like Serve does. ServePacket
// captures the UDP traffic on a socket of the caller instead, next to a
// ServeListener without Options.UDP.
func ServeListener(ctx context.Context, ln net.Listener, h flow.Handler, opts Options) error {
	defer ln.Close()

	if err := redirect.CheckPrivileges(); err != nil {
		return err
	}
	if err := redirect.CheckListenAddr(ln.Addr()); err != nil {
		return err
	}

	var pc net.PacketConn
	if opts.UDP {
		listen := opts.listenAddr()
		var err error
		pc, err = net.ListenPacket("udp", listen)
		if err != nil {
			return fmt.Errorf("failed to listen for UDP on %s: %w", listen, err)
		}
		defer pc.Close()
		if err := redirect.CheckPacketAddr(pc.LocalAddr()); err != nil {
			return err
		}
	}
	return serve(ctx, h, opts, ln, pc)
}

// ServePacket is ServeListener for the UDP traffic, with a socket of the
// caller: the UDP traffic of the machine is redirected to pc and handed to h
// from there, every socket of a client as a "udp" flow, until ctx is done. The
// TCP traffic is left alone.
//
// A program that serves the connections and the datagrams separately calls
// ServeListener and ServePacket at the same time. The machine has one set of
// rules, the two calls share it: each one adds its part when it starts and
// takes it out when it stops, and the flows of the other one go on. They have
// to be given the same Options.Backend, Options.Bypass and
// Options.UDPBypassPorts, and a redirection carries one listener and one
// socket, a second ServeListener or a second ServePacket fails while the
// first one runs.
//
// The redirected datagrams have to reach the socket and its answers have to
// leave from the address the clients sent to: it is opened on ListenAddr as
// well, or on the same address with a port of the caller. Unlike a listener,
// it must not be bound to every address where ListenAddr is 127.0.0.1. The
// socket may be wrapped, as long as LocalAddr and ReadFrom report the UDP
// addresses of the socket underneath, the destination a client asked for is
// looked up with them.
//
// ServePacket always closes pc before it returns, and h is done with every
// flow by then. It returns nil when ctx is done. When the socket is closed
// under it, it takes its part of the rules out and returns an error that
// wraps net.ErrClosed, unless ctx is done as well.
//
// Not every machine can redirect its UDP traffic. On Linux the kernel has to
// tell where a redirected datagram was meant to go, which takes its connection
// tracking over netlink, the nf_conntrack_netlink module. ServePacket changes
// nothing on a kernel without it and returns an error that wraps
// errors.ErrUnsupported, and so do Serve and ServeListener with Options.UDP.
func ServePacket(ctx context.Context, pc net.PacketConn, h flow.Handler, opts Options) error {
	defer pc.Close()

	if err := redirect.CheckPrivileges(); err != nil {
		return err
	}
	if err := redirect.CheckPacketAddr(pc.LocalAddr()); err != nil {
		return err
	}
	return serve(ctx, h, opts, nil, pc)
}

// serve redirects the traffic of the machine to the captures of one call until
// ctx is done: the connections to ln and the datagrams to pc, one of the two
// may be nil and that part of the traffic is left alone then.
func serve(ctx context.Context, h flow.Handler, opts Options, ln net.Listener, pc net.PacketConn) error {
	if h == nil {
		return errors.New("tproxy: nil handler")
	}
	var ports redirect.Ports
	if ln != nil {
		ports.TCP = portOf(ln.Addr())
	}
	if pc != nil {
		ports.UDP = portOf(pc.LocalAddr())
	}
	var dnsConn net.PacketConn
	if opts.DNS && pc == nil {
		var err error
		dnsConn, err = net.ListenPacket("udp", redirect.ListenAddr)
		if err != nil {
			return fmt.Errorf("failed to listen for DNS: %w", err)
		}
		defer dnsConn.Close()
		ports.DNS = portOf(dnsConn.LocalAddr())
	}

	// Every socket is open by now, what is redirected from here on waits in
	// them until its capture has started.
	rules, joined, err := machine.join(opts, ports)
	if err != nil {
		return err
	}
	opts.logf("using the %s redirect backend", redirect.Name(opts.Backend))

	// The captures stop after the rules are gone, not when ctx is done. A
	// connection that is redirected while the proxy shuts down still has to
	// find its listener, and a caller that never cancels ctx must not be left
	// with the captures of a call that failed.
	serveCtx, stopServing := context.WithCancel(context.WithoutCancel(ctx))
	relays := &relayGroup{ctx: serveCtx, failed: make(chan error, 3)}
	// Nothing reads the listener and the socket of the caller any more once
	// the call returns, and the handler is done with every flow.
	defer relays.wait()
	defer stopServing()
	// lost is why the rules were removed under the call, when they were.
	var lost error
	// The rules go first.
	defer func() {
		removed, err := machine.leave(joined)
		if lost == nil {
			// The call may be on its way out for a reason of its own.
			select {
			case lost = <-joined.lost:
				opts.logf("the traffic is no longer redirected: %v", lost)
			default:
			}
		}
		switch {
		case lost != nil:
			// It was reported with what became of the rules.
		case err != nil:
			opts.logf("failed to remove the rules: %v", err)
			opts.logf("run with -clean to remove them again")
		case removed:
			opts.logf("the rules have been removed")
		default:
			opts.logf("the rules of this capture have been removed, the rest of the traffic stays redirected")
		}
	}()

	if ln != nil {
		tcp := &capture.TCP{
			Handler:             h,
			OriginalDestination: rules.OriginalDestination,
			AnswerTimeout:       opts.AnswerTimeout,
			Logger:              opts.Logger,
		}
		relays.start("TCP", func(ctx context.Context) error { return tcp.Serve(ctx, ln) })
	}
	if pc != nil {
		udp := &capture.Packet{
			Handler:     h,
			Flow:        rules.PacketFlow,
			MaxSessions: opts.MaxUDPSessions,
			QueueLen:    opts.SessionQueueLen,
			Logger:      opts.Logger,
		}
		relays.start("UDP", func(ctx context.Context) error { return udp.Serve(ctx, pc) })
	}
	switch {
	case dnsConn == nil:
	case joined.ports.DNS == 0:
		// A call that started earlier captures the queries already.
		dnsConn.Close()
		opts.logf("DNS is already captured")
	default:
		queries := &capture.Packet{
			Handler:      h,
			Flow:         rules.PacketFlow,
			FallbackPort: 53,
			MaxSessions:  opts.MaxUDPSessions,
			QueueLen:     opts.SessionQueueLen,
			Logger:       opts.Logger,
		}
		relays.start("DNS", func(ctx context.Context) error { return queries.Serve(ctx, dnsConn) })
		opts.logf("capturing DNS on %s", dnsConn.LocalAddr())
	}

	if ln != nil {
		if pc != nil {
			opts.logf("capturing UDP on %s", pc.LocalAddr())
		}
		opts.logf("all traffic is redirected to %s", ln.Addr())
	} else {
		opts.logf("the UDP traffic is redirected to %s", pc.LocalAddr())
	}

	select {
	case <-ctx.Done():
	case err := <-relays.failed:
		// A caller that is done may close its listener as it cancels ctx, the
		// capture that stops over it did not fail then.
		if ctx.Err() == nil {
			opts.logf("shutting down, %v", err)
			return err
		}
	case lost = <-joined.lost:
		opts.logf("shutting down, the traffic is no longer redirected: %v", lost)
		return fmt.Errorf("the traffic is no longer redirected: %w", lost)
	}
	opts.logf("shutting down")
	return nil
}

// relayGroup runs the captures of a call and reports the first one that
// stops on its own.
type relayGroup struct {
	ctx     context.Context
	failed  chan error
	running sync.WaitGroup
}

// wait returns once every relay has stopped, their context has to be done.
func (g *relayGroup) wait() {
	g.running.Wait()
}

func (g *relayGroup) start(name string, serve func(ctx context.Context) error) {
	g.running.Add(1)
	go func() {
		defer g.running.Done()
		// A capture returns nil when it stops because its context is done.
		if err := serve(g.ctx); err != nil {
			select {
			case g.failed <- fmt.Errorf("the %s capture stopped: %w", name, err):
			default:
			}
		}
	}()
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
