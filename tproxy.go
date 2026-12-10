// Package tproxy captures a machine's IPv4 traffic with the packet filter of the system, a redirect backend, and hands every connection and every UDP session to a flow.Handler as the flows of package flow, putting the system back the way it was when it stops.
//
// Open installs the capture and Serve serves its flows.
// A flow.Mux dispatches the flows by network and destination to the handlers of packages handler/tcp, handler/udp and handler/dns, or to handlers of the caller.
// The connections a handler opens have to stay out of the redirection: package bypass opens them.
package tproxy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/tproxy/flow"
	"github.com/wzshiming/tproxy/internal/capture"
	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/redirect"
)

// ListenAddr is the address Open listens on when Config.Listen is empty, with a port the system picks: the loopback interface, and every address of the machine on Windows.
const ListenAddr = redirect.ListenAddr

// Backends returns the names of the redirect backends Config.Backend may name, the one of the platform among them.
func Backends() []string {
	return redirect.Backends()
}

// DefaultBackend is the redirect backend of the platform, the one an empty Config.Backend selects: "pf" on macOS, "iptables" on Linux and "windivert" on Windows.
const DefaultBackend = redirect.DefaultBackend

// ErrUnsupported reports a machine that cannot redirect what was asked, such as the UDP traffic on a Linux kernel without nf_conntrack_netlink.
var ErrUnsupported = errors.ErrUnsupported

// Config describes the capture to open.
type Config struct {
	// Backend is the redirect backend that captures the traffic, one of Backends; empty is DefaultBackend.
	Backend string
	// Listen is the address the listener and the UDP socket of the capture are opened on; empty is ListenAddr.
	// The redirected traffic has to reach it: it is the host of ListenAddr with a port of the caller, or every address on Unix without UDP.
	Listen string
	// UDP captures the UDP traffic as well.
	UDP bool
	// DNS captures the DNS queries, the UDP datagrams to port 53, even when the rest of the UDP traffic is not; it is unused with UDP, which captures them anyway.
	// They are served as "udp" flows to port 53, which a flow.Mux serves with the pattern ":53".
	// Where the backend cannot tell the server a query was sent to, on a Linux kernel without nf_conntrack_netlink, the target of its flow is 0.0.0.0:53 and the handler answers it from a server of its own.
	DNS bool
	// Bypass lists the destinations never redirected; empty redirects every destination.
	// DefaultConfig sets it to the reserved ranges, such as 10.0.0.0/8, 127.0.0.0/8 and 192.168.0.0/16.
	Bypass []netip.Prefix
	// UDPBypassPorts are the UDP ports never redirected; empty redirects every port.
	// DefaultConfig sets them to 67, 68, 137, 138, 1900 and 5353, the DHCP, NetBIOS, SSDP and mDNS traffic of the local network.
	UDPBypassPorts []int
}

// DefaultConfig returns the Config of the default capture: TCP only, through DefaultBackend, leaving the reserved ranges and the UDP ports of the local network alone.
// Each call returns lists of its own, the caller is free to change them.
func DefaultConfig() Config {
	whitelist := cidr.Whitelist()
	bypass := make([]netip.Prefix, len(whitelist))
	for i, s := range whitelist {
		bypass[i] = netip.MustParsePrefix(s)
	}
	return Config{
		Bypass:         bypass,
		UDPBypassPorts: slices.Clone(redirect.DefaultBypassPorts),
	}
}

func (cfg Config) listenAddr() string {
	if cfg.Listen == "" {
		return ListenAddr
	}
	return cfg.Listen
}

// bypassRoutes returns Bypass in the form of the redirect backends.
func (cfg Config) bypassRoutes() []string {
	routes := make([]string, len(cfg.Bypass))
	for i, p := range cfg.Bypass {
		routes[i] = p.String()
	}
	return routes
}

// Capture is an open capture: until it is closed, the rules of the machine redirect its traffic to the listener and sockets of the Capture.
type Capture struct {
	// Backend is the name of the redirect backend that captures the traffic.
	Backend string

	ln net.Listener
	// pc is the socket of the UDP traffic, nil without Config.UDP.
	pc net.PacketConn
	// dns is the socket of the DNS queries, nil without Config.DNS or with Config.UDP.
	dns   net.PacketConn
	rules redirect.Redirector

	served    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

// Open redirects the traffic of the machine that cfg describes to a listener and sockets of its own, which wait for Serve to serve their flows.
// A machine has one set of rules, so Open fails while another Capture is open.
// Close, or Serve, removes the rules; those of a process that died without either are removed by Clean, or by the next Open.
func Open(ctx context.Context, cfg Config) (*Capture, error) {
	if err := redirect.CheckPrivileges(); err != nil {
		return nil, fmt.Errorf("tproxy: %w", err)
	}
	return open(ctx, cfg)
}

// open is Open without the check of the privileges, which tests of fake rules do not need.
func open(ctx context.Context, cfg Config) (_ *Capture, err error) {
	c := &Capture{Backend: redirect.Name(cfg.Backend)}
	defer func() {
		if err != nil {
			c.closeSockets()
		}
	}()

	var lc net.ListenConfig
	listen := cfg.listenAddr()
	if c.ln, err = lc.Listen(ctx, "tcp", listen); err != nil {
		return nil, fmt.Errorf("tproxy: listen on %s: %w", listen, err)
	}
	if err := redirect.CheckListenAddr(c.ln.Addr()); err != nil {
		return nil, fmt.Errorf("tproxy: %w", err)
	}
	ports := redirect.Ports{TCP: portOf(c.ln.Addr())}
	switch {
	case cfg.UDP:
		if c.pc, err = lc.ListenPacket(ctx, "udp", listen); err != nil {
			return nil, fmt.Errorf("tproxy: listen for UDP on %s: %w", listen, err)
		}
		if err := redirect.CheckPacketAddr(c.pc.LocalAddr()); err != nil {
			return nil, fmt.Errorf("tproxy: %w", err)
		}
		ports.UDP = portOf(c.pc.LocalAddr())
	case cfg.DNS:
		if c.dns, err = lc.ListenPacket(ctx, "udp", ListenAddr); err != nil {
			return nil, fmt.Errorf("tproxy: listen for DNS on %s: %w", ListenAddr, err)
		}
		ports.DNS = portOf(c.dns.LocalAddr())
	}

	// Every socket is open by now: what is redirected from here on waits in them for Serve.
	if c.rules, err = machine.install(cfg, ports); err != nil {
		return nil, err
	}
	return c, nil
}

// Close removes the rules, putting the system back the way it was, and closes the listener and sockets of c, ending a Serve of c; it reports the rules it could not remove, and is safe to call more than once.
func (c *Capture) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = machine.remove(c.rules)
		c.closeSockets()
	})
	return c.closeErr
}

func (c *Capture) closeSockets() {
	if c.ln != nil {
		c.ln.Close()
	}
	for _, pc := range []net.PacketConn{c.pc, c.dns} {
		if pc != nil {
			pc.Close()
		}
	}
}

// Clean removes the rules left over by a run of cfg.Backend that did not shut down cleanly.
func Clean(cfg Config) error {
	if err := redirect.CheckPrivileges(); err != nil {
		return fmt.Errorf("tproxy: %w", err)
	}
	if err := redirect.Clean(cfg.Backend, cfg.bypassRoutes()); err != nil {
		return fmt.Errorf("tproxy: %w", err)
	}
	return nil
}

// Options tunes Serve.
type Options struct {
	// AnswerTimeout is how long a handler may leave a TCP flow neither accepted nor rejected before Serve rejects it and ends its ctx; 0 means 30s.
	AnswerTimeout time.Duration
	// MaxUDPSessions is how many UDP sessions, one for each socket of a client, may be live at once; one more ends the session whose last datagram is the oldest.
	// 0 means 4096, a negative value no limit.
	MaxUDPSessions int
	// SessionQueueLen is how many datagrams a UDP session holds for its handler; a datagram arriving at a full queue is dropped. 0 means 128.
	SessionQueueLen int
	// Logger reports what happens; nil reports nothing.
	Logger *log.Logger
}

func (o Options) logf(format string, args ...any) {
	if o.Logger != nil {
		o.Logger.Printf(format, args...)
	}
}

// Serve hands each TCP connection and UDP session c captures to handler until ctx ends or a capture of c stops, as when c is closed under it, and always closes c, removing its rules.
// A nil handler refuses every flow: TCP with a reset, UDP by dropping its datagrams.
// Before returning it waits for every ServeFlow to return. It returns ctx.Err() once ctx ends, and an error that wraps net.ErrClosed when c is closed under it.
// A Capture is served once: a second Serve of it fails at once and leaves it alone.
func Serve(ctx context.Context, c *Capture, handler flow.Handler, opts Options) error {
	if !c.served.CompareAndSwap(false, true) {
		return errors.New("tproxy: the Capture is served already")
	}
	if handler == nil {
		handler = flow.RejectHandler()
	}

	// The captures stop after the rules are gone, not when ctx ends: a connection redirected while Serve returns still has to find its listener.
	serveCtx, stopServing := context.WithCancel(context.WithoutCancel(ctx))
	relays := &relayGroup{ctx: serveCtx, failed: make(chan error, 3)}
	defer relays.wait()
	defer stopServing()
	defer func() {
		if err := c.Close(); err != nil {
			opts.logf("failed to remove the rules: %v", err)
			opts.logf("run with -clean to remove them again")
		} else {
			opts.logf("the rules have been removed")
		}
	}()

	opts.logf("using the %s redirect backend", c.Backend)
	tcp := &capture.TCP{
		Handler:             handler,
		OriginalDestination: c.rules.OriginalDestination,
		AnswerTimeout:       opts.AnswerTimeout,
		Logger:              opts.Logger,
	}
	relays.start("TCP", func(ctx context.Context) error { return tcp.Serve(ctx, c.ln) })
	for _, s := range []struct {
		name     string
		pc       net.PacketConn
		fallback uint16
	}{{"UDP", c.pc, 0}, {"DNS", c.dns, 53}} {
		if s.pc == nil {
			continue
		}
		udp := &capture.Packet{
			Handler:      handler,
			Flow:         c.rules.PacketFlow,
			FallbackPort: s.fallback,
			MaxSessions:  opts.MaxUDPSessions,
			QueueLen:     opts.SessionQueueLen,
			Logger:       opts.Logger,
		}
		pc := s.pc
		relays.start(s.name, func(ctx context.Context) error { return udp.Serve(ctx, pc) })
		opts.logf("capturing %s on %s", s.name, pc.LocalAddr())
	}
	opts.logf("all traffic is redirected to %s", c.ln.Addr())

	select {
	case <-ctx.Done():
		opts.logf("shutting down")
		return ctx.Err()
	case err := <-relays.failed:
		// A caller that is done may close c as it cancels ctx: the capture that stops over it did not fail then.
		if ctx.Err() != nil {
			opts.logf("shutting down")
			return ctx.Err()
		}
		opts.logf("shutting down, %v", err)
		return err
	}
}

// relayGroup runs the captures of a call and reports the first one that stops on its own.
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
			case g.failed <- fmt.Errorf("tproxy: the %s capture stopped: %w", name, err):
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
