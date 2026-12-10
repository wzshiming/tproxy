// Package tproxy captures a machine's IPv4 and IPv6 traffic with the packet filter of the system, a redirect backend, and hands every connection and every UDP session to a flow.Handler as the flows of package flow, putting the system back the way it was when it stops.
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
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
//
// The IPv6 traffic is captured along with the IPv4 traffic, through a listener and sockets of its own and rules of its own: on the IPv6 loopback address, ::1, with the port of Listen, or on every address when Listen is on every address.
// Only the IPv4 traffic is captured on a machine without IPv6, and where the backend cannot redirect the IPv6 traffic, as the iptables backend without ip6tables. Serve logs it.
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
	// Where the backend cannot tell the server a query was sent to, on a Linux kernel without nf_conntrack_netlink, the target of its flow is 0.0.0.0:53, or [::]:53 for an IPv6 query, and the handler answers it from a server of its own.
	DNS bool
	// Bypass lists the destinations never redirected; empty redirects every destination.
	// DefaultConfig sets it to the reserved ranges, such as 10.0.0.0/8, 127.0.0.0/8, 192.168.0.0/16, fc00::/7 and fe80::/10.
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

// Capture is an open capture: until it is closed, the rules of the machine redirect its traffic to the listener and sockets of the Capture, those of the family of the traffic.
type Capture struct {
	// Backend is the name of the redirect backend that captures the traffic.
	Backend string

	// v4 captures the IPv4 traffic and v6 the IPv6 traffic, v6 is nil where the machine or the backend has no IPv6.
	v4, v6 *familyCapture

	served    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

// familyCapture is the listener, the sockets and the rules of the traffic of one address family.
type familyCapture struct {
	family redirect.Family
	ln     net.Listener
	// pc is the socket of the UDP traffic, nil without Config.UDP.
	pc net.PacketConn
	// dns is the socket of the DNS queries, nil without Config.DNS or with Config.UDP.
	dns   net.PacketConn
	rules redirect.Redirector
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
func open(ctx context.Context, cfg Config) (*Capture, error) {
	c := &Capture{Backend: redirect.Name(cfg.Backend)}
	var err error
	if c.v4, err = openFamily(ctx, cfg, redirect.IPv4); err != nil {
		return nil, err
	}
	if c.v6, err = openFamily(ctx, cfg, redirect.IPv6); err != nil {
		if !noIPv6(err) {
			c.Close()
			return nil, err
		}
		c.v6 = nil
	}
	return c, nil
}

// noIPv6 reports whether err is why the IPv6 traffic cannot be captured at all: a machine without IPv6, or with it turned off, cannot open a socket on it, and a backend may not redirect it.
func noIPv6(err error) bool {
	return errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EPROTONOSUPPORT)
}

// openFamily opens the listener and sockets of cfg for the traffic of family, and redirects that traffic to them.
func openFamily(ctx context.Context, cfg Config, family redirect.Family) (*familyCapture, error) {
	f := &familyCapture{family: family}
	if err := f.openSockets(ctx, cfg); err != nil {
		f.closeSockets()
		return nil, err
	}
	// Every socket is open by now: what is redirected from here on waits in them for Serve.
	ports := redirect.Ports{TCP: portOf(f.ln.Addr())}
	if f.pc != nil {
		ports.UDP = portOf(f.pc.LocalAddr())
	}
	if f.dns != nil {
		ports.DNS = portOf(f.dns.LocalAddr())
	}
	var err error
	if f.rules, err = machine.install(cfg, family, ports); err != nil {
		f.closeSockets()
		return nil, err
	}
	return f, nil
}

// openSockets opens the listener and sockets of cfg on the addresses of the family.
func (f *familyCapture) openSockets(ctx context.Context, cfg Config) (err error) {
	var lc net.ListenConfig
	// Each family has sockets of its own, those of the other family must not take its traffic.
	suffix := "4"
	if f.family == redirect.IPv6 {
		suffix = "6"
	}
	listen, dns := f.addr(cfg.listenAddr()), f.addr(ListenAddr)
	if f.ln, err = lc.Listen(ctx, "tcp"+suffix, listen); err != nil {
		return fmt.Errorf("tproxy: listen on %s: %w", listen, err)
	}
	if err := redirect.CheckListenAddr(f.family, f.ln.Addr()); err != nil {
		return fmt.Errorf("tproxy: %w", err)
	}
	switch {
	case cfg.UDP:
		if f.pc, err = lc.ListenPacket(ctx, "udp"+suffix, listen); err != nil {
			return fmt.Errorf("tproxy: listen for UDP on %s: %w", listen, err)
		}
		if err := redirect.CheckPacketAddr(f.family, f.pc.LocalAddr()); err != nil {
			return fmt.Errorf("tproxy: %w", err)
		}
	case cfg.DNS:
		if f.dns, err = lc.ListenPacket(ctx, "udp"+suffix, dns); err != nil {
			return fmt.Errorf("tproxy: listen for DNS on %s: %w", dns, err)
		}
	}
	return nil
}

// addr returns the address the sockets of the family are opened on for addr, an IPv4 address with its port. The IPv6 sockets are opened on every address for every address, and on the IPv6 loopback address, ::1, otherwise.
func (f *familyCapture) addr(addr string) string {
	if f.family != redirect.IPv6 {
		return addr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		// The IPv4 socket fails on it as well.
		return addr
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		return net.JoinHostPort("::", port)
	}
	return net.JoinHostPort("::1", port)
}

// Close removes the rules, putting the system back the way it was, and closes the listener and sockets of c, ending a Serve of c; it reports the rules it could not remove, and is safe to call more than once.
func (c *Capture) Close() error {
	c.closeOnce.Do(func() {
		var errs []error
		for _, f := range c.families() {
			errs = append(errs, machine.remove(f.rules))
			f.closeSockets()
		}
		c.closeErr = errors.Join(errs...)
	})
	return c.closeErr
}

// families returns the captures of the families of c.
func (c *Capture) families() []*familyCapture {
	var families []*familyCapture
	for _, f := range []*familyCapture{c.v4, c.v6} {
		if f != nil {
			families = append(families, f)
		}
	}
	return families
}

func (f *familyCapture) closeSockets() {
	if f.ln != nil {
		f.ln.Close()
	}
	for _, pc := range []net.PacketConn{f.pc, f.dns} {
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
	relays := &relayGroup{ctx: serveCtx, failed: make(chan error, 6)}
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
	if c.v6 == nil {
		opts.logf("only the IPv4 traffic is captured, the machine or the %s redirect backend has no IPv6", c.Backend)
	}
	var listeners []string
	for _, f := range c.families() {
		f.serve(relays, handler, opts)
		listeners = append(listeners, f.ln.Addr().String())
	}
	opts.logf("all traffic is redirected to %s", strings.Join(listeners, " and "))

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

// serve starts the captures of the listener and sockets of f.
func (f *familyCapture) serve(relays *relayGroup, handler flow.Handler, opts Options) {
	// The captures of the IPv4 traffic keep the names they had before there was IPv6.
	prefix := ""
	if f.family == redirect.IPv6 {
		prefix = "IPv6 "
	}
	tcp := &capture.TCP{
		Handler:             handler,
		OriginalDestination: f.rules.OriginalDestination,
		AnswerTimeout:       opts.AnswerTimeout,
		Logger:              opts.Logger,
	}
	relays.start(prefix+"TCP", func(ctx context.Context) error { return tcp.Serve(ctx, f.ln) })
	for _, s := range []struct {
		name     string
		pc       net.PacketConn
		fallback uint16
	}{{"UDP", f.pc, 0}, {"DNS", f.dns, 53}} {
		if s.pc == nil {
			continue
		}
		udp := &capture.Packet{
			Handler:      handler,
			Flow:         f.rules.PacketFlow,
			FallbackPort: s.fallback,
			MaxSessions:  opts.MaxUDPSessions,
			QueueLen:     opts.SessionQueueLen,
			Logger:       opts.Logger,
		}
		pc := s.pc
		relays.start(prefix+s.name, func(ctx context.Context) error { return udp.Serve(ctx, pc) })
		opts.logf("capturing %s%s on %s", prefix, s.name, pc.LocalAddr())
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
