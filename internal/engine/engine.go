// Package engine is the capture of package tproxy: it opens the listener, the sockets and the redirect rules of each address family, serves their flows with the captures of package capture, and removes the rules once it stops.
package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/handler/udp"
	"github.com/wzshiming/netflow/sniff"
	"github.com/wzshiming/tproxy/bypass"
	"github.com/wzshiming/tproxy/internal/capture"
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect"
	"github.com/wzshiming/netflow/rule"
)

// Config is tproxy.Config, see there.
type Config struct {
	Backend string
	Listen  string
	Rules   []rule.Rule
	Sets    rule.Sets
	Mark    mark.Mark
}

// resolved returns cfg with the sets its rules name resolved, see rule.Resolve, and no Sets; it reports why cfg cannot be opened.
func (cfg Config) resolved() (Config, error) {
	if err := rule.Check(cfg.Rules, cfg.Sets); err != nil {
		return Config{}, fmt.Errorf("tproxy: %w", err)
	}
	if err := cfg.Mark.Check(); err != nil {
		return Config{}, fmt.Errorf("tproxy: %w", err)
	}
	rules, err := rule.Resolve(cfg.Rules, cfg.Sets)
	if err != nil {
		return Config{}, fmt.Errorf("tproxy: %w", err)
	}
	cfg.Rules, cfg.Sets = rules, nil
	return cfg, nil
}

// captures reports whether a rule of cfg captures the traffic of network.
func (cfg Config) captures(network rule.Network) bool {
	return rule.Captures(cfg.Rules, network)
}

// packetTargets returns the destination ports the UDP sockets of cfg are opened for, one socket for each: the port of the rules that capture the datagrams to a single port, whose destination is known by that port where the backend cannot tell it, and 0 for the other rules, which come first.
func (cfg Config) packetTargets() []uint16 {
	var targets []uint16
	for _, r := range cfg.Rules {
		if !r.Network.Matches(rule.UDP) || !r.Action.Captures() {
			continue
		}
		target := r.Single()
		if slices.Contains(targets, target) {
			continue
		}
		if target == 0 {
			targets = slices.Insert(targets, 0, 0)
		} else {
			targets = append(targets, target)
		}
	}
	return targets
}

// of returns cfg for the traffic of family, see rule.Of.
func (cfg Config) of(family redirect.Family) Config {
	cfg.Rules = rule.Of(cfg.Rules, family == redirect.IPv6)
	return cfg
}

func (cfg Config) listenAddr() string {
	if cfg.Listen == "" {
		return redirect.ListenAddr
	}
	return cfg.Listen
}

// Capture is an open capture: until it is closed, the rules of the machine redirect its traffic to the listener and sockets of the Capture, those of the family of the traffic.
type Capture struct {
	// Backend is the name of the redirect backend that captures the traffic.
	Backend string

	// mut guards what follows: Update and Close change it while Serve serves.
	mut sync.Mutex
	// cfg is the Config of the rules that are installed, resolved, see Config.resolved.
	cfg Config
	// v4 captures the IPv4 traffic and v6 the IPv6 traffic, either is nil when no rule captures the traffic of its family, and v6 where the machine or the backend has no IPv6.
	v4, v6 *familyCapture
	// noIPv6 is set when the IPv6 traffic would be captured but the machine or the backend has no IPv6.
	noIPv6 bool
	// serving is what Serve serves the sockets with, nil until it starts: the sockets an Update opens are served with it as well.
	serving  *serving
	closed   bool
	closeErr error

	served atomic.Bool
}

// serving is what the sockets of a Capture are served with.
type serving struct {
	relays  *relayGroup
	handler netflow.Handler
	opts    Options
}

// familyCapture is the listener, the sockets and the rules of the traffic of one address family.
type familyCapture struct {
	family redirect.Family
	sockets
	rules redirect.Redirector
	// installed are the rules rules redirect with.
	installed redirect.Rules
	// matcher matches the rules of the family, see Config.of, when one of them has a name the flows carry, rejects traffic or sniffs; nil otherwise, see setMatcher. An Update changes them while the flows are served.
	matcher atomic.Pointer[rule.Matcher]
	// direct serves the flows the rules let through that the backends captured all the same, for the rules that sniff, see rule.Kernel: it relays them to their target with the sockets of package bypass.
	direct netflow.Handler
	// handler serves the flows of every socket of the family once it is served, see handlerOf.
	handler netflow.Handler
	// stops ends the captures of the sockets that are served, by socket.
	stops map[io.Closer]func()
}

// sockets are the listener and the sockets of the traffic of a family.
type sockets struct {
	// ln is the listener of the TCP traffic, nil when no rule captures it.
	ln net.Listener
	// packets are the sockets of the UDP traffic, one for each of Config.packetTargets.
	packets []packetSocket
}

// packetSocket is a socket of the UDP traffic.
type packetSocket struct {
	pc net.PacketConn
	// target is the destination port of every datagram the socket receives, 0 when they are sent to any port.
	target uint16
}

// Open redirects the traffic of the machine that cfg describes to a listener and sockets of its own, which wait for Serve to serve their flows.
// A machine has one set of rules, so Open fails while another Capture is open.
// Close, or Serve, removes the rules; those of a process that died without either are removed by Clean, or by the next Open.
func Open(ctx context.Context, cfg Config) (*Capture, error) {
	// A Config that cannot be opened is refused before the privileges are needed.
	if _, err := cfg.resolved(); err != nil {
		return nil, err
	}
	if err := redirect.CheckPrivileges(); err != nil {
		return nil, fmt.Errorf("tproxy: %w", err)
	}
	return open(ctx, cfg)
}

// open is Open without the check of the privileges, which tests of fake rules do not need.
func open(ctx context.Context, cfg Config) (*Capture, error) {
	cfg, err := cfg.resolved()
	if err != nil {
		return nil, err
	}
	c := &Capture{Backend: redirect.Name(cfg.Backend), cfg: cfg}
	if c.v4, err = openFamily(ctx, cfg, redirect.IPv4); err != nil {
		return nil, err
	}
	if c.v6, err = openFamily(ctx, cfg, redirect.IPv6); err != nil {
		if !noIPv6(err) {
			c.Close()
			return nil, err
		}
		c.v6, c.noIPv6 = nil, true
	}
	if len(c.families()) == 0 {
		return nil, errNothingCaptured
	}
	return c, nil
}

// errNothingCaptured is why rules that capture none of the traffic the machine has are refused.
var errNothingCaptured = errors.New("tproxy: no rule captures the traffic of a family the machine has")

// noIPv6 reports whether err is why the IPv6 traffic cannot be captured at all: a machine without IPv6, or with it turned off, cannot open a socket on it, and a backend may not redirect it.
func noIPv6(err error) bool {
	return errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EPROTONOSUPPORT)
}

// openFamily opens the listener and sockets of cfg for the traffic of family, and redirects that traffic to them. It opens nothing and returns nil when no rule captures the traffic of family.
func openFamily(ctx context.Context, cfg Config, family redirect.Family) (*familyCapture, error) {
	cfg = cfg.of(family)
	if !cfg.captures(rule.TCP) && !cfg.captures(rule.UDP) {
		return nil, nil
	}
	f := &familyCapture{family: family, direct: directHandler(cfg.Mark)}
	s, opened, err := openSockets(ctx, cfg, family, sockets{})
	if err != nil {
		closeAll(opened)
		return nil, err
	}
	f.sockets = s
	f.setMatcher(cfg.Rules)
	f.installed = s.redirectRules(cfg, family)
	// Every socket is open by now: what is redirected from here on waits in them for Serve.
	if f.rules, err = machine.install(cfg, family, f.installed); err != nil {
		closeAll(opened)
		return nil, err
	}
	return f, nil
}

// redirectRules returns the rules of the backends of cfg for the traffic of f, see Config.of, which redirect to the listener and the sockets of f.
func (f *familyCapture) redirectRules(cfg Config) redirect.Rules {
	return f.sockets.redirectRules(cfg, f.family)
}

// redirectRules returns the rules of the backends of cfg for the traffic of family, see Config.of, which redirect to the listener and the sockets of s.
func (s sockets) redirectRules(cfg Config, family redirect.Family) redirect.Rules {
	cfg = cfg.of(family)
	kernel := rule.Kernel(cfg.Rules)
	rules := make(redirect.Rules, 0, len(kernel))
	for _, r := range kernel {
		for _, network := range r.Network.Networks() {
			to := 0
			switch {
			case r.Action == rule.Pass:
			case network == rule.TCP:
				to = portOf(s.ln.Addr())
			case network == rule.UDP:
				target := r.Single()
				for _, p := range s.packets {
					if p.target == target {
						to = portOf(p.pc.LocalAddr())
					}
				}
			}
			rules = append(rules, redirect.Rule{Network: string(network), Ports: r.Ports, Destinations: r.Destinations, Local: r.Local, SourcePorts: r.SourcePorts, Sources: r.Sources, To: to})
		}
	}
	return rules
}

// openSockets returns the listener and sockets of cfg, see Config.of, on the addresses of family: those of reuse that cfg needs, and new ones for the rest, which opened holds, the ones that are open when it fails as well.
func openSockets(ctx context.Context, cfg Config, family redirect.Family, reuse sockets) (s sockets, opened []io.Closer, err error) {
	var lc net.ListenConfig
	// Each family has sockets of its own, those of the other family must not take its traffic.
	suffix := "4"
	if family == redirect.IPv6 {
		suffix = "6"
	}
	listen := familyAddr(family, cfg.listenAddr())
	if cfg.captures(rule.TCP) {
		s.ln = reuse.ln
		if s.ln == nil {
			if s.ln, err = lc.Listen(ctx, "tcp"+suffix, listen); err != nil {
				return s, opened, fmt.Errorf("tproxy: listen on %s: %w", listen, err)
			}
			opened = append(opened, s.ln)
			if err := redirect.CheckListenAddr(family, s.ln.Addr()); err != nil {
				return s, opened, fmt.Errorf("tproxy: %w", err)
			}
		}
	}
	for _, target := range cfg.packetTargets() {
		if i := slices.IndexFunc(reuse.packets, func(p packetSocket) bool { return p.target == target }); i >= 0 {
			s.packets = append(s.packets, reuse.packets[i])
			continue
		}
		if target != 0 {
			// The datagrams to a single port get a socket of their own even with the rest of the UDP traffic, on a port the system picks: the destination of what it receives is known by that port where the backend cannot tell it. A rule of the DNS queries usually comes before the rules that let the local networks through, where the server of the machine, of the local network or of a VPN such as the 100.100.100.100 of Tailscale usually is.
			addr := familyAddr(family, redirect.ListenAddr)
			pc, err := lc.ListenPacket(ctx, "udp"+suffix, addr)
			if err != nil {
				return s, opened, fmt.Errorf("tproxy: listen for UDP to port %d on %s: %w", target, addr, err)
			}
			opened = append(opened, pc)
			s.packets = append(s.packets, packetSocket{pc: pc, target: target})
			continue
		}
		pc, err := lc.ListenPacket(ctx, "udp"+suffix, listen)
		if err != nil {
			return s, opened, fmt.Errorf("tproxy: listen for UDP on %s: %w", listen, err)
		}
		opened = append(opened, pc)
		s.packets = append(s.packets, packetSocket{pc: pc})
		if err := redirect.CheckPacketAddr(family, pc.LocalAddr()); err != nil {
			return s, opened, fmt.Errorf("tproxy: %w", err)
		}
	}
	return s, opened, nil
}

// closeAll closes every socket of sockets.
func closeAll(sockets []io.Closer) {
	for _, s := range sockets {
		s.Close()
	}
}

// addr returns the address the sockets of the family of f are opened on for addr, see familyAddr.
func (f *familyCapture) addr(addr string) string {
	return familyAddr(f.family, addr)
}

// familyAddr returns the address the sockets of family are opened on for addr, an IPv4 address with its port. The IPv6 sockets are opened on every address for every address, and on the IPv6 loopback address, ::1, otherwise.
func familyAddr(family redirect.Family, addr string) string {
	if family != redirect.IPv6 {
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
	c.mut.Lock()
	defer c.mut.Unlock()
	if c.closed {
		return c.closeErr
	}
	c.closed = true
	var errs []error
	for _, f := range c.families() {
		errs = append(errs, machine.remove(f.rules))
		f.closeSockets()
	}
	c.closeErr = errors.Join(errs...)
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

// setMatcher keeps the rules of f for the flows it serves when one of them has a name, rejects traffic or sniffs, see serveRules.
func (f *familyCapture) setMatcher(rules []rule.Rule) {
	if slices.ContainsFunc(rules, func(r rule.Rule) bool { return r.Name != "" || r.Action == rule.Reject || r.Sniffs() }) {
		f.matcher.Store(rule.NewMatcher(rules, nil))
	} else {
		f.matcher.Store(nil)
	}
}

// directHandler returns the handler that relays a flow to its target with the sockets of package bypass of m, which the redirection leaves alone.
func directHandler(m mark.Mark) netflow.Handler {
	d := &bypass.Dialer{Mark: m}
	l := &bypass.ListenConfig{Mark: m}
	mux := netflow.NewServeMux()
	mux.Handle("tcp", "", &tcp.Handler{DialContext: d.DialContext})
	mux.Handle("udp", "", &udp.Handler{ListenPacket: l.ListenPacket})
	return mux
}

// serveRules returns h with each flow served as the rule of f that matches it says, see ruleOf: the flow of a reject rule is rejected and never reaches h, the ctx of the flow of a capture rule carries its name, see rule.WithName.
// A flow whose rule depends on its protocol or its domain, see rule.Matcher.Find, is accepted and sniffed first, within timeout, by the sniff.Handler of netflow, and its ctx carries the domain found, see netflow.Domain. The backends capture such flows by their addresses and ports alone, see rule.Kernel: one the rules let through is relayed to its target, as if it had not been captured.
func (f *familyCapture) serveRules(h netflow.Handler, timeout time.Duration) netflow.Handler {
	serve := func(ctx context.Context, flow netflow.Flow, r rule.Rule, ok, sniffed, known bool) {
		switch {
		case ok && r.Action == rule.Reject:
			flow.Reject()
		case ok:
			if r.Name != "" {
				ctx = rule.WithName(ctx, r.Name)
			}
			h.ServeFlow(ctx, flow)
		case sniffed && known:
			// The flow of an unknown target has nowhere to be relayed to but the handler.
			f.direct.ServeFlow(ctx, flow)
		default:
			h.ServeFlow(ctx, flow)
		}
	}
	sniffer := &sniff.Handler{Timeout: timeout, Handler: netflow.HandlerFunc(func(ctx context.Context, flow netflow.Flow) {
		s := ctx.Value(sniffingKey{}).(sniffing)
		s.t.Protocol, s.t.Domain = rule.Protocol(sniff.ProtocolOf(ctx)), netflow.Domain(ctx)
		if s.t.Protocol == rule.AnyProtocol {
			// A flow that could not be read tells nothing either.
			s.t.Protocol = rule.Unknown
		}
		r, ok, _ := ruleOf(s.m, s.t, s.known)
		serve(ctx, flow, r, ok, true, s.known)
	})}
	return netflow.HandlerFunc(func(ctx context.Context, flow netflow.Flow) {
		m := f.matcher.Load()
		if m == nil {
			h.ServeFlow(ctx, flow)
			return
		}
		t, known := f.traffic(m, flow)
		r, ok, needs := ruleOf(m, t, known)
		if needs {
			sniffer.ServeFlow(context.WithValue(ctx, sniffingKey{}, sniffing{m, t, known}), flow)
			return
		}
		serve(ctx, flow, r, ok, false, known)
	})
}

// sniffingKey is the key of the sniffing of a flow in its ctx, which serveRules hands to the sniff.Handler and gets back with the flow sniffed.
type sniffingKey struct{}

// sniffing is the flow serveRules sniffs: the rules it is matched by, its traffic and whether its target is known, see ruleOf.
type sniffing struct {
	m     *rule.Matcher
	t     rule.Traffic
	known bool
}

// traffic returns the traffic of flow, which the rules of m match, and whether its target is known: a backend that could not tell it gives an unspecified address with the port of its socket.
func (f *familyCapture) traffic(m *rule.Matcher, flow netflow.Flow) (rule.Traffic, bool) {
	t := rule.Traffic{Network: rule.Network(flow.Network()), Dst: flow.Target(), Src: f.source(flow)}
	if t.Dst.Addr().IsUnspecified() {
		return t, false
	}
	if m.Local() {
		t.Local = isLocal(t.Dst.Addr())
	}
	return t, true
}

// ruleOf returns the rule of m that captured t, a capture or a reject rule, and whether it knows one, unless t is to be sniffed first, which sniff reports, see rule.Matcher.Find.
// The rules are matched again with the target of the flow, as the redirection did, and with what sniffing found. A flow whose target the backend could not tell, known false, is matched by its port, its source and what sniffing found, see rule.Matcher.OfPort: of the rules that may have taken it, a capture rule comes first, which leaves the doubt to the handler rather than reject a flow a capture rule may have taken, and a reject rule last.
// A flow that was captured just before an Update is served by the rules of the Update.
func ruleOf(m *rule.Matcher, t rule.Traffic, known bool) (r rule.Rule, ok, sniff bool) {
	if !known {
		return m.OfPort(t)
	}
	r, ok, sniff = m.Find(t)
	if !ok || !r.Action.Captures() {
		return rule.Rule{}, false, sniff
	}
	return r, true, false
}

// source returns the source of flow, the address and the port its client sends from: the backend tells it, see redirect.FlowSourcer, an invalid one when it does not know it, and the client of the flow is its source otherwise.
func (f *familyCapture) source(flow netflow.Flow) netip.AddrPort {
	s, ok := f.rules.(redirect.FlowSourcer)
	if !ok {
		return flow.Client()
	}
	src, ok := s.FlowSource(flow.Network(), flow.Client(), flow.Target())
	if !ok {
		return netip.AddrPort{}
	}
	return src
}

// isLocal reports whether addr is an address of the machine, which a Local rule matches. A test puts a fake in its place.
var isLocal = machineAddrs.contains

// machineAddrs are the addresses of the machine, see isLocal.
var machineAddrs = &localAddrs{list: net.InterfaceAddrs}

// localAddrsTTL is how long the addresses of the machine are taken for what they were when they were listed. Listing them asks the kernel about every interface, which takes longer than the rest of naming a flow many times over: they are listed at most once in that time, however many flows come. An address that is added or removed is known by the name of a flow that long after.
const localAddrsTTL = time.Second

// localAddrs are the addresses of the machine, listed again once they are older than localAddrsTTL.
type localAddrs struct {
	// list lists the addresses, net.InterfaceAddrs; now is the clock, time.Now when nil. A test puts fakes in their place.
	list func() ([]net.Addr, error)
	now  func() time.Time

	// listed are the addresses as they were last listed, nil before the first time.
	listed atomic.Pointer[addrSnapshot]
	// listing is held by the goroutine that lists the addresses, the others go by those listed before meanwhile, if there are any.
	listing sync.Mutex
}

// addrSnapshot are the addresses of the machine, unmapped, as they were listed at a time.
type addrSnapshot struct {
	addrs map[netip.Addr]struct{}
	at    time.Time
}

// contains reports whether addr is an address of the machine.
func (l *localAddrs) contains(addr netip.Addr) bool {
	_, ok := l.snapshot().addrs[addr.Unmap()]
	return ok
}

// snapshot returns the addresses of the machine, listing them again when they are too old. A goroutine that finds another listing them goes by the old ones, unless there are none yet.
func (l *localAddrs) snapshot() *addrSnapshot {
	now := l.clock()
	s := l.listed.Load()
	if s != nil && now.Sub(s.at) < localAddrsTTL {
		return s
	}
	if s != nil {
		if !l.listing.TryLock() {
			return s
		}
	} else {
		l.listing.Lock()
	}
	defer l.listing.Unlock()
	// Another goroutine may have listed them while this one waited.
	if s := l.listed.Load(); s != nil && now.Sub(s.at) < localAddrsTTL {
		return s
	}
	s = &addrSnapshot{addrs: map[netip.Addr]struct{}{}, at: now}
	// A machine whose addresses cannot be listed has none a rule could match, as before they were cached; it is asked again after localAddrsTTL.
	addrs, _ := l.list()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			s.addrs[p.Addr().Unmap()] = struct{}{}
		}
	}
	l.listed.Store(s)
	return s
}

func (l *localAddrs) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// closeSockets closes the listener and the sockets of f, the captures that serve them stop with an error that wraps net.ErrClosed.
func (f *familyCapture) closeSockets() {
	if f.ln != nil {
		f.ln.Close()
	}
	for _, s := range f.packets {
		s.pc.Close()
	}
}

// stop closes socket, a socket of f, and ends its capture if it is served without counting it as a capture that failed. The TCP connections that capture accepted go on.
func (f *familyCapture) stop(socket io.Closer) {
	if stop, ok := f.stops[socket]; ok {
		delete(f.stops, socket)
		stop()
		return
	}
	socket.Close()
}

// stopSockets stops every socket of f, see stop.
func (f *familyCapture) stopSockets() {
	if f.ln != nil {
		f.stop(f.ln)
	}
	for _, s := range f.packets {
		f.stop(s.pc)
	}
}

// Clean removes the rules left over by a run of the backend that did not shut down cleanly.
func Clean(backend string) error {
	if err := redirect.CheckPrivileges(); err != nil {
		return fmt.Errorf("tproxy: %w", err)
	}
	if err := redirect.Clean(backend); err != nil {
		return fmt.Errorf("tproxy: %w", err)
	}
	return nil
}

// Options is tproxy.Options, which converts to it, see there.
type Options struct {
	AnswerTimeout   time.Duration
	MaxUDPSessions  int
	SessionQueueLen int
	SniffTimeout    time.Duration
	Logger          flowlog.Logger
}

// logf logs with o.Logger, or with log.Default if it is nil or a nil *log.Logger, as package flowlog does.
func (o Options) logf(format string, args ...any) {
	flowlog.OrDefault(o.Logger).Println(fmt.Sprintf(format, args...))
}

// Serve hands each TCP connection and UDP session c captures to handler until ctx ends or a capture of c stops, as when c is closed under it, and always closes c, removing its rules.
// A nil handler refuses every flow: TCP with a reset, UDP by dropping its datagrams.
// Before returning it waits for every ServeFlow to return. It returns ctx.Err() once ctx ends, and an error that wraps net.ErrClosed when c is closed under it.
// A Capture is served once: a second Serve of it fails at once and leaves it alone.
func Serve(ctx context.Context, c *Capture, handler netflow.Handler, opts Options) error {
	if !c.served.CompareAndSwap(false, true) {
		return errors.New("tproxy: the Capture is served already")
	}
	if handler == nil {
		handler = netflow.RejectHandler()
	}
	opts.Logger = flowlog.OrDefault(opts.Logger)

	// The captures stop after the rules are gone, not when ctx ends: a connection redirected while Serve returns still has to find its listener.
	serveCtx, stopServing := context.WithCancel(context.WithoutCancel(ctx))
	relays := &relayGroup{ctx: serveCtx, failed: make(chan error, 1)}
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

	c.mut.Lock()
	if c.closed {
		c.mut.Unlock()
		return fmt.Errorf("tproxy: the Capture is closed: %w", net.ErrClosed)
	}
	opts.logf("using the %s redirect backend", c.Backend)
	if c.noIPv6 {
		opts.logf("only the IPv4 traffic is captured, the machine or the %s redirect backend has no IPv6", c.Backend)
	}
	c.serving = &serving{relays: relays, handler: handler, opts: opts}
	var listeners []string
	for _, f := range c.families() {
		f.serve(c.serving)
		if f.ln != nil {
			listeners = append(listeners, f.ln.Addr().String())
		}
	}
	c.mut.Unlock()
	if len(listeners) != 0 {
		opts.logf("the TCP traffic is redirected to %s", strings.Join(listeners, " and "))
	}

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
func (f *familyCapture) serve(s *serving) {
	if f.ln != nil {
		f.serveListener(s)
	}
	for _, p := range f.packets {
		f.servePacket(s, p)
	}
}

// prefix starts the names of the captures of f: those of the IPv4 traffic keep the names they had before there was IPv6.
func (f *familyCapture) prefix() string {
	if f.family == redirect.IPv6 {
		return "IPv6 "
	}
	return ""
}

// handlerOf returns the handler of the flows of every socket of f, served by s, see serveRules: one for all of them, whose sniff.Handler follows a QUIC connection from the session of one socket to that of another. The caller holds the lock of the Capture.
func (f *familyCapture) handlerOf(s *serving) netflow.Handler {
	if f.handler == nil {
		f.handler = f.serveRules(s.handler, s.opts.SniffTimeout)
	}
	return f.handler
}

// serveListener starts the capture of the listener of f.
func (f *familyCapture) serveListener(s *serving) {
	tcp := &capture.TCP{
		Handler:             f.handlerOf(s),
		OriginalDestination: f.rules.OriginalDestination,
		AnswerTimeout:       s.opts.AnswerTimeout,
		Logger:              s.opts.Logger,
	}
	ln := f.ln
	f.track(ln, s.relays.start(f.prefix()+"TCP", ln, func(ctx context.Context) error { return tcp.Serve(ctx, ln) }))
}

// servePacket starts the capture of p, a socket of f.
func (f *familyCapture) servePacket(s *serving, p packetSocket) {
	udp := &capture.Packet{
		Handler:      f.handlerOf(s),
		Flow:         f.rules.PacketFlow,
		FallbackPort: p.target,
		MaxSessions:  s.opts.MaxUDPSessions,
		QueueLen:     s.opts.SessionQueueLen,
		Logger:       s.opts.Logger,
	}
	name := f.prefix() + "UDP"
	if p.target != 0 {
		name += fmt.Sprintf(" to port %d", p.target)
	}
	pc := p.pc
	f.track(pc, s.relays.start(name, pc, func(ctx context.Context) error { return udp.Serve(ctx, pc) }))
	s.opts.logf("capturing %s on %s", name, pc.LocalAddr())
}

// track keeps stop, which ends the capture of socket, see stop.
func (f *familyCapture) track(socket io.Closer, stop func()) {
	if f.stops == nil {
		f.stops = map[io.Closer]func(){}
	}
	f.stops[socket] = stop
}

// relayGroup runs the captures of a call and reports the first one that stops on its own.
type relayGroup struct {
	ctx context.Context
	// failed holds the error of the first relay that stopped on its own, Serve only reads one: it has room for one, and a relay that finds it full drops its error.
	failed  chan error
	running sync.WaitGroup
}

// wait returns once every relay has stopped, their context has to be done.
func (g *relayGroup) wait() {
	g.running.Wait()
}

// start runs serve, the capture of socket, and returns what stops it: it closes socket, and the capture that stops over it did not stop on its own.
func (g *relayGroup) start(name string, socket io.Closer, serve func(ctx context.Context) error) (stop func()) {
	var stopped atomic.Bool
	g.running.Add(1)
	go func() {
		defer g.running.Done()
		// A capture returns nil when it stops because its context is done.
		if err := serve(g.ctx); err != nil && !stopped.Load() {
			select {
			case g.failed <- fmt.Errorf("tproxy: the %s capture stopped: %w", name, err):
			default:
			}
		}
	}()
	return func() {
		stopped.Store(true)
		socket.Close()
	}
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
