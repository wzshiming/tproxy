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
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy/internal/capture"
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect"
	marked "github.com/wzshiming/tproxy/internal/sockets"
)

// Config is tproxy.Config, see there.
type Config struct {
	Backend string
	Listen  string
	Rules   []rule.Rule
	Sets    rule.Sets
	Mark    mark.Mark
	Gateway bool
}

// resolved returns cfg with the sets its rules name resolved, see rule.Resolve, and no Sets; it reports why cfg cannot be opened.
func (cfg Config) resolved() (Config, error) {
	if err := rule.Check(cfg.Rules, cfg.Sets); err != nil {
		return Config{}, fmt.Errorf("tproxy: %w", err)
	}
	if err := cfg.Mark.Check(); err != nil {
		return Config{}, fmt.Errorf("tproxy: %w", err)
	}
	if cfg.Gateway {
		if err := redirect.CheckGateway(cfg.Backend); err != nil {
			return Config{}, fmt.Errorf("tproxy: %w", err)
		}
		if host, _, err := net.SplitHostPort(cfg.listenAddr()); err == nil && !unspecified(host) {
			return Config{}, fmt.Errorf("tproxy: a gateway listens on every address, the traffic it routes is redirected to an address of the interface it arrives on and would not reach %s", cfg.Listen)
		}
	}
	rules, err := rule.Resolve(cfg.Rules, cfg.Sets)
	if err != nil {
		return Config{}, fmt.Errorf("tproxy: %w", err)
	}
	cfg.Rules, cfg.Sets = rules, nil
	return cfg, nil
}

// captures reports whether a rule of cfg captures or rejects the traffic of network: the backend installs rules for it.
func (cfg Config) captures(network rule.Network) bool {
	return captures(cfg.Rules, network)
}

// redirects reports whether a rule of the backend redirects the traffic of network to the capture, see kernel: the capture opens a socket for it. The traffic of the other rules that capture or reject is rejected by the backend itself.
func (cfg Config) redirects(network rule.Network) bool {
	return slices.ContainsFunc(kernel(cfg.Rules), func(r rule.Rule) bool { return r.Action == rule.Capture && r.Network.Matches(network) })
}

// packetTargets returns the destination ports the UDP sockets of cfg are opened for, one socket for each: the port of the rules of the backend that redirect the datagrams to a single port, see kernel, whose destination is known by that port where the backend cannot tell it, and 0 for the other rules, which come first.
func (cfg Config) packetTargets() []uint16 {
	var targets []uint16
	for _, r := range kernel(cfg.Rules) {
		if !r.Network.Matches(rule.UDP) || r.Action != rule.Capture {
			continue
		}
		target := redirect.Rule{Ports: r.Ports}.Single()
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

// of returns cfg for the traffic of family, see ofFamily.
func (cfg Config) of(family redirect.Family) Config {
	cfg.Rules = ofFamily(cfg.Rules, family == redirect.IPv6)
	return cfg
}

// listenAddr is the address the listener and the socket of the UDP traffic to any port are opened on: Listen, ListenAddr when it is empty, and gatewayListenAddr for a gateway.
func (cfg Config) listenAddr() string {
	switch {
	case cfg.Listen != "":
		return cfg.Listen
	case cfg.Gateway:
		return gatewayListenAddr
	}
	return redirect.ListenAddr
}

// gatewayListenAddr is where the listener and the sockets of a gateway are opened, every address with a port the system picks: the backend redirects the traffic the machine routes for other machines to an address of the interface it arrives on, and its own traffic to the loopback address.
const gatewayListenAddr = "0.0.0.0:0"

// packetAddr returns the address the socket of the UDP traffic to a single port is opened on, with a port the system picks: that of ListenAddr, or every address for a gateway, see gatewayListenAddr.
func (cfg Config) packetAddr() string {
	if cfg.Gateway {
		return gatewayListenAddr
	}
	return redirect.ListenAddr
}

// unspecified reports whether host, of an address to listen on, is every address.
func unspecified(host string) bool {
	ip := net.ParseIP(host)
	return host == "" || ip != nil && ip.IsUnspecified()
}

// Capture is an open capture: until it is closed, the rules of the machine redirect its traffic to the listener and sockets of the Capture, those of the family of the traffic.
type Capture struct {
	// Backend is the name of the redirect backend that captures the traffic.
	Backend string

	// mut guards what follows: Update and Close change it while Serve serves.
	mut sync.Mutex
	// cfg is the Config of the rules that are installed, resolved, see Config.resolved.
	cfg Config
	// byFamily are the captures of the families, by redirect.Family: that of a family is nil when no rule captures its traffic, and that of IPv6 where the machine or the backend has no IPv6.
	byFamily [2]*familyCapture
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
	// matcher matches the rules of the family, see Config.of, when one of them has a name the flows carry or sniffs; nil otherwise, see setMatcher. An Update changes them while the flows are served.
	matcher atomic.Pointer[rule.Matcher]
	// isLocal reports whether an address is one of the machine, for the rules of @local; nil takes those of its interfaces, see rule.Handler.IsLocal. A test puts a fake in its place.
	isLocal func(netip.Addr) bool
	// direct serves the flows the rules let through that the backends captured all the same, for the rules that sniff, see kernel: it relays them to their target with the marked sockets of package sockets, those of package bypass.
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

// open is Open without the check of the privileges, which tests of fake rules do not need. It is the Update of a Capture that captures nothing yet: what it opens and installs is undone when it fails.
func open(ctx context.Context, cfg Config) (*Capture, error) {
	c := &Capture{Backend: redirect.Name(cfg.Backend), cfg: Config{Backend: cfg.Backend, Listen: cfg.Listen, Mark: cfg.Mark, Gateway: cfg.Gateway}}
	if err := c.Update(ctx, cfg); err != nil {
		return nil, err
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

// redirectRules returns the rules of the backends of cfg for the traffic of family, see Config.of, which redirect to the listener and the sockets of s.
func (s sockets) redirectRules(cfg Config, family redirect.Family) redirect.Rules {
	tcp := 0
	if s.ln != nil {
		tcp = portOf(s.ln.Addr())
	}
	return kernelRules(cfg.of(family), tcp, func(target uint16) int {
		for _, p := range s.packets {
			if p.target == target {
				return portOf(p.pc.LocalAddr())
			}
		}
		return 0
	})
}

// kernelRules returns the rules of the backends of cfg, see kernel, which redirect the TCP traffic to the port tcp and the UDP traffic to the port udp returns for the destination port of the socket of a rule, see Config.packetTargets.
func kernelRules(cfg Config, tcp int, udp func(target uint16) int) redirect.Rules {
	rules, _ := kernelRulesOrigins(cfg, tcp, udp)
	return rules
}

// kernelRulesOrigins is kernelRules, with the index in cfg.Rules of the rule each rule it returns is installed for.
func kernelRulesOrigins(cfg Config, tcp int, udp func(target uint16) int) (redirect.Rules, []int) {
	installed, from := kernelOrigins(cfg.Rules)
	rules := make(redirect.Rules, 0, len(installed))
	var origins []int
	for i, r := range installed {
		for _, network := range r.Network.Networks() {
			kr := redirect.Rule{Network: string(network), Ports: r.Ports, Destinations: r.Destinations, Local: r.Local, SourcePorts: r.SourcePorts, Sources: r.Sources, Reject: r.Action == rule.Reject}
			switch {
			case r.Action != rule.Capture:
			case network == rule.TCP:
				kr.To = tcp
			case network == rule.UDP:
				kr.To = udp(kr.Single())
			}
			rules = append(rules, kr)
			origins = append(origins, from[i])
		}
	}
	return rules, origins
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
	if cfg.redirects(rule.TCP) {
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
			addr := familyAddr(family, cfg.packetAddr())
			pc, err := lc.ListenPacket(ctx, "udp"+suffix, addr)
			if err != nil {
				return s, opened, fmt.Errorf("tproxy: listen for UDP to port %d on %s: %w", target, addr, err)
			}
			opened = append(opened, pc)
			if pc, err = gatewayPacketConn(cfg, pc); err != nil {
				return s, opened, err
			}
			s.packets = append(s.packets, packetSocket{pc: pc, target: target})
			continue
		}
		pc, err := lc.ListenPacket(ctx, "udp"+suffix, listen)
		if err != nil {
			return s, opened, fmt.Errorf("tproxy: listen for UDP on %s: %w", listen, err)
		}
		opened = append(opened, pc)
		if cfg.Gateway {
			if pc, err = gatewayPacketConn(cfg, pc); err != nil {
				return s, opened, err
			}
		} else if err := redirect.CheckPacketAddr(family, pc.LocalAddr()); err != nil {
			return s, opened, fmt.Errorf("tproxy: %w", err)
		}
		s.packets = append(s.packets, packetSocket{pc: pc})
	}
	return s, opened, nil
}

// gatewayPacketConn returns pc, a UDP socket of cfg, as a capture.LocalPacketConn for a gateway, and pc itself otherwise: the socket of a gateway is bound to every address, see gatewayListenAddr, and answers from the address the datagrams of a flow were received at, the loopback address for those of the machine and an address of an interface for those it routes.
func gatewayPacketConn(cfg Config, pc net.PacketConn) (net.PacketConn, error) {
	if !cfg.Gateway {
		return pc, nil
	}
	udp, ok := pc.(*net.UDPConn)
	if !ok {
		return nil, fmt.Errorf("tproxy: the UDP socket on %s is a %T", pc.LocalAddr(), pc)
	}
	lpc, err := capture.NewLocalPacketConn(udp)
	if err != nil {
		return nil, fmt.Errorf("tproxy: %w", err)
	}
	return lpc, nil
}

// closeAll closes every socket of sockets.
func closeAll(sockets []io.Closer) {
	for _, s := range sockets {
		s.Close()
	}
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
	if unspecified(host) {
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
	for _, f := range c.byFamily {
		if f != nil {
			families = append(families, f)
		}
	}
	return families
}

// setMatcher keeps the rules of f for the flows it serves when one of them has a name or sniffs, see serveRules. The backend decides the rest as the rules do, see kernel: it rejects the traffic of the reject rules that sniff nothing itself, which never reaches the capture.
func (f *familyCapture) setMatcher(rules []rule.Rule) {
	if matchesFlows(rules) {
		f.matcher.Store(rule.NewMatcher(rules, nil))
	} else {
		f.matcher.Store(nil)
	}
}

// matchesFlows reports whether the capture matches its flows by rules: one of them has a name the flows carry, or sniffs, or lets through the traffic to a narrow destination, which the backend does not match, see kernel. The backend decides the flows of the other rules alone.
func matchesFlows(rules []rule.Rule) bool {
	return slices.ContainsFunc(rules, func(r rule.Rule) bool { return r.Name != "" || r.Sniffs() }) || narrowPasses(rules)
}

// directHandler returns the handler that relays a flow to its target with the marked sockets of m, those of package bypass, which the redirection leaves alone.
func directHandler(m mark.Mark) netflow.Handler {
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return marked.Dial(ctx, m, 0, network, address)
	}
	listen := func(ctx context.Context, network, address string) (net.PacketConn, error) {
		return marked.ListenPacket(ctx, m, network, address)
	}
	mux := netflow.NewServeMux()
	mux.Handle("tcp", "", &tcp.Handler{DialContext: dial})
	mux.Handle("udp", "", &udp.Handler{ListenPacket: listen})
	return mux
}

// serveRules returns h with each flow served as the rules of f say, by a rule.Handler: the flow of a reject rule is rejected and never reaches h, the ctx of the flow of a capture rule carries its name, see rule.WithName.
// A flow whose rule depends on its protocol or its domain is accepted and sniffed first, within timeout, and its ctx carries the domain found, see netflow.Domain. The backends capture such flows by their addresses and ports alone, see kernel: one the rules let through is relayed to its target by f.direct, as if it had not been captured.
// A flow the rules are not found to capture otherwise, as one whose source the backend does not know, goes to h, which the backend took it for, see rule.Handler.Unmatched.
// A flow whose target the backend could not tell is matched by its port, its source and what sniffing found, see ofPort.
// A flow that was captured just before an Update is served by the rules of the Update.
func (f *familyCapture) serveRules(h netflow.Handler, timeout time.Duration) *rule.Handler {
	return &rule.Handler{Matcher: f.matcher.Load, Capture: h, Pass: f.direct, Unmatched: f.unmatched(h), OfPort: ofPort, SniffTimeout: timeout, Source: f.source, IsLocal: f.isLocal}
}

// unmatched returns the handler of the flows the rules of f let through, that were not sniffed: one whose first rule lets the traffic to a narrow destination of it through, which the backend does not match, see kernel, is relayed to its target by f.direct; the others go to h, which the backend took them for, as one whose source it does not know. The addresses of the machine are the backend's to let through, see kernel: a rule of Local is not matched here.
func (f *familyCapture) unmatched(h netflow.Handler) netflow.Handler {
	return netflow.HandlerFunc(func(ctx context.Context, flow netflow.Flow) {
		if m := f.matcher.Load(); m != nil && passesNarrow(m.Rules(), rule.Traffic{Network: rule.Network(flow.Network()), Dst: flow.Target(), Src: f.source(flow)}) {
			f.direct.ServeFlow(ctx, flow)
			return
		}
		h.ServeFlow(ctx, flow)
	})
}

// source returns the source of flow, the address and the port its client sends from, as the backend tells it, see redirect.Redirector.FlowSource: an invalid one when it does not know it.
func (f *familyCapture) source(flow netflow.Flow) netip.AddrPort {
	src, ok := f.rules.FlowSource(flow.Network(), flow.Client(), flow.Target())
	if !ok {
		return netip.AddrPort{}
	}
	return src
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

// stopSockets stops the listener and the sockets of socks, sockets of f, see stop.
func (f *familyCapture) stopSockets(socks sockets) {
	if socks.ln != nil {
		f.stop(socks.ln)
	}
	for _, p := range socks.packets {
		f.stop(p.pc)
	}
}

// without returns the listener and the sockets of s that other has not.
func (s sockets) without(other sockets) sockets {
	var rest sockets
	if s.ln != other.ln {
		rest.ln = s.ln
	}
	for _, p := range s.packets {
		if !slices.ContainsFunc(other.packets, func(q packetSocket) bool { return q.pc == p.pc }) {
			rest.packets = append(rest.packets, p)
		}
	}
	return rest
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
		f.serve(c.serving, f.sockets)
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

// serve starts the captures of the listener and the sockets of socks, sockets of f.
func (f *familyCapture) serve(s *serving, socks sockets) {
	if socks.ln != nil {
		f.serveListener(s)
	}
	for _, p := range socks.packets {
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
