// Package tproxy captures the traffic of the whole machine with the packet
// filter of the system and forwards every flow to the destination it was meant
// for, through a Dialer of the caller or directly, and puts the system back the
// way it was when it stops.
//
// The connections the forwarding itself opens have to stay out of the
// redirection, package bypass opens them.
package tproxy

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/wzshiming/tproxy/bypass"
	"github.com/wzshiming/tproxy/internal/dns"
	"github.com/wzshiming/tproxy/internal/redirect"
	"github.com/wzshiming/tproxy/internal/relay"
)

// dialTimeout is the longest a connection to the original destination may take
// to be established when the traffic is forwarded directly.
const dialTimeout = 30 * time.Second

// ListenAddr is the address a listener has to be opened on for the redirected
// traffic to reach it, with a port the system picks: the loopback interface,
// and every address of the machine on Windows. It is what Run listens on when
// Options.Listen is empty, and what a listener for Serve is opened with.
const ListenAddr = redirect.ListenAddr

// Dialer opens the connection to the destination of a captured flow.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Options configures Run and Clean.
type Options struct {
	// Listen is the address the transparent proxy listens on, empty is
	// ListenAddr. Serve is handed the listener of the TCP traffic, it only
	// opens the UDP relay on this address.
	Listen string

	// Dialer opens the connection to the destination of every captured flow,
	// the address is the IP address and the port the client asked for. The
	// network is "tcp" for a connection and "udp" for the datagrams of the UDP
	// relay, a "udp" connection carries one datagram per Write and per Read.
	//
	// The sockets it opens have to stay out of the redirection, or they are
	// captured in turn and the flow is forwarded to itself. Package bypass
	// opens such sockets, a Dialer that goes through a proxy has to reach the
	// proxy through one of them.
	//
	// Nil forwards every flow directly, through a bypass.Dialer.
	Dialer Dialer

	// DNS is the DNS server every query of the machine is relayed to, e.g.
	// 8.8.8.8, whichever server the query was sent to. The queries are relayed
	// over UDP when the traffic is forwarded directly, and over TCP through
	// Dialer otherwise. Empty leaves the DNS traffic of the machine alone.
	DNS string

	// UDP relays the UDP traffic of the machine as well.
	UDP bool

	// UDPBypassPorts are extra UDP ports that are never redirected, they are
	// added to the ports that are always bypassed, see
	// redirect.DefaultBypassPorts.
	UDPBypassPorts []int

	// Bypass are extra IP addresses or CIDRs that are never redirected, they
	// are added to the reserved ranges that are always bypassed.
	Bypass []string

	// Verbose logs every connection.
	Verbose bool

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

// Clean removes the rules left over by an earlier run that did not shut down
// cleanly.
func Clean(opts Options) error {
	if err := redirect.CheckPrivileges(); err != nil {
		return err
	}
	if err := redirect.Clean(opts.Bypass); err != nil {
		return err
	}
	opts.logf("the rules have been removed")
	return nil
}

// Run redirects the traffic of the machine to a transparent proxy of its own
// until ctx is done, and removes the rules again before it returns. It also
// returns, with an error, when one of its relays stops on its own, the rules
// would send the traffic of the machine nowhere then.
//
// Run listens on Options.Listen and serves the listener the way Serve does.
func Run(ctx context.Context, opts Options) error {
	if err := redirect.CheckPrivileges(); err != nil {
		return err
	}
	listen := opts.listenAddr()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", listen, err)
	}
	return Serve(ctx, ln, opts)
}

// Serve is Run with a listener of the caller: the TCP traffic of the machine
// is redirected to ln and forwarded from there until ctx is done. A program
// that opens and keeps track of its listeners itself runs the proxy this way.
//
// The redirected traffic has to reach the listener, it is opened on
// ListenAddr, or on the same address with a port of the caller.
//
// The connections ln accepts have to be TCP connections. They may be wrapped,
// as long as the wrapper hands out the connection it wraps with a NetConn
// method, the way tls.Conn does: the destination a client asked for is read
// from the TCP connection itself. A listener that accepts anything else ends
// Serve with an error as soon as it does.
//
// Serve always closes ln before it returns, and the relay is done with it by
// then. It returns nil when ctx is done. When the listener is closed under it,
// it removes the rules and returns an error that wraps net.ErrClosed, unless
// ctx is done as well.
//
// The sockets of the UDP relay and of the DNS relay are opened by Serve, like
// Run does.
func Serve(ctx context.Context, ln net.Listener, opts Options) error {
	defer ln.Close()

	if err := redirect.CheckPrivileges(); err != nil {
		return err
	}
	if err := redirect.CheckListenAddr(ln.Addr()); err != nil {
		return err
	}
	r, err := redirect.New(opts.Bypass, opts.UDPBypassPorts)
	if err != nil {
		return err
	}
	opts.logf("using the %s redirect backend", redirect.BackendName)

	// What the proxy sends on behalf of a client must not be sent back to the
	// proxy, the bypass package keeps it out of the redirection.
	forward := opts.Dialer
	if forward == nil {
		forward = &bypass.Dialer{Timeout: dialTimeout}
	}

	// The relays stop after the rules are gone, not when ctx is done. A
	// connection that is redirected while the proxy shuts down still has to
	// find its listener, and a caller that never cancels ctx must not be left
	// with the relays of a Serve that failed.
	serveCtx, stopServing := context.WithCancel(context.WithoutCancel(ctx))
	relays := &relayGroup{ctx: serveCtx, failed: make(chan error, 3)}
	// Nothing reads the listener of the caller any more once Serve returns.
	defer relays.wait()
	defer stopServing()

	tcp := &relay.Server{
		Dialer:              forward,
		OriginalDestination: r.OriginalDestination,
		Logger:              opts.Logger,
		Verbose:             opts.Verbose,
	}
	relays.start("TCP", func(ctx context.Context) error { return tcp.Serve(ctx, ln) })

	udpPort, stopUDP, err := startUDP(relays, opts, forward, r)
	if err != nil {
		return err
	}
	defer stopUDP()

	dnsPort, stopDNS, err := startDNS(relays, opts, forward)
	if err != nil {
		return err
	}
	defer stopDNS()

	ports := redirect.Ports{
		TCP: portOf(ln.Addr()),
		UDP: udpPort,
		DNS: dnsPort,
	}
	if err := r.Redirect(ports); err != nil {
		// Rules may have been installed before the failure.
		_ = r.Close()
		return err
	}
	// The rules go first, the relays are closed by the calls deferred above.
	defer func() {
		if err := r.Close(); err != nil {
			opts.logf("failed to remove the rules: %v", err)
			opts.logf("run with -clean to remove them again")
			return
		}
		opts.logf("the rules have been removed")
	}()

	opts.logf("all traffic is redirected to %s", ln.Addr())

	select {
	case <-ctx.Done():
	case err := <-relays.failed:
		// A caller that is done may close its listener as it cancels ctx, the
		// relay that stops over it did not fail then.
		if ctx.Err() == nil {
			opts.logf("shutting down, %v", err)
			return err
		}
	}
	opts.logf("shutting down")
	return nil
}

// relayGroup runs the relays of a Serve and reports the first one that stops
// on its own.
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
		// A relay returns nil when it stops because its context is done.
		if err := serve(g.ctx); err != nil {
			select {
			case g.failed <- fmt.Errorf("the %s relay stopped: %w", name, err):
			default:
			}
		}
	}()
}

// startUDP starts the UDP relay when opts.UDP is set. It reports the local port
// of the relay, zero when it is off, it parameterizes the redirection rules.
func startUDP(relays *relayGroup, opts Options, forward Dialer, r redirect.Redirector) (port int, stop func(), err error) {
	if !opts.UDP {
		return 0, func() {}, nil
	}

	listen := opts.listenAddr()
	pc, err := net.ListenPacket("udp", listen)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to listen for UDP on %s: %w", listen, err)
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return 0, nil, fmt.Errorf("the UDP relay cannot listen on %s", listen)
	}

	udp := &relay.PacketServer{
		Dialer:              forward,
		OriginalDestination: r.OriginalPacketDestination,
		Logger:              opts.Logger,
		Verbose:             opts.Verbose,
	}
	relays.start("UDP", func(ctx context.Context) error { return udp.Serve(ctx, conn) })

	opts.logf("relaying UDP to %s", conn.LocalAddr())
	return portOf(conn.LocalAddr()), func() { conn.Close() }, nil
}

// startDNS starts the DNS relay when opts.DNS is set. It reports the local port
// of the relay, zero when it is off, it parameterizes the redirection rules.
func startDNS(relays *relayGroup, opts Options, forward Dialer) (port int, stop func(), err error) {
	if opts.DNS == "" {
		return 0, func() {}, nil
	}

	addr, err := dns.ParseAddr(opts.DNS)
	if err != nil {
		return 0, nil, err
	}
	pc, err := net.ListenPacket("udp", redirect.ListenAddr)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to listen for DNS: %w", err)
	}

	udp := &dns.Server{
		Upstream: addr,
		Dialer:   forward,
		OverTCP:  opts.Dialer != nil,
		Logger:   opts.Logger,
	}
	relays.start("DNS", func(ctx context.Context) error { return udp.Serve(ctx, pc) })

	opts.logf("relaying DNS to %s", addr)
	return portOf(pc.LocalAddr()), func() { pc.Close() }, nil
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
