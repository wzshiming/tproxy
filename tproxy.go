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

// ListenConfig opens the socket the datagrams of a client leave through, a
// net.ListenConfig is one and so is a bypass.ListenConfig.
type ListenConfig interface {
	ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error)
}

// Options configures Run, Serve, ServePacket and Clean.
type Options struct {
	// Listen is the address Run listens on, and the address Run and Serve open
	// the UDP relay on, empty is ListenAddr. ServePacket does not use it.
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
	// Nil forwards every connection directly, through a bypass.Dialer, and
	// leaves the datagrams to ListenConfig.
	Dialer Dialer

	// ListenConfig opens the sockets the UDP relay forwards through, one for
	// every socket of a client: ListenPacket is called with the "udp4" network
	// and the address ":0" when a socket of the machine sends its first
	// datagram. Whatever that socket sends leaves through the one that was
	// opened for it, with WriteTo and the address the client sent to, so every
	// destination sees the client behind the same address, the way it would
	// without the proxy. What ReadFrom returns goes back to the client when it
	// comes from an address the client sent to, with that address as its
	// source, and is dropped otherwise. The socket is closed once nothing went
	// through it for a minute.
	//
	// The sockets have to stay out of the redirection like the ones of Dialer,
	// a bypass.ListenConfig opens such sockets. The TCP connections and the
	// DNS queries do not use it.
	//
	// When it is nil, the datagrams are forwarded through Dialer, every
	// destination of a client over a "udp" connection of its own. When Dialer
	// is nil as well, they are forwarded directly through a
	// bypass.ListenConfig.
	ListenConfig ListenConfig

	// DNS is the DNS server every query of the machine is relayed to, e.g.
	// 8.8.8.8, whichever server the query was sent to. The queries are relayed
	// over UDP when the traffic is forwarded directly, and over TCP through
	// Dialer otherwise. Empty leaves the DNS traffic of the machine alone.
	//
	// A Serve and a ServePacket that run at the same time are given the same
	// server, the queries are relayed by the one that started first, until it
	// stops.
	DNS string

	// UDP makes Run and Serve relay the UDP traffic of the machine as well, on
	// a socket they open on Listen. It stays unset when ServePacket relays the
	// UDP traffic on a socket of the caller.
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
// The socket of the DNS relay is opened by Serve, and the socket of the UDP
// relay when Options.UDP is set, like Run does. ServePacket relays the UDP
// traffic on a socket of the caller instead, next to a Serve without
// Options.UDP.
func Serve(ctx context.Context, ln net.Listener, opts Options) error {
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
	return serve(ctx, opts, ln, pc)
}

// ServePacket is Serve for the UDP traffic, with a socket of the caller: the
// UDP traffic of the machine is redirected to pc and forwarded from there
// until ctx is done, through the sockets of Options.ListenConfig or the "udp"
// connections of Options.Dialer. The TCP traffic is left alone.
//
// A program that serves the connections and the datagrams separately calls
// Serve and ServePacket at the same time. The machine has one set of rules,
// the two calls share it: each one adds its part when it starts and takes it
// out when it stops, and the flows of the other one go on. They have to be
// given the same Options.Bypass and Options.UDPBypassPorts, and a
// redirection carries one listener and one socket, a second Serve or a second
// ServePacket fails while the first one runs.
//
// The redirected datagrams have to reach the socket and its answers have to
// leave from the address the clients sent to: it is opened on ListenAddr as
// well, or on the same address with a port of the caller. Unlike a listener,
// it must not be bound to every address where ListenAddr is 127.0.0.1. The
// socket may be wrapped, as long as LocalAddr and ReadFrom report the UDP
// addresses of the socket underneath, the destination a client asked for is
// looked up with them.
//
// ServePacket always closes pc before it returns, and the relay is done with
// it by then. It returns nil when ctx is done. When the socket is closed under
// it, it takes its part of the rules out and returns an error that wraps
// net.ErrClosed, unless ctx is done as well.
//
// Not every machine can redirect its UDP traffic. On Linux the kernel has to
// tell where a redirected datagram was meant to go, which takes its connection
// tracking over netlink, the nf_conntrack_netlink module. ServePacket changes
// nothing on a kernel without it and returns an error that wraps
// errors.ErrUnsupported, and so do Run and Serve with Options.UDP.
func ServePacket(ctx context.Context, pc net.PacketConn, opts Options) error {
	defer pc.Close()

	if err := redirect.CheckPrivileges(); err != nil {
		return err
	}
	if err := redirect.CheckPacketAddr(pc.LocalAddr()); err != nil {
		return err
	}
	return serve(ctx, opts, nil, pc)
}

// serve redirects the traffic of the machine to the relays of one call until
// ctx is done: the connections to ln and the datagrams to pc, one of the two
// may be nil and that part of the traffic is left alone then.
func serve(ctx context.Context, opts Options, ln net.Listener, pc net.PacketConn) error {
	// What the proxy sends on behalf of a client must not be sent back to the
	// proxy, the bypass package keeps it out of the redirection.
	forward := opts.Dialer
	if forward == nil {
		forward = &bypass.Dialer{Timeout: dialTimeout}
	}
	// The datagrams of a client leave through one socket when nothing says
	// otherwise, the way they leave the machine without the proxy.
	packets := opts.ListenConfig
	if packets == nil && opts.Dialer == nil {
		packets = bypass.NewListenConfig()
	}

	var ports redirect.Ports
	if ln != nil {
		ports.TCP = portOf(ln.Addr())
	}
	if pc != nil {
		ports.UDP = portOf(pc.LocalAddr())
	}
	dnsServer, dnsConn, err := listenDNS(opts)
	if err != nil {
		return err
	}
	if dnsConn != nil {
		defer dnsConn.Close()
		ports.DNS = portOf(dnsConn.LocalAddr())
	}

	// Every socket is open by now, what is redirected from here on waits in
	// them until its relay has started.
	rules, joined, err := machine.join(opts, ports, dnsServer)
	if err != nil {
		return err
	}
	opts.logf("using the %s redirect backend", redirect.BackendName)

	// The relays stop after the rules are gone, not when ctx is done. A
	// connection that is redirected while the proxy shuts down still has to
	// find its listener, and a caller that never cancels ctx must not be left
	// with the relays of a call that failed.
	serveCtx, stopServing := context.WithCancel(context.WithoutCancel(ctx))
	relays := &relayGroup{ctx: serveCtx, failed: make(chan error, 3)}
	// Nothing reads the listener and the socket of the caller any more once
	// the call returns.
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
			opts.logf("the rules of this relay have been removed, the rest of the traffic stays redirected")
		}
	}()

	if ln != nil {
		tcp := &relay.Server{
			Dialer:              forward,
			OriginalDestination: rules.OriginalDestination,
			Logger:              opts.Logger,
			Verbose:             opts.Verbose,
		}
		relays.start("TCP", func(ctx context.Context) error { return tcp.Serve(ctx, ln) })
	}
	if pc != nil {
		udp := &relay.PacketServer{
			Dialer:       forward,
			ListenConfig: packets,
			Flow:         rules.PacketFlow,
			Logger:       opts.Logger,
			Verbose:      opts.Verbose,
		}
		relays.start("UDP", func(ctx context.Context) error { return udp.Serve(ctx, pc) })
	}
	switch {
	case dnsConn == nil:
	case joined.ports.DNS == 0:
		// A call that started earlier relays the queries to the same server.
		dnsConn.Close()
		opts.logf("DNS is already relayed to %s", dnsServer)
	default:
		queries := &dns.Server{
			Upstream: dnsServer,
			Dialer:   forward,
			OverTCP:  opts.Dialer != nil,
			Logger:   opts.Logger,
		}
		relays.start("DNS", func(ctx context.Context) error { return queries.Serve(ctx, dnsConn) })
		opts.logf("relaying DNS to %s", dnsServer)
	}

	if ln != nil {
		if pc != nil {
			opts.logf("relaying UDP to %s", pc.LocalAddr())
		}
		opts.logf("all traffic is redirected to %s", ln.Addr())
	} else {
		opts.logf("the UDP traffic is redirected to %s", pc.LocalAddr())
	}

	select {
	case <-ctx.Done():
	case err := <-relays.failed:
		// A caller that is done may close its listener as it cancels ctx, the
		// relay that stops over it did not fail then.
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

// listenDNS opens the socket of the DNS relay when opts.DNS is set, and
// reports the server the queries are relayed to. The local port of the socket
// parameterizes the redirection rules.
func listenDNS(opts Options) (server string, pc net.PacketConn, err error) {
	if opts.DNS == "" {
		return "", nil, nil
	}
	server, err = dns.ParseAddr(opts.DNS)
	if err != nil {
		return "", nil, err
	}
	pc, err = net.ListenPacket("udp", redirect.ListenAddr)
	if err != nil {
		return "", nil, fmt.Errorf("failed to listen for DNS: %w", err)
	}
	return server, pc, nil
}

// relayGroup runs the relays of a call and reports the first one that stops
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

func portOf(addr net.Addr) int {
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.Port
	case *net.UDPAddr:
		return a.Port
	}
	return 0
}
