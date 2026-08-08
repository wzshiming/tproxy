// Package tproxy sends the traffic of the whole machine through a proxy and
// puts the system back the way it was when it stops.
package tproxy

import (
	"context"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/wzshiming/tproxy/internal/dialer"
	"github.com/wzshiming/tproxy/internal/dns"
	"github.com/wzshiming/tproxy/internal/proxy"
	"github.com/wzshiming/tproxy/internal/redirect"
	"github.com/wzshiming/tproxy/internal/relay"
)

// dialTimeout is the longest a connection to the original destination, or to
// the upstream proxy, may take to be established.
const dialTimeout = 30 * time.Second

// Options configures Run and Clean.
type Options struct {
	// Listen is the address the transparent proxy listens on, empty picks the
	// default of the platform, see redirect.ListenAddr.
	Listen string

	// Upstream is the proxy every connection is forwarded to,
	// socks5://host:port or http://host:port, empty connects directly.
	Upstream string

	// DNS is the upstream DNS server, e.g. 8.8.8.8, it enables the DNS relay.
	// Empty leaves the DNS traffic of the machine alone.
	DNS string

	// UDP relays the UDP traffic of the machine as well, it needs a SOCKS5
	// upstream, or none at all, a HTTP proxy cannot carry UDP.
	UDP bool

	// UDPBypassPorts are extra UDP ports that are never redirected, they are
	// added to the ports that are always bypassed, see
	// redirect.DefaultBypassPorts.
	UDPBypassPorts []int

	// Bypass are extra IP addresses or CIDRs that are never redirected, they
	// are added to the reserved ranges that are always bypassed.
	Bypass []string

	// RedirectBackend picks the mechanism that redirects the traffic, e.g.
	// "iptables", empty auto-detects the first available one, see
	// redirect.Backends.
	RedirectBackend string

	// Verbose logs every connection.
	Verbose bool

	// Logger reports what happens, it may be nil.
	Logger *log.Logger
}

func (o Options) listenAddr() string {
	if o.Listen == "" {
		return redirect.ListenAddr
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
	if err := redirect.Clean(opts.RedirectBackend, opts.Bypass); err != nil {
		return err
	}
	opts.logf("the rules have been removed")
	return nil
}

// Run redirects the traffic of the machine to a transparent proxy of its own
// until ctx is done, and removes the rules again before it returns.
func Run(ctx context.Context, opts Options) error {
	if err := redirect.CheckPrivileges(); err != nil {
		return err
	}
	if opts.UDP && !proxy.SupportsUDP(opts.Upstream) {
		return fmt.Errorf("the UDP relay needs a SOCKS5 upstream, %s cannot carry UDP", opts.Upstream)
	}

	r, err := redirect.New(opts.RedirectBackend, opts.Bypass, opts.UDPBypassPorts)
	if err != nil {
		return err
	}
	opts.logf("using the %s redirect backend", r.Name())

	// The traffic the proxy makes on behalf of a client is marked so the rules
	// do not send it back to the proxy.
	forward, err := proxy.NewDialer(opts.Upstream, &dialer.Dialer{Timeout: dialTimeout})
	if err != nil {
		return err
	}

	listen := opts.listenAddr()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", listen, err)
	}
	defer ln.Close()

	tcp := &relay.Server{
		Dialer:              forward,
		OriginalDestination: r.OriginalDestination,
		Logger:              opts.Logger,
		Verbose:             opts.Verbose,
	}
	go tcp.Serve(ctx, ln)

	udpPort, stopUDP, err := startUDP(ctx, opts, forward, r)
	if err != nil {
		return err
	}
	defer stopUDP()

	dnsHost, dnsPort, stopDNS, err := startDNS(ctx, opts, forward)
	if err != nil {
		return err
	}
	defer stopDNS()

	ports := redirect.Ports{
		TCP:     portOf(ln.Addr()),
		UDP:     udpPort,
		DNS:     dnsPort,
		DNSHost: dnsHost,
	}
	if err := r.Redirect(ports); err != nil {
		// Rules may have been installed before the failure.
		_ = r.Close()
		return err
	}
	defer func() {
		if err := r.Close(); err != nil {
			opts.logf("failed to remove the rules: %v", err)
			opts.logf("run with -clean to remove them again")
			return
		}
		opts.logf("the rules have been removed")
	}()

	if opts.Upstream == "" {
		opts.logf("all traffic is redirected to %s", ln.Addr())
	} else {
		opts.logf("all traffic is redirected to %s through %s", ln.Addr(), opts.Upstream)
	}

	<-ctx.Done()
	opts.logf("shutting down")
	return nil
}

// startUDP starts the UDP relay when opts.UDP is set. It reports the local port
// of the relay, zero when it is off, it parameterizes the redirection rules.
func startUDP(ctx context.Context, opts Options, forward proxy.Dialer, r redirect.Redirector) (port int, stop func(), err error) {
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
	go udp.Serve(ctx, conn)

	opts.logf("relaying UDP to %s", conn.LocalAddr())
	return portOf(conn.LocalAddr()), func() { conn.Close() }, nil
}

// startDNS starts the DNS relay when opts.DNS is set. It reports the IP of the
// upstream server and the local port of the relay, both zero values when the
// relay is off, they parameterize the redirection rules.
func startDNS(ctx context.Context, opts Options, forward proxy.Dialer) (host string, port int, stop func(), err error) {
	if opts.DNS == "" {
		return "", 0, func() {}, nil
	}

	host, addr, err := dns.ParseAddr(opts.DNS)
	if err != nil {
		return "", 0, nil, err
	}
	pc, err := net.ListenPacket("udp", redirect.ListenAddr)
	if err != nil {
		return "", 0, nil, fmt.Errorf("failed to listen for DNS: %w", err)
	}

	udp := &dns.Server{
		Upstream: addr,
		Dialer:   forward,
		OverTCP:  opts.Upstream != "",
		Logger:   opts.Logger,
	}
	go udp.Serve(ctx, pc)

	opts.logf("relaying DNS to %s", addr)
	return host, portOf(pc.LocalAddr()), func() { pc.Close() }, nil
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
