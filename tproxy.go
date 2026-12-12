// Package tproxy captures a machine's IPv4 and IPv6 traffic with the packet filter of the system, a redirect backend, and hands every connection and every UDP session to a netflow.Handler as the flows of package github.com/wzshiming/netflow, putting the system back the way it was when it stops.
//
// Open installs the capture and Serve serves its flows.
// A netflow.ServeMux dispatches the flows by network and destination to the handlers of its packages handler/tcp, handler/udp and handler/dns, or to handlers of the caller.
// The connections a handler opens have to stay out of the redirection: package bypass opens them.
package tproxy

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/tproxy/internal/engine"
	"github.com/wzshiming/tproxy/internal/redirect"
	"github.com/wzshiming/tproxy/internal/reserved"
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
	// DNS captures the DNS queries, the UDP datagrams to port 53, whatever server they are sent to, even one in Bypass, where the server of a local network, of the machine itself or of a VPN, such as the 100.100.100.100 of Tailscale, usually is.
	// It does so with UDP as well: the queries go to a socket of their own then, not with the rest of the UDP traffic, which leaves those to the servers of Bypass alone; without DNS, UDP captures them like the rest of its traffic, Bypass applies to them.
	// They are served as "udp" flows to port 53, which a netflow.ServeMux serves with the pattern ":53".
	// Where the backend cannot tell the server a query was sent to, on a Linux kernel without nf_conntrack_netlink, the target of its flow is 0.0.0.0:53, or [::]:53 for an IPv6 query, and the handler answers it from a server of its own.
	DNS bool
	// Bypass lists the destinations never redirected; empty redirects every destination.
	// DefaultConfig sets it to the blocks of addresses reserved by the IANA, such as 10.0.0.0/8, 127.0.0.0/8, 192.168.0.0/16, fc00::/7 and fe80::/10.
	// The NAT64 prefix 64:ff9b::/96 is not among them: an IPv6-only network reaches the IPv4 Internet through it.
	Bypass []netip.Prefix
	// Include lists the destinations within Bypass that are redirected all the same; it adds nothing to what an empty Bypass redirects already.
	Include []netip.Prefix
	// UDPBypassPorts are the UDP ports never redirected; empty redirects every port.
	// DefaultConfig sets them to 67, 68, 137, 138, 1900 and 5353, the DHCP, NetBIOS, SSDP and mDNS traffic of the local network.
	UDPBypassPorts []int
}

// DefaultConfig returns the Config of the default capture: TCP only, through DefaultBackend, leaving the reserved ranges and the UDP ports of the local network alone.
// Each call returns lists of its own, the caller is free to change them.
func DefaultConfig() Config {
	return Config{
		Bypass:         reserved.Prefixes(),
		UDPBypassPorts: slices.Clone(redirect.DefaultBypassPorts),
	}
}

// Capture is an open capture: until it is closed, the rules of the machine redirect its traffic to the listener and sockets of the Capture, those of the family of the traffic.
type Capture struct {
	// Backend is the name of the redirect backend that captures the traffic.
	Backend string

	c *engine.Capture
}

// Open redirects the traffic of the machine that cfg describes to a listener and sockets of its own, which wait for Serve to serve their flows.
// A machine has one set of rules, so Open fails while another Capture is open.
// Close, or Serve, removes the rules; those of a process that died without either are removed by Clean, or by the next Open.
// It needs administrator privileges and does not prompt for them: package github.com/wzshiming/tproxy/elevated runs what needs them with them.
func Open(ctx context.Context, cfg Config) (*Capture, error) {
	c, err := engine.Open(ctx, engine.Config(cfg))
	if err != nil {
		return nil, err
	}
	return &Capture{Backend: c.Backend, c: c}, nil
}

// Close removes the rules, putting the system back the way it was, and closes the listener and sockets of c, ending a Serve of c; it reports the rules it could not remove, and is safe to call more than once.
func (c *Capture) Close() error {
	return c.c.Close()
}

// Clean removes the rules left over by a run of cfg.Backend that did not shut down cleanly.
//
// The rules are state of the packet filter, which the system keeps for the whole machine whatever becomes of the process that installed them:
// a process killed before Close leaves every destination of cfg redirected to a listener that is gone, which breaks those connections until the rules are removed.
// Clean, or the next Open, is the only way they go; a supervisor that restarts the process after a crash should call it first, as one would run cmd/tproxy -clean by hand.
// It needs administrator privileges and does not prompt for them.
func Clean(cfg Config) error {
	return engine.Clean(engine.Config(cfg))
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
	// Logger reports what happens; a *log.Logger is one, and nil, a nil *log.Logger included, logs with log.Default, as in package flowlog.
	Logger flowlog.Logger
}

// Serve hands each TCP connection and UDP session c captures to handler until ctx ends or a capture of c stops, as when c is closed under it, and always closes c, removing its rules.
// A nil handler refuses every flow: TCP with a reset, UDP by dropping its datagrams.
// Before returning it waits for every ServeFlow to return. It returns ctx.Err() once ctx ends, and an error that wraps net.ErrClosed when c is closed under it.
// A Capture is served once: a second Serve of it fails at once and leaves it alone.
func Serve(ctx context.Context, c *Capture, handler netflow.Handler, opts Options) error {
	return engine.Serve(ctx, c.c, handler, engine.Options(opts))
}
