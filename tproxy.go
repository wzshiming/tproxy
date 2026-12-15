// Package tproxy captures a machine's IPv4 and IPv6 traffic with the packet filter of the system, a redirect backend, and hands every connection and every UDP session to a netflow.Handler as the flows of package github.com/wzshiming/netflow, putting the system back the way it was when it stops.
//
// Open installs the capture and Serve serves its flows.
// A netflow.ServeMux dispatches the flows by network and destination to the handlers of its packages handler/tcp, handler/udp and handler/dns, or to handlers of the caller.
// The connections a handler opens have to stay out of the redirection: package bypass opens them.
package tproxy

import (
	"context"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy/bypass"
	"github.com/wzshiming/tproxy/internal/engine"
	"github.com/wzshiming/tproxy/internal/redirect"
)

// ListenAddr is the address Open listens on when Config.Listen is empty, with a port the system picks: the loopback interface, and every address of the machine on Windows.
const ListenAddr = redirect.ListenAddr

// Backends returns the names of the redirect backends Config.Backend may name, the one of the platform among them.
func Backends() []string {
	return redirect.Backends()
}

// DefaultBackend is the redirect backend of the platform, the one an empty Config.Backend selects: "pf" on macOS, "iptables" on Linux and "windivert" on Windows. Linux has "nftables" as well, which installs the rules with nft in a table of their own.
const DefaultBackend = redirect.DefaultBackend

// Config describes the capture to open.
//
// The IPv6 traffic is captured along with the IPv4 traffic, through a listener and sockets of its own and rules of its own: on the IPv6 loopback address, ::1, with the port of Listen, or on every address when Listen is on every address.
// Only the IPv4 traffic is captured on a machine without IPv6, and where the backend cannot redirect the IPv6 traffic, as the iptables backend without ip6tables. Serve logs it.
type Config struct {
	// Backend is the redirect backend that captures the traffic, one of Backends; empty is DefaultBackend.
	Backend string
	// Listen is the address the listener of the TCP traffic and the socket of the UDP traffic to any port are opened on; empty is ListenAddr.
	// The redirected traffic has to reach it: it is the host of ListenAddr with a port of the caller, or every address on Unix without a rule that captures UDP to any port.
	Listen string
	// Rules decide which outgoing traffic is captured, nothing is captured without them; DefaultConfig sets them to DefaultRules. They are the rules of package rule of netflow, which rule.Parse reads from their text.
	// They are evaluated in their order, the first rule that matches the traffic decides with its Action: rule.Capture captures it, rule.Pass lets it through, rule.Reject refuses it. The traffic no rule matches is let through.
	// The backends match addresses and ports alone: a reject rule of no Protocol and no Domains is the system's, which refuses its TCP connections at once, with an ICMP port unreachable message on Linux and a reset on macOS and Windows, and drops its UDP datagrams, before they reach the proxy.
	// The traffic of a rule of a Protocol or of Domains is captured, and the Capture reads what its client sends first, within Options.SniffTimeout, before it decides by the rules: it relays what they let through to its destination itself, and resets the TCP connections and drops the UDP datagrams of what they reject.
	// A pass rule of no Protocol and no Domains is the system's for its wide destinations alone, IPv4 networks of at most 16 bits and IPv6 ones of at most 48, as 10.0.0.0/8: a narrower one, a single address above all, would take the system a rule of its own, so its traffic is captured and the Capture relays it to its destination itself, as the TUN of github.com/wzshiming/tun does. A reject rule after it that may match that traffic is then the Capture's as well, so the rules keep their order.
	// The handler tells the flows of a capture rule with a Name by it, see rule.NameOf, and rule.Mux dispatches them by it.
	// Open refuses a rule that is never reached, because an earlier rule matches all of its traffic: tcp->443 after tcp, for one.
	// A rule that captures the DNS queries, the UDP datagrams to port 53, comes before the rules that let the local networks through to capture the queries to the server of the local network, of the machine itself or of a VPN, such as the 100.100.100.100 of Tailscale.
	//
	// The TCP connections are captured through a listener, the UDP datagrams through a socket of their own for each port that a rule of a single port captures, such as the port 53 of the DNS queries, and a socket for the rest.
	// The datagrams of a socket of a single port are served as "udp" flows to that port, which a netflow.ServeMux serves with a pattern such as ":53", even where the backend cannot tell the address they were sent to, on a Linux kernel without nf_conntrack_netlink: the target of their flow is 0.0.0.0, or [::] for IPv6, with that port, and the handler answers them on its own.
	// The other datagrams need the backend to tell where they were sent, Open fails with an error that wraps errors.ErrUnsupported otherwise.
	Rules []rule.Rule
	// Sets are the sets of networks the Rules name among their destinations or their sources, as "office=tcp->@office" names the set office, see rule.Sets. Open refuses a rule that names a set Sets has not.
	// A set names the networks once for every rule that needs them, and Capture.Update changes them in every one of those rules at once.
	Sets rule.Sets
	// Mark tells the traffic of the proxy apart from the traffic of its clients, the rules let it out instead of capturing it; the zero Mark is bypass.DefaultMark.
	// The sockets of the handler that reach the destinations have to be those of a bypass.Dialer and a bypass.ListenConfig of the same Mark, see package bypass. Another program that marks its traffic the same way, or binds its sockets to the same ports on macOS and Windows, is let out as well.
	// Open refuses a Mark the platform cannot use, a value above 255 on macOS, or reserved ports that are no range of ports.
	Mark bypass.Mark
	// Gateway captures the traffic the machine routes for other machines as well as its own: that of the machines that use it as their gateway, or of the containers and virtual machines it hosts. The Rules decide it the same way, a rule of Sources matches the machines it comes from.
	// What the other machines send to an address of the machine itself, a broadcast and a multicast are left alone: a rule of @local, or of the address of the machine, never matches their traffic.
	// The machine has to route the traffic already, the system is left the way it is: forwarding has to be turned on, net.ipv4.ip_forward and net.ipv6.conf.all.forwarding on Linux, and the traffic the rules let through goes on its way as it would without them.
	// The backend redirects that traffic to an address of the interface it arrives on: Listen has to be on every address, and is 0.0.0.0 with a port the system picks when it is empty, as are the UDP sockets of single ports. Each UDP socket answers from the address the datagrams of a flow were received at. A client of the network that sends to a listener or a socket of the Capture itself is refused.
	// Only the backends of Linux, "iptables" and "nftables", can be a gateway: Open fails with an error that wraps errors.ErrUnsupported with another one.
	Gateway bool
}

// DefaultConfig returns the Config of the default capture: the rules of DefaultRules, through DefaultBackend.
// Each call returns rules of its own, the caller is free to change them.
func DefaultConfig() Config {
	return Config{Rules: DefaultRules()}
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
	c, err := engine.Open(ctx, cfg.engine())
	if err != nil {
		return nil, err
	}
	return &Capture{Backend: c.Backend, c: c}, nil
}

// engine returns the Config of the engine that cfg is.
func (cfg Config) engine() engine.Config {
	return engine.Config{Backend: cfg.Backend, Listen: cfg.Listen, Rules: cfg.Rules, Sets: cfg.Sets, Mark: cfg.Mark, Gateway: cfg.Gateway}
}

// Update replaces the Rules and the Sets of the Config of c with those of cfg, while c is served or before. The Backend, the Listen, the Mark and the Gateway of cfg are those c was opened with: they cannot change, and the zero values are the defaults, as for Open.
//
// The listener and the sockets the rules still need stay, and so do the flows they serve. Those the rules need and c has not are opened, and served at once when c is. The rules of the system are replaced in place, the traffic of the machine never goes without them. Then the listener and the sockets no rule needs any more are closed: the TCP connections the listener accepted go on, the UDP sessions of a socket end with it.
// The traffic of an address family no rule captured before is captured from then on, and the traffic of a family no rule captures any more is let alone.
// A flow to a destination the rules capture no more goes on as long as its socket stays: a TCP connection goes on, as above, and so does a UDP session whose socket other rules still need.
// A flow that was captured just before is named by the new rules, see rule.NameOf.
//
// Nothing changes when Update fails: the sockets it opened are closed again and the rules that were installed are installed again. It refuses a Config Open would refuse or that changes what cannot change, and fails once c is closed.
func (c *Capture) Update(ctx context.Context, cfg Config) error {
	return c.c.Update(ctx, cfg.engine())
}

// Close removes the rules, putting the system back the way it was, and closes the listener and sockets of c, ending a Serve of c; it reports the rules it could not remove, and is safe to call more than once.
// A Capture that Open did not return, such as the &Capture{Backend: "fake"} of a test, has nothing to close.
func (c *Capture) Close() error {
	if c.c == nil {
		return nil
	}
	return c.c.Close()
}

// Clean removes the rules left over by a run of the redirect backend that did not shut down cleanly, one of Backends; empty is DefaultBackend.
//
// The rules are state of the packet filter, which the system keeps for the whole machine whatever becomes of the process that installed them:
// a process killed before Close leaves every destination its rules capture redirected to a listener that is gone, which breaks those connections until the rules are removed.
// Clean, or the next Open, is the only way they go; a supervisor that restarts the process after a crash should call it first, as one would run cmd/tproxy -clean by hand.
// It needs administrator privileges and does not prompt for them.
func Clean(backend string) error {
	return engine.Clean(backend)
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
	// SniffTimeout is how long a flow whose rule depends on its protocol or its domain waits for its client to send what tells them, see rule.Parse; 0 means 300ms.
	// A protocol whose server speaks first, such as SMTP, waits that long before it is served.
	SniffTimeout time.Duration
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
