package elevated

import (
	"context"
	"io"
	"net"

	"github.com/wzshiming/elevate"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/internal/flowrelay"
)

// Options configure Serve and Start.
type Options struct {
	// Serve tunes the tproxy.Serve of the helper, and its AnswerTimeout and Logger those of the flows here as well: AnswerTimeout bounds how long the handler may leave a flow unanswered, and Logger reports such a flow and, without Log, what the helper logs.
	Serve tproxy.Options
	// Escape, unless nil, opens the sockets of this process out of the capture while the helper is up, see Escape. The handler reaches the targets of its flows with it.
	Escape *Escape
	// Dialer and PacketListener open the sockets of Escape in this process on Windows, which needs no administrator privileges for them, in place of those of the helper; nil means a bypass.Dialer and a bypass.ListenConfig of the Mark of the Config. They are not used elsewhere.
	// The capture has to leave their sockets alone. A PacketListener that is a PacketListenerTo as well opens the sockets of Escape.ListenPacketTo.
	Dialer         netflow.Dialer
	PacketListener netflow.PacketListener
	// Up, unless nil, is called once with the backend of the capture once it is open.
	Up func(backend string)
	// Log, unless nil, is called with each line the helper logs, those of its tproxy.Serve among them; nil logs them with Serve.Logger.
	Log func(line string)
	// DropUnsupportedUDP has a capture the backend cannot open because it cannot tell where a UDP datagram was sent, a Linux kernel without nf_conntrack_netlink, opened again without what needs that: a rule that captures the UDP of more than one port is left out, and keeps TCP when it captures both networks.
	// The UDP of single ports, such as the udp->53 of the DNS queries, is still captured, see tproxy.Config.Rules. The helper logs that it did, and leaves the same out of the rules of Capture.Update. Without it Serve fails with the error of tproxy.Open, which wraps errors.ErrUnsupported.
	DropUnsupportedUDP bool
	// Run runs the helper with the arguments it is given, a RunFunc that is RunRelay, and the writer of what the helper logs; nil means Run with Launcher, which runs it in this process when it has administrator privileges and in a child with them otherwise, which Launcher starts.
	Run func(ctx context.Context, args []string, out io.Writer, run RunFunc) error
	// Launcher starts the child of Run when Run is nil; nil is elevate.Launch, which prompts the user for administrator privileges.
	Launcher elevate.Launcher
}

// relay returns opts as package flowrelay takes them.
func (opts Options) relay() flowrelay.Options {
	run := opts.Run
	if run == nil {
		run = func(ctx context.Context, args []string, out io.Writer, run RunFunc) error {
			return Run(ctx, opts.Launcher, args, out, run)
		}
	}
	o := flowrelay.Options{
		Serve:              opts.Serve,
		Dialer:             opts.Dialer,
		PacketListener:     opts.PacketListener,
		Up:                 opts.Up,
		Log:                opts.Log,
		DropUnsupportedUDP: opts.DropUnsupportedUDP,
		Run: func(ctx context.Context, args []string, out io.Writer) error {
			return run(ctx, args, out, RunRelay)
		},
	}
	if opts.Escape != nil {
		o.Escape = &opts.Escape.e
	}
	return o
}

// Serve captures the traffic cfg describes in a helper with administrator privileges, see Run, and serves each of its flows with handler in this process, until ctx ends or the capture stops.
// The helper opens the capture with tproxy.Open and serves it with tproxy.Serve, relaying each flow to this process over loopback, so handler is that of this process, with its state, whether the helper runs in a child or in this very process:
// a TCP flow is a stream, half-closes and resets passed on both ways, and a UDP flow carries its datagrams with the addresses they were sent to and from; a flow refused with Reject, Drop or RejectICMP is refused so in the helper.
// The sockets handler and the rest of this process open while the traffic is captured have to stay out of the capture: opts.Escape opens them through the helper, or in this process on Windows, as those of package bypass of cfg.Mark.
// The program has to dispatch Command to Helper with RunRelay, see the package documentation. Serve is Start, then Capture.Wait; Start returns a Capture whose rules can be changed while it is served.
//
// It returns ctx.Err() once ctx ends, and otherwise why the capture stopped: ErrDenied when the user declined the administrator prompt, and an error with what the helper said last when it failed and said why.
func Serve(ctx context.Context, cfg tproxy.Config, handler netflow.Handler, opts Options) error {
	return flowrelay.Serve(ctx, cfg, handler, opts.relay())
}

// Start is Serve until the capture is open: it returns once the helper opened the capture, after Options.Up was called, or the error Serve would return when it does not open, ctx.Err() once ctx ends among them.
// The Capture is served until ctx ends, the capture stops or Capture.Close is called, and Capture.Update changes its rules meanwhile.
func Start(ctx context.Context, cfg tproxy.Config, handler netflow.Handler, opts Options) (*Capture, error) {
	c, err := flowrelay.Start(ctx, cfg, handler, opts.relay())
	if err != nil {
		return nil, err
	}
	return &Capture{Backend: c.Backend, c: c}, nil
}

// Capture is a capture that Start opened in its helper, and serves with its handler.
type Capture struct {
	// Backend is the name of the redirect backend that captures the traffic.
	Backend string

	c *flowrelay.Capture
}

// Update replaces the Rules and the Sets of the capture with those of cfg, by tproxy.Capture.Update in the helper, over the connection the sockets of Escape take:
// the flows the rules still capture go on, and nothing changes when it fails, see there. The Backend, the Listen and the Mark of cfg are those Start was given, they cannot change.
// Under Options.DropUnsupportedUDP the rules leave out the UDP the capture cannot open, as Start does. It fails once the capture stopped.
func (c *Capture) Update(ctx context.Context, cfg tproxy.Config) error {
	return c.c.Update(ctx, cfg)
}

// Wait waits for the capture to stop and returns why, as Serve does: ctx.Err() once the ctx of Start ended, nil once Close stopped it, and otherwise why it stopped, with what the helper said last when it failed and said why.
func (c *Capture) Wait() error {
	return c.c.Wait()
}

// Close stops the capture and waits for the helper to remove its rules. It returns nil, or why the capture had stopped already, as Wait does. It is safe to call more than once.
func (c *Capture) Close() error {
	return c.c.Close()
}

// RunRelay is the RunFunc of the helper of Serve: a program that calls Serve dispatches Command to Helper with it, and Serve runs it with Run. It is the Run of the zero Relayer.
// It opens the capture its args describe, relays each of its flows to the process that called Serve, opens the sockets of Escape out of the capture, and updates the capture as Capture.Update asks, until ctx ends.
// What it logs, and the address of its socket service with its secret, which only that process may learn, goes to out.
func RunRelay(ctx context.Context, args []string, out io.Writer) error {
	return Relayer{}.Run(ctx, args, out)
}

// Relayer is the helper of Serve with parts of its own: its zero value is that of RunRelay, and a test replaces the capture and the sockets with fakes of its own, to drive Serve without administrator privileges or a packet filter:
//
//	relayer := elevated.Relayer{
//		Open: func(context.Context, tproxy.Config) (*tproxy.Capture, error) { return &tproxy.Capture{Backend: "fake"}, nil },
//		Serve: func(ctx context.Context, _ *tproxy.Capture, h netflow.Handler, _ tproxy.Options) error {
//			// Hand flows to h, the relay to the handler of Serve, until ctx ends.
//			<-ctx.Done()
//			return ctx.Err()
//		},
//	}
//	err := elevated.Serve(ctx, cfg, handler, elevated.Options{Run: func(ctx context.Context, args []string, out io.Writer, _ elevated.RunFunc) error {
//		return relayer.Run(ctx, args, out)
//	}})
//
// A Capture a fake Open makes is one of its Backend alone, which Serve says to Options.Up: the Serve of the Relayer has to be a fake as well, tproxy.Serve serves only a Capture of tproxy.Open, and so does its Update when Capture.Update is called, and the Relayer closes such a Capture to no effect.
type Relayer struct {
	// Open opens the capture of the Config Serve was given, with the rules less the UDP of more than one port once more after it failed with errors.ErrUnsupported, under Options.DropUnsupportedUDP; nil means tproxy.Open.
	Open func(context.Context, tproxy.Config) (*tproxy.Capture, error)
	// Serve serves the Capture of Open with the handler that relays each flow to the process that called Serve, and the tproxy.Options of that process, whose Logger writes to it, until ctx ends; nil means tproxy.Serve.
	Serve func(context.Context, *tproxy.Capture, netflow.Handler, tproxy.Options) error
	// Update changes the rules of the Capture of Open to those of the Config of Capture.Update, less the UDP of more than one port as for Open; nil means tproxy.Capture.Update.
	Update func(context.Context, *tproxy.Capture, tproxy.Config) error
	// Dialer and PacketListener open the sockets of Escape, but on Windows, see Options.Dialer, which the capture has to leave alone; nil means a bypass.Dialer and a bypass.ListenConfig of the Mark of the Config.
	// A PacketListener that is a PacketListenerTo as well opens the sockets of Escape.ListenPacketTo, and ListenPacket those of Escape.ListenPacket.
	Dialer         netflow.Dialer
	PacketListener netflow.PacketListener
}

// Run is the RunFunc of the helper of Serve with the parts of r, see RunRelay.
func (r Relayer) Run(ctx context.Context, args []string, out io.Writer) error {
	return flowrelay.Relayer(r).Run(ctx, args, out)
}

// PacketListenerTo is a netflow.PacketListener whose socket depends on the destination of its first datagram, as one bound to the interface that reaches it, see Relayer.
type PacketListenerTo = flowrelay.PacketListenerTo

// Escape opens the sockets of the process that calls Serve out of its capture: through the helper, whose sockets are those of package bypass, which the capture leaves alone, while the capture is up, and directly otherwise, when nothing is captured.
// The handler of Serve reaches the targets of its flows with it, a netflow.Dialer and a netflow.PacketListener, and so does anything else of the process whose traffic the rules would capture.
// A socket is one of this process, which outlives the helper, and whose bytes and datagrams no other process copies: on Linux and macOS the very socket the helper opened, handed over to this process,
// and on Windows, where a socket stays out of the capture by its port alone, which takes no administrator privileges, one this process opens itself with Options.Dialer and Options.PacketListener.
// Only where the Unix socket of the helper cannot be reached does the socket stay with the helper, which relays it over loopback, and fails once that helper stops.
// Its zero value dials directly. It is safe for concurrent use.
type Escape struct {
	e flowrelay.Escape
}

// Relayed reports whether the sockets are opened out of the capture of a helper, as they are from the hello of the helper of a Serve until that Serve returns.
func (e *Escape) Relayed() bool {
	return e.e.Relayed()
}

// DialContext dials address on network, "tcp" or "udp" with or without a family, out of the capture.
// Through the helper, the conn is the *net.TCPConn or the *net.UDPConn of the socket the helper dialed where sockets pass, see Escape; otherwise that of TCP half-closes with CloseWrite and resets the connection with Reset, both passed on to the target, and that of UDP carries a datagram in each Write and Read.
func (e *Escape) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return e.e.DialContext(ctx, network, address)
}

// ListenPacket opens a UDP socket on network and address out of the capture.
// Through the helper, a datagram may be sent to a name, an address of another type than *net.UDPAddr, which the resolver of Go resolves over sockets of the escape.
// Where sockets pass, see Escape, the conn holds the *net.UDPConn of the socket the helper opened, and otherwise a datagram is at most 65535 bytes with its address.
func (e *Escape) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return e.e.ListenPacket(ctx, network, address)
}

// ListenPacketTo is ListenPacket for datagrams to destination, an address or a name and its port, which the helper opens the socket for with the ListenPacketTo of its PacketListener when that is a PacketListenerTo, see Relayer; "" is ListenPacket.
func (e *Escape) ListenPacketTo(ctx context.Context, network, address, destination string) (net.PacketConn, error) {
	return e.e.ListenPacketTo(ctx, network, address, destination)
}
