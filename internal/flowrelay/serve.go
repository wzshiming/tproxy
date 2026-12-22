// Package flowrelay relays the flows of a capture of package tproxy from a helper with administrator privileges to the process that serves them, the Serve of package elevated:
// the helper, the Run of a Relayer, opens the capture and relays each flow over loopback, or passes the socket of a TCP flow itself where sockets pass, see passing.go, and the process serves them with its own handler, opens its sockets out of the capture through the helper with Escape, and changes the rules of the capture with Capture.Update.
// It knows nothing of how the helper gets its privileges: Options.Run runs it, in a child or in the very process.
package flowrelay

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wzshiming/elevate"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/capture"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/bypass"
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
	// The UDP of single ports, such as the udp->53 of the DNS queries, is still captured, see tproxy.Config.Rules. The helper logs that it did, and leaves the same out of the rules of an Update. Without it Serve fails with the error of tproxy.Open, which wraps errors.ErrUnsupported.
	DropUnsupportedUDP bool
	// Run runs the helper: the Run of a Relayer with the arguments it is given and the writer of what the helper logs, in this process or in another one. It is required.
	Run func(ctx context.Context, args []string, out io.Writer) error
}

// sockets returns what opens the sockets of Escape in this process, out of the capture of m.
func (opts Options) sockets(m bypass.Mark) (netflow.Dialer, netflow.PacketListener) {
	dialer, listen := opts.Dialer, opts.PacketListener
	if dialer == nil {
		dialer = &bypass.Dialer{Mark: m}
	}
	if listen == nil {
		listen = &bypass.ListenConfig{Mark: m}
	}
	return dialer, listen
}

// The lines the helper of Serve says to it among those it logs.
const (
	// helloLine, the address of its socket service, its secret in hex and, where it listens on one, the path of its Unix socket, see passing.go, comes first.
	helloLine = "tproxy-elevated-relay"
	// upLine, the backend of the capture, comes once the capture is open.
	upLine = "tproxy-elevated-up"
)

// defaultAnswerTimeout is the AnswerTimeout of tproxy.Options when it is 0.
const defaultAnswerTimeout = 30 * time.Second

// Serve captures the traffic cfg describes in the helper opts.Run runs and serves each of its flows with handler in this process, until ctx ends or the capture stops: it is Start, then Wait.
// The helper opens the capture with tproxy.Open and serves it with tproxy.Serve, relaying each flow to this process over loopback, so handler is that of this process, with its state, whether the helper runs in a child or in this very process;
// on Linux and macOS it passes the socket of a TCP flow to this process instead, over a Unix socket in a directory only this user may enter, which neither process then copies the bytes of:
// a TCP flow is a stream, half-closes and resets passed on both ways, and a UDP flow carries its datagrams with the addresses they were sent to and from; a flow refused with Reject, Drop or RejectICMP is refused so in the helper.
// The sockets handler and the rest of this process open while the traffic is captured have to stay out of the capture: opts.Escape opens them through the helper, or in this process on Windows, as those of package bypass of cfg.Mark.
//
// It returns ctx.Err() once ctx ends, and otherwise why the capture stopped, with what the helper said last when it failed and said why.
func Serve(ctx context.Context, cfg tproxy.Config, handler netflow.Handler, opts Options) error {
	c, err := Start(ctx, cfg, handler, opts)
	if err != nil {
		return err
	}
	return c.Wait()
}

// Capture is a capture that Start started: its helper serves it until the ctx of Start ends, the capture stops or Close is called.
type Capture struct {
	// Backend is the name of the redirect backend that captures the traffic.
	Backend string

	ctx    context.Context
	cancel context.CancelFunc
	up     chan struct{}
	done   chan struct{}
	// addr and secret are those of the socket service of the helper, which its hello says before the capture is up.
	addr   string
	secret []byte

	mu     sync.Mutex
	closed bool
	err    error
}

// Start starts the helper of Serve with opts.Run and returns once the capture is open, as Serve does before it waits, or the error Serve would return when it does not open: ctx.Err() once ctx ends.
// The capture is served until ctx ends, it stops, or Close is called; Update changes its rules meanwhile.
func Start(ctx context.Context, cfg tproxy.Config, handler netflow.Handler, opts Options) (*Capture, error) {
	if opts.Run == nil {
		return nil, errors.New("tproxy: Options.Run of the relay is nil")
	}
	logger := flowlog.OrDefault(opts.Serve.Logger)
	if handler == nil {
		handler = netflow.RejectHandler()
	}
	answerTimeout := opts.Serve.AnswerTimeout
	if answerTimeout <= 0 {
		answerTimeout = defaultAnswerTimeout
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("tproxy: listen for the flows of the helper: %w", err)
	}
	inner, cancel := context.WithCancel(ctx)
	c := &Capture{ctx: ctx, cancel: cancel, up: make(chan struct{}), done: make(chan struct{})}
	server := &flowServer{handler: handler, answerTimeout: answerTimeout, logger: logger, ready: make(chan struct{})}
	var served sync.WaitGroup
	served.Go(func() { server.serve(inner, ln) })

	var gen uint64
	escape := opts.Escape
	if escape == nil {
		escape = &Escape{}
	}
	var last string
	// line runs under out's lock, which guards gen, last, and c.addr, c.secret and c.Backend until up is closed.
	out := &lineWriter{}
	out.line = func(line string) {
		fields := strings.Fields(line)
		switch {
		case (len(fields) == 3 || len(fields) == 4) && fields[0] == helloLine && c.addr == "":
			secret, err := parseSecret(fields[2])
			if err != nil {
				last = err.Error()
				return
			}
			server.setSecret(secret)
			unix := ""
			if len(fields) == 4 && passSockets {
				// The TCP flows come over the Unix socket of the helper, see passing.go.
				unix = fields[3]
				served.Go(func() {
					receiveFlows(inner, unix, secret, func(conn *net.UnixConn) { server.serveConn(inner, conn) })
				})
			}
			c.addr, c.secret = fields[1], secret
			h := helper{addr: fields[1], unix: unix, secret: secret}
			if opensSockets {
				h.dialer, h.listen = opts.sockets(cfg.Mark)
			}
			gen = escape.set(h)
		case len(fields) == 2 && fields[0] == upLine && c.addr != "":
			select {
			case <-c.up:
				return
			default:
			}
			c.Backend = fields[1]
			if opts.Up != nil {
				opts.Up(fields[1])
			}
			close(c.up)
		default:
			last = line
			if opts.Log != nil {
				opts.Log(line)
			} else {
				logger.Println(line)
			}
		}
	}
	// The helper waits a little longer than the handler here may take to answer, so that a flow left unanswered is refused here first.
	serveOpts := opts.Serve
	serveOpts.AnswerTimeout = answerTimeout + headerTimeout
	args := relayArgs(relaySettings{flows: ln.Addr().String(), cfg: cfg, serve: serveOpts, dropUnsupportedUDP: opts.DropUnsupportedUDP})
	go func() {
		err := opts.Run(inner, args, out)
		out.Flush()
		out.mu.Lock()
		said := last
		escape.clear(gen)
		out.mu.Unlock()
		cancel()
		ln.Close()
		served.Wait()

		c.mu.Lock()
		defer c.mu.Unlock()
		switch {
		case c.closed:
			err = nil
		case ctx.Err() != nil:
			err = ctx.Err()
		case err == nil:
			err = errors.New("tproxy: the capture with administrator privileges stopped")
		default:
			if exit, ok := errors.AsType[*elevate.ExitError](err); ok && said != "" {
				// The helper said why already.
				err = fmt.Errorf("%s (%w)", said, exit)
			}
		}
		c.err = err
		close(c.done)
	}()
	select {
	case <-c.up:
		return c, nil
	case <-c.done:
		return nil, c.err
	}
}

// Wait waits for the capture to stop and returns why, as Serve does: ctx.Err() once the ctx of Start ended, nil once Close stopped it, and otherwise why it stopped, with what the helper said last when it failed and said why.
func (c *Capture) Wait() error {
	<-c.done
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Close stops the capture and waits for the helper to remove its rules. It returns nil, or why the capture had stopped already, as Wait does. It is safe to call more than once.
func (c *Capture) Close() error {
	c.mu.Lock()
	select {
	case <-c.done:
	default:
		c.closed = true
	}
	c.mu.Unlock()
	c.cancel()
	return c.Wait()
}

// Update replaces the rules and the sets of the capture with those of cfg, by tproxy.Capture.Update in the helper: the flows the rules still capture go on, and nothing changes when it fails, see there.
// The Backend, the Listen and the Mark of cfg are those of Start, they cannot change. Under Options.DropUnsupportedUDP the rules leave out what the capture cannot open, as Start did.
// It fails once the capture stopped.
func (c *Capture) Update(ctx context.Context, cfg tproxy.Config) error {
	select {
	case <-c.done:
		return fmt.Errorf("tproxy: the capture stopped: %w", net.ErrClosed)
	default:
	}
	var d net.Dialer
	stream, err := d.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return fmt.Errorf("tproxy: reach the helper with administrator privileges: %w", err)
	}
	defer stream.Close()
	stop := context.AfterFunc(ctx, func() { stream.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	err = writeUpdate(stream, c.secret, configArgs(cfg))
	if err == nil {
		err = readResult(stream)
	}
	if !stop() && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// lineWriter calls line with each line written to it.
type lineWriter struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	line func(string)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	for {
		i := bytes.IndexByte(w.buf.Bytes(), '\n')
		if i < 0 {
			return len(p), nil
		}
		line := strings.TrimRight(string(w.buf.Next(i+1)), "\r\n")
		if line != "" {
			w.line(line)
		}
	}
}

// Flush calls line with what is left without a newline.
func (w *lineWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if line := strings.TrimSpace(w.buf.String()); line != "" {
		w.line(line)
	}
	w.buf.Reset()
}

// flowServer serves the flows the helper relays, over loopback and over the channel of opFlows, see passing.go.
type flowServer struct {
	handler       netflow.Handler
	answerTimeout time.Duration
	logger        netflow.Logger

	once   sync.Once
	ready  chan struct{}
	secret []byte
}

func (s *flowServer) setSecret(secret []byte) {
	s.once.Do(func() {
		s.secret = secret
		close(s.ready)
	})
}

func (s *flowServer) serve(ctx context.Context, ln net.Listener) {
	var flows sync.WaitGroup
	defer flows.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		flows.Go(func() { s.serveConn(ctx, conn) })
	}
}

func (s *flowServer) serveConn(ctx context.Context, conn net.Conn) {
	// The helper relays flows only once it said hello, which may reach here after its first flow.
	select {
	case <-s.ready:
	case <-ctx.Done():
		conn.Close()
		return
	case <-time.After(headerTimeout):
		conn.Close()
		return
	}
	conn.SetDeadline(time.Now().Add(headerTimeout))
	op, fields, err := readHeader(conn, s.secret, 3)
	if err != nil || op != opFlow {
		conn.Close()
		return
	}
	conn.SetDeadline(time.Time{})
	network := fields[0]
	target, err1 := netip.ParseAddrPort(fields[1])
	client, err2 := netip.ParseAddrPort(fields[2])
	if err1 != nil || err2 != nil {
		conn.Close()
		return
	}
	// The answer goes back to the helper: a status byte, then the stream or the frames of the flow, or how the flow is refused.
	accept := func() (net.Conn, error) {
		if _, err := conn.Write([]byte{statusOK}); err != nil {
			conn.Close()
			return nil, err
		}
		if network == "udp" {
			return newFrameConn(conn, net.UDPAddrFromAddrPort(target), net.UDPAddrFromAddrPort(client)), nil
		}
		if uc, ok := conn.(*net.UnixConn); ok {
			// The socket of the flow comes next, see handOff.
			_, tc, err := receiveTCP(uc)
			if err != nil {
				return nil, err
			}
			conn = tc
		}
		return &streamConn{Conn: conn, local: net.TCPAddrFromAddrPort(target), remote: net.TCPAddrFromAddrPort(client)}, nil
	}
	refuse := func(status byte) func() {
		return func() {
			conn.Write([]byte{status})
			conn.Close()
		}
	}
	refusal := capture.Refuse{
		Reject: refuse(statusFailed),
		RejectICMP: func(e netflow.ICMPError) {
			writeICMP(conn, client, e)
			conn.Close()
		},
	}
	switch network {
	case "tcp":
		refusal.Drop = refuse(statusDrop)
	case "udp":
	default:
		refusal.Reject()
		return
	}
	f := capture.NewFlow(network, target, client, accept, refusal)
	capture.Serve(ctx, s.handler, f, s.answerTimeout, s.logger)
}

// relaySettings are what the arguments of the Run of a Relayer say.
type relaySettings struct {
	// flows is the address the flows are relayed to.
	flows              string
	cfg                tproxy.Config
	serve              tproxy.Options
	dropUnsupportedUDP bool
}

// relayArgs are the arguments of the Run of a Relayer that say s: the flags of configArgs, and the rest of what can be said in flags; the Logger of s.serve is not among them.
func relayArgs(s relaySettings) []string {
	args := append([]string{"-flows=" + s.flows}, configArgs(s.cfg)...)
	if s.serve.AnswerTimeout != 0 {
		args = append(args, "-answer-timeout="+s.serve.AnswerTimeout.String())
	}
	if s.serve.MaxUDPSessions != 0 {
		args = append(args, "-max-udp-sessions="+strconv.Itoa(s.serve.MaxUDPSessions))
	}
	if s.serve.SessionQueueLen != 0 {
		args = append(args, "-session-queue-len="+strconv.Itoa(s.serve.SessionQueueLen))
	}
	if s.serve.SniffTimeout != 0 {
		args = append(args, "-sniff-timeout="+s.serve.SniffTimeout.String())
	}
	if s.dropUnsupportedUDP {
		args = append(args, "-drop-unsupported-udp")
	}
	return args
}

// configArgs are the flags that say cfg: the rules in their text, each set as name=networks, and the rest of its fields.
func configArgs(cfg tproxy.Config) []string {
	var args []string
	if cfg.Backend != "" {
		args = append(args, "-backend="+cfg.Backend)
	}
	if cfg.Listen != "" {
		args = append(args, "-listen="+cfg.Listen)
	}
	for _, r := range cfg.Rules {
		args = append(args, "-rule="+r.String())
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Sets)) {
		args = append(args, "-set="+name+"="+joinPrefixes(cfg.Sets[name]))
	}
	if cfg.Mark.Value != 0 {
		args = append(args, "-mark="+strconv.FormatUint(uint64(cfg.Mark.Value), 10))
	}
	if ports := cfg.Mark.Ports; ports.First != 0 || ports.Last != 0 {
		args = append(args, fmt.Sprintf("-reserved-ports=%d..%d", ports.First, ports.Last))
	}
	return args
}

func joinPrefixes(prefixes []netip.Prefix) string {
	s := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		s[i] = prefix.String()
	}
	return strings.Join(s, ",")
}

// parseRelayArgs reads what relayArgs wrote.
func parseRelayArgs(args []string) (s relaySettings, err error) {
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configFlags(fs, &s.cfg)
	fs.StringVar(&s.flows, "flows", "", "")
	fs.DurationVar(&s.serve.AnswerTimeout, "answer-timeout", 0, "")
	fs.IntVar(&s.serve.MaxUDPSessions, "max-udp-sessions", 0, "")
	fs.IntVar(&s.serve.SessionQueueLen, "session-queue-len", 0, "")
	fs.DurationVar(&s.serve.SniffTimeout, "sniff-timeout", 0, "")
	fs.BoolVar(&s.dropUnsupportedUDP, "drop-unsupported-udp", false, "")
	if err := fs.Parse(args); err != nil {
		return s, fmt.Errorf("tproxy: the arguments of the relay: %w", err)
	}
	if fs.NArg() != 0 || s.flows == "" {
		return s, fmt.Errorf("tproxy: the arguments of the relay %q, want those of Serve", args)
	}
	return s, nil
}

// parseConfigArgs reads what configArgs wrote.
func parseConfigArgs(args []string) (cfg tproxy.Config, err error) {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configFlags(fs, &cfg)
	if err := fs.Parse(args); err != nil {
		return cfg, fmt.Errorf("tproxy: the config of the update: %w", err)
	}
	if fs.NArg() != 0 {
		return cfg, fmt.Errorf("tproxy: the config of the update %q, want that of Update", args)
	}
	return cfg, nil
}

// configFlags defines the flags of configArgs on fs, which set cfg.
func configFlags(fs *flag.FlagSet, cfg *tproxy.Config) {
	fs.StringVar(&cfg.Backend, "backend", "", "")
	fs.StringVar(&cfg.Listen, "listen", "", "")
	fs.Func("rule", "", func(text string) error {
		r, err := rule.Parse(text)
		if err != nil {
			return err
		}
		cfg.Rules = append(cfg.Rules, r)
		return nil
	})
	fs.Func("set", "", func(value string) error {
		name, list, ok := strings.Cut(value, "=")
		if !ok {
			return errors.New("want NAME=NETWORKS")
		}
		var set []netip.Prefix
		if list != "" {
			for item := range strings.SplitSeq(list, ",") {
				p, err := netip.ParsePrefix(item)
				if err != nil {
					return err
				}
				set = append(set, p)
			}
		}
		if cfg.Sets == nil {
			cfg.Sets = rule.Sets{}
		}
		cfg.Sets[name] = set
		return nil
	})
	fs.Func("mark", "", func(value string) error {
		n, err := strconv.ParseUint(value, 10, 32)
		cfg.Mark.Value = uint32(n)
		return err
	})
	fs.Func("reserved-ports", "", func(value string) error {
		first, last, ok := strings.Cut(value, "..")
		a, err1 := strconv.ParseUint(first, 10, 16)
		b, err2 := strconv.ParseUint(last, 10, 16)
		if !ok || err1 != nil || err2 != nil {
			return fmt.Errorf("want FIRST..LAST, not %q", value)
		}
		cfg.Mark.Ports.First, cfg.Mark.Ports.Last = uint16(a), uint16(b)
		return nil
	})
}

// withoutUDPRelay returns the rules less what needs the backend to tell where a datagram was sent: the capture of UDP to more than one port.
// A rule that captures both networks keeps TCP; a UDP rule of a single port, such as udp->53 of the DNS queries, stays.
// It reports whether it changed anything.
func withoutUDPRelay(rules []rule.Rule) ([]rule.Rule, bool) {
	kept := make([]rule.Rule, 0, len(rules))
	changed := false
	for _, r := range rules {
		single := len(r.Ports) == 1 && r.Ports[0].First == r.Ports[0].Last
		if r.Action != rule.Capture || r.Network == rule.TCP || single {
			kept = append(kept, r)
			continue
		}
		changed = true
		if r.Network == rule.AnyNetwork {
			r.Network = rule.TCP
			kept = append(kept, r)
		}
	}
	return kept, changed
}

// Relayer is the helper of Serve: its zero value opens the capture with tproxy.Open, and a test replaces the capture and the sockets with fakes of its own, to drive Serve without administrator privileges or a packet filter.
// A Capture a fake Open makes is one of its Backend alone, which Serve says to Options.Up: the Serve of the Relayer has to be a fake as well, tproxy.Serve serves only a Capture of tproxy.Open, and so does its Update, and the Relayer closes such a Capture to no effect.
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

// PacketListenerTo is a netflow.PacketListener whose socket depends on the destination of its first datagram, as one bound to the interface that reaches it, see Relayer.
type PacketListenerTo interface {
	netflow.PacketListener
	// ListenPacketTo opens a UDP socket on network and address for datagrams to destination, an address or a name and its port.
	ListenPacketTo(ctx context.Context, network, address, destination string) (net.PacketConn, error)
}

// Run is the helper of Serve with the parts of r: it opens the capture its args describe, relays each of its flows to the process that called Serve, opens the sockets of Escape out of the capture, and updates the capture as Capture.Update asks, until ctx ends.
// What it logs, and the address of its socket service with its secret, which only that process may learn, goes to out.
func (r Relayer) Run(ctx context.Context, args []string, out io.Writer) error {
	s, err := parseRelayArgs(args)
	if err != nil {
		return err
	}
	cfg := s.cfg
	open, serve, update := r.Open, r.Serve, r.Update
	if open == nil {
		open = tproxy.Open
	}
	if serve == nil {
		serve = tproxy.Serve
	}
	if update == nil {
		update = func(ctx context.Context, c *tproxy.Capture, cfg tproxy.Config) error { return c.Update(ctx, cfg) }
	}
	dialer, listen := r.Dialer, r.PacketListener
	if dialer == nil {
		dialer = &bypass.Dialer{Mark: cfg.Mark}
	}
	if listen == nil {
		listen = &bypass.ListenConfig{Mark: cfg.Mark}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("tproxy: listen for the sockets of the process out of the capture: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	secret := newSecret()
	flows := newFlowChannel()
	service := &socketService{secret: secret, dialer: dialer, listen: listen, flows: flows}
	var served sync.WaitGroup
	served.Go(func() { service.serve(ctx, ln) })
	hello := fmt.Sprintf("%s %s %s", helloLine, ln.Addr(), hex.EncodeToString(secret))
	var (
		unixLn  *net.UnixListener
		unixDir string
	)
	if passSockets {
		// The TCP sockets of Escape and the TCP flows pass over a Unix socket, see passing.go.
		if unixLn, unixDir, err = listenUnixSockets(); err != nil {
			fmt.Fprintf(out, "tproxy: relaying TCP over loopback: %v\n", err)
		} else {
			served.Go(func() { service.serve(ctx, unixLn) })
			hello += " " + unixLn.Addr().String()
		}
	}
	defer func() {
		cancel()
		ln.Close()
		if unixLn != nil {
			unixLn.Close()
		}
		served.Wait()
		if unixDir != "" {
			os.RemoveAll(unixDir)
		}
	}()
	if _, err := fmt.Fprintln(out, hello); err != nil {
		return err
	}
	if unixLn != nil {
		flows.wait(ctx)
	}

	dropped := false
	c, err := open(ctx, cfg)
	if errors.Is(err, errors.ErrUnsupported) && s.dropUnsupportedUDP {
		// A machine that cannot tell where a datagram was sent still captures TCP and the UDP of single ports, DNS among them.
		if rules, changed := withoutUDPRelay(cfg.Rules); changed {
			fmt.Fprintf(out, "tproxy: capturing TCP and the UDP of single ports only: %v\n", err)
			cfg.Rules = rules
			dropped = true
			c, err = open(ctx, cfg)
		}
	}
	if err != nil {
		return err
	}
	service.setUpdate(func(ctx context.Context, cfg tproxy.Config) error {
		// The service serves the updates one at a time, which guards dropped.
		if dropped {
			cfg.Rules, _ = withoutUDPRelay(cfg.Rules)
			return update(ctx, c, cfg)
		}
		err := update(ctx, c, cfg)
		if errors.Is(err, errors.ErrUnsupported) && s.dropUnsupportedUDP {
			if rules, changed := withoutUDPRelay(cfg.Rules); changed {
				fmt.Fprintf(out, "tproxy: capturing TCP and the UDP of single ports only: %v\n", err)
				cfg.Rules = rules
				dropped = true
				err = update(ctx, c, cfg)
			}
		}
		return err
	})
	if _, err := fmt.Fprintf(out, "%s %s\n", upLine, c.Backend); err != nil {
		c.Close()
		return err
	}
	opts := s.serve
	opts.Logger = log.New(out, "", 0)
	err = serve(ctx, c, &flowRelay{addr: s.flows, flows: flows, secret: secret}, opts)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// flowRelay is the handler of the helper: it relays each flow to the process that called Serve, at addr, and passes a TCP flow over the channel of flows instead while the process holds it open, see passing.go.
type flowRelay struct {
	addr   string
	flows  *flowChannel
	secret []byte
}

// dial connects to the process for a flow of network; release closes what the helper keeps of the connection until the process answers over it, see passing.go.
func (r *flowRelay) dial(ctx context.Context, network string) (conn net.Conn, release func(), err error) {
	if network == "tcp" {
		if conn, far := r.flows.open(); conn != nil {
			return conn, sync.OnceFunc(func() { far.Close() }), nil
		}
	}
	var d net.Dialer
	conn, err = d.DialContext(ctx, "tcp", r.addr)
	return conn, func() {}, err
}

func (r *flowRelay) ServeFlow(ctx context.Context, f netflow.Flow) {
	conn, release, err := r.dial(ctx, f.Network())
	if err != nil {
		f.Reject()
		return
	}
	defer release()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var status [1]byte
	err = writeHeader(conn, r.secret, opFlow, f.Network(), f.Target().String(), f.Client().String())
	if err == nil {
		_, err = io.ReadFull(conn, status[:])
	}
	// The process holds its end of the pair once it answered.
	release()
	if err != nil || status[0] != statusOK {
		refuse(conn, f, status[0], err)
		conn.Close()
		return
	}
	local, err := netflow.Accept(f)
	if err != nil {
		conn.Close()
		return
	}
	if f.Network() == "udp" {
		session, ok := local.(net.PacketConn)
		if !ok {
			local.Close()
			conn.Close()
			return
		}
		remote := newFrameConn(conn, nil, net.UDPAddrFromAddrPort(f.Target()))
		pumpPackets(session, remote, sameAddr)
		return
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		handOff(ctx, uc, local)
		return
	}
	pipe(local, conn)
}

// refuse refuses f as status says, which conn carries the rest of; a flow whose answer did not come, as err says, is rejected.
func refuse(conn net.Conn, f netflow.Flow, status byte, err error) {
	switch {
	case err != nil:
		f.Reject()
	case status == statusDrop:
		if tf, ok := netflow.AsTCP(f); ok {
			tf.Drop()
			return
		}
		f.Reject()
	case status == statusICMP:
		e, ok := readICMP(conn, f.Client())
		if !ok {
			f.Reject()
			return
		}
		netflow.RejectICMP(f, e)
	default:
		f.Reject()
	}
}

// socketService opens the sockets of Escape out of the capture, and updates the capture as Capture.Update asks.
type socketService struct {
	secret []byte
	dialer netflow.Dialer
	listen netflow.PacketListener
	// flows is the channel of the TCP flows, which a Unix connection with opFlows opens.
	flows *flowChannel

	// mu serves one update at a time, with update, nil until the capture is open.
	mu     sync.Mutex
	update func(context.Context, tproxy.Config) error
}

func (s *socketService) setUpdate(update func(context.Context, tproxy.Config) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.update = update
}

// serveUpdate updates the capture with the config of conn and answers with the result.
func (s *socketService) serveUpdate(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	args, err := readUpdate(conn)
	if err != nil {
		return
	}
	conn.SetDeadline(time.Time{})
	cfg, err := parseConfigArgs(args)
	if err == nil {
		s.mu.Lock()
		if s.update == nil {
			err = errors.New("tproxy: the capture is not open yet")
		} else {
			err = s.update(ctx, cfg)
		}
		s.mu.Unlock()
	}
	writeResult(conn, err)
}

func (s *socketService) serve(ctx context.Context, ln net.Listener) {
	var conns sync.WaitGroup
	defer conns.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		conns.Go(func() { s.serveConn(ctx, conn) })
	}
}

func (s *socketService) serveConn(ctx context.Context, conn net.Conn) {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(headerTimeout))
	op, err := readOp(conn, s.secret)
	if err != nil {
		conn.Close()
		return
	}
	if op == opUpdate {
		s.serveUpdate(ctx, conn)
		return
	}
	if op == opFlows {
		if uc, ok := conn.(*net.UnixConn); ok && s.flows != nil {
			s.flows.serve(ctx, uc)
			return
		}
		conn.Close()
		return
	}
	n := 2
	if op == opListen {
		n = 3
	}
	fields, err := readFields(conn, n)
	if err != nil {
		conn.Close()
		return
	}
	conn.SetDeadline(time.Time{})
	network, address := fields[0], fields[1]
	switch op {
	case opDial:
		out, err := s.dialer.DialContext(ctx, network, address)
		if err != nil {
			writeAnswer(conn, nil, nil, err)
			conn.Close()
			return
		}
		if err := writeAnswer(conn, out.LocalAddr(), out.RemoteAddr(), nil); err != nil {
			out.Close()
			conn.Close()
			return
		}
		if isUDP(network) {
			connected, ok := out.(net.PacketConn)
			if !ok {
				out.Close()
				conn.Close()
				return
			}
			// A connected socket sends to its peer whatever the address.
			packets := connectedPacketConn{connected, out}
			if uc, ok := conn.(*net.UnixConn); ok {
				handOffPackets(ctx, uc, out, packets, sameAddr)
				return
			}
			pumpPackets(newFrameConn(conn, nil, nil), packets, sameAddr)
			return
		}
		if uc, ok := conn.(*net.UnixConn); ok {
			handOff(ctx, uc, out)
			return
		}
		pipe(conn, out)
	case opListen:
		var out net.PacketConn
		out, err = listenPacketTo(ctx, s.listen, network, address, fields[2])
		if err != nil {
			writeAnswer(conn, nil, nil, err)
			conn.Close()
			return
		}
		if err := writeAnswer(conn, out.LocalAddr(), nil, nil); err != nil {
			out.Close()
			conn.Close()
			return
		}
		if uc, ok := conn.(*net.UnixConn); ok {
			handOffPackets(ctx, uc, out, out, s.resolveUDP(ctx, network))
			return
		}
		pumpPackets(newFrameConn(conn, nil, nil), out, s.resolveUDP(ctx, network))
	default:
		conn.Close()
	}
}

// connectedPacketConn sends each datagram to the peer of a connected socket.
type connectedPacketConn struct {
	net.PacketConn
	conn net.Conn
}

func (c connectedPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.conn.Write(p) }

func (c connectedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.conn.Read(p)
	return n, c.conn.RemoteAddr(), err
}

// resolveUDP returns a func that returns an address as a *net.UDPAddr a socket of network can send to, see lookupUDP, resolving a name over the sockets of the dialer, which the capture leaves alone; an address it cannot resolve stays as it is.
func (s *socketService) resolveUDP(ctx context.Context, network string) func(net.Addr) net.Addr {
	resolver := &net.Resolver{PreferGo: true, Dial: s.dialer.DialContext}
	return func(addr net.Addr) net.Addr {
		if resolved, err := lookupUDP(ctx, resolver, network, addr); err == nil {
			return resolved
		}
		return addr
	}
}

// lookupUDP returns addr as a *net.UDPAddr a socket of network can send to, resolving the name of an address of another type with resolver, which is the resolver of Go over sockets the capture leaves alone: a query of the resolver of the system could be captured.
func lookupUDP(ctx context.Context, resolver *net.Resolver, network string, addr net.Addr) (*net.UDPAddr, error) {
	if a, ok := addr.(*net.UDPAddr); ok {
		return a, nil
	}
	if addr == nil {
		return nil, errors.New("tproxy: no address to send the datagram to")
	}
	family := "ip"
	switch network {
	case "udp4":
		family = "ip4"
	case "udp6":
		family = "ip6"
	}
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, headerTimeout)
	defer cancel()
	ips, err := resolver.LookupNetIP(ctx, family, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	n, err := resolver.LookupPort(ctx, "udp", port)
	if err != nil {
		return nil, err
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ips[0].Unmap(), uint16(n))), nil
}
