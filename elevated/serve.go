package elevated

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
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/capture"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/bypass"
)

// Options configure Serve.
type Options struct {
	// Serve tunes the tproxy.Serve of the helper, and its AnswerTimeout and Logger those of the flows here as well: AnswerTimeout bounds how long the handler may leave a flow unanswered, and Logger reports such a flow and, without Log, what the helper logs.
	Serve tproxy.Options
	// Escape, unless nil, opens the sockets of this process through the helper while it is up, see Escape. The handler reaches the targets of its flows with it.
	Escape *Escape
	// Up, unless nil, is called once with the backend of the capture once it is open.
	Up func(backend string)
	// Log, unless nil, is called with each line the helper logs, those of its tproxy.Serve among them; nil logs them with Serve.Logger.
	Log func(line string)
	// DropUnsupportedUDP has a capture the backend cannot open because it cannot tell where a UDP datagram was sent, a Linux kernel without nf_conntrack_netlink, opened again without what needs that: a rule that captures the UDP of more than one port is left out, and keeps TCP when it captures both networks.
	// The UDP of single ports, such as the udp->53 of the DNS queries, is still captured, see tproxy.Config.Rules. The helper logs that it did. Without it Serve fails with the error of tproxy.Open, which wraps errors.ErrUnsupported.
	DropUnsupportedUDP bool
	// Run runs the helper with the arguments it is given, a RunFunc that is RunRelay, and the writer of what the helper logs; nil means Run, which runs it in this process when it has administrator privileges and in a child with them otherwise, prompting the user for them.
	Run func(ctx context.Context, args []string, out io.Writer, run RunFunc) error
}

// The lines the helper of Serve says to it among those it logs.
const (
	// helloLine, the address of its socket service and its secret in hex, comes first.
	helloLine = "tproxy-elevated-relay"
	// upLine, the backend of the capture, comes once the capture is open.
	upLine = "tproxy-elevated-up"
)

// defaultAnswerTimeout is the AnswerTimeout of tproxy.Options when it is 0.
const defaultAnswerTimeout = 30 * time.Second

// Serve captures the traffic cfg describes in a helper with administrator privileges, see Run, and serves each of its flows with handler in this process, until ctx ends or the capture stops.
// The helper opens the capture with tproxy.Open and serves it with tproxy.Serve, relaying each flow to this process over loopback, so handler is that of this process, with its state, whether the helper runs in a child or in this very process:
// a TCP flow is a stream, half-closes and resets passed on both ways, and a UDP flow carries its datagrams with the addresses they were sent to and from; a flow refused with Reject, Drop or RejectICMP is refused so in the helper.
// The sockets handler and the rest of this process open while the traffic is captured have to stay out of the capture: opts.Escape opens them through the helper, whose sockets are those of package bypass of cfg.Mark.
// The program has to dispatch Command to Helper with RunRelay, see the package documentation.
//
// It returns ctx.Err() once ctx ends, and otherwise why the capture stopped: ErrDenied when the user declined the administrator prompt, and an error with what the helper said last when it failed and said why.
func Serve(ctx context.Context, cfg tproxy.Config, handler netflow.Handler, opts Options) error {
	run := opts.Run
	if run == nil {
		run = Run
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
		return fmt.Errorf("tproxy: listen for the flows of the helper: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	server := &flowServer{ln: ln, handler: handler, answerTimeout: answerTimeout, logger: logger, ready: make(chan struct{})}
	var served sync.WaitGroup
	served.Go(func() { server.serve(ctx) })
	defer func() {
		cancel()
		ln.Close()
		served.Wait()
	}()

	var gen uint64
	escape := opts.Escape
	if escape == nil {
		escape = &Escape{}
	}
	var last string
	// line runs under out's lock, which guards gen and last.
	out := &lineWriter{}
	defer func() {
		out.mu.Lock()
		defer out.mu.Unlock()
		escape.clear(gen)
	}()
	out.line = func(line string) {
		fields := strings.Fields(line)
		switch {
		case len(fields) == 3 && fields[0] == helloLine:
			secret, err := parseSecret(fields[2])
			if err != nil {
				last = err.Error()
				return
			}
			server.setSecret(secret)
			gen = escape.set(fields[1], secret)
		case len(fields) == 2 && fields[0] == upLine:
			if opts.Up != nil {
				opts.Up(fields[1])
			}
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
	err = run(ctx, relayArgs(relaySettings{flows: ln.Addr().String(), cfg: cfg, serve: serveOpts, dropUnsupportedUDP: opts.DropUnsupportedUDP}), out, RunRelay)
	out.Flush()
	out.mu.Lock()
	said := last
	out.mu.Unlock()
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case err == nil:
		return errors.New("tproxy: the capture with administrator privileges stopped")
	}
	if _, ok := errors.AsType[*ExitError](err); ok && said != "" {
		// The helper said why already.
		return fmt.Errorf("%s (%w)", said, err)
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

// flowServer serves the flows the helper relays.
type flowServer struct {
	ln            net.Listener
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

func (s *flowServer) serve(ctx context.Context) {
	var flows sync.WaitGroup
	defer flows.Wait()
	for {
		conn, err := s.ln.Accept()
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

// relaySettings are what the arguments of RunRelay say.
type relaySettings struct {
	// flows is the address the flows are relayed to.
	flows              string
	cfg                tproxy.Config
	serve              tproxy.Options
	dropUnsupportedUDP bool
}

// relayArgs are the arguments of RunRelay that say s: the rules in their text, each set as name=networks, and the rest of what can be said in flags; the Logger of s.serve is not among them.
func relayArgs(s relaySettings) []string {
	cfg := s.cfg
	args := []string{"-flows=" + s.flows}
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

func joinPrefixes(prefixes []netip.Prefix) string {
	s := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		s[i] = prefix.String()
	}
	return strings.Join(s, ",")
}

// parseRelayArgs reads what relayArgs wrote.
func parseRelayArgs(args []string) (s relaySettings, err error) {
	fs := flag.NewFlagSet(Command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfg := &s.cfg
	fs.StringVar(&s.flows, "flows", "", "")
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

// RunRelay is the RunFunc of the helper of Serve: a program that calls Serve dispatches Command to Helper with it, and Serve runs it with Run. It is the Run of the zero Relayer.
// It opens the capture its args describe, relays each of its flows to the process that called Serve, and opens the sockets of Escape out of the capture, until ctx ends.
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
// A Capture a fake Open makes is one of its Backend alone, which Serve says to Options.Up: the Serve of the Relayer has to be a fake as well, tproxy.Serve serves only a Capture of tproxy.Open, and the Relayer closes such a Capture to no effect.
type Relayer struct {
	// Open opens the capture of the Config Serve was given, with the rules less the UDP of more than one port once more after it failed with errors.ErrUnsupported, under Options.DropUnsupportedUDP; nil means tproxy.Open.
	Open func(context.Context, tproxy.Config) (*tproxy.Capture, error)
	// Serve serves the Capture of Open with the handler that relays each flow to the process that called Serve, and the tproxy.Options of that process, whose Logger writes to it, until ctx ends; nil means tproxy.Serve.
	Serve func(context.Context, *tproxy.Capture, netflow.Handler, tproxy.Options) error
	// Dialer and PacketListener open the sockets of Escape, which the capture has to leave alone; nil means a bypass.Dialer and a bypass.ListenConfig of the Mark of the Config.
	Dialer         netflow.Dialer
	PacketListener netflow.PacketListener
}

// Run is the RunFunc of the helper of Serve with the parts of r, see RunRelay.
func (r Relayer) Run(ctx context.Context, args []string, out io.Writer) error {
	s, err := parseRelayArgs(args)
	if err != nil {
		return err
	}
	cfg := s.cfg
	open, serve := r.Open, r.Serve
	if open == nil {
		open = tproxy.Open
	}
	if serve == nil {
		serve = tproxy.Serve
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
	service := &socketService{secret: secret, dialer: dialer, listen: listen}
	var served sync.WaitGroup
	served.Go(func() { service.serve(ctx, ln) })
	defer func() {
		cancel()
		ln.Close()
		served.Wait()
	}()
	if _, err := fmt.Fprintf(out, "%s %s %s\n", helloLine, ln.Addr(), hex.EncodeToString(secret)); err != nil {
		return err
	}

	c, err := open(ctx, cfg)
	if errors.Is(err, errors.ErrUnsupported) && s.dropUnsupportedUDP {
		// A machine that cannot tell where a datagram was sent still captures TCP and the UDP of single ports, DNS among them.
		if rules, changed := withoutUDPRelay(cfg.Rules); changed {
			fmt.Fprintf(out, "tproxy: capturing TCP and the UDP of single ports only: %v\n", err)
			cfg.Rules = rules
			c, err = open(ctx, cfg)
		}
	}
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "%s %s\n", upLine, c.Backend); err != nil {
		c.Close()
		return err
	}
	opts := s.serve
	opts.Logger = log.New(out, "", 0)
	err = serve(ctx, c, &flowRelay{addr: s.flows, secret: secret}, opts)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// flowRelay is the handler of the helper: it relays each flow to the process that called Serve, at addr.
type flowRelay struct {
	addr   string
	secret []byte
}

func (r *flowRelay) ServeFlow(ctx context.Context, f netflow.Flow) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", r.addr)
	if err != nil {
		f.Reject()
		return
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var status [1]byte
	err = writeHeader(conn, r.secret, opFlow, f.Network(), f.Target().String(), f.Client().String())
	if err == nil {
		_, err = io.ReadFull(conn, status[:])
	}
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

// socketService opens the sockets of Escape out of the capture.
type socketService struct {
	secret []byte
	dialer netflow.Dialer
	listen netflow.PacketListener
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
	op, fields, err := readHeader(conn, s.secret, 2)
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
			pumpPackets(newFrameConn(conn, nil, nil), connectedPacketConn{connected, out}, sameAddr)
			return
		}
		pipe(conn, out)
	case opListen:
		out, err := s.listen.ListenPacket(ctx, network, address)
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

// resolveUDP returns a func that returns an address as a *net.UDPAddr a socket of network can send to, resolving a name with the resolver of Go over the sockets of the dialer, which the capture leaves alone: a query of the resolver of the system could be captured.
func (s *socketService) resolveUDP(ctx context.Context, network string) func(net.Addr) net.Addr {
	family := "ip"
	switch network {
	case "udp4":
		family = "ip4"
	case "udp6":
		family = "ip6"
	}
	resolver := &net.Resolver{PreferGo: true, Dial: s.dialer.DialContext}
	return func(addr net.Addr) net.Addr {
		if _, ok := addr.(*net.UDPAddr); ok || addr == nil {
			return addr
		}
		host, port, err := net.SplitHostPort(addr.String())
		if err != nil {
			return addr
		}
		ctx, cancel := context.WithTimeout(ctx, headerTimeout)
		defer cancel()
		ips, err := resolver.LookupNetIP(ctx, family, host)
		if err != nil || len(ips) == 0 {
			return addr
		}
		n, err := resolver.LookupPort(ctx, "udp", port)
		if err != nil {
			return addr
		}
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ips[0].Unmap(), uint16(n)))
	}
}
