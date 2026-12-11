package capture

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/tproxy/flow"
)

const (
	// maxPacketSize is the largest payload a UDP datagram can carry, a smaller buffer would silently truncate what a client sent.
	maxPacketSize = 65535

	// defaultMaxSessions is how many sessions may be live at once.
	defaultMaxSessions = 4096

	// defaultQueueLen is how many datagrams a session holds for its handler.
	defaultQueueLen = 128

	// maxTargets bounds the destinations a session remembers, the ones its client sent to and may be answered from. The one that was quiet for the longest time makes room for a new one.
	maxTargets = 1024

	// defaultFlowCheck is how long a destination may be quiet before the capture asks again where its answers go, see answerable.
	defaultFlowCheck = 5 * time.Second
)

// Packet turns the datagrams redirected to a socket into "udp" flows: a session for every socket of a client, which carries what it sends to any destination.
type Packet struct {
	// Handler serves every session.
	Handler flow.Handler

	// Flow reports where a redirected datagram comes from and where it was meant to go, the Redirector of the redirect package does it for the platform. local is the address of the socket, remote the address the datagram was received from, client names the socket that sent it and dst is the address it was sent to.
	Flow func(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error)

	// FallbackPort, unless 0, keeps the datagrams whose flow Flow cannot tell: they are taken for datagrams to port FallbackPort of the unspecified address of their family, from the address they were received from. The DNS capture sets it to 53, where the handler may answer from servers of its own. Without it such a datagram is dropped.
	FallbackPort uint16

	// MaxSessions is how many sessions may be live at once; a client socket starting one more ends the session whose last datagram, either way, is the oldest. 0 means 4096, a negative value no limit.
	MaxSessions int

	// QueueLen is how many datagrams a session holds for its handler; a datagram arriving at a full queue is dropped. 0 means 128.
	QueueLen int

	// Logger reports the datagrams that could not be captured, it may be nil.
	Logger *log.Logger

	// flowCheck replaces defaultFlowCheck in a test.
	flowCheck time.Duration
	// placeFor replaces flowCheck as how long what Flow told stands, in a test whose Flow tells another flow for the same address, which no packet filter does. A negative one asks Flow about every datagram: two readings of the clock can be the same, on Windows, so no positive one does.
	placeFor time.Duration

	// placed are the flows Flow told for the addresses datagrams came from, and when; Serve alone uses them.
	placed map[netip.AddrPort]placement
	// swept is when placed was last rid of the flows that are too old.
	swept time.Time

	mu       sync.Mutex
	stopped  bool
	sessions map[netip.AddrPort]*session
	// clock orders the sessions by their last datagram.
	clock atomic.Uint64
}

// Serve captures the datagrams received on pc until the context is done, it returns nil then, and the error that closed pc otherwise. It returns once the handler is done with every session, and ctx ends theirs.
//
// The conn a session's Accept returns is a net.PacketConn: ReadFrom returns every datagram the client sends, with the destination it sent it to, and WriteTo sends a datagram to the client from one of those destinations. The packet filter only knows how to carry back what comes from an address the client sent to, WriteTo fails for any other. Read and Write are the view of the conn connected to the destination of the first datagram.
//
// The socket has to be a UDP socket, or a wrapper of one that reports the addresses of the socket it wraps. The flow of a datagram is looked up with them, a socket with addresses of another kind ends Serve with an error.
func (p *Packet) Serve(ctx context.Context, pc net.PacketConn) error {
	stop := context.AfterFunc(ctx, func() { pc.Close() })
	defer stop()
	g := &flows{handler: p.Handler}
	defer g.wait()
	defer p.stop()

	local, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok {
		return fmt.Errorf("the socket of the relay is bound to the %T %s, want a UDP address", pc.LocalAddr(), pc.LocalAddr())
	}
	p.mu.Lock()
	p.stopped, p.sessions = false, map[netip.AddrPort]*session{}
	p.mu.Unlock()
	p.placed, p.swept = map[netip.AddrPort]placement{}, time.Time{}

	buf := make([]byte, maxPacketSize)
	var delay time.Duration
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Anything else passes, the datagrams of the machine keep being redirected to this socket, giving up would leave them unanswered.
			if !retry(ctx, p.Logger, &delay, "read a datagram", err) {
				return nil
			}
			continue
		}
		delay = 0

		remote, ok := from.(*net.UDPAddr)
		if !ok {
			// No datagram of this socket can be captured, and the traffic of the machine keeps being redirected to it.
			return fmt.Errorf("the socket of the relay received a datagram from the %T %s, want a UDP address", from, from)
		}
		p.receive(ctx, g, pc, local, remote, buf[:n])
	}
}

// receive queues a datagram on the session of its client, first starting the session and its flow if none is live.
func (p *Packet) receive(ctx context.Context, g *flows, pc net.PacketConn, local, remote *net.UDPAddr, payload []byte) {
	client, dst, known, err := p.flow(local, remote)
	if err != nil {
		logf(p.Logger, "%s: failed to get the original destination: %v", remote, err)
		return
	}

	var evicted *session
	p.mu.Lock()
	s, ok := p.sessions[client]
	if !ok {
		if p.stopped {
			p.mu.Unlock()
			return
		}
		evicted = p.evict()
		s = p.open(client)
		conn := &udpConn{session: s, p: p, pc: pc, local: local, target: dst, client: client}
		g.serve(ctx, &capturedFlow{
			network: "udp",
			target:  dst,
			client:  client,
			accept:  func() (net.Conn, error) { return conn, nil },
			reject:  func() { s.Close() },
		}, 0)
	}
	p.mu.Unlock()
	if evicted != nil {
		// Its handler finds the conn closed and returns, which ends the flow.
		evicted.Close()
	}
	s.deliver(datagram{payload: append([]byte(nil), payload...), target: dst}, remote, known)
}

// placement is what Flow told about the datagrams from one address, and when.
type placement struct {
	client, dst netip.AddrPort
	asked       time.Time
}

// flow asks where a datagram the relay received from remote comes from and where it was meant to go, an IPv4 address is unmapped the way the sessions and their destinations are named. known is false when the flow is the one of FallbackPort.
//
// Asking takes a call into the kernel, too many for every datagram of a busy flow. The packet filter knows a flow by the address the relay receives it from, and keeps it for longer than flowCheck after its last datagram: what Flow told for an address stands for the datagrams that follow within flowCheck after it was asked, it is asked again after that. A flow the packet filter forgot in between, flushed by hand, goes by what was told for its address until then.
func (p *Packet) flow(local, remote *net.UDPAddr) (client, dst netip.AddrPort, known bool, err error) {
	now := time.Now()
	from := unmap(remote.AddrPort())
	if placed, ok := p.placed[from]; ok && now.Sub(placed.asked) < p.placedFor() {
		return placed.client, placed.dst, true, nil
	}
	client, dst, err = p.Flow(local, remote)
	if err == nil {
		client, dst = unmap(client), unmap(dst)
		p.place(from, placement{client: client, dst: dst, asked: now})
		return client, dst, true, nil
	}
	delete(p.placed, from)
	if p.FallbackPort == 0 {
		return client, dst, false, err
	}
	unspecified := netip.IPv4Unspecified()
	if from.Addr().Is6() {
		unspecified = netip.IPv6Unspecified()
	}
	return from, netip.AddrPortFrom(unspecified, p.FallbackPort), false, nil
}

// place remembers what Flow told for the datagrams from an address, and forgets the flows that are too old to stand from time to time.
func (p *Packet) place(from netip.AddrPort, placed placement) {
	if check := p.placedFor(); placed.asked.Sub(p.swept) >= check {
		p.swept = placed.asked
		for addr, old := range p.placed {
			if placed.asked.Sub(old.asked) >= check {
				delete(p.placed, addr)
			}
		}
	}
	p.placed[from] = placed
}

// placedFor is how long what Flow told stands, see flow.
func (p *Packet) placedFor() time.Duration {
	if p.placeFor != 0 {
		return p.placeFor
	}
	return p.check()
}

// check is how long a destination may be quiet before the packet filter is asked again about its flow, see answerable.
func (p *Packet) check() time.Duration {
	if p.flowCheck > 0 {
		return p.flowCheck
	}
	return defaultFlowCheck
}

// evict returns the session that makes room for one more, the one whose last datagram is the oldest, removed from the live ones; nil while there is room. The caller holds mu and closes it once it released mu.
func (p *Packet) evict() *session {
	limit := p.MaxSessions
	if limit == 0 {
		limit = defaultMaxSessions
	}
	if limit < 0 || len(p.sessions) < limit {
		return nil
	}
	var idlest *session
	for _, s := range p.sessions {
		if idlest == nil || s.active.Load() < idlest.active.Load() {
			idlest = s
		}
	}
	delete(p.sessions, idlest.client)
	return idlest
}

// open starts the session of client, the caller holds mu.
func (p *Packet) open(client netip.AddrPort) *session {
	queueLen := p.QueueLen
	if queueLen <= 0 {
		queueLen = defaultQueueLen
	}
	s := &session{
		client:       client,
		queue:        make(chan datagram, queueLen),
		readDeadline: deadline{passed: make(chan struct{})},
		closed:       make(chan struct{}),
		clock:        &p.clock,
		targets:      map[netip.AddrPort]*target{},
	}
	s.onClose = func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.sessions[client] == s {
			delete(p.sessions, client)
		}
	}
	p.sessions[client] = s
	return s
}

// stop refuses new sessions and closes the live ones.
func (p *Packet) stop() {
	p.mu.Lock()
	p.stopped = true
	live := make([]*session, 0, len(p.sessions))
	for _, s := range p.sessions {
		live = append(live, s)
	}
	p.mu.Unlock()
	for _, s := range live {
		s.Close()
	}
}

// answerable reports whether what the relay sends to remote still reaches the client of a session as an answer of dst.
//
// The packet filter gives the answer the address of the destination for as long as it knows the flow, and it forgets a flow that is quiet before the session is over, after half a minute on Linux. The address the datagrams of the client came from means nothing after that, or it is the address of another flow by then: the answer would reach a socket that never asked, or carry the address of a destination that never sent it. A flow that was quiet is looked up again, and the answer is dropped when the flow is gone. The next datagram of the client opens it again.
func (p *Packet) answerable(local *net.UDPAddr, s *session, dst netip.AddrPort, remote *net.UDPAddr, quiet time.Duration) bool {
	if quiet < p.check() {
		return true
	}
	client, to, err := p.Flow(local, remote)
	return err == nil && unmap(client) == s.client && unmap(to) == dst
}

// datagram is one payload and the destination its client addressed.
type datagram struct {
	payload []byte
	target  netip.AddrPort
}

// target is what a session knows about one of its destinations.
type target struct {
	// remote is the address the relay receives the datagrams of the flow from, what is sent there reaches the client as an answer of the destination. It is not the same for every destination of a client.
	remote *net.UDPAddr
	seen   time.Time
	// known is false for a destination of FallbackPort, which the packet filter cannot be asked about.
	known bool
}

// session is the side of a UDP session the capture keeps: the datagrams queued for the handler, the destinations the client sent to, the read deadline, and the end.
type session struct {
	client       netip.AddrPort
	queue        chan datagram
	readDeadline deadline
	closed       chan struct{}
	closeOnce    sync.Once
	onClose      func()
	// active is the tick of the capture's clock at the session's last datagram, either way.
	active atomic.Uint64
	clock  *atomic.Uint64

	mu      sync.Mutex
	targets map[netip.AddrPort]*target
}

// touch marks the session as the one most recently active.
func (s *session) touch() { s.active.Store(s.clock.Add(1)) }

// deliver queues d for the handler, dropping it if the queue is full, and records where the answers of its target go.
func (s *session) deliver(d datagram, remote *net.UDPAddr, known bool) {
	s.touch()
	now := time.Now()
	s.mu.Lock()
	t := s.targets[d.target]
	if t == nil {
		s.makeRoom()
		t = &target{}
		s.targets[d.target] = t
	}
	t.seen, t.known = now, known
	// The packet filter may know the flow by another address than before, when it forgot the flow in between.
	if t.remote == nil || t.remote.Port != remote.Port || !t.remote.IP.Equal(remote.IP) {
		t.remote = &net.UDPAddr{IP: append(net.IP(nil), remote.IP...), Port: remote.Port, Zone: remote.Zone}
	}
	s.mu.Unlock()
	select {
	case s.queue <- d:
	default:
	}
}

// makeRoom drops the destination that was quiet for the longest time when the session cannot remember another one. The caller holds mu.
func (s *session) makeRoom() {
	if len(s.targets) < maxTargets {
		return
	}
	var quietest netip.AddrPort
	var seen time.Time
	for dst, t := range s.targets {
		if !quietest.IsValid() || t.seen.Before(seen) {
			quietest, seen = dst, t.seen
		}
	}
	delete(s.targets, quietest)
}

// lookup returns where the answers of dst go and how long it has been quiet.
func (s *session) lookup(dst netip.AddrPort) (t target, quiet time.Duration, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := s.targets[dst]
	if found == nil {
		return target{}, 0, false
	}
	return *found, time.Since(found.seen), true
}

// answered records that dst sent an answer on its way to the client.
func (s *session) answered(dst netip.AddrPort) {
	s.touch()
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := s.targets[dst]; t != nil {
		t.seen = time.Now()
	}
}

// forget drops a destination, its answers no longer reach the client.
func (s *session) forget(dst netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.targets, dst)
}

// next returns the next datagram; a closed session or a passed deadline fails it even with datagrams queued.
func (s *session) next() (datagram, error) {
	select {
	case <-s.closed:
		return datagram{}, net.ErrClosed
	default:
	}
	select {
	case <-s.readDeadline.wait():
		return datagram{}, os.ErrDeadlineExceeded
	default:
	}
	select {
	case d := <-s.queue:
		return d, nil
	case <-s.closed:
		return datagram{}, net.ErrClosed
	case <-s.readDeadline.wait():
		return datagram{}, os.ErrDeadlineExceeded
	}
}

func (s *session) isClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

// Close ends the session; the client's next datagram starts a new one.
func (s *session) Close() error {
	s.closeOnce.Do(func() {
		close(s.closed)
		s.onClose()
	})
	return nil
}

func (s *session) SetDeadline(t time.Time) error { return s.SetReadDeadline(t) }

func (s *session) SetReadDeadline(t time.Time) error {
	s.readDeadline.set(t)
	return nil
}

// SetWriteDeadline does nothing, as writes never block.
func (s *session) SetWriteDeadline(time.Time) error { return nil }

// udpConn is the conn of a UDP session: it reads the datagrams its client sends to any destination and writes datagrams to its client from those.
type udpConn struct {
	*session
	p              *Packet
	pc             net.PacketConn
	local          *net.UDPAddr
	target, client netip.AddrPort
}

var _ net.PacketConn = (*udpConn)(nil)

// ReadFrom returns the next datagram and the destination the client sent it to.
func (c *udpConn) ReadFrom(b []byte) (int, net.Addr, error) {
	d, err := c.next()
	if err != nil {
		return 0, nil, err
	}
	return copy(b, d.payload), net.UDPAddrFromAddrPort(d.target), nil
}

func (c *udpConn) Read(b []byte) (int, error) {
	n, _, err := c.ReadFrom(b)
	return n, err
}

// WriteTo sends b to the client as a datagram from addr, a destination the client sent to.
func (c *udpConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	src, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("capture: write udp from %v: not a *net.UDPAddr", addr)
	}
	return c.writeFrom(b, unmap(src.AddrPort()))
}

func (c *udpConn) Write(b []byte) (int, error) {
	return c.writeFrom(b, c.target)
}

func (c *udpConn) writeFrom(b []byte, src netip.AddrPort) (int, error) {
	if c.isClosed() {
		return 0, net.ErrClosed
	}
	t, quiet, ok := c.lookup(src)
	if !ok {
		// The client never sent there, it is not waiting for anything from this address and nothing could carry it back.
		return 0, fmt.Errorf("capture: write udp from %v: the client %v never sent there", src, c.client)
	}
	if t.known && !c.p.answerable(c.local, c.session, src, t.remote, quiet) {
		c.forget(src)
		return 0, fmt.Errorf("capture: write udp from %v: the packet filter forgot the flow of %v", src, c.client)
	}
	n, err := c.pc.WriteTo(b, t.remote)
	if err != nil {
		return n, err
	}
	c.answered(src)
	return n, nil
}

func (c *udpConn) LocalAddr() net.Addr  { return net.UDPAddrFromAddrPort(c.target) }
func (c *udpConn) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(c.client) }

// deadline closes its passed channel once the time last set passes; setting it again reopens the channel.
type deadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	passed chan struct{}
}

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		// The timer fired, so its callback closes passed.
		<-d.passed
	}
	d.timer = nil
	wait := time.Until(t)
	select {
	case <-d.passed:
		if t.IsZero() || wait > 0 {
			d.passed = make(chan struct{})
		}
	default:
	}
	switch {
	case t.IsZero():
	case wait > 0:
		passed := d.passed
		d.timer = time.AfterFunc(wait, func() { close(passed) })
	default:
		select {
		case <-d.passed:
		default:
			close(d.passed)
		}
	}
}

func (d *deadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.passed
}
