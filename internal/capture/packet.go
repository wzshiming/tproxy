package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/capture"
	"github.com/wzshiming/netflow/flowlog"
)

const (
	// maxPacketSize is the largest payload a UDP datagram can carry, a smaller buffer would silently truncate what a client sent.
	maxPacketSize = 65535

	// defaultMaxSessions is how many sessions may be live at once.
	defaultMaxSessions = 4096

	// maxTargets bounds the destinations a session remembers, the ones its client sent to and may be answered from. The one that was quiet for the longest time makes room for a new one.
	maxTargets = 1024

	// defaultFlowCheck is how long a destination may be quiet before the capture asks again where its answers go, see answerable.
	defaultFlowCheck = 5 * time.Second
)

// Packet turns the datagrams redirected to a socket into "udp" flows: a session for every socket of a client, which carries what it sends to any destination.
type Packet struct {
	// Handler serves every session.
	Handler netflow.Handler

	// Flow reports where a redirected datagram comes from and where it was meant to go, the Redirector of the redirect package does it for the platform. local is the address of the socket, remote the address the datagram was received from, client names the socket that sent it and dst is the address it was sent to.
	Flow func(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error)

	// FallbackPort, unless 0, keeps the datagrams whose flow Flow cannot tell: they are taken for datagrams to port FallbackPort of the unspecified address of their family, from the address they were received from. The DNS capture sets it to 53, where the handler may answer from servers of its own. Without it such a datagram is dropped.
	FallbackPort uint16

	// MaxSessions is how many sessions may be live at once; a client socket starting one more ends the session whose last datagram, either way, is the oldest. 0 means 4096, a negative value no limit.
	MaxSessions int

	// QueueLen is how many datagrams a session holds for its handler; a datagram arriving at a full queue is dropped. 0 means 128.
	QueueLen int

	// Logger reports the datagrams that could not be captured; nil, a nil *log.Logger included, logs with log.Default, as in package flowlog.
	Logger flowlog.Logger

	// flowCheck replaces defaultFlowCheck in a test.
	flowCheck time.Duration
	// placeFor replaces flowCheck as how long what Flow told stands, in a test whose Flow tells another flow for the same address, which no packet filter does. A negative one asks Flow about every datagram: two readings of the clock can be the same, on Windows, so no positive one does.
	placeFor time.Duration

	// placed are the flows Flow told for the addresses datagrams came from, and when; Serve alone uses them.
	placed map[netip.AddrPort]placement
	// swept is when placed was last rid of the flows that are too old.
	swept time.Time

	// sessions are the live sessions by client, each with what it knows of its destinations.
	sessions capture.Sessions[netip.AddrPort, *targets]
}

// Serve captures the datagrams received on pc until the context is done, it returns nil then, and the error that closed pc otherwise. It returns once the handler is done with every session, and ctx ends theirs.
//
// The conn a session's Accept returns is a net.PacketConn: ReadFrom returns every datagram the client sends, with the destination it sent it to, and WriteTo sends a datagram to the client from one of those destinations. The packet filter only knows how to carry back what comes from an address the client sent to, WriteTo fails for any other. Read and Write are the view of the conn connected to the destination of the first datagram.
//
// The socket has to be a UDP socket, or a wrapper of one that reports the addresses of the socket it wraps. The flow of a datagram is looked up with them, a socket with addresses of another kind ends Serve with an error.
func (p *Packet) Serve(ctx context.Context, pc net.PacketConn) error {
	stop := context.AfterFunc(ctx, func() { pc.Close() })
	defer stop()
	var g sync.WaitGroup
	defer g.Wait()
	defer p.sessions.Stop()

	bound, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok {
		return fmt.Errorf("the socket of the relay is bound to the %T %s, want a UDP address", pc.LocalAddr(), pc.LocalAddr())
	}
	// A socket bound to every address tells the address each datagram was received at, see LocalPacketConn.
	lpc, perDatagram := pc.(LocalPacketConn)
	p.sessions.Max = p.MaxSessions
	if p.sessions.Max == 0 {
		p.sessions.Max = defaultMaxSessions
	}
	p.sessions.QueueLen = p.QueueLen
	p.sessions.Reset()
	p.placed, p.swept = map[netip.AddrPort]placement{}, time.Time{}

	buf := make([]byte, maxPacketSize)
	var delay time.Duration
	for {
		var (
			n     int
			from  net.Addr
			local = bound
			err   error
		)
		if perDatagram {
			var remote *net.UDPAddr
			n, remote, local, err = lpc.ReadFromLocal(buf)
			if remote != nil {
				from = remote
			}
		} else {
			n, from, err = pc.ReadFrom(buf)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Anything else passes, the datagrams of the machine keep being redirected to this socket, giving up would leave them unanswered.
			if !retry(ctx, flowlog.OrDefault(p.Logger), &delay, "read a datagram", err) {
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
		p.receive(ctx, &g, pc, local, remote, buf[:n])
	}
}

// LocalPacketConn is a socket of the relay that is bound to every address of its family, and tells the address of the machine each datagram was received at: the packet filter of a gateway redirects the datagrams the machine routes to an address of the interface they arrive on, not to the loopback address. What the relay answers has to leave from the address the datagrams of its flow were received at, the packet filter takes nothing else for an answer.
type LocalPacketConn interface {
	net.PacketConn
	// ReadFromLocal reads a datagram as ReadFrom does, and returns the address it was received from and the address of the machine it was received at, with the port of the socket.
	ReadFromLocal(b []byte) (n int, remote, local *net.UDPAddr, err error)
	// WriteFromLocal sends b to remote from local, an address ReadFromLocal returned.
	WriteFromLocal(b []byte, local, remote *net.UDPAddr) (int, error)
}

// receive queues a datagram on the session of its client, first starting the session and its flow if none is live.
func (p *Packet) receive(ctx context.Context, g *sync.WaitGroup, pc net.PacketConn, local, remote *net.UDPAddr, payload []byte) {
	client, dst, known, err := p.flow(local, remote)
	if err != nil {
		flowlog.OrDefault(p.Logger).Println(fmt.Sprintf("%s: failed to get the original destination: %v", remote, err))
		return
	}

	s, ts, _, ok := p.sessions.Session(client, func(s *capture.Session) *targets {
		ts := &targets{client: client, known: map[netip.AddrPort]*target{}}
		reply := udpReply{session: s, targets: ts, p: p, pc: pc}
		conn := &capture.PacketConn{Session: s, Client: client, Target: dst, WriteFrom: reply.writeFrom}
		f := capture.NewFlow("udp", dst, client, func() (net.Conn, error) { return conn, nil }, capture.Refuse{Reject: func() { s.Close() }})
		g.Go(func() { capture.Serve(ctx, p.Handler, f, 0, flowlog.OrDefault(p.Logger)) })
		return ts
	})
	if !ok {
		return
	}
	ts.record(dst, local, remote, known)
	// The handler of an evicted session finds its conn closed and returns, which ends the flow.
	s.Deliver(capture.Datagram{Payload: append([]byte(nil), payload...), Target: dst})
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
	from := capture.Unmap(remote.AddrPort())
	if placed, ok := p.placed[from]; ok && now.Sub(placed.asked) < p.placedFor() {
		return placed.client, placed.dst, true, nil
	}
	client, dst, err = p.Flow(local, remote)
	if err == nil {
		client, dst = capture.Unmap(client), capture.Unmap(dst)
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

// answerable reports whether what the relay sends to remote still reaches the client of a session as an answer of dst.
//
// The packet filter gives the answer the address of the destination for as long as it knows the flow, and it forgets a flow that is quiet before the session is over, after half a minute on Linux. The address the datagrams of the client came from means nothing after that, or it is the address of another flow by then: the answer would reach a socket that never asked, or carry the address of a destination that never sent it. A flow that was quiet is looked up again, and the answer is dropped when the flow is gone. The next datagram of the client opens it again.
func (p *Packet) answerable(local *net.UDPAddr, ts *targets, dst netip.AddrPort, remote *net.UDPAddr, quiet time.Duration) bool {
	if quiet < p.check() {
		return true
	}
	client, to, err := p.Flow(local, remote)
	return err == nil && capture.Unmap(client) == ts.client && capture.Unmap(to) == dst
}

// target is what a session knows about one of its destinations.
type target struct {
	// remote is the address the relay receives the datagrams of the flow from, what is sent there reaches the client as an answer of the destination. It is not the same for every destination of a client.
	remote *net.UDPAddr
	// local is the address of the socket of the relay the datagrams of the flow were received at, what is sent to remote leaves from there.
	local *net.UDPAddr
	seen  time.Time
	// known is false for a destination of FallbackPort, which the packet filter cannot be asked about.
	known bool
}

// targets are the destinations the client of a session sent to, which it may be answered from.
type targets struct {
	client netip.AddrPort

	mu    sync.Mutex
	known map[netip.AddrPort]*target
}

// record notes that the client sent to dst a datagram the relay received from remote at local: the answers of dst go there, from local.
func (s *targets) record(dst netip.AddrPort, local, remote *net.UDPAddr, known bool) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.known[dst]
	if t == nil {
		s.makeRoom()
		t = &target{}
		s.known[dst] = t
	}
	t.seen, t.known = now, known
	// The packet filter may know the flow by another address than before, when it forgot the flow in between.
	if !sameUDPAddr(t.remote, remote) {
		t.remote = copyUDPAddr(remote)
	}
	if !sameUDPAddr(t.local, local) {
		t.local = copyUDPAddr(local)
	}
}

// sameUDPAddr reports whether a, which may be nil, is the address b.
func sameUDPAddr(a, b *net.UDPAddr) bool {
	return a != nil && a.Port == b.Port && a.IP.Equal(b.IP) && a.Zone == b.Zone
}

// copyUDPAddr returns a copy of addr, which the buffers of the caller do not share.
func copyUDPAddr(addr *net.UDPAddr) *net.UDPAddr {
	return &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
}

// makeRoom drops the destination that was quiet for the longest time when the session cannot remember another one. The caller holds mu.
func (s *targets) makeRoom() {
	if len(s.known) < maxTargets {
		return
	}
	var quietest netip.AddrPort
	var seen time.Time
	for dst, t := range s.known {
		if !quietest.IsValid() || t.seen.Before(seen) {
			quietest, seen = dst, t.seen
		}
	}
	delete(s.known, quietest)
}

// lookup returns where the answers of dst go and how long it has been quiet.
func (s *targets) lookup(dst netip.AddrPort) (t target, quiet time.Duration, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := s.known[dst]
	if found == nil {
		return target{}, 0, false
	}
	return *found, time.Since(found.seen), true
}

// answered records that dst sent an answer on its way to the client.
func (s *targets) answered(dst netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := s.known[dst]; t != nil {
		t.seen = time.Now()
	}
}

// forget drops a destination, its answers no longer reach the client.
func (s *targets) forget(dst netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.known, dst)
}

// udpReply carries the datagrams of a UDP session back to its client over the socket of the relay, from the destinations the client sent to.
type udpReply struct {
	session *capture.Session
	*targets
	p  *Packet
	pc net.PacketConn
}

// writeFrom sends b to the client as a datagram from src, a destination the client sent to.
func (c udpReply) writeFrom(b []byte, src netip.AddrPort) (int, error) {
	t, quiet, ok := c.lookup(src)
	if !ok {
		// The client never sent there, it is not waiting for anything from this address and nothing could carry it back.
		return 0, fmt.Errorf("capture: write udp from %v: the client %v never sent there", src, c.client)
	}
	if t.known && !c.p.answerable(t.local, c.targets, src, t.remote, quiet) {
		c.forget(src)
		return 0, fmt.Errorf("capture: write udp from %v: the packet filter forgot the flow of %v", src, c.client)
	}
	var n int
	var err error
	if lpc, ok := c.pc.(LocalPacketConn); ok {
		n, err = lpc.WriteFromLocal(b, t.local, t.remote)
	} else {
		n, err = c.pc.WriteTo(b, t.remote)
	}
	if err != nil {
		return n, err
	}
	c.session.Touch()
	c.answered(src)
	return n, nil
}
