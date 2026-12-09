package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	// maxPacketSize is the largest payload a UDP datagram can carry, a smaller
	// buffer would silently truncate what a client sent.
	maxPacketSize = 65535

	// maxSessions bounds the sessions that are open at once, every session
	// holds a buffer and a socket to the upstream. The session that was quiet
	// for the longest time makes room for a new one.
	maxSessions = 256

	// maxFlows bounds the destinations a session remembers, the ones a socket
	// of a client talks to through one socket of the relay. The flow that was
	// quiet for the longest time makes room for a new one.
	maxFlows = 1024

	// maxPending bounds the datagrams a session keeps while its socket to the
	// upstream is being opened, the client sends the ones that do not fit
	// again.
	maxPending = 16

	// defaultIdleTimeout is how long a session without traffic is kept, the end
	// of a UDP flow is not visible.
	defaultIdleTimeout = time.Minute

	// maxReadDelay is the longest the relay waits before it reads again after
	// a failure.
	maxReadDelay = time.Second

	// defaultFlowCheck is how long a flow may be quiet before the relay asks
	// again where its datagrams come from, see answerable.
	defaultFlowCheck = 5 * time.Second
)

// ListenConfig opens packet sockets, a net.ListenConfig is one.
type ListenConfig interface {
	ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error)
}

// PacketServer forwards the datagrams that were redirected to it to the address
// the client originally asked for.
type PacketServer struct {
	// Dialer opens a connection for every flow, the datagrams one socket of a
	// client sends to one destination, when ListenConfig is nil. It has to
	// keep the traffic of the proxy out of the redirection, as a bypass.Dialer
	// does. The connection carries datagrams, one write is one datagram.
	Dialer Dialer

	// ListenConfig, when set, opens one socket for every socket of a client
	// instead, on the "udp4" network. Whatever the client sends leaves through
	// it, to every destination, the way it would leave the socket of the
	// client. What the socket receives goes back to the client when it comes
	// from a destination the client sent to, and is dropped otherwise. The
	// socket has to stay out of the redirection, as one of a
	// bypass.ListenConfig does.
	ListenConfig ListenConfig

	// Flow reports where a redirected datagram comes from and where it was
	// meant to go, the Redirector of the redirect package does it for the
	// platform. local is the address of the relay, remote the address the
	// datagram was received from, client names the socket that sent it and
	// dst is the address it was sent to.
	Flow func(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error)

	// IdleTimeout is how long a session without traffic is kept, zero uses a
	// minute.
	IdleTimeout time.Duration

	// Logger reports the datagrams that could not be forwarded, it may be nil.
	Logger *log.Logger

	// Verbose logs every flow.
	Verbose bool

	// flowCheck replaces defaultFlowCheck in a test.
	flowCheck time.Duration

	mut      sync.Mutex
	sessions map[packetKey]*packetSession
	closed   bool
}

// packetKey names a session.
type packetKey struct {
	// client is the socket of the client.
	client netip.AddrPort
	// dst is the destination of the session when every flow has one of its
	// own. It is not set when a session carries every flow of its client.
	dst netip.AddrPort
}

func (k packetKey) String() string {
	if k.dst.IsValid() {
		return k.client.String() + " -> " + k.dst.String()
	}
	return k.client.String()
}

// packetSession is what a client sends through one socket of the relay: one
// flow through a connection of the Dialer, or every flow of a socket of the
// client through a socket of the ListenConfig. It is in the table of the
// server before its socket is open, opening one may take a handshake with a
// proxy and the datagrams of every other session must not wait for it.
type packetSession struct {
	key packetKey

	mut sync.Mutex
	// up is nil until the socket to the upstream is open.
	up upstream
	// pending are the datagrams that arrived before up was open.
	pending []pendingPacket
	closed  bool
	seen    time.Time
	// flows are the destinations the client sent to.
	flows map[netip.AddrPort]*packetFlow
	// expiry closes the session once it is idle.
	expiry *time.Timer
}

// packetFlow is what a session knows about one of its destinations.
type packetFlow struct {
	// remote is the address the relay receives the datagrams of the flow
	// from, what is sent there reaches the client as an answer of the
	// destination. It is not the same for every flow of a client.
	remote *net.UDPAddr
	seen   time.Time
}

type pendingPacket struct {
	dst     netip.AddrPort
	payload []byte
}

// upstream is the socket a session forwards through.
type upstream interface {
	// send sends a datagram of the client to dst.
	send(payload []byte, dst netip.AddrPort) error
	// receive reads a datagram and reports the address it comes from.
	receive(buf []byte) (int, netip.AddrPort, error)
	Close() error
}

// dialled is a connection of a Dialer, it reaches one destination.
type dialled struct {
	net.Conn
	dst netip.AddrPort
}

func (u dialled) send(payload []byte, _ netip.AddrPort) error {
	_, err := u.Write(payload)
	return err
}

func (u dialled) receive(buf []byte) (int, netip.AddrPort, error) {
	n, err := u.Read(buf)
	return n, u.dst, err
}

// listened is a socket of a ListenConfig, it reaches every destination.
type listened struct {
	net.PacketConn
}

func (u listened) send(payload []byte, dst netip.AddrPort) error {
	_, err := u.WriteTo(payload, net.UDPAddrFromAddrPort(dst))
	return err
}

func (u listened) receive(buf []byte) (int, netip.AddrPort, error) {
	n, from, err := u.ReadFrom(buf)
	if err != nil {
		return n, netip.AddrPort{}, err
	}
	return n, addrPortOf(from), nil
}

// addrPortOf returns the address a datagram came from the way the flows are
// named, it is not valid for an address that is no IP address and port.
func addrPortOf(addr net.Addr) netip.AddrPort {
	switch addr := addr.(type) {
	case *net.UDPAddr:
		return unmap(addr.AddrPort())
	case nil:
		return netip.AddrPort{}
	default:
		// The socket of a proxy may name its addresses with a type of its own.
		from, err := netip.ParseAddrPort(addr.String())
		if err != nil {
			return netip.AddrPort{}
		}
		return unmap(from)
	}
}

// unmap returns an IPv4 address that is written as an IPv6 address as the IPv4
// address it is, the same address has to name the same flow.
func unmap(addr netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

// Serve forwards the datagrams received on pc until the context is done, it
// returns nil then, and the error that closed pc otherwise.
//
// The socket has to be a UDP socket, or a wrapper of one that reports the
// addresses of the socket it wraps. The flow of a datagram is looked up with
// them, a socket with addresses of another kind ends Serve with an error.
func (p *PacketServer) Serve(ctx context.Context, pc net.PacketConn) error {
	stop := context.AfterFunc(ctx, func() { pc.Close() })
	defer stop()
	defer p.closeAll()

	local, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok {
		return fmt.Errorf("the socket of the relay is bound to the %T %s, want a UDP address", pc.LocalAddr(), pc.LocalAddr())
	}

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
			// Anything else passes, the datagrams of the machine keep being
			// redirected to this relay, giving up would leave them unanswered.
			delay = min(max(2*delay, 5*time.Millisecond), maxReadDelay)
			p.logf("failed to read a datagram: %v, retrying in %s", err, delay)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return nil
			}
			continue
		}
		delay = 0

		remote, ok := from.(*net.UDPAddr)
		if !ok {
			// No datagram of this socket can be forwarded, and the traffic of
			// the machine keeps being redirected to it.
			return fmt.Errorf("the socket of the relay received a datagram from the %T %s, want a UDP address", from, from)
		}
		p.forward(ctx, pc, local, remote, buf[:n])
	}
}

// forward sends one datagram of a client to its destination, opening the
// session it belongs to when it is the first one. It never waits for the
// upstream, it runs between two reads of the relay.
func (p *PacketServer) forward(ctx context.Context, pc net.PacketConn, local, remote *net.UDPAddr, payload []byte) {
	client, dst, err := p.flow(local, remote)
	if err != nil {
		p.logf("%s: failed to get the original destination: %v", remote, err)
		return
	}

	session := p.session(ctx, pc, local, client, dst)
	if session == nil {
		return
	}
	up, opened := session.accept(dst, remote, payload, p.idleTimeout())
	if opened && p.Verbose {
		p.logf("%s -> %s", client, dst)
	}
	if up == nil {
		// The datagram waits for the socket, or the session is closed and
		// the client sends it again.
		return
	}
	if err := up.send(payload, dst); err != nil {
		p.logf("%s -> %s: %v", client, dst, err)
		// A socket that carries other flows is kept, they may be fine.
		if session.key.dst.IsValid() || errors.Is(err, net.ErrClosed) {
			p.close(session)
		}
	}
}

// session returns the session a datagram from client to dst belongs to, a new
// one is opened in the background.
func (p *PacketServer) session(ctx context.Context, pc net.PacketConn, local *net.UDPAddr, client, dst netip.AddrPort) *packetSession {
	key := packetKey{client: client}
	if p.ListenConfig == nil {
		key.dst = dst
	}

	p.mut.Lock()
	if p.closed {
		p.mut.Unlock()
		return nil
	}
	if session, ok := p.sessions[key]; ok {
		p.mut.Unlock()
		return session
	}
	var evicted *packetSession
	if len(p.sessions) >= maxSessions {
		evicted = p.quietest()
		delete(p.sessions, evicted.key)
	}
	session := &packetSession{key: key, seen: time.Now(), flows: map[netip.AddrPort]*packetFlow{}}
	if p.sessions == nil {
		p.sessions = map[packetKey]*packetSession{}
	}
	p.sessions[key] = session
	p.mut.Unlock()

	if evicted != nil {
		evicted.close()
	}
	go p.open(ctx, pc, local, session)
	return session
}

// quietest returns the session that saw no traffic for the longest time, the
// end of a flow is not visible so it is the one most likely to be over. The
// caller holds the lock of the server.
func (p *PacketServer) quietest() *packetSession {
	var quietest *packetSession
	var seen time.Time
	for _, session := range p.sessions {
		if last := session.lastSeen(); quietest == nil || last.Before(seen) {
			quietest, seen = session, last
		}
	}
	return quietest
}

// listen opens the socket a session forwards through.
func (p *PacketServer) listen(ctx context.Context, key packetKey) (upstream, error) {
	if p.ListenConfig != nil {
		// Only IPv4 is redirected.
		pc, err := p.ListenConfig.ListenPacket(ctx, "udp4", ":0")
		if err != nil {
			return nil, err
		}
		return listened{pc}, nil
	}
	conn, err := p.Dialer.DialContext(ctx, "udp", key.dst.String())
	if err != nil {
		return nil, err
	}
	return dialled{Conn: conn, dst: key.dst}, nil
}

// open opens the socket of a session and copies what it receives back to the
// client until the session falls idle.
func (p *PacketServer) open(ctx context.Context, pc net.PacketConn, local *net.UDPAddr, session *packetSession) {
	defer p.close(session)

	up, err := p.listen(ctx, session.key)
	if err != nil {
		if ctx.Err() == nil {
			p.logf("%s: %v", session.key, err)
		}
		return
	}
	// The session is over when nothing went through it for a while, whether
	// the socket can tell the time or not.
	if err := session.attach(up, p.idleTimeout(), func() { p.close(session) }); err != nil {
		up.Close()
		if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			p.logf("%s: %v", session.key, err)
		}
		return
	}

	buf := make([]byte, maxPacketSize)
	for {
		n, from, err := up.receive(buf)
		if err != nil {
			return
		}
		remote, quiet, ok := session.flow(from)
		if !ok {
			// The client never sent there, it is not waiting for anything
			// from this address and nothing could carry it back.
			continue
		}
		if !p.answerable(local, session, from, remote, quiet) {
			session.forget(from)
			if session.key.dst.IsValid() {
				// The session was this flow.
				return
			}
			continue
		}
		session.answered(from)
		if _, err := pc.WriteTo(buf[:n], remote); err != nil {
			return
		}
	}
}

// answerable reports whether what the relay sends to remote still reaches the
// client of a session as an answer of dst.
//
// The packet filter gives the answer the address of the destination for as
// long as it knows the flow, and it forgets a flow that is quiet before the
// session is over, after half a minute on Linux. The address the datagrams of
// the client came from means nothing after that, or it is the address of
// another flow by then: the answer would reach a socket that never asked, or
// carry the address of a destination that never sent it. A flow that was
// quiet is looked up again, and the answer is dropped when the flow is gone.
// The next datagram of the client opens it again.
func (p *PacketServer) answerable(local *net.UDPAddr, session *packetSession, dst netip.AddrPort, remote *net.UDPAddr, quiet time.Duration) bool {
	check := p.flowCheck
	if check <= 0 {
		check = defaultFlowCheck
	}
	if quiet < check {
		return true
	}
	client, to, err := p.flow(local, remote)
	return err == nil && client == session.key.client && to == dst
}

// flow asks where a datagram the relay received from remote comes from and
// where it was meant to go, the addresses are IPv4 addresses the way the
// sessions and their flows are named.
func (p *PacketServer) flow(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
	client, dst, err = p.Flow(local, remote)
	if err != nil {
		return netip.AddrPort{}, netip.AddrPort{}, err
	}
	return unmap(client), unmap(dst), nil
}

// close ends a session, the next datagram of its client opens a new one.
func (p *PacketServer) close(session *packetSession) {
	p.mut.Lock()
	if p.sessions[session.key] == session {
		delete(p.sessions, session.key)
	}
	p.mut.Unlock()

	session.close()
}

func (p *PacketServer) closeAll() {
	p.mut.Lock()
	sessions := p.sessions
	p.sessions = nil
	p.closed = true
	p.mut.Unlock()

	for _, session := range sessions {
		session.close()
	}
}

func (p *PacketServer) idleTimeout() time.Duration {
	if p.IdleTimeout > 0 {
		return p.IdleTimeout
	}
	return defaultIdleTimeout
}

func (p *PacketServer) logf(format string, args ...any) {
	if p.Logger != nil {
		p.Logger.Printf(format, args...)
	}
}

// accept takes a datagram of the client for dst that the relay received from
// remote. It returns the socket to send it through, nil when the datagram was
// kept for a socket that is not open yet or when it was dropped, and whether
// the datagram is the first one the client sends to dst.
func (s *packetSession) accept(dst netip.AddrPort, remote *net.UDPAddr, payload []byte, idle time.Duration) (up upstream, opened bool) {
	s.mut.Lock()
	defer s.mut.Unlock()

	if s.closed {
		return nil, false
	}
	now := time.Now()
	s.seen = now

	flow := s.flows[dst]
	if flow == nil {
		s.makeRoom(now, idle)
		flow = &packetFlow{}
		s.flows[dst] = flow
		opened = true
	}
	flow.seen = now
	// The packet filter may know the flow by another address than before,
	// when it forgot the flow in between.
	if flow.remote == nil || flow.remote.Port != remote.Port || !flow.remote.IP.Equal(remote.IP) {
		flow.remote = &net.UDPAddr{IP: bytes.Clone(remote.IP), Port: remote.Port, Zone: remote.Zone}
	}

	if s.up == nil {
		if len(s.pending) < maxPending {
			s.pending = append(s.pending, pendingPacket{dst: dst, payload: bytes.Clone(payload)})
		}
		return nil, opened
	}
	return s.up, opened
}

// makeRoom drops the flows that are over when the session cannot remember
// another one, and the one that was quiet for the longest time when all of
// them are still going. The caller holds the lock.
func (s *packetSession) makeRoom(now time.Time, idle time.Duration) {
	if len(s.flows) < maxFlows {
		return
	}
	var quietest netip.AddrPort
	var seen time.Time
	for dst, flow := range s.flows {
		if now.Sub(flow.seen) >= idle {
			delete(s.flows, dst)
			continue
		}
		if !quietest.IsValid() || flow.seen.Before(seen) {
			quietest, seen = dst, flow.seen
		}
	}
	if len(s.flows) >= maxFlows {
		delete(s.flows, quietest)
	}
}

// attach hands the open socket to the session and sends the datagrams that
// were waiting for it, in the order they arrived. expire is called once the
// session saw no traffic for idle.
func (s *packetSession) attach(up upstream, idle time.Duration, expire func()) error {
	s.mut.Lock()
	defer s.mut.Unlock()

	if s.closed {
		return net.ErrClosed
	}
	for _, packet := range s.pending {
		if err := up.send(packet.payload, packet.dst); err != nil {
			// A socket that carries other flows is kept, they may be fine.
			if s.key.dst.IsValid() || errors.Is(err, net.ErrClosed) {
				return err
			}
		}
	}
	s.pending = nil
	s.up = up

	s.expiry = time.AfterFunc(idle, func() {
		s.mut.Lock()
		quiet := time.Since(s.seen)
		if !s.closed && quiet < idle {
			// The client or a destination sent in the meantime.
			s.expiry.Reset(idle - quiet)
			s.mut.Unlock()
			return
		}
		s.mut.Unlock()
		expire()
	})
	return nil
}

// flow returns where the answers of a destination of the session go, and how
// long its flow has been quiet. It is not ok when the client never sent there.
func (s *packetSession) flow(dst netip.AddrPort) (remote *net.UDPAddr, quiet time.Duration, ok bool) {
	s.mut.Lock()
	defer s.mut.Unlock()

	flow := s.flows[dst]
	if flow == nil {
		return nil, 0, false
	}
	return flow.remote, time.Since(flow.seen), true
}

// answered records that a destination of the session sent an answer that is
// on its way to the client.
func (s *packetSession) answered(dst netip.AddrPort) {
	s.mut.Lock()
	defer s.mut.Unlock()

	now := time.Now()
	s.seen = now
	if flow := s.flows[dst]; flow != nil {
		flow.seen = now
	}
}

// forget drops a destination of the session, its answers no longer reach the
// client.
func (s *packetSession) forget(dst netip.AddrPort) {
	s.mut.Lock()
	defer s.mut.Unlock()

	delete(s.flows, dst)
}

func (s *packetSession) close() {
	s.mut.Lock()
	up := s.up
	s.closed = true
	s.pending = nil
	if s.expiry != nil {
		s.expiry.Stop()
	}
	s.mut.Unlock()

	if up != nil {
		up.Close()
	}
}

func (s *packetSession) lastSeen() time.Time {
	s.mut.Lock()
	defer s.mut.Unlock()
	return s.seen
}
