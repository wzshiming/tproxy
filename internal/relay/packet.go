package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

const (
	// maxPacketSize is the largest payload a UDP datagram can carry, a smaller
	// buffer would silently truncate what a client sent.
	maxPacketSize = 65535

	// maxSessions bounds the flows that are open at once, every session holds a
	// buffer and a connection to the upstream. The flow that was quiet for the
	// longest time makes room for a new one.
	maxSessions = 256

	// maxPending bounds the datagrams a session keeps while its connection to
	// the upstream is being opened, the client sends the ones that do not fit
	// again.
	maxPending = 16

	// defaultIdleTimeout is how long a session without traffic is kept, the end
	// of a UDP flow is not visible.
	defaultIdleTimeout = time.Minute

	// maxReadDelay is the longest the relay waits before it reads again after
	// a failure.
	maxReadDelay = time.Second

	// defaultFlowCheck is how long a flow may be quiet before the relay asks
	// again where its datagrams were meant to go, see answerable.
	defaultFlowCheck = 5 * time.Second
)

// PacketServer forwards the datagrams that were redirected to it to the address
// the client originally asked for.
type PacketServer struct {
	// Dialer opens the connection to the original destination, it has to keep
	// the traffic of the proxy out of the redirection, as a bypass.Dialer does.
	// The connection carries datagrams, one write is one datagram.
	Dialer Dialer

	// OriginalDestination reports the address a redirected datagram was meant
	// to reach, the Redirector of the redirect package does it for the
	// platform. local is the address of the relay, remote the address the
	// datagram was received from.
	OriginalDestination func(local, remote *net.UDPAddr) (*net.UDPAddr, error)

	// IdleTimeout is how long a session without traffic is kept, zero uses a
	// minute.
	IdleTimeout time.Duration

	// Logger reports the datagrams that could not be forwarded, it may be nil.
	Logger *log.Logger

	// Verbose logs every session.
	Verbose bool

	// flowCheck replaces defaultFlowCheck in a test.
	flowCheck time.Duration

	mut      sync.Mutex
	sessions map[packetKey]*packetSession
	closed   bool
}

// packetKey tells the flows of one client apart, a client may talk to several
// destinations from the same port.
type packetKey struct {
	client netip.AddrPort
	dst    netip.AddrPort
}

// packetSession is one flow of a client. It is in the table of the server
// before its connection is open, opening one may take a handshake with a proxy
// behind the dialer and the datagrams of every other flow must not wait for it.
type packetSession struct {
	key    packetKey
	client *net.UDPAddr
	dst    *net.UDPAddr

	mut sync.Mutex
	// conn is nil until the connection to the upstream is open.
	conn net.Conn
	// pending are the datagrams that arrived before conn was open.
	pending [][]byte
	closed  bool
	seen    time.Time
}

// Serve forwards the datagrams received on pc until the context is done, it
// returns nil then, and the error that closed pc otherwise.
//
// The socket has to be a UDP socket, or a wrapper of one that reports the
// addresses of the socket it wraps. The original destination is looked up
// with them, a socket with addresses of another kind ends Serve with an error.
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
	dst, err := p.OriginalDestination(local, remote)
	if err != nil {
		p.logf("%s: failed to get the original destination: %v", remote, err)
		return
	}

	session := p.session(ctx, pc, local, remote, dst)
	if session == nil {
		return
	}
	conn := session.accept(payload)
	if conn == nil {
		// The datagram waits for the connection, or the session is closed and
		// the client sends it again.
		return
	}
	if _, err := conn.Write(payload); err != nil {
		p.logf("%s -> %s: %v", remote, dst, err)
		p.close(session)
	}
}

// session returns the session of a flow, a flow that was not seen yet gets a
// new one, its connection is opened in the background.
func (p *PacketServer) session(ctx context.Context, pc net.PacketConn, local, remote, dst *net.UDPAddr) *packetSession {
	key := packetKey{client: remote.AddrPort(), dst: dst.AddrPort()}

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
	session := &packetSession{key: key, client: remote, dst: dst, seen: time.Now()}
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

// open connects a session to its destination and copies the answers back to
// the client until the session falls idle.
func (p *PacketServer) open(ctx context.Context, pc net.PacketConn, local *net.UDPAddr, session *packetSession) {
	defer p.close(session)

	conn, err := p.Dialer.DialContext(ctx, "udp", session.dst.String())
	if err != nil {
		if ctx.Err() == nil {
			p.logf("%s -> %s: %v", session.client, session.dst, err)
		}
		return
	}
	if err := session.attach(conn); err != nil {
		conn.Close()
		if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			p.logf("%s -> %s: %v", session.client, session.dst, err)
		}
		return
	}
	if p.Verbose {
		p.logf("%s -> %s", session.client, session.dst)
	}

	idle := p.idleTimeout()
	buf := make([]byte, maxPacketSize)
	for {
		if err := conn.SetReadDeadline(session.lastSeen().Add(idle)); err != nil {
			p.logf("%s: failed to set the deadline of a UDP session: %v", session.client, err)
			return
		}
		n, err := conn.Read(buf)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) && time.Since(session.lastSeen()) < idle {
				// The client kept sending while this read was waiting.
				continue
			}
			return
		}
		if !p.answerable(local, session) {
			return
		}
		session.touch()
		if _, err := pc.WriteTo(buf[:n], session.client); err != nil {
			return
		}
	}
}

// answerable reports whether what the relay sends to the client of a session
// is still an answer of the destination of the session.
//
// The packet filter gives the answer the address of the destination for as
// long as it knows the flow, and it forgets a flow that is quiet before the
// session is over, after half a minute on Linux. The address the datagrams of
// the client came from means nothing after that, or it is the address of
// another flow by then: the answer would reach a socket that never asked, or
// carry the address of a destination that never sent it. A flow that was
// quiet is looked up again, a session that lost its flow ends, and the next
// datagram of the client opens a new one.
func (p *PacketServer) answerable(local *net.UDPAddr, session *packetSession) bool {
	quiet := p.flowCheck
	if quiet <= 0 {
		quiet = defaultFlowCheck
	}
	if time.Since(session.lastSeen()) < quiet {
		return true
	}
	dst, err := p.OriginalDestination(local, session.client)
	return err == nil && dst.AddrPort() == session.key.dst
}

// close ends a session, the next datagram of its flow opens a new one.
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

// accept takes a datagram of the client. It returns the connection to write it
// to, nil when the datagram was kept for a connection that is not open yet or
// when it was dropped.
func (s *packetSession) accept(payload []byte) net.Conn {
	s.mut.Lock()
	defer s.mut.Unlock()

	if s.closed {
		return nil
	}
	s.seen = time.Now()
	if s.conn == nil {
		if len(s.pending) < maxPending {
			s.pending = append(s.pending, bytes.Clone(payload))
		}
		return nil
	}
	return s.conn
}

// attach hands the open connection to the session and sends the datagrams that
// were waiting for it, in the order they arrived.
func (s *packetSession) attach(conn net.Conn) error {
	s.mut.Lock()
	defer s.mut.Unlock()

	if s.closed {
		return net.ErrClosed
	}
	for _, payload := range s.pending {
		if _, err := conn.Write(payload); err != nil {
			return err
		}
	}
	s.pending = nil
	s.conn = conn
	return nil
}

func (s *packetSession) close() {
	s.mut.Lock()
	conn := s.conn
	s.closed = true
	s.pending = nil
	s.mut.Unlock()

	if conn != nil {
		conn.Close()
	}
}

func (s *packetSession) touch() {
	s.mut.Lock()
	s.seen = time.Now()
	s.mut.Unlock()
}

func (s *packetSession) lastSeen() time.Time {
	s.mut.Lock()
	defer s.mut.Unlock()
	return s.seen
}
