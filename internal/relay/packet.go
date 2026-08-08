package relay

import (
	"context"
	"errors"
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

	// maxSessions bounds the datagrams in flight, every session holds a buffer
	// and a connection to the upstream.
	maxSessions = 256

	// defaultIdleTimeout is how long a session without traffic is kept, the end
	// of a UDP flow is not visible.
	defaultIdleTimeout = time.Minute
)

// PacketServer forwards the datagrams that were redirected to it to the address
// the client originally asked for.
type PacketServer struct {
	// Dialer opens the connection to the original destination, it has to keep
	// the traffic of the proxy out of the redirection, as *dialer.Dialer does.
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

type packetSession struct {
	conn   net.Conn
	client *net.UDPAddr
	key    packetKey

	mut  sync.Mutex
	seen time.Time
}

// Serve forwards the datagrams received on pc until the context is done.
func (p *PacketServer) Serve(ctx context.Context, pc *net.UDPConn) {
	go func() {
		<-ctx.Done()
		pc.Close()
		p.closeAll()
	}()

	local, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok {
		p.logf("failed to get the address of the relay")
		return
	}

	buf := make([]byte, maxPacketSize)
	for {
		n, remote, err := pc.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() == nil {
				p.logf("failed to read a datagram: %v", err)
			}
			return
		}
		p.forward(ctx, pc, local, remote, buf[:n])
	}
}

// forward sends one datagram of a client to its destination, opening the
// session it belongs to when it is the first one.
func (p *PacketServer) forward(ctx context.Context, pc *net.UDPConn, local, remote *net.UDPAddr, payload []byte) {
	if p.OriginalDestination == nil {
		p.logf("%s: no OriginalDestination is set", remote)
		return
	}
	dst, err := p.OriginalDestination(local, remote)
	if err != nil {
		p.logf("%s: failed to get the original destination: %v", remote, err)
		return
	}

	session, err := p.session(ctx, pc, remote, dst)
	if err != nil {
		p.logf("%s -> %s: %v", remote, dst, err)
		return
	}
	if _, err := session.conn.Write(payload); err != nil {
		p.logf("%s -> %s: %v", remote, dst, err)
		p.close(session)
		return
	}
	session.touch()
}

// session returns the session of a flow, opening it when the client has not
// been seen yet.
func (p *PacketServer) session(ctx context.Context, pc *net.UDPConn, remote, dst *net.UDPAddr) (*packetSession, error) {
	key := packetKey{client: remote.AddrPort(), dst: dst.AddrPort()}

	p.mut.Lock()
	session, ok := p.sessions[key]
	full := !ok && len(p.sessions) >= maxSessions
	closed := p.closed
	p.mut.Unlock()

	switch {
	case ok:
		return session, nil
	case closed:
		return nil, net.ErrClosed
	case full:
		return nil, errors.New("too many UDP sessions are open, the client retries on its own")
	}

	conn, err := p.Dialer.DialContext(ctx, "udp", dst.String())
	if err != nil {
		return nil, err
	}
	session = &packetSession{conn: conn, client: remote, key: key, seen: time.Now()}

	p.mut.Lock()
	if p.closed {
		p.mut.Unlock()
		conn.Close()
		return nil, net.ErrClosed
	}
	if p.sessions == nil {
		p.sessions = map[packetKey]*packetSession{}
	}
	p.sessions[key] = session
	p.mut.Unlock()

	if p.Verbose {
		p.logf("%s -> %s", remote, dst)
	}
	go p.receive(pc, session)
	return session, nil
}

// receive copies the answers of the destination back to the client until the
// session falls idle.
func (p *PacketServer) receive(pc *net.UDPConn, session *packetSession) {
	defer p.close(session)

	idle := p.idleTimeout()
	buf := make([]byte, maxPacketSize)
	for {
		if err := session.conn.SetReadDeadline(session.lastSeen().Add(idle)); err != nil {
			p.logf("%s: failed to set the deadline of a UDP session: %v", session.client, err)
			return
		}
		n, err := session.conn.Read(buf)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) && time.Since(session.lastSeen()) < idle {
				// The client kept sending while this read was waiting.
				continue
			}
			return
		}
		session.touch()
		if _, err := pc.WriteToUDP(buf[:n], session.client); err != nil {
			return
		}
	}
}

func (p *PacketServer) close(session *packetSession) {
	p.mut.Lock()
	if p.sessions[session.key] == session {
		delete(p.sessions, session.key)
	}
	p.mut.Unlock()

	session.conn.Close()
}

func (p *PacketServer) closeAll() {
	p.mut.Lock()
	sessions := p.sessions
	p.sessions = nil
	p.closed = true
	p.mut.Unlock()

	for _, session := range sessions {
		session.conn.Close()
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
