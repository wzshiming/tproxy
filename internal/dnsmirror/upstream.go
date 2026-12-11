package dnsmirror

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// errDown fails the messages a failed upstream conn left unanswered.
var errDown = errors.New("dns: upstream conn failed")

// link is the TCP conn to one upstream, which every flow sends its messages on, each under an ID of its own there, and its dial before.
type link struct {
	// ctx carries the values of the dial and ends with the link; cancel ends it, and with it the dial and the conn.
	ctx    context.Context
	cancel context.CancelFunc
	// dialled is closed once the dial is back: with conn, or else err.
	dialled chan struct{}
	conn    net.Conn
	err     error
	// writing is held to write one message whole.
	writing sync.Mutex

	// mu guards the rest: next, the ID given last, pending, the messages sent and not answered by the ID they were sent under, and down, closed once the conn failed.
	mu      sync.Mutex
	next    uint16
	pending map[uint16]chan []byte
	failed  bool
	down    chan struct{}
}

// exchange sends query to the upstream at address and returns its reply, within ctx; a query that a failed conn left unanswered is sent once more on a new one. A server that takes no TCP conn, as the resolver of many a home router, is asked over UDP when its dial fails with time left, and for udpFor after it answered there; see exchangeUDP.
func (h *Handler) exchange(ctx context.Context, address string, query []byte) ([]byte, error) {
	if h.overUDP(address) {
		reply, err := h.exchangeUDP(ctx, address, query)
		if err != nil {
			// The next query tries TCP again, the server may take it by now.
			h.setOverUDP(address, false)
		}
		return reply, err
	}
	for again := true; ; again = false {
		l, err := h.connect(ctx, address)
		if err != nil {
			// A dial that ran out of time, its own or that of the query, leaves none to ask over UDP.
			if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				return nil, err
			}
			reply, udpErr := h.exchangeUDP(ctx, address, query)
			if udpErr != nil {
				return nil, errors.Join(err, udpErr)
			}
			h.setOverUDP(address, true)
			return reply, nil
		}
		reply, err := l.roundTrip(ctx, query, h.idle())
		if err == nil {
			return reply, nil
		}
		if !again || ctx.Err() != nil {
			return nil, err
		}
		h.drop(address, l)
	}
}

// udpFor is how long a server that answered over UDP when it could not be dialled over TCP is asked over UDP alone.
const udpFor = 5 * time.Minute

// overUDP tells whether the server at address is asked over UDP, see udpFor.
func (h *Handler) overUDP(address string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	at, ok := h.udp[address]
	return ok && time.Since(at) < udpFor
}

// setOverUDP has the server at address asked over UDP from now on, see udpFor, or over TCP again.
func (h *Handler) setOverUDP(address string, on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !on {
		delete(h.udp, address)
		return
	}
	if h.udp == nil {
		h.udp = make(map[string]time.Time)
	}
	h.udp[address] = time.Now()
}

// exchangeUDP sends query to the upstream at address in a datagram, from a socket of its own, and returns its reply, within ctx and Idle. A datagram is easier to forge than a conn: the query goes under an ID of chance, the reply has to come under it with the question of the query, anything else that comes is ignored. A reply too long for the datagram stays truncated, the server takes no TCP conn to ask it again on.
func (h *Handler) exchangeUDP(ctx context.Context, address string, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, h.idle())
	defer cancel()
	question, err := questionOf(query)
	if err != nil {
		return nil, err
	}
	conn, err := h.dial(ctx, "udp", address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()

	message := bytes.Clone(query)
	var id [2]byte
	rand.Read(id[:])
	copy(message, id[:])
	if _, err := conn.Write(message); err != nil {
		return nil, err
	}
	buf := make([]byte, 0xffff)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		reply := buf[:n]
		if n < 12 || !bytes.Equal(reply[:2], id[:]) || reply[2]&0x80 == 0 {
			continue
		}
		if q, err := questionOf(reply); err != nil || q != question {
			continue
		}
		reply = bytes.Clone(reply)
		copy(reply, query[:2])
		return reply, nil
	}
}

// questionOf returns the first question of message.
func questionOf(message []byte) (dnsmessage.Question, error) {
	var p dnsmessage.Parser
	if _, err := p.Start(message); err != nil {
		return dnsmessage.Question{}, err
	}
	return p.Question()
}

// connect returns the link to address once its dial is back, starting one if h has none: the dial gets the values of ctx but outlasts it, as other flows wait for it too.
func (h *Handler) connect(ctx context.Context, address string) (*link, error) {
	h.mu.Lock()
	l := h.links[address]
	if l == nil {
		l = &link{dialled: make(chan struct{}), pending: make(map[uint16]chan []byte), down: make(chan struct{})}
		l.ctx, l.cancel = context.WithCancel(context.WithoutCancel(ctx))
		if h.links == nil {
			h.links = make(map[string]*link)
		}
		h.links[address] = l
		go h.run(address, l)
	}
	h.mu.Unlock()
	select {
	case <-l.dialled:
		return l, l.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// drop has the next message to address dial anew, if l is still the link there.
func (h *Handler) drop(address string, l *link) {
	h.mu.Lock()
	if h.links[address] == l {
		delete(h.links, address)
	}
	h.mu.Unlock()
}

// run dials l, giving the dial Idle to come back, and hands each message read from its conn to the one awaiting it, until the conn fails or l ends; it then drops l and fails what it left unanswered.
func (h *Handler) run(address string, l *link) {
	defer l.cancel()
	l.conn, l.err = h.dial(l.ctx, "tcp", address)
	if l.err != nil {
		h.drop(address, l)
		close(l.dialled)
		return
	}
	close(l.dialled)
	stop := context.AfterFunc(l.ctx, func() { l.conn.Close() })
	defer stop()
	defer l.conn.Close()
	defer func() {
		h.drop(address, l)
		l.mu.Lock()
		l.failed = true
		close(l.down)
		l.mu.Unlock()
	}()
	for {
		reply, err := readFrame(l.conn)
		if err != nil {
			return
		}
		if len(reply) < 12 {
			continue
		}
		id := binary.BigEndian.Uint16(reply)
		l.mu.Lock()
		awaiting := l.pending[id]
		delete(l.pending, id)
		l.mu.Unlock()
		if awaiting != nil {
			awaiting <- reply
		}
	}
}

// dial dials the conn of network on a goroutine of its own, so that neither the bound of Idle nor the end of ctx waits for a dialer that ignores its ctx; a conn that comes too late is closed.
func (h *Handler) dial(ctx context.Context, network, address string) (net.Conn, error) {
	bounded, cancel := context.WithCancel(ctx)
	defer cancel()
	bound := time.AfterFunc(h.idle(), cancel)
	defer bound.Stop()
	type result struct {
		conn net.Conn
		err  error
	}
	done := make(chan result)
	go func() {
		// The conn keeps ctx, which a dialer may bind it to; only the wait for it is bounded.
		conn, err := h.Dialer.DialContext(ctx, network, address)
		select {
		case done <- result{conn, err}:
		case <-bounded.Done():
			if err == nil {
				conn.Close()
			}
		}
	}()
	select {
	case r := <-done:
		return r.conn, r.err
	case <-bounded.Done():
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, context.DeadlineExceeded
	}
}

// roundTrip sends message on the conn of l under an ID no message awaiting its reply there has, a write getting idle to pass, and returns the reply to it, under the ID of message, once it comes within ctx.
func (l *link) roundTrip(ctx context.Context, message []byte, idle time.Duration) ([]byte, error) {
	l.mu.Lock()
	if l.failed || len(l.pending) > 0xffff {
		l.mu.Unlock()
		return nil, errDown
	}
	// IDs go round, so that a reply coming after its message was given up finds its ID unused for long.
	for {
		l.next++
		if _, used := l.pending[l.next]; !used {
			break
		}
	}
	id, awaiting := l.next, make(chan []byte, 1)
	l.pending[id] = awaiting
	l.mu.Unlock()

	frame := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(message)), uint16(len(message)))
	frame = append(frame, message...)
	binary.BigEndian.PutUint16(frame[2:], id)
	l.writing.Lock()
	// Bounds a write the upstream does not read; a conn without deadlines is left to the ctx of its dial.
	l.conn.SetWriteDeadline(time.Now().Add(idle))
	_, err := l.conn.Write(frame)
	l.writing.Unlock()
	if err == nil {
		select {
		case reply := <-awaiting:
			copy(reply, message[:2])
			return reply, nil
		case <-l.down:
			err = errDown
		case <-ctx.Done():
			err = ctx.Err()
		}
	} else {
		// A frame cut short leaves the conn of no use.
		l.cancel()
	}
	l.mu.Lock()
	delete(l.pending, id)
	l.mu.Unlock()
	return nil, err
}

// queryID returns the ID of datagram if it is a DNS query: a message that parses to its end with QR=0, opcode QUERY and exactly one question.
func queryID(datagram []byte) (uint16, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(datagram)
	if err != nil || h.Response || h.OpCode != 0 {
		return 0, false
	}
	if _, err := p.Question(); err != nil {
		return 0, false
	}
	if _, err := p.Question(); err != dnsmessage.ErrSectionDone {
		return 0, false
	}
	if p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil || p.SkipAllAdditionals() != nil {
		return 0, false
	}
	return h.ID, true
}
