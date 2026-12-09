package divert

import (
	"sync"
	"syscall"
	"time"
)

const (
	// handshakeTTL is how long a TCP connection is remembered while it is being
	// opened or closed, long enough for the packets that are sent again.
	handshakeTTL = 2 * time.Minute

	// tcpIdleTTL is how long an open TCP connection is remembered without a
	// packet in either direction. Its end is seen most of the time, this only
	// drops the connections that went away without one, so it is as long as an
	// application may reasonably keep a connection without using it.
	tcpIdleTTL = 24 * time.Hour

	// udpIdleTTL is how long a UDP flow of a client is remembered after the
	// last datagram, the end of a UDP flow is not visible.
	udpIdleTTL = 10 * time.Minute

	// receivedTTL is how long the machine may take to answer a datagram it
	// received, and how long the conversation that follows may fall silent.
	receivedTTL = 3 * time.Minute

	// sweepInterval is how often the entries that are over are dropped.
	sweepInterval = time.Minute

	// maxReceived bounds the conversations of other machines that are
	// remembered at once. Anyone can send a datagram to this machine, from as
	// many addresses as they care to make up, the table must not grow with
	// them.
	maxReceived = 1 << 16
)

// The flags of a TCP header the table looks at.
const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

// redirected is the table of the flows the reflection knows about. It is
// shared with OriginalDestination, the reflected packets only keep the address
// of the destination and the port is read back from here.
var redirected = newFlowTable()

type flowState uint8

const (
	// flowOpening is a TCP connection whose first packet was not answered yet.
	flowOpening flowState = iota
	// flowOpen is a flow that carries traffic.
	flowOpen
	// flowClosing is a TCP connection that was reset or closed by both ends.
	flowClosing
)

// The ends of a TCP connection that are done sending.
const (
	finClient = 1 << iota
	finRelay
)

// flowKey names a flow a client opened. The address is the one of the
// destination and the port the one the client sends from, that is all a
// reflected packet carries as its source, see reflect.
type flowKey struct {
	proto uint8
	addr  [4]byte
	port  uint16
}

type flow struct {
	// port is the port of the destination the client asked for.
	port    uint16
	state   flowState
	fins    uint8
	expires time.Time
}

// receivedKey names a conversation another machine started, a datagram that
// was received on localPort from addr and remotePort.
type receivedKey struct {
	addr       [4]byte
	remotePort uint16
	localPort  uint16
}

// flowTable tells the flows the clients of this machine opened, which are
// redirected, apart from everything else that leaves the machine: the answers
// to connections and datagrams that came in from another machine, and the
// connections that were open before the redirection started. Sending those to
// the proxy would cut them off, the other end never asked for the proxy.
//
// A TCP connection belongs to a client when its first packet, the one that
// asks to open it, was seen leaving. A UDP flow has no such packet, it belongs
// to a client unless a datagram of the same conversation was received first.
type flowTable struct {
	mut      sync.Mutex
	flows    map[flowKey]flow
	received map[receivedKey]time.Time
	swept    time.Time
}

func newFlowTable() *flowTable {
	return &flowTable{flows: map[flowKey]flow{}, received: map[receivedKey]time.Time{}}
}

// open records the flow a client starts from port to dstPort of addr, it is
// redirected from now on. An earlier flow of the same port to the same address
// is over, the port would not have been used again otherwise.
func (t *flowTable) open(proto uint8, addr []byte, port, dstPort uint16, now time.Time) {
	t.mut.Lock()
	defer t.mut.Unlock()

	entry := flow{port: dstPort, state: flowOpen}
	if proto == syscall.IPPROTO_TCP {
		entry.state = flowOpening
	}
	entry.expires = now.Add(ttl(proto, entry.state))
	t.flows[key(proto, addr, port)] = entry
	t.sweep(now)
}

// forward reports whether a packet a client sends from port to dstPort of addr
// belongs to a flow that is redirected, and keeps that flow alive. flags are
// the flags of a TCP packet.
func (t *flowTable) forward(proto uint8, addr []byte, port, dstPort uint16, flags uint8, now time.Time) bool {
	t.mut.Lock()
	defer t.mut.Unlock()

	k := key(proto, addr, port)
	entry, ok := t.live(k, now)
	if !ok || entry.port != dstPort {
		return false
	}
	t.flows[k] = entry.seen(proto, flags, finClient, now)
	return true
}

// answer returns the port a client asked for when it opened the flow from port
// to addr, for a packet a relay sends back to it, and keeps that flow alive.
// flags are the flags of a TCP packet.
func (t *flowTable) answer(proto uint8, addr []byte, port uint16, flags uint8, now time.Time) (uint16, bool) {
	t.mut.Lock()
	defer t.mut.Unlock()

	k := key(proto, addr, port)
	entry, ok := t.live(k, now)
	if !ok {
		return 0, false
	}
	if entry.state == flowOpening {
		entry.state = flowOpen
	}
	t.flows[k] = entry.seen(proto, flags, finRelay, now)
	return entry.port, true
}

// lookup returns the port a client asked for when it opened the flow from port
// to addr.
func (t *flowTable) lookup(proto uint8, addr []byte, port uint16) (uint16, bool) {
	t.mut.Lock()
	defer t.mut.Unlock()

	entry, ok := t.live(key(proto, addr, port), time.Now())
	return entry.port, ok
}

// receive records a datagram that came in on localPort from remotePort of
// addr, what the machine sends back the same way is an answer and is left
// alone. A flow a client opened first stays redirected, the datagram is a
// stray one then.
func (t *flowTable) receive(addr []byte, remotePort, localPort uint16, now time.Time) {
	t.mut.Lock()
	defer t.mut.Unlock()

	if entry, ok := t.live(key(syscall.IPPROTO_UDP, addr, localPort), now); ok && entry.port == remotePort {
		return
	}
	k := receivedKeyOf(addr, remotePort, localPort)
	if _, ok := t.received[k]; !ok && len(t.received) >= maxReceived {
		// Any of them makes room, an answer to the one that is forgotten is
		// taken for the flow of a client, as it was before it was recorded.
		for other := range t.received {
			delete(t.received, other)
			break
		}
	}
	t.received[k] = now.Add(receivedTTL)
	t.sweep(now)
}

// answersReceived reports whether a datagram the machine sends from localPort
// to remotePort of addr answers one it received, and keeps the conversation
// alive.
func (t *flowTable) answersReceived(addr []byte, remotePort, localPort uint16, now time.Time) bool {
	t.mut.Lock()
	defer t.mut.Unlock()

	k := receivedKeyOf(addr, remotePort, localPort)
	expires, ok := t.received[k]
	if !ok {
		return false
	}
	if !now.Before(expires) {
		delete(t.received, k)
		return false
	}
	t.received[k] = now.Add(receivedTTL)
	return true
}

func (t *flowTable) reset() {
	t.mut.Lock()
	defer t.mut.Unlock()

	clear(t.flows)
	clear(t.received)
	t.swept = time.Time{}
}

// live returns the flow of a key unless it is over. The caller holds the lock.
func (t *flowTable) live(k flowKey, now time.Time) (flow, bool) {
	entry, ok := t.flows[k]
	if !ok {
		return flow{}, false
	}
	if !now.Before(entry.expires) {
		delete(t.flows, k)
		return flow{}, false
	}
	return entry, true
}

// sweep drops the entries that are over, from time to time. The caller holds
// the lock.
func (t *flowTable) sweep(now time.Time) {
	if now.Sub(t.swept) < sweepInterval {
		return
	}
	t.swept = now
	for k, entry := range t.flows {
		if !now.Before(entry.expires) {
			delete(t.flows, k)
		}
	}
	for k, expires := range t.received {
		if !now.Before(expires) {
			delete(t.received, k)
		}
	}
}

// seen returns the flow after one more packet of it, fin is the end that sent
// the packet.
func (f flow) seen(proto uint8, flags, fin uint8, now time.Time) flow {
	if proto == syscall.IPPROTO_TCP {
		if flags&tcpFIN != 0 {
			f.fins |= fin
		}
		if flags&tcpRST != 0 || f.fins == finClient|finRelay {
			f.state = flowClosing
		}
	}
	f.expires = now.Add(ttl(proto, f.state))
	return f
}

func ttl(proto uint8, state flowState) time.Duration {
	if proto != syscall.IPPROTO_TCP {
		return udpIdleTTL
	}
	if state == flowOpen {
		return tcpIdleTTL
	}
	return handshakeTTL
}

func key(proto uint8, addr []byte, port uint16) flowKey {
	k := flowKey{proto: proto, port: port}
	copy(k.addr[:], addr)
	return k
}

func receivedKeyOf(addr []byte, remotePort, localPort uint16) receivedKey {
	k := receivedKey{remotePort: remotePort, localPort: localPort}
	copy(k.addr[:], addr)
	return k
}
