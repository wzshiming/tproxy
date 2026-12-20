package divert

import (
	"net/netip"
	"sync"
	"syscall"
	"time"
)

const (
	// handshakeTTL is how long a TCP connection is remembered while it is being opened or closed, long enough for the packets that are sent again.
	handshakeTTL = 2 * time.Minute

	// tcpIdleTTL is how long an open TCP connection is remembered without a packet in either direction. Its end is seen most of the time, this only drops the connections that went away without one, so it is as long as an application may reasonably keep a connection without using it.
	tcpIdleTTL = 24 * time.Hour

	// udpIdleTTL is how long a UDP flow of a client is remembered after the last datagram, the end of a UDP flow is not visible.
	udpIdleTTL = 10 * time.Minute

	// receivedTTL is how long the machine may take to answer a datagram it received, and how long the conversation that follows may fall silent.
	receivedTTL = 3 * time.Minute

	// sweepInterval is how often the entries that are over are dropped.
	sweepInterval = time.Minute

	// maxReceived bounds the conversations of other machines that are remembered at once. Anyone can send a datagram to this machine, from as many addresses as they care to make up, the table must not grow with them.
	maxReceived = 1 << 16
)

// The flags of a TCP header the table looks at.
const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

// redirected is the table of the flows the reflection knows about. It is shared with OriginalDestination, the reflected packets only keep the address of the destination and the port is read back from here.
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

// flowKey names a flow a client opened the way its relay sees it. The address is the one of the destination and the port the one the flow seems to come from, that is all a reflected packet carries as its source, see reflect.
//
// The port is the one the client sends from, most of the time. A UDP socket may talk to several ports of one address at once though, and the relay has to tell these flows apart: all but the first one are given a port of their own, see flowTable.open.
type flowKey struct {
	proto uint8
	addr  [16]byte
	port  uint16
}

type flow struct {
	// port is the port of the destination the client asked for.
	port uint16
	// client is the port the client sends from, and from the address, which the reflected packets do not carry.
	client uint16
	from   netip.Addr
	// relay is the local port of the relay the flow is reflected to, see Redirector.Redirect for the flows the rules stop redirecting.
	relay uint16
	// ifIdx and subIfIdx are the interface the client sent the flow through, the one its answers have to arrive on:
	// Windows takes a packet for an address of the machine only on the interface that has it.
	ifIdx, subIfIdx uint32
	state           flowState
	fins            uint8
	expires         time.Time
}

// movedKey names a UDP flow the way its client sends it, for the flows that could not keep the port of the client.
type movedKey struct {
	addr    [16]byte
	client  uint16
	dstPort uint16
}

// receivedKey names a conversation another machine started, a datagram that was received on localPort from addr and remotePort.
type receivedKey struct {
	addr       [16]byte
	remotePort uint16
	localPort  uint16
}

// flowTable tells the flows the clients of this machine opened, which are redirected, apart from everything else that leaves the machine: the answers to connections and datagrams that came in from another machine, and the connections that were open before the redirection started. Sending those to the proxy would cut them off, the other end never asked for the proxy.
//
// A TCP connection belongs to a client when its first packet, the one that asks to open it, was seen leaving. A UDP flow has no such packet, it belongs to a client unless a datagram of the same conversation was received first.
type flowTable struct {
	mut   sync.Mutex
	flows map[flowKey]flow
	// moved are the ports of the flows that could not keep the port of their client.
	moved    map[movedKey]uint16
	received map[receivedKey]time.Time
	swept    time.Time
	// spare is where the search for the port of the next flow that cannot keep its own starts.
	spare uint16
}

func newFlowTable() *flowTable {
	return &flowTable{flows: map[flowKey]flow{}, moved: map[movedKey]uint16{}, received: map[receivedKey]time.Time{}}
}

// open records the flow a client starts from port of src to dstPort of addr, it is redirected to the relay of the local port relay from now on, and returns the port the relay sees it come from.
//
// That is the port of the client, unless a UDP flow from the same port to another port of the same address is still going on. A socket that talks to two ports of one address has two flows the relay could not tell apart, the second one is given a port of its own. An earlier TCP connection from the same port to the same address is over, the port would not have been used again otherwise.
func (t *flowTable) open(proto uint8, addr, src []byte, port, dstPort, relay uint16, now time.Time) uint16 {
	t.mut.Lock()
	defer t.mut.Unlock()

	from, _ := netip.AddrFromSlice(src)
	entry := flow{port: dstPort, client: port, from: from, relay: relay, state: flowOpen}
	if proto == syscall.IPPROTO_TCP {
		entry.state = flowOpening
	}
	entry.expires = now.Add(ttl(proto, entry.state))

	seen := port
	if proto == syscall.IPPROTO_UDP {
		if known, _, ok := t.find(proto, addr, port, dstPort, now); ok {
			// The flow is going on, it stays where it is.
			seen = known
		} else if _, taken := t.live(key(proto, addr, port), now); taken {
			if spare, ok := t.sparePort(addr, now); ok {
				seen = spare
			}
			// Without a port to spare the flow takes the place of the other one, as good as it gets with every port of the address in use.
		}
	}
	t.drop(key(proto, addr, seen))
	t.flows[key(proto, addr, seen)] = entry
	if seen != port {
		t.moved[movedKeyOf(addr, port, dstPort)] = seen
	}
	t.sweep(now)
	return seen
}

// sparePort finds a port no flow to addr seems to come from. The caller holds the lock.
func (t *flowTable) sparePort(addr []byte, now time.Time) (uint16, bool) {
	const first, last = 1024, 65535
	if t.spare < first {
		t.spare = first
	}
	for range last - first + 1 {
		port := t.spare
		if t.spare == last {
			t.spare = first
		} else {
			t.spare++
		}
		if _, ok := t.live(key(syscall.IPPROTO_UDP, addr, port), now); !ok {
			return port, true
		}
	}
	return 0, false
}

// find returns the port the relay sees the flow come from that a client sends from port to dstPort of addr, and the flow. The caller holds the lock.
func (t *flowTable) find(proto uint8, addr []byte, port, dstPort uint16, now time.Time) (uint16, flow, bool) {
	if entry, ok := t.live(key(proto, addr, port), now); ok && entry.client == port && entry.port == dstPort {
		return port, entry, true
	}
	if proto != syscall.IPPROTO_UDP {
		return 0, flow{}, false
	}
	seen, ok := t.moved[movedKeyOf(addr, port, dstPort)]
	if !ok {
		return 0, flow{}, false
	}
	entry, ok := t.live(key(proto, addr, seen), now)
	return seen, entry, ok
}

// forward reports whether a packet a client sends from port to dstPort of addr belongs to a flow that is redirected, and keeps that flow alive. It returns the port the relay sees the flow come from. flags are the flags of a TCP packet, relay is the local port of the relay the packet is reflected to.
func (t *flowTable) forward(proto uint8, addr []byte, port, dstPort uint16, flags uint8, relay uint16, now time.Time) (uint16, bool) {
	t.mut.Lock()
	defer t.mut.Unlock()

	seen, entry, ok := t.find(proto, addr, port, dstPort, now)
	if !ok {
		return 0, false
	}
	entry.relay = relay
	t.flows[key(proto, addr, seen)] = entry.seen(proto, flags, finClient, now)
	return seen, true
}

// forwardKept is forward for a flow the rules do not redirect any more, it goes on to the relay it was redirected to: it returns the port the relay sees the flow come from and the local port of that relay.
func (t *flowTable) forwardKept(proto uint8, addr []byte, port, dstPort uint16, flags uint8, now time.Time) (seen, relay uint16, ok bool) {
	t.mut.Lock()
	defer t.mut.Unlock()

	seen, entry, ok := t.find(proto, addr, port, dstPort, now)
	if !ok || entry.relay == 0 {
		return 0, 0, false
	}
	t.flows[key(proto, addr, seen)] = entry.seen(proto, flags, finClient, now)
	return seen, entry.relay, true
}

// kept reports whether a flow of the family is going on, to a relay, that redirects does not redirect: a flow of proto from src to port of addr.
func (t *flowTable) kept(ipv6 bool, redirects func(proto uint8, src netip.AddrPort, addr netip.Addr, port uint16) bool, now time.Time) bool {
	t.mut.Lock()
	defer t.mut.Unlock()

	for k, entry := range t.flows {
		addr := netip.AddrFrom16(k.addr)
		if addr.Is4In6() == ipv6 || entry.relay == 0 || !now.Before(entry.expires) {
			continue
		}
		if !redirects(k.proto, netip.AddrPortFrom(entry.from, entry.client), addr.Unmap(), entry.port) {
			return true
		}
	}
	return false
}

// forgetRelays drops the flows of proto of the family whose relay is not one of those keep reports: their socket is gone.
func (t *flowTable) forgetRelays(ipv6 bool, proto uint8, keep func(relay uint16) bool) {
	t.mut.Lock()
	defer t.mut.Unlock()

	for k, entry := range t.flows {
		if k.proto == proto && !netip.AddrFrom16(k.addr).Is4In6() == ipv6 && entry.relay != 0 && !keep(entry.relay) {
			t.drop(k)
		}
	}
}

// answer returns where a packet belongs that a relay sends back to port of addr, the port the relay saw the flow come from: the port the client asked for when it opened the flow, and the port it sends from. It keeps the flow alive. flags are the flags of a TCP packet.
func (t *flowTable) answer(proto uint8, addr []byte, port uint16, flags uint8, now time.Time) (dstPort, client uint16, ok bool) {
	t.mut.Lock()
	defer t.mut.Unlock()

	k := key(proto, addr, port)
	entry, ok := t.live(k, now)
	if !ok {
		return 0, 0, false
	}
	if entry.state == flowOpening {
		entry.state = flowOpen
	}
	t.flows[k] = entry.seen(proto, flags, finRelay, now)
	return entry.port, entry.client, true
}

// client returns the address the client of the flow the relay sees coming from port of addr sends from, and the
// interface it sends through, see via; ok is false when the table has no such flow or does not know them.
func (t *flowTable) client(proto uint8, addr []byte, port uint16, now time.Time) (from netip.Addr, ifIdx, subIfIdx uint32, ok bool) {
	t.mut.Lock()
	defer t.mut.Unlock()

	entry, ok := t.live(key(proto, addr, port), now)
	if !ok || !entry.from.IsValid() || entry.ifIdx == 0 {
		return netip.Addr{}, 0, 0, false
	}
	return entry.from, entry.ifIdx, entry.subIfIdx, true
}

// via records the interface the client of the flow the relay sees coming from port of addr sends through.
func (t *flowTable) via(proto uint8, addr []byte, port uint16, ifIdx, subIfIdx uint32) {
	t.mut.Lock()
	defer t.mut.Unlock()

	k := key(proto, addr, port)
	if entry, ok := t.flows[k]; ok {
		entry.ifIdx, entry.subIfIdx = ifIdx, subIfIdx
		t.flows[k] = entry
	}
}

// source returns the address and the port the client of a flow sends from: of the TCP connection the relay sees coming from port of addr, of the UDP flow a client sends from port to dstPort of addr. It reports false when the table has no such flow, or does not know the address.
func (t *flowTable) source(proto uint8, addr []byte, port, dstPort uint16) (netip.AddrPort, bool) {
	t.mut.Lock()
	defer t.mut.Unlock()

	now := time.Now()
	var entry flow
	ok := false
	if proto == syscall.IPPROTO_TCP {
		entry, ok = t.live(key(proto, addr, port), now)
	} else {
		_, entry, ok = t.find(proto, addr, port, dstPort, now)
	}
	if !ok || !entry.from.IsValid() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(entry.from, entry.client), true
}

// lookup returns the port a client asked for when it opened the flow the relay sees coming from port of addr, and the port the client sends from.
func (t *flowTable) lookup(proto uint8, addr []byte, port uint16) (dstPort, client uint16, ok bool) {
	t.mut.Lock()
	defer t.mut.Unlock()

	entry, ok := t.live(key(proto, addr, port), time.Now())
	return entry.port, entry.client, ok
}

// receive records a datagram that came in on localPort from remotePort of addr, what the machine sends back the same way is an answer and is left alone. A flow a client opened first stays redirected, the datagram is a stray one then.
func (t *flowTable) receive(addr []byte, remotePort, localPort uint16, now time.Time) {
	t.mut.Lock()
	defer t.mut.Unlock()

	if _, _, ok := t.find(syscall.IPPROTO_UDP, addr, localPort, remotePort, now); ok {
		return
	}
	k := receivedKeyOf(addr, remotePort, localPort)
	if _, ok := t.received[k]; !ok && len(t.received) >= maxReceived {
		// Any of them makes room, an answer to the one that is forgotten is taken for the flow of a client, as it was before it was recorded.
		for other := range t.received {
			delete(t.received, other)
			break
		}
	}
	t.received[k] = now.Add(receivedTTL)
	t.sweep(now)
}

// answersReceived reports whether a datagram the machine sends from localPort to remotePort of addr answers one it received, and keeps the conversation alive.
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

// forget drops the flows of one family, those of the IPv6 traffic or those of the IPv4 traffic, the Redirector of the other family keeps its own.
func (t *flowTable) forget(ipv6 bool) {
	t.mut.Lock()
	defer t.mut.Unlock()

	is6 := func(addr [16]byte) bool { return !netip.AddrFrom16(addr).Is4In6() }
	for k := range t.flows {
		if is6(k.addr) == ipv6 {
			delete(t.flows, k)
		}
	}
	for k := range t.moved {
		if is6(k.addr) == ipv6 {
			delete(t.moved, k)
		}
	}
	for k := range t.received {
		if is6(k.addr) == ipv6 {
			delete(t.received, k)
		}
	}
}

func (t *flowTable) reset() {
	t.mut.Lock()
	defer t.mut.Unlock()

	clear(t.flows)
	clear(t.moved)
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
		t.drop(k)
		return flow{}, false
	}
	return entry, true
}

// drop forgets a flow, and the port it was given when it could not keep the one of its client. The caller holds the lock.
func (t *flowTable) drop(k flowKey) {
	entry, ok := t.flows[k]
	if !ok {
		return
	}
	delete(t.flows, k)
	if entry.client != k.port {
		delete(t.moved, movedKeyOf(k.addr[:], entry.client, entry.port))
	}
}

// sweep drops the entries that are over, from time to time. The caller holds the lock.
func (t *flowTable) sweep(now time.Time) {
	if now.Sub(t.swept) < sweepInterval {
		return
	}
	t.swept = now
	for k, entry := range t.flows {
		if !now.Before(entry.expires) {
			t.drop(k)
		}
	}
	for k, expires := range t.received {
		if !now.Before(expires) {
			delete(t.received, k)
		}
	}
}

// seen returns the flow after one more packet of it, fin is the end that sent the packet.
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
	return flowKey{proto: proto, addr: addrKey(addr), port: port}
}

func movedKeyOf(addr []byte, client, dstPort uint16) movedKey {
	return movedKey{addr: addrKey(addr), client: client, dstPort: dstPort}
}

func receivedKeyOf(addr []byte, remotePort, localPort uint16) receivedKey {
	return receivedKey{addr: addrKey(addr), remotePort: remotePort, localPort: localPort}
}

// addrKey is the address of a key: an IPv6 address as it is, and an IPv4 address, of 4 bytes or mapped into 16, mapped into 16, so that both forms name the same flow.
func addrKey(addr []byte) [16]byte {
	if len(addr) == 4 {
		return netip.AddrFrom4([4]byte(addr)).As16()
	}
	var k [16]byte
	copy(k[:], addr)
	return k
}
