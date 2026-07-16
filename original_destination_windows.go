package tproxy

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
)

const (
	// redirectTTL is how long the destination of a client is remembered after
	// the last packet it sent.
	redirectTTL = 10 * time.Minute
)

// originalDestination returns the address the client wanted to reach before the
// connection was redirected to the proxy. The redirection keeps the address of
// the destination as the address of the client, so only the port is looked up.
func originalDestination(conn *net.TCPConn) (net.Addr, error) {
	ra, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("failed to get client address")
	}
	ip := ra.IP.To4()
	if ip == nil {
		return nil, fmt.Errorf("the connection from %s is not IPv4", ra)
	}
	port, ok := redirected.lookup(syscall.IPPROTO_TCP, ip, uint16(ra.Port))
	if !ok {
		return nil, fmt.Errorf("the connection from %s was not redirected", ra)
	}
	return &net.TCPAddr{IP: ip, Port: int(port)}, nil
}

// redirected remembers the port every redirected client asked for, the packets
// of the machine only keep the address of the destination.
var redirected = &redirectTable{entries: map[redirectKey]redirectEntry{}}

type redirectKey struct {
	proto uint8
	addr  [4]byte
	port  uint16
}

type redirectEntry struct {
	port uint16
	seen time.Time
}

type redirectTable struct {
	mut     sync.Mutex
	entries map[redirectKey]redirectEntry
	swept   time.Time
}

func (t *redirectTable) add(proto uint8, addr []byte, port uint16, dstPort uint16) {
	now := time.Now()

	t.mut.Lock()
	defer t.mut.Unlock()

	t.entries[key(proto, addr, port)] = redirectEntry{port: dstPort, seen: now}

	// The end of a connection is not visible here, so the entries that were
	// not used for a while are dropped from time to time.
	if now.Sub(t.swept) < redirectTTL {
		return
	}
	t.swept = now
	for k, entry := range t.entries {
		if now.Sub(entry.seen) > redirectTTL {
			delete(t.entries, k)
		}
	}
}

func (t *redirectTable) lookup(proto uint8, addr []byte, port uint16) (uint16, bool) {
	t.mut.Lock()
	defer t.mut.Unlock()

	entry, ok := t.entries[key(proto, addr, port)]
	if !ok {
		return 0, false
	}
	return entry.port, true
}

func (t *redirectTable) reset() {
	t.mut.Lock()
	defer t.mut.Unlock()

	clear(t.entries)
	t.swept = time.Time{}
}

func key(proto uint8, addr []byte, port uint16) redirectKey {
	k := redirectKey{proto: proto, port: port}
	copy(k.addr[:], addr)
	return k
}
