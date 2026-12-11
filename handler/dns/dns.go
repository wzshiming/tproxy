// Package dns is a mirror DNS server: it answers the DNS queries of the conns it serves, over UDP and over TCP, with what the upstream DNS server answers, which it asks over TCP so that DNS keeps working through a proxy that only carries TCP, and over UDP a server that takes no TCP conn, and keeps to answer later queries itself, also while the upstream is down. Its Handler serves the conns of a net.Listener, which a flow.Listener mounted on a flow.Mux for both networks at the DNS port gives it, e.g. l := flow.NewListener(); m.Handle("udp", ":53", l); m.Handle("tcp", ":53", l); go h.Serve(l); the package registers nothing itself.
package dns

import (
	"net"
	"sync"
	"time"

	"github.com/wzshiming/tproxy/flow"
	"github.com/wzshiming/tproxy/internal/dnsmirror"
)

// Handler serves a UDP session or a TCP conn as a DNS server that mirrors its upstream: every DNS query a client sends gets the answer of the upstream, which is the servers of Upstreams or else the server the client addressed, asked over TCP conns dialled through Dialer that all flows share, or over UDP where a server takes no TCP conn. The replies are kept in a cache all flows share, and a query a kept reply answers is answered from it at once: within the lifetime the TTLs of the reply give it without asking upstream, and for Stale after with TTLs of 0, the upstream then being asked for a new reply once the client has its answer, so that a mirror whose upstream is down goes on answering what it has. A query no kept reply answers goes upstream, once for the clients asking the same at once, is sent once more on a new conn if a failed one left it unanswered, and is answered with SERVFAIL if the upstream does not answer. A reply too long for the client's UDP payload size, 512 bytes unless its OPT record tells more, is sent truncated, for the client to ask again over TCP. Any other request is refused without asking upstream: a zone transfer, which takes more than one reply, with REFUSED, another opcode with NOTIMP, and a query of not exactly one question, or that does not parse, with FORMERR.
//
// The fields are read once, as Serve is first called: set them before. A Handler must not be copied once it serves.
type Handler struct {
	Dialer flow.Dialer
	// Upstreams, when set, are the host:port of the DNS servers mirrored, as one, for every query, whichever server the client addressed; replies still come back from that server. Empty mirrors each addressed server. A query goes to the first of them, and on to the next when one fails: when it cannot be dialled, does not answer within its share of Idle, which the servers not yet asked split evenly, or answers SERVFAIL; the reply of the last one asked stands. A server that failed to answer is asked after the others for the FailedFor that follows. Set them before the Handler serves flows.
	Upstreams []string
	// FailedFor is how long a server of Upstreams that failed to answer is asked after the others; 0 means 30s, a negative value not at all.
	FailedFor time.Duration
	// MaxInFlight is how many queries of one flow may wait for their answers at once: a UDP session drops the queries beyond it, a TCP conn reads no more until one is answered. 0 means 64.
	MaxInFlight int
	// Idle ends a flow after this long without a message either way and none awaiting its answer; a query the upstream leaves unanswered, or a TCP dial not back, for this long is given up. 0 means 10s.
	Idle time.Duration
	// CacheSize is the most replies the cache keeps to answer later DNS queries with; 0 means 4096, a negative value disables the cache.
	CacheSize int

	// Stale is how long past its lifetime a kept reply still answers, while the upstream is asked for a new one or does not give one; 0 means 24h, a negative value not at all.
	Stale time.Duration

	// once makes mirror, the server of the fields, which every Serve shares.
	once   sync.Once
	mirror *dnsmirror.Handler
}

// Serve accepts the conns of l, each on its own goroutine, until l fails, and returns that error. A conn that is a net.PacketConn is served as a UDP session: each DNS query is answered from the server it was sent to, which ReadFrom returns as a *net.UDPAddr, with a WriteTo from that address. Any other conn is served as a TCP one, which the client dialled to the server at its LocalAddr. A conn is served until it idles or fails, a TCP one also once its client closed it and has every answer; it is then closed, and with the last conn served every upstream conn. The dials for a conn carry its RemoteAddr as flow.ClientAddr.
func (h *Handler) Serve(l net.Listener) error {
	h.once.Do(func() {
		h.mirror = &dnsmirror.Handler{
			Dialer:      h.Dialer,
			Upstreams:   h.Upstreams,
			FailedFor:   h.FailedFor,
			MaxInFlight: h.MaxInFlight,
			Idle:        h.Idle,
			CacheSize:   h.CacheSize,
			Stale:       h.Stale,
		}
	})
	return h.mirror.Serve(l)
}
