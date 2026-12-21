package flowrelay

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"
)

// Escape opens the sockets of the process that calls Serve out of its capture: through the helper, whose sockets are those of package bypass, which the capture leaves alone, while the capture is up, and directly otherwise, when nothing is captured.
// The handler of Serve reaches the targets of its flows with it, a netflow.Dialer and a netflow.PacketListener, and so does anything else of the process whose traffic the rules would capture.
// Where sockets pass from one process to another, Linux and macOS, a TCP connection is the very socket the helper dialed, handed over to this process, which outlives the helper; another socket stays with the helper it was opened through, and fails once that helper stops.
// Its zero value dials directly. It is safe for concurrent use.
type Escape struct {
	mu     sync.Mutex
	gen    uint64
	addr   string
	unix   string
	secret []byte
}

// set routes the sockets through the helper at addr, and the TCP connections over its Unix socket at unix, see passing.go, unless it is ""; it returns what to clear with.
func (e *Escape) set(addr, unix string, secret []byte) uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.gen++
	e.addr, e.unix, e.secret = addr, unix, secret
	return e.gen
}

// clear opens the sockets directly again unless a later set replaced the one of gen.
func (e *Escape) clear(gen uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.gen == gen {
		e.addr, e.unix, e.secret = "", "", nil
	}
}

// helper is where Escape reaches the helper.
type helper struct {
	addr   string
	unix   string
	secret []byte
}

func (e *Escape) current() helper {
	e.mu.Lock()
	defer e.mu.Unlock()
	return helper{addr: e.addr, unix: e.unix, secret: e.secret}
}

// Relayed reports whether the sockets go through a helper, as they do from the hello of the helper of a Serve or Start until its capture stops.
func (e *Escape) Relayed() bool {
	return e.current().addr != ""
}

// DialContext dials address on network, "tcp" or "udp" with or without a family, out of the capture.
// The conn of a TCP connection through the helper is the *net.TCPConn of the socket the helper dialed where sockets pass, see Escape, and otherwise half-closes with CloseWrite and resets the connection with Reset, both passed on to the target; that of UDP carries a datagram in each Write and Read.
func (e *Escape) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	h := e.current()
	if h.addr == "" {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	stream, local, remote, err := e.open(ctx, h, opDial, network, address)
	if err != nil {
		return nil, err
	}
	if isUDP(network) {
		return newFrameConn(stream, toAddr(network, local), toAddr(network, remote)), nil
	}
	if uc, ok := stream.(*net.UnixConn); ok {
		// The socket comes next, see handOff.
		kind, tc, err := receiveTCP(uc)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", network, address, err)
		}
		if kind == passedSocket {
			return tc, nil
		}
		stream = tc
	}
	return &streamConn{Conn: stream, local: toAddr(network, local), remote: toAddr(network, remote)}, nil
}

// ListenPacket opens a UDP socket on network and address out of the capture. Through the helper, a datagram may be sent to a name, which the helper resolves, and one is at most 65535 bytes with its address.
func (e *Escape) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	h := e.current()
	if h.addr == "" {
		var lc net.ListenConfig
		return lc.ListenPacket(ctx, network, address)
	}
	stream, local, _, err := e.open(ctx, h, opListen, network, address)
	if err != nil {
		return nil, err
	}
	return newFrameConn(stream, toAddr(network, local), nil), nil
}

// open asks h for a socket: over its Unix socket for a TCP one, when it listens on one and can be reached there, and over loopback otherwise.
func (e *Escape) open(ctx context.Context, h helper, op byte, network, address string) (net.Conn, string, string, error) {
	var (
		d      net.Dialer
		stream net.Conn
		err    error
	)
	if op == opDial && !isUDP(network) && h.unix != "" {
		stream, err = d.DialContext(ctx, "unix", h.unix)
	}
	if stream == nil {
		stream, err = d.DialContext(ctx, "tcp", h.addr)
	}
	if err != nil {
		return nil, "", "", fmt.Errorf("tproxy: reach the helper with administrator privileges: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { stream.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	// The helper answers once its socket is open, a dial of its own may take that long.
	stream.SetDeadline(time.Now().Add(headerTimeout + 30*time.Second))
	local, remote := "", ""
	err = writeHeader(stream, h.secret, op, network, address)
	if err == nil {
		local, remote, err = readAnswer(stream)
	}
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		stream.Close()
		if ctx.Err() != nil {
			return nil, "", "", ctx.Err()
		}
		return nil, "", "", fmt.Errorf("%s %s: %w", network, address, err)
	}
	stream.SetDeadline(time.Time{})
	return stream, local, remote, nil
}
