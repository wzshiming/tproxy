package flowrelay

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"
)

// Escape opens the sockets of the process that calls Serve out of its capture: through the helper, whose sockets are those of package bypass, which the capture leaves alone, while the capture is up, and directly otherwise, when nothing is captured.
// The handler of Serve reaches the targets of its flows with it, a netflow.Dialer and a netflow.PacketListener, and so does anything else of the process whose traffic the rules would capture. A socket stays with the helper it was opened through, and fails once that helper stops.
// Its zero value dials directly. It is safe for concurrent use.
type Escape struct {
	mu     sync.Mutex
	gen    uint64
	addr   string
	secret []byte
}

// set routes the sockets through the helper at addr, and returns what to clear with.
func (e *Escape) set(addr string, secret []byte) uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.gen++
	e.addr, e.secret = addr, secret
	return e.gen
}

// clear opens the sockets directly again unless a later set replaced the one of gen.
func (e *Escape) clear(gen uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.gen == gen {
		e.addr, e.secret = "", nil
	}
}

func (e *Escape) current() (string, []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.addr, e.secret
}

// Relayed reports whether the sockets go through a helper, as they do from the hello of the helper of a Serve or Start until its capture stops.
func (e *Escape) Relayed() bool {
	addr, _ := e.current()
	return addr != ""
}

// DialContext dials address on network, "tcp" or "udp" with or without a family, out of the capture.
// The conn of a TCP connection through the helper half-closes with CloseWrite and resets the connection with Reset, both passed on to the target; that of UDP carries a datagram in each Write and Read.
func (e *Escape) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	addr, secret := e.current()
	if addr == "" {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	stream, local, remote, err := e.open(ctx, addr, secret, opDial, network, address)
	if err != nil {
		return nil, err
	}
	if isUDP(network) {
		return newFrameConn(stream, toAddr(network, local), toAddr(network, remote)), nil
	}
	return &streamConn{Conn: stream, local: toAddr(network, local), remote: toAddr(network, remote)}, nil
}

// ListenPacket opens a UDP socket on network and address out of the capture. Through the helper, a datagram may be sent to a name, which the helper resolves, and one is at most 65535 bytes with its address.
func (e *Escape) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	addr, secret := e.current()
	if addr == "" {
		var lc net.ListenConfig
		return lc.ListenPacket(ctx, network, address)
	}
	stream, local, _, err := e.open(ctx, addr, secret, opListen, network, address)
	if err != nil {
		return nil, err
	}
	return newFrameConn(stream, toAddr(network, local), nil), nil
}

// open asks the helper at addr for a socket.
func (e *Escape) open(ctx context.Context, addr string, secret []byte, op byte, network, address string) (net.Conn, string, string, error) {
	var d net.Dialer
	stream, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, "", "", fmt.Errorf("tproxy: reach the helper with administrator privileges: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { stream.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	// The helper answers once its socket is open, a dial of its own may take that long.
	stream.SetDeadline(time.Now().Add(headerTimeout + 30*time.Second))
	local, remote := "", ""
	err = writeHeader(stream, secret, op, network, address)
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
