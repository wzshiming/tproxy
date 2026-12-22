package flowrelay

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/wzshiming/netflow"
)

// Escape opens the sockets of the process that calls Serve out of its capture: through the helper, whose sockets are those of package bypass, which the capture leaves alone, while the capture is up, and directly otherwise, when nothing is captured.
// The handler of Serve reaches the targets of its flows with it, a netflow.Dialer and a netflow.PacketListener, and so does anything else of the process whose traffic the rules would capture.
// A socket is one of this process, which outlives the helper, and whose bytes and datagrams no other process copies: on Linux and macOS the very socket the helper opened, handed over to this process,
// and on Windows, where a socket stays out of the capture by its port alone, which takes no administrator privileges, one this process opens itself with Options.Dialer and Options.PacketListener.
// Only where the Unix socket of the helper cannot be reached does the socket stay with the helper, which relays it over loopback, and fails once that helper stops.
// Its zero value dials directly. It is safe for concurrent use.
type Escape struct {
	mu  sync.Mutex
	gen uint64
	h   helper
}

// set opens the sockets as h says; it returns what to clear with.
func (e *Escape) set(h helper) uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.gen++
	e.h = h
	return e.gen
}

// clear opens the sockets directly again unless a later set replaced the one of gen.
func (e *Escape) clear(gen uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.gen == gen {
		e.h = helper{}
	}
}

// helper is how Escape opens the sockets while a helper is up.
type helper struct {
	// addr is where the helper is reached, and unix its Unix socket, over which sockets pass, see passing.go, unless it is "".
	addr   string
	unix   string
	secret []byte
	// dialer and listen, unless nil, open the sockets in this process, out of the capture as those of the helper are, see opensSockets.
	dialer netflow.Dialer
	listen netflow.PacketListener
}

func (e *Escape) current() helper {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.h
}

// Relayed reports whether the sockets are opened out of the capture of a helper, as they are from the hello of the helper of a Serve or Start until its capture stops.
func (e *Escape) Relayed() bool {
	return e.current().addr != ""
}

// DialContext dials address on network, "tcp" or "udp" with or without a family, out of the capture.
// Through the helper, the conn is the *net.TCPConn or the *net.UDPConn of the socket the helper dialed where sockets pass, see Escape; otherwise that of TCP half-closes with CloseWrite and resets the connection with Reset, both passed on to the target, and that of UDP carries a datagram in each Write and Read.
func (e *Escape) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	h := e.current()
	if h.addr == "" {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	if h.dialer != nil {
		return h.dialer.DialContext(ctx, network, address)
	}
	stream, local, remote, err := e.open(ctx, h, opDial, network, address)
	if err != nil {
		return nil, err
	}
	if isUDP(network) {
		if uc, ok := stream.(*net.UnixConn); ok {
			// The socket comes next, see handOffPackets.
			conn, err := receivePackets(uc, toAddr(network, local), toAddr(network, remote))
			if err != nil {
				return nil, fmt.Errorf("%s %s: %w", network, address, err)
			}
			return conn, nil
		}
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

// ListenPacket opens a UDP socket on network and address out of the capture.
// Through the helper, a datagram may be sent to a name, an address of another type than *net.UDPAddr, which the resolver of Go resolves over sockets of the escape.
// Where sockets pass, see Escape, the conn holds the *net.UDPConn of the socket the helper opened, and otherwise a datagram is at most 65535 bytes with its address.
func (e *Escape) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return e.ListenPacketTo(ctx, network, address, "")
}

// ListenPacketTo is ListenPacket for datagrams to destination, an address or a name and its port, which the helper opens the socket for with the ListenPacketTo of its PacketListener when that is a PacketListenerTo, see Relayer; "" is ListenPacket.
func (e *Escape) ListenPacketTo(ctx context.Context, network, address, destination string) (net.PacketConn, error) {
	h := e.current()
	if h.addr == "" {
		var lc net.ListenConfig
		return lc.ListenPacket(ctx, network, address)
	}
	if h.listen != nil {
		conn, err := listenPacketTo(ctx, h.listen, network, address, destination)
		if err != nil {
			return nil, err
		}
		if c, ok := conn.(*net.UDPConn); ok {
			return e.named(c, network), nil
		}
		return conn, nil
	}
	stream, local, _, err := e.open(ctx, h, opListen, network, address, destination)
	if err != nil {
		return nil, err
	}
	uc, ok := stream.(*net.UnixConn)
	if !ok {
		return newFrameConn(stream, toAddr(network, local), nil), nil
	}
	// The socket comes next, see handOffPackets.
	conn, err := receivePackets(uc, toAddr(network, local), nil)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", network, address, err)
	}
	if c, ok := conn.(*net.UDPConn); ok {
		return e.named(c, network), nil
	}
	return conn.(net.PacketConn), nil
}

// listenPacketTo opens a UDP socket with listen for datagrams to destination, "" for none, when listen can tell them apart, see PacketListenerTo.
func listenPacketTo(ctx context.Context, listen netflow.PacketListener, network, address, destination string) (net.PacketConn, error) {
	if to, ok := listen.(PacketListenerTo); ok && destination != "" {
		return to.ListenPacketTo(ctx, network, address, destination)
	}
	return listen.ListenPacket(ctx, network, address)
}

// named returns c, a socket of network out of the capture, as one that sends to names too.
func (e *Escape) named(c *net.UDPConn, network string) net.PacketConn {
	return &namedPacketConn{UDPConn: c, network: network, resolver: &net.Resolver{PreferGo: true, Dial: e.DialContext}}
}

// namedPacketConn is a UDP socket that sends a datagram to a name as well, as the helper does with the one it relays, see socketService.resolveUDP.
type namedPacketConn struct {
	*net.UDPConn
	network  string
	resolver *net.Resolver
}

// WriteTo sends p to addr, whose name it resolves first unless it is a *net.UDPAddr.
func (c *namedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if a, ok := addr.(*net.UDPAddr); ok {
		return c.UDPConn.WriteTo(p, a)
	}
	a, err := lookupUDP(context.Background(), c.resolver, c.network, addr)
	if err != nil {
		return 0, &net.OpError{Op: "write", Net: c.network, Source: c.LocalAddr(), Addr: addr, Err: err}
	}
	return c.UDPConn.WriteTo(p, a)
}

// open asks h for a socket: over its Unix socket, when it listens on one and can be reached there, and over loopback otherwise.
func (e *Escape) open(ctx context.Context, h helper, op byte, network, address string, more ...string) (net.Conn, string, string, error) {
	var (
		d      net.Dialer
		stream net.Conn
		err    error
	)
	if h.unix != "" {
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
	err = writeHeader(stream, h.secret, op, append([]string{network, address}, more...)...)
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
