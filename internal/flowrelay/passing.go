package flowrelay

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
)

// Where sockets can pass, see canPassSockets, the helper listens on a Unix socket as well, in a directory of its own, and the TCP flows and the sockets of Escape go over Unix sockets: a TCP flow and a socket of Escape are passed as the socket itself, so that neither the process nor the helper copies their bytes or datagrams.
//
// The process opens the Unix socket of the helper, the path of which the hello of the helper says after its secret:
//   - for each socket of Escape, with opDial or opListen as over loopback;
//   - once, with opFlows and no fields, for the flows: over this channel the helper passes it one end of a fresh socket pair for each TCP flow, with passedFlow, which then starts as a connection of opFlow over loopback does.
//
// After an accepted answer of a TCP flow, of an opDial or of an opListen comes, in place of the bytes or the frames, a single byte with the socket, which the process acknowledges with passAck, see handOff and handOffPackets.
//
// The end that passes a socket keeps it open until the other end has it, the process answering the flow over the socket pair or acknowledging the socket:
// a socket that only a message in flight refers to may be taken for garbage by the BSD kernel of macOS, which collects the sockets in flight, and flushes what it received.
// The helper makes no file but in its own directory, which only it may change: the process connects to it, never the other way round.
const (
	// opFlows opens the channel the helper passes the TCP flows over, from the process to the helper.
	opFlows byte = 'c'

	// passedFlow comes with the end of the process of a socket pair for a TCP flow, over the channel of opFlows.
	passedFlow byte = 'n'
	// passedSocket comes with the very socket of the flow or of the dial.
	passedSocket byte = 'p'
	// passedRelay comes with one end of a loopback TCP connection whose other end the helper relays the flow or the socket over, for one that is no socket of its own: a flow whose first bytes the capture sniffed, or a socket of a dialer or a listener of a test.
	// A half-close and a reset of TCP pass on over it as they do over loopback, the datagrams of UDP in frames.
	passedRelay byte = 'r'
	// passAck acknowledges a socket passed with passedSocket or passedRelay.
	passAck byte = 'a'

	// unixSockets is the name of the Unix socket of the helper in its directory.
	unixSockets = "s"

	// channelWait is how long the helper waits for the channel of opFlows before it opens the capture, so that its first flows pass as well: the process opens it once it read the hello.
	channelWait = time.Second
)

// errMalformedPass is the error of a pass of something else than the socket asked for.
var errMalformedPass = errors.New("tproxy: the helper passed something else than the socket asked for")

// opensSockets reports whether this process opens the sockets of Escape itself, see Options.Dialer: on Windows a socket stays out of the capture by its port alone, which any process may bind, and could not pass from the helper. A test turns it off to relay them.
var opensSockets = runtime.GOOS == "windows"

// passSockets is canPassSockets, which a test turns off to relay over loopback where sockets could pass.
var passSockets = canPassSockets

// listenUnixSockets listens on the Unix socket of the helper in a fresh directory of its own in /tmp, whose sticky bit keeps the other users from replacing it, and returns the listener and the directory, which the helper removes once it is done.
// Any user may connect to the socket, as any may to the loopback of the helper, and the secret keeps out those it was not told to.
func listenUnixSockets() (*net.UnixListener, string, error) {
	dir, err := os.MkdirTemp("/tmp", "tproxy-relay-")
	if err != nil {
		return nil, "", err
	}
	path := filepath.Join(dir, unixSockets)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err == nil {
		// The process may run as another user than the helper, which runs with administrator privileges.
		if err = os.Chmod(path, 0o666); err == nil {
			err = os.Chmod(dir, 0o711)
		}
		if err != nil {
			ln.Close()
		}
	}
	if err != nil {
		os.RemoveAll(dir)
		return nil, "", err
	}
	return ln, dir, nil
}

// flowChannel is the channel the process opened with opFlows, over which the helper passes it the TCP flows.
type flowChannel struct {
	mu   sync.Mutex
	conn *net.UnixConn
	once sync.Once
	// opened is closed once the process opened a channel.
	opened chan struct{}
}

func newFlowChannel() *flowChannel { return &flowChannel{opened: make(chan struct{})} }

// wait waits until the process opened a channel, ctx ends, or channelWait passed.
func (c *flowChannel) wait(ctx context.Context) {
	timer := time.NewTimer(channelWait)
	defer timer.Stop()
	select {
	case <-c.opened:
	case <-ctx.Done():
	case <-timer.C:
	}
}

// serve makes conn the channel until the process closes it or ctx ends.
func (c *flowChannel) serve(ctx context.Context, conn *net.UnixConn) {
	c.mu.Lock()
	if c.conn != nil {
		c.conn.Close()
	}
	c.conn = conn
	c.mu.Unlock()
	c.once.Do(func() { close(c.opened) })
	conn.SetDeadline(time.Time{})
	// The process says nothing more: a read returns once it closed the channel.
	io.Copy(io.Discard, conn)
	c.mu.Lock()
	if c.conn == conn {
		c.conn = nil
	}
	c.mu.Unlock()
	conn.Close()
}

// open returns the end of the helper of a fresh socket pair whose other end it passed to the process over the channel, and that other end, which the helper closes once the process answered over the pair; nil when there is no channel or the pass failed.
func (c *flowChannel) open() (*net.UnixConn, *os.File) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil, nil
	}
	near, far, err := socketPair()
	if err != nil {
		return nil, nil
	}
	if err := sendSocket(c.conn, passedFlow, far); err != nil {
		c.conn.Close()
		c.conn = nil
		near.Close()
		far.Close()
		return nil, nil
	}
	return near, far
}

// receiveFlows opens the channel of opFlows to the helper at path, and serves each flow passed over it with serve, until the channel ends or ctx ends.
func receiveFlows(ctx context.Context, path string, secret []byte, serve func(*net.UnixConn)) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		// The flows come over loopback.
		return
	}
	uc := conn.(*net.UnixConn)
	defer uc.Close()
	stop := context.AfterFunc(ctx, func() { uc.Close() })
	defer stop()
	if err := writeHeader(uc, secret, opFlows); err != nil {
		return
	}
	var flows sync.WaitGroup
	defer flows.Wait()
	for {
		kind, conn, err := receiveSocket(uc)
		if err != nil {
			return
		}
		flow, ok := conn.(*net.UnixConn)
		if kind != passedFlow || !ok {
			conn.Close()
			continue
		}
		flows.Go(func() { serve(flow) })
	}
}

// handOff passes conn over uc, which it closes, to the process, which serves it from then on: the socket of a *net.TCPConn, which conn holds no more, and otherwise one end of a loopback connection, whose other end it relays conn over until both ends are done or ctx ends.
// A conn it could not pass is reset.
func handOff(ctx context.Context, uc *net.UnixConn, conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		err := pass(uc, passedSocket, tc)
		uc.Close()
		if err != nil {
			reset(conn)
			return
		}
		conn.Close()
		return
	}
	near, far, err := loopbackPair()
	if err != nil {
		uc.Close()
		reset(conn)
		return
	}
	err = pass(uc, passedRelay, far)
	uc.Close()
	far.Close()
	if err != nil {
		reset(near)
		reset(conn)
		return
	}
	stop := context.AfterFunc(ctx, func() {
		near.Close()
		conn.Close()
	})
	defer stop()
	pipe(conn, near)
}

// pass sends the socket of conn over uc with kind, and waits for the other end to acknowledge it, so that the socket is not only in flight once the caller closes it.
func pass(uc *net.UnixConn, kind byte, conn syscall.Conn) error {
	if err := sendSocket(uc, kind, conn); err != nil {
		return err
	}
	uc.SetReadDeadline(time.Now().Add(headerTimeout))
	var ack [1]byte
	if _, err := io.ReadFull(uc, ack[:]); err != nil {
		return err
	}
	if ack[0] != passAck {
		return errMalformedPass
	}
	return nil
}

// handOffPackets passes the UDP socket of Escape over uc, which it closes, to the process, which uses it from then on: the socket of conn, a *net.UDPConn, which conn holds no more, and otherwise one end of a loopback connection, whose other end it relays the datagrams of pc over in frames, sending them to the address toPC returns, until either ends or ctx ends.
// pc is conn as a net.PacketConn, the socket of a dial sending to its peer whatever the address.
func handOffPackets(ctx context.Context, uc *net.UnixConn, conn io.Closer, pc net.PacketConn, toPC func(net.Addr) net.Addr) {
	if c, ok := conn.(*net.UDPConn); ok {
		pass(uc, passedSocket, c)
		uc.Close()
		c.Close()
		return
	}
	near, far, err := loopbackPair()
	if err != nil {
		uc.Close()
		conn.Close()
		return
	}
	err = pass(uc, passedRelay, far)
	uc.Close()
	far.Close()
	if err != nil {
		near.Close()
		conn.Close()
		return
	}
	stop := context.AfterFunc(ctx, func() {
		near.Close()
		conn.Close()
	})
	defer stop()
	pumpPackets(newFrameConn(near, nil, nil), pc, toPC)
}

// receivePassed receives the socket handOff or handOffPackets passed over uc, acknowledges it, and closes uc: it returns the byte it came with, and its conn.
func receivePassed(uc *net.UnixConn) (byte, net.Conn, error) {
	defer uc.Close()
	kind, conn, err := receiveSocket(uc)
	if err != nil {
		return 0, nil, err
	}
	if kind != passedSocket && kind != passedRelay {
		conn.Close()
		return 0, nil, errMalformedPass
	}
	if _, err := uc.Write([]byte{passAck}); err != nil {
		conn.Close()
		return 0, nil, err
	}
	return kind, conn, nil
}

// receiveTCP is receivePassed of a TCP connection, which a relay is as well.
func receiveTCP(uc *net.UnixConn) (byte, *net.TCPConn, error) {
	kind, conn, err := receivePassed(uc)
	if err != nil {
		return 0, nil, err
	}
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		conn.Close()
		return 0, nil, errMalformedPass
	}
	return kind, tc, nil
}

// receivePackets is receivePassed of a UDP socket: the *net.UDPConn of the socket itself, or else a frameConn over the relay, with local and remote as its addresses.
func receivePackets(uc *net.UnixConn, local, remote net.Addr) (net.Conn, error) {
	kind, conn, err := receivePassed(uc)
	if err != nil {
		return nil, err
	}
	switch c := conn.(type) {
	case *net.UDPConn:
		if kind == passedSocket {
			return c, nil
		}
	case *net.TCPConn:
		if kind == passedRelay {
			return newFrameConn(c, local, remote), nil
		}
	}
	conn.Close()
	return nil, errMalformedPass
}

// loopbackPair returns both ends of a fresh TCP connection over loopback.
func loopbackPair() (near, far *net.TCPConn, err error) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, nil, err
	}
	defer ln.Close()
	ln.SetDeadline(time.Now().Add(headerTimeout))
	far, err = net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		return nil, nil, err
	}
	for {
		near, err := ln.AcceptTCP()
		if err != nil {
			far.Close()
			return nil, nil, err
		}
		// Another local process may connect to the port first.
		if near.RemoteAddr().String() == far.LocalAddr().String() {
			return near, far, nil
		}
		near.Close()
	}
}
