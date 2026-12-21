package flowrelay

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/wzshiming/netflow"
)

// The relay between the process that calls Serve and its helper, which captures with administrator privileges, in a child of its own or in that very process:
// both ends listen on loopback, which the capture leaves alone, and every connection starts with the secret the helper made, which the process learns over the connection the helper was launched with, so no other local process can use either end.
//
// A connection starts with a header: the secret, an op, then strings of a byte of length each.
//   - opFlow, from the helper to the process: a captured flow, with its network, target and client; the process answers it with a status byte, statusOK to accept, or how the flow is refused, see writeRefusal.
//   - opDial and opListen, from the process to the helper: a socket out of the capture, with its network and address, and for opListen the destination of its first datagram, "" when the process does not say; the helper answers with a status byte, then the local and remote address of the socket, or the error.
//   - opUpdate, from the process to the helper, with no fields: the Config of Capture.Update follows as the flags of configArgs, see writeUpdate; the helper answers with a status byte, and the error after statusFailed, see writeResult.
//
// After an accepted answer a TCP connection carries the bytes of the flow or socket, and a reset of either end resets the other; a UDP one carries frames: a uint16 length, then a string of the address and the datagram.
// Over the Unix sockets of passing.go, where sockets pass, a TCP flow, an opDial and an opListen carry the socket itself after an accepted answer in place of its bytes or frames.

const (
	opFlow   byte = 'f'
	opDial   byte = 'd'
	opListen byte = 'l'
	opUpdate byte = 'u'

	statusOK     byte = 0
	statusFailed byte = 1
	// statusDrop refuses a TCP flow with no answer at all, see netflow.TCPFlow.Drop.
	statusDrop byte = 2
	// statusICMP refuses a flow with an ICMP error, its type, code and the rest of its header following: those of ICMPv6 for a client of IPv6, of ICMP otherwise.
	statusICMP byte = 3

	// secretLen is the length of the secret, in bytes.
	secretLen = 32
	// headerTimeout is how long a connection may take to say or answer its header.
	headerTimeout = 10 * time.Second
)

// newSecret returns a fresh random secret.
func newSecret() []byte {
	secret := make([]byte, secretLen)
	rand.Read(secret)
	return secret
}

// parseSecret decodes a secret in hex.
func parseSecret(s string) ([]byte, error) {
	secret, err := hex.DecodeString(s)
	if err != nil || len(secret) != secretLen {
		return nil, errors.New("tproxy: malformed relay secret")
	}
	return secret, nil
}

// writeHeader writes secret, op and fields to w in one write.
func writeHeader(w io.Writer, secret []byte, op byte, fields ...string) error {
	buf := make([]byte, 0, secretLen+1+64)
	buf = append(buf, secret...)
	buf = append(buf, op)
	for _, field := range fields {
		if len(field) > 255 {
			return fmt.Errorf("tproxy: %q is too long to relay", field)
		}
		buf = append(buf, byte(len(field)))
		buf = append(buf, field...)
	}
	_, err := w.Write(buf)
	return err
}

// readHeader reads a header of n fields from r, failing unless its secret is secret, which it compares in constant time.
func readHeader(r io.Reader, secret []byte, n int) (op byte, fields []string, err error) {
	if op, err = readOp(r, secret); err != nil {
		return 0, nil, err
	}
	if fields, err = readFields(r, n); err != nil {
		return 0, nil, err
	}
	return op, fields, nil
}

// readOp reads the secret and the op of a header from r, failing unless its secret is secret, which it compares in constant time.
func readOp(r io.Reader, secret []byte) (byte, error) {
	got := make([]byte, secretLen+1)
	if _, err := io.ReadFull(r, got); err != nil {
		return 0, err
	}
	if subtle.ConstantTimeCompare(got[:secretLen], secret) != 1 {
		return 0, errors.New("tproxy: relay connection without the secret")
	}
	return got[secretLen], nil
}

// readFields reads the n fields of a header from r.
func readFields(r io.Reader, n int) (fields []string, err error) {
	fields = make([]string, n)
	for i := range fields {
		if fields[i], err = readString(r); err != nil {
			return nil, err
		}
	}
	return fields, nil
}

// maxUpdate is the most the flags of the Config of an update may take, separators included.
const maxUpdate = 1 << 20

// writeUpdate writes the header of opUpdate and args, the flags of a Config, to w in one write: their length in a uint32, then the flags separated by NULs, which no flag holds.
func writeUpdate(w io.Writer, secret []byte, args []string) error {
	for _, arg := range args {
		if strings.IndexByte(arg, 0) >= 0 {
			return fmt.Errorf("tproxy: %q holds a NUL and cannot be relayed", arg)
		}
	}
	body := strings.Join(args, "\x00")
	if len(body) > maxUpdate {
		return fmt.Errorf("tproxy: a config of %d bytes is too long to relay", len(body))
	}
	buf := make([]byte, 0, secretLen+1+4+len(body))
	buf = append(buf, secret...)
	buf = append(buf, opUpdate)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(body)))
	buf = append(buf, body...)
	_, err := w.Write(buf)
	return err
}

// readUpdate reads the flags writeUpdate wrote after the header.
func readUpdate(r io.Reader) ([]string, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > maxUpdate {
		return nil, fmt.Errorf("tproxy: a config of %d bytes is too long to relay", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	return strings.Split(string(body), "\x00"), nil
}

// maxResult is the most of an error writeResult carries.
const maxResult = 1<<16 - 1

// writeResult writes the result of an update: statusOK, or statusFailed with the error, its length in a uint16.
func writeResult(w io.Writer, err error) error {
	if err == nil {
		_, werr := w.Write([]byte{statusOK})
		return werr
	}
	message := err.Error()
	if len(message) > maxResult {
		message = message[:maxResult]
	}
	buf := binary.BigEndian.AppendUint16([]byte{statusFailed}, uint16(len(message)))
	_, werr := w.Write(append(buf, message...))
	return werr
}

// readResult reads what writeResult wrote, and returns the error it carries.
func readResult(r io.Reader) error {
	var status [1]byte
	if _, err := io.ReadFull(r, status[:]); err != nil {
		return fmt.Errorf("tproxy: the helper with administrator privileges did not answer the update: %w", err)
	}
	if status[0] == statusOK {
		return nil
	}
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return fmt.Errorf("tproxy: the helper with administrator privileges did not say why the update failed: %w", err)
	}
	message := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(r, message); err != nil {
		return fmt.Errorf("tproxy: the helper with administrator privileges did not say why the update failed: %w", err)
	}
	return errors.New(string(message))
}

// readString reads a string of a byte of length from r.
func readString(r io.Reader) (string, error) {
	var size [1]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return "", err
	}
	buf := make([]byte, size[0])
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

// writeAnswer writes the status of a socket the helper opened: its addresses, or why it failed.
func writeAnswer(w io.Writer, local, remote net.Addr, err error) error {
	if err != nil {
		message := err.Error()
		if len(message) > 255 {
			message = message[:255]
		}
		_, werr := w.Write(append([]byte{statusFailed, byte(len(message))}, message...))
		return werr
	}
	buf := []byte{statusOK}
	for _, addr := range []net.Addr{local, remote} {
		s := ""
		if addr != nil {
			s = addr.String()
		}
		buf = append(buf, byte(len(s)))
		buf = append(buf, s...)
	}
	_, werr := w.Write(buf)
	return werr
}

// readAnswer reads what writeAnswer wrote.
func readAnswer(r io.Reader) (local, remote string, err error) {
	var status [1]byte
	if _, err := io.ReadFull(r, status[:]); err != nil {
		return "", "", err
	}
	if status[0] != statusOK {
		message, err := readString(r)
		if err != nil {
			return "", "", err
		}
		return "", "", errors.New(message)
	}
	if local, err = readString(r); err != nil {
		return "", "", err
	}
	if remote, err = readString(r); err != nil {
		return "", "", err
	}
	return local, remote, nil
}

// writeICMP writes the refusal of a flow of client with e, as statusICMP has it, or a plain statusFailed when the ICMP of client cannot tell e.
func writeICMP(w io.Writer, client netip.AddrPort, e netflow.ICMPError) error {
	icmp := e.ICMPv4
	if client.Addr().Unmap().Is6() {
		icmp = e.ICMPv6
	}
	typ, code, rest, ok := icmp()
	if !ok {
		_, err := w.Write([]byte{statusFailed})
		return err
	}
	_, err := w.Write(binary.BigEndian.AppendUint32([]byte{statusICMP, typ, code}, rest))
	return err
}

// readICMP reads the ICMP error that follows statusICMP for a flow of client.
func readICMP(r io.Reader, client netip.AddrPort) (netflow.ICMPError, bool) {
	var buf [6]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return netflow.ICMPError{}, false
	}
	parse := netflow.ParseICMPv4
	if client.Addr().Unmap().Is6() {
		parse = netflow.ParseICMPv6
	}
	return parse(buf[0], buf[1], binary.BigEndian.Uint32(buf[2:]))
}

// relayAddr is an address the relay carried, as its string says.
type relayAddr struct {
	network string
	address string
}

func (a relayAddr) Network() string { return a.network }
func (a relayAddr) String() string  { return a.address }

// toAddr returns s, an address of network, as a *net.UDPAddr or *net.TCPAddr when it is an IP and port, and as a relayAddr otherwise; nil when s is empty.
func toAddr(network, s string) net.Addr {
	if s == "" {
		return nil
	}
	if addrPort, err := netip.ParseAddrPort(s); err == nil {
		if isUDP(network) {
			return net.UDPAddrFromAddrPort(addrPort)
		}
		return net.TCPAddrFromAddrPort(addrPort)
	}
	return relayAddr{network: network, address: s}
}

func isUDP(network string) bool {
	return network == "udp" || network == "udp4" || network == "udp6"
}

// maxFrame is the most a frame holds: its address string and datagram.
const maxFrame = 1<<16 - 1

// frameConn carries datagrams over a stream as frames; it is both a net.Conn, whose Read and Write are with remote, and a net.PacketConn.
type frameConn struct {
	stream net.Conn
	local  net.Addr
	remote net.Addr

	readMu  sync.Mutex
	readBuf [2 + maxFrame]byte
	writeMu sync.Mutex
}

func newFrameConn(stream net.Conn, local, remote net.Addr) *frameConn {
	return &frameConn{stream: stream, local: local, remote: remote}
}

// ReadFrom returns the next datagram and its address, truncated to p.
func (c *frameConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if _, err := io.ReadFull(c.stream, c.readBuf[:2]); err != nil {
		return 0, nil, err
	}
	size := int(binary.BigEndian.Uint16(c.readBuf[:2]))
	frame := c.readBuf[2 : 2+size]
	if _, err := io.ReadFull(c.stream, frame); err != nil {
		return 0, nil, err
	}
	if size < 1 || 1+int(frame[0]) > size {
		return 0, nil, errors.New("tproxy: malformed relay frame")
	}
	address := string(frame[1 : 1+frame[0]])
	addr := toAddr("udp", address)
	if addr == nil {
		addr = c.remote
	}
	return copy(p, frame[1+frame[0]:]), addr, nil
}

// WriteTo sends p as a datagram with addr, or none when addr is nil.
func (c *frameConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	address := ""
	if addr != nil {
		address = addr.String()
	}
	if len(address) > 255 || 1+len(address)+len(p) > maxFrame {
		return 0, fmt.Errorf("tproxy: datagram of %d bytes to %s is too long to relay", len(p), address)
	}
	frame := make([]byte, 0, 3+len(address)+len(p))
	frame = binary.BigEndian.AppendUint16(frame, uint16(1+len(address)+len(p)))
	frame = append(frame, byte(len(address)))
	frame = append(frame, address...)
	frame = append(frame, p...)
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if _, err := c.stream.Write(frame); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *frameConn) Read(p []byte) (int, error) {
	n, _, err := c.ReadFrom(p)
	return n, err
}

func (c *frameConn) Write(p []byte) (int, error) { return c.WriteTo(p, c.remote) }

func (c *frameConn) Close() error                       { return c.stream.Close() }
func (c *frameConn) LocalAddr() net.Addr                { return c.local }
func (c *frameConn) RemoteAddr() net.Addr               { return c.remote }
func (c *frameConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *frameConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *frameConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

// streamConn is a relayed TCP connection that reports the addresses of the socket at the far end, and passes a reset on to it.
type streamConn struct {
	net.Conn
	local, remote net.Addr
}

func (c *streamConn) LocalAddr() net.Addr  { return c.local }
func (c *streamConn) RemoteAddr() net.Addr { return c.remote }

// CloseWrite ends what is sent, the far end passes it on as a half-close.
func (c *streamConn) CloseWrite() error {
	if closer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return closer.CloseWrite()
	}
	return c.Conn.Close()
}

// Reset closes the connection with a reset, the far end passes it on.
func (c *streamConn) Reset() error { return reset(c.Conn) }

// ReadFrom and WriteTo copy with those of the socket, if it has them: io.Copy between it and another socket then moves the bytes inside the kernel, with splice(2) on Linux.
func (c *streamConn) ReadFrom(r io.Reader) (int64, error) { return io.Copy(c.Conn, r) }

func (c *streamConn) WriteTo(w io.Writer) (int64, error) { return io.Copy(w, c.Conn) }

// RelayConn is the socket the reads, deadlines and copies are passed on to: the TCP handler of package netflow/handler/tcp copies it the way it copies a socket, see there.
func (c *streamConn) RelayConn() net.Conn { return c.Conn }

// reset closes conn with a reset where it can: a conn with a Reset method, as a netflow.TCPConn, resets its client, and a TCP socket sends an RST in place of its FIN.
func reset(conn net.Conn) error {
	switch c := conn.(type) {
	case interface{ Reset() error }:
		return c.Reset()
	case *net.TCPConn:
		c.SetLinger(0)
	}
	return conn.Close()
}

// pipe copies a and b both ways, passing a half-close and a reset on, until both are done or either fails, then closes both.
func pipe(a, b net.Conn) {
	var once sync.Once
	closeBoth := func(err error) {
		once.Do(func() {
			if netflow.IsReset(err) {
				reset(a)
				reset(b)
				return
			}
			a.Close()
			b.Close()
		})
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyHalf(b, a, closeBoth)
	}()
	copyHalf(a, b, closeBoth)
	<-done
	closeBoth(nil)
}

// copyHalf copies src to dst and half-closes dst at the end of src, or closes both on a failure.
func copyHalf(dst, src net.Conn, closeBoth func(error)) {
	if _, err := io.Copy(dst, src); err != nil {
		closeBoth(err)
		return
	}
	if closer, ok := dst.(interface{ CloseWrite() error }); ok && closer.CloseWrite() == nil {
		return
	}
	closeBoth(nil)
}

// relayPackets copies datagrams from src to dst, as to returns the address for each, until either fails.
func relayPackets(dst, src net.PacketConn, to func(net.Addr) net.Addr) {
	buf := make([]byte, maxFrame)
	for {
		n, addr, err := src.ReadFrom(buf)
		if err != nil {
			return
		}
		if _, err := dst.WriteTo(buf[:n], to(addr)); errors.Is(err, net.ErrClosed) {
			return
		}
	}
}

// pumpPackets relays datagrams both ways between a and b until either fails, then closes both.
func pumpPackets(a, b net.PacketConn, toB func(net.Addr) net.Addr) {
	var wg sync.WaitGroup
	wg.Go(func() {
		relayPackets(b, a, toB)
		a.Close()
		b.Close()
	})
	relayPackets(a, b, sameAddr)
	a.Close()
	b.Close()
	wg.Wait()
}

func sameAddr(addr net.Addr) net.Addr { return addr }
