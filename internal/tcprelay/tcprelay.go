// Package tcprelay is the relay of package handler/tcp: it relays a TCP flow to its target, dialled through a flow.Dialer, passing half-closes on between the two connections.
package tcprelay

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/tproxy/flow"
	"github.com/wzshiming/tproxy/internal/idle"
)

var _ flow.Handler = (*Handler)(nil)

// Handler serves a TCP flow by dialing its target through Dialer and passing the two connections' bytes into each other; it rejects other flows.
type Handler struct {
	Dialer flow.Dialer
	// HalfCloseIdle ends a flow after this long without a byte in the direction a half-close left open; 0 means 60s.
	HalfCloseIdle time.Duration
}

// ServeFlow dials f's target before accepting, so a failed dial resets the client, then passes half-closes on and ends with ctx or HalfCloseIdle, closing both conns.
func (h *Handler) ServeFlow(ctx context.Context, f flow.Flow) {
	if f.Network() != "tcp" {
		f.Reject()
		return
	}
	remote, err := h.Dialer.DialContext(flow.WithClientAddr(ctx, net.TCPAddrFromAddrPort(f.Client())), "tcp", f.Target().String())
	if err != nil {
		f.Reject()
		return
	}
	conn, err := f.Accept()
	if err != nil {
		remote.Close()
		return
	}
	tunnel(ctx, conn, remote, h.halfCloseIdle())
}

func (h *Handler) halfCloseIdle() time.Duration {
	return cmp.Or(h.HalfCloseIdle, 60*time.Second)
}

var bufferPool = sync.Pool{New: func() any { return new([32 * 1024]byte) }}

// tunnel pipes a and b into each other, passing an ended direction on with CloseWrite, and closes both once done, when ctx ends, or once the direction left open forwards nothing for idleFor.
//
// While both directions are open nothing has to watch their bytes, and a direction that reads from a socket copies with io.Copy, which moves the bytes inside the kernel where it can: with splice(2) between TCP connections on Linux. Once the other direction ended its bytes have to be watched for the idle, a read deadline interrupts its copy then and it goes on counting.
func tunnel(ctx context.Context, a, b net.Conn, idleFor time.Duration) {
	closeBoth := func() {
		a.Close()
		b.Close()
	}
	defer closeBoth()
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	var (
		idleMu    sync.Mutex
		touchIdle func()
	)
	touch := func() {
		idleMu.Lock()
		defer idleMu.Unlock()
		if touchIdle != nil {
			touchIdle()
		}
	}
	done := make(chan *direction, 2)
	ab, ba := newDirection(b, a), newDirection(a, b)
	go ab.copy(touch, done)
	go ba.copy(touch, done)
	first := <-done
	if !first.halfClosed {
		closeBoth()
	} else {
		idleMu.Lock()
		var stopIdle func() bool
		touchIdle, stopIdle = idle.After(idleFor, closeBoth)
		idleMu.Unlock()
		defer stopIdle()
		if first == ab {
			ba.watch()
		} else {
			ab.watch()
		}
	}
	<-done
}

// direction copies what src reads to dst.
type direction struct {
	dst, src net.Conn
	// fast copies without counting until watch: src is a socket whose read a deadline interrupts and leaves as it was.
	fast bool
	// watched is set by watch before it interrupts the copy.
	watched atomic.Bool
	// halfClosed is set once the copy ended and passed the end on to dst.
	halfClosed bool
}

func newDirection(dst, src net.Conn) *direction {
	return &direction{dst: dst, src: src, fast: interruptible(src)}
}

// copy copies until src ends or a conn fails, passes the end of src on to dst, and sends d to done.
func (d *direction) copy(touch func(), done chan<- *direction) {
	var err error
	if d.fast {
		_, err = io.Copy(d.dst, d.src)
		if d.watched.Load() && errors.Is(err, os.ErrDeadlineExceeded) {
			err = d.src.SetReadDeadline(time.Time{})
			if err == nil {
				err = d.count(touch)
			}
		}
	} else {
		err = d.count(touch)
	}
	if closer, ok := d.dst.(interface{ CloseWrite() error }); ok && err == nil {
		d.halfClosed = closer.CloseWrite() == nil
	}
	done <- d
}

// count copies through the pooled buffer, calling touch after each write that forwarded bytes.
func (d *direction) count(touch func()) error {
	buf := bufferPool.Get().(*[32 * 1024]byte)
	defer bufferPool.Put(buf)
	// Only src's Read is shown to the copy: a WriteTo, which *net.TCPConn has, would be used in place of buf, and copy past the writes that touch.
	_, err := io.CopyBuffer(touchWriter{d.dst, touch}, struct{ io.Reader }{d.src}, buf[:])
	return err
}

// watch has a copy that does not count go on counting: the deadline interrupts its read, between two writes.
func (d *direction) watch() {
	if !d.fast {
		return
	}
	d.watched.Store(true)
	_ = d.src.SetReadDeadline(aLongTimeAgo)
}

// aLongTimeAgo is a deadline that has passed.
var aLongTimeAgo = time.Unix(1, 0)

// maxWrappers bounds how many wrappers interruptible looks through.
const maxWrappers = 16

// interruptible reports whether c is a socket of the standard library, or a wrapper that passes its reads, deadlines and copies on to one: a read deadline interrupts the read of such a socket and leaves it as it was, the next read goes on where the last one stopped. A conn of another kind may be left broken, crypto/tls leaves its conn so, or have no deadlines at all.
func interruptible(c net.Conn) bool {
	for range maxWrappers {
		switch conn := c.(type) {
		case *net.TCPConn, *net.UnixConn:
			return true
		case interface{ RelayConn() net.Conn }:
			c = conn.RelayConn()
		default:
			return false
		}
	}
	return false
}

// touchWriter calls touch after each Write that forwarded bytes.
type touchWriter struct {
	io.Writer
	touch func()
}

func (w touchWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if n > 0 {
		w.touch()
	}
	return n, err
}
