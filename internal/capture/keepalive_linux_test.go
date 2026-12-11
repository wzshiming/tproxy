package capture

import (
	"context"
	"io"
	"log"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
)

// keepAlive is what the socket of a TCP connection holds of its keepalive probes.
type keepAlive struct {
	on             bool
	idle, interval time.Duration
}

func keepAliveOf(t *testing.T, conn *net.TCPConn) keepAlive {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got keepAlive
	var errs []error
	raw.Control(func(fd uintptr) {
		on, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
		errs = append(errs, err)
		idle, err := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE)
		errs = append(errs, err)
		interval, err := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL)
		errs = append(errs, err)
		got = keepAlive{on != 0, time.Duration(idle) * time.Second, time.Duration(interval) * time.Second}
	})
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	return got
}

// TestTCPKeepAlive checks that a captured connection probes its client as KeepAliveIdle and KeepAliveInterval say, 60s and 15s when they are 0, as tun does.
func TestTCPKeepAlive(t *testing.T) {
	for _, tc := range []struct {
		name           string
		idle, interval time.Duration
		want           keepAlive
	}{
		{"defaults", 0, 0, keepAlive{true, 60 * time.Second, 15 * time.Second}},
		{"set", 42 * time.Second, 7 * time.Second, keepAlive{true, 42 * time.Second, 7 * time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			got := make(chan keepAlive, 1)
			capture := &TCP{
				Handler: netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
					conn, err := f.Accept()
					if err != nil {
						return
					}
					defer conn.Close()
					got <- keepAliveOf(t, tcpConnOf(conn))
				}),
				OriginalDestination: func(*net.TCPConn) (net.Addr, error) { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 80}, nil },
				KeepAliveIdle:       tc.idle,
				KeepAliveInterval:   tc.interval,
				Logger:              log.New(io.Discard, "", 0),
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				capture.Serve(ctx, ln)
			}()
			defer func() {
				cancel()
				<-done
			}()
			conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			select {
			case g := <-got:
				if g != tc.want {
					t.Fatalf("the keepalive of the captured connection is %+v, want %+v", g, tc.want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the handler was not served the flow")
			}
		})
	}
}
