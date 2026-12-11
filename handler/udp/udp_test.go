package udp

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/wzshiming/tproxy/internal/flowtest"
)

// echo serves a UDP socket on the loopback address that sends every datagram back, and returns its address.
func echo(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 0xffff)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

// listenConfig listens with net.ListenConfig.
type listenConfig struct{}

func (listenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, network, address)
}

// TestHandler checks that the datagrams of a session reach their target and the replies come back from it, through a dialled conn and full cone.
func TestHandler(t *testing.T) {
	for name, h := range map[string]*Handler{
		"dialled":   {Dialer: &net.Dialer{}, Idle: time.Second},
		"full cone": {ListenConfig: listenConfig{}, Idle: time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			target := echo(t)
			session := flowtest.NewSession(netip.MustParseAddrPort("10.0.0.2:40000"), target)
			f := flowtest.NewFlow("udp", session.RemoteAddr().(*net.UDPAddr).AddrPort(), target, session)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				h.ServeFlow(ctx, f)
			}()
			defer func() {
				cancel()
				<-done
			}()

			session.Send([]byte("hello"), target)
			b, from, ok := session.NextReply(5 * time.Second)
			if !ok || string(b) != "hello" || from != target {
				t.Fatalf("the reply is %q from %v, %v, want hello from %v", b, from, ok, target)
			}
		})
	}
}
