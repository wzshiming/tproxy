package capture

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
)

// BenchmarkPacketReceive measures what the UDP capture does with every datagram it reads, from the lookup of its flow to its delivery to the session of its client, whose handler drains it.
// The flow of an address is asked once and then remembered, as from a packet filter that keeps it; the payload is the size of a datagram of a tunnel.
func BenchmarkPacketReceive(b *testing.B) {
	for _, bc := range []struct {
		name    string
		clients int
	}{{"one client", 1}, {"1000 clients", 1000}} {
		b.Run(bc.name, func(b *testing.B) {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			defer pc.Close()
			local := pc.LocalAddr().(*net.UDPAddr)
			dst := netip.MustParseAddrPort("192.0.2.1:443")

			p := &Packet{
				Flow: func(_, remote *net.UDPAddr) (client, to netip.AddrPort, err error) {
					return remote.AddrPort(), dst, nil
				},
				Handler: netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
					conn, err := f.Accept()
					if err != nil {
						return
					}
					defer conn.Close()
					buf := make([]byte, maxPacketSize)
					for {
						if _, _, err := conn.(net.PacketConn).ReadFrom(buf); err != nil {
							return
						}
					}
				}),
				MaxSessions: bc.clients,
			}
			// What Serve sets up before it reads the first datagram.
			p.sessions.Max = p.MaxSessions
			p.sessions.Reset()
			p.placed = map[netip.AddrPort]placement{}

			remotes := make([]*net.UDPAddr, bc.clients)
			for i := range remotes {
				remotes[i] = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10000 + i}
			}
			payload := make([]byte, 1280)

			ctx, cancel := context.WithCancel(context.Background())
			var g sync.WaitGroup
			defer func() {
				cancel()
				p.sessions.Stop()
				g.Wait()
			}()
			// Every client has its session before the clock starts.
			for _, remote := range remotes {
				p.receive(ctx, &g, pc, local, remote, payload)
			}
			// The datagrams of a session wait for its handler: give the handlers a moment to start draining.
			time.Sleep(10 * time.Millisecond)

			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; b.Loop(); i++ {
				p.receive(ctx, &g, pc, local, remotes[i%len(remotes)], payload)
			}
		})
	}
}
