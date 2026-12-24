package divert

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/wzshiming/windivert"
)

// testSegment is a segment of a stream of the tests, which its source port names.
type testSegment struct {
	port    uint16
	seq     uint32
	flags   uint8
	payload []byte
	options []byte
	// change makes something else of the packet.
	change func(packet []byte, addr *windivert.Address)
}

func (s testSegment) capture(ipv6 bool) capture {
	ipLen := 20
	if ipv6 {
		ipLen = ipv6HeaderLen
	}
	packet := make([]byte, ipLen, ipLen+20+len(s.options)+len(s.payload))
	if ipv6 {
		packet[0], packet[6], packet[7], packet[8], packet[24] = 0x60, 6, 64, 0x20, 0x26
	} else {
		packet[0], packet[6], packet[8], packet[9] = 0x45, 0x40, 64, 6
		copy(packet[12:16], []byte{192, 168, 1, 2})
		copy(packet[16:20], []byte{93, 184, 216, 34})
	}
	header := make([]byte, 20)
	binary.BigEndian.PutUint16(header[0:2], s.port)
	binary.BigEndian.PutUint16(header[2:4], 1080)
	binary.BigEndian.PutUint32(header[4:8], s.seq)
	binary.BigEndian.PutUint32(header[8:12], 77)
	header[12] = uint8(20+len(s.options)) / 4 << 4
	header[13] = s.flags
	binary.BigEndian.PutUint16(header[14:16], 1000)
	packet = append(append(append(packet, header...), s.options...), s.payload...)
	setPacketLen(packet, ipv6)

	var addr windivert.Address
	addr.SetIPChecksum(true)
	addr.SetTCPChecksum(true)
	addr.SetUDPChecksum(true)
	if s.change != nil {
		s.change(packet, &addr)
	}
	return capture{packet: packet, addr: addr}
}

// filled returns the packets of a batch filled with captures, which are left the way they are.
func filled(t *testing.T, captures []capture, ipv6 bool) ([][]byte, []windivert.Address) {
	t.Helper()
	b := newBatch()
	b.fill(captures, ipv6)
	var packets [][]byte
	rest := b.packets
	for len(rest) > 0 {
		n := packetLen(rest)
		if n == 0 {
			t.Fatal("the packets of the batch do not follow each other")
		}
		packets = append(packets, rest[:n])
		rest = rest[n:]
	}
	if len(packets) != len(b.addrs) {
		t.Fatalf("the batch has %d packets and %d addresses", len(packets), len(b.addrs))
	}
	return packets, b.addrs
}

// payloads returns the lengths of the data of the packets, TCP headers without options.
func payloads(packets [][]byte, ipv6 bool) []int {
	header := 40
	if ipv6 {
		header = 60
	}
	var lens []int
	for _, packet := range packets {
		lens = append(lens, len(packet)-header)
	}
	return lens
}

func TestFillJoins(t *testing.T) {
	data := func(n int) []byte { return bytes.Repeat([]byte{'x'}, n) }
	seg := func(port uint16, seq uint32, n int) testSegment {
		return testSegment{port: port, seq: seq, flags: tcpACK, payload: data(n)}
	}
	changed := func(s testSegment, change func(packet []byte, addr *windivert.Address)) testSegment {
		s.change = change
		return s
	}
	flagged := func(s testSegment, flags uint8) testSegment {
		s.flags = flags
		return s
	}
	var long []testSegment
	for i := range 100 {
		long = append(long, seg(1, uint32(i*1460), 1460))
	}
	for _, test := range []struct {
		name     string
		segments []testSegment
		want     []int
	}{
		{"nothing", nil, nil},
		{"one", []testSegment{seg(1, 0, 100)}, []int{100}},
		{"two stay two", []testSegment{seg(1, 0, 100), seg(1, 100, 100)}, []int{100, 100}},
		{"all but the last", []testSegment{seg(1, 0, 100), seg(1, 100, 100), seg(1, 200, 100), seg(1, 300, 30)}, []int{300, 30}},
		{"around the end of the sequence numbers", []testSegment{seg(1, 0xffffffce, 100), seg(1, 50, 100), seg(1, 150, 100)}, []int{200, 100}},
		{"another stream in between", []testSegment{seg(1, 0, 100), seg(2, 0, 10), seg(1, 100, 100), seg(2, 10, 10), seg(1, 200, 100), seg(2, 20, 10)}, []int{200, 20, 100, 10}},
		{"a gap", []testSegment{seg(1, 0, 100), seg(1, 200, 100), seg(1, 300, 100)}, []int{100, 100, 100}},
		{"sent again", []testSegment{seg(1, 0, 100), seg(1, 0, 100), seg(1, 100, 100)}, []int{100, 100, 100}},
		{"an acknowledgment in between", []testSegment{seg(1, 0, 100), seg(1, 100, 0), seg(1, 100, 100), seg(1, 200, 100)}, []int{100, 0, 100, 100}},
		{"the end", []testSegment{seg(1, 0, 100), seg(1, 100, 100), flagged(seg(1, 200, 100), tcpACK|tcpFIN)}, []int{100, 100, 100}},
		{"congestion told", []testSegment{seg(1, 0, 100), seg(1, 100, 100), flagged(seg(1, 200, 100), tcpACK|0x80)}, []int{100, 100, 100}},
		{"another interface", []testSegment{seg(1, 0, 100), changed(seg(1, 100, 100), func(_ []byte, addr *windivert.Address) { addr.Network().IfIdx = 9 }), seg(1, 200, 100)}, []int{100, 100, 100}},
		{"on its way out", []testSegment{
			changed(seg(1, 0, 100), func(_ []byte, addr *windivert.Address) { addr.SetOutbound(true) }),
			changed(seg(1, 100, 100), func(_ []byte, addr *windivert.Address) { addr.SetOutbound(true) }),
			changed(seg(1, 200, 100), func(_ []byte, addr *windivert.Address) { addr.SetOutbound(true) }),
		}, []int{100, 100, 100}},
		// 44 segments fit, the last of them stays behind and starts the next packet.
		{"as long as a packet gets", long, []int{43 * 1460, 43 * 1460, 13 * 1460, 1460}},
	} {
		for _, ipv6 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/ipv6=%v", test.name, ipv6), func(t *testing.T) {
				var captures []capture
				for _, s := range test.segments {
					captures = append(captures, s.capture(ipv6))
				}
				packets, _ := filled(t, captures, ipv6)
				if got := payloads(packets, ipv6); !slices.Equal(got, test.want) {
					t.Fatalf("the data of the packets is %v long, want %v", got, test.want)
				}
			})
		}
	}
}

// TestFillKeepsHeaders checks that a segment is not joined when that lost something its header says.
func TestFillKeepsHeaders(t *testing.T) {
	timestamp := func(v byte) []byte { return []byte{1, 1, 8, 10, 0, 0, 0, v, 0, 0, 0, 1} }
	for _, ipv6 := range []bool{false, true} {
		tcp := 20
		if ipv6 {
			tcp = ipv6HeaderLen
		}
		type field struct {
			name string
			at   int
			want int
		}
		fields := []field{
			{"nothing", -1, 2},
			{"the acknowledgment", tcp + 11, 3},
			{"the window", tcp + 15, 3},
			{"the checksum", tcp + 17, 2},
			{"the timestamp", tcp + 27, 3},
		}
		if ipv6 {
			fields = append(fields, field{"the traffic class", 1, 3}, field{"the hop limit", 7, 3})
		} else {
			fields = append(fields, field{"the type of service", 1, 3}, field{"the identification", 5, 2}, field{"the time to live", 8, 3}, field{"the fragment offset", 7, 3})
		}
		for _, f := range fields {
			t.Run(fmt.Sprintf("%s/ipv6=%v", f.name, ipv6), func(t *testing.T) {
				var captures []capture
				for i := range 3 {
					c := testSegment{port: 1, seq: uint32(i * 10), flags: tcpACK, payload: make([]byte, 10), options: timestamp(1)}.capture(ipv6)
					if f.at >= 0 && i == 1 {
						c.packet[f.at] ^= 1
					}
					captures = append(captures, c)
				}
				if packets, _ := filled(t, captures, ipv6); len(packets) != f.want {
					t.Fatalf("the batch has %d packets, want %d", len(packets), f.want)
				}
			})
		}
	}
}

// TestFillKeepsStreams fills batches with the segments of streams mixed at random and checks that every stream still has the bytes it had, in order, that every packet is one a stack takes, and that the checksums of the joined ones are left to the driver.
func TestFillKeepsStreams(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	type event struct {
		seq     uint32
		flags   uint8
		payload []byte
	}
	// events of a stream, the plain segments that follow each other as one.
	events := func(packets [][]byte, ipv6 bool) map[string][]event {
		all := map[string][]event{}
		for _, packet := range packets {
			_, _, _, header, ok := transport(packet, ipv6)
			if !ok {
				t.Fatal("a packet of the batch is broken")
			}
			key := string(header[:4])
			e := event{binary.BigEndian.Uint32(header[4:8]), header[13] &^ tcpPSH, header[int(header[12]>>4)*4:]}
			list := all[key]
			if n := len(list); n > 0 && len(e.payload) > 0 && e.flags == tcpACK && list[n-1].flags == tcpACK && len(list[n-1].payload) > 0 && list[n-1].seq+uint32(len(list[n-1].payload)) == e.seq {
				list[n-1].payload = append(slices.Clone(list[n-1].payload), e.payload...)
				continue
			}
			all[key] = append(list, e)
		}
		return all
	}
	joined := 0
	for round := range 2000 {
		ipv6 := round%2 == 1
		seqs := make([]uint32, 1+r.IntN(4))
		for i := range seqs {
			seqs[i] = r.Uint32()
		}
		var captures []capture
		for range r.IntN(batchSize + 1) {
			i := r.IntN(len(seqs))
			s := testSegment{port: uint16(i), seq: seqs[i], flags: tcpACK, payload: make([]byte, 1+r.IntN(1460))}
			for k := range s.payload {
				s.payload[k] = byte(r.Uint32())
			}
			switch r.IntN(20) {
			case 0:
				s.flags |= tcpPSH
			case 1:
				s.flags |= tcpFIN
			case 2:
				s.payload = nil
			case 3:
				s.seq -= uint32(r.IntN(3000))
			}
			captures = append(captures, s.capture(ipv6))
			if s.seq == seqs[i] {
				seqs[i] += uint32(len(s.payload))
			}
		}
		var before [][]byte
		for _, c := range captures {
			before = append(before, bytes.Clone(c.packet))
		}
		after, addrs := filled(t, captures, ipv6)
		joined += len(before) - len(after)

		want, got := events(before, ipv6), events(after, ipv6)
		for key, w := range want {
			if !slices.EqualFunc(w, got[key], func(a, b event) bool {
				return a.seq == b.seq && a.flags == b.flags && bytes.Equal(a.payload, b.payload)
			}) {
				t.Fatalf("round %d: the stream %v changed", round, []byte(key))
			}
		}
		for i, packet := range after {
			whole := slices.ContainsFunc(before, func(p []byte) bool { return bytes.Equal(p, packet) })
			if left := !addrs[i].TCPChecksum() && !addrs[i].IPChecksum(); left == whole {
				t.Fatalf("round %d: the packet %d is one of the captured ones: %v, its checksums are left to the driver: %v", round, i, whole, left)
			}
		}
	}
	if joined == 0 {
		t.Fatal("nothing was joined")
	}
}

func BenchmarkFill(b *testing.B) {
	for _, streams := range []int{1, 8, batchSize} {
		b.Run(fmt.Sprintf("streams=%d", streams), func(b *testing.B) {
			var captures []capture
			var size int64
			for i := range batchSize {
				c := testSegment{port: uint16(i % streams), seq: uint32(i / streams * 1460), flags: tcpACK, payload: make([]byte, 1460)}.capture(false)
				size += int64(len(c.packet))
				captures = append(captures, c)
			}
			out := newBatch()
			b.SetBytes(size)
			b.ReportAllocs()
			for b.Loop() {
				out.fill(captures, false)
			}
		})
	}
}
