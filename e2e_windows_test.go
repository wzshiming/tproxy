package tproxy_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/windivert"
	"golang.org/x/sys/windows"
)

const (
	// inboundClientPort is the port of the client on the network.
	inboundClientPort = 50123
	// inboundProbePort is where the datagram goes that tells the test which
	// way the machine reaches the network.
	inboundProbePort = 50124

	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
)

// TestE2EInbound checks that the flows a client on the network opens to the
// servers of this machine are left alone. The client is at the test
// destination, the one address whose traffic is captured: what the machine
// sends to it is redirected when a program of the machine opens the flow, and
// has to leave untouched when it answers the client.
//
// There is no second machine, so the test plays the network with two WinDivert
// handles of its own around the one of the proxy. The handle above it injects
// what the client sends, the handle below it takes what leaves the machine for
// the client off the wire. A packet the proxy redirects never gets there.
func TestE2EInbound(t *testing.T) {
	requirePrivileges(t)

	server, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("failed to start the TCP server: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	tcpClients := make(chan string, 1)
	go func() {
		conn, err := server.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		tcpClients <- conn.RemoteAddr().String()
		buf := make([]byte, 1024)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			if _, err := conn.Write(buf[:n]); err != nil {
				return
			}
		}
	}()

	packetServer, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("failed to start the UDP server: %v", err)
	}
	t.Cleanup(func() { packetServer.Close() })
	udpClients := make(chan string, 1)
	go func() {
		buf := make([]byte, 1024)
		n, from, err := packetServer.ReadFrom(buf)
		if err != nil {
			return
		}
		udpClients <- from.String()
		packetServer.WriteTo(buf[:n], from)
	}()

	tcpPort := uint16(portOf(t, server.Addr()))
	udpPort := uint16(packetServer.LocalAddr().(*net.UDPAddr).Port)
	client := net.ParseIP(testDestination).To4()

	leaving := openTap(t, fmt.Sprintf(
		"outbound and ip.DstAddr == %s and (tcp.SrcPort == %d or udp.SrcPort == %d or udp.DstPort == %d)",
		testDestination, tcpPort, udpPort, inboundProbePort), -1000)
	arriving, err := windivert.Open("false", windivert.LayerNetwork, 1000, 0)
	if err != nil {
		t.Fatalf("failed to open the handle that injects: %v", err)
	}
	t.Cleanup(func() { arriving.Close() })

	// A datagram to the client shows the address this machine has on the way
	// to it, and the interface what the client sends arrives on.
	probe, err := net.Dial("udp4", net.JoinHostPort(testDestination, strconv.Itoa(inboundProbePort)))
	if err != nil {
		t.Fatalf("failed to dial the probe: %v", err)
	}
	defer probe.Close()
	if _, err := probe.Write([]byte("probe")); err != nil {
		t.Fatalf("failed to send the probe: %v", err)
	}
	probed := leaving.next(t, syscall.IPPROTO_UDP, "the probe")
	machine := net.IP(bytes.Clone(probed.packet[12:16]))
	t.Logf("the machine reaches the client from %s", machine)

	inject := func(packet []byte) {
		t.Helper()
		addr := probed.addr
		addr.SetOutbound(false)
		if err := windivert.HelperCalcChecksums(packet, &addr, 0); err != nil {
			t.Fatalf("failed to calculate the checksums: %v", err)
		}
		if _, err := arriving.Send(packet, &addr); err != nil {
			t.Fatalf("failed to inject a packet of the client: %v", err)
		}
	}

	fwd := startForwarder(t)
	runTProxy(t, tproxy.Options{Dialer: fwd, UDP: true, Verbose: true})

	// What a program of this machine opens to the address of the client is
	// captured all the while.
	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("hello-tproxy"))
	expectDestination(t, fwd.destinations, testDestinationAddr)

	// The client opens a TCP connection, the server accepts it.
	seq := uint32(1000)
	inject(ipv4Packet(syscall.IPPROTO_TCP, client, machine,
		tcpSegment(inboundClientPort, tcpPort, seq, 0, tcpSYN, nil)))
	seq++
	accepted := leaving.next(t, syscall.IPPROTO_TCP, "the answer of the server to the SYN of the client")
	synAck := parseTCP(accepted.packet)
	if synAck.flags&(tcpSYN|tcpACK|tcpRST) != tcpSYN|tcpACK || synAck.ack != seq {
		t.Fatalf("the server answered the SYN with the flags %#02x and the acknowledgment %d, want a SYN-ACK of %d", synAck.flags, synAck.ack, seq)
	}

	// The client sends a request, the server echoes it.
	request := []byte("hello-inbound-tcp")
	inject(ipv4Packet(syscall.IPPROTO_TCP, client, machine,
		tcpSegment(inboundClientPort, tcpPort, seq, synAck.seq+1, tcpACK|tcpPSH, request)))
	seq += uint32(len(request))
	for {
		answer := parseTCP(leaving.next(t, syscall.IPPROTO_TCP, "the echo of the TCP server").packet)
		if len(answer.payload) == 0 {
			// The handshake repeated, or the acknowledgment of the request.
			continue
		}
		if !bytes.Equal(answer.payload, request) {
			t.Fatalf("the TCP server answered %q, want the echo of %q", answer.payload, request)
		}
		break
	}
	// The connection is reset, nothing is left of it that would be sent again
	// once the test is over.
	inject(ipv4Packet(syscall.IPPROTO_TCP, client, machine,
		tcpSegment(inboundClientPort, tcpPort, seq, 0, tcpRST, nil)))

	want := net.JoinHostPort(testDestination, strconv.Itoa(inboundClientPort))
	select {
	case got := <-tcpClients:
		if got != want {
			t.Fatalf("the TCP server saw the client at %s, want %s", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the TCP server did not accept the connection of the client")
	}

	// The client sends a datagram, the server echoes it.
	datagram := []byte("hello-inbound-udp")
	inject(ipv4Packet(syscall.IPPROTO_UDP, client, machine,
		udpDatagram(inboundClientPort, udpPort, datagram)))
	answer := leaving.next(t, syscall.IPPROTO_UDP, "the echo of the UDP server").packet
	header := answer[ipHeaderLen(answer):]
	if port := binary.BigEndian.Uint16(header[2:4]); port != inboundClientPort || !bytes.Equal(header[8:], datagram) {
		t.Fatalf("the UDP server answered %q to the port %d, want the echo of %q to the port %d", header[8:], port, datagram, inboundClientPort)
	}
	select {
	case got := <-udpClients:
		if got != want {
			t.Fatalf("the UDP server saw the client at %s, want %s", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the UDP server did not receive the datagram of the client")
	}

	// The proxy was never asked to forward what the servers answered.
	expectNoDestination(t, fwd.destinations, 0)

	// What the same socket sends on its own is the flow of a program of this
	// machine, and it is redirected. That it gets to the proxy at all shows
	// that the handle that takes the packets off the wire is behind the one of
	// the proxy, and that the answers above passed the proxy to get there.
	destination, err := net.ResolveUDPAddr("udp4", testDestinationUDP)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	opened := []byte("hello-outbound-udp")
	if _, err := packetServer.WriteTo(opened, destination); err != nil {
		t.Fatalf("failed to send a datagram from the socket of the UDP server: %v", err)
	}
	expectDestination(t, fwd.destinations, testDestinationUDP)
	packetServer.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 1024)
	n, from, err := packetServer.ReadFrom(buf)
	if err != nil {
		t.Fatalf("the datagram the socket of the UDP server sent on its own was not answered: %v", err)
	}
	if from.String() != testDestinationUDP || !bytes.Equal(buf[:n], opened) {
		t.Fatalf("the answer is %q from %s, want the echo of %q from %s", buf[:n], from, opened, testDestinationUDP)
	}
	for _, left := range leaving.drain() {
		if left.packet[9] != syscall.IPPROTO_UDP {
			// The TCP server repeats itself until the reset gets to it.
			continue
		}
		if header := left.packet[ipHeaderLen(left.packet):]; binary.BigEndian.Uint16(header[2:4]) == uint16(destination.Port) {
			t.Fatal("a datagram the proxy redirects left the machine as well")
		}
	}
}

// tap is a WinDivert handle of the test, the packets that match its filter
// stop there.
type tap struct {
	packets chan tapped
}

type tapped struct {
	packet []byte
	addr   windivert.Address
}

func openTap(t *testing.T, filter string, priority int16) *tap {
	t.Helper()
	handle, err := windivert.Open(filter, windivert.LayerNetwork, priority, 0)
	if err != nil {
		t.Fatalf("failed to open a handle below the one of the proxy: %v", err)
	}

	tp := &tap{packets: make(chan tapped, 256)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, windivert.MTUMax)
		for {
			var addr windivert.Address
			n, err := handle.Recv(buf, &addr)
			if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
				continue
			}
			if err != nil {
				return
			}
			select {
			case tp.packets <- tapped{packet: bytes.Clone(buf[:n]), addr: addr}:
			default:
			}
		}
	}()
	t.Cleanup(func() {
		handle.Shutdown(windivert.ShutdownBoth)
		<-done
		handle.Close()
	})
	return tp
}

// next returns the next packet of the protocol that left the machine.
func (tp *tap) next(t *testing.T, proto byte, what string) tapped {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case got := <-tp.packets:
			if len(got.packet) >= 20 && got.packet[9] == proto && len(got.packet) >= ipHeaderLen(got.packet)+8 {
				return got
			}
		case <-timeout:
			t.Fatalf("%s did not leave the machine", what)
		}
	}
}

// drain returns the packets that left the machine and were not looked at yet.
func (tp *tap) drain() []tapped {
	var left []tapped
	for {
		select {
		case got := <-tp.packets:
			if len(got.packet) >= 20 && len(got.packet) >= ipHeaderLen(got.packet)+8 {
				left = append(left, got)
			}
		default:
			return left
		}
	}
}

func ipHeaderLen(packet []byte) int {
	return int(packet[0]&0x0f) * 4
}

type tcpHeader struct {
	flags    byte
	seq, ack uint32
	payload  []byte
}

func parseTCP(packet []byte) tcpHeader {
	segment := packet[ipHeaderLen(packet):]
	if len(segment) < 20 {
		return tcpHeader{}
	}
	parsed := tcpHeader{
		flags: segment[13],
		seq:   binary.BigEndian.Uint32(segment[4:8]),
		ack:   binary.BigEndian.Uint32(segment[8:12]),
	}
	if offset := int(segment[12]>>4) * 4; offset >= 20 && offset <= len(segment) {
		parsed.payload = segment[offset:]
	}
	return parsed
}

// ipv4Packet wraps a segment or a datagram, the checksums are left to
// WinDivert.
func ipv4Packet(proto byte, src, dst net.IP, payload []byte) []byte {
	packet := make([]byte, 20+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[6] = 0x40 // do not fragment
	packet[8] = 64
	packet[9] = proto
	copy(packet[12:16], src.To4())
	copy(packet[16:20], dst.To4())
	copy(packet[20:], payload)
	return packet
}

func tcpSegment(srcPort, dstPort uint16, seq, ack uint32, flags byte, payload []byte) []byte {
	segment := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(segment[0:2], srcPort)
	binary.BigEndian.PutUint16(segment[2:4], dstPort)
	binary.BigEndian.PutUint32(segment[4:8], seq)
	binary.BigEndian.PutUint32(segment[8:12], ack)
	segment[12] = 5 << 4
	segment[13] = flags
	binary.BigEndian.PutUint16(segment[14:16], 0xffff)
	copy(segment[20:], payload)
	return segment
}

func udpDatagram(srcPort, dstPort uint16, payload []byte) []byte {
	datagram := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(datagram[0:2], srcPort)
	binary.BigEndian.PutUint16(datagram[2:4], dstPort)
	binary.BigEndian.PutUint16(datagram[4:6], uint16(len(datagram)))
	copy(datagram[8:], payload)
	return datagram
}
