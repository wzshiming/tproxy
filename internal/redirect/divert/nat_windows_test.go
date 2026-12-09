package divert

import (
	"net"
	"syscall"
	"testing"
	"time"
)

// TestFlowTableTCP follows a TCP connection of a client from its first packet
// to its end, how long it is remembered depends on how far it got.
func TestFlowTableTCP(t *testing.T) {
	const tcp = syscall.IPPROTO_TCP
	addr := []byte{8, 8, 8, 8}
	now := time.Now()

	table := newFlowTable()
	if table.forward(tcp, addr, 40000, 443, tcpACK, now) {
		t.Fatal("a packet of a connection no client opened was taken for a redirected one")
	}
	if _, ok := table.answer(tcp, addr, 40000, tcpSYN|tcpACK, now); ok {
		t.Fatal("an answer to a connection no client opened was let through")
	}

	// The connection that is not answered is forgotten soon.
	table.open(tcp, addr, 40000, 443, now)
	if !table.forward(tcp, addr, 40000, 443, tcpSYN, now.Add(handshakeTTL-time.Second)) {
		t.Fatal("the first packet of a connection, sent again, is not redirected")
	}
	if table.forward(tcp, addr, 40000, 443, tcpSYN, now.Add(2*handshakeTTL)) {
		t.Fatal("a connection that was never answered is still remembered")
	}

	// Once it is answered it is kept for as long as it may stay idle.
	table.open(tcp, addr, 40000, 443, now)
	if port, ok := table.answer(tcp, addr, 40000, tcpSYN|tcpACK, now); !ok || port != 443 {
		t.Fatalf("answer = %d, %v, want 443, true", port, ok)
	}
	later := now.Add(tcpIdleTTL - time.Minute)
	if !table.forward(tcp, addr, 40000, 443, tcpACK, later) {
		t.Fatal("an idle connection was forgotten")
	}
	if table.forward(tcp, addr, 40000, 80, tcpACK, later) {
		t.Fatal("a packet to another port was taken for the redirected connection")
	}
	if table.forward(syscall.IPPROTO_UDP, addr, 40000, 443, 0, later) {
		t.Fatal("a TCP connection was taken for a UDP flow")
	}

	// A connection one end is done with may still carry the answer of the
	// other for a long time.
	if !table.forward(tcp, addr, 40000, 443, tcpFIN|tcpACK, later) {
		t.Fatal("the end of the request was not redirected")
	}
	later = later.Add(tcpIdleTTL - time.Minute)
	if _, ok := table.answer(tcp, addr, 40000, tcpACK, later); !ok {
		t.Fatal("a half closed connection was forgotten")
	}
	// Once both ends are done it only lingers for the packets sent again.
	if _, ok := table.answer(tcp, addr, 40000, tcpFIN|tcpACK, later); !ok {
		t.Fatal("the end of the answer was not let through")
	}
	if !table.forward(tcp, addr, 40000, 443, tcpACK, later.Add(handshakeTTL-time.Second)) {
		t.Fatal("the last packet of a connection was not redirected")
	}
	if table.forward(tcp, addr, 40000, 443, tcpACK, later.Add(3*handshakeTTL)) {
		t.Fatal("a closed connection is still remembered")
	}

	// A reset ends it at once.
	table.open(tcp, addr, 40001, 443, now)
	table.answer(tcp, addr, 40001, tcpSYN|tcpACK, now)
	table.forward(tcp, addr, 40001, 443, tcpRST, now)
	if table.forward(tcp, addr, 40001, 443, tcpACK, now.Add(2*handshakeTTL)) {
		t.Fatal("a connection that was reset is still remembered")
	}

	table.open(tcp, addr, 40002, 443, now)
	table.reset()
	if _, ok := table.lookup(tcp, addr, 40002); ok {
		t.Fatal("reset left a flow behind")
	}
}

// TestFlowTableUDP checks who a UDP conversation belongs to: the client that
// sent its first datagram, or the machine that sent one in first.
func TestFlowTableUDP(t *testing.T) {
	const udp = syscall.IPPROTO_UDP
	addr := []byte{8, 8, 8, 8}
	now := time.Now()

	table := newFlowTable()
	if table.answersReceived(addr, 5000, 6000, now) {
		t.Fatal("a datagram was taken for an answer before anything was received")
	}
	table.receive(addr, 5000, 6000, now)
	if !table.answersReceived(addr, 5000, 6000, now.Add(receivedTTL-time.Second)) {
		t.Fatal("the answer to a received datagram was not recognized")
	}
	if table.answersReceived(addr, 5001, 6000, now) || table.answersReceived(addr, 5000, 6001, now) {
		t.Fatal("a datagram of another conversation was taken for an answer")
	}
	// Every answer keeps the conversation alive.
	if !table.answersReceived(addr, 5000, 6000, now.Add(2*receivedTTL-2*time.Second)) {
		t.Fatal("a conversation that was still going on was forgotten")
	}
	if table.answersReceived(addr, 5000, 6000, now.Add(4*receivedTTL)) {
		t.Fatal("a conversation that fell silent is still remembered")
	}

	// The flow a client opened stays redirected when the other end sends a
	// datagram straight to its port.
	table.open(udp, addr, 6100, 5100, now)
	table.receive(addr, 5100, 6100, now)
	if table.answersReceived(addr, 5100, 6100, now) {
		t.Fatal("a stray datagram took the flow of a client out of the redirection")
	}
	if !table.forward(udp, addr, 6100, 5100, 0, now.Add(udpIdleTTL-time.Second)) {
		t.Fatal("the flow of a client was forgotten")
	}
	if table.forward(udp, addr, 6100, 5100, 0, now.Add(3*udpIdleTTL)) {
		t.Fatal("a flow that fell silent is still remembered")
	}
}

// TestFlowTableSweep checks that the entries that are over are dropped without
// being asked for.
func TestFlowTableSweep(t *testing.T) {
	now := time.Now()
	table := newFlowTable()
	table.open(syscall.IPPROTO_TCP, []byte{1, 1, 1, 1}, 40000, 80, now)
	table.receive([]byte{1, 1, 1, 1}, 5000, 6000, now)

	later := now.Add(udpIdleTTL)
	table.open(syscall.IPPROTO_UDP, []byte{8, 8, 8, 8}, 40001, 53, later)
	if len(table.flows) != 1 || len(table.received) != 0 {
		t.Fatalf("the table holds %d flows and %d received datagrams after the sweep, want 1 and 0", len(table.flows), len(table.received))
	}
}

// TestFlowTableBoundsReceived checks that the datagrams of other machines
// cannot make the table grow without bounds.
func TestFlowTableBoundsReceived(t *testing.T) {
	now := time.Now()
	table := newFlowTable()
	for i := range maxReceived + 1000 {
		table.receive([]byte{11, byte(i >> 16), byte(i >> 8), byte(i)}, 5000, 6000, now)
	}
	if len(table.received) != maxReceived {
		t.Fatalf("the table remembers %d conversations, want %d", len(table.received), maxReceived)
	}
	// The one that was recorded last is still there.
	last := maxReceived + 999
	if !table.answersReceived([]byte{11, byte(last >> 16), byte(last >> 8), byte(last)}, 5000, 6000, now) {
		t.Fatal("the conversation that was recorded last was forgotten")
	}
}

func TestOriginalDestinationFromFlowTable(t *testing.T) {
	defer redirected.reset()

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer conn.Close()
	tcpConn := conn.(*net.TCPConn)

	if _, err := originalDestination(tcpConn); err == nil {
		t.Fatal("OriginalDestination should reject a connection that was not redirected")
	}
	remote := tcpConn.RemoteAddr().(*net.TCPAddr)
	redirected.open(syscall.IPPROTO_TCP, remote.IP.To4(), uint16(remote.Port), 443, time.Now())
	destination, err := originalDestination(tcpConn)
	if err != nil {
		t.Fatalf("OriginalDestination: %v", err)
	}
	want := (&net.TCPAddr{IP: remote.IP.To4(), Port: 443}).String()
	if destination.String() != want {
		t.Fatalf("OriginalDestination = %s, want %s", destination, want)
	}
}
