package divert

import (
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

// TestFlowTableTCP follows a TCP connection of a client from its first packet to its end, how long it is remembered depends on how far it got.
func TestFlowTableTCP(t *testing.T) {
	const tcp = syscall.IPPROTO_TCP
	addr := []byte{8, 8, 8, 8}
	now := time.Now()

	table := newFlowTable()
	if forwarded(table, tcp, addr, 40000, 443, tcpACK, now) {
		t.Fatal("a packet of a connection no client opened was taken for a redirected one")
	}
	if _, _, ok := table.answer(tcp, addr, 40000, tcpSYN|tcpACK, now); ok {
		t.Fatal("an answer to a connection no client opened was let through")
	}

	// The connection that is not answered is forgotten soon.
	table.open(tcp, addr, nil, 40000, 443, 0, now)
	if !forwarded(table, tcp, addr, 40000, 443, tcpSYN, now.Add(handshakeTTL-time.Second)) {
		t.Fatal("the first packet of a connection, sent again, is not redirected")
	}
	if forwarded(table, tcp, addr, 40000, 443, tcpSYN, now.Add(2*handshakeTTL)) {
		t.Fatal("a connection that was never answered is still remembered")
	}

	// Once it is answered it is kept for as long as it may stay idle.
	table.open(tcp, addr, nil, 40000, 443, 0, now)
	if port, _, ok := table.answer(tcp, addr, 40000, tcpSYN|tcpACK, now); !ok || port != 443 {
		t.Fatalf("answer = %d, %v, want 443, true", port, ok)
	}
	later := now.Add(tcpIdleTTL - time.Minute)
	if !forwarded(table, tcp, addr, 40000, 443, tcpACK, later) {
		t.Fatal("an idle connection was forgotten")
	}
	if forwarded(table, tcp, addr, 40000, 80, tcpACK, later) {
		t.Fatal("a packet to another port was taken for the redirected connection")
	}
	if forwarded(table, syscall.IPPROTO_UDP, addr, 40000, 443, 0, later) {
		t.Fatal("a TCP connection was taken for a UDP flow")
	}

	// A connection one end is done with may still carry the answer of the other for a long time.
	if !forwarded(table, tcp, addr, 40000, 443, tcpFIN|tcpACK, later) {
		t.Fatal("the end of the request was not redirected")
	}
	later = later.Add(tcpIdleTTL - time.Minute)
	if _, _, ok := table.answer(tcp, addr, 40000, tcpACK, later); !ok {
		t.Fatal("a half closed connection was forgotten")
	}
	// Once both ends are done it only lingers for the packets sent again.
	if _, _, ok := table.answer(tcp, addr, 40000, tcpFIN|tcpACK, later); !ok {
		t.Fatal("the end of the answer was not let through")
	}
	if !forwarded(table, tcp, addr, 40000, 443, tcpACK, later.Add(handshakeTTL-time.Second)) {
		t.Fatal("the last packet of a connection was not redirected")
	}
	if forwarded(table, tcp, addr, 40000, 443, tcpACK, later.Add(3*handshakeTTL)) {
		t.Fatal("a closed connection is still remembered")
	}

	// A reset ends it at once.
	table.open(tcp, addr, nil, 40001, 443, 0, now)
	table.answer(tcp, addr, 40001, tcpSYN|tcpACK, now)
	forwarded(table, tcp, addr, 40001, 443, tcpRST, now)
	if forwarded(table, tcp, addr, 40001, 443, tcpACK, now.Add(2*handshakeTTL)) {
		t.Fatal("a connection that was reset is still remembered")
	}

	table.open(tcp, addr, nil, 40002, 443, 0, now)
	table.reset()
	if _, _, ok := table.lookup(tcp, addr, 40002); ok {
		t.Fatal("reset left a flow behind")
	}
}

// TestFlowTableUDP checks who a UDP conversation belongs to: the client that sent its first datagram, or the machine that sent one in first.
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

	// The flow a client opened stays redirected when the other end sends a datagram straight to its port.
	table.open(udp, addr, nil, 6100, 5100, 0, now)
	table.receive(addr, 5100, 6100, now)
	if table.answersReceived(addr, 5100, 6100, now) {
		t.Fatal("a stray datagram took the flow of a client out of the redirection")
	}
	if !forwarded(table, udp, addr, 6100, 5100, 0, now.Add(udpIdleTTL-time.Second)) {
		t.Fatal("the flow of a client was forgotten")
	}
	if forwarded(table, udp, addr, 6100, 5100, 0, now.Add(3*udpIdleTTL)) {
		t.Fatal("a flow that fell silent is still remembered")
	}
}

// TestFlowTableUDPSeveralPorts checks a socket that talks to several ports of one address at once, a STUN client that asks the other port of its server does. The relay sees every flow come from the address of the destination, the flows have to come from different ports for it to tell them apart.
func TestFlowTableUDPSeveralPorts(t *testing.T) {
	const udp = syscall.IPPROTO_UDP
	addr := []byte{8, 8, 8, 8}
	other := []byte{9, 9, 9, 9}
	now := time.Now()
	table := newFlowTable()

	// The first flow keeps the port of the client, the second one cannot.
	if seen := table.open(udp, addr, nil, 50000, 3478, 0, now); seen != 50000 {
		t.Fatalf("the first flow seems to come from port %d, want the port of the client", seen)
	}
	second := table.open(udp, addr, nil, 50000, 3479, 0, now)
	if second == 50000 {
		t.Fatal("two flows to one address seem to come from the same port")
	}

	// The same client port to another address is another flow altogether.
	if seen := table.open(udp, other, nil, 50000, 3479, 0, now); seen != 50000 {
		t.Fatalf("the flow to another address seems to come from port %d, want the port of the client", seen)
	}

	expect := func(dstPort, seen uint16) {
		t.Helper()
		if got, ok := table.forward(udp, addr, 50000, dstPort, 0, 0, now); !ok || got != seen {
			t.Fatalf("forward to port %d = %d, %v, want %d, true", dstPort, got, ok, seen)
		}
		// The relay is told the port of the socket for both of its flows, whichever port it sees them come from.
		if got, client, ok := table.lookup(udp, addr, seen); !ok || got != dstPort || client != 50000 {
			t.Fatalf("lookup of port %d = %d, %d, %v, want %d, 50000, true", seen, got, client, ok, dstPort)
		}
		if got, client, ok := table.answer(udp, addr, seen, 0, now); !ok || got != dstPort || client != 50000 {
			t.Fatalf("answer to port %d = %d, %d, %v, want %d, 50000, true", seen, got, client, ok, dstPort)
		}
	}
	expect(3478, 50000)
	expect(3479, second)
	// Opening a flow again changes nothing about it.
	if seen := table.open(udp, addr, nil, 50000, 3479, 0, now); seen != second {
		t.Fatalf("the second flow moved from port %d to port %d", second, seen)
	}
	expect(3478, 50000)
	expect(3479, second)

	// A socket that sends from the port the second flow was given, to the same address, is given another one.
	third := table.open(udp, addr, nil, second, 53, 0, now)
	if third == second || third == 50000 {
		t.Fatalf("a third flow seems to come from port %d, which is taken", third)
	}
	if got, ok := table.forward(udp, addr, second, 53, 0, 0, now); !ok || got != third {
		t.Fatalf("forward of the third flow = %d, %v, want %d, true", got, ok, third)
	}
	if got, client, ok := table.answer(udp, addr, third, 0, now); !ok || got != 53 || client != second {
		t.Fatalf("answer to the third flow = %d, %d, %v, want 53, %d, true", got, client, ok, second)
	}
	expect(3479, second)

	// A stray datagram from the second destination does not take the flow out of the redirection.
	table.receive(addr, 3479, 50000, now)
	if table.answersReceived(addr, 3479, 50000, now) {
		t.Fatal("a stray datagram took the second flow of a client out of the redirection")
	}

	// A flow that fell silent gives its port back, and is not found any more.
	later := now.Add(2 * udpIdleTTL)
	if _, ok := table.forward(udp, addr, 50000, 3479, 0, 0, later); ok {
		t.Fatal("a flow that fell silent is still remembered")
	}
	table.open(udp, other, nil, 40000, 53, 0, later)
	if len(table.flows) != 1 || len(table.moved) != 0 {
		t.Fatalf("the table holds %d flows and %d moved ports after the sweep, want 1 and 0", len(table.flows), len(table.moved))
	}
	if seen := table.open(udp, addr, nil, 50000, 3479, 0, later); seen != 50000 {
		t.Fatalf("the only flow of a socket seems to come from port %d, want the port of the client", seen)
	}

	table.open(udp, addr, nil, 50000, 3478, 0, later)
	table.reset()
	if len(table.flows) != 0 || len(table.moved) != 0 {
		t.Fatal("reset left a flow behind")
	}
}

// forwarded reports whether the table takes a packet for one of a flow it redirects.
func forwarded(table *flowTable, proto uint8, addr []byte, port, dstPort uint16, flags uint8, now time.Time) bool {
	_, ok := table.forward(proto, addr, port, dstPort, flags, 0, now)
	return ok
}

// TestFlowTableSweep checks that the entries that are over are dropped without being asked for.
func TestFlowTableSweep(t *testing.T) {
	now := time.Now()
	table := newFlowTable()
	table.open(syscall.IPPROTO_TCP, []byte{1, 1, 1, 1}, nil, 40000, 80, 0, now)
	table.receive([]byte{1, 1, 1, 1}, 5000, 6000, now)

	later := now.Add(udpIdleTTL)
	table.open(syscall.IPPROTO_UDP, []byte{8, 8, 8, 8}, nil, 40001, 53, 0, later)
	if len(table.flows) != 1 || len(table.received) != 0 {
		t.Fatalf("the table holds %d flows and %d received datagrams after the sweep, want 1 and 0", len(table.flows), len(table.received))
	}
}

// TestFlowTableBoundsReceived checks that the datagrams of other machines cannot make the table grow without bounds.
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
	redirected.open(syscall.IPPROTO_TCP, remote.IP.To4(), nil, uint16(remote.Port), 443, 0, time.Now())
	destination, err := originalDestination(tcpConn)
	if err != nil {
		t.Fatalf("OriginalDestination: %v", err)
	}
	want := (&net.TCPAddr{IP: remote.IP.To4(), Port: 443}).String()
	if destination.String() != want {
		t.Fatalf("OriginalDestination = %s, want %s", destination, want)
	}
}

// TestFlowTableKept checks what the table tells about the flows the rules stop redirecting: whether one is going on, where it goes on to, and that a UDP flow whose relay is gone is over.
func TestFlowTableKept(t *testing.T) {
	const tcp, udp = syscall.IPPROTO_TCP, syscall.IPPROTO_UDP
	table := newFlowTable()
	now := time.Now()
	addr := []byte{93, 184, 216, 34}
	src := []byte{192, 168, 1, 2}
	table.open(tcp, addr, src, 50000, 443, 1080, now)
	table.open(udp, addr, src, 50001, 3478, 1081, now)

	none := func(uint8, netip.AddrPort, netip.Addr, uint16) bool { return false }
	if !table.kept(false, none, now) {
		t.Fatal("no flow is kept, want the flows the rules do not redirect")
	}
	if table.kept(true, none, now) {
		t.Fatal("an IPv6 flow is kept, there is none")
	}
	onlyUDP := func(proto uint8, from netip.AddrPort, a netip.Addr, port uint16) bool {
		return proto == udp && from == netip.MustParseAddrPort("192.168.1.2:50001") && a == netip.AddrFrom4([4]byte(addr)) && port == 3478
	}
	if !table.kept(false, onlyUDP, now) {
		t.Fatal("no flow is kept, want the connection the rules do not redirect")
	}
	if got, ok := table.source(tcp, addr, 50000, 0); !ok || got != netip.MustParseAddrPort("192.168.1.2:50000") {
		t.Errorf("the source of the connection is %s, %v, want 192.168.1.2:50000", got, ok)
	}
	if got, ok := table.source(udp, addr, 50001, 3478); !ok || got != netip.MustParseAddrPort("192.168.1.2:50001") {
		t.Errorf("the source of the UDP flow is %s, %v, want 192.168.1.2:50001", got, ok)
	}
	if _, ok := table.source(udp, addr, 50001, 3479); ok {
		t.Error("a UDP flow that was not opened has a source")
	}
	if table.kept(false, none, now.Add(tcpIdleTTL+time.Minute)) {
		t.Fatal("a flow that is over is kept")
	}

	if seen, relay, ok := table.forwardKept(tcp, addr, 50000, 443, tcpACK, now); !ok || seen != 50000 || relay != 1080 {
		t.Fatalf("the kept connection goes on from %d to %d, %v, want from 50000 to the relay 1080", seen, relay, ok)
	}
	if _, _, ok := table.forwardKept(tcp, addr, 50003, 443, tcpACK, now); ok {
		t.Fatal("a connection that was not redirected goes on to a relay")
	}

	// The socket of the UDP relay is gone, the connection stays.
	table.forgetRelays(false, udp, func(relay uint16) bool { return relay == 1082 })
	if _, _, ok := table.forwardKept(udp, addr, 50001, 3478, 0, now); ok {
		t.Fatal("a UDP flow goes on to a relay that is gone")
	}
	table.forgetRelays(false, tcp, func(uint16) bool { return true })
	if _, relay, ok := table.forwardKept(tcp, addr, 50000, 443, tcpACK, now); !ok || relay != 1080 {
		t.Fatalf("the connection goes on to %d, %v, want the relay 1080", relay, ok)
	}

	// A packet the loop of the rules forwards moves the flow to the relay it is reflected to.
	if _, ok := table.forward(tcp, addr, 50000, 443, tcpACK, 2080, now); !ok {
		t.Fatal("forward lost the connection")
	}
	if _, relay, _ := table.forwardKept(tcp, addr, 50000, 443, tcpACK, now); relay != 2080 {
		t.Fatalf("the connection goes on to %d, want the relay 2080 it was last reflected to", relay)
	}
}
