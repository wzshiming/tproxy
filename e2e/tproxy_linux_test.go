package e2e

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/tproxy/bypass"
)

// The tests of this file need a second machine: a destination that answers for real, or a client that connects from the network. They build a network of their own out of two namespaces. The machine namespace is the machine whose traffic is captured, it reaches everything through the network namespace like a machine reaches the internet through its gateway, and the network namespace holds the test destination. A test starts itself again in the namespace of each side.
const (
	// sideEnv tells a run of a test which side of it to be.
	sideEnv = "TPROXY_E2E_SIDE"

	machineNS = "tproxy-e2e-machine"
	networkNS = "tproxy-e2e-network"

	machineAddress = "198.51.100.2"
	gatewayAddress = "198.51.100.1"

	// machineServerAddr is where the machine serves the clients of the network.
	machineServerAddr = machineAddress + ":7003"

	// sideReady is what the side that serves prints once the other can start.
	sideReady = "the side is ready"
)

// TestE2EDirect checks the default of Options.Dialer, a captured flow is forwarded straight to the destination it was meant for.
//
// The destination has to answer for that, and it can be neither a bypassed address nor an address of the machine, such a flow is not captured in the first place.
func TestE2EDirect(t *testing.T) {
	switch os.Getenv(sideEnv) {
	case "destination":
		serveDestination(t)
		return
	case "machine":
		dialDirect(t)
		return
	}

	side := twoMachines(t)
	runSides(t, side(networkNS, "destination"), side(machineNS, "machine"))
}

// TestE2EDirectSniffed checks that a connection the backend captures for a rule that sniffs, and that the rules let through once its client sent what tells its protocol, is relayed to its destination by the capture itself, which the handler never sees: the Dialer of the handler refuses every connection.
func TestE2EDirectSniffed(t *testing.T) {
	switch os.Getenv(sideEnv) {
	case "destination":
		serveDestination(t)
		return
	case "machine":
		dialDirectSniffed(t)
		return
	}

	side := twoMachines(t)
	runSides(t, side(networkNS, "destination"), side(machineNS, "machine"))
}

// TestE2EInbound checks that a connection a client on the network opens to a server of the machine is left alone. The client connects from the test destination, the one address whose traffic is captured: what the machine sends to it is redirected when a program of the machine opens the connection, and has to leave untouched when it answers the client.
func TestE2EInbound(t *testing.T) {
	switch os.Getenv(sideEnv) {
	case "machine":
		serveInbound(t)
		return
	case "client":
		dialInbound(t)
		return
	}

	side := twoMachines(t)
	runSides(t, side(machineNS, "machine"), side(networkNS, "client"))
}

// TestE2EOlderConnection checks that a connection that was open before the proxy started goes on the way it was. The machine of the test has no firewall, its kernel only starts to keep track of the connections with the rules of the proxy, and takes the next packet of the connection for the first one then.
func TestE2EOlderConnection(t *testing.T) {
	switch os.Getenv(sideEnv) {
	case "destination":
		serveDestination(t)
		return
	case "machine":
		dialBeforeProxy(t)
		return
	}

	side := twoMachines(t)
	runSides(t, side(networkNS, "destination"), side(machineNS, "machine"))
}

// TestE2EUDPDirect is TestE2EDirect for the datagrams: a captured flow is forwarded to the destination it was meant for, which answers for real, and the answer comes back from the address the client sent to. Every destination of a socket sees the socket behind the same address, like it would without the proxy. It also checks what becomes of a socket that keeps sending when the proxy stops.
func TestE2EUDPDirect(t *testing.T) {
	switch os.Getenv(sideEnv) {
	case "destination":
		servePacketDestination(t)
		return
	case "machine":
		sendDirect(t, testOptions{UDP: true, Verbose: true}, true)
		return
	}

	side := twoMachines(t)
	runSides(t, side(networkNS, "destination"), side(machineNS, "machine"))
}

// TestE2EUDPDirectDialer is TestE2EUDPDirect with a Dialer, the one that forwards directly: every destination of a socket is a connection of its own then, and sees the socket behind another address.
func TestE2EUDPDirectDialer(t *testing.T) {
	switch os.Getenv(sideEnv) {
	case "destination":
		servePacketDestination(t)
		return
	case "machine":
		sendDirect(t, testOptions{Dialer: bypass.NewDialer(), UDP: true, Verbose: true}, false)
		return
	}

	side := twoMachines(t)
	runSides(t, side(networkNS, "destination"), side(machineNS, "machine"))
}

// TestE2EUDPInbound is TestE2EInbound for the datagrams: what a server of the machine answers to a client on the network is left alone. The client sends from the very address and port the datagrams of the machine are captured for.
func TestE2EUDPInbound(t *testing.T) {
	switch os.Getenv(sideEnv) {
	case "machine":
		servePacketInbound(t)
		return
	case "client":
		sendInbound(t)
		return
	}

	side := twoMachines(t)
	runSides(t, side(machineNS, "machine"), side(networkNS, "client"))
}

// TestE2EIPv6Direct is TestE2EDirect and TestE2EUDPDirect over IPv6, which is captured by default: a captured flow is forwarded straight to the destination, through a socket of package bypass that is not captured in turn.
func TestE2EIPv6Direct(t *testing.T) {
	switch os.Getenv(sideEnv) {
	case "destination":
		serveDestination6(t)
		return
	case "machine":
		dialDirect6(t)
		return
	}

	side := twoMachines6(t)
	runSides(t, side(networkNS, "destination"), side(machineNS, "machine"))
}

// The IPv6 addresses of the network of twoMachines6.
const (
	machineAddress6 = "2001:db8:100::2"
	gatewayAddress6 = "2001:db8:100::1"
)

// twoMachines6 is twoMachines with IPv6 addresses as well, the test destination has one of its own. It skips the test where the kernel has no IPv6.
func twoMachines6(t *testing.T) (side func(ns, role string) *exec.Cmd) {
	t.Helper()
	side = twoMachines(t)
	for _, args := range [][]string{
		{"-n", machineNS, "addr", "add", machineAddress6 + "/64", "dev", "tproxy0", "nodad"},
		{"-n", machineNS, "-6", "route", "add", "default", "via", gatewayAddress6},
		{"-n", networkNS, "addr", "add", gatewayAddress6 + "/64", "dev", "tproxy1", "nodad"},
		{"-n", networkNS, "addr", "add", testDestination6 + "/128", "dev", "lo", "nodad"},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Skipf("skipping, IPv6 is not available: ip %s: %s: %v", strings.Join(args, " "), bytes.TrimSpace(out), err)
		}
	}
	return side
}

// serveDestination6 is the IPv6 test destination, answering for real over TCP and UDP.
func serveDestination6(t *testing.T) {
	ln, err := net.Listen("tcp6", testDestinationAddr6)
	if err != nil {
		t.Fatalf("failed to listen on %s: %v", testDestinationAddr6, err)
	}
	defer ln.Close()
	go serveGreeting(ln)
	pc, err := net.ListenPacket("udp6", testDestinationUDP6)
	if err != nil {
		t.Fatalf("failed to listen for UDP on %s: %v", testDestinationUDP6, err)
	}
	defer pc.Close()
	go serveGreetingPacket(pc)

	serveUntilDone()
}

// dialDirect6 is the machine whose IPv6 traffic is captured, see dialDirect and sendDirect.
func dialDirect6(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)
	trackFlows(t)
	runTProxy(t, testOptions{UDP: true, Verbose: true})

	conn := dialDestination(t, testDestinationAddr6)
	if seen := greetedEcho(t, conn); seen == conn.LocalAddr().String() {
		t.Fatalf("the destination saw the client itself at %s, the connection was not captured", seen)
	}

	socket, err := net.ListenUDP("udp6", nil)
	if err != nil {
		t.Fatalf("failed to open the socket of the client: %v", err)
	}
	defer socket.Close()
	own := net.JoinHostPort(machineAddress6, strconv.Itoa(socket.LocalAddr().(*net.UDPAddr).Port))
	seen := greetedPacket(t, socket, testDestinationUDP6, []byte("hello-direct-6"))
	if seen == own {
		t.Fatalf("the destination saw the client itself at %s, the datagram was not captured", seen)
	}
	t.Logf("the client is %s, the destination was reached from %s", own, seen)
}

// twoMachines builds the network of the test and returns how a side of the test is started in it.
func twoMachines(t *testing.T) (side func(ns, role string) *exec.Cmd) {
	t.Helper()
	requirePrivileges(t)
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skipf("skipping, the ip command is required: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("failed to find the test binary: %v", err)
	}

	ip := func(args ...string) error {
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			t.Logf("ip %s: %s: %v", strings.Join(args, " "), bytes.TrimSpace(out), err)
		}
		return err
	}
	remove := func() {
		for _, ns := range []string{machineNS, networkNS} {
			_ = exec.Command("ip", "netns", "del", ns).Run()
		}
	}
	// A run that was killed leaves its namespaces behind.
	remove()
	if err := ip("netns", "add", machineNS); err != nil {
		t.Skip("skipping, network namespaces are not available")
	}
	t.Cleanup(remove)

	for _, args := range [][]string{
		{"netns", "add", networkNS},
		{"link", "add", "tproxy0", "netns", machineNS, "type", "veth", "peer", "name", "tproxy1", "netns", networkNS},
		{"-n", machineNS, "link", "set", "lo", "up"},
		{"-n", machineNS, "link", "set", "tproxy0", "up"},
		{"-n", machineNS, "addr", "add", machineAddress + "/30", "dev", "tproxy0"},
		{"-n", machineNS, "route", "add", "default", "via", gatewayAddress},
		{"-n", networkNS, "link", "set", "lo", "up"},
		{"-n", networkNS, "link", "set", "tproxy1", "up"},
		{"-n", networkNS, "addr", "add", gatewayAddress + "/30", "dev", "tproxy1"},
		{"-n", networkNS, "addr", "add", testDestination + "/32", "dev", "lo"},
	} {
		if err := ip(args...); err != nil {
			t.Fatal("failed to set up the network of the test")
		}
	}

	name := t.Name()
	return func(ns, role string) *exec.Cmd {
		cmd := exec.Command("ip", "netns", "exec", ns, self, "-test.run=^"+name+"$", "-test.v")
		cmd.Env = append(os.Environ(), sideEnv+"="+role)
		return cmd
	}
}

// runSides starts the side that serves, runs the other one once the first says it is ready, and lets the first one finish after that. Both have to pass.
func runSides(t *testing.T, serving, driving *exec.Cmd) {
	t.Helper()
	finish := startSide(t, serving)
	out, err := driving.CombinedOutput()
	t.Logf("the other side:\n%s", out)
	if err != nil {
		t.Errorf("the other side failed: %v", err)
	}
	finish()
}

// startSide starts a side that serves and returns once it says it is ready, with what lets it finish, which fails the test when the side fails.
func startSide(t *testing.T, serving *exec.Cmd) (finish func()) {
	t.Helper()

	// The side that serves runs until its input is closed.
	stdin, err := serving.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdout, err := serving.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	serving.Stderr = serving.Stdout
	if err := serving.Start(); err != nil {
		t.Fatalf("failed to start the side that serves: %v", err)
	}

	var output bytes.Buffer
	ready := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		reader := bufio.NewReader(stdout)
		announced := false
		for {
			line, err := reader.ReadString('\n')
			output.WriteString(line)
			if !announced && strings.Contains(line, sideReady) {
				announced = true
				close(ready)
			}
			if err != nil {
				return
			}
		}
	}()
	finish = func() {
		stdin.Close()
		select {
		case <-exited:
		case <-time.After(30 * time.Second):
			_ = serving.Process.Kill()
			<-exited
		}
		err := serving.Wait()
		t.Logf("the side that serves:\n%s", output.Bytes())
		if err != nil {
			t.Errorf("the side that serves failed: %v", err)
		}
	}

	select {
	case <-ready:
	case <-exited:
		finish()
		t.Fatal("the side that serves stopped before it was ready")
	case <-time.After(30 * time.Second):
		finish()
		t.Fatal("the side that serves was not ready in time")
	}
	return finish
}

// serveUntilDone tells the test that the other side can start, and returns when the other side is done.
func serveUntilDone() {
	os.Stdout.WriteString(sideReady + "\n")
	io.Copy(io.Discard, os.Stdin)
}

// serveGreeting greets every connection with the address the connection comes from, and echoes what it receives after that.
func serveGreeting(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			if _, err := io.WriteString(conn, conn.RemoteAddr().String()+"\n"); err != nil {
				return
			}
			io.Copy(conn, conn)
		}()
	}
}

// greetedEcho reads the greeting of serveGreeting, the address the server saw the connection come from, and sends a payload larger than the buffers of the path through the echo behind it.
func greetedEcho(t *testing.T, conn net.Conn) (seen string) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	reader := bufio.NewReader(conn)
	seen, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("the server did not answer: %v", err)
	}

	payload := bytes.Repeat([]byte("0123456789abcdef"), 16*1024) // 256 KiB
	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		writeErr <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, got); err != nil {
		t.Fatalf("failed to read the echo: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("failed to write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the echo is not what was sent")
	}
	return strings.TrimSpace(seen)
}

// serveDestination is the test destination, answering for real.
func serveDestination(t *testing.T) {
	ln, err := net.Listen("tcp", testDestinationAddr)
	if err != nil {
		t.Fatalf("failed to listen on %s: %v", testDestinationAddr, err)
	}
	defer ln.Close()
	go serveGreeting(ln)

	serveUntilDone()
}

// dialDirect is the machine whose traffic is captured. Its connection reaches the destination either way, with or without the proxy, what tells them apart is the address the destination sees: the one of the client when the connection was left alone, and the one of the socket the proxy opened for it when it was captured and forwarded. A connection of the proxy that is captured in turn never arrives at all.
func dialDirect(t *testing.T) {
	requirePrivileges(t)
	runTProxy(t, testOptions{Verbose: true})

	conn := dialDestination(t, testDestinationAddr)
	seen := greetedEcho(t, conn)
	if seen == conn.LocalAddr().String() {
		t.Fatalf("the destination saw the client itself at %s, the connection was not captured", seen)
	}
	t.Logf("the client is %s, the destination was reached from %s", conn.LocalAddr(), seen)
}

// refusingDialer refuses every connection.
type refusingDialer struct{}

func (refusingDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("the handler dials nothing")
}

// dialDirectSniffed is the machine whose traffic is captured, see TestE2EDirectSniffed.
func dialDirectSniffed(t *testing.T) {
	requirePrivileges(t)
	runTProxy(t, testOptions{Dialer: refusingDialer{}, Verbose: true, Rules: parseRules(
		passOutside(testDestination+"/32")+",@local",
		"pass:ssh",
		"tcp",
	)})
	requireRedirectionInstalled(t)

	hello := []byte("SSH-2.0-tproxy-e2e\r\n")
	conn := dialDestination(t, testDestinationAddr)
	if _, err := conn.Write(hello); err != nil {
		t.Fatalf("failed to send the version of SSH: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReader(conn)
	seen, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("the destination did not answer: %v", err)
	}
	if seen = strings.TrimSpace(seen); seen == conn.LocalAddr().String() {
		t.Fatalf("the destination saw the client itself at %s, the connection was not captured", seen)
	}
	got := make([]byte, len(hello))
	if _, err := io.ReadFull(reader, got); err != nil || !bytes.Equal(got, hello) {
		t.Fatalf("the destination echoed %q, %v, want the version of SSH", got, err)
	}
	t.Logf("the client is %s, the destination was reached from %s", conn.LocalAddr(), seen)

	// A connection of another protocol goes to the handler, whose Dialer refuses it.
	other := dialDestination(t, testDestinationAddr)
	other.Write([]byte("hello-other"))
	other.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := other.Read(make([]byte, 1)); err == nil {
		t.Fatalf("the connection the handler cannot dial was answered with %d bytes", n)
	}
}

// dialBeforeProxy is the machine whose traffic is captured, with a connection that is older than the proxy.
func dialBeforeProxy(t *testing.T) {
	requirePrivileges(t)

	older := dialDestination(t, testDestinationAddr)
	if seen := greetedEcho(t, older); seen != older.LocalAddr().String() {
		t.Fatalf("the destination saw %s before the proxy started, the client is %s", seen, older.LocalAddr())
	}

	runTProxy(t, testOptions{Verbose: true})

	// The connection still reaches the destination it was opened to, the proxy never saw it open and could not carry it on.
	if err := echo(older, []byte("hello-after")); err != nil {
		t.Fatalf("the connection that was open before the proxy started broke: %v", err)
	}

	// A new one is captured.
	conn := dialDestination(t, testDestinationAddr)
	if seen := greetedEcho(t, conn); seen == conn.LocalAddr().String() {
		t.Fatalf("the destination saw the client itself at %s, the new connection was not captured", seen)
	}
	if err := echo(older, []byte("hello-again")); err != nil {
		t.Fatalf("the connection that was open before the proxy started broke: %v", err)
	}
}

// serveInbound is the machine whose traffic is captured, serving the clients of the network while it is.
func serveInbound(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd, Verbose: true})

	ln, err := net.Listen("tcp", machineServerAddr)
	if err != nil {
		t.Fatalf("failed to listen on %s: %v", machineServerAddr, err)
	}
	defer ln.Close()
	go serveGreeting(ln)

	// What a program of the machine opens to the address of the client is captured all the while.
	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("hello-tproxy"))
	expectDestination(t, fwd.destinations, testDestinationAddr)

	serveUntilDone()

	// The proxy was never asked to forward what the server answered.
	expectNoDestination(t, fwd.destinations, 0)
}

// dialInbound is the client on the network. Its connection only comes up when the answers of the server reach it the way the server sent them, and the server then sees it at its own address.
func dialInbound(t *testing.T) {
	dialer := net.Dialer{
		Timeout:   10 * time.Second,
		LocalAddr: &net.TCPAddr{IP: net.ParseIP(testDestination)},
	}
	conn, err := dialer.Dial("tcp", machineServerAddr)
	if err != nil {
		t.Fatalf("failed to connect to the server of the machine: %v", err)
	}
	defer conn.Close()

	if seen := greetedEcho(t, conn); seen != conn.LocalAddr().String() {
		t.Fatalf("the server saw the client at %s, the client is %s", seen, conn.LocalAddr())
	}
	t.Logf("the server of the machine answered the client at %s", conn.LocalAddr())
}

// trackFlows makes the kernel keep track of the flows of the machine whether the proxy runs or not, the way the firewall of a machine does and a namespace that was just made does not: the kernel only tracks the flows while a rule asks for it.
func trackFlows(t *testing.T) {
	t.Helper()
	out, err := exec.Command("iptables", "-w", "-A", "OUTPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "ACCEPT").CombinedOutput()
	if err != nil {
		t.Fatalf("failed to add a rule that tracks the flows: %s: %v", bytes.TrimSpace(out), err)
	}
	// The IPv6 flows as well, where there is ip6tables.
	if _, err := exec.LookPath("ip6tables"); err == nil {
		_ = exec.Command("ip6tables", "-w", "-A", "OUTPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "ACCEPT").Run()
	}
}

// serveGreetingPacket answers every datagram with the address the datagram comes from, and the datagram itself behind it.
func serveGreetingPacket(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		answer := append([]byte(from.String()+"\n"), buf[:n]...)
		if _, err := pc.WriteTo(answer, from); err != nil {
			return
		}
	}
}

// greetedPacket sends a datagram to a serveGreetingPacket and returns the address the server saw it come from. The answer has to come from the address the datagram was sent to. A datagram may be lost, it is sent again like a client would.
func greetedPacket(t *testing.T, socket *net.UDPConn, server string, payload []byte) (seen string) {
	t.Helper()
	to, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		t.Fatalf("%q is not a UDP address: %v", server, err)
	}
	buf := make([]byte, 65535)
	for range 3 {
		if _, err := socket.WriteToUDP(payload, to); err != nil {
			t.Fatalf("failed to send the datagram to %s: %v", server, err)
		}
		socket.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			n, from, err := socket.ReadFromUDP(buf)
			if err != nil {
				if !isTimeout(err) {
					t.Fatalf("failed to read the answer of %s: %v", server, err)
				}
				break
			}
			seen, echoed, ok := bytes.Cut(buf[:n], []byte("\n"))
			if !ok || !bytes.Equal(echoed, payload) {
				// The answer to an earlier datagram.
				continue
			}
			if from.String() != server {
				t.Fatalf("the answer of %s came from %s", server, from)
			}
			return string(seen)
		}
	}
	t.Fatalf("no answer to the datagram sent to %s", server)
	return ""
}

// testDestinationOtherUDP is a second port of the test destination.
const testDestinationOtherUDP = "1.2.3.4:9054"

// servePacketDestination is the test destination for the datagrams, answering for real on two ports.
func servePacketDestination(t *testing.T) {
	for _, address := range []string{testDestinationUDP, testDestinationOtherUDP} {
		pc, err := net.ListenPacket("udp", address)
		if err != nil {
			t.Fatalf("failed to listen for UDP on %s: %v", address, err)
		}
		defer pc.Close()
		go serveGreetingPacket(pc)
	}

	serveUntilDone()
}

// sendDirect is the machine whose datagrams are captured. They reach the destination either way, what tells a captured flow apart is the address the destination sees: a socket the proxy opened, not the one of the client. oneSocket says whether the proxy sends everything a socket of a client sends through the same socket.
func sendDirect(t *testing.T, opts testOptions, oneSocket bool) {
	requirePrivileges(t)
	requireUDPSupport(t)
	trackFlows(t)
	stop := runTProxy(t, opts)

	socket, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatalf("failed to open the socket of the client: %v", err)
	}
	defer socket.Close()
	own := net.JoinHostPort(machineAddress, strconv.Itoa(socket.LocalAddr().(*net.UDPAddr).Port))

	seen := greetedPacket(t, socket, testDestinationUDP, []byte("hello-direct"))
	if seen == own {
		t.Fatalf("the destination saw the client itself at %s, the datagram was not captured", seen)
	}
	t.Logf("the client is %s, the destination was reached from %s", own, seen)

	// A datagram that does not fit into one packet of the network, the proxy sends it on in pieces and the answer comes back the same way.
	large := bytes.Repeat([]byte("0123456789abcdef"), 250) // 4000 bytes
	if again := greetedPacket(t, socket, testDestinationUDP, large); again != seen {
		t.Fatalf("the large datagram reached the destination from %s, the flow goes through %s", again, seen)
	}

	// The socket turns to another destination, which is how a program finds out what its address looks like from the outside.
	other := greetedPacket(t, socket, testDestinationOtherUDP, []byte("hello-other"))
	switch {
	case other == own:
		t.Fatalf("the other destination saw the client itself at %s, the datagram was not captured", other)
	case oneSocket && other != seen:
		t.Fatalf("the destinations saw the client at %s and at %s, want the same address", seen, other)
	case !oneSocket && other == seen:
		t.Fatalf("both destinations saw the client at %s, want a connection for each", seen)
	}
	if again := greetedPacket(t, socket, testDestinationUDP, []byte("hello-again")); again != seen {
		t.Fatalf("the destination saw the client at %s, then at %s", seen, again)
	}

	// Another socket of the machine is another client.
	second, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatalf("failed to open the second socket: %v", err)
	}
	defer second.Close()
	if third := greetedPacket(t, second, testDestinationUDP, []byte("hello-second")); third == seen || third == other {
		t.Fatalf("the destination saw two sockets of the machine at %s", third)
	}

	// The proxy stops and the socket goes on. The kernel would keep sending its datagrams to the relay for as long as the socket keeps the flow alive, they have to leave the machine the way they are instead.
	stop()
	for _, destination := range []string{testDestinationUDP, testDestinationOtherUDP} {
		if after := greetedPacket(t, socket, destination, []byte("hello-after")); after != own {
			t.Fatalf("%s saw %s after the proxy stopped, want the client itself at %s", destination, after, own)
		}
	}
}

// servePacketInbound is the machine whose datagrams are captured, serving the clients of the network while they are.
func servePacketInbound(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd, UDP: true, Verbose: true})

	pc, err := net.ListenPacket("udp", machineServerAddr)
	if err != nil {
		t.Fatalf("failed to listen for UDP on %s: %v", machineServerAddr, err)
	}
	defer pc.Close()
	go serveGreetingPacket(pc)

	// What a program of the machine sends to the address of the client is captured all the while.
	if answer := roundTripUDP(t, testDestinationUDP, []byte("hello-udp")); !bytes.Equal(answer, []byte("hello-udp")) {
		t.Fatalf("the answer is %q, want the echoed datagram", answer)
	}
	expectDestination(t, fwd.destinations, testDestinationUDP)

	serveUntilDone()

	// The proxy was never asked to forward what the server answered.
	expectNoDestination(t, fwd.destinations, 0)
}

// sendInbound is the client on the network. The answers of the server only reach it when they leave the machine the way the server sent them, and the server then sees the client at its own address.
func sendInbound(t *testing.T) {
	local, err := net.ResolveUDPAddr("udp4", testDestinationUDP)
	if err != nil {
		t.Fatalf("%q is not a UDP address: %v", testDestinationUDP, err)
	}
	socket, err := net.ListenUDP("udp4", local)
	if err != nil {
		t.Fatalf("failed to open the socket of the client on %s: %v", testDestinationUDP, err)
	}
	defer socket.Close()

	for _, payload := range [][]byte{
		[]byte("hello-server"),
		bytes.Repeat([]byte("0123456789abcdef"), 250), // 4000 bytes
		[]byte("hello-again"),
	} {
		if seen := greetedPacket(t, socket, machineServerAddr, payload); seen != testDestinationUDP {
			t.Fatalf("the server saw the client at %s, the client is %s", seen, testDestinationUDP)
		}
	}
	t.Logf("the server of the machine answered the client at %s", testDestinationUDP)
}
