package e2e

import (
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
)

// The test of a gateway adds a third namespace to those of twoMachines: the client namespace is a machine of a network behind the machine namespace, which routes its traffic to the network namespace like a router does. The machine captures the traffic it routes for the client.
const (
	clientNS = "tproxy-e2e-client"

	// clientAddress is the client behind the machine, and machineLANAddress the address of the machine on the network of the client, its gateway.
	clientAddress     = "203.0.113.2"
	machineLANAddress = "203.0.113.1"

	// machineLANServerAddr is where the machine serves the clients of the network behind it.
	machineLANServerAddr = machineLANAddress + ":7003"

	// clientAddress6 and machineLANAddress6 are the IPv6 addresses of the client and of the machine on the network of the client.
	clientAddress6     = "2001:db8:300::2"
	machineLANAddress6 = "2001:db8:300::1"
)

// TestE2EGateway checks that a gateway captures the TCP connections and the UDP datagrams the machine routes for a client behind it, through the listener and both kinds of UDP sockets, and that it leaves alone a connection the client opens to the machine itself.
func TestE2EGateway(t *testing.T) {
	switch os.Getenv(sideEnv) {
	case "destination":
		serveGatewayDestination(t)
		return
	case "machine":
		serveGateway(t)
		return
	case "client":
		dialThroughGateway(t)
		return
	}

	side := threeMachines(t)
	finish := startSide(t, side(networkNS, "destination"))
	defer finish()
	runSides(t, side(machineNS, "machine"), side(clientNS, "client"))
}

// TestE2EGateway6 is TestE2EGateway for the IPv6 traffic, which the backend redirects to an IPv6 address of the interface it arrives on.
func TestE2EGateway6(t *testing.T) {
	switch os.Getenv(sideEnv) {
	case "destination":
		serveDestination6(t)
		return
	case "machine":
		serveGateway(t)
		return
	case "client":
		dialThroughGateway6(t)
		return
	}

	side := threeMachines6(t)
	finish := startSide(t, side(networkNS, "destination"))
	defer finish()
	runSides(t, side(machineNS, "machine"), side(clientNS, "client"))
}

// threeMachines6 is threeMachines with IPv6 addresses as well, as twoMachines6 gives them.
func threeMachines6(t *testing.T) (side func(ns, role string) *exec.Cmd) {
	t.Helper()
	side = threeMachines(t)
	for _, args := range [][]string{
		{"-n", machineNS, "addr", "add", machineAddress6 + "/64", "dev", "tproxy0", "nodad"},
		{"-n", machineNS, "-6", "route", "add", "default", "via", gatewayAddress6},
		{"-n", machineNS, "addr", "add", machineLANAddress6 + "/64", "dev", "tproxy2", "nodad"},
		{"-n", networkNS, "addr", "add", gatewayAddress6 + "/64", "dev", "tproxy1", "nodad"},
		{"-n", networkNS, "addr", "add", testDestination6 + "/128", "dev", "lo", "nodad"},
		{"-n", networkNS, "-6", "route", "add", "2001:db8:300::/64", "via", machineAddress6},
		{"-n", clientNS, "addr", "add", clientAddress6 + "/64", "dev", "tproxy3", "nodad"},
		{"-n", clientNS, "-6", "route", "add", "default", "via", machineLANAddress6},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Skipf("skipping, IPv6 is not available: ip %v: %s: %v", args, out, err)
		}
	}
	if out, err := exec.Command("ip", "netns", "exec", machineNS, "sysctl", "-w", "net.ipv6.conf.all.forwarding=1").CombinedOutput(); err != nil {
		t.Fatalf("failed to turn the IPv6 forwarding of the machine on: %s: %v", out, err)
	}
	return side
}

// dialThroughGateway6 is dialThroughGateway over IPv6.
func dialThroughGateway6(t *testing.T) {
	conn := dialDestination(t, testDestinationAddr6)
	defer conn.Close()
	if seen := greetedEcho(t, conn); hostOf(t, seen) != machineAddress6 {
		t.Fatalf("the destination saw the connection of the client come from %s, want the machine at %s: it was not captured", seen, machineAddress6)
	}

	socket, err := net.ListenUDP("udp6", nil)
	if err != nil {
		t.Fatalf("failed to open the socket of the client: %v", err)
	}
	defer socket.Close()
	for range 2 {
		if seen := greetedPacket(t, socket, testDestinationUDP6, []byte("hello-gateway-6")); hostOf(t, seen) != machineAddress6 {
			t.Fatalf("%s saw the datagram of the client come from %s, want the machine at %s: it was not captured", testDestinationUDP6, seen, machineAddress6)
		}
	}
}

// threeMachines builds the network of twoMachines with a client behind the machine, see clientNS, and returns how a side of the test is started in it.
func threeMachines(t *testing.T) (side func(ns, role string) *exec.Cmd) {
	t.Helper()
	side = twoMachines(t)
	remove := func() { _ = exec.Command("ip", "netns", "del", clientNS).Run() }
	remove()
	for _, args := range [][]string{
		{"netns", "add", clientNS},
		{"link", "add", "tproxy2", "netns", machineNS, "type", "veth", "peer", "name", "tproxy3", "netns", clientNS},
		{"-n", machineNS, "link", "set", "tproxy2", "up"},
		{"-n", machineNS, "addr", "add", machineLANAddress + "/24", "dev", "tproxy2"},
		{"-n", clientNS, "link", "set", "lo", "up"},
		{"-n", clientNS, "link", "set", "tproxy3", "up"},
		{"-n", clientNS, "addr", "add", clientAddress + "/24", "dev", "tproxy3"},
		{"-n", clientNS, "route", "add", "default", "via", machineLANAddress},
		// What the machine lets through reaches the network from the client itself.
		{"-n", networkNS, "route", "add", "203.0.113.0/24", "via", machineAddress},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			remove()
			t.Fatalf("failed to set up the network of the test: ip %v: %s: %v", args, out, err)
		}
	}
	t.Cleanup(remove)
	// The machine routes the traffic of the client, as a gateway does already before it is captured.
	if out, err := exec.Command("ip", "netns", "exec", machineNS, "sysctl", "-w", "net.ipv4.ip_forward=1").CombinedOutput(); err != nil {
		t.Fatalf("failed to turn the forwarding of the machine on: %s: %v", out, err)
	}
	return side
}

// serveGatewayDestination is the test destination, answering for real over TCP and over UDP on two ports.
func serveGatewayDestination(t *testing.T) {
	ln, err := net.Listen("tcp", testDestinationAddr)
	if err != nil {
		t.Fatalf("failed to listen on %s: %v", testDestinationAddr, err)
	}
	defer ln.Close()
	go serveGreeting(ln)
	servePacketDestination(t)
}

// serveGateway is the machine, the gateway of the client, whose rules capture all of its TCP traffic and all of its UDP traffic, that to the port of testDestinationUDP through a socket of its own. It serves the client itself on machineLANServerAddr as well.
func serveGateway(t *testing.T) {
	requirePrivileges(t)
	requireUDPSupport(t)

	ln, err := net.Listen("tcp", machineLANServerAddr)
	if err != nil {
		t.Fatalf("failed to listen on %s: %v", machineLANServerAddr, err)
	}
	defer ln.Close()
	go serveGreeting(ln)

	_, port, _ := net.SplitHostPort(testDestinationUDP)
	runTProxy(t, testOptions{Gateway: true, Verbose: true, Rules: parseRules("udp->"+port, "tcp", "udp")})
	serveUntilDone()
}

// dialThroughGateway is the client behind the machine. Its traffic reaches the destination either way, what tells a captured flow apart is the address the destination sees: the machine's, which the proxy connects from, and not the client's, which the machine routes. The answers have to come back from the address the client sent to.
func dialThroughGateway(t *testing.T) {
	conn := dialDestination(t, testDestinationAddr)
	defer conn.Close()
	if seen := greetedEcho(t, conn); hostOf(t, seen) != machineAddress {
		t.Fatalf("the destination saw the connection of the client come from %s, want the machine at %s: it was not captured", seen, machineAddress)
	}

	socket, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatalf("failed to open the socket of the client: %v", err)
	}
	defer socket.Close()
	for _, destination := range []string{testDestinationUDP, testDestinationOtherUDP, testDestinationUDP} {
		if seen := greetedPacket(t, socket, destination, []byte("hello-gateway")); hostOf(t, seen) != machineAddress {
			t.Fatalf("%s saw the datagram of the client come from %s, want the machine at %s: it was not captured", destination, seen, machineAddress)
		}
	}

	// The machine itself is no destination the machine routes to.
	own, err := net.Dial("tcp", machineLANServerAddr)
	if err != nil {
		t.Fatalf("failed to connect to the machine at %s: %v", machineLANServerAddr, err)
	}
	defer own.Close()
	if seen := greetedEcho(t, own); seen != own.LocalAddr().String() {
		t.Fatalf("the machine saw the client at %s, the client is %s: the connection was captured", seen, own.LocalAddr())
	}
}

// hostOf returns the host of address, a host and a port.
func hostOf(t *testing.T, address string) string {
	t.Helper()
	host, port, err := net.SplitHostPort(address)
	if _, perr := strconv.Atoi(port); err != nil || perr != nil {
		t.Fatalf("%q is not an address with a port", address)
	}
	return host
}
