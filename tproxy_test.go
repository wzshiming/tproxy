package tproxy

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	// testDestination is the only address the end to end tests redirect, the
	// traffic of the machine has to keep flowing while they run. Nothing
	// listens on it, so a connection to it only succeeds when it is redirected.
	testDestination     = "1.2.3.4"
	testDestinationAddr = "1.2.3.4:8080"
)

func TestNormalizeCIDR(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{"10.0.0.0/8", "10.0.0.0/8"},
		{"10.1.2.3/8", "10.0.0.0/8"},
		{"1.2.3.4", "1.2.3.4/32"},
		{"::1", "::1/128"},
		{"fd00::/8", "fd00::/8"},
	} {
		got, err := normalizeCIDR(test.input)
		if err != nil {
			t.Errorf("normalizeCIDR(%q): %v", test.input, err)
			continue
		}
		if got != test.want {
			t.Errorf("normalizeCIDR(%q) = %q, want %q", test.input, got, test.want)
		}
	}

	for _, input := range []string{"", "not an ip", "1.2.3.4/33", "8.8.8.8; rm -rf /"} {
		if _, err := normalizeCIDR(input); err == nil {
			t.Errorf("normalizeCIDR(%q) should have failed", input)
		}
	}
}

func TestCheckRedirect(t *testing.T) {
	for _, test := range []struct {
		name     string
		snetPort int
		dnsPort  int
		dnsHost  string
		wantErr  bool
	}{
		{name: "tcp only", snetPort: 1080},
		{name: "with dns", snetPort: 1080, dnsPort: 1053, dnsHost: "8.8.8.8"},
		{name: "lowest ports", snetPort: 1, dnsPort: 1, dnsHost: "1.1.1.1"},
		{name: "highest ports", snetPort: 65535, dnsPort: 65535, dnsHost: "8.8.8.8"},
		{name: "no port", wantErr: true},
		{name: "negative proxy port", snetPort: -1, wantErr: true},
		{name: "port out of range", snetPort: 65536, wantErr: true},
		{name: "negative dns port", snetPort: 1080, dnsPort: -1, wantErr: true},
		{name: "dns port out of range", snetPort: 1080, dnsPort: 65536, dnsHost: "8.8.8.8", wantErr: true},
		{name: "dns without host", snetPort: 1080, dnsPort: 1053, wantErr: true},
		{name: "dns host is not an ip", snetPort: 1080, dnsPort: 1053, dnsHost: "dns.example.com", wantErr: true},
		{name: "dns host is not ipv4", snetPort: 1080, dnsPort: 1053, dnsHost: "2001:4860:4860::8888", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := checkRedirect(test.snetPort, test.dnsPort, test.dnsHost)
			if (err != nil) != test.wantErr {
				t.Fatalf("checkRedirect(%d, %d, %q) = %v", test.snetPort, test.dnsPort, test.dnsHost, err)
			}
		})
	}
}

func TestNewTProxyRejectsInvalidBypassRoute(t *testing.T) {
	if _, err := NewTProxy([]string{"8.8.8.8; invalid"}); err == nil {
		t.Fatal("NewTProxy should reject an invalid bypass route")
	}
}

func TestWhitelistCIDR(t *testing.T) {
	for _, cidr := range whitelistCIDR {
		got, err := normalizeCIDR(cidr)
		if err != nil {
			t.Errorf("%q: %v", cidr, err)
			continue
		}
		if got != cidr {
			t.Errorf("%q is not in its canonical form, want %q", cidr, got)
		}
	}
}

func TestBypassAllExcept(t *testing.T) {
	routes := bypassAllExcept(t, testDestination)
	if len(routes) != 32 {
		t.Fatalf("bypassAllExcept returned %d routes, want 32", len(routes))
	}

	networks := make([]*net.IPNet, 0, len(routes))
	for _, route := range routes {
		if got, err := normalizeCIDR(route); err != nil || got != route {
			t.Fatalf("%q is not a canonical CIDR, %q %v", route, got, err)
		}
		_, ipNet, _ := net.ParseCIDR(route)
		if ipNet.Contains(net.ParseIP(testDestination)) {
			t.Fatalf("%s covers the destination of the test", route)
		}
		networks = append(networks, ipNet)
	}

	for _, address := range []string{"0.0.0.0", "1.2.3.3", "1.2.3.5", "8.8.8.8", "255.255.255.255"} {
		covered := false
		for _, ipNet := range networks {
			if ipNet.Contains(net.ParseIP(address)) {
				covered = true
				break
			}
		}
		if !covered {
			t.Fatalf("%s is redirected by the test", address)
		}
	}
}

// requirePrivileges skips the test when the rules of the system cannot be
// changed, either because the privileges are missing or because the platform
// support is not installed.
func requirePrivileges(t *testing.T) {
	t.Helper()
	if err := CheckPrivileges(); err != nil {
		t.Skipf("skipping, %v", err)
	}
}

// bypassAllExcept returns the routes that cover every IPv4 address but the
// given one, they are the sibling network of the address at every prefix
// length.
func bypassAllExcept(t *testing.T, address string) []string {
	t.Helper()
	ip := net.ParseIP(address).To4()
	if ip == nil {
		t.Fatalf("%q is not an IPv4 address", address)
	}

	value := binary.BigEndian.Uint32(ip)
	routes := make([]string, 0, 32)
	for bits := 1; bits <= 32; bits++ {
		flipped := uint32(1) << (32 - bits)
		network := make(net.IP, net.IPv4len)
		binary.BigEndian.PutUint32(network, (value^flipped)&^(flipped-1))
		routes = append(routes, fmt.Sprintf("%s/%d", network, bits))
	}
	return routes
}

// startEchoServer starts a TCP server that sends back everything it receives.
func startEchoServer(t *testing.T, addr string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("failed to start the echo server on %s: %v", addr, err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return ln
}

// startRedirectedProxy starts a proxy that reports the address every accepted
// connection was originally meant for and echoes the payload back, so no
// upstream connection is needed to run the test.
func startRedirectedProxy(t *testing.T, destinations chan<- string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", ListenAddr)
	if err != nil {
		t.Fatalf("failed to start the proxy: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()

				dst, err := originalDestination(conn.(*net.TCPConn))
				if err != nil {
					t.Logf("failed to get the original destination: %v", err)
					return
				}
				destinations <- dst.String()
				io.Copy(conn, conn)
			}()
		}
	}()
	return ln
}

func portOf(t *testing.T, addr net.Addr) int {
	t.Helper()
	_, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		t.Fatalf("failed to split %s: %v", addr, err)
	}
	number, err := strconv.Atoi(port)
	if err != nil {
		t.Fatalf("failed to parse the port of %s: %v", addr, err)
	}
	return number
}

func echo(t *testing.T, conn net.Conn, message string) string {
	t.Helper()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, message); err != nil {
		t.Fatalf("failed to write: %v", err)
	}
	buf := make([]byte, len(message))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("failed to read the echo: %v", err)
	}
	return string(buf)
}

// TestRedirect checks that a connection to an address that is not bypassed
// ends up at the local proxy, and that the proxy can tell where the client
// wanted to go.
func TestRedirect(t *testing.T) {
	requirePrivileges(t)

	destinations := make(chan string, 1)
	proxy := startRedirectedProxy(t, destinations)

	tp, err := NewTProxy(bypassAllExcept(t, testDestination))
	if err != nil {
		t.Fatalf("NewTProxy: %v", err)
	}
	defer tp.Close()

	if err := tp.Redirect(portOf(t, proxy.Addr()), 0, ""); err != nil {
		t.Fatalf("Redirect: %v", err)
	}

	// Nothing listens on this address, the connection only succeeds because it
	// is redirected to the proxy.
	conn, err := net.DialTimeout("tcp", testDestinationAddr, 10*time.Second)
	if err != nil {
		t.Fatalf("failed to dial %s: %v", testDestinationAddr, err)
	}
	defer conn.Close()

	if got := echo(t, conn, "hello-tproxy"); got != "hello-tproxy" {
		t.Fatalf("the echo returned %q", got)
	}

	select {
	case got := <-destinations:
		if got != testDestinationAddr {
			t.Fatalf("the proxy reported %q, want %q", got, testDestinationAddr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy did not report the original destination")
	}
}

// TestBypass checks that traffic to a bypassed address, the loopback interface
// in this case, is left alone.
func TestBypass(t *testing.T) {
	requirePrivileges(t)

	destinations := make(chan string, 1)
	proxy := startRedirectedProxy(t, destinations)
	server := startEchoServer(t, "127.0.0.1:0")

	tp, err := NewTProxy(bypassAllExcept(t, testDestination))
	if err != nil {
		t.Fatalf("NewTProxy: %v", err)
	}
	defer tp.Close()

	if err := tp.Redirect(portOf(t, proxy.Addr()), 0, ""); err != nil {
		t.Fatalf("Redirect: %v", err)
	}

	conn, err := net.DialTimeout("tcp", server.Addr().String(), 10*time.Second)
	if err != nil {
		t.Fatalf("failed to dial %s: %v", server.Addr(), err)
	}
	defer conn.Close()

	if got := echo(t, conn, "hello-loopback"); got != "hello-loopback" {
		t.Fatalf("the echo returned %q", got)
	}

	select {
	case got := <-destinations:
		t.Fatalf("the connection to %s was redirected to the proxy", got)
	default:
	}
}

// TestDialerBypass checks that the traffic the proxy makes on behalf of a
// client is not redirected to the proxy again.
func TestDialerBypass(t *testing.T) {
	requirePrivileges(t)

	destinations := make(chan string, 1)
	proxy := startRedirectedProxy(t, destinations)

	tp, err := NewTProxy(bypassAllExcept(t, testDestination))
	if err != nil {
		t.Fatalf("NewTProxy: %v", err)
	}
	defer tp.Close()

	if err := tp.Redirect(portOf(t, proxy.Addr()), 0, ""); err != nil {
		t.Fatalf("Redirect: %v", err)
	}

	dialer := &Dialer{
		Timeout: 5 * time.Second,
	}
	// Nothing listens on this address, a connection of the proxy has to fail
	// instead of being answered by the proxy.
	conn, err := dialer.Dial("tcp", testDestinationAddr)
	if err == nil {
		conn.Close()
		t.Fatal("the connection of the proxy was redirected to the proxy")
	}
	if strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("failed to mark the connection: %v", err)
	}
}

// TestLifecycle checks that the rules can be installed and removed again, and
// that removing them twice is not an error.
func TestLifecycle(t *testing.T) {
	requirePrivileges(t)

	tp, err := NewTProxy(bypassAllExcept(t, testDestination))
	if err != nil {
		t.Fatalf("NewTProxy: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer ln.Close()

	if err := tp.Redirect(portOf(t, ln.Addr()), 0, ""); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	if err := tp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := tp.Close(); err != nil {
		t.Fatalf("Close is not idempotent: %v", err)
	}
}
