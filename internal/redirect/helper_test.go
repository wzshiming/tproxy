package redirect

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

const (
	// testDestination is the only address the integration tests redirect, the traffic of the machine has to keep flowing while they run. Nothing listens on it, so a connection to it only succeeds when it is redirected.
	testDestination     = "1.2.3.4"
	testDestinationAddr = "1.2.3.4:8080"
)

// requirePrivileges skips the test when the rules of the system cannot be changed, either because the privileges are missing or because the platform support is not installed.
func requirePrivileges(t *testing.T) {
	t.Helper()
	if err := CheckPrivileges(); err != nil {
		t.Skipf("skipping, %v", err)
	}
}

// bypassAllExcept returns the routes that cover every IPv4 address but the given one, they are the sibling network of the address at every prefix length.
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

// onlyTestDestination returns the rules that redirect the TCP connections to testDestination alone to the local port to, those to every other address and to the machine itself are let through.
func onlyTestDestination(t *testing.T, to int) Rules {
	t.Helper()
	var dsts []netip.Prefix
	for _, route := range bypassAllExcept(t, testDestination) {
		dsts = append(dsts, netip.MustParsePrefix(route))
	}
	return Rules{{Network: TCP, Destinations: dsts, Local: true}, {Network: TCP, To: to}}
}

func TestBypassAllExcept(t *testing.T) {
	routes := bypassAllExcept(t, testDestination)
	if len(routes) != 32 {
		t.Fatalf("bypassAllExcept returned %d routes, want 32", len(routes))
	}

	networks := make([]*net.IPNet, 0, len(routes))
	for _, route := range routes {
		_, ipNet, err := net.ParseCIDR(route)
		if err != nil {
			t.Fatalf("%q is not a CIDR: %v", route, err)
		}
		if ipNet.String() != route {
			t.Fatalf("%q is not a canonical CIDR, want %q", route, ipNet)
		}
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

// startRedirectedProxy starts a proxy that reports the address every accepted connection was originally meant for and echoes the payload back, so no upstream connection is needed to run the test.
func startRedirectedProxy(t *testing.T, r Redirector, destinations chan<- string) net.Listener {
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

				dst, err := r.OriginalDestination(conn.(*net.TCPConn))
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

func testPortOf(t *testing.T, addr net.Addr) int {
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
