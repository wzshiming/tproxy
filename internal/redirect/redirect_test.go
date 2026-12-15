package redirect

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/tproxy/bypass"
	"github.com/wzshiming/tproxy/internal/mark"
)

// TestRedirect checks that a connection to an address that is not bypassed ends up at the local proxy, and that the proxy can tell where the client wanted to go.
func TestRedirect(t *testing.T) {
	requirePrivileges(t)

	r, err := New("", IPv4, mark.Mark{}, false)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer r.Close()

	destinations := make(chan string, 1)
	proxy := startRedirectedProxy(t, r, destinations)

	if err := r.Redirect(onlyTestDestination(t, testPortOf(t, proxy.Addr()))); err != nil {
		t.Fatalf("Redirect: %v", err)
	}

	// Nothing listens on this address, the connection only succeeds because it is redirected to the proxy.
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

// TestBypass checks that traffic to a bypassed address, the loopback interface in this case, is left alone.
func TestBypass(t *testing.T) {
	requirePrivileges(t)

	r, err := New("", IPv4, mark.Mark{}, false)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer r.Close()

	destinations := make(chan string, 1)
	proxy := startRedirectedProxy(t, r, destinations)
	server := startEchoServer(t, "127.0.0.1:0")

	if err := r.Redirect(onlyTestDestination(t, testPortOf(t, proxy.Addr()))); err != nil {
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

// TestDialerBypass checks that the traffic the proxy makes on behalf of a client is not redirected to the proxy again.
func TestDialerBypass(t *testing.T) {
	requirePrivileges(t)

	r, err := New("", IPv4, mark.Mark{}, false)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer r.Close()

	destinations := make(chan string, 1)
	proxy := startRedirectedProxy(t, r, destinations)

	if err := r.Redirect(onlyTestDestination(t, testPortOf(t, proxy.Addr()))); err != nil {
		t.Fatalf("Redirect: %v", err)
	}

	d := &bypass.Dialer{
		Timeout: 5 * time.Second,
	}
	// Nothing listens on this address, a connection of the proxy has to fail instead of being answered by the proxy.
	conn, err := d.DialContext(context.Background(), "tcp", testDestinationAddr)
	if err == nil {
		conn.Close()
		t.Fatal("the connection of the proxy was redirected to the proxy")
	}
	if strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("failed to mark the connection: %v", err)
	}
}

// TestLifecycle checks that the rules can be installed and removed again, and that removing them twice is not an error.
func TestLifecycle(t *testing.T) {
	requirePrivileges(t)

	r, err := New("", IPv4, mark.Mark{}, false)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer ln.Close()

	if err := r.Redirect(onlyTestDestination(t, testPortOf(t, ln.Addr()))); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close is not idempotent: %v", err)
	}
}
