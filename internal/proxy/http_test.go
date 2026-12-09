package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type dialFunc func(network, address string) (net.Conn, error)

func (f dialFunc) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	return f(network, address)
}

func TestHTTPDialer(t *testing.T) {
	client, server := net.Pipe()
	serverErr := make(chan error, 1)
	go func() {
		defer server.Close()
		request, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil {
			serverErr <- err
			return
		}
		if request.Method != http.MethodConnect || request.Host != "example.com:443" {
			serverErr <- errors.New("unexpected CONNECT request")
			return
		}
		if got := request.Header.Get("Proxy-Authorization"); got != "Basic dXNlcjpwYXNz" {
			serverErr <- errors.New("unexpected proxy authorization")
			return
		}
		if _, err := io.WriteString(server, "HTTP/1.1 200 Connection Established\r\n\r\nready"); err != nil {
			serverErr <- err
			return
		}
		payload := make([]byte, len("request"))
		if _, err := io.ReadFull(server, payload); err != nil {
			serverErr <- err
			return
		}
		if string(payload) != "request" {
			serverErr <- errors.New("unexpected tunnel payload")
			return
		}
		_, err = io.WriteString(server, "response")
		serverErr <- err
	}()

	forward := dialFunc(func(network, address string) (net.Conn, error) {
		if network != "tcp" || address != "proxy.example:8080" {
			return nil, errors.New("unexpected proxy address")
		}
		return client, nil
	})
	dialer := &httpDialer{
		proxy:   "proxy.example:8080",
		auth:    "dXNlcjpwYXNz",
		forward: forward,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()

	prefetched := make([]byte, len("ready"))
	if _, err := io.ReadFull(conn, prefetched); err != nil {
		t.Fatalf("failed to read prefetched payload: %v", err)
	}
	if string(prefetched) != "ready" {
		t.Fatalf("prefetched payload = %q, want %q", prefetched, "ready")
	}
	if _, err := io.WriteString(conn, "request"); err != nil {
		t.Fatalf("failed to write tunnel payload: %v", err)
	}
	response := make([]byte, len("response"))
	if _, err := io.ReadFull(conn, response); err != nil {
		t.Fatalf("failed to read tunnel payload: %v", err)
	}
	if string(response) != "response" {
		t.Fatalf("tunnel payload = %q, want %q", response, "response")
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("proxy server: %v", err)
	}
}

func TestHTTPDialerRefused(t *testing.T) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		_, _ = http.ReadRequest(bufio.NewReader(server))
		_, _ = io.WriteString(server, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
	}()

	dialer := &httpDialer{
		proxy: "proxy.example:8080",
		forward: dialFunc(func(_, _ string) (net.Conn, error) {
			return client, nil
		}),
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", "example.com:443")
	if err == nil {
		conn.Close()
		t.Fatal("DialContext should fail when the proxy refuses CONNECT")
	}
	if !strings.Contains(err.Error(), "407 Proxy Authentication Required") {
		t.Fatalf("DialContext error = %q", err)
	}
}

// TestHTTPDialerDefaultPort checks that a proxy given without a port is
// reached on the port of the protocol.
func TestHTTPDialerDefaultPort(t *testing.T) {
	for rawURL, want := range map[string]string{
		"http://proxy.example":      "proxy.example:80",
		"http://proxy.example:8080": "proxy.example:8080",
		"http://[2001:db8::1]":      "[2001:db8::1]:80",
		"http://[2001:db8::1]:3128": "[2001:db8::1]:3128",
	} {
		var dialed string
		forward := dialFunc(func(network, address string) (net.Conn, error) {
			dialed = address
			return nil, errors.New("stop here")
		})
		dialer, err := NewDialer(rawURL, forward)
		if err != nil {
			t.Fatalf("NewDialer(%q): %v", rawURL, err)
		}
		if _, err := dialer.DialContext(context.Background(), "tcp", "example.com:443"); err == nil {
			t.Fatalf("DialContext through %q should fail", rawURL)
		}
		if dialed != want {
			t.Errorf("the proxy %q was dialed at %q, want %q", rawURL, dialed, want)
		}
	}
}

// TestBufferedConnCloseWrite checks that the end of the data of a client can
// be passed on through a connection that holds bytes the proxy sent early.
func TestBufferedConnCloseWrite(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	serverErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		if _, err := http.ReadRequest(reader); err != nil {
			serverErr <- err
			return
		}
		// The first bytes of the destination come right behind the response.
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\nearly"); err != nil {
			serverErr <- err
			return
		}
		// The answer is only sent once the request is complete.
		request, err := io.ReadAll(reader)
		if err != nil {
			serverErr <- err
			return
		}
		_, err = io.WriteString(conn, " answer to "+string(request))
		serverErr <- err
	}()

	dialer, err := NewDialer("http://"+ln.Addr().String(), &net.Dialer{})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Wait for the early bytes, the connection is only wrapped when they
	// arrived together with the response.
	first := make([]byte, len("early"))
	if _, err := io.ReadFull(conn, first); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if _, err := io.WriteString(conn, "request"); err != nil {
		t.Fatalf("WriteString: %v", err)
	}
	half, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("%T cannot be half closed", conn)
	}
	if err := half.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	rest, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if got := string(first) + string(rest); got != "early answer to request" {
		t.Fatalf("the client received %q", got)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("the proxy failed: %v", err)
	}
}
