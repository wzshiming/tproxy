package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestParseAddr(t *testing.T) {
	for _, test := range []struct {
		input    string
		wantHost string
		wantAddr string
		wantErr  bool
	}{
		{input: "8.8.8.8", wantHost: "8.8.8.8", wantAddr: "8.8.8.8:53"},
		{input: "8.8.8.8:5353", wantHost: "8.8.8.8", wantAddr: "8.8.8.8:5353"},
		{input: "2001:4860:4860::8888", wantHost: "2001:4860:4860::8888", wantAddr: "[2001:4860:4860::8888]:53"},
		{input: "[2001:4860:4860::8888]:5353", wantHost: "2001:4860:4860::8888", wantAddr: "[2001:4860:4860::8888]:5353"},
		{input: "dns.example.com", wantErr: true},
		{input: "", wantErr: true},
	} {
		host, addr, err := ParseAddr(test.input)
		if (err != nil) != test.wantErr {
			t.Errorf("ParseAddr(%q) = %v", test.input, err)
			continue
		}
		if err == nil && (host != test.wantHost || addr != test.wantAddr) {
			t.Errorf("ParseAddr(%q) = %q, %q, want %q, %q", test.input, host, addr, test.wantHost, test.wantAddr)
		}
	}
}

func TestExchangeUDP(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer server.Close()

	query := []byte("udp-query")
	response := []byte("udp-response")
	serverErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		n, addr, err := server.ReadFrom(buf)
		if err != nil {
			serverErr <- err
			return
		}
		if !bytes.Equal(buf[:n], query) {
			serverErr <- fmt.Errorf("received query %q, want %q", buf[:n], query)
			return
		}
		_, err = server.WriteTo(response, addr)
		serverErr <- err
	}()

	relay := Server{Upstream: server.LocalAddr().String(), Dialer: new(net.Dialer)}
	got, err := relay.Exchange(context.Background(), query)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if !bytes.Equal(got, response) {
		t.Fatalf("Exchange returned %q, want %q", got, response)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("upstream server: %v", err)
	}
}

func TestExchangeTCP(t *testing.T) {
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer server.Close()

	query := []byte("tcp-query")
	response := []byte("tcp-response")
	serverErr := make(chan error, 1)
	go func() {
		conn, err := server.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()

		header := make([]byte, 2)
		if _, err := io.ReadFull(conn, header); err != nil {
			serverErr <- err
			return
		}
		got := make([]byte, binary.BigEndian.Uint16(header))
		if _, err := io.ReadFull(conn, got); err != nil {
			serverErr <- err
			return
		}
		if !bytes.Equal(got, query) {
			serverErr <- fmt.Errorf("received query %q, want %q", got, query)
			return
		}

		binary.BigEndian.PutUint16(header, uint16(len(response)))
		if _, err := conn.Write(header[:1]); err != nil {
			serverErr <- err
			return
		}
		if _, err := conn.Write(append(header[1:], response...)); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	relay := Server{Upstream: server.Addr().String(), Dialer: new(net.Dialer), OverTCP: true}
	got, err := relay.Exchange(context.Background(), query)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if !bytes.Equal(got, response) {
		t.Fatalf("Exchange returned %q, want %q", got, response)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("upstream server: %v", err)
	}
}

func TestExchangeTCPRejectsOversizedQuery(t *testing.T) {
	relay := Server{OverTCP: true}
	if _, err := relay.Exchange(context.Background(), make([]byte, 65536)); err == nil {
		t.Fatal("Exchange should reject a query larger than the TCP length field")
	}
}

func TestServe(t *testing.T) {
	upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket upstream: %v", err)
	}
	defer upstream.Close()

	query := []byte("serve-query")
	response := []byte("serve-response")
	upstreamErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		n, addr, err := upstream.ReadFrom(buf)
		if err != nil {
			upstreamErr <- err
			return
		}
		if !bytes.Equal(buf[:n], query) {
			upstreamErr <- fmt.Errorf("received query %q, want %q", buf[:n], query)
			return
		}
		_, err = upstream.WriteTo(response, addr)
		upstreamErr <- err
	}()

	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket relay: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	relay := Server{Upstream: upstream.LocalAddr().String(), Dialer: new(net.Dialer)}
	go func() {
		relay.Serve(ctx, listener)
		close(done)
	}()

	client, err := net.Dial("udp", listener.LocalAddr().String())
	if err != nil {
		cancel()
		t.Fatalf("Dial relay: %v", err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		cancel()
		t.Fatalf("SetDeadline: %v", err)
	}
	if _, err := client.Write(query); err != nil {
		cancel()
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 64)
	n, err := client.Read(buf)
	if err != nil {
		cancel()
		t.Fatalf("Read: %v", err)
	}
	if !bytes.Equal(buf[:n], response) {
		cancel()
		t.Fatalf("Serve returned %q, want %q", buf[:n], response)
	}
	if err := <-upstreamErr; err != nil {
		cancel()
		t.Fatalf("upstream server: %v", err)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not stop after its context was canceled")
	}
}
