package proxy

import (
	"context"
	"errors"
	"net"
	"testing"
)

// fakeDialer stands in for the dialer that opens the connections to the proxy.
type fakeDialer struct{}

func (d *fakeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return nil, errors.New("not implemented")
}

func TestNewDialer(t *testing.T) {
	forward := &fakeDialer{}
	dialer, err := NewDialer("", forward)
	if err != nil {
		t.Fatalf("NewDialer without a proxy: %v", err)
	}
	if dialer != Dialer(forward) {
		t.Fatalf("NewDialer without a proxy returned %T, want the forward dialer", dialer)
	}

	dialer, err = NewDialer("", nil)
	if err != nil {
		t.Fatalf("NewDialer without a forward dialer: %v", err)
	}
	if _, ok := dialer.(*net.Dialer); !ok {
		t.Fatalf("NewDialer without a forward dialer returned %T, want *net.Dialer", dialer)
	}

	for _, rawURL := range []string{"socks5://127.0.0.1:1080", "http://127.0.0.1:8080"} {
		t.Run(rawURL, func(t *testing.T) {
			if _, err := NewDialer(rawURL, forward); err != nil {
				t.Fatalf("NewDialer(%q): %v", rawURL, err)
			}
		})
	}

	for _, rawURL := range []string{"://", "http:///missing-host", "unknown://127.0.0.1:1"} {
		t.Run(rawURL, func(t *testing.T) {
			if _, err := NewDialer(rawURL, forward); err == nil {
				t.Fatalf("NewDialer(%q) should fail", rawURL)
			}
		})
	}
}
