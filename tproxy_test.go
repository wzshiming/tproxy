package tproxy

import (
	"fmt"
	"log"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// TestDefaultConfig checks that the bypass lists are defaults of DefaultConfig, which each call makes anew.
func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if !slices.Contains(cfg.Bypass, netip.MustParsePrefix("192.168.0.0/16")) || !slices.Contains(cfg.UDPBypassPorts, 5353) {
		t.Fatalf("DefaultConfig() = %+v, want the reserved ranges and the UDP ports of the local network", cfg)
	}
	cfg.Bypass[0], cfg.UDPBypassPorts[0] = netip.Prefix{}, 0
	if again := DefaultConfig(); !again.Bypass[0].IsValid() || again.UDPBypassPorts[0] == 0 {
		t.Fatalf("a change to the lists of DefaultConfig changed the next ones")
	}
}

// lines is a Logger that keeps what it logs, a line at a time.
type lines []string

func (l *lines) Printf(format string, v ...any) { *l = append(*l, fmt.Sprintf(format, v...)) }

// TestStdLogger checks the *log.Logger the captures log with for each kind of Logger.
func TestStdLogger(t *testing.T) {
	if stdLogger(nil) != nil {
		t.Error("no Logger logs")
	}
	if stdLogger((*log.Logger)(nil)) != nil {
		t.Error("a nil *log.Logger logs")
	}
	std := log.New(new(strings.Builder), "", 0)
	if stdLogger(std) != std {
		t.Error("a *log.Logger is not logged with as it is")
	}

	var got lines
	logger := stdLogger(&got)
	logger.Printf("capturing %s on %s", "TCP", "127.0.0.1:1080")
	logger.Println("shutting down")
	if want := []string{"capturing TCP on 127.0.0.1:1080", "shutting down"}; !slices.Equal(got, want) {
		t.Fatalf("the Logger got %q, want %q", got, want)
	}
}
