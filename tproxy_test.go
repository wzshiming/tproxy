package tproxy

import (
	"net/netip"
	"slices"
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
