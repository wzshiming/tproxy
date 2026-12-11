package tproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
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

// TestConfigJSON checks that a Config reads back as it was written, with the names of its fields in snake case.
func TestConfigJSON(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backend, cfg.UDP = "pf", true
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(`"udp_bypass_ports":[`)) {
		t.Errorf("json.Marshal(DefaultConfig()) = %s, want udp_bypass_ports", b)
	}
	var got Config
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, cfg) {
		t.Fatalf("read back %+v, want %+v", got, cfg)
	}
}

// TestCleanStopsOnAnEndedContext checks that Clean of an ended ctx neither asks for privileges nor touches the rules.
func TestCleanStopsOnAnEndedContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Clean(ctx, DefaultConfig()); !errors.Is(err, context.Canceled) {
		t.Fatalf("Clean of an ended ctx = %v, want context.Canceled", err)
	}
}
