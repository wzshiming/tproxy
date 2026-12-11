package main

import (
	"flag"
	"io"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/wzshiming/netflow/relay"

	"github.com/wzshiming/tproxy"
)

func testPrefixes(s ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, len(s))
	for i, p := range s {
		prefixes[i] = netip.MustParsePrefix(p)
	}
	return prefixes
}

func TestPortListDefaultsUntilAFlagSetsIt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		want   string
	}{
		{"unset keeps the defaults", nil, "67,5353"},
		{"a value replaces them", []string{"4500"}, "4500"},
		{"a second value adds to the first", []string{"67", "65535"}, "67,65535"},
		{"default adds them to others", []string{"default,4500"}, "67,5353,4500"},
		{"an empty value alone leaves none", []string{""}, ""},
	} {
		p := newPortList([]int{67, 5353})
		for _, v := range tc.values {
			if err := p.Set(v); err != nil {
				t.Fatalf("%s: Set(%q) = %v", tc.name, v, err)
			}
		}
		if got := p.String(); got != tc.want {
			t.Errorf("%s: after Set %q the list is %q, want %q", tc.name, tc.values, got, tc.want)
		}
	}
	for _, bad := range []string{"0", "65536", "-1", "dns", "67,0"} {
		if err := newPortList(nil).Set(bad); err == nil {
			t.Errorf("Set(%q) took it", bad)
		}
	}
	// The flag package asks a zero value for its default.
	if (&list[int]{}).String() != "" {
		t.Error("a zero value has a list")
	}
}

// TestReadyAddrs checks that the ready page leaves out an address that -bypass leaves to the system, as a connection to it never reaches the handler, unless -include captures it all the same, and that the defaults bypass neither.
func TestReadyAddrs(t *testing.T) {
	if got := readyAddrs(tproxy.DefaultConfig()); !slices.Equal(got, defaultReadyAddrs) {
		t.Errorf("readyAddrs of the default config = %v, want %v", got, defaultReadyAddrs)
	}
	cfg := tproxy.Config{Bypass: testPrefixes("192.0.0.0/24")}
	if got, want := readyAddrs(cfg), []netip.Addr{netip.MustParseAddr("2001:2::8")}; !slices.Equal(got, want) {
		t.Errorf("readyAddrs with 192.0.0.0/24 bypassed = %v, want %v", got, want)
	}
	cfg.Include = testPrefixes("192.0.0.8/32")
	if got := readyAddrs(cfg); !slices.Equal(got, defaultReadyAddrs) {
		t.Errorf("readyAddrs with 192.0.0.8 included within the bypassed 192.0.0.0/24 = %v, want %v", got, defaultReadyAddrs)
	}
}

// TestDefaultBypassLeavesNAT64Captured checks that the traffic an IPv6-only network sends to the IPv4 Internet, through the NAT64 prefix, is captured by default.
func TestDefaultBypassLeavesNAT64Captured(t *testing.T) {
	nat64 := netip.MustParseAddr("64:ff9b::c000:201")
	for _, p := range tproxy.DefaultConfig().Bypass {
		if p.Contains(nat64) {
			t.Errorf("the default bypass holds %v, which leaves %v, an IPv4 host behind NAT64, uncaptured", p, nat64)
		}
	}
}

func TestPrefixListDefaultsUntilAFlagSetsIt(t *testing.T) {
	defaults := testPrefixes("127.0.0.0/8", "::/8")
	for _, tc := range []struct {
		name   string
		values []string
		want   string
	}{
		{"unset keeps the defaults", nil, "127.0.0.0/8,::/8"},
		{"a value replaces them", []string{"10.0.0.0/8"}, "10.0.0.0/8"},
		{"default adds them to others", []string{"default", "10.0.0.0/8"}, "127.0.0.0/8,::/8,10.0.0.0/8"},
		{"a comma-separated list", []string{"10.0.0.0/8, fd00::/8,default"}, "10.0.0.0/8,fd00::/8,127.0.0.0/8,::/8"},
		{"an address is a prefix of its own", []string{"10.0.0.1,fd00::1"}, "10.0.0.1/32,fd00::1/128"},
		{"an empty value alone leaves none", []string{""}, ""},
		{"an empty value adds nothing", []string{"", "10.0.0.0/8"}, "10.0.0.0/8"},
	} {
		p := newPrefixList(defaults)
		for _, v := range tc.values {
			if err := p.Set(v); err != nil {
				t.Fatalf("%s: Set(%q) = %v", tc.name, v, err)
			}
		}
		if got := p.String(); got != tc.want {
			t.Errorf("%s: after Set %q the list is %q, want %q", tc.name, tc.values, got, tc.want)
		}
	}
	for _, v := range []string{"10.0.0.0/33", "example.com"} {
		if err := newPrefixList(nil).Set(v); err == nil {
			t.Errorf("Set(%q) = nil, want an error", v)
		}
	}
	var unset *list[netip.Prefix]
	if unset.String() != "" {
		t.Error("String of a nil list is not empty")
	}
}

func TestRelayFlags(t *testing.T) {
	parse := func(icmp bool, args ...string) (relay.Config, error) {
		c := relay.Config{ICMP: icmp}
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		relayFlags(fs, &c)
		return c, fs.Parse(args)
	}
	c, err := parse(false)
	if err != nil || c.ReadyPort != 80 || !c.ResetOnChange || c.DNS != nil {
		t.Fatalf("defaults = %+v, %v; want ReadyPort 80, ResetOnChange and no DNS", c, err)
	}
	c, err = parse(true, "-dns=192.0.2.53:53", "-dns=[2001:db8::53]:5353", "-ready-port=0", "-reset-on-change=false", "-udp-idle=5s", "-icmp-idle=2s")
	if err != nil || !slices.Equal(c.DNS, []string{"192.0.2.53:53", "[2001:db8::53]:5353"}) || c.ReadyPort != 0 || c.ResetOnChange || c.UDPIdle != 5*time.Second || c.ICMPIdle != 2*time.Second {
		t.Fatalf("parsed %+v, %v", c, err)
	}
	for _, value := range []string{"1.1.1.1", "1.1.1.1:", ":53", "1.1.1.1:domain", "1.1.1.1:70000"} {
		if _, err := parse(false, "-dns="+value); err == nil {
			t.Errorf("-dns=%s accepted", value)
		}
	}
	for _, value := range []string{"-1", "65536", "x"} {
		if _, err := parse(false, "-ready-port="+value); err == nil {
			t.Errorf("-ready-port=%s accepted", value)
		}
	}
	if _, err := parse(false, "-icmp-idle=1s"); err == nil {
		t.Error("-icmp-idle defined without ICMP")
	}
}
