package main

import (
	"flag"
	"net/netip"
	"slices"
	"testing"

	"github.com/wzshiming/tproxy"
)

func testPrefixes(s ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, len(s))
	for i, p := range s {
		prefixes[i] = netip.MustParsePrefix(p)
	}
	return prefixes
}

func TestPrefixListDefaultsUntilAFlagSetsIt(t *testing.T) {
	defaults := testPrefixes("127.0.0.0/8", "::1/128")
	for _, tc := range []struct {
		name   string
		values []string
		want   string
	}{
		{"unset keeps the defaults", nil, "127.0.0.0/8,::1/128"},
		{"a value replaces them", []string{"10.0.0.0/8"}, "10.0.0.0/8"},
		{"a second value adds to the first", []string{"192.0.2.0/24", "198.51.100.0/24"}, "192.0.2.0/24,198.51.100.0/24"},
		{"an address stands for itself alone", []string{"198.51.100.7", "2001:db8::1"}, "198.51.100.7/32,2001:db8::1/128"},
		{"default adds them to others", []string{"default", "10.0.0.0/8"}, "127.0.0.0/8,::1/128,10.0.0.0/8"},
		{"a comma-separated list", []string{"10.0.0.0/8, fd00::/8,default"}, "10.0.0.0/8,fd00::/8,127.0.0.0/8,::1/128"},
		{"an empty value alone leaves none", []string{""}, ""},
		{"an empty value adds nothing", []string{"", "10.0.0.0/8"}, "10.0.0.0/8"},
	} {
		p := &prefixList{defaults: defaults}
		fs := flag.NewFlagSet("tproxy", flag.ContinueOnError)
		fs.Var(p, "bypass", "")
		var args []string
		for _, v := range tc.values {
			args = append(args, "-bypass", v)
		}
		if err := fs.Parse(args); err != nil {
			t.Fatalf("%s: parsing %q = %v", tc.name, args, err)
		}
		if got := p.String(); got != tc.want {
			t.Errorf("%s: after %q the list is %q, want %q", tc.name, tc.values, got, tc.want)
		}
	}
	for _, bad := range []string{"10.0.0.0/33", "example.com", "10.0.0.0/8,example.com"} {
		if err := (&prefixList{}).Set(bad); err == nil {
			t.Errorf("Set(%q) took it", bad)
		}
	}
	if !slices.Equal(defaults, testPrefixes("127.0.0.0/8", "::1/128")) {
		t.Errorf("the defaults are %v after the flags, want them untouched", defaults)
	}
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
		p := &portList{defaults: []int{67, 5353}}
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
		if err := (&portList{}).Set(bad); err == nil {
			t.Errorf("Set(%q) took it", bad)
		}
	}
	// The flag package asks a zero value for its default.
	if (&portList{}).String() != "" || (&prefixList{}).String() != "" {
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
	for _, c := range []struct {
		addr string
		port uint16
		want string
	}{
		{"192.0.0.8", 80, "192.0.0.8"},
		{"2001:2::8", 80, "[2001:2::8]"},
		{"192.0.0.8", 8080, "192.0.0.8:8080"},
		{"2001:2::8", 8080, "[2001:2::8]:8080"},
	} {
		if got := readyHost(netip.MustParseAddr(c.addr), c.port); got != c.want {
			t.Errorf("readyHost(%s, %d) = %q, want %q", c.addr, c.port, got, c.want)
		}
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
