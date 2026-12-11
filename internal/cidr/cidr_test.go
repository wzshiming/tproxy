package cidr

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/wzshiming/tproxy/internal/reserved"
)

func TestNormalize(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{"10.0.0.0/8", "10.0.0.0/8"},
		{"10.1.2.3/8", "10.0.0.0/8"},
		{"1.2.3.4", "1.2.3.4/32"},
		{"::1", "::1/128"},
		{"fd00::/8", "fd00::/8"},
	} {
		got, err := Normalize(test.input)
		if err != nil {
			t.Errorf("Normalize(%q): %v", test.input, err)
			continue
		}
		if got != test.want {
			t.Errorf("Normalize(%q) = %q, want %q", test.input, got, test.want)
		}
	}

	for _, input := range []string{"", "not an ip", "1.2.3.4/33", "8.8.8.8; rm -rf /"} {
		if _, err := Normalize(input); err == nil {
			t.Errorf("Normalize(%q) should have failed", input)
		}
	}
}

// TestStrings checks that the reserved networks are written in the canonical form a firewall rule takes.
func TestStrings(t *testing.T) {
	for _, network := range Strings(reserved.Prefixes()) {
		got, err := Normalize(network)
		if err != nil {
			t.Errorf("%q: %v", network, err)
			continue
		}
		if got != network {
			t.Errorf("%q is not in its canonical form, want %q", network, got)
		}
	}
}

func TestIPv6Only(t *testing.T) {
	got := IPv6Only([]string{"10.0.0.0/8", "fd00::/8", "1.2.3.4/32", "::1/128"})
	want := []string{"fd00::/8", "::1/128"}
	if !slices.Equal(got, want) {
		t.Fatalf("IPv6Only = %q, want %q", got, want)
	}
}

func TestIPv4Only(t *testing.T) {
	got := IPv4Only([]string{"10.0.0.0/8", "fd00::/8", "1.2.3.4/32"})
	want := []string{"10.0.0.0/8", "1.2.3.4/32"}
	if len(got) != len(want) {
		t.Fatalf("IPv4Only = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("IPv4Only = %q, want %q", got, want)
		}
	}
}

func TestMerge(t *testing.T) {
	ranges, err := Merge([]string{"10.0.0.0/8", "1.2.3.4/32", "fd00::/8", "10.1.0.0/16", "11.0.0.0/8"})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	want := []Range{
		{First: 0x01020304, Last: 0x01020304},
		{First: 0x0a000000, Last: 0x0bffffff},
	}
	if len(ranges) != len(want) {
		t.Fatalf("Merge returned %d ranges, want %d", len(ranges), len(want))
	}
	for i := range want {
		if ranges[i] != want[i] {
			t.Fatalf("Merge[%d] = %s-%s, want %s-%s", i,
				AddrString(ranges[i].First), AddrString(ranges[i].Last),
				AddrString(want[i].First), AddrString(want[i].Last))
		}
	}

	if _, err := Merge([]string{"not a cidr"}); err == nil {
		t.Fatal("Merge should have failed")
	}
}

func TestContains(t *testing.T) {
	ranges, err := Merge([]string{"10.0.0.0/8", "1.2.3.4/32", "192.168.1.0/24"})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	for _, test := range []struct {
		addr uint32
		want bool
	}{
		{0x00000000, false},
		{0x01020303, false},
		{0x01020304, true},
		{0x01020305, false},
		{0x09ffffff, false},
		{0x0a000000, true},
		{0x0a7f0001, true},
		{0x0affffff, true},
		{0x0b000000, false},
		{0xc0a80100, true},
		{0xc0a801ff, true},
		{0xc0a80200, false},
		{0xffffffff, false},
	} {
		if got := Contains(ranges, test.addr); got != test.want {
			t.Errorf("Contains(%s) = %v, want %v", AddrString(test.addr), got, test.want)
		}
	}
	if Contains(nil, 0x01020304) {
		t.Error("Contains found an address in no ranges at all")
	}
}

func TestMerge6(t *testing.T) {
	ranges, err := Merge6([]string{"10.0.0.0/8", "fe80::/10", "fc00::/7", "fd00::/8", "2001:db8::/33", "2001:db8:8000::/33", "::/128", "::1/128"})
	if err != nil {
		t.Fatalf("Merge6: %v", err)
	}
	want := []Range6{
		{netip.MustParseAddr("::"), netip.MustParseAddr("::1")},
		{netip.MustParseAddr("2001:db8::"), netip.MustParseAddr("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")},
		{netip.MustParseAddr("fc00::"), netip.MustParseAddr("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")},
		{netip.MustParseAddr("fe80::"), netip.MustParseAddr("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff")},
	}
	if !slices.Equal(ranges, want) {
		t.Fatalf("Merge6 = %v, want %v", ranges, want)
	}
	for addr, want := range map[string]bool{"::1": true, "::2": false, "2001:db8:1::5": true, "2001:db9::": false, "fd12::1": true, "fe7f::": false, "febf::1": true, "ffff::": false} {
		if got := Contains6(ranges, netip.MustParseAddr(addr)); got != want {
			t.Errorf("Contains6(%s) = %v, want %v", addr, got, want)
		}
	}
	if all, _ := Merge6([]string{"::/0", "2001:db8::/32"}); len(all) != 1 || all[0].Last != netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff") {
		t.Fatalf("Merge6 of everything = %v", all)
	}
}
