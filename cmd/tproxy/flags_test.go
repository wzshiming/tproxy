package main

import (
	"flag"
	"net/netip"
	"slices"
	"testing"
)

// TestPrefixes checks that the first -bypass replaces the default list and the next ones add to it, an address standing for itself alone.
func TestPrefixes(t *testing.T) {
	list := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	fs := flag.NewFlagSet("tproxy", flag.ContinueOnError)
	fs.Var(&prefixes{list: &list}, "bypass", "")
	if err := fs.Parse([]string{"-bypass", "192.0.2.0/24", "-bypass", "198.51.100.7", "-bypass", "2001:db8::1"}); err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.7/32"),
		netip.MustParsePrefix("2001:db8::1/128"),
	}
	if !slices.Equal(list, want) {
		t.Fatalf("the list is %v, want %v", list, want)
	}
	if got := fs.Lookup("bypass").Value.String(); got != "192.0.2.0/24,198.51.100.7/32,2001:db8::1/128" {
		t.Errorf("String() = %q", got)
	}
	for _, bad := range []string{"10.0.0.0/33", "example.com", ""} {
		if err := (&prefixes{list: &list}).Set(bad); err == nil {
			t.Errorf("Set(%q) took it", bad)
		}
	}
}

// TestPorts checks that the first -udp-bypass-port replaces the default list and the next ones add to it, and that only a port from 1 to 65535 is taken.
func TestPorts(t *testing.T) {
	list := []int{5353}
	fs := flag.NewFlagSet("tproxy", flag.ContinueOnError)
	fs.Var(&ports{list: &list}, "udp-bypass-port", "")
	if err := fs.Parse([]string{"-udp-bypass-port", "67", "-udp-bypass-port", "65535"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(list, []int{67, 65535}) {
		t.Fatalf("the list is %v, want [67 65535]", list)
	}
	if got := fs.Lookup("udp-bypass-port").Value.String(); got != "67,65535" {
		t.Errorf("String() = %q", got)
	}
	for _, bad := range []string{"0", "65536", "-1", "dns"} {
		if err := (&ports{list: &list}).Set(bad); err == nil {
			t.Errorf("Set(%q) took it", bad)
		}
	}
	// The flag package asks a zero value for its default.
	if (&ports{}).String() != "" || (&prefixes{}).String() != "" {
		t.Error("a zero value has a list")
	}
}
