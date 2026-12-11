package reserved

import (
	"net/netip"
	"slices"
	"testing"
)

func TestPrefixes(t *testing.T) {
	ps := Prefixes()
	for i, p := range ps {
		if p != p.Masked() {
			t.Errorf("Prefixes()[%d] = %v, not masked", i, p)
		}
		if i > 0 && ps[i-1].Addr().Is6() && p.Addr().Is4() {
			t.Errorf("Prefixes() lists IPv4 %v after IPv6", p)
		}
	}
	for _, s := range []string{"10.1.2.3", "192.168.1.1", "100.64.0.1", "127.0.0.1", "fd00::1", "fe80::1"} {
		if a := netip.MustParseAddr(s); !slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a) }) {
			t.Errorf("Prefixes() leaves %v out", a)
		}
	}
	for _, s := range []string{"1.1.1.1", "64:ff9b::c000:201", "64:ff9b:1::1", "2606:4700::1"} {
		if a := netip.MustParseAddr(s); slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a) }) {
			t.Errorf("Prefixes() holds %v, an address of the Internet", a)
		}
	}
	ps[0] = netip.Prefix{}
	if Prefixes()[0] == ps[0] {
		t.Error("Prefixes() shares its slice between calls")
	}
}
