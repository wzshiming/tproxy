package rule

import (
	"net/netip"
	"slices"
	"testing"
)

func TestReservedPrefixes(t *testing.T) {
	ps := ReservedPrefixes()
	for i, p := range ps {
		if p != p.Masked() {
			t.Errorf("ReservedPrefixes()[%d] = %v, not masked", i, p)
		}
		if i > 0 && ps[i-1].Addr().Is6() && p.Addr().Is4() {
			t.Errorf("ReservedPrefixes() lists IPv4 %v after IPv6", p)
		}
	}
	for _, s := range []string{"10.1.2.3", "192.168.1.1", "100.64.0.1", "127.0.0.1", "fd00::1", "fe80::1"} {
		if a := netip.MustParseAddr(s); !slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a) }) {
			t.Errorf("ReservedPrefixes() leaves %v out", a)
		}
	}
	for _, s := range []string{"1.1.1.1", "64:ff9b::c000:201", "64:ff9b:1::1", "2606:4700::1"} {
		if a := netip.MustParseAddr(s); slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a) }) {
			t.Errorf("ReservedPrefixes() holds %v, an address of the Internet", a)
		}
	}
	ps[0] = netip.Prefix{}
	if ReservedPrefixes()[0] == ps[0] {
		t.Error("ReservedPrefixes() shares its slice between calls")
	}
}

func TestUnmap(t *testing.T) {
	for _, test := range []struct {
		in, want string
		ok       bool
	}{
		{"::ffff:192.0.2.0/120", "192.0.2.0/24", true},
		{"::ffff:10.1.2.3/104", "10.1.2.3/8", true},
		{"::ffff:0.0.0.0/96", "0.0.0.0/0", true},
		{"10.0.0.0/8", "10.0.0.0/8", true},
		{"fd00::/8", "fd00::/8", true},
		{"::ffff:0.0.0.0/95", "", false},
	} {
		got, ok := unmap(netip.MustParsePrefix(test.in))
		if ok != test.ok || ok && got != netip.MustParsePrefix(test.want) {
			t.Errorf("unmap(%s) = %s, %v, want %s, %v", test.in, got, ok, test.want, test.ok)
		}
	}
}
