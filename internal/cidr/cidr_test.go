package cidr

import (
	"net/netip"
	"testing"
)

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
		got, ok := Unmap(netip.MustParsePrefix(test.in))
		if ok != test.ok || ok && got != netip.MustParsePrefix(test.want) {
			t.Errorf("Unmap(%s) = %s, %v, want %s, %v", test.in, got, ok, test.want, test.ok)
		}
	}
}
