package rule

import (
	"net/netip"
	"testing"
)

// matcherRules are rules of every kind a Matcher merges: ports, destinations of both families and mapped into IPv6, sets, Reserved and Local.
func matcherRules(t testing.TB) ([]Rule, Sets) {
	var rules []Rule
	for _, s := range []string{
		"pass->reserved,local",
		"pass:udp:67-68,137-138,1900,5353",
		"udp:53->198.51.100.0/24#vpn-dns",
		"udp:53#dns",
		"tcp:8080->local#self",
		"tcp:80,443,8000-8999->office#office",
		"tcp->::ffff:203.0.113.0/120,2001:db8::/32#mapped",
		"tcp->missing",
		"tcp:22",
	} {
		r, err := Parse(s)
		if err != nil {
			t.Fatalf("Parse(%q): %v", s, err)
		}
		rules = append(rules, r)
	}
	sets := Sets{"office": {netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/48")}}
	return rules, sets
}

// TestMatcher checks that a Matcher decides as the rules it was made of do, one by one.
func TestMatcher(t *testing.T) {
	rules, sets := matcherRules(t)
	m := NewMatcher(rules, sets)
	if !m.Local() {
		t.Error("the Matcher of rules with local tells it has none")
	}
	if NewMatcher(rules[1:4], sets).Local() {
		t.Error("the Matcher of rules without local tells it has one")
	}
	for _, r := range m.Rules() {
		if len(r.Sets) != 0 {
			t.Errorf("the rule %q of the Matcher is not resolved", r)
		}
	}

	for _, network := range []Network{TCP, UDP} {
		for _, dst := range []string{"1.2.3.4", "10.1.2.3", "192.0.2.7", "::ffff:192.0.2.7", "198.51.100.1", "203.0.113.9", "::ffff:203.0.113.9", "2001:db8::1", "2001:db8:1::1", "2606:4700::1111", "192.168.1.5"} {
			for _, port := range []uint16{22, 53, 67, 80, 443, 5353, 8080, 8500, 9000} {
				for _, local := range []bool{false, true} {
					tr := Traffic{Network: network, Dst: netip.AddrPortFrom(netip.MustParseAddr(dst), port), Local: local}
					want := Pass
					var wantRule Rule
					var wantOK bool
					for _, r := range rules {
						if r.matches(tr, sets) {
							want, wantRule, wantOK = r.Action, r, true
							break
						}
					}
					if got := Decide(rules, sets, tr); got != want {
						t.Errorf("Decide(%+v) = %v, want %v", tr, got, want)
					}
					got, ok := m.First(tr)
					if ok != wantOK || got.String() != stringOf(wantRule, sets) {
						t.Errorf("Matcher.First(%+v) = %q, %v, want %q, %v", tr, got, ok, stringOf(wantRule, sets), wantOK)
					}
				}
			}
		}
	}
}

// stringOf returns r, resolved with sets, in the form Parse reads.
func stringOf(r Rule, sets Sets) string {
	r, _ = resolve(r, sets)
	return r.String()
}

// TestMatcherFirstOfPort checks the rule a Matcher finds by the port alone.
func TestMatcherFirstOfPort(t *testing.T) {
	rules, sets := matcherRules(t)
	m := NewMatcher(rules, sets)
	for _, test := range []struct {
		network Network
		port    uint16
		want    string
	}{
		{UDP, 53, "vpn-dns"},
		{UDP, 67, ""},
		{TCP, 8080, "self"},
		{TCP, 443, "office"},
		{TCP, 9999, "mapped"},
	} {
		tr := Traffic{Network: test.network, Dst: netip.AddrPortFrom(netip.IPv4Unspecified(), test.port)}
		r, ok := m.FirstOfPort(Capture, tr)
		if got := r.Name; got != test.want || ok != (test.want != "") {
			t.Errorf("FirstOfPort(%s %d) = %q, %v, want %q", test.network, test.port, got, ok, test.want)
		}
	}
}

// TestMatchesAllocates checks that a rule is matched without allocating, as it is for every flow.
func TestMatchesAllocates(t *testing.T) {
	rules, sets := matcherRules(t)
	m := NewMatcher(rules, sets)
	tr := Traffic{Network: TCP, Dst: netip.MustParseAddrPort("93.184.216.34:443")}
	if n := testing.AllocsPerRun(100, func() { Decide(rules, sets, tr) }); n != 0 {
		t.Errorf("Decide allocates %v times, want 0", n)
	}
	if n := testing.AllocsPerRun(100, func() { m.First(tr) }); n != 0 {
		t.Errorf("Matcher.First allocates %v times, want 0", n)
	}
}

func BenchmarkFirst(b *testing.B) {
	rules, err := Resolve(Defaults(), nil)
	if err != nil {
		b.Fatal(err)
	}
	tr := Traffic{Network: TCP, Dst: netip.MustParseAddrPort("93.184.216.34:443")}
	b.ReportAllocs()
	for b.Loop() {
		First(rules, tr)
	}
}

func BenchmarkMatcherFirst(b *testing.B) {
	m := NewMatcher(Defaults(), nil)
	tr := Traffic{Network: TCP, Dst: netip.MustParseAddrPort("93.184.216.34:443")}
	b.ReportAllocs()
	for b.Loop() {
		m.First(tr)
	}
}
