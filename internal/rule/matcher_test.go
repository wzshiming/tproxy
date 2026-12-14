package rule

import (
	"net/netip"
	"testing"
)

// matcherRules are rules of every kind a Matcher merges: ports, destinations of both families and mapped into IPv6, sets, Reserved and Local, domains and protocols.
func matcherRules(t testing.TB) ([]Rule, Sets) {
	var rules []Rule
	for _, s := range []string{
		"pass->@reserved,@local",
		"pass:udp->67..68,137..138,1900,5353",
		"vpn-dns=udp->198.51.100.0/24:53",
		"dns=udp->53",
		"reject:udp->443",
		"self=tcp->@local:8080",
		"office=tcp->@office:80,@office:443,@office:8000..8999",
		"mapped=tcp->2001:db8::/32",
		"pass:ssh->22",
		"reject:tcp:unknown->22",
		"ads=tls->*.ads.example:443,ads.example:443",
		"h3=quic->example.com,10.1.0.0/16",
		"strange=unknown->10.1.0.0/16",
		"reject->*.example.com:8500",
		"pass->example.com",
		"tcp->@missing",
		"tcp->22",
	} {
		r, err := Parse(s)
		if err != nil {
			t.Fatalf("Parse(%q): %v", s, err)
		}
		if r.Name == "mapped" {
			// The rules of the API may have networks mapped into IPv6, which no text has.
			r.Destinations = append([]netip.Prefix{netip.MustParsePrefix("::ffff:203.0.113.0/120")}, r.Destinations...)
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
					for _, sniffed := range sniffedTraffic {
						tr := Traffic{Network: network, Dst: netip.AddrPortFrom(netip.MustParseAddr(dst), port), Local: local, Domain: sniffed.Domain, Protocol: sniffed.Protocol}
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
						found, foundOK, sniff := m.Find(tr)
						if sniff && sniffed != (Traffic{}) {
							t.Errorf("Matcher.Find(%+v) tells sniffed traffic to be sniffed", tr)
						}
						if sniff {
							continue
						}
						if foundOK != ok || found.String() != got.String() {
							t.Errorf("Matcher.Find(%+v) = %q, %v, want %q, %v as First", tr, found, foundOK, got, ok)
						}
						if sniffed != (Traffic{}) {
							continue
						}
						// What sniffing would find does not change the rule of traffic that needs none.
						for _, other := range sniffedTraffic {
							tr.Domain, tr.Protocol = other.Domain, other.Protocol
							if again, ok := m.First(tr); again.String() != got.String() {
								t.Errorf("Matcher.First(%+v) = %q, %v, want %q as without sniffing, which Find tells it does not need", tr, again, ok, got)
							}
						}
					}
				}
			}
		}
	}
}

// sniffedTraffic are the domains and the protocols TestMatcher matches the traffic with.
var sniffedTraffic = []Traffic{
	{},
	{Domain: "example.com"},
	{Domain: "x.ads.example", Protocol: TLS},
	{Domain: "ads.example"},
	{Domain: "a.b.example.com", Protocol: TLS},
	{Protocol: SSH},
	{Domain: "example.com", Protocol: QUIC},
	{Domain: "example.org", Protocol: HTTP},
	{Protocol: Unknown},
}

// TestMatcherFind checks the traffic whose rule depends on what sniffing finds.
func TestMatcherFind(t *testing.T) {
	rules, sets := matcherRules(t)
	m := NewMatcher(rules, sets)
	for _, test := range []struct {
		network Network
		dst     string
		want    bool
	}{
		{TCP, "1.2.3.4:22", true},
		{TCP, "10.1.2.3:22", false},
		{TCP, "1.2.3.4:443", true},
		{TCP, "192.0.2.7:443", false},
		{UDP, "1.2.3.4:443", false},
		{UDP, "1.2.3.4:444", true},
		{TCP, "1.2.3.4:8500", true},
		{TCP, "1.2.3.4:9999", true},
		{UDP, "198.51.100.1:53", false},
	} {
		tr := Traffic{Network: test.network, Dst: netip.MustParseAddrPort(test.dst)}
		if _, _, got := m.Find(tr); got != test.want {
			t.Errorf("Find(%s %s) tells sniff %v, want %v", test.network, test.dst, got, test.want)
		}
	}
}

// stringOf returns r, resolved with sets, in the form Parse reads.
func stringOf(r Rule, sets Sets) string {
	r, _ = resolve(r, sets)
	return r.String()
}

// TestMatcherOfPort checks the rule a Matcher finds by the port alone, and by what sniffing found: a capture rule of the port before a reject rule, the rules that let the traffic through and sniff nothing left to the backends, and those of a protocol or of domains alone matched once the traffic is sniffed.
func TestMatcherOfPort(t *testing.T) {
	rules, sets := matcherRules(t)
	m := NewMatcher(rules, sets)
	for _, test := range []struct {
		network Network
		port    uint16
		sniffed Traffic
		want    string
		sniff   bool
	}{
		{network: UDP, port: 53, want: "vpn-dns"},
		{network: UDP, port: 444, sniff: true},
		{network: UDP, port: 444, sniffed: Traffic{Protocol: QUIC, Domain: "example.com"}, want: "h3"},
		{network: UDP, port: 444, sniffed: Traffic{Protocol: Unknown}, want: "strange"},
		{network: UDP, port: 443, want: "reject:udp->443"},
		{network: UDP, port: 67, want: ""},
		{network: TCP, port: 8080, want: "self"},
		{network: TCP, port: 443, want: "office"},
		{network: TCP, port: 22, want: "mapped"},
		{network: TCP, port: 9999, want: "mapped"},
	} {
		tr := Traffic{Network: test.network, Dst: netip.AddrPortFrom(netip.IPv4Unspecified(), test.port), Protocol: test.sniffed.Protocol, Domain: test.sniffed.Domain}
		r, ok, sniff := m.OfPort(tr)
		got := r.Name
		if r.Action == Reject {
			got = r.String()
		}
		if got != test.want || ok != (test.want != "") || sniff != test.sniff {
			t.Errorf("OfPort(%s %d %+v) = %q, %v, sniff %v, want %q, sniff %v", test.network, test.port, test.sniffed, got, ok, sniff, test.want, test.sniff)
		}
	}

	// Rules of the port that sniff, before and after one sure to match.
	m = NewMatcher(mustParse(t, "pass->@lan", "pass:ssh", "reject:tls->*.ads.example", "reject:tcp->10.0.0.0/8", "tcp->443", "tls->example.com"), Sets{"lan": {netip.MustParsePrefix("192.168.0.0/16")}})
	for _, test := range []struct {
		sniffed Traffic
		want    string
		sniff   bool
	}{
		{sniff: true},
		{sniffed: Traffic{Protocol: SSH}, want: ""},
		{sniffed: Traffic{Protocol: TLS, Domain: "x.ads.example"}, want: "reject:tls->*.ads.example"},
		{sniffed: Traffic{Protocol: TLS, Domain: "example.com"}, want: "tcp->443"},
		{sniffed: Traffic{Protocol: HTTP}, want: "tcp->443"},
	} {
		tr := Traffic{Network: TCP, Dst: netip.AddrPortFrom(netip.IPv4Unspecified(), 443), Protocol: test.sniffed.Protocol, Domain: test.sniffed.Domain}
		r, ok, sniff := m.OfPort(tr)
		got := ""
		if ok {
			got = r.String()
		}
		if got != test.want || sniff != test.sniff {
			t.Errorf("OfPort(tcp 443 %+v) = %q, %v, sniff %v, want %q, sniff %v", test.sniffed, got, ok, sniff, test.want, test.sniff)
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
	if n := testing.AllocsPerRun(100, func() { m.Find(tr) }); n != 0 {
		t.Errorf("Matcher.Find allocates %v times, want 0", n)
	}
	sniffed := Traffic{Network: TCP, Dst: tr.Dst, Protocol: TLS, Domain: "x.ads.example"}
	if n := testing.AllocsPerRun(100, func() { m.First(sniffed) }); n != 0 {
		t.Errorf("Matcher.First of sniffed traffic allocates %v times, want 0", n)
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
