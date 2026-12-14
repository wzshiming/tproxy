package engine

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/wzshiming/netflow/rule"
)

// resolved returns the rules written in texts, resolved with sets, see rule.Resolve.
func resolved(t *testing.T, sets rule.Sets, texts ...string) []rule.Rule {
	t.Helper()
	rules, err := rule.Resolve(mustParse(t, texts...), sets)
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

// TestCaptures checks that the backends capture the traffic of a reject rule and not that of a pass rule.
func TestCaptures(t *testing.T) {
	if !captures([]rule.Rule{{Network: rule.UDP, Action: rule.Reject}}, rule.UDP) || captures([]rule.Rule{{Network: rule.UDP, Action: rule.Pass}}, rule.UDP) {
		t.Error("captures does not tell that the backends capture the traffic of a reject rule and not that of a pass rule")
	}
}

// TestOfFamilySources checks that the rules of a family keep the sources of the family alone, leave out those of sources of the other family alone, and stop after a rule that matches all of the traffic only when it matches every source.
func TestOfFamilySources(t *testing.T) {
	rules := mustParse(t, "tcp<-fd00::/8", "tcp<-10.0.0.0/8,fd00::/8", "capture->0.0.0.0/0,::/0<-1000", "capture->0.0.0.0/0,::/0<-0.0.0.0/0", "capture->0.0.0.0/0,::/0", "udp")
	// The rules of the API may have networks mapped into IPv6, which no text has.
	rules[3].Sources = []netip.Prefix{netip.MustParsePrefix("::ffff:0.0.0.0/96")}
	var got []string
	for _, r := range ofFamily(rules, false) {
		got = append(got, r.String())
	}
	if want := []string{"tcp<-10.0.0.0/8", "capture->0.0.0.0/0<-1000", "capture->0.0.0.0/0<-0.0.0.0/0"}; !slices.Equal(got, want) {
		t.Errorf("ofFamily(IPv4) = %q, want %q", got, want)
	}
	got = nil
	for _, r := range ofFamily(rules, true) {
		got = append(got, r.String())
	}
	if want := []string{"tcp<-fd00::/8", "tcp<-fd00::/8", "capture->::/0<-1000", "capture->::/0"}; !slices.Equal(got, want) {
		t.Errorf("ofFamily(IPv6) = %q, want %q", got, want)
	}
}

// ofPortRules are rules, resolved, of every kind ofPort takes: ports, destinations of both families and mapped into IPv6, sets, Reserved and Local, domains and protocols.
func ofPortRules(t *testing.T) []rule.Rule {
	var rules []rule.Rule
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
		"tcp->22",
	} {
		r, err := rule.Parse(s)
		if err != nil {
			t.Fatalf("rule.Parse(%q): %v", s, err)
		}
		if r.Name == "mapped" {
			// The rules of the API may have networks mapped into IPv6, which no text has.
			r.Destinations = append([]netip.Prefix{netip.MustParsePrefix("::ffff:203.0.113.0/120")}, r.Destinations...)
		}
		rules = append(rules, r)
	}
	sets := rule.Sets{"office": {netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/48")}}
	rules, err := rule.Resolve(rules, sets)
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

// TestOfPort checks the rule ofPort finds by the port alone, and by what sniffing found: a capture rule of the port before a reject rule, the rules that let the traffic through and sniff nothing left to the backends, and those of a protocol or of domains alone matched once the traffic is sniffed.
func TestOfPort(t *testing.T) {
	m := rule.NewMatcher(ofPortRules(t), nil)
	for _, test := range []struct {
		network rule.Network
		port    uint16
		sniffed rule.Traffic
		want    string
		sniff   bool
	}{
		{network: rule.UDP, port: 53, want: "vpn-dns"},
		{network: rule.UDP, port: 444, sniff: true},
		{network: rule.UDP, port: 444, sniffed: rule.Traffic{Protocol: rule.QUIC, Domain: "example.com"}, want: "h3"},
		{network: rule.UDP, port: 444, sniffed: rule.Traffic{Protocol: rule.Unknown}, want: "strange"},
		{network: rule.UDP, port: 443, want: "reject:udp->443"},
		{network: rule.UDP, port: 67, want: ""},
		{network: rule.TCP, port: 8080, want: "self"},
		{network: rule.TCP, port: 443, want: "office"},
		{network: rule.TCP, port: 22, want: "mapped"},
		{network: rule.TCP, port: 9999, want: "mapped"},
	} {
		tr := rule.Traffic{Network: test.network, Dst: netip.AddrPortFrom(netip.IPv4Unspecified(), test.port), Protocol: test.sniffed.Protocol, Domain: test.sniffed.Domain}
		r, ok, sniff := ofPort(m, tr)
		got := r.Name
		if r.Action == rule.Reject {
			got = r.String()
		}
		if got != test.want || ok != (test.want != "") || sniff != test.sniff {
			t.Errorf("ofPort(%s %d %+v) = %q, %v, sniff %v, want %q, sniff %v", test.network, test.port, test.sniffed, got, ok, sniff, test.want, test.sniff)
		}
	}

	// Rules of the port that sniff, before and after one sure to match.
	m = rule.NewMatcher(resolved(t, rule.Sets{"lan": {netip.MustParsePrefix("192.168.0.0/16")}}, "pass->@lan", "pass:ssh", "reject:tls->*.ads.example", "reject:tcp->10.0.0.0/8", "tcp->443", "tls->example.com"), nil)
	for _, test := range []struct {
		sniffed rule.Traffic
		want    string
		sniff   bool
	}{
		{sniff: true},
		{sniffed: rule.Traffic{Protocol: rule.SSH}, want: ""},
		{sniffed: rule.Traffic{Protocol: rule.TLS, Domain: "x.ads.example"}, want: "reject:tls->*.ads.example"},
		{sniffed: rule.Traffic{Protocol: rule.TLS, Domain: "example.com"}, want: "tcp->443"},
		{sniffed: rule.Traffic{Protocol: rule.HTTP}, want: "tcp->443"},
	} {
		tr := rule.Traffic{Network: rule.TCP, Dst: netip.AddrPortFrom(netip.IPv4Unspecified(), 443), Protocol: test.sniffed.Protocol, Domain: test.sniffed.Domain}
		r, ok, sniff := ofPort(m, tr)
		got := ""
		if ok {
			got = r.String()
		}
		if got != test.want || sniff != test.sniff {
			t.Errorf("ofPort(tcp 443 %+v) = %q, %v, sniff %v, want %q, sniff %v", test.sniffed, got, ok, sniff, test.want, test.sniff)
		}
	}
}
