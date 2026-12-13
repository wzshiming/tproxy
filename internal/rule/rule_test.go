package rule

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
	"github.com/wzshiming/tproxy/internal/reserved"
)

// port returns the range of port alone.
func port(p uint16) PortRange {
	return PortRange{First: p, Last: p}
}

// TestDefaults checks the default rules, which each call makes anew.
func TestDefaults(t *testing.T) {
	rules := Defaults()
	for i, r := range rules {
		if r.String() != defaults[i] {
			t.Errorf("default rule %d is %q, want %q", i+1, r, defaults[i])
		}
	}
	if err := Check(rules, nil); err != nil {
		t.Fatalf("Check of the defaults: %v", err)
	}
	rules[0].Sets[0], rules[1].Ports[0] = "changed", PortRange{}
	if again := Defaults(); again[0].Sets[0] != Reserved || again[1].Ports[0] == (PortRange{}) {
		t.Fatalf("a change to the default rules changed the next ones")
	}
}

func TestParse(t *testing.T) {
	prefixes := func(s ...string) []netip.Prefix {
		out := make([]netip.Prefix, len(s))
		for i, p := range s {
			out[i] = netip.MustParsePrefix(p)
		}
		return out
	}
	for _, test := range []struct {
		text string
		want Rule
		// canonical is what String returns, the text itself when empty.
		canonical string
	}{
		{text: "tcp", want: Rule{Network: TCP}},
		{text: "capture:udp", want: Rule{Network: UDP}, canonical: "udp"},
		{text: "udp:53", want: Rule{Network: UDP, Ports: []PortRange{port(53)}}},
		{text: "pass:udp:67-68,137-138,1900,5353", want: Rule{Network: UDP, Ports: []PortRange{{First: 67, Last: 68}, {First: 137, Last: 138}, port(1900), port(5353)}, Action: Pass}},
		{text: "pass:tcp:22", want: Rule{Network: TCP, Ports: []PortRange{port(22)}, Action: Pass}},
		{text: "tcp:80,8000-8999", want: Rule{Network: TCP, Ports: []PortRange{port(80), {First: 8000, Last: 8999}}}},
		{text: "tcp->10.0.0.0/8#office", want: Rule{Network: TCP, Destinations: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, Name: "office"}},
		{text: "udp:53#dns.v4-a_1", want: Rule{Network: UDP, Ports: []PortRange{port(53)}, Name: "dns.v4-a_1"}},
		{text: "#all", want: Rule{Name: "all"}, canonical: "capture#all"},
		{text: "tcp:443-443", want: Rule{Network: TCP, Ports: []PortRange{port(443)}}, canonical: "tcp:443"},
		{text: "tcp:81, 80,90-95,93-99", want: Rule{Network: TCP, Ports: []PortRange{{First: 80, Last: 81}, {First: 90, Last: 99}}}, canonical: "tcp:80-81,90-99"},
		{text: "pass", want: Rule{Action: Pass}},
		{text: "", want: Rule{}, canonical: "capture"},
		{text: "capture", want: Rule{}},
		{text: "443", want: Rule{Ports: []PortRange{port(443)}}},
		{text: "pass->reserved,local", want: Rule{Sets: []string{Reserved}, Local: true, Action: Pass}},
		{text: "tcp->lan,10.0.0.0/8,office-vpn_2", want: Rule{Network: TCP, Destinations: prefixes("10.0.0.0/8"), Sets: []string{"lan", "office-vpn_2"}}, canonical: "tcp->10.0.0.0/8,lan,office-vpn_2"},
		{text: "->local", want: Rule{Local: true}, canonical: "capture->local"},
		{text: "tcp:443->192.0.2.0/24,2001:db8::1", want: Rule{Network: TCP, Ports: []PortRange{port(443)}, Destinations: prefixes("192.0.2.0/24", "2001:db8::1/128")}, canonical: "tcp:443->192.0.2.0/24,2001:db8::1/128"},
		{text: "pass:udp->10.0.0.0/8, fd00::/8", want: Rule{Network: UDP, Destinations: prefixes("10.0.0.0/8", "fd00::/8"), Action: Pass}, canonical: "pass:udp->10.0.0.0/8,fd00::/8"},
		{text: "tcp<-192.168.1.0/24", want: Rule{Network: TCP, Sources: prefixes("192.168.1.0/24")}},
		{text: "pass:udp<-5000-5999", want: Rule{Network: UDP, SourcePorts: []PortRange{{First: 5000, Last: 5999}}, Action: Pass}},
		{text: "<-lan", want: Rule{SourceSets: []string{"lan"}}, canonical: "capture<-lan"},
		{text: "tcp:443->192.0.2.0/24<-5001, 10.0.0.1,lan,fd00::/8,5000#office", want: Rule{Network: TCP, Ports: []PortRange{port(443)}, Destinations: prefixes("192.0.2.0/24"), Sources: prefixes("10.0.0.1/32", "fd00::/8"), SourceSets: []string{"lan"}, SourcePorts: []PortRange{{First: 5000, Last: 5001}}, Name: "office"}, canonical: "tcp:443->192.0.2.0/24<-10.0.0.1/32,fd00::/8,lan,5000-5001#office"},
		{text: "pass->local<-reserved", want: Rule{Local: true, SourceSets: []string{Reserved}, Action: Pass}},
	} {
		got, err := Parse(test.text)
		if err != nil {
			t.Errorf("Parse(%q) = %v", test.text, err)
			continue
		}
		if !reflect.DeepEqual(got, test.want) {
			t.Errorf("Parse(%q) = %+v, want %+v", test.text, got, test.want)
		}
		canonical := test.canonical
		if canonical == "" {
			canonical = test.text
		}
		if s := got.String(); s != canonical {
			t.Errorf("Parse(%q).String() = %q, want %q", test.text, s, canonical)
		}
		if again, err := Parse(got.String()); err != nil || !reflect.DeepEqual(again, got) {
			t.Errorf("Parse(%q) = %+v, %v, want %+v again", got.String(), again, err, got)
		}
	}

	for _, bad := range []string{"icmp", "pass:", "tcp:0", "tcp:65536", "tcp:90-80", "tcp:http", "tcp:80:always", "udp:53:ignore-bypass", "tcp:80,", "tcp->", "tcp->example.com", "tcp->10.0.0.0/33", "tcp->local->local", "pass:->local", "tcp<-", "tcp<-,", "tcp<-local", "tcp<-0", "tcp<-65536", "tcp<-90-80", "tcp<-10.0.0.0/33", "tcp<-example.com", "tcp<-10.0.0.1->10.0.0.2", "tcp<-1-2-3", "tcp@10.0.0.0/8", "tcp<10.0.0.0/8", "tcp>10.0.0.0/8", "tcp:80->10.0.0.0/8@lan"} {
		if r, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) = %+v, want an error", bad, r)
		}
	}
}

// TestParseErrors checks that the error of a rule says what is wrong with it, a word out of place or unknown is not taken for a port.
func TestParseErrors(t *testing.T) {
	for _, test := range []struct{ text, want string }{
		{"TCP", `unknown "TCP"`},
		{"icmp", `unknown "icmp"`},
		{"tcp:http", `unknown "http"`},
		{"tcp:pass", `"pass" has to be the first field`},
		{"pass:pass", `"pass" has to be the first field`},
		{"udp:tcp", `the network "tcp" has to come before the ports`},
		{"tcp:80:always", `unexpected "always" after the ports`},
		{"tcp:0", `port 0 is no port of the traffic`},
		{"tcp:1-0", `first above last`},
		{"tcp:90-80", `first above last`},
		{"tcp: ", `the ports are empty`},
		{"pass->10.0.0.0/8#lan", `the name "lan" is of a pass rule`},
		{"tcp#", `the name after "#" is empty`},
		{"tcp#a b", `is not made of letters`},
		{"tcp#a->b", `is not made of letters`},
		{"tcp#x#y", `is not made of letters`},
		{"tcp->example.com", `destination "example.com" is neither a network nor an address`},
		{"tcp->1lan", `destination "1lan" is neither a network nor an address`},
		{"tcp<-example.com", `source "example.com" is neither a network nor an address`},
		{"tcp<-local", `"local" is no source`},
		{"tcp<-0", `source port 0 is no port`},
		{"tcp<-10.0.0.1->10.0.0.2", `the destinations after "->" come before the sources after "<-"`},
		{"tcp<-", `a source after "<-" is empty`},
		{"tcp@10.0.0.0/8", `unexpected "@", the destinations follow "->" and the sources "<-"`},
		{"tcp<10.0.0.0/8", `unexpected "<"`},
		{"tcp:80-->10.0.0.0/8", `80-`},
	} {
		_, err := Parse(test.text)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("Parse(%q) = %v, want an error with %s", test.text, err, test.want)
		}
	}
}

// FuzzParse checks that a rule ParseRule reads is read again the same from its String.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{"tcp", "pass:udp:67-68,137-138->10.0.0.0/8,local", "tcp:443->192.0.2.1,2001:db8::/32", "pass->reserved", "->local", "capture:1-65535", "udp:53->::ffff:1.2.3.4/128", "tcp:80->10.0.0.0/8,local#office", "pass->lan,reserved,local", "tcp:443->10.0.0.0/8<-192.168.0.0/16,lan,5000-5999#office", "pass:udp<-::1,53"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		r, err := Parse(text)
		if err != nil {
			return
		}
		again, err := Parse(r.String())
		if err != nil {
			t.Fatalf("Parse(%q) = %+v, whose String %q does not parse: %v", text, r, r.String(), err)
		}
		if !reflect.DeepEqual(again, r) {
			t.Fatalf("Parse(%q) = %+v, its String %q parses to %+v", text, r, r.String(), again)
		}
	})
}

// TestDecide checks that the rules are evaluated in order, the first that matches deciding, and that Local matches the addresses the caller tells are those of the machine.
func TestDecide(t *testing.T) {
	rules := []Rule{
		{Network: UDP, Ports: []PortRange{port(53)}},
		{Destinations: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}},
		{Destinations: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("::ffff:192.0.2.0/120")}, Action: Pass},
		{Network: TCP, Ports: []PortRange{port(8080)}, Local: true},
		{Local: true, Action: Pass},
		{Network: UDP, Ports: []PortRange{{First: 67, Last: 68}, {First: 137, Last: 138}, port(1900), port(5353)}, Action: Pass},
		{Network: TCP, Ports: []PortRange{port(22)}, Action: Pass},
		{Network: TCP},
		{Network: UDP},
	}
	if err := Check(rules, nil); err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, test := range []struct {
		network Network
		dst     string
		local   bool
		want    Action
	}{
		{TCP, "1.2.3.4:443", false, Capture},
		{TCP, "1.2.3.4:22", false, Pass},
		{UDP, "1.2.3.4:443", false, Capture},
		{UDP, "1.2.3.4:5353", false, Pass},
		{UDP, "1.2.3.4:53", false, Capture},
		{TCP, "10.0.0.1:443", false, Pass},
		{UDP, "10.0.0.1:443", false, Pass},
		{UDP, "10.0.0.1:53", false, Capture},
		{TCP, "10.1.0.1:22", false, Capture},
		{TCP, "192.0.2.1:443", false, Pass},
		{TCP, "[::ffff:10.0.0.1]:443", false, Pass},
		{TCP, "192.168.1.5:8080", true, Capture},
		{TCP, "192.168.1.5:443", true, Pass},
		{TCP, "192.168.1.5:443", false, Capture},
		{UDP, "192.168.1.5:53", true, Capture},
		{"icmp", "1.2.3.4:0", false, Pass},
	} {
		traffic := Traffic{Network: test.network, Dst: netip.MustParseAddrPort(test.dst), Local: test.local}
		if got := Decide(rules, nil, traffic); got != test.want {
			t.Errorf("Decide(%+v) = %v, want %v", traffic, got, test.want)
		}
	}
	if got := Decide(nil, nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort("1.2.3.4:443")}); got != Pass {
		t.Errorf("no rules decide %v, want pass", got)
	}
}

// TestDecideSources checks that a rule of sources and of source ports matches the traffic from one of its sources and from one of its source ports alone, and none whose source is not known.
func TestDecideSources(t *testing.T) {
	rules := []Rule{
		{Network: TCP, Sources: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, SourcePorts: []PortRange{{First: 5000, Last: 5999}}, Action: Pass},
		{Network: TCP, SourceSets: []string{"lan"}, Ports: []PortRange{port(22)}, Action: Pass},
		{Network: UDP, SourcePorts: []PortRange{port(68)}, Action: Pass},
		{Network: UDP, SourceSets: []string{Reserved}, Ports: []PortRange{port(53)}},
		{Network: UDP, Ports: []PortRange{port(53)}, Action: Pass},
		{},
	}
	sets := Sets{"lan": {netip.MustParsePrefix("10.0.0.0/8")}}
	if err := Check(rules, sets); err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, test := range []struct {
		network  Network
		src, dst string
		want     Action
	}{
		{TCP, "192.168.1.2:5000", "1.2.3.4:443", Pass},
		{TCP, "[::ffff:192.168.1.2]:5999", "1.2.3.4:443", Pass},
		{TCP, "192.168.1.2:6000", "1.2.3.4:443", Capture},
		{TCP, "192.168.2.2:5000", "1.2.3.4:443", Capture},
		{TCP, "10.1.2.3:40000", "1.2.3.4:22", Pass},
		{TCP, "10.1.2.3:40000", "1.2.3.4:23", Capture},
		{TCP, "8.8.4.4:40000", "1.2.3.4:22", Capture},
		{UDP, "8.8.4.4:68", "1.2.3.4:67", Pass},
		{UDP, "192.168.1.2:40000", "1.2.3.4:53", Capture},
		{UDP, "8.8.4.4:40000", "1.2.3.4:53", Pass},
		{TCP, "", "1.2.3.4:22", Capture},
		{UDP, "", "1.2.3.4:53", Pass},
	} {
		traffic := Traffic{Network: test.network, Dst: netip.MustParseAddrPort(test.dst)}
		if test.src != "" {
			traffic.Src = netip.MustParseAddrPort(test.src)
		}
		if got := Decide(rules, sets, traffic); got != test.want {
			t.Errorf("Decide(%+v) = %v, want %v", traffic, got, test.want)
		}
		m := NewMatcher(rules, sets)
		got := Pass
		if r, ok := m.First(traffic); ok {
			got = r.Action
		}
		if got != test.want {
			t.Errorf("Matcher.First(%+v) = %v, want %v", traffic, got, test.want)
		}
	}
	for _, r := range []Rule{{Sources: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}, {SourcePorts: []PortRange{{First: 1, Last: 65535}}}} {
		if got := Decide([]Rule{r}, nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort("1.2.3.4:443")}); got != Pass {
			t.Errorf("%q decides %v for traffic of no known source, want pass", r, got)
		}
	}
}

// TestCheckReachable checks that Check refuses a rule an earlier one matches all the traffic of, and only such a rule.
func TestCheckReachable(t *testing.T) {
	for _, test := range []struct {
		rules []string
		// never is the number of the rule never reached, 0 for none.
		never int
	}{
		{[]string{"tcp", "tcp:443"}, 2},
		{[]string{"capture", "pass:udp:53"}, 2},
		{[]string{"udp:53", "udp"}, 0},
		{[]string{"tcp:443", "tcp"}, 0},
		{[]string{"tcp", "udp", "tcp->10.0.0.0/8"}, 3},
		{[]string{"tcp:1-100,101-200", "pass:tcp:50-150"}, 2},
		{[]string{"tcp:1-100,102-200", "pass:tcp:50-150"}, 0},
		{[]string{"tcp:80", "tcp:80-81"}, 0},
		{[]string{"pass->10.0.0.0/8", "tcp->10.1.0.0/16"}, 2},
		{[]string{"pass->10.1.0.0/16", "tcp->10.0.0.0/8"}, 0},
		{[]string{"pass->::ffff:10.0.0.0/104", "tcp->10.1.2.3/32"}, 2},
		{[]string{"pass->10.0.0.0/8", "tcp->10.1.0.0/16,local"}, 0},
		{[]string{"pass->local", "tcp->local"}, 2},
		{[]string{"pass->local", "tcp"}, 0},
		{[]string{"pass->0.0.0.0/0,::/0", "tcp"}, 0},
		{[]string{"pass<-10.0.0.0/8", "tcp"}, 0},
		{[]string{"pass<-10.0.0.0/8", "tcp<-10.1.0.0/16"}, 2},
		{[]string{"pass<-10.1.0.0/16", "tcp<-10.0.0.0/8"}, 0},
		{[]string{"pass", "tcp<-10.0.0.0/8"}, 2},
		{[]string{"pass<-1000-2000", "tcp<-1500"}, 2},
		{[]string{"pass<-1000-2000", "tcp<-1500,3000"}, 0},
		{[]string{"pass<-1000-2000", "tcp"}, 0},
		{[]string{"pass:tcp<-10.0.0.0/8,1000-2000", "tcp:443->192.0.2.0/24<-10.1.0.0/16,1500#a"}, 2},
		{[]string{"pass:tcp<-10.0.0.0/8,1000-2000", "tcp:443->192.0.2.0/24<-10.1.0.0/16#a"}, 0},
		{[]string{"pass<-reserved", "tcp<-192.168.1.0/24"}, 2},
		{defaultRulesText(t), 0},
	} {
		var rules []Rule
		for _, s := range test.rules {
			r, err := Parse(s)
			if err != nil {
				t.Fatalf("Parse(%q): %v", s, err)
			}
			rules = append(rules, r)
		}
		err := Check(rules, nil)
		if test.never == 0 {
			if err != nil {
				t.Errorf("Check(%q) = %v, want nil", test.rules, err)
			}
			continue
		}
		if want := fmt.Sprintf("rule %d %q is never reached", test.never, test.rules[test.never-1]); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Check(%q) = %v, want an error with %s", test.rules, err, want)
		}
	}
}

// TestNameOf checks that the name a ctx carries is the one it was given, and none without one.
func TestNameOf(t *testing.T) {
	ctx := context.Background()
	if got := NameOf(ctx); got != "" {
		t.Errorf("NameOf a ctx without a name = %q", got)
	}
	if got := NameOf(WithName(ctx, "office")); got != "office" {
		t.Errorf("NameOf = %q, want office", got)
	}
	if err := Check([]Rule{{Network: TCP, Name: "x"}, {Action: Pass, Name: "y"}}, nil); err == nil || !strings.Contains(err.Error(), "rule 2") {
		t.Errorf("Check of a named pass rule = %v, want it refused", err)
	}
	if !Named([]Rule{{Network: TCP}, {Name: "x"}}) || Named([]Rule{{Network: TCP}}) {
		t.Error("Named does not tell the rules with a name")
	}
}

// defaultRulesText returns Defaults in the form ParseRule reads.
func defaultRulesText(t *testing.T) []string {
	var texts []string
	for _, r := range Defaults() {
		texts = append(texts, r.String())
	}
	return texts
}

// TestSets checks the sets of the rules: which are refused, that the rules match the networks of the sets they name once resolved, and that a rule of sets alone never matches every destination.
func TestSets(t *testing.T) {
	lan := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.0.0/16")}
	sets := Sets{"lan": lan, "vpn": {netip.MustParsePrefix("11.0.0.0/8")}}
	if err := sets.Check(); err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, test := range []struct {
		sets Sets
		want string
	}{
		{Sets{"": lan}, `the set name ""`},
		{Sets{"1lan": lan}, `the set name "1lan"`},
		{Sets{"a.b": lan}, `the set name "a.b"`},
		{Sets{Reserved: lan}, `the set "reserved" is a word of the rules`},
		{Sets{"local": lan}, `the set "local" is a word of the rules`},
		{Sets{"empty": nil}, `the set "empty" has no networks`},
		{Sets{"bad": {{}}}, `the set "bad" has invalid Prefix`},
	} {
		if err := test.sets.Check(); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("Check of %v = %v, want an error with %s", test.sets, err, test.want)
		}
	}

	parse := func(texts ...string) []Rule {
		rules := make([]Rule, len(texts))
		for i, s := range texts {
			r, err := Parse(s)
			if err != nil {
				t.Fatalf("Parse(%q): %v", s, err)
			}
			rules[i] = r
		}
		return rules
	}
	rules := parse("pass->lan,reserved", "tcp->vpn#vpn", "tcp")
	if rules[0].AnyDestination() || rules[1].AnyDestination() {
		t.Fatal("a rule of sets matches every destination")
	}
	if err := Check(rules, sets); err != nil {
		t.Fatalf("Check: %v", err)
	}
	resolved, err := Resolve(rules, sets)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if want := append(slices.Clone(lan), reserved.Prefixes()...); !slices.Equal(resolved[0].Destinations, want) || resolved[0].Sets != nil {
		t.Fatalf("the rule of the sets lan and reserved is resolved to %v, %v, want the networks of both", resolved[0].Destinations, resolved[0].Sets)
	}
	if len(rules[0].Destinations) != 0 {
		t.Fatal("Resolve changed the rules it resolved")
	}
	for _, test := range []struct {
		dst  string
		want Action
	}{
		{"192.168.1.1:443", Pass},
		{"172.16.0.1:443", Pass},
		{"11.1.1.1:443", Capture},
		{"1.2.3.4:443", Capture},
	} {
		if got := Decide(resolved, nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort(test.dst)}); got != test.want {
			t.Errorf("Decide(%s) = %v, want %v", test.dst, got, test.want)
		}
	}
	// Decide knows the sets of its Sets, and Reserved, without resolving.
	for _, test := range []struct {
		dst  string
		want Action
	}{
		{"192.168.1.1:443", Pass},
		{"11.1.1.1:443", Capture},
	} {
		if got := Decide(rules, sets, Traffic{Network: TCP, Dst: netip.MustParseAddrPort(test.dst)}); got != test.want {
			t.Errorf("Decide(%s) with the sets = %v, want %v", test.dst, got, test.want)
		}
	}
	// Without them only Reserved is known: the rule of the set vpn alone matches nothing, it does not match every destination.
	if got := Decide(rules[1:2], nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort("1.2.3.4:443")}); got != Pass {
		t.Errorf("Decide of an unknown set = %v, want pass", got)
	}
	if got := Decide(rules, nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort("172.16.0.1:443")}); got != Pass {
		t.Errorf("Decide of the reserved set = %v, want pass", got)
	}
	if got := Decide(rules, nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort("192.168.1.1:443")}); got != Pass {
		t.Errorf("Decide of a set inside the reserved one = %v, want pass", got)
	}

	for _, test := range []struct {
		rules []string
		sets  Sets
		want  string
	}{
		{[]string{"tcp->wan"}, sets, `rule 1 "tcp->wan": no set is named ["wan"]`},
		{[]string{"pass->lan", "tcp->10.1.0.0/16"}, sets, `rule 2 "tcp->10.1.0.0/16" is never reached, rule 1 "pass->lan" before it`},
		{[]string{"tcp->lan"}, Sets{"lan": nil}, `the set "lan" has no networks`},
	} {
		if err := Check(parse(test.rules...), test.sets); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("Check(%q) = %v, want an error with %s", test.rules, err, test.want)
		}
	}
}

// TestOfSources checks that the rules of a family keep the sources of the family alone, leave out those of sources of the other family alone, and stop after a rule that matches all of the traffic only when it matches every source.
func TestOfSources(t *testing.T) {
	parse := func(texts ...string) []Rule {
		var rules []Rule
		for _, s := range texts {
			r, err := Parse(s)
			if err != nil {
				t.Fatal(err)
			}
			rules = append(rules, r)
		}
		return rules
	}
	rules := parse("tcp<-fd00::/8", "tcp<-10.0.0.0/8,fd00::/8", "capture->0.0.0.0/0,::/0<-1000", "capture->0.0.0.0/0,::/0<-::ffff:0.0.0.0/96", "capture->0.0.0.0/0,::/0", "udp")
	var got []string
	for _, r := range Of(rules, spec.IPv4) {
		got = append(got, r.String())
	}
	if want := []string{"tcp<-10.0.0.0/8", "capture->0.0.0.0/0<-1000", "capture->0.0.0.0/0<-0.0.0.0/0"}; !slices.Equal(got, want) {
		t.Errorf("Of(IPv4) = %q, want %q", got, want)
	}
	got = nil
	for _, r := range Of(rules, spec.IPv6) {
		got = append(got, r.String())
	}
	if want := []string{"tcp<-fd00::/8", "tcp<-fd00::/8", "capture->::/0<-1000", "capture->::/0"}; !slices.Equal(got, want) {
		t.Errorf("Of(IPv6) = %q, want %q", got, want)
	}
}
