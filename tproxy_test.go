package tproxy

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/wzshiming/netflow/rule"
)

// TestDefaultConfig checks that the rules are defaults of DefaultConfig, which each call makes anew, and that they decide as their text says.
func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if !reflect.DeepEqual(cfg.Rules, DefaultRules()) || !slices.Equal(cfg.Rules[0].Sets, []string{Reserved}) {
		t.Fatalf("DefaultConfig() = %+v, want DefaultRules, which let the set Reserved through", cfg)
	}
	var texts []string
	for _, r := range cfg.Rules {
		texts = append(texts, r.String())
	}
	if want := []string{"pass->@reserved,@local", "pass:udp->67..68,137..138,1900,5353", "tcp"}; !slices.Equal(texts, want) {
		t.Errorf("the default rules are %q, want %q", texts, want)
	}
	for _, test := range []struct {
		traffic Traffic
		want    Action
	}{
		{Traffic{Network: TCP, Dst: netip.MustParseAddrPort("1.2.3.4:443")}, ActionCapture},
		{Traffic{Network: TCP, Dst: netip.MustParseAddrPort("192.168.1.1:443")}, ActionPass},
		{Traffic{Network: TCP, Dst: netip.MustParseAddrPort("1.2.3.4:443"), Local: true}, ActionPass},
		{Traffic{Network: UDP, Dst: netip.MustParseAddrPort("1.2.3.4:53")}, ActionPass},
		// The traffic an IPv6-only network sends to the IPv4 Internet, through the NAT64 prefix.
		{Traffic{Network: TCP, Dst: netip.MustParseAddrPort("[64:ff9b::c000:201]:443")}, ActionCapture},
	} {
		if got := cfg.Decide(test.traffic); got != test.want {
			t.Errorf("Decide(%+v) = %v, want %v", test.traffic, got, test.want)
		}
	}
}

// TestDecideSets checks that Decide knows the sets of the Config, and that a rule of a set the Config has not matches nothing.
func TestDecideSets(t *testing.T) {
	office, err := ParseRule("tcp->@office")
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Rules: []Rule{office}, Sets: Sets{"office": {netip.MustParsePrefix("192.0.2.0/24")}}}
	in := Traffic{Network: TCP, Dst: netip.MustParseAddrPort("192.0.2.1:443")}
	out := Traffic{Network: TCP, Dst: netip.MustParseAddrPort("1.2.3.4:443")}
	if got := cfg.Decide(in); got != ActionCapture {
		t.Errorf("Decide of an address of the set = %v, want capture", got)
	}
	if got := cfg.Decide(out); got != ActionPass {
		t.Errorf("Decide of an address outside the set = %v, want pass", got)
	}
	cfg.Sets = nil
	if got := cfg.Decide(out); got != ActionPass {
		t.Errorf("Decide of a rule of an unknown set = %v, want pass", got)
	}
}

// TestDefaultRules checks the default rules, which each call makes anew.
func TestDefaultRules(t *testing.T) {
	rules := DefaultRules()
	for i, r := range rules {
		if r.String() != defaultRules[i] {
			t.Errorf("default rule %d is %q, want %q", i+1, r, defaultRules[i])
		}
	}
	if err := rule.Check(rules, nil); err != nil {
		t.Fatalf("Check of the defaults: %v", err)
	}
	rules[0].Sets[0], rules[1].Ports[0] = "changed", PortRange{}
	if again := DefaultRules(); again[0].Sets[0] != Reserved || again[1].Ports[0] == (PortRange{}) {
		t.Fatalf("a change to the default rules changed the next ones")
	}
}
