package engine

import (
	"slices"
	"testing"

	"github.com/wzshiming/netflow/rule"
)

// TestKernel checks the rules the backends install for rules that sniff: those that capture or reject captured without what the backends cannot match, a protocol and domains, which may be at any address; those that let the traffic through left out. A reject rule that sniffs nothing is the system's.
func TestKernel(t *testing.T) {
	var rules []rule.Rule
	for _, s := range []string{"pass->@reserved", "reject:quic->*.ads.example", "pass:tls->example.com:443", "ads=tls->*.ads.example:443,10.0.0.0/8:443", "ssh->22", "tcp->192.0.2.0/24:443", "pass:ssh", "reject:tcp:unknown->25", "pass:unknown", "reject:udp->443"} {
		r, err := rule.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	var got []string
	for _, r := range kernel(rules) {
		got = append(got, r.String())
	}
	want := []string{"pass->@reserved", "udp", "ads=tcp->443", "tcp->22", "tcp->192.0.2.0/24:443", "tcp->25", "reject:udp->443"}
	if !slices.Equal(got, want) {
		t.Errorf("kernel = %q, want %q", got, want)
	}
}
