package engine

import (
	"slices"
	"testing"

	"github.com/wzshiming/netflow/rule"
)

// TestKernel checks the rules the backends install for rules that sniff: those that capture or reject captured without what the backends cannot match, a protocol and domains, which may be at any address; those that let the traffic through left out. A reject rule that sniffs nothing is the system's, unless the capture lets through traffic it may match before it: pass:unknown leaves the traffic of every destination to the capture, which then rejects the UDP to port 443 itself.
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
	want := []string{"pass->@reserved", "udp", "ads=tcp->443", "tcp->22", "tcp->192.0.2.0/24:443", "tcp->25", "udp->443"}
	if !slices.Equal(got, want) {
		t.Errorf("kernel = %q, want %q", got, want)
	}
}

// TestKernelNarrowPasses checks that a rule that lets the traffic through is installed with its wide destinations alone, IPv4 prefixes of at most 16 bits and IPv6 ones of at most 48, left out when it has only narrow ones, which the capture lets through, and that a reject rule after it that may match their traffic is installed as a capture rule.
func TestKernelNarrowPasses(t *testing.T) {
	var rules []rule.Rule
	for _, s := range []string{"pass->10.0.0.0/8,192.0.2.7,fc00::/7,2001:db8:1::/64", "pass->198.51.100.0/24", "reject:tcp->81", "reject:tcp->172.16.0.0/12:82", "reject:tcp->192.0.2.0/24:83", "tcp"} {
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
	want := []string{"pass->10.0.0.0/8,fc00::/7", "tcp->81", "reject:tcp->172.16.0.0/12:82", "tcp->192.0.2.0/24:83", "tcp"}
	if !slices.Equal(got, want) {
		t.Errorf("kernel = %q, want %q", got, want)
	}
	if !matchesFlows(rules) {
		t.Error("matchesFlows = false, want the capture to match the flows of the narrow destinations")
	}
	if wides := []rule.Rule{rules[0], rules[len(rules)-1]}; !matchesFlows(wides) {
		t.Error("matchesFlows of a rule of wide and narrow destinations = false, want true")
	}
	if wides := []rule.Rule{{Destinations: rules[0].Destinations[:1], Action: rule.Pass}, rules[len(rules)-1]}; matchesFlows(wides) {
		t.Error("matchesFlows of wide destinations alone = true, want false: the backend matches them")
	}
}
