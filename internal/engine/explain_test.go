package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy/internal/redirect"
)

func parseTestRules(t *testing.T, texts ...string) []rule.Rule {
	t.Helper()
	var rules []rule.Rule
	for _, text := range texts {
		r, err := rule.Parse(text)
		if err != nil {
			t.Fatalf("Parse(%q): %v", text, err)
		}
		rules = append(rules, r)
	}
	return rules
}

// TestExplain checks the explanation of rules with every backend: the sockets, with the port of Listen or placeholders, what the backend installs, which redirects to them, and the rules the process decides by.
func TestExplain(t *testing.T) {
	rules := parseTestRules(t, "pass->@reserved", "reject:tcp->81", "reject:quic", "dns=udp->53", "tcp")
	want := map[string]string{
		"iptables":  "-A TPROXY_OUTPUT -p udp --dport 53 -j REDIRECT --to-ports 65003",
		"nftables":  "udp dport 53 redirect to :65003",
		"pf":        "rdr on $lo inet proto udp from any to any port 53 -> 127.0.0.1 port 65003",
		"windivert": "udp.SrcPort == 65003",
	}
	for _, backend := range redirect.AllBackends() {
		e, err := Explain(Config{Backend: backend, Rules: rules})
		if err != nil {
			t.Fatalf("Explain with %s: %v", backend, err)
		}
		if e.Backend != backend || len(e.Families) != 2 || e.Families[0].Family != redirect.IPv4 || e.Families[1].Family != redirect.IPv6 {
			t.Fatalf("Explain with %s = %+v, want the IPv4 and the IPv6 traffic of %s", backend, e, backend)
		}
		f := e.Families[0]
		// The datagrams of QUIC are captured to the socket of any port, the rule that rejects them sniffs.
		wantSockets := []Socket{{Network: "tcp", Port: 65001}, {Network: "udp", Port: 65002}, {Network: "udp", Target: 53, Port: 65003}}
		if !slices.Equal(f.Sockets, wantSockets) {
			t.Errorf("the sockets with %s are %+v, want %+v", backend, f.Sockets, wantSockets)
		}
		var system strings.Builder
		for _, p := range f.System {
			system.WriteString(p.Command + "\n" + p.Text)
		}
		if !strings.Contains(system.String(), want[backend]) {
			t.Errorf("what %s installs has no %q:\n%s", backend, want[backend], system.String())
		}
		var process []string
		for _, r := range f.Process {
			process = append(process, r.String())
		}
		if want := []string{"reject:quic", "dns=udp->53", "tcp"}; !slices.Equal(process, want) {
			t.Errorf("the process decides with %s by %q, want %q", backend, process, want)
		}
	}
}

// TestExplainListen checks that the listener and the socket of the datagrams to any port take the port of Listen, the socket of a single port a placeholder, and that a family no rule captures is left out.
func TestExplainListen(t *testing.T) {
	e, err := Explain(Config{Backend: "iptables", Listen: "127.0.0.1:1080", Rules: parseTestRules(t, "tcp->0.0.0.0/0", "udp->0.0.0.0/0:53", "udp->0.0.0.0/0")})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Families) != 1 || e.Families[0].Family != redirect.IPv4 {
		t.Fatalf("Explain of IPv4 rules = %+v, want the IPv4 traffic alone", e)
	}
	want := []Socket{{Network: "tcp", Port: 1080}, {Network: "udp", Port: 1080}, {Network: "udp", Target: 53, Port: 65001}}
	if got := e.Families[0].Sockets; !slices.Equal(got, want) {
		t.Errorf("the sockets are %+v, want %+v", got, want)
	}
	if e.Families[0].Process != nil {
		t.Errorf("the process decides by %v, want nothing: the system decides it all", e.Families[0].Process)
	}
}

// TestExplainRefuses checks that Explain refuses what Open refuses, and a backend no platform has.
func TestExplainRefuses(t *testing.T) {
	for _, cfg := range []Config{
		{Backend: "no-such-backend", Rules: parseTestRules(t, "tcp")},
		{Backend: "iptables", Rules: parseTestRules(t, "pass->@reserved")},
		{Backend: "iptables", Rules: parseTestRules(t, "tcp->@office")},
	} {
		if e, err := Explain(cfg); err == nil {
			t.Errorf("Explain(%+v) = %+v, want an error", cfg, e)
		}
	}
}

// TestProcessRules checks the rules the capture still decides by once the backend took what it decides alone.
func TestProcessRules(t *testing.T) {
	for _, test := range []struct {
		name  string
		rules []string
		want  []string
	}{
		{"the system decides it all", []string{"pass->@reserved", "reject:tcp->81", "tcp", "udp"}, nil},
		{"a name is decided in the process", []string{"pass->@reserved", "web=tcp->80", "tcp"}, []string{"web=tcp->80", "tcp"}},
		{"before the first rule that sniffs", []string{"pass->@reserved", "reject:tcp->81", "reject:quic", "tcp", "udp"}, []string{"reject:quic", "tcp", "udp"}},
		{"after the first rule that sniffs", []string{"pass->@reserved", "reject:tls", "pass->10.0.0.0/8", "reject:tcp->81", "tcp"}, []string{"reject:tls", "pass->10.0.0.0/8", "reject:tcp->81", "tcp"}},
		{"a capture rule before it", []string{"tcp->22", "pass:http", "tcp"}, []string{"tcp->22", "pass:http", "tcp"}},
	} {
		var got []string
		for _, r := range processRules(parseTestRules(t, test.rules...)) {
			got = append(got, r.String())
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: processRules(%q) = %q, want %q", test.name, test.rules, got, test.want)
		}
	}
}
