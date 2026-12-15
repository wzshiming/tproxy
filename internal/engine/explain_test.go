package engine

import (
	"errors"
	"slices"
	"strconv"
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
		// @reserved has blocks too narrow for the backend, 192.0.2.0/24 for one, whose traffic the process lets through: it decides from that rule on.
		if want := []string{"pass->@reserved", "reject:tcp->81", "reject:quic", "dns=udp->53", "tcp"}; !slices.Equal(process, want) {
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

// TestExplainGateway checks that Explain shows what a gateway installs, the rules hooked where the traffic the machine routes passes as well, and refuses a gateway of a backend that cannot be one.
func TestExplainGateway(t *testing.T) {
	for backend, hook := range map[string]string{"iptables": "-A PREROUTING", "nftables": "hook prerouting"} {
		e, err := Explain(Config{Backend: backend, Rules: parseTestRules(t, "tcp"), Gateway: true})
		if err != nil {
			t.Fatalf("Explain of a gateway of %s: %v", backend, err)
		}
		if len(e.Families) == 0 || len(e.Families[0].System) == 0 || !strings.Contains(e.Families[0].System[0].Text, hook) {
			t.Errorf("Explain of a gateway of %s = %+v, want the rules hooked with %q", backend, e, hook)
		}
	}
	for _, backend := range []string{"pf", "windivert"} {
		if _, err := Explain(Config{Backend: backend, Rules: parseTestRules(t, "tcp"), Gateway: true}); !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("Explain of a gateway of %s: %v, want an error that wraps errors.ErrUnsupported", backend, err)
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

// TestExplainRules checks the rules the backend installs, of both families together: a rule of both families is told once, with the destinations of both, one of a family alone names that family, the rules that let the traffic through after the last that redirects or rejects it are left out, as Render leaves them out, and each tells the index of the rule it is installed for.
func TestExplainRules(t *testing.T) {
	rules := parseTestRules(t, "udp->53", "pass->10.0.0.0/8,fc00::/7", "reject:tcp->81", "pass:tls", "tcp->1.1.1.1", "udp", "pass->@local")
	e, err := Explain(Config{Backend: "nftables", Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		origin   int
		families string
		rule     string
	}
	var got []row
	for _, r := range e.Rules {
		var families []string
		for _, f := range r.Families {
			families = append(families, f.String())
		}
		got = append(got, row{r.Origin, strings.Join(families, ","), r.Rule.Network + " to=" + strconv.Itoa(r.Rule.To) + " reject=" + strconv.FormatBool(r.Rule.Reject)})
	}
	want := []row{
		{0, "IPv4,IPv6", "udp to=65003 reject=false"},
		{1, "IPv4,IPv6", "tcp to=0 reject=false"},
		{1, "IPv4,IPv6", "udp to=0 reject=false"},
		{2, "IPv4,IPv6", "tcp to=0 reject=true"},
		{4, "IPv4", "tcp to=65001 reject=false"},
		{5, "IPv4,IPv6", "udp to=65002 reject=false"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("the rules are\n%v\nwant\n%v", got, want)
	}
	var reserved int
	for _, p := range e.Rules[1].Rule.Destinations {
		if p.Addr().Is6() {
			reserved |= 2
		} else {
			reserved |= 1
		}
	}
	if reserved != 3 {
		t.Errorf("the destinations of the pass rule are %v, want those of IPv4 and IPv6", e.Rules[1].Rule.Destinations)
	}
}
