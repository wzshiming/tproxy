package tproxy

import (
	"strings"
	"testing"

	"github.com/wzshiming/netflow/rule"
)

// TestExplainString checks the text of an explanation: the backend, and for each family the sockets, what the system installs under its command, and the rules of the process.
func TestExplainString(t *testing.T) {
	var rules []rule.Rule
	for _, text := range []string{"pass->@reserved", "reject:quic", "tcp->0.0.0.0/0"} {
		r, err := rule.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	e, err := Explain(Config{Backend: "nftables", Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	text := e.String()
	at := 0
	for _, want := range []string{
		"backend: nftables\n",
		"\n== IPv4\n",
		"  tcp listener on port 65001\n",
		"  udp socket on port 65002\n",
		"  # nft -f -\n",
		"  table ip tproxy_nat {\n",
		"\nprocess:\n  reject:quic\n  tcp->0.0.0.0/0\n",
		"\n== IPv6\n",
		"  # nft -f -\n",
		"\nprocess:\n  reject:quic\n",
	} {
		i := strings.Index(text[at:], want)
		if i < 0 {
			t.Fatalf("the explanation has no %q after what comes before it:\n%s", want, text)
		}
		at += i + len(want)
	}
}

// TestAllBackends checks that Explain knows the backends of every platform.
func TestAllBackends(t *testing.T) {
	if got := strings.Join(AllBackends(), " "); got != "iptables nftables pf windivert" {
		t.Errorf("AllBackends() = %q", got)
	}
}
