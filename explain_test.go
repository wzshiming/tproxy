package tproxy

import (
	"strings"
	"testing"

	"github.com/wzshiming/netflow/rule"
)

// TestExplainString checks the text of an explanation: the backend, the rules the system installs, those of a family alone named so, and for each family the sockets, what the system installs under its command, and the rules of the process.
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
		"\nrules:\n",
		"  pass tcp to 0.0.0.0/8,",
		"224.0.0.0/3 (and 4 narrower networks in the process) (IPv4 only)  # rule 1\n",
		"  pass udp to 0.0.0.0/8,",
		"ff00::/8 (and 6 narrower networks in the process)  # rule 1\n",
		"  redirect udp -> 65002  # rule 2\n",
		"  redirect tcp to 0.0.0.0/0 -> 65001 (IPv4 only)  # rule 3\n",
		"\n== IPv4\n",
		"  tcp listener on port 65001\n",
		"  udp socket on port 65002\n",
		"  # nft -f -\n",
		"  table ip tproxy_nat {\n",
		"\nprocess:\n  pass->@reserved\n  reject:quic\n  tcp->0.0.0.0/0\n",
		"\n== IPv6\n",
		"  # nft -f -\n",
		"\nprocess:\n  pass->@reserved\n  reject:quic\n",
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
