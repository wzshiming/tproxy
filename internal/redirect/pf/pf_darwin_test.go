package pf

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// testRules returns the rules that redirect the TCP traffic to tcp, the UDP traffic to udp and the DNS queries, whatever server they are sent to, to dns, a port of 0 redirecting nothing, and that let the UDP traffic to the ports of passed through, in the order the backends get them.
func testRules(tcp, udp, dns int, passed ...int) spec.Rules {
	var rules spec.Rules
	if dns != 0 {
		rules = append(rules, spec.Rule{Network: spec.UDP, Ports: []spec.PortRange{{First: 53, Last: 53}}, To: dns})
	}
	if len(passed) != 0 {
		rule := spec.Rule{Network: spec.UDP}
		for _, port := range passed {
			rule.Ports = append(rule.Ports, spec.PortRange{First: uint16(port), Last: uint16(port)})
		}
		rules = append(rules, rule)
	}
	if tcp != 0 {
		rules = append(rules, spec.Rule{Network: spec.TCP, To: tcp})
	}
	if udp != 0 {
		rules = append(rules, spec.Rule{Network: spec.UDP, To: udp})
	}
	return rules.Trim()
}

// bypassed returns rules with the rules that let the traffic of both networks to the addresses of the machine and to the reserved networks of the family of f through, after the rule of the DNS queries and before the others.
func bypassed(f *family, rules spec.Rules) spec.Rules {
	var dsts []netip.Prefix
	for _, p := range rule.ReservedPrefixes() {
		if p.Addr().Is4() == (f == ipv4) {
			dsts = append(dsts, p)
		}
	}
	at := 0
	for at < len(rules) && rules[at].To != 0 && rules[at].Single() == 53 {
		at++
	}
	var pass spec.Rules
	for _, network := range spec.Networks {
		pass = append(pass, spec.Rule{Network: network, Destinations: dsts, Local: true})
	}
	return slices.Concat(rules[:at], pass, rules[at:]).Trim()
}

// checkRuleset asks pfctl to parse a ruleset without loading it, this needs neither root privileges nor changes to the running configuration.
func checkRuleset(t *testing.T, ruleset string, args ...string) {
	t.Helper()
	if _, err := exec.LookPath("pfctl"); err != nil {
		t.Skip("pfctl is not available")
	}
	cmd := exec.Command("pfctl", append(args, "-n", "-f", "-")...)
	cmd.Stdin = strings.NewReader(ruleset)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("pfctl rejected the ruleset:\n%s\n%s\n%v", ruleset, out, err)
	}
}

func TestAnchorRuleset(t *testing.T) {
	passed := []int{67, 68, 5353}
	pf := &Redirector{f: ipv4}
	rules := func(tcp, udp, dns int) spec.Rules {
		return bypassed(ipv4, testRules(tcp, udp, dns, passed...))
	}

	for _, test := range []struct {
		name    string
		ruleset string
	}{
		{"tcp only", pf.anchorRuleset(rules(1080, 0, 0))},
		{"with dns", pf.anchorRuleset(rules(1080, 0, 1053))},
		{"with udp", pf.anchorRuleset(rules(1080, 1081, 0))},
		{"with udp and dns", pf.anchorRuleset(rules(1080, 1081, 1053))},
		{"udp only", pf.anchorRuleset(rules(0, 1081, 0))},
		{"no destinations", pf.anchorRuleset(testRules(1080, 1081, 1053, passed...))},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkRuleset(t, test.ruleset, "-a", anchorName)
		})
	}

	tcpOnly := pf.anchorRuleset(rules(1080, 0, 0))
	for _, want := range []string{
		"table <TPROXY_DST0> { 0.0.0.0/8 10.0.0.0/8 ",
		"no rdr on $lo inet proto tcp from any to <TPROXY_DST0> port 1:65535",
		"no rdr on $lo inet proto tcp from any to self port 1:65535",
		"rdr on $lo inet proto tcp from any to any port 1:65535 -> 127.0.0.1 port 1080",
		// The traffic of the proxy leaves whatever interface it leaves through.
		"pass out quick on ! $lo inet proto { tcp, udp } from any to any tos 0x2e",
		"pass out quick on ! $lo inet proto tcp from any to <TPROXY_DST0> port 1:65535",
		// Only the packet that opens a connection is redirected, an answer to a connection another machine opened is not.
		"pass out quick on ! $lo route-to $lo inet proto tcp from any to any port 1:65535 flags S/SA keep state",
	} {
		if !strings.Contains(tcpOnly, want) {
			t.Errorf("the TCP ruleset is missing %q:\n%s", want, tcpOnly)
		}
	}
	for _, unwanted := range []string{"route-to $lo inet proto udp", "nat on $lo", "pass out quick on $lo", "proto udp", "$dev"} {
		if strings.Contains(tcpOnly, unwanted) {
			t.Fatalf("the TCP-only ruleset has %q:\n%s", unwanted, tcpOnly)
		}
	}

	withDNS := pf.anchorRuleset(rules(1080, 0, 1053))
	for _, want := range []string{
		// Every flow gets a source of its own on lo0, see translationRules. The queries of the DNS relay to a server of the machine itself keep theirs.
		"no nat on $lo inet proto udp from any port 40000:44999 to any port 53",
		"nat on $lo inet proto udp from any to any port 53 -> 127.64.0.0/10 port 45000:65535 random",
		"no rdr on $lo inet proto udp from any port 40000:44999 to any port 53",
		"rdr on $lo inet proto udp from any to any port 53 -> 127.0.0.1 port 1053",
		// The server of a VPN, such as the 100.100.100.100 of Tailscale, is reached through an interface of its own, the queries are captured whatever interface they leave through.
		"pass out quick on ! $lo route-to $lo inet proto udp from any to any port 53 no state",
		"pass out quick on $lo inet proto udp from any to any port 53 keep state (if-bound)",
	} {
		if !strings.Contains(withDNS, want) {
			t.Errorf("the DNS ruleset is missing %q:\n%s", want, withDNS)
		}
	}
	// The DNS queries are captured whatever server they are sent to: their rules come first, after the one that lets the traffic of the proxy out.
	for _, order := range [][2]string{
		{"nat on $lo inet proto udp from any to any port 53", "no rdr on $lo inet proto tcp from any to <TPROXY_DST0>"},
		{"rdr on $lo inet proto udp from any to any port 53", "no rdr on $lo inet proto tcp from any to <TPROXY_DST0>"},
		{"tos 0x2e", "route-to $lo inet proto udp from any to any port 53"},
		{"route-to $lo inet proto udp from any to any port 53", "pass out quick on ! $lo inet proto tcp from any to <TPROXY_DST0>"},
	} {
		if !(strings.Index(withDNS, order[0]) < strings.Index(withDNS, order[1])) {
			t.Errorf("%q comes after %q:\n%s", order[0], order[1], withDNS)
		}
	}
	// The rest of the UDP traffic is never redirected, the rules that let it through are left out.
	if strings.Contains(withDNS, "1:65535 no state") || strings.Contains(withDNS, "proto udp from any to <TPROXY_DST0>") || strings.Contains(withDNS, "{ 67, 68, 5353 }") {
		t.Errorf("the DNS ruleset has rules of the rest of the UDP traffic:\n%s", withDNS)
	}

	withUDP := pf.anchorRuleset(rules(1080, 1081, 1053))
	for _, want := range []string{
		"no nat on $lo inet proto udp from any to <TPROXY_DST0> port 1:65535",
		"no nat on $lo inet proto udp from any to self port 1:65535",
		"no nat on $lo inet proto udp from any to any port { 67, 68, 5353 }",
		"nat on $lo inet proto udp from any to any port 1:65535 -> 127.64.0.0/10 port 45000:65535 random",
		"no rdr on $lo inet proto udp from any to any port { 67, 68, 5353 }",
		"rdr on $lo inet proto udp from any to any port 1:65535 -> 127.0.0.1 port 1081",
		"pass out quick on ! $lo inet proto udp from any to any port { 67, 68, 5353 }",
		"pass out quick on $lo inet proto udp from any to any port { 67, 68, 5353 } no state",
		"pass out quick on $lo inet proto udp from any to <TPROXY_DST0> port 1:65535 no state",
		"pass out quick on ! $lo route-to $lo inet proto udp from any to any port 1:65535 no state",
		"pass out quick on $lo inet proto udp from any to any port 1:65535 keep state (if-bound)",
	} {
		if !strings.Contains(withUDP, want) {
			t.Errorf("the UDP ruleset is missing %q:\n%s", want, withUDP)
		}
	}
	// The rules of both networks share the table of their destinations.
	if got := strings.Count(withUDP, "table <"); got != 1 {
		t.Errorf("the UDP ruleset has %d tables, want 1:\n%s", got, withUDP)
	}
	// A state on the way out would be found before the one of the flow on lo0, and the datagrams of a socket with two destinations would be dropped again.
	if strings.Contains(withUDP, "! $lo inet proto udp from any to any port 1:65535 keep state") {
		t.Fatalf("the UDP ruleset keeps a state for the datagrams it sends to lo0:\n%s", withUDP)
	}
	// A translation rule is picked by the first match: the DNS relay comes first, whatever server a query is sent to, then the exceptions, and then the whole range.
	dnsAt := strings.Index(withUDP, "rdr on $lo inet proto udp from any to any port 53")
	bypassAt := strings.Index(withUDP, "no rdr on $lo inet proto udp from any to <TPROXY_DST0>")
	portsAt := strings.Index(withUDP, "no rdr on $lo inet proto udp from any to any port {")
	rangeAt := strings.Index(withUDP, "rdr on $lo inet proto udp from any to any port 1:65535")
	if !(dnsAt < bypassAt && bypassAt < portsAt && portsAt < rangeAt) {
		t.Fatalf("the UDP translation rules are out of order:\n%s", withUDP)
	}
	if exceptionAt, natAt := strings.Index(withUDP, "no nat on $lo inet proto udp from any to <TPROXY_DST0>"), strings.Index(withUDP, "\nnat on $lo inet proto udp from any to any port 1:65535"); !(exceptionAt < natAt) {
		t.Fatalf("the exceptions to the sources of the flows come too late:\n%s", withUDP)
	}
	if got := strings.Count(withUDP, "route-to $lo inet proto udp from any to any port 53 "); got != 1 {
		t.Fatalf("the UDP ruleset routes DNS to lo0 %d times, want once:\n%s", got, withUDP)
	}
	if got := strings.Count(withUDP, "\nnat on $lo"); got != 2 {
		t.Fatalf("the UDP ruleset gives the flows a source %d times, want twice, for the DNS queries and the rest:\n%s", got, withUDP)
	}

	// Without a proxy for it the TCP traffic of the machine is left alone.
	udpOnly := pf.anchorRuleset(rules(0, 1081, 0))
	for _, want := range []string{
		"nat on $lo inet proto udp from any to any port 1:65535 -> 127.64.0.0/10 port 45000:65535 random",
		"rdr on $lo inet proto udp from any to any port 1:65535 -> 127.0.0.1 port 1081",
		"pass out quick on ! $lo route-to $lo inet proto udp from any to any port 1:65535 no state",
	} {
		if !strings.Contains(udpOnly, want) {
			t.Errorf("the UDP-only ruleset is missing %q:\n%s", want, udpOnly)
		}
	}
	for _, unwanted := range []string{"proto tcp from"} {
		if strings.Contains(udpOnly, unwanted) {
			t.Fatalf("the UDP-only ruleset has rules of TCP:\n%s", udpOnly)
		}
	}
}

// TestAnchorRulesetOrder checks the rules of every kind in the order they are evaluated in, every one of them quick, and that a rule matches its destinations alone.
func TestAnchorRulesetOrder(t *testing.T) {
	pf := &Redirector{f: ipv4}
	rules := spec.Rules{
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 853, Last: 853}}, To: 1853},
		{Network: spec.TCP, Destinations: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, Local: true},
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 22, Last: 22}}},
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 80, Last: 80}, {First: 8000, Last: 8999}}, Destinations: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, To: 1080},
		{Network: spec.UDP, Ports: []spec.PortRange{{First: 443, Last: 443}}, To: 1443},
	}
	ruleset := pf.anchorRuleset(rules)
	checkRuleset(t, ruleset, "-a", anchorName)
	order := []string{
		"table <TPROXY_DST0> { 10.0.0.0/8 }",
		"table <TPROXY_DST1> { 192.0.2.0/24 }",
		"nat on $lo inet proto udp from any to any port 443 -> 127.64.0.0/10 port 45000:65535 random",
		"no rdr on $lo inet proto tcp from any port 40000:44999 to any port 853",
		"rdr on $lo inet proto tcp from any to any port 853 -> 127.0.0.1 port 1853",
		"no rdr on $lo inet proto tcp from any to <TPROXY_DST0> port 1:65535",
		"no rdr on $lo inet proto tcp from any to self port 1:65535",
		"no rdr on $lo inet proto tcp from any to any port 22",
		"rdr on $lo inet proto tcp from any to <TPROXY_DST1> port { 80, 8000:8999 } -> 127.0.0.1 port 1080",
		"rdr on $lo inet proto udp from any to any port 443 -> 127.0.0.1 port 1443",
		"pass out quick on ! $lo inet proto { tcp, udp } from any to any tos 0x2e",
		"pass out quick on ! $lo route-to $lo inet proto tcp from any to any port 853 flags S/SA keep state",
		"pass out quick on ! $lo inet proto tcp from any to <TPROXY_DST0> port 1:65535",
		"pass out quick on ! $lo inet proto tcp from any to self port 1:65535",
		"pass out quick on ! $lo inet proto tcp from any to any port 22",
		"pass out quick on ! $lo route-to $lo inet proto tcp from any to <TPROXY_DST1> port { 80, 8000:8999 } flags S/SA keep state",
		"pass out quick on ! $lo route-to $lo inet proto udp from any to any port 443 no state",
		"pass out quick on $lo inet proto udp from any to any port 443 keep state (if-bound)",
	}
	at := -1
	for _, want := range order {
		i := strings.Index(ruleset, want+"\n")
		if i < 0 {
			t.Fatalf("the ruleset is missing %q:\n%s", want, ruleset)
		}
		if i < at {
			t.Fatalf("%q comes too early:\n%s", want, ruleset)
		}
		at = i
	}
}

func TestPacketFilterLifecycle(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "pfctl.log")
	pfctlPath := filepath.Join(dir, "pfctl")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> \"$TPROXY_PFCTL_LOG\"\n" +
		"cat >/dev/null\n" +
		"if [ \"$1\" = \"-E\" ]; then printf 'Token : 42\\n'; fi\n"
	if err := os.WriteFile(pfctlPath, []byte(script), 0o700); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	t.Setenv("TPROXY_PFCTL_LOG", logPath)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	pf := &Redirector{f: ipv4}
	if err := pf.Redirect(bypassed(ipv4, testRules(1080, 0, 1053))); err != nil {
		t.Fatalf("first Redirect: %v", err)
	}
	if err := pf.Redirect(testRules(1081, 0, 0)); err != nil {
		t.Fatalf("second Redirect: %v", err)
	}
	if err := pf.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := pf.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if pf.token != "" {
		t.Fatalf("Close left token %q behind", pf.token)
	}

	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	commands := strings.Split(strings.TrimSpace(string(logData)), "\n")
	if got := countLine(commands, "-E"); got != 1 {
		t.Fatalf("pfctl -E was called %d times, want 1:\n%s", got, logData)
	}
	if got := countLine(commands, "-X 42"); got != 1 {
		t.Fatalf("pfctl -X 42 was called %d times, want 1:\n%s", got, logData)
	}
	if got := countLine(commands, "-a tproxy -F all"); got != 2 {
		t.Fatalf("the anchor was flushed %d times, want 2:\n%s", got, logData)
	}
}

func TestMainRuleset(t *testing.T) {
	ruleset, err := mainRuleset()
	if err != nil {
		t.Fatalf("mainRuleset: %v", err)
	}
	for _, want := range []string{
		`nat-anchor "tproxy"`, `rdr-anchor "tproxy"`, `anchor "tproxy"`, `anchor "tproxy-inbound"`,
		`nat-anchor "tproxy6"`, `rdr-anchor "tproxy6"`, `anchor "tproxy6"`, `anchor "tproxy6-inbound"`,
	} {
		if got := countLine(strings.Split(ruleset, "\n"), want); got != 1 {
			t.Fatalf("the main ruleset has %d lines %s, want 1:\n%s", got, want, ruleset)
		}
	}
	checkRuleset(t, ruleset)
}

// TestInsertAnchors checks where the hooks go in the ruleset macOS ships, pf refuses a ruleset whose translation rules come after a filter rule.
func TestInsertAnchors(t *testing.T) {
	shipped := strings.Join([]string{
		`scrub-anchor "com.apple/*"`,
		`nat-anchor "com.apple/*"`,
		`rdr-anchor "com.apple/*"`,
		`dummynet-anchor "com.apple/*"`,
		`anchor "com.apple/*"`,
		`load anchor "com.apple" from "/etc/pf.anchors/com.apple"`,
		``,
	}, "\n")
	want := strings.Join([]string{
		`scrub-anchor "com.apple/*"`,
		`nat-anchor "com.apple/*"`,
		`rdr-anchor "com.apple/*"`,
		`nat-anchor "tproxy"`,
		`rdr-anchor "tproxy"`,
		`nat-anchor "tproxy6"`,
		`rdr-anchor "tproxy6"`,
		`dummynet-anchor "com.apple/*"`,
		`anchor "tproxy-inbound"`,
		`anchor "tproxy6-inbound"`,
		`anchor "com.apple/*"`,
		`anchor "tproxy"`,
		`anchor "tproxy6"`,
		`load anchor "com.apple" from "/etc/pf.anchors/com.apple"`,
		``,
	}, "\n")
	got := insertAnchors(shipped)
	if got != want {
		t.Fatalf("insertAnchors:\n%s\nwant:\n%s", got, want)
	}
	if again := insertAnchors(got); again != want {
		t.Fatalf("the anchors were added twice:\n%s", again)
	}
}

// TestInsertAnchorsElsewhere checks the hooks in rulesets of other shapes: every filter rule of the system comes after the inbound anchor and before the tproxy anchor, and the translation anchors come before both.
func TestInsertAnchorsElsewhere(t *testing.T) {
	for _, test := range []struct {
		name       string
		base, want []string
	}{
		{
			// No /etc/pf.conf at all.
			name: "empty",
			base: []string{``},
			want: []string{`nat-anchor "tproxy"`, `rdr-anchor "tproxy"`, `nat-anchor "tproxy6"`, `rdr-anchor "tproxy6"`, `anchor "tproxy-inbound"`, `anchor "tproxy6-inbound"`, `anchor "tproxy"`, `anchor "tproxy6"`, ``},
		},
		{
			name: "filter rules only",
			base: []string{`block in all`, `pass out all`, ``},
			want: []string{`nat-anchor "tproxy"`, `rdr-anchor "tproxy"`, `nat-anchor "tproxy6"`, `rdr-anchor "tproxy6"`, `anchor "tproxy-inbound"`, `anchor "tproxy6-inbound"`, `block in all`, `pass out all`, `anchor "tproxy"`, `anchor "tproxy6"`, ``},
		},
		{
			// The last line has no newline, pfctl wants one.
			name: "translation and filter rules",
			base: []string{`set skip on lo1`, `nat on en0 from 10.0.0.0/8 to any -> (en0)`, `pass in quick on en0 proto tcp to port 22`, `block in on en0`},
			want: []string{`set skip on lo1`, `nat on en0 from 10.0.0.0/8 to any -> (en0)`, `nat-anchor "tproxy"`, `rdr-anchor "tproxy"`, `nat-anchor "tproxy6"`, `rdr-anchor "tproxy6"`, `anchor "tproxy-inbound"`, `anchor "tproxy6-inbound"`, `pass in quick on en0 proto tcp to port 22`, `block in on en0`, `anchor "tproxy"`, `anchor "tproxy6"`, ``},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			want := strings.Join(test.want, "\n")
			got := insertAnchors(strings.Join(test.base, "\n"))
			if got != want {
				t.Fatalf("insertAnchors:\n%s\nwant:\n%s", got, want)
			}
			if again := insertAnchors(got); again != want {
				t.Fatalf("the anchors were added twice:\n%s", again)
			}
			checkRuleset(t, got)
		})
	}
}

// TestInboundRuleset checks the rule that keeps track of the UDP flows other machines open: it is only there when UDP traffic is redirected, and it creates a state without deciding anything.
func TestInboundRuleset(t *testing.T) {
	pf := &Redirector{f: ipv4}
	const rule = "pass in on ! $lo inet proto udp from any to self keep state"

	for _, ports := range []spec.Rules{testRules(1080, 0, 0), bypassed(ipv4, testRules(1080, 0, 0, 5353))} {
		ruleset := pf.inboundRuleset(ports)
		if strings.Contains(ruleset, "pass") {
			t.Errorf("the inbound ruleset for %+v passes something:\n%s", ports, ruleset)
		}
		checkRuleset(t, ruleset, "-a", inboundAnchorName)
	}
	for _, ports := range []spec.Rules{testRules(0, 1081, 0), testRules(1080, 0, 1053), bypassed(ipv4, testRules(1080, 1081, 1053))} {
		ruleset := pf.inboundRuleset(ports)
		if !strings.Contains(ruleset, rule+"\n") {
			t.Errorf("the inbound ruleset for %+v is missing %q:\n%s", ports, rule, ruleset)
		}
		// A quick rule would decide over the rules that come after it, a block of the firewall among them.
		if strings.Contains(ruleset, "quick") {
			t.Errorf("the inbound ruleset for %+v decides over the rules after it:\n%s", ports, ruleset)
		}
		checkRuleset(t, ruleset, "-a", inboundAnchorName)
	}
}

func TestInsertAnchorsIsIdempotent(t *testing.T) {
	base, err := mainRuleset()
	if err != nil {
		t.Fatalf("mainRuleset: %v", err)
	}
	if again := insertAnchors(base); again != base {
		t.Fatalf("the anchors were added twice:\n%s", again)
	}
}

func countLine(lines []string, want string) int {
	count := 0
	for _, line := range lines {
		if line == want {
			count++
		}
	}
	return count
}

// TestAnchorRulesetIPv6 checks the rules of the IPv6 traffic: the same as those of the IPv4 traffic, to ::1, and with the traffic of the proxy told apart by its port.
func TestAnchorRulesetIPv6(t *testing.T) {
	passed := []int{67, 68, 5353}
	pf := &Redirector{f: ipv6Family}
	rules := func(tcp, udp, dns int) spec.Rules {
		return bypassed(ipv6Family, testRules(tcp, udp, dns, passed...))
	}
	for _, ports := range []spec.Rules{rules(1080, 0, 0), rules(1080, 0, 1053), rules(1080, 1081, 0), rules(0, 1081, 0)} {
		ruleset := pf.anchorRuleset(ports)
		t.Run(fmt.Sprintf("%+v", ports), func(t *testing.T) {
			checkRuleset(t, ruleset, "-a", anchorName6)
		})
	}

	ruleset := pf.anchorRuleset(rules(1080, 1081, 1053))
	for _, want := range []string{
		"table <TPROXY6_DST0> { ",
		"no nat on $lo inet6 proto udp from any to <TPROXY6_DST0> port 1:65535",
		"nat on $lo inet6 proto udp from any to any port 1:65535 -> ::1 port 45000:65535\n",
		"no nat on $lo inet6 proto udp from any port 40000:44999 to any port 53",
		"nat on $lo inet6 proto udp from any to any port 53 -> ::1 port 45000:65535\n",
		"no rdr on $lo inet6 proto udp from any port 40000:44999 to any port 53",
		"no rdr on $lo inet6 proto tcp from any to <TPROXY6_DST0> port 1:65535",
		"no rdr on $lo inet6 proto tcp from any to self port 1:65535",
		"pass out quick on ! $lo route-to $lo inet6 proto udp from any to any port 53 no state",
		"pass out quick on $lo inet6 proto udp from any to any port 53 keep state (if-bound)",
		"rdr on $lo inet6 proto tcp from any to any port 1:65535 -> ::1 port 1080",
		"rdr on $lo inet6 proto udp from any to any port 53 -> ::1 port 1053",
		"rdr on $lo inet6 proto udp from any to any port 1:65535 -> ::1 port 1081",
		"pass out quick on ! $lo inet6 proto { tcp, udp } from any port 40000:44999 to any",
		"pass out quick on ! $lo inet6 proto tcp from any to <TPROXY6_DST0> port 1:65535",
		"pass out quick on ! $lo route-to $lo inet6 proto tcp from any to any port 1:65535 flags S/SA keep state",
		"pass out quick on ! $lo route-to $lo inet6 proto udp from any to any port 1:65535 no state",
		"pass out quick on $lo inet6 proto udp from any to any port 1:65535 keep state (if-bound)",
	} {
		if !strings.Contains(ruleset, want) {
			t.Errorf("the ruleset is missing %q:\n%s", want, ruleset)
		}
	}
	if strings.Contains(ruleset, " inet ") || strings.Contains(ruleset, "TPROXY_DST") {
		t.Errorf("the IPv6 ruleset has IPv4 rules:\n%s", ruleset)
	}
	// Translation rules come before every filter rule.
	if lastRdr, firstPass := strings.LastIndex(ruleset, "rdr on"), strings.Index(ruleset, "pass "); !(lastRdr < firstPass) {
		t.Errorf("a translation rule comes after a filter rule:\n%s", ruleset)
	}

	inbound := pf.inboundRuleset(rules(0, 1081, 0))
	if !strings.Contains(inbound, "pass in on ! $lo inet6 proto udp from any to self keep state") {
		t.Errorf("the inbound ruleset keeps no track of the IPv6 flows:\n%s", inbound)
	}
	checkRuleset(t, inbound, "-a", inboundAnchorName6)

	// The IPv4 ruleset has no rule of the IPv6 traffic.
	pf.f = ipv4
	if ruleset := pf.anchorRuleset(bypassed(ipv4, testRules(1080, 1081, 0, passed...))); strings.Contains(ruleset, "inet6") || strings.Contains(ruleset, "TPROXY6_DST") {
		t.Errorf("the IPv4 ruleset has IPv6 rules:\n%s", ruleset)
	}
}

// TestRulesetMark checks that the rules let the traffic of the proxy out by the Mark of the Redirector: its TOS value for IPv4, its reserved ports for IPv6, and that the datagrams on their way to the relay are given ports above those.
func TestRulesetMark(t *testing.T) {
	m := mark.Mark{Value: 0x10, Ports: netset.PortRange{First: 30000, Last: 30999}}
	ruleset := (&Redirector{f: ipv4, mark: m}).anchorRuleset(testRules(1080, 1081, 0))
	for _, want := range []string{"tos 0x10", "from any port 30000:30999 to", "port 31000:65535"} {
		if !strings.Contains(ruleset, want) {
			t.Errorf("the IPv4 rules do not have %q:\n%s", want, ruleset)
		}
	}
	if strings.Contains(ruleset, "0x2e") || strings.Contains(ruleset, "40000") {
		t.Errorf("the IPv4 rules have the default mark:\n%s", ruleset)
	}
	ruleset = (&Redirector{f: ipv6Family, mark: m}).anchorRuleset(testRules(1080, 1081, 0))
	if want := "proto { tcp, udp } from any port 30000:30999 to any"; !strings.Contains(ruleset, want) {
		t.Errorf("the IPv6 rules do not have %q:\n%s", want, ruleset)
	}
}

// TestAnchorRulesetSources checks the rules of sources: the TCP rules and the UDP rules on the way out of the machine match the sources of the clients, and from the first UDP rule of sources on the UDP rules that redirect on lo0 match the sources the nat rule gives the flows, while those that let the datagrams through are left out of the rdr rules and come after every rule that redirects on lo0.
func TestAnchorRulesetSources(t *testing.T) {
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.0.0.0/8")}
	rules := spec.Rules{
		{Network: spec.UDP, Ports: []spec.PortRange{{First: 53, Last: 53}}, To: 1053},
		{Network: spec.TCP, Destinations: lan[1:], Local: true},
		{Network: spec.UDP, Destinations: lan[1:], Local: true},
		{Network: spec.TCP, Sources: lan, SourcePorts: []spec.PortRange{{First: 5000, Last: 5999}}},
		{Network: spec.UDP, SourcePorts: []spec.PortRange{{First: 5000, Last: 5999}}},
		{Network: spec.UDP, Sources: lan[:1], Ports: []spec.PortRange{{First: 443, Last: 443}}, To: 1081},
		{Network: spec.TCP, To: 1080},
		{Network: spec.UDP, To: 1081},
	}
	pf := &Redirector{f: ipv4}
	ruleset := pf.anchorRuleset(rules)
	checkRuleset(t, ruleset, "-a", anchorName)
	order := []string{
		"table <TPROXY_DST0> { 10.0.0.0/8 }",
		"table <TPROXY_DST1> { 192.168.1.0/24 10.0.0.0/8 }",
		"table <TPROXY_DST2> { 192.168.1.0/24 }",
		"nat on $lo inet proto udp from any to any port 53 -> 127.64.0.0/10 port 45000:65535 random",
		"no nat on $lo inet proto udp from any to <TPROXY_DST0> port 1:65535",
		"no nat on $lo inet proto udp from any port 5000:5999 to any port 1:65535",
		"nat on $lo inet proto udp from <TPROXY_DST2> to any port 443 -> 127.64.0.0/10 port 45000:65535 random",
		"nat on $lo inet proto udp from any to any port 1:65535 -> 127.64.0.0/10 port 45000:65535 random",
		"rdr on $lo inet proto udp from any to any port 53 -> 127.0.0.1 port 1053",
		"no rdr on $lo inet proto udp from any to <TPROXY_DST0> port 1:65535",
		"no rdr on $lo inet proto tcp from <TPROXY_DST1> port 5000:5999 to any port 1:65535",
		"rdr on $lo inet proto udp from 127.64.0.0/10 port 45000:65535 to any port 443 -> 127.0.0.1 port 1081",
		"rdr on $lo inet proto tcp from any to any port 1:65535 -> 127.0.0.1 port 1080",
		"rdr on $lo inet proto udp from 127.64.0.0/10 port 45000:65535 to any port 1:65535 -> 127.0.0.1 port 1081",
		"pass out quick on $lo inet proto udp from any to any port 53 keep state (if-bound)",
		"pass out quick on $lo inet proto udp from any to <TPROXY_DST0> port 1:65535 no state",
		"pass out quick on ! $lo inet proto tcp from <TPROXY_DST1> port 5000:5999 to any port 1:65535",
		"pass out quick on ! $lo inet proto udp from any port 5000:5999 to any port 1:65535",
		"pass out quick on ! $lo route-to $lo inet proto udp from <TPROXY_DST2> to any port 443 no state",
		"pass out quick on $lo inet proto udp from 127.64.0.0/10 port 45000:65535 to any port 443 keep state (if-bound)",
		"pass out quick on ! $lo route-to $lo inet proto tcp from any to any port 1:65535 flags S/SA keep state",
		"pass out quick on ! $lo route-to $lo inet proto udp from any to any port 1:65535 no state",
		"pass out quick on $lo inet proto udp from 127.64.0.0/10 port 45000:65535 to any port 1:65535 keep state (if-bound)",
		"pass out quick on $lo inet proto udp from any port 5000:5999 to any port 1:65535 no state",
	}
	at := -1
	for _, want := range order {
		i := strings.Index(ruleset, want+"\n")
		if i < 0 {
			t.Fatalf("the ruleset is missing %q:\n%s", want, ruleset)
		}
		if i < at {
			t.Fatalf("%q comes too early:\n%s", want, ruleset)
		}
		at = i
	}
	// The datagrams the rule of source ports lets through are given no source of a flow, nothing on lo0 redirects them.
	if strings.Contains(ruleset, "no rdr on $lo inet proto udp from any port 5000:5999") {
		t.Errorf("the rdr rules let through datagrams none of them redirects:\n%s", ruleset)
	}

	pf.f = ipv6Family
	rules6 := spec.Rules{
		{Network: spec.UDP, Sources: []netip.Prefix{netip.MustParsePrefix("fd00::/8")}, SourcePorts: []spec.PortRange{{First: 68, Last: 68}}},
		{Network: spec.TCP, Sources: []netip.Prefix{netip.MustParsePrefix("fd00::/8")}, To: 1080},
		{Network: spec.UDP, To: 1081},
	}
	ruleset = pf.anchorRuleset(rules6)
	checkRuleset(t, ruleset, "-a", anchorName6)
	for _, want := range []string{
		"no nat on $lo inet6 proto udp from <TPROXY6_DST0> port 68 to any port 1:65535",
		"rdr on $lo inet6 proto tcp from <TPROXY6_DST0> to any port 1:65535 -> ::1 port 1080",
		"rdr on $lo inet6 proto udp from ::1 port 45000:65535 to any port 1:65535 -> ::1 port 1081",
		"pass out quick on ! $lo route-to $lo inet6 proto tcp from <TPROXY6_DST0> to any port 1:65535 flags S/SA keep state",
		"pass out quick on $lo inet6 proto udp from ::1 port 45000:65535 to any port 1:65535 keep state (if-bound)",
		"pass out quick on $lo inet6 proto udp from <TPROXY6_DST0> port 68 to any port 1:65535 no state",
	} {
		if !strings.Contains(ruleset, want+"\n") {
			t.Errorf("the IPv6 ruleset is missing %q:\n%s", want, ruleset)
		}
	}
}

// TestAnchorRulesetReject checks that a rule that rejects is a rule that lets the traffic through to the translation rules, and blocks it among the filter rules, a TCP connection with a return, a datagram with a drop, on lo0 as well, where the TCP rules before it let their traffic through again.
func TestAnchorRulesetReject(t *testing.T) {
	pf := &Redirector{f: ipv4}
	rules := spec.Rules{
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 22, Last: 22}}},
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 81, Last: 81}}, Reject: true},
		{Network: spec.UDP, Ports: []spec.PortRange{{First: 443, Last: 443}}, Reject: true},
		{Network: spec.TCP, To: 1080},
		{Network: spec.UDP, To: 1081},
	}
	ruleset := pf.anchorRuleset(rules)
	checkRuleset(t, ruleset, "-a", anchorName)
	order := []string{
		"no nat on $lo inet proto udp from any to any port 443",
		"nat on $lo inet proto udp from any to any port 1:65535 -> 127.64.0.0/10 port 45000:65535 random",
		"no rdr on $lo inet proto tcp from any to any port 22",
		"no rdr on $lo inet proto tcp from any to any port 81",
		"no rdr on $lo inet proto udp from any to any port 443",
		"rdr on $lo inet proto tcp from any to any port 1:65535 -> 127.0.0.1 port 1080",
		"rdr on $lo inet proto udp from any to any port 1:65535 -> 127.0.0.1 port 1081",
		"pass out quick on $lo inet proto tcp from any to any port 22 no state",
		"pass out quick on ! $lo inet proto tcp from any to any port 22",
		"block return out quick on ! $lo inet proto tcp from any to any port 81 flags S/SA",
		"block return out quick on $lo inet proto tcp from any to any port 81 flags S/SA",
		"block drop out quick on ! $lo inet proto udp from any to any port 443",
		"block drop out quick on $lo inet proto udp from any to any port 443",
		"pass out quick on ! $lo route-to $lo inet proto tcp from any to any port 1:65535 flags S/SA keep state",
		"pass out quick on ! $lo route-to $lo inet proto udp from any to any port 1:65535 no state",
	}
	at := -1
	for _, want := range order {
		i := strings.Index(ruleset, want+"\n")
		if i < 0 {
			t.Fatalf("the ruleset is missing %q:\n%s", want, ruleset)
		}
		if i < at {
			t.Fatalf("%q comes too early:\n%s", want, ruleset)
		}
		at = i
	}
	if strings.Count(ruleset, "out quick on $lo inet proto tcp") != 2 {
		t.Errorf("a TCP rule after the last rule that rejects TCP lets its traffic through lo0:\n%s", ruleset)
	}
}
