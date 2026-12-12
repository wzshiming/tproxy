package pf

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
	"github.com/wzshiming/tproxy/internal/reserved"
)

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
	pf := &Redirector{
		f:           ipv4,
		bypassCidrs: append(cidr.Strings(reserved.Prefixes()), "fd00::/8"),
		bypassPorts: []int{67, 68, 5353},
		eni:         "en0",
	}

	for _, test := range []struct {
		name    string
		ruleset string
	}{
		{"tcp only", pf.anchorRuleset(spec.Ports{TCP: 1080})},
		{"with dns", pf.anchorRuleset(spec.Ports{TCP: 1080, DNS: 1053})},
		{"with udp", pf.anchorRuleset(spec.Ports{TCP: 1080, UDP: 1081})},
		{"with udp and dns", pf.anchorRuleset(spec.Ports{TCP: 1080, UDP: 1081, DNS: 1053})},
		{"udp only", pf.anchorRuleset(spec.Ports{UDP: 1081})},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkRuleset(t, test.ruleset, "-a", anchorName)
		})
	}

	tcpOnly := pf.anchorRuleset(spec.Ports{TCP: 1080})
	for _, want := range []string{
		"table <TPROXY_BYPASS>",
		"rdr on $lo inet proto tcp from any to any port 1:65535 -> 127.0.0.1 port 1080",
		"pass out quick on $dev inet proto { tcp, udp } from any to any tos 0x2e",
		// Only the packet that opens a connection is redirected, an answer to a connection another machine opened is not.
		"pass out on $dev route-to $lo inet proto tcp from any to any port 1:65535 flags S/SA keep state",
	} {
		if !strings.Contains(tcpOnly, want) {
			t.Errorf("the TCP ruleset is missing %q:\n%s", want, tcpOnly)
		}
	}
	for _, unwanted := range []string{"route-to $lo inet proto udp", "nat on $lo", "pass out quick on $lo"} {
		if strings.Contains(tcpOnly, unwanted) {
			t.Fatalf("the TCP-only ruleset redirects UDP, it has %q:\n%s", unwanted, tcpOnly)
		}
	}
	if strings.Contains(tcpOnly, "fd00::") {
		t.Fatalf("the IPv4 ruleset contains an IPv6 network:\n%s", tcpOnly)
	}

	withDNS := pf.anchorRuleset(spec.Ports{TCP: 1080, DNS: 1053})
	for _, want := range []string{
		// Every flow gets a source of its own on lo0, see anchorRuleset. The queries of the DNS relay to a server of the machine itself keep theirs.
		"no nat on $lo inet proto udp from any port 40000:44999 to any port 53",
		"nat on $lo inet proto udp from any to any port 53 -> 127.64.0.0/10 port 45000:65535 random",
		"no rdr on $lo inet proto udp from any port 40000:44999 to any port 53",
		"rdr on $lo inet proto udp from any to any port 53 -> 127.0.0.1 port 1053",
		// The server of a VPN, such as the 100.100.100.100 of Tailscale, is reached through an interface of its own, the queries are captured whatever interface they leave through, except those of the proxy.
		"pass out quick on ! $lo inet proto udp from any to any port 53 tos 0x2e",
		"pass out quick on ! $lo route-to $lo inet proto udp from any to any port 53 no state",
		"pass out quick on $lo inet proto udp from any to any port 53 keep state (if-bound)",
	} {
		if !strings.Contains(withDNS, want) {
			t.Errorf("the DNS ruleset is missing %q:\n%s", want, withDNS)
		}
	}
	if got := strings.Count(withDNS, "no nat on $lo"); got != 1 {
		t.Errorf("the DNS ruleset has %d exceptions to the sources of the flows, want 1:\n%s", got, withDNS)
	}
	// The only exceptions are the bypassed networks and the traffic of the proxy, no single server is left out of the redirection.
	if got := strings.Count(withDNS, "no rdr on $lo"); got != 2 {
		t.Errorf("the DNS ruleset has %d translation exceptions, want 2:\n%s", got, withDNS)
	}
	if got := strings.Count(withDNS, "pass out quick on $dev"); got != 2 {
		t.Errorf("the DNS ruleset has %d quick rules on the interface, want 2:\n%s", got, withDNS)
	}
	if strings.Contains(withDNS, "on $dev route-to $lo inet proto udp from any to any port 53") {
		t.Errorf("the DNS ruleset captures the queries on the interface of the default route alone:\n%s", withDNS)
	}
	// The DNS queries are captured whatever server they are sent to: their rules come before those that let the bypassed networks through, and after the one that lets the traffic of the proxy out.
	for _, order := range [][2]string{
		{"nat on $lo inet proto udp from any to any port 53", "no rdr on $lo inet proto { tcp, udp } from any to <TPROXY_BYPASS>"},
		{"rdr on $lo inet proto udp from any to any port 53", "no rdr on $lo inet proto { tcp, udp } from any to <TPROXY_BYPASS>"},
		{"tos 0x2e", "route-to $lo inet proto udp from any to any port 53"},
		{"on ! $lo inet proto udp from any to any port 53 tos 0x2e", "route-to $lo inet proto udp from any to any port 53"},
		{"route-to $lo inet proto udp from any to any port 53", "pass out quick on $dev inet proto { tcp, udp } from any to <TPROXY_BYPASS>"},
	} {
		if !(strings.Index(withDNS, order[0]) < strings.Index(withDNS, order[1])) {
			t.Errorf("%q comes after %q:\n%s", order[0], order[1], withDNS)
		}
	}
	if strings.Contains(withDNS, "1:65535 no state") || strings.Contains(withDNS, "<TPROXY_BYPASS> port") {
		t.Errorf("the DNS ruleset redirects the rest of the UDP traffic:\n%s", withDNS)
	}

	withUDP := pf.anchorRuleset(spec.Ports{TCP: 1080, UDP: 1081, DNS: 1053})
	for _, want := range []string{
		"no nat on $lo inet proto udp from any to any port { 67, 68, 5353 }",
		"nat on $lo inet proto udp from any to any port 1:65535 -> 127.64.0.0/10 random",
		"no rdr on $lo inet proto udp from any to any port { 67, 68, 5353 }",
		"rdr on $lo inet proto udp from any to any port 1:65535 -> 127.0.0.1 port 1081",
		"pass out quick on $dev inet proto udp from any to any port { 67, 68, 5353 }",
		"pass out on $dev route-to $lo inet proto udp from any to any port 1:65535 no state",
		"pass out quick on $lo inet proto udp from any to ! <TPROXY_BYPASS> port 1:65535 keep state (if-bound)",
	} {
		if !strings.Contains(withUDP, want) {
			t.Errorf("the UDP ruleset is missing %q:\n%s", want, withUDP)
		}
	}
	// A state on $dev would be found before the one of the flow on lo0, and the datagrams of a socket with two destinations would be dropped again.
	if strings.Contains(withUDP, "inet proto udp from any to any port 1:65535 keep state") {
		t.Fatalf("the UDP ruleset keeps a state for the datagrams it sends to lo0:\n%s", withUDP)
	}
	if exceptionAt, natAt := strings.Index(withUDP, "no nat on $lo inet proto udp from any to <TPROXY_BYPASS>"), strings.Index(withUDP, "\nnat on $lo inet proto udp from any to any port 1:65535"); !(exceptionAt < natAt) {
		t.Fatalf("the exceptions to the sources of the flows come too late:\n%s", withUDP)
	}
	// A translation rule is picked by the first match: the DNS relay comes first, whatever server a query is sent to, then the exceptions, and then the whole range.
	dnsAt := strings.Index(withUDP, "rdr on $lo inet proto udp from any to any port 53")
	bypassAt := strings.Index(withUDP, "no rdr on $lo inet proto { tcp, udp } from any to <TPROXY_BYPASS>")
	portsAt := strings.Index(withUDP, "no rdr on $lo inet proto udp from any to any port {")
	rangeAt := strings.Index(withUDP, "rdr on $lo inet proto udp from any to any port 1:65535")
	if !(dnsAt < bypassAt && bypassAt < portsAt && portsAt < rangeAt) {
		t.Fatalf("the UDP translation rules are out of order:\n%s", withUDP)
	}
	if got := strings.Count(withUDP, "route-to $lo inet proto udp from any to any port 53 "); got != 1 {
		t.Fatalf("the UDP ruleset routes DNS to lo0 %d times, want once:\n%s", got, withUDP)
	}
	if got := strings.Count(withUDP, "\nnat on $lo"); got != 2 {
		t.Fatalf("the UDP ruleset gives the flows a source %d times, want twice, for the DNS queries and the rest:\n%s", got, withUDP)
	}

	// Without a proxy for it the TCP traffic of the machine is left alone.
	udpOnly := pf.anchorRuleset(spec.Ports{UDP: 1081})
	for _, want := range []string{
		"nat on $lo inet proto udp from any to any port 1:65535 -> 127.64.0.0/10 random",
		"rdr on $lo inet proto udp from any to any port 1:65535 -> 127.0.0.1 port 1081",
		"pass out on $dev route-to $lo inet proto udp from any to any port 1:65535 no state",
	} {
		if !strings.Contains(udpOnly, want) {
			t.Errorf("the UDP-only ruleset is missing %q:\n%s", want, udpOnly)
		}
	}
	for _, unwanted := range []string{"rdr on $lo inet proto tcp", "route-to $lo inet proto tcp"} {
		if strings.Contains(udpOnly, unwanted) {
			t.Fatalf("the UDP-only ruleset redirects TCP:\n%s", udpOnly)
		}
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

	pf := &Redirector{f: ipv4, bypassCidrs: cidr.Strings(reserved.Prefixes()), eni: "en0"}
	if err := pf.Redirect(spec.Ports{TCP: 1080, DNS: 1053}); err != nil {
		t.Fatalf("first Redirect: %v", err)
	}
	if err := pf.Redirect(spec.Ports{TCP: 1081}); err != nil {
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

// TestInboundRuleset checks the rule that keeps track of the UDP flows other machines open: it is only there with the UDP traffic, and it creates a state without deciding anything.
func TestInboundRuleset(t *testing.T) {
	pf := &Redirector{f: ipv4, bypassCidrs: cidr.Strings(reserved.Prefixes()), eni: "en0"}
	const rule = "pass in on $dev inet proto udp from any to ($dev) keep state"

	for _, ports := range []spec.Ports{{TCP: 1080}, {TCP: 1080, DNS: 1053}} {
		ruleset := pf.inboundRuleset(ports)
		if strings.Contains(ruleset, "pass") {
			t.Errorf("the inbound ruleset for %+v passes something:\n%s", ports, ruleset)
		}
		checkRuleset(t, ruleset, "-a", inboundAnchorName)
	}
	for _, ports := range []spec.Ports{{UDP: 1081}, {TCP: 1080, UDP: 1081, DNS: 1053}} {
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

// TestAnchorRulesetIPv6 checks the rules of the IPv6 traffic: the same as those of the IPv4 traffic, to ::1, with the IPv6 networks alone, and with the traffic of the proxy told apart by its port.
func TestAnchorRulesetIPv6(t *testing.T) {
	pf := &Redirector{
		bypassCidrs: append(cidr.Strings(reserved.Prefixes()), "fd00::/8"),
		bypassPorts: []int{67, 68, 5353},
		eni:         "en0",
		f:           ipv6Family,
	}
	for _, ports := range []spec.Ports{{TCP: 1080}, {TCP: 1080, DNS: 1053}, {TCP: 1080, UDP: 1081}, {UDP: 1081}} {
		ruleset := pf.anchorRuleset(ports)
		t.Run(fmt.Sprintf("%+v", ports), func(t *testing.T) {
			checkRuleset(t, ruleset, "-a", anchorName6)
		})
	}

	ruleset := pf.anchorRuleset(spec.Ports{TCP: 1080, UDP: 1081, DNS: 1053})
	for _, want := range []string{
		"table <TPROXY_BYPASS6> { ",
		"no nat on $lo inet6 proto udp from any to <TPROXY_BYPASS6>",
		"nat on $lo inet6 proto udp from any to any port 1:65535 -> ::1\n",
		"no nat on $lo inet6 proto udp from any port 40000:44999 to any port 53",
		"nat on $lo inet6 proto udp from any to any port 53 -> ::1 port 45000:65535\n",
		"no rdr on $lo inet6 proto udp from any port 40000:44999 to any port 53",
		"no rdr on $lo inet6 proto { tcp, udp } from any to <TPROXY_BYPASS6>",
		"pass out quick on ! $lo inet6 proto udp from any port 40000:44999 to any port 53",
		"pass out quick on ! $lo route-to $lo inet6 proto udp from any to any port 53 no state",
		"pass out quick on $lo inet6 proto udp from any to any port 53 keep state (if-bound)",
		"rdr on $lo inet6 proto tcp from any to any port 1:65535 -> ::1 port 1080",
		"rdr on $lo inet6 proto udp from any to any port 53 -> ::1 port 1053",
		"rdr on $lo inet6 proto udp from any to any port 1:65535 -> ::1 port 1081",
		"pass out quick on $dev inet6 proto { tcp, udp } from any port 40000:44999 to any",
		"pass out quick on $dev inet6 proto { tcp, udp } from any to <TPROXY_BYPASS6>",
		"pass out on $dev route-to $lo inet6 proto tcp from any to any port 1:65535 flags S/SA keep state",
		"pass out on $dev route-to $lo inet6 proto udp from any to any port 1:65535 no state",
		"pass out quick on $lo inet6 proto udp from any to ! <TPROXY_BYPASS6> port 1:65535 keep state (if-bound)",
	} {
		if !strings.Contains(ruleset, want) {
			t.Errorf("the ruleset is missing %q:\n%s", want, ruleset)
		}
	}
	if strings.Contains(ruleset, " inet ") || strings.Contains(ruleset, "<TPROXY_BYPASS>") || strings.Contains(ruleset, "10.0.0.0/8") || !strings.Contains(ruleset, "fd00::/8") {
		t.Errorf("the IPv6 ruleset has IPv4 rules or networks:\n%s", ruleset)
	}
	// Translation rules come before every filter rule.
	if lastRdr, firstPass := strings.LastIndex(ruleset, "rdr on"), strings.Index(ruleset, "pass "); !(lastRdr < firstPass) {
		t.Errorf("a translation rule comes after a filter rule:\n%s", ruleset)
	}

	inbound := pf.inboundRuleset(spec.Ports{UDP: 1081})
	if !strings.Contains(inbound, "pass in on $dev inet6 proto udp from any to ($dev) keep state") {
		t.Errorf("the inbound ruleset keeps no track of the IPv6 flows:\n%s", inbound)
	}
	checkRuleset(t, inbound, "-a", inboundAnchorName6)

	// The IPv4 ruleset has no rule of the IPv6 traffic.
	pf.f = ipv4
	if ruleset := pf.anchorRuleset(spec.Ports{TCP: 1080, UDP: 1081}); strings.Contains(ruleset, "inet6") || strings.Contains(ruleset, "TPROXY_BYPASS6") {
		t.Errorf("the IPv4 ruleset has IPv6 rules:\n%s", ruleset)
	}
}
