package pf

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// checkRuleset asks pfctl to parse a ruleset without loading it, this needs
// neither root privileges nor changes to the running configuration.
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
		bypassCidrs: append(cidr.Whitelist(), "fd00::/8"),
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
		"table <BYPASS_SNET>",
		"rdr on $lo inet proto tcp from any to any port 1:65535 -> 127.0.0.1 port 1080",
		"pass out quick on $dev inet proto { tcp, udp } from any to any tos 0x2e",
		// Only the packet that opens a connection is redirected, an answer to
		// a connection another machine opened is not.
		"pass out on $dev route-to $lo inet proto tcp from any to any port 1:65535 flags S/SA keep state",
	} {
		if !strings.Contains(tcpOnly, want) {
			t.Errorf("the TCP ruleset is missing %q:\n%s", want, tcpOnly)
		}
	}
	if strings.Contains(tcpOnly, "route-to $lo inet proto udp") {
		t.Fatalf("the TCP-only ruleset redirects UDP:\n%s", tcpOnly)
	}
	if strings.Contains(tcpOnly, "fd00::") {
		t.Fatalf("the IPv4 ruleset contains an IPv6 network:\n%s", tcpOnly)
	}

	withDNS := pf.anchorRuleset(spec.Ports{TCP: 1080, DNS: 1053})
	for _, want := range []string{
		"rdr on $lo inet proto udp from any to any port 53 -> 127.0.0.1 port 1053",
		"pass out on $dev route-to $lo inet proto udp from any to any port 53 keep state",
	} {
		if !strings.Contains(withDNS, want) {
			t.Errorf("the DNS ruleset is missing %q:\n%s", want, withDNS)
		}
	}
	// The only exceptions are the bypassed networks and the marked traffic of
	// the proxy, no single server is left out of the redirection.
	if got := strings.Count(withDNS, "no rdr on $lo"); got != 1 {
		t.Errorf("the DNS ruleset has %d translation exceptions, want 1:\n%s", got, withDNS)
	}
	if got := strings.Count(withDNS, "pass out quick on $dev"); got != 2 {
		t.Errorf("the DNS ruleset lets %d kinds of traffic out untouched, want 2:\n%s", got, withDNS)
	}

	withUDP := pf.anchorRuleset(spec.Ports{TCP: 1080, UDP: 1081, DNS: 1053})
	for _, want := range []string{
		"no rdr on $lo inet proto udp from any to any port { 67, 68, 5353 }",
		"rdr on $lo inet proto udp from any to any port 1:65535 -> 127.0.0.1 port 1081",
		"pass out quick on $dev inet proto udp from any to any port { 67, 68, 5353 }",
		"pass out on $dev route-to $lo inet proto udp from any to any port 1:65535 keep state",
	} {
		if !strings.Contains(withUDP, want) {
			t.Errorf("the UDP ruleset is missing %q:\n%s", want, withUDP)
		}
	}
	// A translation rule is picked by the first match, the exceptions and the
	// DNS relay have to come before the whole range.
	bypassAt := strings.Index(withUDP, "no rdr on $lo inet proto udp")
	dnsAt := strings.Index(withUDP, "rdr on $lo inet proto udp from any to any port 53")
	rangeAt := strings.Index(withUDP, "rdr on $lo inet proto udp from any to any port 1:65535")
	if !(bypassAt < dnsAt && dnsAt < rangeAt) {
		t.Fatalf("the UDP translation rules are out of order:\n%s", withUDP)
	}
	if strings.Contains(withUDP, "route-to $lo inet proto udp from any to any port 53 keep state") {
		t.Fatalf("the UDP ruleset routes DNS to lo0 twice:\n%s", withUDP)
	}

	// Without a proxy for it the TCP traffic of the machine is left alone.
	udpOnly := pf.anchorRuleset(spec.Ports{UDP: 1081})
	for _, want := range []string{
		"rdr on $lo inet proto udp from any to any port 1:65535 -> 127.0.0.1 port 1081",
		"pass out on $dev route-to $lo inet proto udp from any to any port 1:65535 keep state",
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

	pf := &Redirector{bypassCidrs: cidr.Whitelist(), eni: "en0"}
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
	for _, want := range []string{`rdr-anchor "tproxy"`, `anchor "tproxy"`} {
		if !strings.Contains(ruleset, want) {
			t.Fatalf("the main ruleset is missing %s:\n%s", want, ruleset)
		}
	}
	checkRuleset(t, ruleset)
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
