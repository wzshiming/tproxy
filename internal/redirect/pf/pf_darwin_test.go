package pf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

func countLine(lines []string, want string) int {
	count := 0
	for _, line := range lines {
		if line == want {
			count++
		}
	}
	return count
}
