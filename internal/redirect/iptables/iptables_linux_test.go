package iptables

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

func TestIPTablesLifecycleWithIPSet(t *testing.T) {
	iptablesLog, ipsetLog, restoreLog := installFakeNetfilter(t)
	rules := &Redirector{
		bypassCidrs: []string{"10.0.0.0/8", "8.8.8.8/32", "2001:db8::/32"},
		ipset:       true,
	}

	if err := rules.Redirect(spec.Ports{TCP: 1080, DNS: 1053, DNSHost: "1.1.1.1"}); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	if err := rules.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := rules.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	iptables := readTestLog(t, iptablesLog)
	for _, want := range []string{
		"-t nat -A SNET -m set --match-set BYPASS_SNET dst -j RETURN -m comment --comment tproxy",
		"-t nat -A SNET -m mark --mark 0x2e -j RETURN -m comment --comment tproxy",
		"-t nat -A SNET -d 1.1.1.1 -j RETURN -m comment --comment tproxy",
		"-t nat -A SNET -p udp --dport 53 -j REDIRECT --to-ports 1053 -m comment --comment tproxy",
		"-t nat -A SNET -p tcp -j REDIRECT --to-ports 1080 -m comment --comment tproxy",
		"-t nat -A OUTPUT -p tcp -j SNET -m comment --comment tproxy",
		"-t nat -A OUTPUT -p udp --dport 53 -j SNET -m comment --comment tproxy",
	} {
		if !strings.Contains(iptables, want) {
			t.Errorf("iptables log is missing %q:\n%s", want, iptables)
		}
	}

	ipset := readTestLog(t, ipsetLog)
	if !strings.Contains(ipset, "restore") || !strings.Contains(ipset, "destroy BYPASS_SNET") {
		t.Fatalf("unexpected ipset lifecycle:\n%s", ipset)
	}
	restore := readTestLog(t, restoreLog)
	for _, want := range []string{
		"create BYPASS_SNET hash:net family inet hashsize 1024 maxelem 65536 -exist",
		"flush BYPASS_SNET",
		"add BYPASS_SNET 10.0.0.0/8 -exist",
		"add BYPASS_SNET 8.8.8.8/32 -exist",
	} {
		if !strings.Contains(restore, want) {
			t.Errorf("ipset restore is missing %q:\n%s", want, restore)
		}
	}
	if strings.Contains(restore, "2001:db8") {
		t.Fatalf("the IPv4 ipset contains an IPv6 network:\n%s", restore)
	}
}

func TestIPTablesRulesWithoutIPSet(t *testing.T) {
	iptablesLog, _, _ := installFakeNetfilter(t)
	rules := &Redirector{
		bypassCidrs: []string{"10.0.0.0/8", "2001:db8::/32"},
	}
	if err := rules.Redirect(spec.Ports{TCP: 1080}); err != nil {
		t.Fatalf("Redirect: %v", err)
	}

	iptables := readTestLog(t, iptablesLog)
	if !strings.Contains(iptables, "-t nat -A SNET -d 10.0.0.0/8 -j RETURN -m comment --comment tproxy") {
		t.Fatalf("the IPv4 bypass rule is missing:\n%s", iptables)
	}
	if strings.Contains(iptables, "2001:db8") {
		t.Fatalf("the IPv4 rules contain an IPv6 network:\n%s", iptables)
	}
	if strings.Contains(iptables, "-A OUTPUT -p udp") || strings.Contains(iptables, "--to-ports 0") {
		t.Fatalf("the TCP-only rules redirect UDP:\n%s", iptables)
	}
}

// TestIPTablesRejectsUDP checks that the backend says so instead of installing
// rules that cannot work, the address a datagram was meant to reach cannot be
// read back from a REDIRECT rule.
func TestIPTablesRejectsUDP(t *testing.T) {
	iptablesLog, _, _ := installFakeNetfilter(t)
	rules := &Redirector{}

	err := rules.Redirect(spec.Ports{TCP: 1080, UDP: 1081})
	if err == nil {
		t.Fatal("Redirect should fail when the UDP relay is on")
	}
	if !strings.Contains(err.Error(), "TPROXY") {
		t.Fatalf("Redirect error = %q", err)
	}
	if _, err := os.Stat(iptablesLog); err == nil {
		t.Fatalf("the rejected Redirect changed the rules:\n%s", readTestLog(t, iptablesLog))
	}
}

func installFakeNetfilter(t *testing.T) (iptablesLog, ipsetLog, restoreLog string) {
	t.Helper()
	dir := t.TempDir()
	iptablesLog = filepath.Join(dir, "iptables.log")
	ipsetLog = filepath.Join(dir, "ipset.log")
	restoreLog = filepath.Join(dir, "restore.log")

	iptablesScript := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> \"$TPROXY_IPTABLES_LOG\"\n" +
		"if [ \"$3\" = \"-D\" ]; then exit 1; fi\n"
	ipsetScript := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> \"$TPROXY_IPSET_LOG\"\n" +
		"if [ \"$1\" = \"restore\" ]; then cat >> \"$TPROXY_IPSET_RESTORE_LOG\"; fi\n"
	for name, script := range map[string]string{
		"iptables": iptablesScript,
		"ipset":    ipsetScript,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
			t.Fatalf("WriteFile %s: %v", name, err)
		}
	}

	t.Setenv("TPROXY_IPTABLES_LOG", iptablesLog)
	t.Setenv("TPROXY_IPSET_LOG", ipsetLog)
	t.Setenv("TPROXY_IPSET_RESTORE_LOG", restoreLog)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return iptablesLog, ipsetLog, restoreLog
}

func readTestLog(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile %s: %v", path, err)
	}
	return string(data)
}
