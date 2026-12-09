package iptables

import (
	"errors"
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

	if err := rules.Redirect(spec.Ports{TCP: 1080, DNS: 1053}); err != nil {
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
		"-t nat -A SNET -m addrtype --dst-type LOCAL -j RETURN -m comment --comment tproxy",
		"-t nat -A SNET -m set --match-set BYPASS_SNET dst -j RETURN -m comment --comment tproxy",
		"-t nat -A SNET -m mark --mark 0x2e -j RETURN -m comment --comment tproxy",
		"-t nat -A SNET -p udp --dport 53 -j REDIRECT --to-ports 1053 -m comment --comment tproxy",
		"-t nat -A SNET -p tcp -j REDIRECT --to-ports 1080 -m comment --comment tproxy",
		"-t nat -A OUTPUT -p tcp -j SNET -m comment --comment tproxy",
		"-t nat -A OUTPUT -p udp --dport 53 -j SNET -m comment --comment tproxy",
	} {
		if !strings.Contains(iptables, want) {
			t.Errorf("iptables log is missing %q:\n%s", want, iptables)
		}
	}

	// The mark of the proxy is the only exception that is not a network, no
	// single server is left out of the redirection.
	if got := strings.Count(iptables, "-j RETURN"); got != 3 {
		t.Errorf("the chain has %d exceptions, want 3:\n%s", got, iptables)
	}
	// The rules are evaluated in order, the exceptions come first.
	if !(strings.Index(iptables, "--dst-type LOCAL") < strings.Index(iptables, "--match-set") &&
		strings.Index(iptables, "--match-set") < strings.Index(iptables, "--mark 0x2e") &&
		strings.Index(iptables, "--mark 0x2e") < strings.Index(iptables, "-j REDIRECT")) {
		t.Errorf("the rules are out of order:\n%s", iptables)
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

// TestIPTablesFallsBackWithoutIPSetSupport checks that the plain rules are used
// when the ipset command is installed but the kernel cannot hold a set, or
// iptables cannot match one.
func TestIPTablesFallsBackWithoutIPSetSupport(t *testing.T) {
	for name, env := range map[string][2]string{
		"the kernel has no sets":      {"TPROXY_IPSET_BROKEN", "1"},
		"iptables has no set matches": {"TPROXY_IPTABLES_REFUSE", "--match-set"},
	} {
		t.Run(name, func(t *testing.T) {
			iptablesLog, ipsetLog, _ := installFakeNetfilter(t)
			t.Setenv(env[0], env[1])
			rules := &Redirector{
				bypassCidrs: []string{"10.0.0.0/8", "2001:db8::/32"},
				ipset:       true,
			}
			if err := rules.Redirect(spec.Ports{TCP: 1080}); err != nil {
				t.Fatalf("Redirect: %v", err)
			}

			iptables := readTestLog(t, iptablesLog)
			for _, want := range []string{
				"-t nat -A SNET -d 10.0.0.0/8 -j RETURN -m comment --comment tproxy",
				"-t nat -A SNET -p tcp -j REDIRECT --to-ports 1080 -m comment --comment tproxy",
			} {
				if !strings.Contains(iptables, want) {
					t.Errorf("iptables log is missing %q:\n%s", want, iptables)
				}
			}
			// The set that could not be used is not left behind.
			if ipset := readTestLog(t, ipsetLog); !strings.HasSuffix(strings.TrimSpace(ipset), "destroy BYPASS_SNET") {
				t.Errorf("the unused set was not destroyed:\n%s", ipset)
			}
		})
	}
}

// TestIPTablesWithoutAddrType checks that the rules are still installed when
// the kernel cannot match the addresses of the machine itself.
func TestIPTablesWithoutAddrType(t *testing.T) {
	iptablesLog, _, _ := installFakeNetfilter(t)
	t.Setenv("TPROXY_IPTABLES_REFUSE", "addrtype")
	rules := &Redirector{bypassCidrs: []string{"10.0.0.0/8"}}
	if err := rules.Redirect(spec.Ports{TCP: 1080}); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	if iptables := readTestLog(t, iptablesLog); !strings.Contains(iptables, "-t nat -A OUTPUT -p tcp -j SNET") {
		t.Fatalf("the chain was not hooked into OUTPUT:\n%s", iptables)
	}
}

// TestIPTablesReportsLeftovers checks that Close says so when a rule could not
// be removed, the traffic of the machine would still be redirected to a proxy
// that is gone.
func TestIPTablesReportsLeftovers(t *testing.T) {
	dir := t.TempDir()
	// Every command succeeds, the checks after the cleanup included, as if the
	// rules could not be removed.
	script := "#!/bin/sh\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "iptables"), []byte(script), 0o700); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	rules := &Redirector{}
	if err := rules.Close(); err == nil {
		t.Fatal("Close should report the rules it could not remove")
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
	if !strings.Contains(err.Error(), "TPROXY") || !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("Redirect error = %q, want one that names TPROXY and wraps errors.ErrUnsupported", err)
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

	// Nothing is ever installed for real, so removing a rule, checking for one
	// and listing the chain fail like they do on a clean system.
	iptablesScript := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> \"$TPROXY_IPTABLES_LOG\"\n" +
		"if [ \"$1\" != \"-w\" ]; then exit 2; fi\n" +
		"case \"$4\" in -D|-C|-S) exit 1;; esac\n" +
		"if [ -n \"$TPROXY_IPTABLES_REFUSE\" ]; then case \"$*\" in *\"$TPROXY_IPTABLES_REFUSE\"*) exit 1;; esac; fi\n"
	ipsetScript := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> \"$TPROXY_IPSET_LOG\"\n" +
		"if [ \"$1\" = \"restore\" ]; then cat >> \"$TPROXY_IPSET_RESTORE_LOG\"; fi\n" +
		"if [ -n \"$TPROXY_IPSET_BROKEN\" ] && [ \"$1\" = \"restore\" ]; then exit 1; fi\n"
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
