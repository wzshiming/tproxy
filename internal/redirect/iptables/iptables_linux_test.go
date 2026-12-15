package iptables

import (
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/netfilter"
	"github.com/wzshiming/tproxy/internal/redirect/netfilter/netfiltertest"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// testRules returns the rules that redirect the TCP traffic to tcp, the UDP traffic to udp and the DNS queries, whatever server they are sent to, to dns, a port of 0 redirecting nothing, and that let the UDP traffic to the ports of passed through, in the order the backends get them.
func testRules(tcp, udp, dns int, passed ...int) spec.Rules {
	var rules spec.Rules
	if dns != 0 {
		rules = append(rules, spec.Rule{Network: spec.UDP, Ports: []spec.PortRange{{First: 53, Last: 53}}, To: dns})
	}
	for _, port := range passed {
		rules = append(rules, spec.Rule{Network: spec.UDP, Ports: []spec.PortRange{{First: uint16(port), Last: uint16(port)}}})
	}
	if tcp != 0 {
		rules = append(rules, spec.Rule{Network: spec.TCP, To: tcp})
	}
	if udp != 0 {
		rules = append(rules, spec.Rule{Network: spec.UDP, To: udp})
	}
	return rules.Trim()
}

// bypassed returns rules with the rules that let the traffic of both networks to the addresses of the machine and to cidrs through, after the rule of the DNS queries and before the others.
func bypassed(cidrs []string, rules spec.Rules) spec.Rules {
	var dsts []netip.Prefix
	for _, cidr := range cidrs {
		dsts = append(dsts, netip.MustParsePrefix(cidr))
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

// TestMatchRules checks the iptables rules of the rules of every kind: a rule for every range of ports and every destination, which lets the traffic through or redirects it, and only the packet that opens a connection for TCP.
func TestMatchRules(t *testing.T) {
	ranges := []spec.PortRange{{First: 80, Last: 80}, {First: 8000, Last: 8999}}
	dsts := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.0.2.1/32")}
	srcs := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("192.168.2.7/32")}
	for _, test := range []struct {
		rule   spec.Rule
		set    string
		local  bool
		want   [][]string
		srcSet string
	}{
		{spec.Rule{Network: spec.TCP, Sources: srcs[:1], To: 1080}, "", true, [][]string{{"-p", "tcp", "-s", "192.168.1.0/24", "--syn", "-j", "REDIRECT", "--to-ports", "1080"}}, ""},
		{spec.Rule{Network: spec.UDP, Ports: ranges, SourcePorts: ranges[:1], Sources: srcs, Destinations: dsts[1:]}, "", true, [][]string{
			{"-p", "udp", "-s", "192.168.1.0/24", "-d", "192.0.2.1/32", "--sport", "80", "--dport", "80", "-j", "RETURN"},
			{"-p", "udp", "-s", "192.168.1.0/24", "-d", "192.0.2.1/32", "--sport", "80", "--dport", "8000:8999", "-j", "RETURN"},
			{"-p", "udp", "-s", "192.168.2.7/32", "-d", "192.0.2.1/32", "--sport", "80", "--dport", "80", "-j", "RETURN"},
			{"-p", "udp", "-s", "192.168.2.7/32", "-d", "192.0.2.1/32", "--sport", "80", "--dport", "8000:8999", "-j", "RETURN"},
		}, ""},
		{spec.Rule{Network: spec.TCP, Sources: srcs, Destinations: dsts, SourcePorts: ranges[1:], To: 1080}, "TPROXY_DST0", true, [][]string{
			{"-p", "tcp", "-m", "set", "--match-set", "TPROXY_DST1", "src", "-m", "set", "--match-set", "TPROXY_DST0", "dst", "--sport", "8000:8999", "--syn", "-j", "REDIRECT", "--to-ports", "1080"},
		}, "TPROXY_DST1"},
		{spec.Rule{Network: spec.TCP, To: 1080}, "", true, [][]string{{"-p", "tcp", "--syn", "-j", "REDIRECT", "--to-ports", "1080"}}, ""},
		{spec.Rule{Network: spec.UDP, To: 1081}, "", true, [][]string{{"-p", "udp", "-j", "REDIRECT", "--to-ports", "1081"}}, ""},
		{spec.Rule{Network: spec.TCP, Ports: ranges, To: 1080}, "", true, [][]string{
			{"-p", "tcp", "--dport", "80", "--syn", "-j", "REDIRECT", "--to-ports", "1080"},
			{"-p", "tcp", "--dport", "8000:8999", "--syn", "-j", "REDIRECT", "--to-ports", "1080"},
		}, ""},
		{spec.Rule{Network: spec.TCP, Ports: ranges}, "", true, [][]string{
			{"-p", "tcp", "--dport", "80", "-j", "RETURN"},
			{"-p", "tcp", "--dport", "8000:8999", "-j", "RETURN"},
		}, ""},
		{spec.Rule{Network: spec.UDP}, "", true, [][]string{{"-p", "udp", "-j", "RETURN"}}, ""},
		{spec.Rule{Network: spec.UDP, Ports: ranges[:1], Destinations: dsts, Local: true}, "", true, [][]string{
			{"-p", "udp", "-d", "10.0.0.0/8", "--dport", "80", "-j", "RETURN"},
			{"-p", "udp", "-d", "192.0.2.1/32", "--dport", "80", "-j", "RETURN"},
			{"-p", "udp", "-m", "addrtype", "--dst-type", "LOCAL", "--dport", "80", "-j", "RETURN"},
		}, ""},
		{spec.Rule{Network: spec.TCP, Destinations: dsts, Local: true, To: 1080}, "TPROXY_DST0", true, [][]string{
			{"-p", "tcp", "-m", "set", "--match-set", "TPROXY_DST0", "dst", "--syn", "-j", "REDIRECT", "--to-ports", "1080"},
			{"-p", "tcp", "-m", "addrtype", "--dst-type", "LOCAL", "--syn", "-j", "REDIRECT", "--to-ports", "1080"},
		}, ""},
		// Without the match of the addresses of the machine the rule matches its other destinations alone, and nothing without them.
		{spec.Rule{Network: spec.TCP, Destinations: dsts[:1], Local: true}, "", false, [][]string{{"-p", "tcp", "-d", "10.0.0.0/8", "-j", "RETURN"}}, ""},
		{spec.Rule{Network: spec.TCP, Local: true}, "", false, nil, ""},
	} {
		if got := matchRules(test.rule, destinationMatches(test.rule, test.set, test.local), sourceMatches(test.rule, test.srcSet)); !slices.EqualFunc(got, test.want, slices.Equal) {
			t.Errorf("the rules of %v are %q, want %q", test.rule, got, test.want)
		}
	}
}

// TestRulesOrder checks that the chain lets the traffic of the proxy through and then evaluates the rules in their order, and that the rules of the same destinations share a set.
func TestRulesOrder(t *testing.T) {
	bypass := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.0.0/16")}
	rules := spec.Rules{
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 853, Last: 853}}, To: 1853},
		{Network: spec.UDP, Ports: []spec.PortRange{{First: 53, Last: 53}}, To: 1053},
		{Network: spec.TCP, Destinations: bypass, Local: true},
		{Network: spec.UDP, Destinations: bypass, Local: true},
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 22, Last: 22}}},
		{Network: spec.TCP, Destinations: bypass[:1], To: 1081},
		{Network: spec.TCP, To: 1080},
	}
	names, sets := planSets(ipv4, rules)
	if want := map[int]string{2: "TPROXY_DST0", 3: "TPROXY_DST0"}; !maps.Equal(names.dst, want) || len(names.src) != 0 {
		t.Errorf("the sets of the rules are %v, want %v", names, want)
	}
	if want := map[string][]netip.Prefix{"TPROXY_DST0": bypass}; !maps.EqualFunc(sets, want, slices.Equal) {
		t.Errorf("the sets are %v, want %v", sets, want)
	}
	var got []string
	for _, args := range chainRules(mark.Mark{}, rules, names, true) {
		got = append(got, strings.Join(args, " "))
	}
	want := []string{
		"-m mark --mark 0x2e -j RETURN",
		"-p tcp --dport 853 --syn -j REDIRECT --to-ports 1853",
		"-p udp --dport 53 -j REDIRECT --to-ports 1053",
		"-p tcp -m set --match-set TPROXY_DST0 dst -j RETURN",
		"-p tcp -m addrtype --dst-type LOCAL -j RETURN",
		"-p udp -m set --match-set TPROXY_DST0 dst -j RETURN",
		"-p udp -m addrtype --dst-type LOCAL -j RETURN",
		"-p tcp --dport 22 -j RETURN",
		"-p tcp -d 10.0.0.0/8 --syn -j REDIRECT --to-ports 1081",
		"-p tcp --syn -j REDIRECT --to-ports 1080",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the chain is\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if jumps := jumpRules(rules); !slices.EqualFunc(jumps, [][]string{jumpTCP, jumpUDP}, slices.Equal) {
		t.Errorf("the jumps are %q, want those of TCP and UDP", jumps)
	}
	if jumps := jumpRules(rules[:1]); !slices.EqualFunc(jumps, [][]string{jumpTCP}, slices.Equal) {
		t.Errorf("the jumps of TCP alone are %q, want that of TCP", jumps)
	}
}

func TestIPTablesLifecycleWithIPSet(t *testing.T) {
	iptablesLog, ipsetLog, restoreLog := installFakeNetfilter(t)
	rules := newRedirector(ipv4, true, mark.Mark{})

	if err := rules.Redirect(bypassed([]string{"10.0.0.0/8", "8.8.8.8/32"}, testRules(1080, 0, 1053))); err != nil {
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
		"-t nat -A TPROXY_OUTPUT -m mark --mark 0x2e -j RETURN -m comment --comment tproxy",
		"-t nat -A TPROXY_OUTPUT -p udp --dport 53 -j REDIRECT --to-ports 1053 -m comment --comment tproxy",
		"-t nat -A TPROXY_OUTPUT -p tcp -m set --match-set TPROXY_DST0 dst -j RETURN -m comment --comment tproxy",
		"-t nat -A TPROXY_OUTPUT -p tcp -m addrtype --dst-type LOCAL -j RETURN -m comment --comment tproxy",
		"-t nat -A TPROXY_OUTPUT -p tcp --syn -j REDIRECT --to-ports 1080 -m comment --comment tproxy",
		"-t nat -A OUTPUT -p tcp -j TPROXY_OUTPUT -m comment --comment tproxy",
		"-t nat -A OUTPUT -p udp -j TPROXY_OUTPUT -m comment --comment tproxy",
	} {
		if !strings.Contains(iptables, want) {
			t.Errorf("iptables log is missing %q:\n%s", want, iptables)
		}
	}

	// The UDP traffic past the DNS queries is never redirected, the rules that let it through are left out.
	if got := strings.Count(iptables, "-j RETURN"); got != 3 {
		t.Errorf("the chain has %d exceptions, want 3:\n%s", got, iptables)
	}
	// The rules are evaluated in order: the traffic of the proxy is let through first, then the DNS queries are captured, whatever server they are sent to, and the exceptions of the addresses come before the rest.
	// The removal of the jumps of a gateway, which comes first, matches the addresses of the machine as well.
	const local = "-p tcp -m addrtype --dst-type LOCAL"
	if !(strings.Index(iptables, "--mark 0x2e") < strings.Index(iptables, "--dport 53 -j REDIRECT") &&
		strings.Index(iptables, "--dport 53 -j REDIRECT") < strings.Index(iptables, "--match-set") &&
		strings.Index(iptables, "--match-set") < strings.Index(iptables, local) &&
		strings.Index(iptables, local) < strings.Index(iptables, "--syn -j REDIRECT")) {
		t.Errorf("the rules are out of order:\n%s", iptables)
	}

	ipset := readTestLog(t, ipsetLog)
	if !strings.Contains(ipset, "restore") || !strings.Contains(ipset, "destroy TPROXY_BYPASS") || !strings.Contains(ipset, "destroy TPROXY_DST0") {
		t.Fatalf("unexpected ipset lifecycle:\n%s", ipset)
	}
	restore := readTestLog(t, restoreLog)
	for _, want := range []string{
		"create TPROXY_DST0 hash:net family inet hashsize 1024 maxelem 65536 -exist",
		"flush TPROXY_DST0",
		"add TPROXY_DST0 10.0.0.0/8 -exist",
		"add TPROXY_DST0 8.8.8.8/32 -exist",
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
	rules := newRedirector(ipv4, false, mark.Mark{})
	if err := rules.Redirect(bypassed([]string{"10.0.0.0/8", "192.168.0.0/16"}, testRules(1080, 0, 0))); err != nil {
		t.Fatalf("Redirect: %v", err)
	}

	iptables := readTestLog(t, iptablesLog)
	for _, want := range []string{
		"-t nat -A TPROXY_OUTPUT -p tcp -d 10.0.0.0/8 -j RETURN -m comment --comment tproxy",
		"-t nat -A TPROXY_OUTPUT -p tcp -d 192.168.0.0/16 -j RETURN -m comment --comment tproxy",
	} {
		if !strings.Contains(iptables, want) {
			t.Errorf("iptables log is missing %q:\n%s", want, iptables)
		}
	}
	if strings.Contains(iptables, "-A OUTPUT -p udp") || strings.Contains(iptables, "--to-ports 0") {
		t.Fatalf("the TCP-only rules redirect UDP:\n%s", iptables)
	}
}

// TestIPTablesFallsBackWithoutIPSetSupport checks that the plain rules are used when the ipset command is installed but the kernel cannot hold a set, or iptables cannot match one.
func TestIPTablesFallsBackWithoutIPSetSupport(t *testing.T) {
	for name, env := range map[string][2]string{
		"the kernel has no sets":      {"TPROXY_IPSET_BROKEN", "1"},
		"iptables has no set matches": {"TPROXY_IPTABLES_REFUSE", "--match-set"},
	} {
		t.Run(name, func(t *testing.T) {
			iptablesLog, ipsetLog, _ := installFakeNetfilter(t)
			t.Setenv(env[0], env[1])
			rules := newRedirector(ipv4, true, mark.Mark{})
			if err := rules.Redirect(bypassed([]string{"10.0.0.0/8", "192.168.0.0/16"}, testRules(1080, 0, 0))); err != nil {
				t.Fatalf("Redirect: %v", err)
			}

			iptables := readTestLog(t, iptablesLog)
			for _, want := range []string{
				"-t nat -A TPROXY_OUTPUT -p tcp -d 10.0.0.0/8 -j RETURN -m comment --comment tproxy",
				"-t nat -A TPROXY_OUTPUT -p tcp -d 192.168.0.0/16 -j RETURN -m comment --comment tproxy",
				"-t nat -A TPROXY_OUTPUT -p tcp --syn -j REDIRECT --to-ports 1080 -m comment --comment tproxy",
			} {
				if !strings.Contains(iptables, want) {
					t.Errorf("iptables log is missing %q:\n%s", want, iptables)
				}
			}
			if got := strings.Count(iptables, "restored"); got != 1 {
				t.Errorf("the rules went in with %d batches, want 1:\n%s", got, iptables)
			}
			// The set that could not be used is not left behind.
			if ipset := readTestLog(t, ipsetLog); !strings.HasSuffix(strings.TrimSpace(ipset), "destroy TPROXY_DST0") {
				t.Errorf("the unused set was not destroyed:\n%s", ipset)
			}
		})
	}
}

// TestIPTablesWithoutAddrType checks that the rules are still installed when the kernel cannot match the addresses of the machine itself.
func TestIPTablesWithoutAddrType(t *testing.T) {
	iptablesLog, _, _ := installFakeNetfilter(t)
	t.Setenv("TPROXY_IPTABLES_REFUSE", "addrtype")
	rules := newRedirector(ipv4, false, mark.Mark{})
	if err := rules.Redirect(bypassed([]string{"10.0.0.0/8"}, testRules(1080, 0, 0))); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	iptables := readTestLog(t, iptablesLog)
	if !strings.Contains(iptables, "-t nat -A OUTPUT -p tcp -j TPROXY_OUTPUT") {
		t.Fatalf("the chain was not hooked into OUTPUT:\n%s", iptables)
	}
	if !strings.Contains(iptables, "-t nat -A TPROXY_OUTPUT -p tcp -d 10.0.0.0/8 -j RETURN") {
		t.Fatalf("the other destinations of the rule were left out:\n%s", iptables)
	}
	// The batch is refused for the rule of the addresses of the machine, and taken without it.
	if attempts, taken := strings.Count(iptables, "restore -w --noflush"), strings.Count(iptables, "restored"); attempts != 2 || taken != 1 {
		t.Fatalf("%d batches were tried and %d taken, want 2 and 1:\n%s", attempts, taken, iptables)
	}
}

// TestIPTablesInstallsAtOnce checks that the rules go in with a single batch of iptables-restore: the chain, its rules in order and the jumps into it last.
func TestIPTablesInstallsAtOnce(t *testing.T) {
	iptablesLog, _, _ := installFakeNetfilter(t)
	useFakeKernel(t, map[netfilter.Tuple]netfilter.Tuple{})
	rules := newRedirector(ipv4, true, mark.Mark{})
	if err := rules.Redirect(bypassed([]string{"10.0.0.0/8", "192.168.0.0/16"}, testRules(1080, 1081, 0, 5353))); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	iptables := readTestLog(t, iptablesLog)
	start := strings.Index(iptables, "restore -w --noflush\n")
	end := strings.Index(iptables, "restored\n")
	if start < 0 || end < start || strings.Count(iptables, "restore -w --noflush") != 1 {
		t.Fatalf("the rules did not go in with a single batch:\n%s", iptables)
	}
	want := []string{
		"-w -t nat -N TPROXY_OUTPUT",
		"-w -t nat -A TPROXY_OUTPUT -m mark --mark 0x2e -j RETURN -m comment --comment tproxy",
		"-w -t nat -A TPROXY_OUTPUT -p tcp -m set --match-set TPROXY_DST0 dst -j RETURN -m comment --comment tproxy",
		"-w -t nat -A TPROXY_OUTPUT -p tcp -m addrtype --dst-type LOCAL -j RETURN -m comment --comment tproxy",
		"-w -t nat -A TPROXY_OUTPUT -p udp -m set --match-set TPROXY_DST0 dst -j RETURN -m comment --comment tproxy",
		"-w -t nat -A TPROXY_OUTPUT -p udp -m addrtype --dst-type LOCAL -j RETURN -m comment --comment tproxy",
		"-w -t nat -A TPROXY_OUTPUT -p udp --dport 5353 -j RETURN -m comment --comment tproxy",
		"-w -t nat -A TPROXY_OUTPUT -p tcp --syn -j REDIRECT --to-ports 1080 -m comment --comment tproxy",
		"-w -t nat -A TPROXY_OUTPUT -p udp -j REDIRECT --to-ports 1081 -m comment --comment tproxy",
		"-w -t nat -A OUTPUT -p tcp -j TPROXY_OUTPUT -m comment --comment tproxy",
		"-w -t nat -A OUTPUT -p udp -j TPROXY_OUTPUT -m comment --comment tproxy",
	}
	got := strings.Split(strings.TrimSpace(iptables[start+len("restore -w --noflush\n"):end]), "\n")
	if !slices.Equal(got, want) {
		t.Fatalf("the batch is\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Nothing went in one rule at a time.
	if strings.Count(iptables, "-A TPROXY_OUTPUT") != 8 || strings.Count(iptables, "-N TPROXY_OUTPUT") != 1 {
		t.Fatalf("rules went in outside the batch:\n%s", iptables)
	}
}

// TestIPTablesWithoutRestore checks that the rules go in one after the other when iptables-restore takes no batch at all, an old one that cannot wait for the lock of the tables or one that is not there.
func TestIPTablesWithoutRestore(t *testing.T) {
	missing := *ipv4
	missing.restoreCommand = "tproxy-test-no-such-iptables-restore"
	for name, test := range map[string]struct {
		f   *family
		env string
	}{
		"refused": {f: ipv4, env: "1"},
		"missing": {f: &missing},
	} {
		t.Run(name, func(t *testing.T) {
			iptablesLog, ipsetLog, _ := installFakeNetfilter(t)
			t.Setenv("TPROXY_IPTABLES_RESTORE_BROKEN", test.env)
			rules := newRedirector(test.f, true, mark.Mark{})
			if err := rules.Redirect(bypassed([]string{"10.0.0.0/8", "192.168.0.0/16"}, testRules(1080, 0, 0))); err != nil {
				t.Fatalf("Redirect: %v", err)
			}
			iptables := readTestLog(t, iptablesLog)
			if strings.Contains(iptables, "restored") {
				t.Fatalf("a batch was taken:\n%s", iptables)
			}
			for _, want := range []string{
				"-w -t nat -N TPROXY_OUTPUT",
				"-w -t nat -A TPROXY_OUTPUT -p tcp -m set --match-set TPROXY_DST0 dst -j RETURN -m comment --comment tproxy",
				"-w -t nat -A TPROXY_OUTPUT -p tcp -m addrtype --dst-type LOCAL -j RETURN -m comment --comment tproxy",
				"-w -t nat -A TPROXY_OUTPUT -p tcp --syn -j REDIRECT --to-ports 1080 -m comment --comment tproxy",
				"-w -t nat -A OUTPUT -p tcp -j TPROXY_OUTPUT -m comment --comment tproxy",
			} {
				if !strings.Contains(iptables, want) {
					t.Errorf("iptables log is missing %q:\n%s", want, iptables)
				}
			}
			// The set of the batches is filled again for the rules that go in one after the other.
			if ipset := readTestLog(t, ipsetLog); !strings.HasSuffix(strings.TrimSpace(ipset), "restore") {
				t.Errorf("the set the rules use was destroyed:\n%s", ipset)
			}
		})
	}
}

// TestIPTablesEachWithoutMatches checks that the rules that go in one after the other do without the matches the kernel refuses: a rule for every destination stands in for a set, and a rule matches its other destinations alone without the match of the addresses of the machine.
func TestIPTablesEachWithoutMatches(t *testing.T) {
	iptablesLog, _, _ := installFakeNetfilter(t)
	t.Setenv("TPROXY_IPTABLES_RESTORE_BROKEN", "1")
	for _, refused := range []string{"--match-set", "addrtype"} {
		t.Run(refused, func(t *testing.T) {
			t.Setenv("TPROXY_IPTABLES_REFUSE", refused)
			rules := newRedirector(ipv4, true, mark.Mark{})
			if err := rules.Redirect(bypassed([]string{"10.0.0.0/8", "192.168.0.0/16"}, testRules(1080, 0, 0))); err != nil {
				t.Fatalf("Redirect: %v", err)
			}
			iptables := readTestLog(t, iptablesLog)
			want := []string{"-w -t nat -A TPROXY_OUTPUT -p tcp -m set --match-set TPROXY_DST0 dst -j RETURN -m comment --comment tproxy"}
			if refused == "--match-set" {
				want = []string{
					"-w -t nat -A TPROXY_OUTPUT -p tcp -d 10.0.0.0/8 -j RETURN -m comment --comment tproxy",
					"-w -t nat -A TPROXY_OUTPUT -p tcp -d 192.168.0.0/16 -j RETURN -m comment --comment tproxy",
					"-w -t nat -A TPROXY_OUTPUT -p tcp -m addrtype --dst-type LOCAL -j RETURN -m comment --comment tproxy",
				}
			}
			want = append(want, "-w -t nat -A TPROXY_OUTPUT -p tcp --syn -j REDIRECT --to-ports 1080 -m comment --comment tproxy")
			for _, w := range want {
				if !strings.Contains(iptables, w) {
					t.Errorf("iptables log is missing %q:\n%s", w, iptables)
				}
			}
			if err := os.Truncate(iptablesLog, 0); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestIPTablesSources checks the rules of sources and of source ports: a set holds the sources of a rule of more than one, a rule for every source stands in for it where the kernel refuses the set match, whether the rules go in at once or one after the other, and the rules of the same networks share a set whether they are destinations or sources.
func TestIPTablesSources(t *testing.T) {
	lan := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.0.0/16")}
	rules := spec.Rules{
		{Network: spec.TCP, Sources: lan, SourcePorts: []spec.PortRange{{First: 5000, Last: 5999}}},
		{Network: spec.TCP, Destinations: lan, Sources: lan[1:], To: 1081},
		{Network: spec.TCP, Sources: lan, Local: true, To: 1082},
		{Network: spec.TCP, To: 1080},
	}
	names, sets := planSets(ipv4, rules)
	if !maps.Equal(names.src, map[int]string{0: "TPROXY_DST0", 2: "TPROXY_DST0"}) || !maps.Equal(names.dst, map[int]string{1: "TPROXY_DST0"}) || len(sets) != 1 {
		t.Errorf("the sets of the rules are %v of %v, want TPROXY_DST0 shared by the sources of rules 0 and 2 and the destinations of rule 1", names, sets)
	}
	withSets := []string{
		"-A TPROXY_OUTPUT -p tcp -m set --match-set TPROXY_DST0 src --sport 5000:5999 -j RETURN -m comment --comment tproxy",
		"-A TPROXY_OUTPUT -p tcp -s 192.168.0.0/16 -m set --match-set TPROXY_DST0 dst --syn -j REDIRECT --to-ports 1081 -m comment --comment tproxy",
		"-A TPROXY_OUTPUT -p tcp -m set --match-set TPROXY_DST0 src -m addrtype --dst-type LOCAL --syn -j REDIRECT --to-ports 1082 -m comment --comment tproxy",
	}
	plain := []string{
		"-A TPROXY_OUTPUT -p tcp -s 10.0.0.0/8 --sport 5000:5999 -j RETURN -m comment --comment tproxy",
		"-A TPROXY_OUTPUT -p tcp -s 192.168.0.0/16 --sport 5000:5999 -j RETURN -m comment --comment tproxy",
		"-A TPROXY_OUTPUT -p tcp -s 192.168.0.0/16 -d 10.0.0.0/8 --syn -j REDIRECT --to-ports 1081 -m comment --comment tproxy",
		"-A TPROXY_OUTPUT -p tcp -s 192.168.0.0/16 -d 192.168.0.0/16 --syn -j REDIRECT --to-ports 1081 -m comment --comment tproxy",
		"-A TPROXY_OUTPUT -p tcp -s 10.0.0.0/8 -m addrtype --dst-type LOCAL --syn -j REDIRECT --to-ports 1082 -m comment --comment tproxy",
		"-A TPROXY_OUTPUT -p tcp -s 192.168.0.0/16 -m addrtype --dst-type LOCAL --syn -j REDIRECT --to-ports 1082 -m comment --comment tproxy",
	}
	for name, test := range map[string]struct {
		env  map[string]string
		want []string
	}{
		"at once":                     {want: withSets},
		"at once without set matches": {env: map[string]string{"TPROXY_IPTABLES_REFUSE": "--match-set"}, want: plain},
		"each":                        {env: map[string]string{"TPROXY_IPTABLES_RESTORE_BROKEN": "1"}, want: withSets},
		"each without set matches":    {env: map[string]string{"TPROXY_IPTABLES_RESTORE_BROKEN": "1", "TPROXY_IPTABLES_REFUSE": "--match-set"}, want: plain},
	} {
		t.Run(name, func(t *testing.T) {
			iptablesLog, _, _ := installFakeNetfilter(t)
			for k, v := range test.env {
				t.Setenv(k, v)
			}
			r := newRedirector(ipv4, true, mark.Mark{})
			if err := r.Redirect(rules); err != nil {
				t.Fatalf("Redirect: %v", err)
			}
			iptables := readTestLog(t, iptablesLog)
			for _, want := range test.want {
				if !strings.Contains(iptables, want) {
					t.Errorf("iptables log is missing %q:\n%s", want, iptables)
				}
			}
			if test.env["TPROXY_IPTABLES_RESTORE_BROKEN"] != "" {
				// Every rule went in once.
				for _, want := range test.want {
					if n := strings.Count(iptables, "-w -t nat "+want); n != 1 {
						t.Errorf("%q went in %d times, want once:\n%s", want, n, iptables)
					}
				}
			}
		})
	}
}

// TestBatch checks the input of iptables-restore.
func TestBatch(t *testing.T) {
	got := batch([][]string{{"-d", "10.0.0.0/8", "-j", "RETURN"}}, [][]string{jumpTCP}, false, false)
	want := "*nat\n" +
		":TPROXY_OUTPUT - [0:0]\n" +
		"-A TPROXY_OUTPUT -d 10.0.0.0/8 -j RETURN -m comment --comment tproxy\n" +
		"-A OUTPUT -p tcp -j TPROXY_OUTPUT -m comment --comment tproxy\n" +
		"COMMIT\n"
	if got != want {
		t.Fatalf("batch =\n%s\nwant\n%s", got, want)
	}
}

// TestBatchGateway checks the input of iptables-restore of a gateway: the chain is hooked into the nat PREROUTING chain as well, for the traffic the machine routes alone, and what the rules reject of it is refused in the filter FORWARD chain.
func TestBatchGateway(t *testing.T) {
	got := batch([][]string{{"-p", "tcp", "--syn", "-j", "REDIRECT", "--to-ports", "1080"}}, [][]string{jumpTCP, jumpUDP}, true, true)
	want := "*filter\n" +
		"-A OUTPUT -p tcp -m conntrack --ctstate NEW -m connmark --mark 0x20000000/0x20000000 -j REJECT -m comment --comment tproxy\n" +
		"-A OUTPUT -p udp -m conntrack --ctstate NEW -m connmark --mark 0x20000000/0x20000000 -j DROP -m comment --comment tproxy\n" +
		"-A FORWARD -p tcp -m conntrack --ctstate NEW -m connmark --mark 0x20000000/0x20000000 -j REJECT -m comment --comment tproxy\n" +
		"-A FORWARD -p udp -m conntrack --ctstate NEW -m connmark --mark 0x20000000/0x20000000 -j DROP -m comment --comment tproxy\n" +
		"COMMIT\n" +
		"*nat\n" +
		":TPROXY_OUTPUT - [0:0]\n" +
		"-A TPROXY_OUTPUT -p tcp --syn -j REDIRECT --to-ports 1080 -m comment --comment tproxy\n" +
		"-A OUTPUT -p tcp -j TPROXY_OUTPUT -m comment --comment tproxy\n" +
		"-A OUTPUT -p udp -j TPROXY_OUTPUT -m comment --comment tproxy\n" +
		"-A PREROUTING -p tcp ! -i lo -m addrtype --dst-type UNICAST -m addrtype ! --dst-type LOCAL -j TPROXY_OUTPUT -m comment --comment tproxy\n" +
		"-A PREROUTING -p udp ! -i lo -m addrtype --dst-type UNICAST -m addrtype ! --dst-type LOCAL -j TPROXY_OUTPUT -m comment --comment tproxy\n" +
		"COMMIT\n"
	if got != want {
		t.Fatalf("batch =\n%s\nwant\n%s", got, want)
	}
}

// TestIPTablesGatewayEach checks the rules of a gateway installed one after the other, where iptables-restore fails, and that every Close removes them, those of a gateway or not: the run that left them over may have been one.
func TestIPTablesGatewayEach(t *testing.T) {
	iptablesLog, _, _ := installFakeNetfilter(t)
	t.Setenv("TPROXY_IPTABLES_RESTORE_BROKEN", "1")
	rules := newRedirector(ipv4, false, mark.Mark{})
	rules.gateway = true
	if err := rules.Redirect(spec.Rules{{Network: spec.TCP, Reject: true, Ports: []spec.PortRange{{First: 25, Last: 25}}}, {Network: spec.TCP, To: 1080}}); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	if err := newRedirector(ipv4, false, mark.Mark{}).Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	iptables := readTestLog(t, iptablesLog)
	for _, want := range []string{
		"-t filter -A FORWARD -p tcp -m conntrack --ctstate NEW -m connmark --mark 0x20000000/0x20000000 -j REJECT -m comment --comment tproxy",
		"-t nat -A PREROUTING -p tcp ! -i lo -m addrtype --dst-type UNICAST -m addrtype ! --dst-type LOCAL -j TPROXY_OUTPUT -m comment --comment tproxy",
		"-t nat -D PREROUTING -p tcp ! -i lo -m addrtype --dst-type UNICAST -m addrtype ! --dst-type LOCAL -j TPROXY_OUTPUT -m comment --comment tproxy",
		"-t filter -D FORWARD -p tcp -m conntrack --ctstate NEW -m connmark --mark 0x20000000/0x20000000 -j REJECT -m comment --comment tproxy",
	} {
		if !strings.Contains(iptables, want) {
			t.Errorf("iptables log is missing %q:\n%s", want, iptables)
		}
	}
	if strings.Contains(iptables, "-A PREROUTING -p udp") {
		t.Errorf("the UDP traffic the rules leave alone is hooked into the PREROUTING chain:\n%s", iptables)
	}
}

// TestIPTablesReportsLeftovers checks that Close says so when a rule could not be removed, the traffic of the machine would still be redirected to a proxy that is gone.
func TestIPTablesReportsLeftovers(t *testing.T) {
	dir := t.TempDir()
	// Every command succeeds, the checks after the cleanup included, as if the rules could not be removed.
	script := "#!/bin/sh\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "iptables"), []byte(script), 0o700); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	rules := newRedirector(ipv4, false, mark.Mark{})
	if err := rules.Close(); err == nil {
		t.Fatal("Close should report the rules it could not remove")
	}
}

// TestIPTablesUDP checks the rules that send the datagrams of the machine to the UDP relay, next to the rules of the other relays and on their own.
func TestIPTablesUDP(t *testing.T) {
	// The kernel knows no flow, which is all it is asked before the rules are installed.
	useFakeKernel(t, nil)

	t.Run("next to the other relays", func(t *testing.T) {
		iptablesLog, _, _ := installFakeNetfilter(t)
		rules := newRedirector(ipv4, false, mark.Mark{})
		if err := rules.Redirect(bypassed([]string{"10.0.0.0/8"}, testRules(1080, 1081, 1053, 67, 5353))); err != nil {
			t.Fatalf("Redirect: %v", err)
		}

		iptables := readTestLog(t, iptablesLog)
		order := []string{
			"-t nat -A TPROXY_OUTPUT -m mark --mark 0x2e -j RETURN -m comment --comment tproxy",
			"-t nat -A TPROXY_OUTPUT -p udp --dport 53 -j REDIRECT --to-ports 1053 -m comment --comment tproxy",
			"-t nat -A TPROXY_OUTPUT -p tcp -d 10.0.0.0/8 -j RETURN -m comment --comment tproxy",
			"-t nat -A TPROXY_OUTPUT -p tcp -m addrtype --dst-type LOCAL -j RETURN -m comment --comment tproxy",
			"-t nat -A TPROXY_OUTPUT -p udp -d 10.0.0.0/8 -j RETURN -m comment --comment tproxy",
			"-t nat -A TPROXY_OUTPUT -p udp -m addrtype --dst-type LOCAL -j RETURN -m comment --comment tproxy",
			"-t nat -A TPROXY_OUTPUT -p udp --dport 67 -j RETURN -m comment --comment tproxy",
			"-t nat -A TPROXY_OUTPUT -p udp --dport 5353 -j RETURN -m comment --comment tproxy",
			"-t nat -A TPROXY_OUTPUT -p tcp --syn -j REDIRECT --to-ports 1080 -m comment --comment tproxy",
			"-t nat -A TPROXY_OUTPUT -p udp -j REDIRECT --to-ports 1081 -m comment --comment tproxy",
			"-t nat -A OUTPUT -p tcp -j TPROXY_OUTPUT -m comment --comment tproxy",
			"-t nat -A OUTPUT -p udp -j TPROXY_OUTPUT -m comment --comment tproxy",
		}
		// The rules are evaluated in order: the exceptions come first, and the queries go to their relay before the datagrams go to theirs.
		at := 0
		for _, want := range order {
			next := strings.Index(iptables[at:], want)
			if next < 0 {
				t.Fatalf("iptables log is missing %q after the rules before it:\n%s", want, iptables)
			}
			at += next + len(want)
		}
		// Every datagram enters the chain, a second rule for the queries would send them through it twice.
		if strings.Contains(iptables, "-A OUTPUT -p udp --dport 53") {
			t.Errorf("the queries have a jump of their own:\n%s", iptables)
		}

		if err := rules.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		// Whichever jump was installed is removed.
		iptables = readTestLog(t, iptablesLog)
		for _, want := range []string{
			"-t nat -D OUTPUT -p tcp -j TPROXY_OUTPUT -m comment --comment tproxy",
			"-t nat -D OUTPUT -p udp -j TPROXY_OUTPUT -m comment --comment tproxy",
			"-t nat -D OUTPUT -p udp --dport 53 -j TPROXY_OUTPUT -m comment --comment tproxy",
		} {
			if !strings.Contains(iptables, want) {
				t.Errorf("iptables log is missing %q:\n%s", want, iptables)
			}
		}
	})

	t.Run("on their own", func(t *testing.T) {
		iptablesLog, _, _ := installFakeNetfilter(t)
		rules := newRedirector(ipv4, false, mark.Mark{})
		if err := rules.Redirect(bypassed([]string{"10.0.0.0/8"}, testRules(0, 1081, 0, 67))); err != nil {
			t.Fatalf("Redirect: %v", err)
		}
		defer rules.Close()

		iptables := readTestLog(t, iptablesLog)
		for _, want := range []string{
			"-t nat -A TPROXY_OUTPUT -p udp --dport 67 -j RETURN -m comment --comment tproxy",
			"-t nat -A TPROXY_OUTPUT -p udp -j REDIRECT --to-ports 1081 -m comment --comment tproxy",
			"-t nat -A OUTPUT -p udp -j TPROXY_OUTPUT -m comment --comment tproxy",
		} {
			if !strings.Contains(iptables, want) {
				t.Errorf("iptables log is missing %q:\n%s", want, iptables)
			}
		}
		// What is removed first does not count, every rule that may be left over is.
		if strings.Contains(iptables, "-A TPROXY_OUTPUT -p tcp") || strings.Contains(iptables, "-A OUTPUT -p tcp") || strings.Contains(iptables, "--dport 53 -j REDIRECT") {
			t.Errorf("the rules of the UDP relay redirect something else:\n%s", iptables)
		}
	})

	t.Run("the bypassed ports without the relay", func(t *testing.T) {
		iptablesLog, _, _ := installFakeNetfilter(t)
		rules := newRedirector(ipv4, false, mark.Mark{})
		if err := rules.Redirect(testRules(1080, 0, 1053, 67)); err != nil {
			t.Fatalf("Redirect: %v", err)
		}
		// Only the queries are redirected, no other datagram enters the chain.
		if iptables := readTestLog(t, iptablesLog); strings.Contains(iptables, "--dport 67") {
			t.Errorf("the rules name a port that is never redirected:\n%s", iptables)
		}
	})
}

// TestIPTablesUDPUnsupported checks that nothing is changed on a kernel that does not tell where a redirected datagram was meant to go, the datagrams of the machine would be sent to a relay that cannot forward them.
func TestIPTablesUDPUnsupported(t *testing.T) {
	for name, kernel := range map[string]func() (netfilter.Kernel, error){
		"no netlink socket": func() (netfilter.Kernel, error) {
			return nil, syscall.EPROTONOSUPPORT
		},
		"no connection tracking over netlink": netfiltertest.Broken(syscall.EINVAL).Open,
	} {
		t.Run(name, func(t *testing.T) {
			iptablesLog, _, _ := installFakeNetfilter(t)
			useOpenKernel(t, kernel)
			rules := newRedirector(ipv4, false, mark.Mark{})

			err := rules.Redirect(testRules(1080, 1081, 0))
			if !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("Redirect returned %v, want an error that wraps errors.ErrUnsupported", err)
			}
			t.Logf("Redirect: %v", err)
			if _, err := os.Stat(iptablesLog); err == nil {
				t.Fatalf("the rejected Redirect changed the rules:\n%s", readTestLog(t, iptablesLog))
			}
			if _, _, err := rules.PacketFlow(udpAddr("127.0.0.1:1081"), udpAddr("192.168.1.5:40000")); err == nil {
				t.Fatal("a datagram was placed without the kernel")
			}

			// The connections can still be redirected.
			if err := rules.Redirect(testRules(1080, 0, 0)); err != nil {
				t.Fatalf("Redirect without UDP: %v", err)
			}
		})
	}
}

// TestIPTablesPacketFlow checks what the relay is told about the datagrams it receives.
func TestIPTablesPacketFlow(t *testing.T) {
	installFakeNetfilter(t)
	relay := netip.MustParseAddrPort("127.0.0.1:1081")
	known := map[netfilter.Tuple]netfilter.Tuple{
		// A redirected flow, and a second one of the same socket: the kernel gave it another port for the relay to tell them apart.
		netfiltertest.UDP("127.0.0.1:1081", "192.168.1.5:40000"): netfiltertest.UDP("192.168.1.5:40000", "8.8.8.8:443"),
		netfiltertest.UDP("127.0.0.1:1081", "192.168.1.5:1024"):  netfiltertest.UDP("192.168.1.5:40000", "8.8.4.4:443"),
		// A datagram a program sent to the relay itself.
		netfiltertest.UDP("127.0.0.1:1081", "127.0.0.1:50000"): netfiltertest.UDP("127.0.0.1:50000", "127.0.0.1:1081"),
	}
	useFakeKernel(t, known)

	rules := newRedirector(ipv4, false, mark.Mark{})
	local := net.UDPAddrFromAddrPort(relay)
	if _, _, err := rules.PacketFlow(local, udpAddr("192.168.1.5:40000")); err == nil {
		t.Fatal("a datagram was placed before the UDP traffic was redirected")
	}
	if err := rules.Redirect(testRules(0, int(relay.Port()), 0)); err != nil {
		t.Fatalf("Redirect: %v", err)
	}

	// The two flows of the socket are told apart by where they come from, and both name the socket itself.
	const socket = "192.168.1.5:40000"
	for remote, want := range map[string]string{
		"192.168.1.5:40000": "8.8.8.8:443",
		"192.168.1.5:1024":  "8.8.4.4:443",
		"127.0.0.1:50000":   "",
		"192.168.1.5:40001": "",
		"[2001:db8::1]:53":  "",
	} {
		client, dst, err := rules.PacketFlow(local, udpAddr(remote))
		switch {
		case want == "" && err == nil:
			t.Errorf("the datagram from %s was placed at %s, want an error", remote, dst)
		case want == "":
			t.Logf("the datagram from %s: %v", remote, err)
		case err != nil:
			t.Errorf("the datagram from %s: %v", remote, err)
		case dst.String() != want || client.String() != socket:
			t.Errorf("the datagram from %s was sent from %s to %s, want from %s to %s", remote, client, dst, socket, want)
		}
	}

	// The address of the relay as a socket on both address families has it.
	mapped := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(relay.Port())}
	if _, dst, err := rules.PacketFlow(mapped, &net.UDPAddr{IP: net.IPv4(192, 168, 1, 5), Port: 40000}); err != nil || dst.String() != "8.8.8.8:443" {
		t.Errorf("the datagram to %s was placed at %v, %v", mapped, dst, err)
	}

	if err := rules.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, _, err := rules.PacketFlow(local, udpAddr("192.168.1.5:40000")); err == nil {
		t.Fatal("a datagram was placed after the rules were removed")
	}
}

// TestIPTablesForgetsFlows checks that the kernel is made to forget the flows it redirected to a relay that is gone, and only those. A socket that keeps sending would keep its flow alive, and its datagrams would go to a port nothing reads.
func TestIPTablesForgetsFlows(t *testing.T) {
	installFakeNetfilter(t)
	chain := filepath.Join(t.TempDir(), "chain")
	t.Setenv("TPROXY_IPTABLES_CHAIN", chain)

	toRelay := netfiltertest.UDP("127.0.0.1:1081", "192.168.1.5:40000")
	toDNS := netfiltertest.UDP("127.0.0.1:1053", "192.168.1.5:40001")
	known := map[netfilter.Tuple]netfilter.Tuple{
		toRelay: netfiltertest.UDP("192.168.1.5:40000", "8.8.8.8:443"),
		toDNS:   netfiltertest.UDP("192.168.1.5:40001", "8.8.8.8:53"),
		// A program sent it to the port itself, it was not redirected.
		netfiltertest.UDP("127.0.0.1:1053", "127.0.0.1:50000"): netfiltertest.UDP("127.0.0.1:50000", "127.0.0.1:1053"),
		// The redirection of another program, and a flow that was left alone.
		netfiltertest.UDP("127.0.0.1:2000", "192.168.1.5:40002"): netfiltertest.UDP("192.168.1.5:40002", "8.8.8.8:53"),
		netfiltertest.UDP("9.9.9.9:53", "192.168.1.5:40003"):     netfiltertest.UDP("192.168.1.5:40003", "9.9.9.9:53"),
		// A connection, it ends by itself.
		{Proto: syscall.IPPROTO_TCP, Src: netip.MustParseAddrPort("127.0.0.1:1053"), Dst: netip.MustParseAddrPort("192.168.1.5:40004")}: {Proto: syscall.IPPROTO_TCP, Src: netip.MustParseAddrPort("192.168.1.5:40004"), Dst: netip.MustParseAddrPort("8.8.8.8:53")},
	}
	forgotten := useFakeKernel(t, known)

	// What an earlier run left behind: the queries went to one relay and the other datagrams to another.
	leftover := "-N TPROXY_OUTPUT\n" +
		"-A TPROXY_OUTPUT -m mark --mark 0x2e -m comment --comment tproxy -j RETURN\n" +
		"-A TPROXY_OUTPUT -p udp -m udp --dport 53 -m comment --comment tproxy -j REDIRECT --to-ports 1053\n" +
		"-A TPROXY_OUTPUT -p tcp -m comment --comment tproxy -j REDIRECT --to-ports 1080\n" +
		"-A TPROXY_OUTPUT -p udp -m comment --comment tproxy -j REDIRECT --to-ports 1081\n"
	if err := os.WriteFile(chain, []byte(leftover), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// The relay of the datagrams is the same again, its flows go on.
	rules := newRedirector(ipv4, false, mark.Mark{})
	if err := rules.Redirect(testRules(1080, 1081, 0)); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	if got := forgotten(); !slices.Equal(got, []netfilter.Tuple{toDNS}) {
		t.Fatalf("the kernel forgot %v, want the flow of the DNS relay %v", got, toDNS)
	}

	// The rules as they are now, removed for good.
	current := "-N TPROXY_OUTPUT\n" +
		"-A TPROXY_OUTPUT -p tcp -m comment --comment tproxy -j REDIRECT --to-ports 1080\n" +
		"-A TPROXY_OUTPUT -p udp -m comment --comment tproxy -j REDIRECT --to-ports 1081\n"
	if err := os.WriteFile(chain, []byte(current), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := rules.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := forgotten(); !slices.Equal(got, []netfilter.Tuple{toDNS, toRelay}) {
		t.Fatalf("the kernel forgot %v, want the flow of the UDP relay as well", got)
	}

	// Nothing is left to forget, the kernel is not asked for its flows again.
	if err := rules.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if got := forgotten(); len(got) != 2 {
		t.Fatalf("the kernel forgot %v after the second Close", got)
	}
}

func TestPacketPorts(t *testing.T) {
	chain := "-N TPROXY_OUTPUT\n" +
		"-A TPROXY_OUTPUT -m addrtype --dst-type LOCAL -m comment --comment tproxy -j RETURN\n" +
		"-A TPROXY_OUTPUT -p udp -m udp --dport 67 -m comment --comment tproxy -j RETURN\n" +
		"-A TPROXY_OUTPUT -p udp -m udp --dport 53 -m comment --comment tproxy -j REDIRECT --to-ports 1053\n" +
		"-A TPROXY_OUTPUT -p tcp -m comment --comment tproxy -j REDIRECT --to-ports 1080\n" +
		"-A TPROXY_OUTPUT -p udp -m comment --comment tproxy -j REDIRECT --to-ports 1081\n" +
		"-A TPROXY_OUTPUT -p udp -j REDIRECT --to-ports 0\n" +
		"-A TPROXY_OUTPUT -p udp -j REDIRECT --to-ports\n"
	if got := packetPorts(chain); !slices.Equal(got, []int{1053, 1081}) {
		t.Fatalf("packetPorts = %v, want [1053 1081]", got)
	}
	if got := packetPorts(""); len(got) != 0 {
		t.Fatalf("packetPorts of nothing = %v", got)
	}
}

// useOpenKernel puts a kernel of the test behind the redirectors.
func useOpenKernel(t *testing.T, open func() (netfilter.Kernel, error)) {
	t.Helper()
	real := openKernel
	openKernel = open
	t.Cleanup(func() { openKernel = real })
}

// useFakeKernel puts a kernel behind the redirectors that tracks the given flows, see netfiltertest.Kernel. It returns the flows the kernel was made to forget so far, in the order of their ports.
func useFakeKernel(t *testing.T, known map[netfilter.Tuple]netfilter.Tuple) (forgotten func() []netfilter.Tuple) {
	t.Helper()
	kernel := netfiltertest.New(known)
	useOpenKernel(t, kernel.Open)
	return kernel.Forgotten
}

func udpAddr(address string) *net.UDPAddr {
	return net.UDPAddrFromAddrPort(netip.MustParseAddrPort(address))
}

func installFakeNetfilter(t *testing.T) (iptablesLog, ipsetLog, restoreLog string) {
	t.Helper()
	dir := t.TempDir()
	iptablesLog = filepath.Join(dir, "iptables.log")
	ipsetLog = filepath.Join(dir, "ipset.log")
	restoreLog = filepath.Join(dir, "restore.log")

	iptablesScript := fakeIPTablesScript("TPROXY_IPTABLES_LOG")
	ipsetScript := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> \"$TPROXY_IPSET_LOG\"\n" +
		"if [ \"$1\" = \"restore\" ]; then cat >> \"$TPROXY_IPSET_RESTORE_LOG\"; fi\n" +
		// The sets that were ever created are listed, whether they were taken or not.
		"if [ \"$1\" = \"list\" ] && [ -f \"$TPROXY_IPSET_RESTORE_LOG\" ]; then sed -n 's/^create \\([^ ]*\\) .*/\\1/p' \"$TPROXY_IPSET_RESTORE_LOG\" | sort -u; fi\n" +
		"if [ -n \"$TPROXY_IPSET_BROKEN\" ] && [ \"$1\" = \"restore\" ]; then exit 1; fi\n"
	for name, script := range map[string]string{
		"iptables":         iptablesScript,
		"iptables-restore": fakeRestoreScript("TPROXY_IPTABLES_LOG"),
		"ipset":            ipsetScript,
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

// readTestLog returns what a fake command logged, nothing when it never ran.
func readTestLog(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatalf("ReadFile %s: %v", path, err)
	}
	return string(data)
}

// fakeIPTablesScript is a fake iptables that logs its arguments to the file the environment variable logVar names. Nothing is ever installed for real, so removing a rule, checking for one and listing the chain fail like they do on a clean system. A test that needs a chain to be there writes what is listed to a file, TPROXY_IPTABLES_CHAIN, for the chain TPROXY_IPTABLES_CHAIN_NAME names, TPROXY_OUTPUT when it is not set; the chain is gone once it is deleted.
func fakeIPTablesScript(logVar string) string {
	return "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> \"$" + logVar + "\"\n" +
		"if [ \"$1\" != \"-w\" ]; then exit 2; fi\n" +
		"if [ -n \"$TPROXY_IPTABLES_CHAIN\" ] && [ -f \"$TPROXY_IPTABLES_CHAIN\" ] && [ \"$5\" = \"${TPROXY_IPTABLES_CHAIN_NAME:-TPROXY_OUTPUT}\" ]; then\n" +
		"  case \"$4\" in -S) cat \"$TPROXY_IPTABLES_CHAIN\"; exit 0;; -X) rm -f \"$TPROXY_IPTABLES_CHAIN\";; esac\n" +
		"fi\n" +
		"case \"$4\" in -D|-C|-S) exit 1;; esac\n" +
		"if [ -n \"$TPROXY_IPTABLES_REFUSE\" ]; then case \"$*\" in *\"$TPROXY_IPTABLES_REFUSE\"*) exit 1;; esac; fi\n"
}

// fakeRestoreScript is a fake iptables-restore that takes a batch of the nat and the filter tables in or refuses all of it, like the real one. It refuses one with a rule the fake iptables refuses, and any when TPROXY_IPTABLES_RESTORE_BROKEN is set. It logs the arguments it was run with to the file the environment variable logVar names, prefixed with restore, and every chain and rule of a batch it takes the way the fake iptables logs them one at a time, followed by restored.
func fakeRestoreScript(logVar string) string {
	return "#!/bin/sh\n" +
		"printf 'restore %s\\n' \"$*\" >> \"$" + logVar + "\"\n" +
		"input=$(cat)\n" +
		"if [ \"$1 $2\" != \"-w --noflush\" ] || [ -n \"$TPROXY_IPTABLES_RESTORE_BROKEN\" ]; then exit 1; fi\n" +
		"if [ -n \"$TPROXY_IPTABLES_REFUSE\" ]; then case \"$input\" in *\"$TPROXY_IPTABLES_REFUSE\"*) exit 1;; esac; fi\n" +
		"table=nat\n" +
		"printf '%s\\n' \"$input\" | while read -r line; do\n" +
		"  case \"$line\" in\n" +
		"    \\**) table=${line#?};;\n" +
		"    :*) name=${line#:}; printf -- '-w -t %s -N %s\\n' \"$table\" \"${name%% *}\";;\n" +
		"    -*) printf -- '-w -t %s %s\\n' \"$table\" \"$line\";;\n" +
		"  esac\n" +
		"done >> \"$" + logVar + "\"\n" +
		"echo restored >> \"$" + logVar + "\"\n"
}

// installFakeIP6Tables puts a fake ip6tables and ip6tables-restore on the PATH and returns the file it logs to.
func installFakeIP6Tables(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "ip6tables.log")
	if err := os.WriteFile(filepath.Join(dir, "ip6tables"), []byte(fakeIPTablesScript("TPROXY_IP6TABLES_LOG")), 0o700); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ip6tables-restore"), []byte(fakeRestoreScript("TPROXY_IP6TABLES_LOG")), 0o700); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	t.Setenv("TPROXY_IP6TABLES_LOG", log)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

// TestIPTablesIPv6 checks that the IPv6 traffic is redirected by the same rules installed with ip6tables, with the IPv6 networks alone, that they are removed, and that iptables is left alone.
func TestIPTablesIPv6(t *testing.T) {
	iptablesLog, _, restoreLog := installFakeNetfilter(t)
	ip6tablesLog := installFakeIP6Tables(t)
	rules := newRedirector(ipv6Family, true, mark.Mark{})
	useFakeKernel(t, map[netfilter.Tuple]netfilter.Tuple{})
	if err := rules.Redirect(bypassed([]string{"2001:db8::/32", "fd00::/8"}, testRules(1080, 1081, 0, 5353))); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	if err := rules.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	ip6tables := readTestLog(t, ip6tablesLog)
	for _, want := range []string{
		"-w -t nat -N TPROXY_OUTPUT",
		"-t nat -A TPROXY_OUTPUT -p tcp -m addrtype --dst-type LOCAL -j RETURN -m comment --comment tproxy",
		"-t nat -A TPROXY_OUTPUT -p tcp -m set --match-set TPROXY6_DST0 dst -j RETURN -m comment --comment tproxy",
		"-t nat -A TPROXY_OUTPUT -m mark --mark 0x2e -j RETURN -m comment --comment tproxy",
		"-t nat -A TPROXY_OUTPUT -p udp --dport 5353 -j RETURN -m comment --comment tproxy",
		"-t nat -A TPROXY_OUTPUT -p tcp --syn -j REDIRECT --to-ports 1080 -m comment --comment tproxy",
		"-t nat -A TPROXY_OUTPUT -p udp -j REDIRECT --to-ports 1081 -m comment --comment tproxy",
		"-t nat -A OUTPUT -p tcp -j TPROXY_OUTPUT -m comment --comment tproxy",
		"-t nat -A OUTPUT -p udp -j TPROXY_OUTPUT -m comment --comment tproxy",
		"-t nat -X TPROXY_OUTPUT",
	} {
		if !strings.Contains(ip6tables, want) {
			t.Errorf("ip6tables log is missing %q:\n%s", want, ip6tables)
		}
	}
	if iptables := readTestLog(t, iptablesLog); iptables != "" {
		t.Errorf("the IPv6 rules ran iptables:\n%s", iptables)
	}
	restore := readTestLog(t, restoreLog)
	for _, want := range []string{
		"create TPROXY6_DST0 hash:net family inet6 hashsize 1024 maxelem 65536 -exist",
		"add TPROXY6_DST0 2001:db8::/32 -exist",
		"add TPROXY6_DST0 fd00::/8 -exist",
	} {
		if !strings.Contains(restore, want) {
			t.Errorf("ipset restore is missing %q:\n%s", want, restore)
		}
	}
	if strings.Contains(restore, "TPROXY_DST") {
		t.Errorf("the IPv4 set was restored:\n%s", restore)
	}
}

// TestIPTablesIPv6WithoutIPSet checks the rules of the IPv6 networks when there is no ipset.
func TestIPTablesIPv6WithoutIPSet(t *testing.T) {
	iptablesLog, _, _ := installFakeNetfilter(t)
	ip6tablesLog := installFakeIP6Tables(t)
	rules := newRedirector(ipv6Family, false, mark.Mark{})
	if err := rules.Redirect(bypassed([]string{"2001:db8::/32", "fd00::/8"}, testRules(1080, 0, 0))); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	ip6tables := readTestLog(t, ip6tablesLog)
	if !strings.Contains(ip6tables, "-t nat -A TPROXY_OUTPUT -p tcp -d 2001:db8::/32 -j RETURN") || !strings.Contains(ip6tables, "-t nat -A TPROXY_OUTPUT -p tcp -d fd00::/8 -j RETURN") {
		t.Errorf("unexpected IPv6 exceptions:\n%s", ip6tables)
	}
	if iptables := readTestLog(t, iptablesLog); iptables != "" {
		t.Errorf("the IPv6 rules ran iptables:\n%s", iptables)
	}
}

// TestIPTablesFamiliesApart checks that the redirector of one family leaves the rules of the other alone, and that the IPv6 rules that cannot be removed are reported.
func TestIPTablesFamiliesApart(t *testing.T) {
	installFakeNetfilter(t)
	ip6tablesLog := installFakeIP6Tables(t)
	rules := newRedirector(ipv4, false, mark.Mark{})
	if err := rules.Redirect(testRules(1080, 0, 0)); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	if err := rules.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if ip6tables := readTestLog(t, ip6tablesLog); ip6tables != "" {
		t.Errorf("the IPv4 rules ran ip6tables:\n%s", ip6tables)
	}

	// Every command of ip6tables succeeds, the checks after the cleanup included, as if its rules could not be removed.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ip6tables"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := newRedirector(ipv6Family, false, mark.Mark{}).Close(); err == nil || !strings.Contains(err.Error(), "ip6tables") {
		t.Fatalf("Close = %v, want the ip6tables rules it could not remove", err)
	}
}

// TestNewIPv6WithoutIP6Tables checks that the IPv6 traffic cannot be redirected without ip6tables, and that the error says it is not supported.
func TestNewIPv6WithoutIP6Tables(t *testing.T) {
	installFakeNetfilter(t)
	dir := t.TempDir()
	for _, command := range []string{"iptables", "ipset"} {
		path, err := exec.LookPath(command)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(dir, command)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	if _, err := New(spec.IPv4, mark.Mark{}, false); err != nil {
		t.Fatalf("New(IPv4) = %v", err)
	}
	if _, err := New(spec.IPv6, mark.Mark{}, false); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("New(IPv6) = %v, want an error that wraps errors.ErrUnsupported", err)
	}
}

// TestIPTablesIPv6PacketFlow checks that the flow of a datagram redirected to the IPv6 relay is read back.
func TestIPTablesIPv6PacketFlow(t *testing.T) {
	installFakeNetfilter(t)
	installFakeIP6Tables(t)
	relay := netip.MustParseAddrPort("[::1]:1081")
	useFakeKernel(t, map[netfilter.Tuple]netfilter.Tuple{
		netfiltertest.UDP("[::1]:1081", "[2001:db8::5]:40000"): netfiltertest.UDP("[2001:db8::5]:40000", "[2001:4860:4860::8888]:443"),
		netfiltertest.UDP("[::1]:1081", "[::1]:50000"):         netfiltertest.UDP("[::1]:50000", "[::1]:1081"),
	})
	rules := newRedirector(ipv6Family, false, mark.Mark{})
	if err := rules.Redirect(testRules(0, int(relay.Port()), 0)); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	defer rules.Close()
	local := net.UDPAddrFromAddrPort(relay)
	client, dst, err := rules.PacketFlow(local, udpAddr("[2001:db8::5]:40000"))
	if err != nil || client.String() != "[2001:db8::5]:40000" || dst.String() != "[2001:4860:4860::8888]:443" {
		t.Errorf("PacketFlow = %v, %v, %v", client, dst, err)
	}
	if _, _, err := rules.PacketFlow(local, udpAddr("[::1]:50000")); err == nil {
		t.Error("a datagram sent to the relay itself was placed")
	}
	if _, _, err := rules.PacketFlow(local, udpAddr("192.168.1.5:40000")); err == nil {
		t.Error("an IPv4 datagram to the IPv6 relay was placed")
	}
}

// TestIPTablesRemovesLegacyChain checks that the chain and the set an earlier version left behind under their old names are removed with the rules of this one.
func TestIPTablesRemovesLegacyChain(t *testing.T) {
	iptablesLog, ipsetLog, _ := installFakeNetfilter(t)
	chain := filepath.Join(t.TempDir(), "chain")
	t.Setenv("TPROXY_IPTABLES_CHAIN", chain)
	t.Setenv("TPROXY_IPTABLES_CHAIN_NAME", "SNET")
	leftover := "-N SNET\n" +
		"-A SNET -m set --match-set BYPASS_SNET dst -m comment --comment tproxy -j RETURN\n" +
		"-A SNET -p tcp -m comment --comment tproxy -j REDIRECT --to-ports 1080\n"
	if err := os.WriteFile(chain, []byte(leftover), 0o600); err != nil {
		t.Fatal(err)
	}

	rules := newRedirector(ipv4, true, mark.Mark{})
	if err := rules.Redirect(testRules(1080, 0, 0)); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	iptables := readTestLog(t, iptablesLog)
	for _, want := range []string{
		"-w -t nat -D OUTPUT -p tcp -j SNET -m comment --comment tproxy",
		"-w -t nat -D OUTPUT -p udp --dport 53 -j SNET -m comment --comment tproxy",
		"-w -t nat -F SNET",
		"-w -t nat -X SNET",
		"-w -t nat -A OUTPUT -p tcp -j TPROXY_OUTPUT -m comment --comment tproxy",
	} {
		if !strings.Contains(iptables, want) {
			t.Errorf("iptables log is missing %q:\n%s", want, iptables)
		}
	}
	if _, err := os.Stat(chain); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the legacy chain is still there: %v", err)
	}
	if ipset := readTestLog(t, ipsetLog); !strings.Contains(ipset, "destroy BYPASS_SNET\n") {
		t.Errorf("the legacy set was not destroyed:\n%s", ipset)
	}
}

// TestIPTablesLeavesForeignLegacyChain checks that a chain by the old name whose rules are not of this package stays: only the jumps of this package to it are removed, and there are none.
func TestIPTablesLeavesForeignLegacyChain(t *testing.T) {
	iptablesLog, _, _ := installFakeNetfilter(t)
	chain := filepath.Join(t.TempDir(), "chain")
	t.Setenv("TPROXY_IPTABLES_CHAIN", chain)
	t.Setenv("TPROXY_IPTABLES_CHAIN_NAME", "SNET")
	if err := os.WriteFile(chain, []byte("-N SNET\n-A SNET -d 10.0.0.0/8 -j ACCEPT\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := newRedirector(ipv4, false, mark.Mark{})
	if err := rules.Redirect(testRules(1080, 0, 0)); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	if err := rules.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	iptables := readTestLog(t, iptablesLog)
	if strings.Contains(iptables, "-F SNET") || strings.Contains(iptables, "-X SNET") {
		t.Fatalf("the chain of the system was removed:\n%s", iptables)
	}
	if _, err := os.Stat(chain); err != nil {
		t.Fatalf("the chain of the system is gone: %v", err)
	}
}

func TestMarkRule(t *testing.T) {
	if got, want := strings.Join(markRule(mark.Mark{Value: 0x1234}), " "), "-m mark --mark 0x1234 -j RETURN"; got != want {
		t.Fatalf("markRule = %q, want %q", got, want)
	}
}

// TestIPTablesReject checks the rules of a rule that rejects: the chain marks the flow and lets it go, only the packet that opens a TCP connection, and the filter OUTPUT chain rejects the TCP connections that are marked and drops the datagrams, installed before the chain and removed with it.
func TestIPTablesReject(t *testing.T) {
	for _, restore := range []bool{true, false} {
		iptablesLog, _, _ := installFakeNetfilter(t)
		if !restore {
			t.Setenv("TPROXY_IPTABLES_RESTORE_BROKEN", "1")
		}
		r := newRedirector(ipv4, false, mark.Mark{})
		rules := spec.Rules{
			{Network: spec.UDP, Ports: []spec.PortRange{{First: 443, Last: 443}}, Reject: true},
			{Network: spec.TCP, Destinations: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, Reject: true},
			{Network: spec.TCP, To: 1080},
		}
		if err := r.Redirect(rules); err != nil {
			t.Fatalf("Redirect: %v", err)
		}
		if err := r.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		log := readTestLog(t, iptablesLog)
		want := []string{
			"-t filter -A OUTPUT -p tcp -m conntrack --ctstate NEW -m connmark --mark 0x20000000/0x20000000 -j REJECT -m comment --comment tproxy",
			"-t filter -A OUTPUT -p udp -m conntrack --ctstate NEW -m connmark --mark 0x20000000/0x20000000 -j DROP -m comment --comment tproxy",
			"-t nat -A TPROXY_OUTPUT -p udp --dport 443 -j CONNMARK --set-xmark 0x20000000/0x20000000 -m comment --comment tproxy",
			"-t nat -A TPROXY_OUTPUT -p udp --dport 443 -j RETURN -m comment --comment tproxy",
			"-t nat -A TPROXY_OUTPUT -p tcp -d 198.51.100.0/24 --syn -j CONNMARK --set-xmark 0x20000000/0x20000000 -m comment --comment tproxy",
			"-t nat -A TPROXY_OUTPUT -p tcp -d 198.51.100.0/24 --syn -j RETURN -m comment --comment tproxy",
			"-t nat -A TPROXY_OUTPUT -p tcp --syn -j REDIRECT --to-ports 1080 -m comment --comment tproxy",
			// The UDP traffic is rejected, and never redirected: it enters the chain all the same.
			"-t nat -A OUTPUT -p udp -j TPROXY_OUTPUT -m comment --comment tproxy",
			"-t filter -D OUTPUT -p tcp -m conntrack --ctstate NEW -m connmark --mark 0x20000000/0x20000000 -j REJECT -m comment --comment tproxy",
			"-t filter -D OUTPUT -p udp -m conntrack --ctstate NEW -m connmark --mark 0x20000000/0x20000000 -j DROP -m comment --comment tproxy",
		}
		// Each comes after the one before it.
		rest := log
		for _, w := range want {
			i := strings.Index(rest, w)
			if i < 0 {
				t.Fatalf("restore %v: the iptables log is missing %q after the rules before it:\n%s", restore, w, log)
			}
			rest = rest[i+len(w):]
		}
	}
}
