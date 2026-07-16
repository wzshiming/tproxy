package tproxy

import (
	"bytes"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

const (
	chainName     = "SNET"
	bypassSetName = "BYPASS_SNET"
	ruleComment   = "tproxy"
)

// ipTables drives iptables(8).
//
// All the work happens in a chain of its own that is hooked into the nat
// OUTPUT chain, and every rule carries a comment so the rules of this package
// can be told apart from the rules of the system.
type ipTables struct {
	mut         sync.Mutex
	bypassCidrs []string
	// ipset keeps the bypassed networks in a single rule, it is optional
	// because the ipset command is not installed everywhere.
	ipset bool
}

func newTProxy(byPassRoutes []string) (TProxy, error) {
	if _, err := exec.LookPath("iptables"); err != nil {
		return nil, fmt.Errorf("iptables is required: %w", err)
	}
	_, err := exec.LookPath("ipset")
	return &ipTables{bypassCidrs: byPassRoutes, ipset: err == nil}, nil
}

func (r *ipTables) Redirect(snetPort int, dnsPort int, dnsHost string) error {
	if err := checkRedirect(snetPort, dnsPort, dnsHost); err != nil {
		return err
	}

	r.mut.Lock()
	defer r.mut.Unlock()

	r.cleanup()

	if r.ipset {
		if err := r.restoreIPSet(); err != nil {
			return err
		}
	}

	if err := iptables("-t", "nat", "-N", chainName); err != nil {
		return err
	}

	rules := [][]string{}
	// Traffic that must reach its destination untouched, the rules are
	// evaluated in order so they all come before the redirections below.
	if r.ipset {
		rules = append(rules, []string{"-m", "set", "--match-set", bypassSetName, "dst", "-j", "RETURN"})
	} else {
		for _, cidr := range ipv4Only(r.bypassCidrs) {
			rules = append(rules, []string{"-d", cidr, "-j", "RETURN"})
		}
	}
	// The proxy marks its own traffic, without this rule its upstream
	// connections would be redirected to the proxy again.
	rules = append(rules, []string{"-m", "mark", "--mark", fmt.Sprintf("0x%x", proxyMark), "-j", "RETURN"})
	if dnsHost != "" {
		rules = append(rules, []string{"-d", dnsHost, "-j", "RETURN"})
	}
	if dnsPort != 0 {
		rules = append(rules, []string{"-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", strconv.Itoa(dnsPort)})
	}
	rules = append(rules, []string{"-p", "tcp", "-j", "REDIRECT", "--to-ports", strconv.Itoa(snetPort)})

	for _, spec := range rules {
		if err := iptables(rule([]string{"-t", "nat", "-A", chainName}, spec)...); err != nil {
			return err
		}
	}

	for _, spec := range jumpRules(dnsPort != 0) {
		if err := iptables(rule([]string{"-t", "nat", "-A", "OUTPUT"}, spec)...); err != nil {
			return err
		}
	}
	return nil
}

// Close removes the rules on a best effort basis, whatever is left over from
// an earlier run is removed as well.
func (r *ipTables) Close() error {
	r.mut.Lock()
	defer r.mut.Unlock()

	r.cleanup()
	return nil
}

func (r *ipTables) cleanup() {
	for _, spec := range jumpRules(true) {
		args := rule([]string{"-t", "nat", "-D", "OUTPUT"}, spec)
		// The same rule may have been installed more than once by an earlier
		// run that did not shut down cleanly.
		for i := 0; i < 16; i++ {
			if err := iptables(args...); err != nil {
				break
			}
		}
	}
	_ = iptables("-t", "nat", "-F", chainName)
	_ = iptables("-t", "nat", "-X", chainName)
	if r.ipset {
		_ = exec.Command("ipset", "destroy", bypassSetName).Run()
	}
}

// restoreIPSet fills the set of the networks that are never redirected.
func (r *ipTables) restoreIPSet() error {
	lines := []string{
		"create " + bypassSetName + " hash:net family inet hashsize 1024 maxelem 65536 -exist",
		"flush " + bypassSetName,
	}
	for _, cidr := range ipv4Only(r.bypassCidrs) {
		lines = append(lines, "add "+bypassSetName+" "+cidr+" -exist")
	}

	cmd := exec.Command("ipset", "restore")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ipset restore: %s: %w", bytes.TrimSpace(out), err)
	}
	return nil
}

// jumpRules are the rules that send the traffic of the nat OUTPUT chain into
// the chain of this package.
func jumpRules(dns bool) [][]string {
	rules := [][]string{
		{"-p", "tcp", "-j", chainName},
	}
	if dns {
		rules = append(rules, []string{"-p", "udp", "--dport", "53", "-j", chainName})
	}
	return rules
}

// rule tags an iptables rule with the comment of this package so that it can
// be found and removed again.
func rule(prefix []string, spec []string) []string {
	args := make([]string, 0, len(prefix)+len(spec)+4)
	args = append(args, prefix...)
	args = append(args, spec...)
	return append(args, "-m", "comment", "--comment", ruleComment)
}

func iptables(args ...string) error {
	out, err := exec.Command("iptables", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables %s: %s: %w", strings.Join(args, " "), bytes.TrimSpace(out), err)
	}
	return nil
}
