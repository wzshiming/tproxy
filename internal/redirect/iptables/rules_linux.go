package iptables

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

const (
	chainName     = "SNET"
	bypassSetName = "BYPASS_SNET"
	ruleComment   = "tproxy"
)

// jumpRules are the rules that send the traffic of the nat OUTPUT chain into
// the chain of this package.
func jumpRules(tcp, dns bool) [][]string {
	var rules [][]string
	if tcp {
		rules = append(rules, []string{"-p", "tcp", "-j", chainName})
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

// iptables runs the command, waiting for the lock of the tables when another
// program is changing them instead of failing on it.
func iptables(args ...string) error {
	out, err := exec.Command("iptables", append([]string{"-w"}, args...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables %s: %s: %w", strings.Join(args, " "), bytes.TrimSpace(out), err)
	}
	return nil
}
