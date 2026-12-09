package iptables

import (
	"bytes"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

const (
	chainName     = "SNET"
	bypassSetName = "BYPASS_SNET"
	ruleComment   = "tproxy"
)

// The rules that send the traffic of the nat OUTPUT chain into the chain of
// this package.
var (
	jumpTCP = []string{"-p", "tcp", "-j", chainName}
	jumpUDP = []string{"-p", "udp", "-j", chainName}
	jumpDNS = []string{"-p", "udp", "--dport", "53", "-j", chainName}

	// allJumpRules is every rule jumpRules may return.
	allJumpRules = [][]string{jumpTCP, jumpUDP, jumpDNS}
)

// jumpRules are the rules that send the traffic that is redirected to ports
// into the chain of this package, the rest of the traffic never enters it.
func jumpRules(ports spec.Ports) [][]string {
	var rules [][]string
	if ports.TCP != 0 {
		rules = append(rules, jumpTCP)
	}
	switch {
	case ports.UDP != 0:
		rules = append(rules, jumpUDP)
	case ports.DNS != 0:
		rules = append(rules, jumpDNS)
	}
	return rules
}

// packetPorts returns the local ports the rules of a chain redirect datagrams
// to, chain is what iptables -S prints for it.
func packetPorts(chain string) []int {
	var ports []int
	for line := range strings.SplitSeq(chain, "\n") {
		fields := strings.Fields(line)
		proto, to := slices.Index(fields, "-p"), slices.Index(fields, "--to-ports")
		if proto < 0 || to < 0 || proto+1 >= len(fields) || to+1 >= len(fields) || fields[proto+1] != "udp" {
			continue
		}
		port, err := strconv.Atoi(fields[to+1])
		if err != nil || port <= 0 || port > 65535 {
			continue
		}
		ports = append(ports, port)
	}
	return ports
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
	_, err := iptablesOutput(args...)
	return err
}

// iptablesOutput runs the command like iptables does and returns what it
// printed.
func iptablesOutput(args ...string) (string, error) {
	out, err := exec.Command("iptables", append([]string{"-w"}, args...)...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("iptables %s: %s: %w", strings.Join(args, " "), bytes.TrimSpace(out), err)
	}
	return string(out), nil
}
