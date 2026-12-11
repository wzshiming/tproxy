package iptables

import (
	"bytes"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

const (
	chainName   = "TPROXY_OUTPUT"
	ruleComment = "tproxy"
	// legacyChainName is the chain of the versions before chainName, see Redirector.cleanup.
	legacyChainName = "SNET"
)

// family is one address family of the rules: its command, the set of its bypassed networks and the address a REDIRECT rule sends its traffic to.
type family struct {
	command string
	// restoreCommand installs a batch of rules of the family at once.
	restoreCommand string
	// addrFamily is the address family of the connection tracking, syscall.AF_INET or syscall.AF_INET6.
	addrFamily uint8
	// setName and setFamily name the ipset of the bypassed networks of the family, legacySetName is its name in the versions before.
	setName, setFamily, legacySetName string
	// relayHost is where a REDIRECT rule sends what the machine itself sends, the loopback address of the family.
	relayHost netip.Addr
	// networks keeps the networks of the family.
	networks func([]string) []string
}

var (
	ipv4 = &family{
		command:        "iptables",
		restoreCommand: "iptables-restore",
		addrFamily:     syscall.AF_INET,
		setName:        "TPROXY_BYPASS",
		legacySetName:  "BYPASS_SNET",
		setFamily:      "inet",
		relayHost:      netip.AddrFrom4([4]byte{127, 0, 0, 1}),
		networks:       cidr.IPv4Only,
	}
	ipv6Family = &family{
		command:        "ip6tables",
		restoreCommand: "ip6tables-restore",
		addrFamily:     syscall.AF_INET6,
		setName:        "TPROXY_BYPASS6",
		legacySetName:  "BYPASS_SNET6",
		setFamily:      "inet6",
		relayHost:      netip.IPv6Loopback(),
		networks:       cidr.IPv6Only,
	}
)

// The rules that send the traffic of the nat OUTPUT chain into the chain of this package.
var (
	jumpTCP, jumpUDP, jumpDNS = jumpsTo(chainName)
)

// jumpsTo returns the rules of the TCP, the UDP and the DNS traffic that jump to chain, every rule jumpRules may return for it.
func jumpsTo(chain string) (tcp, udp, dns []string) {
	return []string{"-p", "tcp", "-j", chain}, []string{"-p", "udp", "-j", chain}, []string{"-p", "udp", "--dport", "53", "-j", chain}
}

// jumpRules are the rules that send the traffic that is redirected to ports into the chain of this package, the rest of the traffic never enters it.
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

// packetPorts returns the local ports the rules of a chain redirect datagrams to, chain is what iptables -S prints for it.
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

// rule tags an iptables rule with the comment of this package so that it can be found and removed again.
func rule(prefix []string, spec []string) []string {
	args := make([]string, 0, len(prefix)+len(spec)+4)
	args = append(args, prefix...)
	args = append(args, spec...)
	return append(args, "-m", "comment", "--comment", ruleComment)
}

// batch is the input of iptables-restore that creates the chain of this package with rules in it, and hooks it into the nat OUTPUT chain with jumps. Every rule carries the comment of this package, see rule.
func batch(rules, jumps [][]string) string {
	var b strings.Builder
	b.WriteString("*nat\n:" + chainName + " - [0:0]\n")
	for _, args := range rules {
		b.WriteString(strings.Join(rule([]string{"-A", chainName}, args), " ") + "\n")
	}
	for _, args := range jumps {
		b.WriteString(strings.Join(rule([]string{"-A", "OUTPUT"}, args), " ") + "\n")
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// restore installs the rules of the input of iptables-restore next to those that are there already. The table of a batch changes at once, with all of its rules or with none.
func (f *family) restore(input string) error {
	cmd := exec.Command(f.restoreCommand, "-w", "--noflush")
	cmd.Stdin = strings.NewReader(input)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %s: %w", f.restoreCommand, bytes.TrimSpace(out), err)
	}
	return nil
}

// run runs the command of the family, waiting for the lock of the tables when another program is changing them instead of failing on it.
func (f *family) run(args ...string) error {
	_, err := f.output(args...)
	return err
}

// output runs the command of the family like run does and returns what it printed.
func (f *family) output(args ...string) (string, error) {
	out, err := exec.Command(f.command, append([]string{"-w"}, args...)...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s: %s: %w", f.command, strings.Join(args, " "), bytes.TrimSpace(out), err)
	}
	return string(out), nil
}
