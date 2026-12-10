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
	chainName   = "SNET"
	ruleComment = "tproxy"
)

// family is one address family of the rules: its command, the set of its bypassed networks and the address a REDIRECT rule sends its traffic to.
type family struct {
	command string
	// addrFamily is the address family of the connection tracking, syscall.AF_INET or syscall.AF_INET6.
	addrFamily uint8
	// setName and setFamily name the ipset of the bypassed networks of the family.
	setName, setFamily string
	// relayHost is where a REDIRECT rule sends what the machine itself sends, the loopback address of the family.
	relayHost netip.Addr
	// networks keeps the networks of the family.
	networks func([]string) []string
}

var (
	ipv4 = &family{
		command:    "iptables",
		addrFamily: syscall.AF_INET,
		setName:    "BYPASS_SNET",
		setFamily:  "inet",
		relayHost:  netip.AddrFrom4([4]byte{127, 0, 0, 1}),
		networks:   cidr.IPv4Only,
	}
	ipv6Family = &family{
		command:    "ip6tables",
		addrFamily: syscall.AF_INET6,
		setName:    "BYPASS_SNET6",
		setFamily:  "inet6",
		relayHost:  netip.IPv6Loopback(),
		networks:   cidr.IPv6Only,
	}
)

// The rules that send the traffic of the nat OUTPUT chain into the chain of this package.
var (
	jumpTCP = []string{"-p", "tcp", "-j", chainName}
	jumpUDP = []string{"-p", "udp", "-j", chainName}
	jumpDNS = []string{"-p", "udp", "--dport", "53", "-j", chainName}

	// allJumpRules is every rule jumpRules may return.
	allJumpRules = [][]string{jumpTCP, jumpUDP, jumpDNS}
)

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
