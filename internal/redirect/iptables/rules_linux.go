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

	"github.com/wzshiming/tproxy/internal/mark"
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
	// setPrefix starts the names of the ipsets of the destinations of the rules of the family, a number follows it, and setFamily is the family of the sets. legacySetNames are the sets of the networks the versions before bypassed.
	setPrefix, setFamily string
	legacySetNames       []string
	// relayHost is where a REDIRECT rule sends what the machine itself sends, the loopback address of the family.
	relayHost netip.Addr
}

var (
	ipv4 = &family{
		command:        "iptables",
		restoreCommand: "iptables-restore",
		addrFamily:     syscall.AF_INET,
		setPrefix:      "TPROXY_DST",
		legacySetNames: []string{"TPROXY_BYPASS", "BYPASS_SNET"},
		setFamily:      "inet",
		relayHost:      netip.AddrFrom4([4]byte{127, 0, 0, 1}),
	}
	ipv6Family = &family{
		command:        "ip6tables",
		restoreCommand: "ip6tables-restore",
		addrFamily:     syscall.AF_INET6,
		setPrefix:      "TPROXY6_DST",
		legacySetNames: []string{"TPROXY_BYPASS6", "BYPASS_SNET6"},
		setFamily:      "inet6",
		relayHost:      netip.IPv6Loopback(),
	}
)

// The rules that send the traffic of the nat OUTPUT chain into the chain of this package.
var (
	jumpTCP, jumpUDP, _ = jumpsTo(chainName)
)

// jumpsTo returns the rules of the TCP, the UDP and the DNS traffic that jump to chain, every rule jumpRules may return for it.
func jumpsTo(chain string) (tcp, udp, dns []string) {
	return []string{"-p", "tcp", "-j", chain}, []string{"-p", "udp", "-j", chain}, []string{"-p", "udp", "--dport", "53", "-j", chain}
}

// jumpRules are the rules that send the traffic of the networks the rules redirect into the chain of this package, the traffic of the other networks never enters it.
func jumpRules(rules spec.Rules) [][]string {
	var jumps [][]string
	if rules.Redirects(spec.TCP) {
		jumps = append(jumps, jumpTCP)
	}
	if rules.Redirects(spec.UDP) {
		jumps = append(jumps, jumpUDP)
	}
	return jumps
}

// localMatch matches what the machine sends to an address of its own. It is not built into every kernel.
var localMatch = []string{"-m", "addrtype", "--dst-type", "LOCAL"}

// destinationMatches returns the matches of the destinations of a rule, the rule matches what one of them does: none for a rule of every destination, the set of its destinations when set names one and a match for every destination otherwise, and localMatch for Local when local is set. A rule whose destinations none of the matches is left matches nothing.
func destinationMatches(r spec.Rule, set string, local bool) [][]string {
	if r.AnyDestination() {
		return [][]string{nil}
	}
	var matches [][]string
	if set != "" {
		matches = append(matches, []string{"-m", "set", "--match-set", set, "dst"})
	} else {
		for _, p := range r.Destinations {
			matches = append(matches, []string{"-d", p.String()})
		}
	}
	if r.Local && local {
		matches = append(matches, localMatch)
	}
	return matches
}

// matchRules returns the iptables rules of a rule: one for every range of its ports and every match of dsts, which jump to its target. A rule that redirects TCP only starts the redirection of a connection with the packet that opens it.
func matchRules(r spec.Rule, dsts [][]string) [][]string {
	target := []string{"-j", "RETURN"}
	if r.To != 0 {
		target = []string{"-j", "REDIRECT", "--to-ports", strconv.Itoa(r.To)}
		if r.Network == spec.TCP {
			// Only the packet that opens a connection starts a redirection. The kernel keeps track of the connections for as long as a rule asks for it, on a machine without a firewall it starts with these rules, and takes the next packet of a connection that was open before for a new flow. Redirecting it would hand the proxy the middle of a connection, which it could only reset.
			target = append([]string{"--syn"}, target...)
		}
	}
	ports := [][]string{nil}
	if len(r.Ports) != 0 {
		ports = nil
		for _, p := range r.Ports {
			port := strconv.Itoa(int(p.First))
			if p.Last != p.First {
				port += ":" + strconv.Itoa(int(p.Last))
			}
			ports = append(ports, []string{"--dport", port})
		}
	}
	var rules [][]string
	for _, dst := range dsts {
		for _, port := range ports {
			rules = append(rules, slices.Concat([]string{"-p", r.Network}, dst, port, target))
		}
	}
	return rules
}

// markRule lets the traffic of the proxy through: it marks its own traffic with m, without this rule its outgoing connections would be redirected to the proxy again. It comes before every other rule.
func markRule(m mark.Mark) []string {
	return []string{"-m", "mark", "--mark", fmt.Sprintf("0x%x", m.OrDefault().Value), "-j", "RETURN"}
}

// chainRules returns the rules of the chain of this package, in the order they are evaluated in: markRule of m, then those of every rule. sets names the ipsets of the destinations of the rules, by the index of the rule, a rule without one has a match for every destination; local leaves the matches of the addresses of the machine out when it is not set.
func chainRules(m mark.Mark, rules spec.Rules, sets map[int]string, local bool) [][]string {
	chain := [][]string{markRule(m)}
	for i, r := range rules {
		chain = append(chain, matchRules(r, destinationMatches(r, sets[i], local))...)
	}
	return chain
}

// planSets returns the names of the ipsets of the destinations of the rules of the family f, by the index of the rule, and the destinations of each set: a rule of more than one destination gets one, the rules of the same destinations share it.
func planSets(f *family, rules spec.Rules) (names map[int]string, sets map[string][]netip.Prefix) {
	names, sets = map[int]string{}, map[string][]netip.Prefix{}
	for i, r := range rules {
		if len(r.Destinations) < 2 {
			continue
		}
		name := ""
		for n, dsts := range sets {
			if slices.Equal(dsts, r.Destinations) {
				name = n
			}
		}
		if name == "" {
			name = f.setPrefix + strconv.Itoa(len(sets))
			sets[name] = r.Destinations
		}
		names[i] = name
	}
	return names, sets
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
