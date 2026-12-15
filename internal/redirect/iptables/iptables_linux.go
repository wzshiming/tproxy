package iptables

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/netfilter"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// Redirector drives iptables(8).
//
// All the work happens in a chain of its own that is hooked into the nat OUTPUT chain, and every rule carries a comment so the rules of this package can be told apart from the rules of the system.
//
// A gateway hooks the chain into the nat PREROUTING chain as well, for the traffic the machine routes for other machines, see gatewayMatch: the REDIRECT target sends it to an address of the interface it arrives on, which the listener and the sockets of the proxy have to be bound to every address to see. What the rules reject of it is refused in the filter FORWARD chain.
//
// The nat table only sees the packet that opens a flow, the rest of the flow follows what the connection tracking of the kernel remembers of it. What the machine answers to a flow another machine opened never reaches the rules and stays the way it is, and so does a connection that is older than the rules. A UDP flow that is older is left alone when the kernel was tracking it by then, which a machine with a firewall does, and is redirected from its next datagram on otherwise: nothing tells the first datagram of a flow from the others.
type Redirector struct {
	*netfilter.Backend
	// ipset keeps the destinations of a rule in a single rule, it is optional because the ipset command is not installed everywhere.
	ipset bool
	// f is the family whose traffic is redirected, its rules are installed by its own command.
	f *family
	// mark is the mark of the traffic of the proxy, which the rules let out.
	mark mark.Mark
	// gateway redirects the traffic the machine routes for other machines as well.
	gateway bool
}

// legacyChainName is the chain of the versions before chainName, see Redirector.cleanup.
const legacyChainName = "SNET"

// openKernel opens the connection tracking of the kernel, a test puts a kernel of its own behind it.
var openKernel = netfilter.OpenKernel

// newRedirector returns the redirector of the traffic of the family f, ipset tells whether the ipset command is installed.
func newRedirector(f *family, ipset bool, m mark.Mark) *Redirector {
	return &Redirector{ipset: ipset, f: f, mark: m, Backend: netfilter.NewBackend(f.relayHost, func() (netfilter.Kernel, error) {
		return openKernel()
	})}
}

// New returns the redirector of the traffic of a family, of a gateway with gateway, it needs iptables for the IPv4 traffic and ip6tables for the IPv6 traffic, and uses ipset when installed. Without ip6tables the error wraps errors.ErrUnsupported.
func New(family spec.Family, m mark.Mark, gateway bool) (*Redirector, error) {
	f := ipv4
	if family == spec.IPv6 {
		f = ipv6Family
	}
	if _, err := exec.LookPath(f.command); err != nil {
		if family == spec.IPv6 {
			err = errors.Join(errors.ErrUnsupported, err)
		}
		return nil, fmt.Errorf("%s is required to redirect the %s traffic: %w", f.command, family, err)
	}
	_, err := exec.LookPath("ipset")
	r := newRedirector(f, err == nil, m)
	r.gateway, r.Flows.Gateway = gateway, gateway
	return r, nil
}

// Redirect installs the rules that send the traffic of the machine to the proxy, in place of those that are there.
func (r *Redirector) Redirect(rules spec.Rules) error {
	return r.Replace(rules, func() error {
		if err := r.cleanup(); err != nil {
			return err
		}
		return r.install(rules)
	})
}

// install installs the rules, the REDIRECT target sends the traffic to the loopback address of the family. They go in with a single run of iptables-restore where it can, which installs all of them or none, the traffic of the machine never meets half of them. They go in one after the other otherwise.
func (r *Redirector) install(rules spec.Rules) error {
	if r.installAtOnce(rules) {
		return nil
	}
	return r.installEach(rules)
}

// installAtOnce installs the rules with a single run of iptables-restore and reports whether it did. Matches that are not built into every kernel make the whole batch fail: the batch goes in again without the matches of the addresses of the machine, and with a rule for every destination in place of the sets of them, until it is taken. Nothing is installed when it never is.
func (r *Redirector) installAtOnce(rules spec.Rules) bool {
	f := r.f
	if _, err := exec.LookPath(f.restoreCommand); err != nil {
		return false
	}
	attempts := []ruleSets{{}}
	if r.ipset {
		names, sets := planSets(f, rules)
		if len(sets) != 0 && restoreIPSets(f, sets) == nil {
			attempts = []ruleSets{names, {}}
		}
	}
	for _, local := range []bool{true, false} {
		for _, sets := range attempts {
			if f.restore(batch(chainRules(r.mark, rules, sets, local), jumpRules(rules), rejects(rules), r.gateway)) == nil {
				if r.ipset && sets.dst == nil {
					destroyIPSets(f)
				}
				return true
			}
		}
	}
	if r.ipset {
		destroyIPSets(f)
	}
	return false
}

// installEach installs the rules one after the other, those of the matches the kernel may not have are left out when they are refused: the match of the addresses of the machine, and a set of destinations or of sources, which a rule for every destination or source stands in for.
func (r *Redirector) installEach(rules spec.Rules) error {
	f := r.f
	if rejects(rules) {
		for _, chain := range filterChains(r.gateway) {
			for _, args := range rejectRules {
				if err := f.run(rule([]string{"-t", "filter", "-A", chain}, args)...); err != nil {
					return err
				}
			}
		}
	}
	if err := f.run("-t", "nat", "-N", chainName); err != nil {
		return err
	}
	add := func(args []string) error {
		return f.run(rule([]string{"-t", "nat", "-A", chainName}, args)...)
	}
	if err := add(markRule(r.mark)); err != nil {
		return err
	}
	var names ruleSets
	if r.ipset {
		var sets map[string][]netip.Prefix
		// The command being installed does not mean the kernel has the set module, or the match that goes with it, a container often has neither. Plain rules do the same work, only slower.
		if names, sets = planSets(f, rules); restoreIPSets(f, sets) != nil {
			names = ruleSets{}
		}
	}
	for i, rl := range rules {
		if err := addRule(add, rl, names.dst[i], names.src[i]); err != nil {
			return err
		}
	}
	for _, args := range jumpRules(rules) {
		if err := f.run(rule([]string{"-t", "nat", "-A", "OUTPUT"}, args)...); err != nil {
			return err
		}
	}
	if r.gateway {
		for _, args := range gatewayJumps(jumpRules(rules)) {
			if err := f.run(rule([]string{"-t", "nat", "-A", "PREROUTING"}, args)...); err != nil {
				return fmt.Errorf("a gateway needs the addrtype match of the kernel: %w", err)
			}
		}
	}
	return nil
}

// addRule adds the iptables rules of rl with add, dstSet and srcSet naming the ipsets of its destinations and its sources, if it has them. A rule the kernel refuses the set match of goes in with a match for every destination and every source instead, and one it refuses the match of the addresses of the machine of matches its other destinations alone.
func addRule(add func(args []string) error, rl spec.Rule, dstSet, srcSet string) error {
	srcs := sourceMatches(rl, srcSet)
	added := false
	for _, dst := range destinationMatches(rl, dstSet, true) {
		matched := matchRules(rl, [][]string{dst}, srcs)
		if len(matched) == 0 {
			continue
		}
		err := add(matched[0])
		switch {
		case err == nil:
		case !added && (dstSet != "" || srcSet != ""):
			return addRule(add, rl, "", "")
		case slices.Equal(dst, localMatch):
			// The rule matches the other destinations alone.
			continue
		default:
			return err
		}
		added = true
		for _, args := range matched[1:] {
			if err := add(args); err != nil {
				return err
			}
		}
	}
	return nil
}

// Close removes the rules, whatever is left over from an earlier run is removed as well.
func (r *Redirector) Close() error {
	return r.Remove(r.cleanup)
}

// cleanup removes the rules of the family on a best effort basis, most of them are not there when nothing was installed, and then checks that none of them is left. The ports the rules sent the datagrams of the machine to are told to the flows as stale.
//
// The versions before kept their rules in legacyChainName and their networks in legacySetName: what one of them left behind, when it did not shut down cleanly, is removed as well. Their chain is only taken for theirs when its rules carry the comment of this package, a chain of the system by that name stays.
func (r *Redirector) cleanup() error {
	f := r.f
	chains := []string{chainName}
	if listed, err := f.output("-t", "nat", "-S", legacyChainName); err == nil && strings.Contains(listed, "--comment "+ruleComment) {
		chains = append(chains, legacyChainName)
	}
	// The rules of an earlier run that did not shut down cleanly tell where its flows were sent as well.
	for _, chain := range chains {
		listed, err := f.output("-t", "nat", "-S", chain)
		if err != nil {
			continue
		}
		r.Flows.Stale(packetPorts(listed)...)
	}

	// A jump carries the comment of this package, one to the chain of a version before is removed whoever owns the chain. Those of a gateway are removed whether this one is a gateway or not: the run that left them over may have been one.
	jumps := installedJumps()
	for _, jump := range jumps {
		args := rule([]string{"-t", "nat", "-D", jump.chain}, jump.args)
		// The same rule may have been installed more than once by an earlier run that did not shut down cleanly.
		for range 16 {
			if err := f.run(args...); err != nil {
				break
			}
		}
	}
	for _, chain := range chains {
		_ = f.run("-t", "nat", "-F", chain)
		_ = f.run("-t", "nat", "-X", chain)
	}
	for _, chain := range filterChains(true) {
		for _, args := range rejectRules {
			for range 16 {
				if err := f.run(rule([]string{"-t", "filter", "-D", chain}, args)...); err != nil {
					break
				}
			}
		}
	}
	if r.ipset {
		destroyIPSets(f)
	}

	// A rule that could not be removed keeps sending the traffic of the machine to a proxy that is gone, the caller has to know.
	for _, jump := range jumps {
		if f.run(rule([]string{"-t", "nat", "-C", jump.chain}, jump.args)...) == nil {
			return fmt.Errorf("failed to remove the jump to the %s chain from the nat %s chain of %s", jump.args[len(jump.args)-1], jump.chain, f.command)
		}
	}
	for _, chain := range filterChains(true) {
		for _, args := range rejectRules {
			if f.run(rule([]string{"-t", "filter", "-C", chain}, args)...) == nil {
				return fmt.Errorf("failed to remove a rule that refuses the flows the rules reject from the filter %s chain of %s", chain, f.command)
			}
		}
	}
	for _, chain := range chains {
		if f.run("-t", "nat", "-S", chain) == nil {
			return fmt.Errorf("failed to remove the %s chain of the nat table of %s", chain, f.command)
		}
	}
	return nil
}

// jump is a rule of a chain of the nat table that jumps to the chain of this package, or to that of a version before.
type jump struct {
	chain string
	args  []string
}

// installedJumps returns every jump that a run of this package or of a version before may have installed: those of the nat OUTPUT chain, see allJumps, and those of the nat PREROUTING chain of a gateway, see gatewayJump.
func installedJumps() []jump {
	var jumps []jump
	for _, args := range allJumps(chainName, legacyChainName) {
		jumps = append(jumps, jump{chain: "OUTPUT", args: args})
	}
	for _, args := range gatewayJumps([][]string{jumpTCP, jumpUDP}) {
		jumps = append(jumps, jump{chain: "PREROUTING", args: args})
	}
	return jumps
}

// allJumps returns every rule that jumps to one of chains, see jumpsTo.
func allJumps(chains ...string) [][]string {
	var jumps [][]string
	for _, chain := range chains {
		tcp, udp, dns := jumpsTo(chain)
		jumps = append(jumps, tcp, udp, dns)
	}
	return jumps
}
