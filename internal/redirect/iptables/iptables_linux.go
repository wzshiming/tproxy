package iptables

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/netfilter"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// Redirector drives iptables(8).
//
// All the work happens in a chain of its own that is hooked into the nat OUTPUT chain, and every rule carries a comment so the rules of this package can be told apart from the rules of the system.
//
// The nat table only sees the packet that opens a flow, the rest of the flow follows what the connection tracking of the kernel remembers of it. What the machine answers to a flow another machine opened never reaches the rules and stays the way it is, and so does a connection that is older than the rules. A UDP flow that is older is left alone when the kernel was tracking it by then, which a machine with a firewall does, and is redirected from its next datagram on otherwise: nothing tells the first datagram of a flow from the others.
type Redirector struct {
	mut sync.Mutex
	// ipset keeps the destinations of a rule in a single rule, it is optional because the ipset command is not installed everywhere.
	ipset bool
	// f is the family whose traffic is redirected, its rules are installed by its own command.
	f *family
	// mark is the mark of the traffic of the proxy, which the rules let out.
	mark mark.Mark

	// flows tells where the datagrams that were redirected to the UDP relay were meant to go.
	flows *netfilter.Flows
}

// openKernel opens the connection tracking of the kernel, a test puts a kernel of its own behind it.
var openKernel = netfilter.OpenKernel

// newRedirector returns the redirector of the traffic of the family f, ipset tells whether the ipset command is installed.
func newRedirector(f *family, ipset bool, m mark.Mark) *Redirector {
	return &Redirector{ipset: ipset, f: f, mark: m, flows: netfilter.NewFlows(f.relayHost, func() (netfilter.Kernel, error) {
		return openKernel()
	})}
}

// New returns the redirector of the traffic of a family, it needs iptables for the IPv4 traffic and ip6tables for the IPv6 traffic, and uses ipset when installed. Without ip6tables the error wraps errors.ErrUnsupported.
func New(family spec.Family, m mark.Mark) (*Redirector, error) {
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
	return newRedirector(f, err == nil, m), nil
}

// Redirect installs the rules that send the traffic of the machine to the proxy.
func (r *Redirector) Redirect(rules spec.Rules) error {
	r.mut.Lock()
	defer r.mut.Unlock()

	if udp := rules.Ports(spec.UDP); len(udp) != 0 {
		// Nothing is changed when the datagrams could not be forwarded. A relay of the datagrams of a rule of a single port knows where they were sent but for the address: it reads the address from the connection tracking where it can, and answers on its own where it cannot.
		if err := r.flows.Track(udp[0]); err != nil && !singlePorts(rules.Of(spec.UDP)) {
			return err
		}
	}

	if err := r.cleanup(); err != nil {
		return err
	}
	if err := r.install(rules); err != nil {
		return err
	}

	// A flow that was redirected to a relay that is gone goes by the new rules from its next datagram on, the flows of a relay that stays go on.
	r.flows.Forget(rules.Ports(spec.UDP)...)
	return nil
}

// singlePorts reports whether every rule of rules that redirects matches a single port, see spec.Rule.Single.
func singlePorts(rules spec.Rules) bool {
	for _, rule := range rules {
		if rule.To != 0 && rule.Single() == 0 {
			return false
		}
	}
	return true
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
			if f.restore(batch(chainRules(r.mark, rules, sets, local), jumpRules(rules))) == nil {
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
	r.mut.Lock()
	defer r.mut.Unlock()

	err := r.cleanup()
	if err == nil {
		// Nothing listens where the kernel still sends the flows that were redirected, they leave directly from their next datagram on.
		r.flows.Forget()
	}
	r.flows.Close()
	return err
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
		r.flows.Stale(packetPorts(listed)...)
	}

	// A jump carries the comment of this package, one to the chain of a version before is removed whoever owns the chain.
	jumps := allJumps(chainName, legacyChainName)
	for _, jump := range jumps {
		args := rule([]string{"-t", "nat", "-D", "OUTPUT"}, jump)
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
	if r.ipset {
		destroyIPSets(f)
	}

	// A rule that could not be removed keeps sending the traffic of the machine to a proxy that is gone, the caller has to know.
	for _, jump := range jumps {
		if f.run(rule([]string{"-t", "nat", "-C", "OUTPUT"}, jump)...) == nil {
			return fmt.Errorf("failed to remove the jump to the %s chain from the nat OUTPUT chain of %s", jump[len(jump)-1], f.command)
		}
	}
	for _, chain := range chains {
		if f.run("-t", "nat", "-S", chain) == nil {
			return fmt.Errorf("failed to remove the %s chain of the nat table of %s", chain, f.command)
		}
	}
	return nil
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
