package iptables

import (
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// Redirector drives iptables(8).
//
// All the work happens in a chain of its own that is hooked into the nat OUTPUT chain, and every rule carries a comment so the rules of this package can be told apart from the rules of the system.
//
// The nat table only sees the packet that opens a flow, the rest of the flow follows what the connection tracking of the kernel remembers of it. What the machine answers to a flow another machine opened never reaches the rules and stays the way it is, and so does a connection that is older than the rules. A UDP flow that is older is left alone when the kernel was tracking it by then, which a machine with a firewall does, and is redirected from its next datagram on otherwise: nothing tells the first datagram of a flow from the others.
type Redirector struct {
	mut         sync.Mutex
	bypassCidrs []string
	bypassPorts []int
	// ipset keeps the bypassed networks in a single rule, it is optional because the ipset command is not installed everywhere.
	ipset bool
	// f is the family whose traffic is redirected, its rules are installed by its own command.
	f *family

	// flows tells where the datagrams that were redirected to the UDP relay were meant to go, it is opened with the first rules that redirect them.
	flows atomic.Pointer[conntrack]
	// stale are the local ports the datagrams of the machine were redirected to by rules that are gone, the kernel may still send the flows that were opened then to them.
	stale map[int]struct{}
}

// New returns the redirector of the traffic of a family, it needs iptables for the IPv4 traffic and ip6tables for the IPv6 traffic, and uses ipset when installed. Without ip6tables the error wraps errors.ErrUnsupported.
func New(family spec.Family, bypassRoutes []string, bypassPorts []int) (*Redirector, error) {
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
	return &Redirector{bypassCidrs: bypassRoutes, bypassPorts: bypassPorts, ipset: err == nil, f: f}, nil
}

// Redirect installs the rules that send the traffic of the machine to the proxy.
func (r *Redirector) Redirect(ports spec.Ports) error {
	r.mut.Lock()
	defer r.mut.Unlock()

	if ports.UDP != 0 {
		// Nothing is changed when the datagrams could not be forwarded.
		if err := r.trackFlows(ports.UDP); err != nil {
			return err
		}
	} else if ports.DNS != 0 {
		// The DNS relay reads the server a query was sent to from the connection tracking where it can, and answers from the servers it is configured with where it cannot.
		_ = r.trackFlows(ports.DNS)
	}

	if err := r.cleanup(); err != nil {
		return err
	}
	if err := r.install(ports); err != nil {
		return err
	}

	// A flow that was redirected to a relay that is gone goes by the new rules from its next datagram on, the flows of a relay that stays go on.
	r.forgetFlows(ports.UDP, ports.DNS)
	return nil
}

// install installs the rules, the REDIRECT target sends the traffic to the loopback address of the family. They go in with a single run of iptables-restore where it can, which installs all of them or none, the traffic of the machine never meets half of them. They go in one after the other otherwise.
func (r *Redirector) install(ports spec.Ports) error {
	if r.installAtOnce(ports) {
		return nil
	}
	return r.installEach(ports)
}

// installAtOnce installs the rules with a single run of iptables-restore and reports whether it did. Matches that are not built into every kernel make the whole batch fail: the batch goes in again without the rule of the addresses of the machine, and with a rule for every bypassed network in place of the set of them, until it is taken. Nothing is installed when it never is.
func (r *Redirector) installAtOnce(ports spec.Ports) bool {
	f := r.f
	if _, err := exec.LookPath(f.restoreCommand); err != nil {
		return false
	}
	sets := []bool{false}
	if r.ipset && r.restoreIPSet() == nil {
		sets = []bool{true, false}
	}
	for _, local := range []bool{true, false} {
		for _, set := range sets {
			bypass := r.networkRules()
			if set {
				bypass = [][]string{r.setRule()}
			}
			if f.restore(batch(r.rules(ports, local, bypass), jumpRules(ports))) == nil {
				if r.ipset && !set {
					_ = exec.Command("ipset", "destroy", f.setName).Run()
				}
				return true
			}
		}
	}
	if r.ipset {
		_ = exec.Command("ipset", "destroy", f.setName).Run()
	}
	return false
}

// installEach installs the rules one after the other, those of the matches the kernel may not have are left out when they are refused.
func (r *Redirector) installEach(ports spec.Ports) error {
	f := r.f
	if err := f.run("-t", "nat", "-N", chainName); err != nil {
		return err
	}
	appendRules := func(rules [][]string) error {
		for _, args := range rules {
			if err := f.run(rule([]string{"-t", "nat", "-A", chainName}, args)...); err != nil {
				return err
			}
		}
		return nil
	}
	if err := appendRules(headRules(ports)); err != nil {
		return err
	}
	// The match of the addresses of the machine is not built into every kernel, the rule is left out when it is refused.
	_ = f.run(rule([]string{"-t", "nat", "-A", chainName}, localRule)...)

	if err := appendRules(r.bypassRules()); err != nil {
		return err
	}
	if err := appendRules(r.tailRules(ports)); err != nil {
		return err
	}
	for _, args := range jumpRules(ports) {
		if err := f.run(rule([]string{"-t", "nat", "-A", "OUTPUT"}, args)...); err != nil {
			return err
		}
	}
	return nil
}

// localRule lets what the machine sends to an address of its own through. A public address of its own is in none of the bypassed networks, and what the machine says to itself has no business on the other side of a proxy.
var localRule = []string{"-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN"}

// rules returns the rules of the chain of this package, in the order they are evaluated in: headRules, then the traffic that must reach its destination untouched, the addresses of the machine itself when local is set and the bypassed networks, whose rules are bypass, and then tailRules.
func (r *Redirector) rules(ports spec.Ports, local bool, bypass [][]string) [][]string {
	rules := headRules(ports)
	if local {
		rules = append(rules, localRule)
	}
	rules = append(rules, bypass...)
	return append(rules, r.tailRules(ports)...)
}

// headRules are the rules that come before those that let the addresses of the machine and the bypassed networks through.
func headRules(ports spec.Ports) [][]string {
	// The proxy marks its own traffic, without this rule its outgoing connections would be redirected to the proxy again. It comes before the DNS rule: the queries the DNS relay sends on must leave directly.
	rules := [][]string{{"-m", "mark", "--mark", fmt.Sprintf("0x%x", mark.SocketMark), "-j", "RETURN"}}
	if ports.DNS != 0 {
		// The DNS queries are captured whatever server they are sent to, the usual one is on the local network or on the machine itself, such as the stub resolver on 127.0.0.53, in the reserved ranges the bypass lets through.
		rules = append(rules, []string{"-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", strconv.Itoa(ports.DNS)})
	}
	return rules
}

// tailRules are the rules that come after those that let the addresses of the machine and the bypassed networks through.
func (r *Redirector) tailRules(ports spec.Ports) [][]string {
	var rules [][]string
	if ports.UDP != 0 {
		// The bypassed ports carry the traffic the machine needs to find its way around the local network, it has to leave directly.
		for _, port := range r.bypassPorts {
			rules = append(rules, []string{"-p", "udp", "--dport", strconv.Itoa(port), "-j", "RETURN"})
		}
	}
	if ports.TCP != 0 {
		// Only the packet that opens a connection starts a redirection. The kernel keeps track of the connections for as long as a rule asks for it, on a machine without a firewall it starts with these rules, and takes the next packet of a connection that was open before for a new flow. Redirecting it would hand the proxy the middle of a connection, which it could only reset.
		rules = append(rules, []string{"-p", "tcp", "--syn", "-j", "REDIRECT", "--to-ports", strconv.Itoa(ports.TCP)})
	}
	if ports.UDP != 0 {
		rules = append(rules, []string{"-p", "udp", "-j", "REDIRECT", "--to-ports", strconv.Itoa(ports.UDP)})
	}
	return rules
}

// bypassRules returns the rules that let the bypassed networks of the family through, installed one after the other. They are a single rule when the networks fit into an ipset, it is already installed then, at the end of the chain, and none is returned, and a rule for every network otherwise.
func (r *Redirector) bypassRules() [][]string {
	f := r.f
	if r.ipset {
		// The command being installed does not mean the kernel has the set module, or the match that goes with it, a container often has neither. Plain rules do the same work, only slower.
		err := r.restoreIPSet()
		if err == nil {
			err = f.run(rule([]string{"-t", "nat", "-A", chainName}, r.setRule())...)
		}
		if err == nil {
			return nil
		}
		_ = exec.Command("ipset", "destroy", f.setName).Run()
	}
	return r.networkRules()
}

// setRule lets the networks of the set of the family through.
func (r *Redirector) setRule() []string {
	return []string{"-m", "set", "--match-set", r.f.setName, "dst", "-j", "RETURN"}
}

// networkRules let the bypassed networks of the family through, a rule for every network.
func (r *Redirector) networkRules() [][]string {
	rules := [][]string{}
	for _, network := range r.f.networks(r.bypassCidrs) {
		rules = append(rules, []string{"-d", network, "-j", "RETURN"})
	}
	return rules
}

// Close removes the rules, whatever is left over from an earlier run is removed as well.
func (r *Redirector) Close() error {
	r.mut.Lock()
	defer r.mut.Unlock()

	err := r.cleanup()
	if err == nil {
		// Nothing listens where the kernel still sends the flows that were redirected, they leave directly from their next datagram on.
		r.forgetFlows()
	}
	if flows := r.flows.Swap(nil); flows != nil {
		flows.Close()
	}
	return err
}

// cleanup removes the rules of the family on a best effort basis, most of them are not there when nothing was installed, and then checks that none of them is left. The ports the rules sent the datagrams of the machine to are kept in stale.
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
		for _, port := range packetPorts(listed) {
			if r.stale == nil {
				r.stale = map[int]struct{}{}
			}
			r.stale[port] = struct{}{}
		}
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
		_ = exec.Command("ipset", "destroy", f.setName).Run()
		_ = exec.Command("ipset", "destroy", f.legacySetName).Run()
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
