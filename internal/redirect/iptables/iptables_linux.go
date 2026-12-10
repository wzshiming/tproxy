package iptables

import (
	"errors"
	"fmt"
	"os/exec"
	"strconv"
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

// install installs the rules, the REDIRECT target sends the traffic to the loopback address of the family.
func (r *Redirector) install(ports spec.Ports) error {
	f := r.f
	if err := f.run("-t", "nat", "-N", chainName); err != nil {
		return err
	}

	// Traffic that must reach its destination untouched, the rules are evaluated in order so they all come before the redirections below.
	//
	// The addresses of the machine itself come first, a public address of its own is in none of the bypassed networks and what the machine says to itself has no business on the other side of a proxy. The match is not built into every kernel, the rule is left out when it is refused.
	_ = f.run(rule([]string{"-t", "nat", "-A", chainName}, []string{"-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN"})...)

	rules := r.bypassRules()
	// The proxy marks its own traffic, without this rule its outgoing connections would be redirected to the proxy again.
	rules = append(rules, []string{"-m", "mark", "--mark", fmt.Sprintf("0x%x", mark.SocketMark), "-j", "RETURN"})
	if ports.UDP != 0 {
		// The bypassed ports carry the traffic the machine needs to find its way around the local network, it has to leave directly.
		for _, port := range r.bypassPorts {
			rules = append(rules, []string{"-p", "udp", "--dport", strconv.Itoa(port), "-j", "RETURN"})
		}
	}
	if ports.DNS != 0 {
		rules = append(rules, []string{"-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", strconv.Itoa(ports.DNS)})
	}
	if ports.TCP != 0 {
		// Only the packet that opens a connection starts a redirection. The kernel keeps track of the connections for as long as a rule asks for it, on a machine without a firewall it starts with these rules, and takes the next packet of a connection that was open before for a new flow. Redirecting it would hand the proxy the middle of a connection, which it could only reset.
		rules = append(rules, []string{"-p", "tcp", "--syn", "-j", "REDIRECT", "--to-ports", strconv.Itoa(ports.TCP)})
	}
	if ports.UDP != 0 {
		rules = append(rules, []string{"-p", "udp", "-j", "REDIRECT", "--to-ports", strconv.Itoa(ports.UDP)})
	}

	for _, args := range rules {
		if err := f.run(rule([]string{"-t", "nat", "-A", chainName}, args)...); err != nil {
			return err
		}
	}

	for _, args := range jumpRules(ports) {
		if err := f.run(rule([]string{"-t", "nat", "-A", "OUTPUT"}, args)...); err != nil {
			return err
		}
	}
	return nil
}

// bypassRules returns the rules that let the bypassed networks of the family through. They are a single rule when the networks fit into an ipset, the first of them is already installed then, and a rule for every network otherwise.
func (r *Redirector) bypassRules() [][]string {
	f := r.f
	if r.ipset {
		// The command being installed does not mean the kernel has the set module, or the match that goes with it, a container often has neither. Plain rules do the same work, only slower.
		err := r.restoreIPSet()
		if err == nil {
			err = f.run(rule([]string{"-t", "nat", "-A", chainName}, []string{"-m", "set", "--match-set", f.setName, "dst", "-j", "RETURN"})...)
		}
		if err == nil {
			return nil
		}
		_ = exec.Command("ipset", "destroy", f.setName).Run()
	}

	rules := [][]string{}
	for _, network := range f.networks(r.bypassCidrs) {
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
func (r *Redirector) cleanup() error {
	f := r.f
	// The rules of an earlier run that did not shut down cleanly tell where its flows were sent as well.
	if chain, err := f.output("-t", "nat", "-S", chainName); err == nil {
		for _, port := range packetPorts(chain) {
			if r.stale == nil {
				r.stale = map[int]struct{}{}
			}
			r.stale[port] = struct{}{}
		}
	}

	for _, jump := range allJumpRules {
		args := rule([]string{"-t", "nat", "-D", "OUTPUT"}, jump)
		// The same rule may have been installed more than once by an earlier run that did not shut down cleanly.
		for range 16 {
			if err := f.run(args...); err != nil {
				break
			}
		}
	}
	_ = f.run("-t", "nat", "-F", chainName)
	_ = f.run("-t", "nat", "-X", chainName)
	if r.ipset {
		_ = exec.Command("ipset", "destroy", f.setName).Run()
	}

	// A rule that could not be removed keeps sending the traffic of the machine to a proxy that is gone, the caller has to know.
	for _, jump := range allJumpRules {
		if f.run(rule([]string{"-t", "nat", "-C", "OUTPUT"}, jump)...) == nil {
			return fmt.Errorf("failed to remove the jump to the %s chain from the nat OUTPUT chain of %s", chainName, f.command)
		}
	}
	if f.run("-t", "nat", "-S", chainName) == nil {
		return fmt.Errorf("failed to remove the %s chain of the nat table of %s", chainName, f.command)
	}
	return nil
}
