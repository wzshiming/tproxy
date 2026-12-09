package iptables

import (
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"sync"

	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// Redirector drives iptables(8).
//
// All the work happens in a chain of its own that is hooked into the nat
// OUTPUT chain, and every rule carries a comment so the rules of this package
// can be told apart from the rules of the system.
type Redirector struct {
	mut         sync.Mutex
	bypassCidrs []string
	// ipset keeps the bypassed networks in a single rule, it is optional
	// because the ipset command is not installed everywhere.
	ipset bool
}

// New returns the redirector, it needs iptables and uses ipset when installed.
// bypassPorts is accepted for the other backends, this one never redirects the
// UDP traffic those ports carry.
func New(bypassRoutes []string, bypassPorts []int) (*Redirector, error) {
	if _, err := exec.LookPath("iptables"); err != nil {
		return nil, fmt.Errorf("iptables is required: %w", err)
	}
	_, err := exec.LookPath("ipset")
	return &Redirector{bypassCidrs: bypassRoutes, ipset: err == nil}, nil
}

// ErrPacket is why the backend does not redirect the UDP traffic. A REDIRECT
// rule can send the datagrams to the relay, but the address they were meant to
// reach cannot be read back from an unconnected UDP socket, that needs the
// mangle table and TPROXY.
var ErrPacket = fmt.Errorf("the iptables backend does not redirect UDP yet, it needs TPROXY: %w", errors.ErrUnsupported)

// Redirect installs the rules that send the traffic of the machine to the proxy.
func (r *Redirector) Redirect(ports spec.Ports) error {
	if ports.UDP != 0 {
		return ErrPacket
	}

	r.mut.Lock()
	defer r.mut.Unlock()

	if err := r.cleanup(); err != nil {
		return err
	}

	if err := iptables("-t", "nat", "-N", chainName); err != nil {
		return err
	}

	// Traffic that must reach its destination untouched, the rules are
	// evaluated in order so they all come before the redirections below.
	//
	// The addresses of the machine itself come first, a public address of its
	// own is in none of the bypassed networks and what the machine says to
	// itself has no business on the other side of a proxy. The match is not
	// built into every kernel, the rule is left out when it is refused.
	_ = iptables(rule([]string{"-t", "nat", "-A", chainName}, []string{"-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN"})...)

	rules := r.bypassRules()
	// The proxy marks its own traffic, without this rule its outgoing
	// connections would be redirected to the proxy again.
	rules = append(rules, []string{"-m", "mark", "--mark", fmt.Sprintf("0x%x", mark.SocketMark), "-j", "RETURN"})
	if ports.DNS != 0 {
		rules = append(rules, []string{"-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", strconv.Itoa(ports.DNS)})
	}
	if ports.TCP != 0 {
		rules = append(rules, []string{"-p", "tcp", "-j", "REDIRECT", "--to-ports", strconv.Itoa(ports.TCP)})
	}

	for _, args := range rules {
		if err := iptables(rule([]string{"-t", "nat", "-A", chainName}, args)...); err != nil {
			return err
		}
	}

	for _, args := range jumpRules(ports.TCP != 0, ports.DNS != 0) {
		if err := iptables(rule([]string{"-t", "nat", "-A", "OUTPUT"}, args)...); err != nil {
			return err
		}
	}
	return nil
}

// bypassRules returns the rules that let the bypassed networks through. They
// are a single rule when the networks fit into an ipset, the first of them is
// already installed then, and a rule for every network otherwise.
func (r *Redirector) bypassRules() [][]string {
	if r.ipset {
		// The command being installed does not mean the kernel has the set
		// module, or the match that goes with it, a container often has
		// neither. Plain rules do the same work, only slower.
		err := r.restoreIPSet()
		if err == nil {
			err = iptables(rule([]string{"-t", "nat", "-A", chainName}, []string{"-m", "set", "--match-set", bypassSetName, "dst", "-j", "RETURN"})...)
		}
		if err == nil {
			return nil
		}
		_ = exec.Command("ipset", "destroy", bypassSetName).Run()
	}

	rules := [][]string{}
	for _, network := range cidr.IPv4Only(r.bypassCidrs) {
		rules = append(rules, []string{"-d", network, "-j", "RETURN"})
	}
	return rules
}

// Close removes the rules, whatever is left over from an earlier run is removed
// as well.
func (r *Redirector) Close() error {
	r.mut.Lock()
	defer r.mut.Unlock()

	return r.cleanup()
}

// cleanup removes the rules on a best effort basis, most of them are not there
// when nothing was installed, and then checks that none of them is left.
func (r *Redirector) cleanup() error {
	for _, jump := range jumpRules(true, true) {
		args := rule([]string{"-t", "nat", "-D", "OUTPUT"}, jump)
		// The same rule may have been installed more than once by an earlier
		// run that did not shut down cleanly.
		for range 16 {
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

	// A rule that could not be removed keeps sending the traffic of the
	// machine to a proxy that is gone, the caller has to know.
	for _, jump := range jumpRules(true, true) {
		if iptables(rule([]string{"-t", "nat", "-C", "OUTPUT"}, jump)...) == nil {
			return fmt.Errorf("failed to remove the jump to the %s chain from the nat OUTPUT chain", chainName)
		}
	}
	if iptables("-t", "nat", "-S", chainName) == nil {
		return fmt.Errorf("failed to remove the %s chain of the nat table", chainName)
	}
	return nil
}
