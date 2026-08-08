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

// Redirect installs the rules that send the traffic of the machine to the proxy.
func (r *Redirector) Redirect(ports spec.Ports) error {
	if ports.UDP != 0 {
		// A REDIRECT rule can send the datagrams to the relay, but the address
		// they were meant to reach cannot be read back from an unconnected UDP
		// socket, that needs the mangle table and TPROXY.
		return errors.New("the iptables backend does not redirect UDP yet, it needs TPROXY")
	}

	r.mut.Lock()
	defer r.mut.Unlock()

	r.cleanup()

	if r.ipset {
		if err := r.restoreIPSet(); err != nil {
			return err
		}
	}

	if err := iptables("-t", "nat", "-N", chainName); err != nil {
		return err
	}

	rules := [][]string{}
	// Traffic that must reach its destination untouched, the rules are
	// evaluated in order so they all come before the redirections below.
	if r.ipset {
		rules = append(rules, []string{"-m", "set", "--match-set", bypassSetName, "dst", "-j", "RETURN"})
	} else {
		for _, network := range cidr.IPv4Only(r.bypassCidrs) {
			rules = append(rules, []string{"-d", network, "-j", "RETURN"})
		}
	}
	// The proxy marks its own traffic, without this rule its upstream
	// connections would be redirected to the proxy again.
	rules = append(rules, []string{"-m", "mark", "--mark", fmt.Sprintf("0x%x", mark.SocketMark), "-j", "RETURN"})
	if ports.DNSHost != "" {
		rules = append(rules, []string{"-d", ports.DNSHost, "-j", "RETURN"})
	}
	if ports.DNS != 0 {
		rules = append(rules, []string{"-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", strconv.Itoa(ports.DNS)})
	}
	rules = append(rules, []string{"-p", "tcp", "-j", "REDIRECT", "--to-ports", strconv.Itoa(ports.TCP)})

	for _, args := range rules {
		if err := iptables(rule([]string{"-t", "nat", "-A", chainName}, args)...); err != nil {
			return err
		}
	}

	for _, args := range jumpRules(ports.DNS != 0) {
		if err := iptables(rule([]string{"-t", "nat", "-A", "OUTPUT"}, args)...); err != nil {
			return err
		}
	}
	return nil
}

// Close removes the rules on a best effort basis, whatever is left over from
// an earlier run is removed as well.
func (r *Redirector) Close() error {
	r.mut.Lock()
	defer r.mut.Unlock()

	r.cleanup()
	return nil
}

func (r *Redirector) cleanup() {
	for _, jump := range jumpRules(true) {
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
}
