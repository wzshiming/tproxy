package pf

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

const (
	bypassTableName = "BYPASS_SNET"
	anchorName      = "tproxy"
	// inboundAnchorName holds the rule that keeps track of the UDP flows
	// other machines open, it is hooked in before every other filter rule.
	inboundAnchorName = "tproxy-inbound"
	pfConfPath        = "/etc/pf.conf"
	loopbackDev       = "lo0"
	localHost         = "127.0.0.1"

	// flowSources are the addresses the UDP flows seem to come from, a
	// redirected datagram reaches the relay from one of them. They are on the
	// loopback network, what the relay answers stays on lo0 where pf
	// translates it back, and no interface has one of them: the network and
	// broadcast addresses of 127.0.0.0/8 and 127.0.0.1 itself are left out.
	flowSources = "127.64.0.0/10"
)

// Redirector drives pfctl(8).
//
// pf can only translate traffic that comes in on an interface, so outgoing
// traffic is first sent to the loopback interface with route-to and is then
// redirected to the proxy by a rdr rule on lo0.
//
// All rules live in their own anchors, the main ruleset only gets the hooks of
// them so the rules the system installed at startup keep working.
type Redirector struct {
	mut         sync.Mutex
	bypassCidrs []string
	bypassPorts []int
	eni         string
	token       string
}

// New returns the redirector, it needs pfctl and a default route.
func New(bypassRoutes []string, bypassPorts []int) (*Redirector, error) {
	if _, err := exec.LookPath("pfctl"); err != nil {
		return nil, fmt.Errorf("pfctl is required: %w", err)
	}
	eni, err := findActiveInterface()
	if err != nil {
		return nil, err
	}
	return &Redirector{bypassCidrs: bypassRoutes, bypassPorts: bypassPorts, eni: eni}, nil
}

// Redirect loads the rules that send the traffic of the machine to the proxy.
func (pf *Redirector) Redirect(ports spec.Ports) error {
	pf.mut.Lock()
	defer pf.mut.Unlock()

	mainRuleset, err := mainRuleset()
	if err != nil {
		return err
	}
	if err := pfctl(mainRuleset, "-f", "-"); err != nil {
		return fmt.Errorf("failed to load the main ruleset: %w", err)
	}
	if err := pfctl(pf.anchorRuleset(ports), "-a", anchorName, "-f", "-"); err != nil {
		return fmt.Errorf("failed to load the %q anchor: %w", anchorName, err)
	}
	if err := pfctl(pf.inboundRuleset(ports), "-a", inboundAnchorName, "-f", "-"); err != nil {
		return fmt.Errorf("failed to load the %q anchor: %w", inboundAnchorName, err)
	}
	if pf.token == "" {
		token, err := enablePacketFilter()
		if err != nil {
			return err
		}
		pf.token = token
	}
	return nil
}

// Close removes the rules and gives the reference on pf back.
func (pf *Redirector) Close() error {
	pf.mut.Lock()
	defer pf.mut.Unlock()

	var errs []error
	for _, anchor := range []string{anchorName, inboundAnchorName} {
		if err := pfctl("", "-a", anchor, "-F", "all"); err != nil {
			errs = append(errs, err)
		}
	}
	if _, err := os.Stat(pfConfPath); err == nil {
		// Restoring the shipped configuration also drops the anchor hooks.
		if err := pfctl("", "-f", pfConfPath); err != nil {
			errs = append(errs, fmt.Errorf("failed to restore %s: %w", pfConfPath, err))
		}
	}
	if pf.token != "" {
		if err := pfctl("", "-X", pf.token); err != nil {
			errs = append(errs, err)
		}
		pf.token = ""
	}
	return errors.Join(errs...)
}
