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
	bypassTableName = "TPROXY_BYPASS"
	// bypassTableName6 holds the bypassed IPv6 networks.
	bypassTableName6 = "TPROXY_BYPASS6"
	// anchorName and anchorName6 hold the rules of the IPv4 and of the IPv6 traffic.
	anchorName  = "tproxy"
	anchorName6 = "tproxy6"
	// inboundAnchorName and inboundAnchorName6 hold the rule that keeps track of the UDP flows other machines open, they are hooked in before every other filter rule.
	inboundAnchorName  = "tproxy-inbound"
	inboundAnchorName6 = "tproxy6-inbound"
	pfConfPath         = "/etc/pf.conf"
	loopbackDev        = "lo0"
	localHost          = "127.0.0.1"
	localHost6         = "::1"

	// flowSources are the addresses the UDP flows seem to come from, a redirected datagram reaches the relay from one of them. They are on the loopback network, what the relay answers stays on lo0 where pf translates it back, and no interface has one of them: the network and broadcast addresses of 127.0.0.0/8 and 127.0.0.1 itself are left out.
	flowSources = "127.64.0.0/10"
)

// Redirector drives pfctl(8).
//
// pf can only translate traffic that comes in on an interface, so outgoing traffic is first sent to the loopback interface with route-to and is then redirected to the proxy by a rdr rule on lo0.
//
// All rules live in anchors of their own, a pair for each family, the main ruleset only gets the hooks of them so the rules the system installed at startup keep working.
//
// The rules redirect what leaves through the interface of the default route of the family. The machine may move to another one while they are loaded, from Wi-Fi to Ethernet or to a VPN: the routes of the machine are watched, and the rules are loaded again for the interface of the default route once it is another one.
type Redirector struct {
	mut         sync.Mutex
	bypassCidrs []string
	bypassPorts []int
	// eni is the interface the rules are loaded for.
	eni   string
	token string
	// f is the family whose traffic is redirected.
	f *family
	// hooked is set while the main ruleset holds the hooks for this Redirector, see hooks.
	hooked bool
	// ports are the ports of the last Redirect, the rules are loaded again with them for another interface.
	ports spec.Ports
	// stopWatch ends the watch of the routes, it is nil while no rule is loaded.
	stopWatch func()
}

// hooks counts the Redirectors that rely on the hooks of the main ruleset. The hooks are those of both families, the Redirector of one family loads them, and they are only taken away again, by restoring the configuration of the system, once no Redirector relies on them: reloading the main ruleset would take the rules of the anchors that are hooked with it.
var hooks struct {
	sync.Mutex
	count int
}

// New returns the redirector of the traffic of a family, it needs pfctl and a default route.
func New(family spec.Family, bypassRoutes []string, bypassPorts []int) (*Redirector, error) {
	if _, err := exec.LookPath("pfctl"); err != nil {
		return nil, fmt.Errorf("pfctl is required: %w", err)
	}
	f := ipv4
	if family == spec.IPv6 {
		f = ipv6Family
	}
	eni, err := defaultInterface(f)
	if err != nil {
		return nil, err
	}
	return &Redirector{bypassCidrs: bypassRoutes, bypassPorts: bypassPorts, eni: eni, f: f}, nil
}

// Redirect loads the rules that send the traffic of the machine to the proxy.
func (pf *Redirector) Redirect(ports spec.Ports) error {
	pf.mut.Lock()
	defer pf.mut.Unlock()

	if err := pf.hook(); err != nil {
		return err
	}
	if err := pf.load(ports); err != nil {
		return err
	}
	if pf.token == "" {
		token, err := enablePacketFilter()
		if err != nil {
			return err
		}
		pf.token = token
	}
	pf.ports = ports
	if pf.stopWatch == nil {
		// Without the watch the rules stay with the interface they were loaded for, they work until the machine moves to another one.
		if stop, err := watchRoutes(pf.followRoute); err == nil {
			pf.stopWatch = stop
		}
	}
	return nil
}

// load loads the anchors of the family with the rules that redirect to ports what leaves through pf.eni. The caller holds the lock of pf.
func (pf *Redirector) load(ports spec.Ports) error {
	if err := pfctl(pf.anchorRuleset(ports), "-a", pf.f.anchor, "-f", "-"); err != nil {
		return fmt.Errorf("failed to load the %q anchor: %w", pf.f.anchor, err)
	}
	if err := pfctl(pf.inboundRuleset(ports), "-a", pf.f.inboundAnchor, "-f", "-"); err != nil {
		return fmt.Errorf("failed to load the %q anchor: %w", pf.f.inboundAnchor, err)
	}
	return nil
}

// followRoute loads the rules again when the default route of the family left the interface they were loaded for. A machine without a default route for now keeps them as they are, the next one may well be on the same interface.
func (pf *Redirector) followRoute() {
	eni, err := defaultInterface(pf.f)
	if err != nil {
		return
	}
	pf.mut.Lock()
	defer pf.mut.Unlock()
	if pf.stopWatch == nil || eni == pf.eni {
		return
	}
	loaded := pf.eni
	pf.eni = eni
	// A ruleset that pfctl refused leaves the anchor as it was, the next change of the routes tries again.
	if err := pf.load(pf.ports); err != nil {
		pf.eni = loaded
	}
}

// hook loads the main ruleset with the hooks of the anchors, unless another Redirector did. The caller holds the lock of pf.
func (pf *Redirector) hook() error {
	if pf.hooked {
		return nil
	}
	hooks.Lock()
	defer hooks.Unlock()
	if hooks.count == 0 {
		mainRuleset, err := mainRuleset()
		if err != nil {
			return err
		}
		if err := pfctl(mainRuleset, "-f", "-"); err != nil {
			return fmt.Errorf("failed to load the main ruleset: %w", err)
		}
	}
	hooks.count++
	pf.hooked = true
	return nil
}

// unhook restores the configuration of the system, which drops the hooks of the anchors, unless another Redirector relies on them. A Redirector that never hooked them cleans up after an earlier run, it always restores the configuration. The caller holds the lock of pf.
func (pf *Redirector) unhook() error {
	hooks.Lock()
	defer hooks.Unlock()
	if pf.hooked {
		hooks.count--
		pf.hooked = false
		if hooks.count > 0 {
			return nil
		}
	}
	if _, err := os.Stat(pfConfPath); err == nil {
		if err := pfctl("", "-f", pfConfPath); err != nil {
			return fmt.Errorf("failed to restore %s: %w", pfConfPath, err)
		}
	}
	return nil
}

// Close removes the rules of the family and gives the reference on pf back.
func (pf *Redirector) Close() error {
	pf.mut.Lock()
	defer pf.mut.Unlock()

	if pf.stopWatch != nil {
		pf.stopWatch()
		pf.stopWatch = nil
	}
	var errs []error
	for _, anchor := range []string{pf.f.anchor, pf.f.inboundAnchor} {
		if err := pfctl("", "-a", anchor, "-F", "all"); err != nil {
			errs = append(errs, err)
		}
	}
	if err := pf.unhook(); err != nil {
		errs = append(errs, err)
	}
	if pf.token != "" {
		if err := pfctl("", "-X", pf.token); err != nil {
			errs = append(errs, err)
		}
		pf.token = ""
	}
	return errors.Join(errs...)
}
