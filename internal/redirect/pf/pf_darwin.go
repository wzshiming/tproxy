package pf

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

const (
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
// The rules match the addresses of the machine with self, which pf turns into the addresses the interfaces have when the rules are loaded. The machine may get others while they are loaded, when it moves from Wi-Fi to Ethernet or to a VPN: the routes and the addresses of the machine are watched, and the rules are loaded again once the addresses are other ones.
type Redirector struct {
	mut sync.Mutex
	// addrs are the addresses of the interfaces the rules are loaded with, see interfaceAddrs.
	addrs string
	token string
	// f is the family whose traffic is redirected.
	f *family
	// mark is the mark of the traffic of the proxy, which the rules let out.
	mark mark.Mark
	// hooked is set while the main ruleset holds the hooks for this Redirector, see hooks.
	hooked bool
	// rules are the rules of the last Redirect, they are loaded again for other addresses.
	rules spec.Rules
	// stopWatch ends the watch of the routes, it is nil while no rule is loaded.
	stopWatch func()
}

// hooks counts the Redirectors that rely on the hooks of the main ruleset. The hooks are those of both families, the Redirector of one family loads them, and they are only taken away again, by restoring the configuration of the system, once no Redirector relies on them: reloading the main ruleset would take the rules of the anchors that are hooked with it.
var hooks struct {
	sync.Mutex
	count int
}

// New returns the redirector of the traffic of a family, it needs pfctl.
func New(family spec.Family, m mark.Mark) (*Redirector, error) {
	if _, err := exec.LookPath("pfctl"); err != nil {
		return nil, fmt.Errorf("pfctl is required: %w", err)
	}
	f := ipv4
	if family == spec.IPv6 {
		f = ipv6Family
	}
	return &Redirector{f: f, mark: m}, nil
}

// Redirect loads the rules that send the traffic of the machine to the proxy.
func (pf *Redirector) Redirect(rules spec.Rules) error {
	pf.mut.Lock()
	defer pf.mut.Unlock()

	if err := pf.hook(); err != nil {
		return err
	}
	if err := pf.load(rules); err != nil {
		return err
	}
	if pf.token == "" {
		token, err := enablePacketFilter()
		if err != nil {
			return err
		}
		pf.token = token
	}
	pf.rules = rules
	if pf.stopWatch == nil {
		// Without the watch the rules stay with the addresses they were loaded with, they work until the machine gets others.
		if stop, err := watchRoutes(pf.followAddresses); err == nil {
			pf.stopWatch = stop
		}
	}
	return nil
}

// load loads the anchors of the family with rules. The caller holds the lock of pf.
func (pf *Redirector) load(rules spec.Rules) error {
	pf.addrs = interfaceAddrs()
	if err := pfctl(pf.anchorRuleset(rules), "-a", pf.f.anchor, "-f", "-"); err != nil {
		return fmt.Errorf("failed to load the %q anchor: %w", pf.f.anchor, err)
	}
	if err := pfctl(pf.inboundRuleset(rules), "-a", pf.f.inboundAnchor, "-f", "-"); err != nil {
		return fmt.Errorf("failed to load the %q anchor: %w", pf.f.inboundAnchor, err)
	}
	return nil
}

// followAddresses loads the rules again when the addresses of the interfaces are not those they were loaded with. A change of the routes alone, such as the address of a neighbor the machine learns, leaves them as they are.
func (pf *Redirector) followAddresses() {
	pf.mut.Lock()
	defer pf.mut.Unlock()
	if pf.stopWatch == nil || interfaceAddrs() == pf.addrs {
		return
	}
	loaded := pf.addrs
	// A ruleset that pfctl refused leaves the anchor as it was, the next change tries again.
	if err := pf.load(pf.rules); err != nil {
		pf.addrs = loaded
	}
}

// interfaceAddrs returns the addresses of the interfaces of the machine, in an order of their own, nothing when they cannot be told. A test puts a fake in its place.
var interfaceAddrs = func() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	list := make([]string, len(addrs))
	for i, a := range addrs {
		list[i] = a.String()
	}
	slices.Sort(list)
	return strings.Join(list, " ")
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
