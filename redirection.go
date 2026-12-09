package tproxy

import (
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/wzshiming/tproxy/internal/redirect"
)

// machine is the redirection of this machine, every call shares it.
var machine = &redirection{newRedirector: redirect.New}

// redirection is the set of rules that redirects the traffic of the machine.
// A machine has only one, so the calls that serve a part of its traffic at the
// same time, a Serve for the connections and a ServePacket for the datagrams,
// share it: each one adds the ports of its relays to the rules and takes them
// out again when it stops, and the last one removes the rules.
type redirection struct {
	// newRedirector is redirect.New, a test puts a fake in its place.
	newRedirector func(bypassRoutes []string, bypassPorts []int) (redirect.Redirector, error)

	mut sync.Mutex
	// rules is nil while nothing is redirected.
	rules redirect.Redirector
	// bypass is what rules was created with, see bypassKey. Every call has to
	// agree on it, the rules cannot leave a network alone for one relay and
	// redirect it for another.
	bypass string
	// ports are the ports the rules redirect to.
	ports redirect.Ports
	// dns is the server the relay behind ports.DNS relays the queries to.
	dns     string
	members map[*member]struct{}
}

// member is one call that takes part in a redirection.
type member struct {
	// ports are the ports the call added to the rules. A port is zero when the
	// call has no relay of the kind, and the port of the DNS relay is zero as
	// well when the queries are answered by the relay of an earlier call.
	ports redirect.Ports

	// lost receives the reason when the rules had to be removed under the
	// call, see abandon. Nothing is redirected to its relays any more then.
	lost chan error
}

// join adds the relays of a call to the rules, the first call installs them.
// ports are the ports of the relays, dns is the server the DNS relay of the
// call relays to when it has one. It returns the rules, the relays read the
// destination of what was redirected to them from there.
func (m *redirection) join(opts Options, ports redirect.Ports, dns string) (redirect.Redirector, *member, error) {
	m.mut.Lock()
	defer m.mut.Unlock()

	bypass := bypassKey(opts)
	first := m.rules == nil
	if first {
		rules, err := m.newRedirector(opts.Bypass, opts.UDPBypassPorts)
		if err != nil {
			return nil, nil, err
		}
		m.rules, m.bypass, m.ports, m.dns = rules, bypass, redirect.Ports{}, ""
		m.members = map[*member]struct{}{}
	} else {
		switch {
		case m.bypass != bypass:
			return nil, nil, errors.New("the traffic of the machine is already redirected with another bypass list, the calls that run at the same time have to be given the same Bypass and UDPBypassPorts")
		case ports.TCP != 0 && m.ports.TCP != 0:
			return nil, nil, errors.New("the TCP traffic of the machine is already redirected to another listener")
		case ports.UDP != 0 && m.ports.UDP != 0:
			return nil, nil, errors.New("the UDP traffic of the machine is already redirected to another socket")
		case ports.DNS != 0 && m.ports.DNS != 0 && m.dns != dns:
			return nil, nil, fmt.Errorf("the DNS queries of the machine are already relayed to %s, they cannot be relayed to %s as well", m.dns, dns)
		}
		if m.ports.DNS != 0 {
			// The relay of the earlier call answers the queries already.
			ports.DNS = 0
		}
	}

	merged := m.ports
	if ports.TCP != 0 {
		merged.TCP = ports.TCP
	}
	if ports.UDP != 0 {
		merged.UDP = ports.UDP
	}
	if ports.DNS != 0 {
		merged.DNS = ports.DNS
	}
	if err := m.rules.Redirect(merged); err != nil {
		if first {
			// Rules may have been installed before the failure.
			_ = m.rules.Close()
			m.rules = nil
			return nil, nil, err
		}
		// The calls that run already get the rules back they had.
		if restoreErr := m.rules.Redirect(m.ports); restoreErr != nil {
			m.abandon(fmt.Errorf("another call failed to add its relays to the rules, and the rules could not be put back: %w", restoreErr))
		}
		return nil, nil, err
	}

	m.ports = merged
	if ports.DNS != 0 {
		m.dns = dns
	}
	joined := &member{ports: ports, lost: make(chan error, 1)}
	m.members[joined] = struct{}{}
	return m.rules, joined, nil
}

// leave takes the relays of a call out of the rules again, before the relays
// stop. The last call removes the rules, removed reports that nothing is
// redirected any more, and err that rules were left behind.
func (m *redirection) leave(left *member) (removed bool, err error) {
	m.mut.Lock()
	defer m.mut.Unlock()

	if _, ok := m.members[left]; !ok {
		// The rules were removed under the call, it was told so.
		return false, nil
	}
	delete(m.members, left)

	if len(m.members) == 0 {
		err := m.rules.Close()
		m.rules = nil
		return true, err
	}

	remaining := m.ports
	if left.ports.TCP != 0 {
		remaining.TCP = 0
	}
	if left.ports.UDP != 0 {
		remaining.UDP = 0
	}
	if left.ports.DNS != 0 {
		remaining.DNS = 0
	}
	if err := m.rules.Redirect(remaining); err != nil {
		// The rules may still send traffic to the relays that stop now.
		return true, m.abandon(fmt.Errorf("another call stopped, and its relays could not be taken out of the rules: %w", err))
	}
	m.ports = remaining
	if left.ports.DNS != 0 {
		m.dns = ""
	}
	return false, nil
}

// abandon removes the rules under the calls that are left, when the rules can
// no longer be made to match the relays that run. Traffic that is redirected
// to a relay that is gone goes nowhere, so nothing is redirected instead. The
// calls are told the reason and stop. It reports the rules it could not remove.
func (m *redirection) abandon(reason error) error {
	err := m.rules.Close()
	if err != nil {
		reason = fmt.Errorf("%w, removing them failed as well: %w", reason, err)
	}
	for left := range m.members {
		left.lost <- reason
	}
	m.rules, m.members = nil, nil
	return err
}

// bypassKey identifies what a call wants to keep out of the redirection, two
// calls with the same key are served by the same rules.
func bypassKey(opts Options) string {
	routes := slices.Clone(opts.Bypass)
	slices.Sort(routes)
	ports := slices.Clone(opts.UDPBypassPorts)
	slices.Sort(ports)
	return fmt.Sprintf("%q %d", slices.Compact(routes), slices.Compact(ports))
}
