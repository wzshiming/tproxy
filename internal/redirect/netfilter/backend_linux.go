package netfilter

import (
	"net"
	"net/netip"
	"sync"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// Backend is what the backends of netfilter share, whichever command installs their rules: the order of the changes of the rules, the flows of the datagrams they redirect, and the original destination of what they redirect. A backend embeds it and implements Redirect and Close with Replace and Remove.
type Backend struct {
	// mut orders the changes of the rules.
	mut sync.Mutex
	// Flows tells where the datagrams that were redirected to the UDP relay were meant to go.
	Flows *Flows
}

// NewBackend returns the Backend of the rules that redirect the traffic of the family of relayHost, its loopback address, see NewFlows.
func NewBackend(relayHost netip.Addr, open func() (Kernel, error)) *Backend {
	return &Backend{Flows: NewFlows(relayHost, open)}
}

// Replace installs rules with install, which replaces the rules that are there and tells Flows the ports they redirected datagrams to as stale. The connection tracking is opened for the UDP relay first: nothing is changed when the datagrams could not be forwarded. A relay of the datagrams of a rule of a single port knows where they were sent but for the address: it reads the address from the connection tracking where it can, and answers on its own where it cannot.
func (b *Backend) Replace(rules spec.Rules, install func() error) error {
	b.mut.Lock()
	defer b.mut.Unlock()

	if udp := rules.Ports(spec.UDP); len(udp) != 0 {
		if err := b.Flows.Track(udp[0]); err != nil && !singlePorts(rules.Of(spec.UDP)) {
			return err
		}
	}
	if err := install(); err != nil {
		return err
	}
	// A flow that was redirected to a relay that is gone goes by the new rules from its next datagram on, the flows of a relay that stays go on.
	b.Flows.Forget(rules.Ports(spec.UDP)...)
	return nil
}

// Remove removes the rules with remove, which tells Flows the ports they redirected datagrams to as stale, and stops answering PacketFlow.
func (b *Backend) Remove(remove func() error) error {
	b.mut.Lock()
	defer b.mut.Unlock()

	err := remove()
	if err == nil {
		// Nothing listens where the kernel still sends the flows that were redirected, they leave directly from their next datagram on.
		b.Flows.Forget()
	}
	b.Flows.Close()
	return err
}

// OriginalDestination implements the backend interface of the redirect package, see OriginalDestination.
func (b *Backend) OriginalDestination(conn *net.TCPConn) (net.Addr, error) {
	return OriginalDestination(conn)
}

// PacketFlow implements the backend interface of the redirect package, see Flows.PacketFlow.
func (b *Backend) PacketFlow(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
	return b.Flows.PacketFlow(local, remote)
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
