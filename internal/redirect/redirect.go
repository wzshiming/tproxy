// Package redirect installs the system level rules that transparently send the traffic of the whole machine to a local proxy, and removes them again when it is closed. It also reports the address a redirected connection was meant to reach, which is the other half of the same platform mechanism.
package redirect

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sync"

	"net/netip"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// Rule decides what becomes of the outgoing traffic it matches, see spec.Rule.
type Rule = spec.Rule

// Rules are the rules of a redirection, in order, see spec.Rules.
type Rules = spec.Rules

// PortRange is a range of ports, see spec.PortRange.
type PortRange = spec.PortRange

// The networks a Rule may match.
const (
	TCP = spec.TCP
	UDP = spec.UDP
)

// Networks are the networks a Rule may match, in the order the backends handle them, see spec.Networks.
var Networks = spec.Networks

// Family is the address family a Redirector redirects.
type Family = spec.Family

// The address families.
const (
	IPv4 = spec.IPv4
	IPv6 = spec.IPv6
)

// Redirector manages the platform specific rules that redirect the traffic of one address family of the machine to a local transparent proxy, the traffic of the other family is left alone by it.
// New returns one: the Mechanism of a backend, checked, which tells the source of every flow.
type Redirector interface {
	Mechanism

	// FlowSource tells the source of a redirected flow, the address and the port its client sends from, by the client and the target of the flow as the capture hands them out: the address a connection is accepted from and the original destination, or the client and the destination PacketFlow returns. It reports false when the source is not known.
	// The client of a flow is its source where the backend keeps the source of what it redirects; the reflection of the windivert backend keeps neither the address of the client nor, always, its port, and tells the source itself, see flowSourcer.
	FlowSource(network string, client, target netip.AddrPort) (netip.AddrPort, bool)
}

// Mechanism is what a Backend opens: the rules of one address family of the machine, without the checks New adds to make it a Redirector.
type Mechanism interface {
	// Redirect starts redirecting the outgoing traffic of the family the rules redirect to the local ports they name, see Rules for the order they are evaluated in. Redirect may be called again, previously installed rules are replaced, and the flows that were redirected to a port that stays keep going.
	Redirect(rules Rules) error

	// OriginalDestination returns the address the client wanted to reach before the connection was redirected to the proxy.
	OriginalDestination(conn *net.TCPConn) (net.Addr, error)

	// PacketFlow returns the flow of a datagram that was redirected to the relay listening on local, remote is the address the datagram was received from: dst is the address the client wanted to reach, and client names the socket the datagram was sent from. A socket has the same name in every flow it opens, whatever address the relay receives the flow from, and no other socket has it. Its address is not set where only the port of the socket is known.
	PacketFlow(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error)

	// Close removes every rule installed by Redirect and restores the state the system was in before. It is idempotent.
	Close() error
}

// flowSourcer is the Mechanism of a backend whose flows do not come from their source, see Redirector.FlowSource: that of windivert.
type flowSourcer interface {
	FlowSource(network string, client, target netip.AddrPort) (netip.AddrPort, bool)
}

// Backend opens the Mechanism of one backend for the traffic of family, the traffic of the proxy is told apart by m; with gateway it redirects the traffic the machine routes for other machines as well, see CheckGateway. A backend that cannot redirect the family, or that cannot be a gateway, fails with an error that wraps errors.ErrUnsupported.
type Backend func(family Family, m mark.Mark, gateway bool) (Mechanism, error)

var (
	backendsMut sync.RWMutex
	backends    = map[string]Backend{}
)

// Register makes a backend available under name, the platform registers DefaultBackend. It panics on an empty name, a nil backend or a name that is registered already.
func Register(name string, backend Backend) {
	if name == "" || backend == nil {
		panic("redirect: Register of an empty name or a nil backend")
	}
	backendsMut.Lock()
	defer backendsMut.Unlock()
	if _, ok := backends[name]; ok {
		panic(fmt.Sprintf("redirect: backend %q registered twice", name))
	}
	backends[name] = backend
}

// Backends returns the names of the registered backends, sorted.
func Backends() []string {
	backendsMut.RLock()
	defer backendsMut.RUnlock()
	return slices.Sorted(maps.Keys(backends))
}

// lookup returns the backend registered under name, see Name.
func lookup(name string) (Backend, error) {
	name = Name(name)
	backendsMut.RLock()
	backend, ok := backends[name]
	backendsMut.RUnlock()
	if !ok {
		if name == "" {
			return nil, errors.New("the platform is not supported yet")
		}
		return nil, fmt.Errorf("unknown redirect backend %q, want one of %q", name, Backends())
	}
	return backend, nil
}

// New returns the Redirector of the traffic of family of the backend registered under name, which lets the traffic marked with m out, the one of the platform when name is empty; with gateway it redirects the traffic the machine routes for other machines as well. It fails with an error that wraps errors.ErrUnsupported when the backend cannot redirect the family.
func New(name string, family Family, m mark.Mark, gateway bool) (Redirector, error) {
	backend, err := lookup(name)
	if err != nil {
		return nil, err
	}
	r, err := backend(family, m, gateway)
	if err != nil {
		return nil, err
	}
	return checked{r, family}, nil
}

// Name returns the name of the backend New opens for name, DefaultBackend when name is empty.
func Name(name string) string {
	if name == "" {
		return DefaultBackend
	}
	return name
}

// Clean removes the rules left over by an earlier run of the backend that did not shut down cleanly, those of both families, a family the backend cannot redirect has none, and those of a gateway as well. It is idempotent.
func Clean(name string) error {
	var errs []error
	for _, family := range []Family{IPv4, IPv6} {
		r, err := New(name, family, mark.Mark{}, false)
		if family == IPv6 && errors.Is(err, errors.ErrUnsupported) {
			continue
		}
		if err != nil {
			return err
		}
		errs = append(errs, r.Close())
	}
	return errors.Join(errs...)
}

// gatewayBackends are the backends that can be a gateway, see CheckGateway.
var gatewayBackends = []string{"iptables", "nftables"}

// CheckGateway reports whether the backend name, of any platform, DefaultBackend when it is empty, can be a gateway: redirect the traffic the machine routes for other machines as well as its own. The error wraps errors.ErrUnsupported when it cannot.
func CheckGateway(name string) error {
	if name = Name(name); !slices.Contains(gatewayBackends, name) {
		return errNoGateway(name)
	}
	return nil
}

// errNoGateway is why the backend name cannot be a gateway.
func errNoGateway(name string) error {
	return fmt.Errorf("the %s redirect backend cannot capture the traffic of a gateway, only %q can: %w", name, gatewayBackends, errors.ErrUnsupported)
}

// checked validates the arguments before they reach the platform, they end up in firewall rules so they are never taken on trust.
type checked struct {
	Mechanism
	family Family
}

// FlowSource tells the source of a flow, see Redirector: the backend tells it, if it can, and the client is the source otherwise.
func (c checked) FlowSource(network string, client, target netip.AddrPort) (netip.AddrPort, bool) {
	if s, ok := c.Mechanism.(flowSourcer); ok {
		return s.FlowSource(network, client, target)
	}
	return client, true
}

// Redirect hands the backend the rules that decide anything, see Rules.Trim.
func (c checked) Redirect(rules Rules) error {
	if err := checkRedirect(c.family, rules); err != nil {
		return err
	}
	return c.Mechanism.Redirect(rules.Trim())
}
