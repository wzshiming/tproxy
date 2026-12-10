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

	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// Ports are the local ports the traffic of the machine is redirected to.
type Ports = spec.Ports

// Family is the address family a Redirector redirects.
type Family = spec.Family

// The address families.
const (
	IPv4 = spec.IPv4
	IPv6 = spec.IPv6
)

// Redirector manages the platform specific rules that redirect the traffic of one address family of the machine to a local transparent proxy, the traffic of the other family is left alone by it.
type Redirector interface {
	// Redirect starts redirecting all outgoing traffic of the family to the local ports of ports. Redirect may be called again, previously installed rules are replaced, and the flows that were redirected to a port that stays keep going.
	Redirect(ports Ports) error

	// OriginalDestination returns the address the client wanted to reach before the connection was redirected to the proxy.
	OriginalDestination(conn *net.TCPConn) (net.Addr, error)

	// PacketFlow returns the flow of a datagram that was redirected to the relay listening on local, remote is the address the datagram was received from: dst is the address the client wanted to reach, and client names the socket the datagram was sent from. A socket has the same name in every flow it opens, whatever address the relay receives the flow from, and no other socket has it. Its address is not set where only the port of the socket is known.
	PacketFlow(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error)

	// Close removes every rule installed by Redirect and restores the state the system was in before. It is idempotent.
	Close() error
}

// Backend opens the Redirector of one mechanism for the traffic of family. bypassRoutes are the networks that must never be redirected, of both families, and bypassPorts the UDP ports, both already validated. A backend that cannot redirect the family fails with an error that wraps errors.ErrUnsupported.
type Backend func(family Family, bypassRoutes []string, bypassPorts []int) (Redirector, error)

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

// lookup returns the backend registered under name, DefaultBackend when name is empty.
func lookup(name string) (Backend, string, error) {
	if name == "" {
		name = DefaultBackend
	}
	backendsMut.RLock()
	backend, ok := backends[name]
	backendsMut.RUnlock()
	if !ok {
		if name == "" {
			return nil, "", errors.New("the platform is not supported yet")
		}
		return nil, "", fmt.Errorf("unknown redirect backend %q, want one of %q", name, Backends())
	}
	return backend, name, nil
}

// New returns the Redirector of the traffic of family of the backend registered under name, the one of the platform when name is empty. bypassRoutes are the IP addresses or CIDRs that must never be redirected, nothing else is bypassed, the routes of the other family are left out. bypassPorts are the UDP ports that must never be redirected. It fails with an error that wraps errors.ErrUnsupported when the backend cannot redirect the family.
func New(name string, family Family, bypassRoutes []string, bypassPorts []int) (Redirector, error) {
	backend, _, err := lookup(name)
	if err != nil {
		return nil, err
	}
	routes, err := normalizeRoutes(bypassRoutes)
	if err != nil {
		return nil, err
	}
	ports, err := normalizePorts(bypassPorts)
	if err != nil {
		return nil, err
	}
	r, err := backend(family, routes, ports)
	if err != nil {
		return nil, err
	}
	return checked{r}, nil
}

// Name returns the name of the backend New opens for name.
func Name(name string) string {
	if name == "" {
		return DefaultBackend
	}
	return name
}

// Clean removes the rules left over by an earlier run of the backend that did not shut down cleanly, those of both families, a family the backend cannot redirect has none. It is idempotent.
func Clean(name string, bypassRoutes []string) error {
	var errs []error
	for _, family := range []Family{IPv4, IPv6} {
		r, err := New(name, family, bypassRoutes, nil)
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

// normalizeRoutes validates the routes of the user.
func normalizeRoutes(bypassRoutes []string) ([]string, error) {
	routes := make([]string, 0, len(bypassRoutes))
	for _, route := range bypassRoutes {
		route, err := cidr.Normalize(route)
		if err != nil {
			return nil, err
		}
		routes = append(routes, route)
	}
	return routes, nil
}

// checked validates the arguments before they reach the platform, they end up in firewall rules so they are never taken on trust.
type checked struct {
	Redirector
}

func (c checked) Redirect(ports Ports) error {
	if err := checkRedirect(ports); err != nil {
		return err
	}
	return c.Redirector.Redirect(ports)
}
