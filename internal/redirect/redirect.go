// Package redirect installs the system level rules that transparently send the
// traffic of the whole machine to a local proxy, and removes them again when it
// is closed. It also reports the address a redirected connection was meant to
// reach, which is the other half of the same platform mechanism.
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

// Redirector manages the platform specific rules that redirect the traffic of
// the machine to a local transparent proxy.
type Redirector interface {
	// Redirect starts redirecting all outgoing IPv4 traffic to the local ports
	// of ports, IPv6 traffic keeps its normal path.
	// Redirect may be called again, previously installed rules are replaced,
	// and the flows that were redirected to a port that stays keep going.
	Redirect(ports Ports) error

	// OriginalDestination returns the address the client wanted to reach before
	// the connection was redirected to the proxy.
	OriginalDestination(conn *net.TCPConn) (net.Addr, error)

	// PacketFlow returns the flow of a datagram that was redirected to the
	// relay listening on local, remote is the address the datagram was
	// received from: dst is the address the client wanted to reach, and client
	// names the socket the datagram was sent from. A socket has the same name
	// in every flow it opens, whatever address the relay receives the flow
	// from, and no other socket has it. Its address is not set where only the
	// port of the socket is known.
	PacketFlow(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error)

	// Close removes every rule installed by Redirect and restores the state the
	// system was in before. It is idempotent.
	Close() error
}

// Backend opens the Redirector of one mechanism. bypassRoutes are the
// networks that must never be redirected, the reserved ranges included, and
// bypassPorts the UDP ports, DefaultBypassPorts included, both already
// validated.
type Backend func(bypassRoutes []string, bypassPorts []int) (Redirector, error)

var (
	backendsMut sync.RWMutex
	backends    = map[string]Backend{}
)

// Register makes a backend available under name, the platform registers
// DefaultBackend. It panics on an empty name, a nil backend or a name that is
// registered already.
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

// lookup returns the backend registered under name, DefaultBackend when name
// is empty.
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

// New returns the Redirector of the backend registered under name, the one of
// the platform when name is empty.
// bypassRoutes are extra IP addresses or CIDRs that must never be redirected,
// they are added to the reserved ranges that are always bypassed. An IPv6 route
// is accepted but does nothing, only IPv4 is redirected.
// bypassPorts are extra UDP ports that must never be redirected, they are added
// to DefaultBypassPorts.
func New(name string, bypassRoutes []string, bypassPorts []int) (Redirector, error) {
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
	r, err := backend(routes, ports)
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

// Clean removes the rules left over by an earlier run of the backend that did
// not shut down cleanly. It is idempotent.
func Clean(name string, bypassRoutes []string) error {
	r, err := New(name, bypassRoutes, nil)
	if err != nil {
		return err
	}
	return r.Close()
}

// normalizeRoutes prepends the reserved ranges that are always bypassed and
// validates the routes of the user.
func normalizeRoutes(bypassRoutes []string) ([]string, error) {
	routes := cidr.Whitelist()
	for _, route := range bypassRoutes {
		route, err := cidr.Normalize(route)
		if err != nil {
			return nil, err
		}
		routes = append(routes, route)
	}
	return routes, nil
}

// checked validates the arguments before they reach the platform, they end up
// in firewall rules so they are never taken on trust.
type checked struct {
	Redirector
}

func (c checked) Redirect(ports Ports) error {
	if err := checkRedirect(ports); err != nil {
		return err
	}
	return c.Redirector.Redirect(ports)
}
