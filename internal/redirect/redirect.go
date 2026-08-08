// Package redirect installs the system level rules that transparently send the
// traffic of the whole machine to a local proxy, and removes them again when it
// is closed. It also reports the address a redirected connection was meant to
// reach, which is the other half of the same platform mechanism.
package redirect

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// Ports are the local ports the traffic of the machine is redirected to.
type Ports = spec.Ports

// Redirector manages the platform specific rules that redirect the traffic of
// the machine to a local transparent proxy.
type Redirector interface {
	// Name reports the backend that manages the rules, e.g. "iptables".
	Name() string

	// Redirect starts redirecting all outgoing IPv4 traffic to the local ports
	// of ports, IPv6 traffic keeps its normal path.
	// Redirect may be called again, previously installed rules are replaced.
	Redirect(ports Ports) error

	// OriginalDestination returns the address the client wanted to reach before
	// the connection was redirected to the proxy.
	OriginalDestination(conn *net.TCPConn) (net.Addr, error)

	// OriginalPacketDestination returns the address the client wanted to reach
	// before the datagram it sent was redirected to the relay listening on
	// local, remote is the address the datagram was received from.
	OriginalPacketDestination(local, remote *net.UDPAddr) (*net.UDPAddr, error)

	// Close removes every rule installed by Redirect and restores the state the
	// system was in before. It is idempotent.
	Close() error
}

// redirector is what a backend implements, New wraps it into the exported
// Redirector.
type redirector interface {
	Redirect(ports spec.Ports) error
	OriginalDestination(conn *net.TCPConn) (net.Addr, error)
	OriginalPacketDestination(local, remote *net.UDPAddr) (*net.UDPAddr, error)
	Close() error
}

// backend is one of the mechanisms that can install the redirection, open
// fails when the mechanism is not available on the system. The backends of the
// platform are declared in its platform file, in the order they are tried.
type backend struct {
	name string
	open func(bypassRoutes []string, bypassPorts []int) (redirector, error)
}

// Backends reports the names of the backends of the platform, in the order New
// tries them.
func Backends() []string {
	names := make([]string, 0, len(backends))
	for _, b := range backends {
		names = append(names, b.name)
	}
	return names
}

// New returns a Redirector for the current platform. backendName picks a
// specific backend, empty tries every backend of the platform in order and
// returns the first one that is available.
// bypassRoutes are extra IP addresses or CIDRs that must never be redirected,
// they are added to the reserved ranges that are always bypassed. An IPv6 route
// is accepted but does nothing, only IPv4 is redirected.
// bypassPorts are extra UDP ports that must never be redirected, they are added
// to DefaultBypassPorts.
func New(backendName string, bypassRoutes []string, bypassPorts []int) (Redirector, error) {
	routes, err := normalizeRoutes(bypassRoutes)
	if err != nil {
		return nil, err
	}
	ports, err := normalizePorts(bypassPorts)
	if err != nil {
		return nil, err
	}

	if backendName != "" {
		b, err := backendByName(backendName)
		if err != nil {
			return nil, err
		}
		r, err := b.open(routes, ports)
		if err != nil {
			return nil, fmt.Errorf("the %s backend is not available: %w", b.name, err)
		}
		return checked{name: b.name, redirector: r}, nil
	}

	var errs []error
	for _, b := range backends {
		r, err := b.open(routes, ports)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", b.name, err))
			continue
		}
		return checked{name: b.name, redirector: r}, nil
	}
	if len(errs) == 0 {
		return nil, errors.New("the platform is not supported yet")
	}
	return nil, fmt.Errorf("no redirect backend is available: %w", errors.Join(errs...))
}

// Clean removes the rules left over by an earlier run that did not shut down
// cleanly. backendName cleans that backend only, empty cleans every available
// backend because the rules may have been left by another backend than the one
// New would pick today.
func Clean(backendName string, bypassRoutes []string) error {
	if backendName != "" {
		r, err := New(backendName, bypassRoutes, nil)
		if err != nil {
			return err
		}
		return r.Close()
	}

	routes, err := normalizeRoutes(bypassRoutes)
	if err != nil {
		return err
	}
	ports, err := normalizePorts(nil)
	if err != nil {
		return err
	}
	opened := false
	var errs []error
	for _, b := range backends {
		r, err := b.open(routes, ports)
		if err != nil {
			// The backend is not available, its rules cannot be installed.
			continue
		}
		opened = true
		if err := r.Close(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", b.name, err))
		}
	}
	if !opened && len(errs) == 0 {
		return errors.New("no redirect backend is available")
	}
	return errors.Join(errs...)
}

func backendByName(name string) (backend, error) {
	for _, b := range backends {
		if b.name == name {
			return b, nil
		}
	}
	if len(backends) == 0 {
		return backend{}, fmt.Errorf("unknown redirect backend %q, the platform has none", name)
	}
	return backend{}, fmt.Errorf("unknown redirect backend %q, the platform supports %s", name, strings.Join(Backends(), ", "))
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
// in firewall rules so they are never taken on trust. It also carries the name
// of the backend New picked, Close and the lookups are promoted.
type checked struct {
	name string
	redirector
}

func (c checked) Name() string { return c.name }

func (c checked) Redirect(ports Ports) error {
	if err := checkRedirect(ports); err != nil {
		return err
	}
	return c.redirector.Redirect(ports)
}
