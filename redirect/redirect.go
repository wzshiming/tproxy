// Package redirect installs the system level rules that transparently send the
// traffic of the whole machine to a local proxy, and removes them again when it
// is closed. It also reports the address a redirected connection was meant to
// reach, which is the other half of the same platform mechanism.
package redirect

import (
	"net"

	"github.com/wzshiming/tproxy/cidr"
)

// Redirector manages the platform specific rules that redirect the traffic of
// the machine to a local transparent proxy.
type Redirector interface {
	// Redirect starts redirecting all outgoing IPv4 TCP traffic to snetPort on
	// the loopback interface, IPv6 traffic keeps its normal path.
	// When dnsPort is not 0, outgoing UDP traffic to port 53 is redirected to
	// dnsPort as well. Nothing at all is redirected to dnsHost, the upstream DNS
	// server, so the DNS relay does not redirect its own queries, it has to be
	// an IPv4 address.
	// Redirect may be called again, previously installed rules are replaced.
	Redirect(snetPort int, dnsPort int, dnsHost string) error

	// Close removes every rule installed by Redirect and restores the state the
	// system was in before. It is idempotent.
	Close() error
}

// New returns a Redirector for the current platform.
// bypassRoutes are extra IP addresses or CIDRs that must never be redirected,
// they are added to the reserved ranges that are always bypassed. An IPv6 route
// is accepted but does nothing, only IPv4 is redirected.
func New(bypassRoutes []string) (Redirector, error) {
	routes := cidr.Whitelist()
	for _, route := range bypassRoutes {
		route, err := cidr.Normalize(route)
		if err != nil {
			return nil, err
		}
		routes = append(routes, route)
	}
	r, err := newRedirector(routes)
	if err != nil {
		return nil, err
	}
	return &checked{redirector: r}, nil
}

// checked validates the arguments before they reach the platform, they end up
// in firewall rules so they are never taken on trust.
type checked struct {
	redirector Redirector
}

func (c *checked) Redirect(snetPort int, dnsPort int, dnsHost string) error {
	if err := checkRedirect(snetPort, dnsPort, dnsHost); err != nil {
		return err
	}
	return c.redirector.Redirect(snetPort, dnsPort, dnsHost)
}

func (c *checked) Close() error {
	return c.redirector.Close()
}

// OriginalDestination returns the address the client wanted to reach before the
// connection was redirected to the proxy.
func OriginalDestination(conn *net.TCPConn) (net.Addr, error) {
	return originalDestination(conn)
}
