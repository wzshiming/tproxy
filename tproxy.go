// Package tproxy sets up the system level rules needed to transparently
// redirect the traffic of the whole machine to a local proxy, and removes them
// again when it is closed.
package tproxy

import (
	"fmt"
	"net"
	"strings"
)

// whitelistCIDR is never redirected, those ranges are not routable on the Internet.
// https://en.wikipedia.org/wiki/Reserved_IP_addresses#Reserved_IPv4_addresses
var whitelistCIDR = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.2.0/24",
	"192.88.99.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"255.255.255.255/32",
}

// TProxy manages the platform specific rules that redirect the traffic of the
// machine to a local transparent proxy.
type TProxy interface {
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

// NewTProxy returns a TProxy for the current platform.
// byPassRoutes are extra IP addresses or CIDRs that must never be redirected,
// they are added to the reserved ranges that are always bypassed. An IPv6 route
// is accepted but does nothing, only IPv4 is redirected.
func NewTProxy(byPassRoutes []string) (TProxy, error) {
	routes := make([]string, 0, len(whitelistCIDR)+len(byPassRoutes))
	routes = append(routes, whitelistCIDR...)
	for _, route := range byPassRoutes {
		cidr, err := normalizeCIDR(route)
		if err != nil {
			return nil, err
		}
		routes = append(routes, cidr)
	}
	return newTProxy(routes)
}

// ipv4Only drops the IPv6 networks of a list of CIDRs. Only IPv4 traffic is
// redirected, on every platform, so an IPv6 network is never reached by a rule
// and an exception for it would do nothing.
func ipv4Only(cidrs []string) []string {
	out := make([]string, 0, len(cidrs))
	for _, cidr := range cidrs {
		if strings.Contains(cidr, ":") {
			continue
		}
		out = append(out, cidr)
	}
	return out
}

// normalizeCIDR turns an IP or a CIDR into its canonical CIDR form, the result
// is known to be safe to embed into a firewall rule.
func normalizeCIDR(s string) (string, error) {
	if _, ipNet, err := net.ParseCIDR(s); err == nil {
		return ipNet.String(), nil
	}
	if ip := net.ParseIP(s); ip != nil {
		if ip.To4() != nil {
			return ip.String() + "/32", nil
		}
		return ip.String() + "/128", nil
	}
	return "", fmt.Errorf("invalid IP or CIDR %q", s)
}

// checkRedirect validates the arguments of TProxy.Redirect, they end up in
// firewall rules so they must never be taken on trust.
func checkRedirect(snetPort int, dnsPort int, dnsHost string) error {
	if snetPort <= 0 || snetPort > 65535 {
		return fmt.Errorf("invalid proxy port %d", snetPort)
	}
	if dnsPort < 0 || dnsPort > 65535 {
		return fmt.Errorf("invalid dns port %d", dnsPort)
	}
	if dnsPort != 0 && dnsHost == "" {
		return fmt.Errorf("dns host is required when the dns port is set")
	}
	if dnsHost != "" {
		ip := net.ParseIP(dnsHost)
		if ip == nil {
			return fmt.Errorf("dns host %q is not an IP address", dnsHost)
		}
		if ip.To4() == nil {
			return fmt.Errorf("dns host %q is not an IPv4 address, only IPv4 is redirected", dnsHost)
		}
	}
	return nil
}
