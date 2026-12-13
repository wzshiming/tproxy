// Package cidr holds what the rules need to know of the networks of their destinations.
package cidr

import "net/netip"

// Unmap returns p with the IPv4 addresses mapped into IPv6 taken for IPv4: an IPv4-mapped network such as ::ffff:192.0.2.0/120 is the IPv4 network 192.0.2.0/24, any other network is itself. It reports false for a network of IPv4-mapped addresses that holds more than them, which is no IPv4 network.
func Unmap(p netip.Prefix) (netip.Prefix, bool) {
	if !p.Addr().Is4In6() {
		return p, true
	}
	if p.Bits() < 96 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96), true
}
