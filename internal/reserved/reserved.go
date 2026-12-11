// Package reserved names the destinations tproxy leaves alone by default: the blocks of addresses reserved by the IANA.
//
// A capture through the packet filter matches every destination its rules do not exclude, and no route of the machine stands before it,
// so the networks of the machine's own links, a LAN's or a VPN's, have to be listed here to stay out of the redirection.
package reserved

import "net/netip"

// Prefixes returns the blocks of addresses reserved by the IANA, which are not routable on the Internet:
// the private and shared networks, loopback, link-local, documentation, benchmarking, multicast and the rest of https://en.wikipedia.org/wiki/Reserved_IP_addresses, IPv4 first.
//
// The NAT64 prefixes are not among them: an IPv6-only network reaches the IPv4 Internet through them, so their traffic is traffic to the Internet.
// Each call returns a slice of its own.
func Prefixes() []netip.Prefix {
	return mustParse(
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

		"::/128",
		"::1/128",
		"100::/64",
		"2001:db8::/32",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
	)
}

func mustParse(s ...string) []netip.Prefix {
	ps := make([]netip.Prefix, len(s))
	for i, s := range s {
		ps[i] = netip.MustParsePrefix(s)
	}
	return ps
}
