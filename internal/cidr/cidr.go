// Package cidr normalizes and merges the networks that the redirection rules have to let through untouched.
package cidr

import (
	"fmt"
	"net"
	"strings"
)

// whitelist are the reserved networks, those ranges are not routable on the Internet. https://en.wikipedia.org/wiki/Reserved_IP_addresses
// The NAT64 prefix 64:ff9b::/96 is not among them: an IPv6-only network reaches the IPv4 Internet through it, so its traffic is the machine's traffic to the Internet.
var whitelist = []string{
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
}

// Whitelist returns the reserved networks, which the default configuration never redirects. The result is a copy, the caller is free to append to it.
func Whitelist() []string {
	return append([]string(nil), whitelist...)
}

// IPv4Only drops the IPv6 networks of a list of CIDRs, the IPv4 rules of a backend cannot hold them.
func IPv4Only(cidrs []string) []string {
	out := make([]string, 0, len(cidrs))
	for _, cidr := range cidrs {
		if strings.Contains(cidr, ":") {
			continue
		}
		out = append(out, cidr)
	}
	return out
}

// IPv6Only keeps the IPv6 networks of a list of CIDRs, the ones the IPv6 rules of a backend hold.
func IPv6Only(cidrs []string) []string {
	out := make([]string, 0, len(cidrs))
	for _, cidr := range cidrs {
		if strings.Contains(cidr, ":") {
			out = append(out, cidr)
		}
	}
	return out
}

// Normalize turns an IP or a CIDR into its canonical CIDR form, the result is known to be safe to embed into a firewall rule.
func Normalize(s string) (string, error) {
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
