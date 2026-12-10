// Package cidr normalizes and merges the IPv4 networks that the redirection rules have to let through untouched.
package cidr

import (
	"fmt"
	"net"
	"strings"
)

// whitelist are the reserved networks, those ranges are not routable on the Internet. https://en.wikipedia.org/wiki/Reserved_IP_addresses#Reserved_IPv4_addresses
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
}

// Whitelist returns the reserved networks, which the default configuration never redirects. The result is a copy, the caller is free to append to it.
func Whitelist() []string {
	return append([]string(nil), whitelist...)
}

// IPv4Only drops the IPv6 networks of a list of CIDRs. Only IPv4 traffic is redirected, on every platform, so an IPv6 network is never reached by a rule and an exception for it would do nothing.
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
