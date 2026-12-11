// Package cidr normalizes and merges the networks that the redirection rules have to let through untouched.
package cidr

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Strings returns the prefixes in their CIDR form, as the rules of a backend take them.
func Strings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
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
