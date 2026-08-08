package redirect

import (
	"fmt"
	"net"
)

// checkRedirect validates the arguments of Redirector.Redirect, they end up in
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
