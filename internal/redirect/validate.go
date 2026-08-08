package redirect

import (
	"fmt"
	"net"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// checkRedirect validates the arguments of Redirector.Redirect, they end up in
// firewall rules so they must never be taken on trust.
func checkRedirect(ports spec.Ports) error {
	if ports.TCP <= 0 || ports.TCP > 65535 {
		return fmt.Errorf("invalid proxy port %d", ports.TCP)
	}
	if ports.UDP < 0 || ports.UDP > 65535 {
		return fmt.Errorf("invalid udp port %d", ports.UDP)
	}
	if ports.DNS < 0 || ports.DNS > 65535 {
		return fmt.Errorf("invalid dns port %d", ports.DNS)
	}
	if ports.DNS != 0 && ports.DNSHost == "" {
		return fmt.Errorf("dns host is required when the dns port is set")
	}
	if ports.DNSHost != "" {
		ip := net.ParseIP(ports.DNSHost)
		if ip == nil {
			return fmt.Errorf("dns host %q is not an IP address", ports.DNSHost)
		}
		if ip.To4() == nil {
			return fmt.Errorf("dns host %q is not an IPv4 address, only IPv4 is redirected", ports.DNSHost)
		}
	}
	return nil
}
