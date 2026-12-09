package redirect

import (
	"fmt"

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
	return nil
}
