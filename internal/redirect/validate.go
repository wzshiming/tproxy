package redirect

import (
	"errors"
	"fmt"
	"slices"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// checkRedirect validates the arguments of Redirector.Redirect, they end up in firewall rules so they must never be taken on trust.
func checkRedirect(family spec.Family, rules spec.Rules) error {
	redirects := false
	for _, r := range rules {
		for _, p := range r.Destinations {
			if !p.IsValid() || p != p.Masked() || p.Addr().Is4() != (family == spec.IPv4) {
				return fmt.Errorf("invalid %s destination %s of a rule", family, p)
			}
		}
		for _, p := range r.Sources {
			if !p.IsValid() || p != p.Masked() || p.Addr().Is4() != (family == spec.IPv4) {
				return fmt.Errorf("invalid %s source %s of a rule", family, p)
			}
		}
		if !slices.Contains(spec.Networks, r.Network) {
			return fmt.Errorf("invalid network %q of a rule, want one of %q", r.Network, spec.Networks)
		}
		for _, p := range slices.Concat(r.Ports, r.SourcePorts) {
			if p.First == 0 || p.First > p.Last {
				return fmt.Errorf("invalid port range %d-%d of a rule", p.First, p.Last)
			}
		}
		if r.To < 0 || r.To > 65535 {
			return fmt.Errorf("invalid %s port %d", r.Network, r.To)
		}
		redirects = redirects || r.To != 0
	}
	if !redirects {
		return errors.New("there is no port to redirect the traffic to")
	}
	return nil
}
