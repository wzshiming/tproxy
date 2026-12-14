package redirect

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// checkRedirect validates the arguments of Redirector.Redirect, they end up in firewall rules so they must never be taken on trust.
func checkRedirect(family spec.Family, rules spec.Rules) error {
	decides := false
	for _, r := range rules {
		if err := checkPrefixes(family, "destination", r.Destinations); err != nil {
			return err
		}
		if err := checkPrefixes(family, "source", r.Sources); err != nil {
			return err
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
		if r.Reject && r.To != 0 {
			return fmt.Errorf("a %s rule that rejects the traffic redirects it to port %d", r.Network, r.To)
		}
		decides = decides || r.To != 0 || r.Reject
	}
	if !decides {
		return errors.New("no rule redirects or rejects the traffic")
	}
	return nil
}

// checkPrefixes validates the networks of a rule, the destinations or the sources that kind names: valid, masked and of family.
func checkPrefixes(family spec.Family, kind string, prefixes []netip.Prefix) error {
	for _, p := range prefixes {
		if !p.IsValid() || p != p.Masked() || p.Addr().Is4() != (family == spec.IPv4) {
			return fmt.Errorf("invalid %s %s %s of a rule", family, kind, p)
		}
	}
	return nil
}
