package engine

import (
	"net/netip"
	"slices"

	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
)

// kernel returns the rules the backends install for rules, which match by addresses and ports alone, for the capture to match the rules that sniff in its turn, see rule.Rule.Sniffs. Their Action is what the system does: Capture redirects the traffic to the capture, Reject refuses it, Pass lets it through.
// A rule that sniffs nothing is installed as it is: the system rejects the traffic of a reject rule itself, which never reaches the capture. The capture takes all the traffic the rules capture, and that of the rules that sniff, some of which they let through or reject, which the capture lets through or rejects itself.
// A rule that sniffs and captures or rejects is installed as a capture rule without its Protocol, and without its destinations when it has Domains, which may be at every address; one that sniffs and lets the traffic through is left out, the traffic it matches is captured by the rules after it, if they do, and let through by the capture.
// A rule that sniffs nothing and lets the traffic through is installed with its wide destinations alone, see wide, and left out when it has none of them but narrow ones: matching each narrow one, a single address of no_proxy for one, would take the backend a rule of its own, so their traffic is captured by the rules after it, if they do, and let through by the capture, see narrowPasses.
// A reject rule after a rule whose traffic the capture lets through, which may match some of that traffic, is installed as a capture rule: the capture rejects what the rules after that one reject, the backend would reject it before.
func kernel(rules []rule.Rule) []rule.Rule {
	kept, _ := kernelOrigins(rules)
	return kept
}

// kernelOrigins is kernel, with the index in rules of each rule it returns.
func kernelOrigins(rules []rule.Rule) ([]rule.Rule, []int) {
	kept := make([]rule.Rule, 0, len(rules))
	var origins []int
	// passing are the destinations of the traffic the rules so far leave the capture to let through, every destination with passingAll.
	var passing netset.Prefixes
	passingAll, passingLocal := false, false
	for i, r := range rules {
		switch {
		case r.Sniffs():
			if r.Action == rule.Pass {
				if r.AnyDestination() || len(r.Domains) != 0 {
					passingAll = true
				}
				passing = passing.Union(netset.PrefixesOf(r.Destinations...))
				passingLocal = passingLocal || r.Local
				continue
			}
			r.Action, r.Protocol = rule.Capture, rule.AnyProtocol
			if len(r.Domains) != 0 {
				r.Destinations, r.Sets, r.Local, r.Domains = nil, nil, false, nil
			}
		case r.Action == rule.Pass:
			wides, narrows := splitWide(r.Destinations)
			if len(narrows) != 0 {
				passing = passing.Union(netset.PrefixesOf(narrows...))
				if len(wides) == 0 && !r.Local {
					continue
				}
				r.Destinations = wides
			}
		case r.Action == rule.Reject && (passingAll || len(passing.Prefixes()) != 0 || passingLocal):
			if passingAll || r.AnyDestination() || r.Local || !netset.PrefixesOf(r.Destinations...).Intersection(passing).IsEmpty() {
				r.Action = rule.Capture
			}
		}
		kept = append(kept, r)
		origins = append(origins, i)
	}
	return kept, origins
}

// The longest prefixes of IPv4 and of IPv6 the backends match for a rule that lets the traffic through, see wide.
const (
	wideBits4 = 16
	wideBits6 = 48
)

// wide reports whether the backends match p, a destination of a rule that lets the traffic through: an IPv4 prefix of at most 16 bits, an IPv6 one of at most 48.
// 10.0.0.0/8, 192.168.0.0/16 and a site's /48 are matched by the backends, 192.0.2.0/24 and a single address of no_proxy are matched by the capture, which lets their traffic through, as the TUN of github.com/wzshiming/tun leaves them to the process.
func wide(p netip.Prefix) bool {
	if p.Addr().Unmap().Is4() {
		return p.Bits()-(p.Addr().BitLen()-32) <= wideBits4
	}
	return p.Bits() <= wideBits6
}

// splitWide returns the wide destinations of prefixes and the narrow ones, see wide, in their order.
func splitWide(prefixes []netip.Prefix) (wides, narrows []netip.Prefix) {
	for _, p := range prefixes {
		if wide(p) {
			wides = append(wides, p)
		} else {
			narrows = append(narrows, p)
		}
	}
	return wides, narrows
}

// narrowPasses reports whether a rule of rules lets through the traffic to a narrow destination the backends do not match, see kernel, which the capture then matches by the rules.
func narrowPasses(rules []rule.Rule) bool {
	for _, r := range rules {
		if r.Action == rule.Pass && !r.Sniffs() {
			if _, narrows := splitWide(r.Destinations); len(narrows) != 0 {
				return true
			}
		}
	}
	return false
}

// passesNarrow reports whether the first of rules that matches t lets it through by a narrow destination, see wide, which the backends do not match: the capture lets t through itself.
func passesNarrow(rules []rule.Rule, t rule.Traffic) bool {
	for _, r := range rules {
		if !r.Matches(t) {
			continue
		}
		if r.Action != rule.Pass || r.Sniffs() {
			return false
		}
		_, narrows := splitWide(r.Destinations)
		dst := t.Dst.Addr().Unmap()
		return slices.ContainsFunc(narrows, func(p netip.Prefix) bool { return p.Contains(dst) })
	}
	return false
}
