package engine

import (
	"net/netip"
	"slices"

	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
)

// captures reports whether a rule captures or rejects traffic of network, see rule.Action.Captures: the backends install rules for it.
func captures(rules []rule.Rule, network rule.Network) bool {
	return slices.ContainsFunc(rules, func(r rule.Rule) bool { return r.Action.Captures() && r.Network.Matches(network) })
}

// single returns the port of a rule that matches one port and nothing else, 0 for any other rule. A datagram that was captured by such a rule is known to have been sent to that port even where the backend cannot tell where it was sent.
func single(r rule.Rule) uint16 {
	if len(r.Ports) == 0 {
		return 0
	}
	port := r.Ports[0].First
	for _, p := range r.Ports {
		if p.First != port || p.Last != port {
			return 0
		}
	}
	return port
}

// ofFamily returns the rules, which are resolved, see rule.Resolve, for the traffic of a family, IPv6 with ipv6 and IPv4 without: the destinations and the sources of each rule are those of the family, in the simplest form of a netset.Prefixes, the IPv4 ones mapped into IPv6 taken for IPv4;
// a rule of destinations or of sources of the other family alone, which matches no traffic of family, is left out, and so are the rules after one that matches all of it, which none of its traffic reaches.
func ofFamily(rules []rule.Rule, ipv6 bool) []rule.Rule {
	all := netset.PrefixesOf(netip.MustParsePrefix("::/0"))
	if !ipv6 {
		all = netset.PrefixesOf(netip.MustParsePrefix("0.0.0.0/0"))
	}
	kept := make([]rule.Rule, 0, len(rules))
	for _, r := range rules {
		dsts := prefixSet(r.Destinations).Intersection(all).Prefixes()
		if len(r.Destinations) != 0 && len(dsts) == 0 && !r.Local && len(r.Domains) == 0 {
			continue
		}
		srcs := prefixSet(r.Sources).Intersection(all).Prefixes()
		if len(r.Sources) != 0 && len(srcs) == 0 {
			continue
		}
		r.Destinations, r.Sources = dsts, srcs
		kept = append(kept, r)
		if r.Network == rule.AnyNetwork && r.Protocol == rule.AnyProtocol && len(r.Ports) == 0 && len(r.SourcePorts) == 0 && everyAddr(dsts) && (len(srcs) == 0 || everyAddr(srcs)) {
			break
		}
	}
	return kept
}

// prefixSet returns the set of the addresses of networks, those of IPv4 mapped into IPv6 taken for IPv4: a prefix of mapped addresses shorter than /96, which is not all IPv4, and an invalid one are left out of it.
func prefixSet(networks []netip.Prefix) netset.Prefixes {
	unmapped := make([]netip.Prefix, 0, len(networks))
	for _, p := range networks {
		if p, ok := netset.UnmapPrefix(p); ok && p.IsValid() {
			unmapped = append(unmapped, p)
		}
	}
	return netset.PrefixesOf(unmapped...)
}

// everyAddr reports whether one of networks holds every address of its family.
func everyAddr(networks []netip.Prefix) bool {
	return slices.ContainsFunc(networks, func(p netip.Prefix) bool { return p.Bits() == 0 })
}

// ofPort returns the rule of m that captured t, whose destination address the backend could not tell, only its port, and whether it knows one, unless t is to be sniffed first, which sniff reports, as rule.Matcher.Find does: it is the OfPort of the rule.Handler of the capture.
// The rules of m are resolved and checked, see Config: a rule names no set, and one without destinations, domains or Local matches every destination.
// The rules that match the network, the port and the source of t are taken in their order, until one is sure to match it whatever its address: one of every destination, or of a domain of t. Of those, one that captures is taken first, which leaves the doubt to the handler, then one that lets t through, and one that rejects it last.
// A rule that would only match t by its address is no less likely than another, but one that lets the traffic through and sniffs nothing is left out: the backends match it, they would have left t alone. A rule of a protocol, or of domains alone, matches t that was sniffed and has them; t is to be sniffed when such a rule comes before the one that is sure to match it, and no capture rule.
// A rule that lets t through is not returned: ok is false then, as for no rule.
func ofPort(m *rule.Matcher, t rule.Traffic) (r rule.Rule, ok, sniff bool) {
	sniffed := t.Protocol != rule.AnyProtocol || t.Domain != ""
	rules := m.Rules()
	reject := -1
	pass := false
	for i, r := range rules {
		// The network, the ports and the sources of r alone.
		if !(rule.Rule{Network: r.Network, Ports: r.Ports, SourcePorts: r.SourcePorts, Sources: r.Sources}).Matches(t) {
			continue
		}
		if !sniffed && r.Sniffs() {
			return rule.Rule{}, false, true
		}
		if r.Protocol != rule.AnyProtocol && r.Protocol != t.Protocol {
			continue
		}
		sure := r.AnyDestination() || len(r.Domains) != 0 && (rule.Rule{Domains: r.Domains}).Matches(rule.Traffic{Domain: t.Domain})
		if !sure && (len(r.Destinations) == 0 && !r.Local || r.Action == rule.Pass && !r.Sniffs()) {
			continue
		}
		switch r.Action {
		case rule.Capture:
			return r, true, false
		case rule.Reject:
			if reject < 0 {
				reject = i
			}
		case rule.Pass:
			pass = true
		}
		if sure {
			break
		}
	}
	if pass || reject < 0 {
		return rule.Rule{}, false, false
	}
	return rules[reject], true, false
}
