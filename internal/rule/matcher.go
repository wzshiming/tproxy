package rule

import (
	"github.com/wzshiming/netflow/netset"
)

// Matcher matches traffic against a list of rules the way Decide does, for rules that are matched over and over, against every flow of a capture: the ports, the destinations and the sources of each rule are merged once, by NewMatcher, and a match looks them up without allocating.
// A Matcher is only read once it is made, it may be used by many goroutines at once.
type Matcher struct {
	rules []Rule
	// ports and dsts are the merged ports and destinations of each of rules, see destinationSet, srcPorts and srcs their merged source ports and sources.
	ports    []netset.Ports
	dsts     []netset.Prefixes
	srcPorts []netset.Ports
	srcs     []netset.Prefixes
	// any tells the rules that match every destination, those that had none before they were resolved, and anySrc those that match every source: a rule of a set sets does not have has none after, and matches nothing.
	any    []bool
	anySrc []bool
	local  bool
}

// NewMatcher returns the Matcher of rules, the sets they name those of sets and Reserved: a set sets does not have matches nothing, as in Decide.
func NewMatcher(rules []Rule, sets Sets) *Matcher {
	m := &Matcher{
		rules:    make([]Rule, len(rules)),
		ports:    make([]netset.Ports, len(rules)),
		dsts:     make([]netset.Prefixes, len(rules)),
		srcPorts: make([]netset.Ports, len(rules)),
		srcs:     make([]netset.Prefixes, len(rules)),
		any:      make([]bool, len(rules)),
		anySrc:   make([]bool, len(rules)),
	}
	for i, r := range rules {
		resolved, _ := resolve(r, sets)
		m.rules[i] = resolved
		m.ports[i] = netset.PortsOf(r.Ports...)
		m.dsts[i], _ = destinationSet(resolved.Destinations)
		m.srcPorts[i] = netset.PortsOf(r.SourcePorts...)
		m.srcs[i], _ = destinationSet(resolved.Sources)
		m.any[i] = r.AnyDestination()
		m.anySrc[i] = r.AnySource()
		m.local = m.local || r.Local
	}
	return m
}

// Rules returns the rules of m, resolved, see Resolve. They are those of m: they must not be changed.
func (m *Matcher) Rules() []Rule {
	return m.rules
}

// Local reports whether a rule of m matches the addresses of the machine, see Rule.Local: the traffic it matches has to tell whether it goes to one of them, see Traffic.Local.
func (m *Matcher) Local() bool {
	return m.local
}

// First returns the first rule of m that matches t, and whether one does: the rule whose Action Decide returns.
func (m *Matcher) First(t Traffic) (Rule, bool) {
	for i := range m.rules {
		if m.match(i, t) == matched {
			return m.rules[i], true
		}
	}
	return Rule{}, false
}

// Find returns the first rule of m that matches t, and whether one does, as First, unless t has not been sniffed and the first rule that may match it depends on what the capture would find in the first bytes or datagrams of its client, its protocol or its domain, see Rule.Sniffs: sniff reports it then, and no rule is returned. Traffic that was sniffed has a Protocol, Unknown at least, and is never to be sniffed.
func (m *Matcher) Find(t Traffic) (r Rule, ok, sniff bool) {
	for i := range m.rules {
		switch m.match(i, t) {
		case matched:
			return m.rules[i], true, false
		case mayMatch:
			return Rule{}, false, true
		}
	}
	return Rule{}, false, false
}

// match is what a rule tells of traffic.
type match uint8

const (
	// unmatched is the traffic the rule does not match.
	unmatched match = iota
	// matched is the traffic the rule matches.
	matched
	// mayMatch is the traffic that has not been sniffed, which the rule matches or not by what sniffing finds.
	mayMatch
)

// match returns what the rule i of m tells of t: a rule of a Protocol may match t that has not been sniffed, neither a Protocol nor a Domain, if it matches its destination by its address or by its Domains; one of Domains alone may match it if it does not match its address.
func (m *Matcher) match(i int, t Traffic) match {
	r := &m.rules[i]
	if !m.matchesPort(i, t) || !m.matchesSource(i, t) {
		return unmatched
	}
	addr := m.matchesAddr(i, t)
	if t.Protocol == AnyProtocol && t.Domain == "" {
		switch {
		case r.Protocol == AnyProtocol && addr:
			return matched
		case addr || len(r.Domains) != 0:
			return mayMatch
		}
		return unmatched
	}
	if protocolMatches(r.Protocol, t.Protocol) && (addr || matchesDomains(r.Domains, t.Domain)) {
		return matched
	}
	return unmatched
}

// matchesAddr reports whether the rule i of m matches the destination address of t, or every destination address: that of Domains alone is not one.
func (m *Matcher) matchesAddr(i int, t Traffic) bool {
	r := &m.rules[i]
	return m.any[i] || (r.Local && t.Local) || m.dsts[i].Contains(t.Dst.Addr().Unmap())
}

// OfPort returns the rule of m that captured t, whose destination address is not known, only its port, and whether it knows one, unless t is to be sniffed first, which sniff reports, as Find does.
// The rules that match the network, the port and the source of t are taken in their order, until one is sure to match it whatever its address: one of every destination, or of a domain of t. Of those, one that captures is taken first, which leaves the doubt to the handler, then one that lets t through, and one that rejects it last. A rule that would only match t by its address is no less likely than another, but one that lets the traffic through and sniffs nothing is left out: the backends match it, they would have left t alone. A rule of a protocol, or of domains alone, matches t that was sniffed and has them; t is to be sniffed when such a rule comes before the one that is sure to match it, and no capture rule.
// A rule that lets t through is not returned: ok is false then, as for no rule.
func (m *Matcher) OfPort(t Traffic) (r Rule, ok, sniff bool) {
	sniffed := t.Protocol != AnyProtocol || t.Domain != ""
	reject := -1
	pass := false
	for i := range m.rules {
		if !m.matchesPort(i, t) || !m.matchesSource(i, t) {
			continue
		}
		r := &m.rules[i]
		if !sniffed && r.Sniffs() {
			return Rule{}, false, true
		}
		if !protocolMatches(r.Protocol, t.Protocol) {
			continue
		}
		sure := m.any[i] || matchesDomains(r.Domains, t.Domain)
		if !sure && (len(r.Destinations) == 0 && !r.Local || r.Action == Pass && !r.Sniffs()) {
			continue
		}
		switch r.Action {
		case Capture:
			return *r, true, false
		case Reject:
			if reject < 0 {
				reject = i
			}
		case Pass:
			pass = true
		}
		if sure {
			break
		}
	}
	if pass || reject < 0 {
		return Rule{}, false, false
	}
	return m.rules[reject], true, false
}

// matchesPort reports whether the rule i of m matches the network and the destination port of t.
func (m *Matcher) matchesPort(i int, t Traffic) bool {
	r := &m.rules[i]
	return r.Network.Matches(t.Network) && (len(r.Ports) == 0 || m.ports[i].Contains(t.Dst.Port()))
}

// matchesSource reports whether the rule i of m matches the source of t, its port and its address.
func (m *Matcher) matchesSource(i int, t Traffic) bool {
	r := &m.rules[i]
	if len(r.SourcePorts) != 0 && !m.srcPorts[i].Contains(t.Src.Port()) {
		return false
	}
	return m.anySrc[i] || m.srcs[i].Contains(t.Src.Addr().Unmap())
}
