package rule

import (
	"github.com/wzshiming/netflow/netset"
)

// Matcher matches traffic against a list of rules the way First does, for rules that are matched over and over, against every flow of a capture: the ports, the destinations and the sources of each rule are merged once, by NewMatcher, and a match looks them up without allocating.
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

// First returns the first rule of m that matches t, and whether one does, see First.
func (m *Matcher) First(t Traffic) (Rule, bool) {
	for i, r := range m.rules {
		if !m.matchesPort(i, t) || !m.matchesSource(i, t) {
			continue
		}
		if m.any[i] || (r.Local && t.Local) || m.dsts[i].Contains(t.Dst.Addr().Unmap()) {
			return r, true
		}
	}
	return Rule{}, false
}

// FirstOfPort returns the first rule of m with action that matches the network, the destination port and the source of t, whatever its destinations, and whether one does: the rule that may have taken traffic whose destination is not known, only its port.
func (m *Matcher) FirstOfPort(action Action, t Traffic) (Rule, bool) {
	for i, r := range m.rules {
		if r.Action == action && m.matchesPort(i, t) && m.matchesSource(i, t) {
			return r, true
		}
	}
	return Rule{}, false
}

// matchesPort reports whether the rule i of m matches the network and the destination port of t.
func (m *Matcher) matchesPort(i int, t Traffic) bool {
	r := m.rules[i]
	return r.Network.Matches(t.Network) && (len(r.Ports) == 0 || m.ports[i].Contains(t.Dst.Port()))
}

// matchesSource reports whether the rule i of m matches the source of t, its port and its address.
func (m *Matcher) matchesSource(i int, t Traffic) bool {
	r := m.rules[i]
	if len(r.SourcePorts) != 0 && !m.srcPorts[i].Contains(t.Src.Port()) {
		return false
	}
	return m.anySrc[i] || m.srcs[i].Contains(t.Src.Addr().Unmap())
}
