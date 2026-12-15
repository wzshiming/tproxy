package engine

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"

	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy/internal/redirect"
)

// Explanation is tproxy.Explanation, see there.
type Explanation struct {
	Backend  string
	Rules    []SystemRule
	Families []FamilyExplanation
}

// SystemRule is tproxy.SystemRule, see there: Rule is what the backend installs, the destinations and the sources of every family of Families.
type SystemRule struct {
	Origin   int
	Families []redirect.Family
	Rule     redirect.Rule
	Narrow   []netip.Prefix
}

// FamilyExplanation is tproxy.FamilyExplanation, see there.
type FamilyExplanation struct {
	Family  redirect.Family
	Sockets []Socket
	System  []redirect.Part
	Process []rule.Rule
}

// Socket is tproxy.Socket, see there.
type Socket struct {
	Network string
	Target  uint16
	Port    int
}

// placeholderPort is the first of the ports Explain gives the sockets whose port the system picks when Open opens them.
const placeholderPort = 65001

// Explain returns what Open installs for cfg with its backend, which need not be one of this platform, and what Serve decides in the process, without opening or installing anything. See tproxy.Explain.
func Explain(cfg Config) (Explanation, error) {
	written := cfg.Rules
	cfg, err := cfg.resolved()
	if err != nil {
		return Explanation{}, err
	}
	e := Explanation{Backend: redirect.Name(cfg.Backend)}
	// The ports are given over the rules of both families, the sockets of a family take those of its own: a socket has the same port in every family.
	next := placeholderPort
	placeholder := func() int {
		next++
		return next - 1
	}
	listenPort := 0
	if _, port, err := net.SplitHostPort(cfg.listenAddr()); err == nil {
		listenPort, _ = strconv.Atoi(port)
	}
	tcp := 0
	if cfg.redirects(rule.TCP) {
		if tcp = listenPort; tcp == 0 {
			tcp = placeholder()
		}
	}
	udp := map[uint16]int{}
	for _, target := range cfg.packetTargets() {
		// The socket of the datagrams to any port is opened on the port of Listen, those of a single port on one the system picks, see openSockets.
		port := listenPort
		if target != 0 || port == 0 {
			port = placeholder()
		}
		udp[target] = port
	}
	for _, family := range []redirect.Family{redirect.IPv4, redirect.IPv6} {
		fc := cfg
		var origins []int
		fc.Rules, origins = ofFamilyOrigins(cfg.Rules, family == redirect.IPv6)
		if !fc.captures(rule.TCP) && !fc.captures(rule.UDP) {
			continue
		}
		// The rules of the process are told as they are written, the sets they name by name.
		fe := FamilyExplanation{Family: family}
		for _, i := range processIndexes(fc.Rules) {
			fe.Process = append(fe.Process, written[origins[i]])
		}
		tcp := tcp
		if fc.redirects(rule.TCP) {
			fe.Sockets = append(fe.Sockets, Socket{Network: string(rule.TCP), Port: tcp})
		} else {
			tcp = 0
		}
		for _, target := range fc.packetTargets() {
			fe.Sockets = append(fe.Sockets, Socket{Network: string(rule.UDP), Target: target, Port: udp[target]})
		}
		installed, from := kernelRulesOrigins(fc, tcp, func(target uint16) int { return udp[target] })
		fe.System, err = redirect.Render(cfg.Backend, family, cfg.Mark, cfg.Gateway, installed)
		if err != nil {
			return Explanation{}, fmt.Errorf("tproxy: %w", err)
		}
		for i, r := range installed {
			if !trimmed(installed, i) {
				sr := SystemRule{Origin: origins[from[i]], Families: []redirect.Family{family}, Rule: r}
				if src := fc.Rules[from[i]]; src.Action == rule.Pass && !src.Sniffs() {
					_, sr.Narrow = splitWide(src.Destinations)
				}
				e.Rules = mergeRule(e.Rules, sr)
			}
		}
		e.Families = append(e.Families, fe)
	}
	if len(e.Families) == 0 {
		return Explanation{}, errNothingCaptured
	}
	return e, nil
}

// trimmed reports whether rules.Trim leaves out the rule i of rules, which changes nothing: it lets the traffic of its network through after the last rule of that network that redirects or rejects it.
func trimmed(rules redirect.Rules, i int) bool {
	for _, r := range rules[i:] {
		if r.Network == rules[i].Network && (r.To != 0 || r.Reject) {
			return false
		}
	}
	return true
}

// mergeRule adds r, of one family, to rules, which are in the order of their origin and their network: to the rule of the same origin and network that does the same, redirects to the same port or rejects, for another family, or as a rule of its own in its place.
func mergeRule(rules []SystemRule, r SystemRule) []SystemRule {
	order := func(s SystemRule) int {
		return s.Origin*len(redirect.Networks) + slices.Index(redirect.Networks, s.Rule.Network)
	}
	for i, s := range rules {
		if s.Origin == r.Origin && s.Rule.Network == r.Rule.Network && s.Rule.To == r.Rule.To && s.Rule.Reject == r.Rule.Reject {
			s.Families = append(slices.Clone(s.Families), r.Families...)
			s.Rule.Destinations = append(slices.Clone(s.Rule.Destinations), r.Rule.Destinations...)
			s.Rule.Sources = append(slices.Clone(s.Rule.Sources), r.Rule.Sources...)
			s.Rule.Local = s.Rule.Local || r.Rule.Local
			s.Narrow = append(slices.Clone(s.Narrow), r.Narrow...)
			rules[i] = s
			return rules
		}
	}
	at, _ := slices.BinarySearchFunc(rules, order(r)+1, func(s SystemRule, o int) int { return order(s) - o })
	return slices.Insert(rules, at, r)
}

// processRules returns the rules the capture still decides the flows the backend captured by, in their order, once the backend took what it decides alone, see kernel: it lets through and rejects the traffic of the rules that sniff nothing itself, but that of the narrow destinations of a rule that lets the traffic through, and captures the rest.
// The capture has rules to match only when a rule sniffs, or names the flows it captures, see matchesFlows; it hands every flow to the handler otherwise, and processRules returns nil.
// The rules that sniff nothing and let the traffic through or reject it before the first rule that sniffs are left out, their traffic never reaches the capture; those after it are not, the traffic of a rule that sniffs, which the backend captures, may be theirs.
func processRules(rules []rule.Rule) []rule.Rule {
	var kept []rule.Rule
	for _, i := range processIndexes(rules) {
		kept = append(kept, rules[i])
	}
	return kept
}

// processIndexes is processRules, the indexes in rules of the rules it returns.
func processIndexes(rules []rule.Rule) []int {
	if !matchesFlows(rules) {
		return nil
	}
	var kept []int
	sniffing := false
	for i, r := range rules {
		sniffing = sniffing || r.Sniffs() || narrowPasses([]rule.Rule{r})
		if !sniffing && r.Action != rule.Capture {
			continue
		}
		kept = append(kept, i)
	}
	return kept
}
