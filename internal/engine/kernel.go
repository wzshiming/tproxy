package engine

import "github.com/wzshiming/netflow/rule"

// kernel returns the rules the backends install for rules, which match by addresses and ports alone, for the capture to match the rules that sniff in its turn, see rule.Rule.Sniffs. Their Action is what the system does: Capture redirects the traffic to the capture, Reject refuses it, Pass lets it through.
// A rule that sniffs nothing is installed as it is: the system rejects the traffic of a reject rule itself, which never reaches the capture. The capture takes all the traffic the rules capture, and that of the rules that sniff, some of which they let through or reject, which the capture lets through or rejects itself.
// A rule that sniffs and captures or rejects is installed as a capture rule without its Protocol, and without its destinations when it has Domains, which may be at every address; one that sniffs and lets the traffic through is left out, the traffic it matches is captured by the rules after it, if they do, and let through by the capture.
func kernel(rules []rule.Rule) []rule.Rule {
	kept, _ := kernelOrigins(rules)
	return kept
}

// kernelOrigins is kernel, with the index in rules of each rule it returns.
func kernelOrigins(rules []rule.Rule) ([]rule.Rule, []int) {
	kept := make([]rule.Rule, 0, len(rules))
	var origins []int
	for i, r := range rules {
		if r.Sniffs() {
			if r.Action == rule.Pass {
				continue
			}
			r.Action, r.Protocol = rule.Capture, rule.AnyProtocol
			if len(r.Domains) != 0 {
				r.Destinations, r.Sets, r.Local, r.Domains = nil, nil, false, nil
			}
		}
		kept = append(kept, r)
		origins = append(origins, i)
	}
	return kept, origins
}
