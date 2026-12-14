package tproxy

import "github.com/wzshiming/netflow/rule"

// DefaultRules returns the rules of DefaultConfig, in the form rule.Parse of netflow reads:
//
//	pass->@reserved,@local
//	pass:udp->67..68,137..138,1900,5353
//	tcp
//
// They let the traffic to the blocks of addresses reserved by the IANA and to the machine itself through, then the UDP traffic a machine needs to find its way around the local network, which has no business on the other side of a proxy: 67 and 68 of DHCP, 137 and 138 of NetBIOS, 1900 of SSDP and 5353 of mDNS; and capture every other TCP connection.
// The reserved blocks are such as 10.0.0.0/8, 127.0.0.0/8, 192.168.0.0/16, fc00::/7 and fe80::/10; the NAT64 prefix 64:ff9b::/96 is not among them: an IPv6-only network reaches the IPv4 Internet through it.
// Each call returns rules of its own.
func DefaultRules() []rule.Rule {
	rules := make([]rule.Rule, len(defaultRules))
	for i, text := range defaultRules {
		r, err := rule.Parse(text)
		if err != nil {
			panic(err)
		}
		rules[i] = r
	}
	return rules
}

// defaultRules are the rules of DefaultRules, in the form rule.Parse reads.
var defaultRules = []string{
	"pass->@reserved,@local",
	"pass:udp->67..68,137..138,1900,5353",
	"tcp",
}

// Decide returns what cfg does with t, by its rules and the sets they name: the Action of the first rule that matches it, rule.Pass when none does. A set cfg has not matches nothing. A rule of a Protocol or of Domains matches what t has of them, see rule.Traffic: t without them matches none of its protocol or its domains.
func (cfg Config) Decide(t rule.Traffic) rule.Action {
	return rule.Decide(cfg.Rules, cfg.Sets, t)
}
