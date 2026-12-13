package tproxy

import (
	"context"

	"github.com/wzshiming/tproxy/internal/rule"
)

// Network is the network of the traffic a Rule matches: TCP, UDP, or AnyNetwork for both.
type Network = rule.Network

// The networks.
const (
	AnyNetwork = rule.AnyNetwork
	TCP        = rule.TCP
	UDP        = rule.UDP
)

// Action is what a Rule does with the traffic it matches: ActionCapture or ActionPass.
type Action = rule.Action

// The actions.
const (
	// ActionCapture redirects the traffic to the Capture, which hands it to the handler. It is the zero Action.
	ActionCapture = rule.Capture
	// ActionPass lets the traffic reach its destination.
	ActionPass = rule.Pass
)

// PortRange is the range of ports from First to Last, both included, from 1 to 65535.
type PortRange = rule.PortRange

// Rule decides what becomes of the outgoing traffic it matches: the connections or the datagrams of Network to a destination port of Ports, sent to a destination of Destinations or, with Local, to an address of the machine itself, from a source port of SourcePorts and from a source of Sources.
// Its Action captures that traffic or lets it through. The rules of a Config are evaluated in order, see Config.Rules.
// ParseRule reads a Rule from its text, which String writes.
type Rule = rule.Rule

// Sets are named sets of networks, which a Rule matches the destinations of by their names among its Sets, as "tcp->office" does the set office, and the sources of by their names among its SourceSets, as "tcp<-office" does: the sets of Config.Sets.
// A name is made of letters, digits, "-" and "_", and starts with a letter. Reserved is a set every Sets has, which none can define again; "local" is the word of Rule.Local and no set either.
// A set names the networks once for every rule that needs them, and Capture.Update changes them in every one of those rules at once.
type Sets = rule.Sets

// Reserved is the name of the set of the blocks of addresses reserved by the IANA, such as 10.0.0.0/8, 127.0.0.0/8, 192.168.0.0/16, fc00::/7 and fe80::/10, which every Sets has.
// The NAT64 prefix 64:ff9b::/96 is not among them: an IPv6-only network reaches the IPv4 Internet through it.
const Reserved = rule.Reserved

// Traffic is the traffic a Rule is matched against, see Rule.Matches and Config.Decide.
type Traffic = rule.Traffic

// ParseRule reads a Rule from its text: the fields of the rule joined by ":", in this order, every one optional, followed by "->" and the destinations of the rule, if it has any, by "<-" and its sources, if it has any, and by "#" and the Name of a capture rule, if it has one.
//
//   - "pass" for a rule that lets the traffic through, or "capture" for one that captures it, the default;
//   - the network, "tcp" or "udp", both without it;
//   - the ports, separated by ",", each a port or a range of ports such as "8000-8999", every port without them.
//
// The words are in lower case.
//
// The destinations are separated by ",", each a network such as "10.0.0.0/8" or "fd00::/8", an address, the name of a set of networks, see Sets, "reserved" among them, or "local" for the addresses of the machine itself.
//
// The sources are separated by ",", each a network, an address or the name of a set, as a destination is, or a source port or range of source ports such as "5000-5999". The rule matches the traffic from one of its source networks, every source without them, and from one of its source ports, every port without them. The traffic of the machine comes from its own addresses: the source networks tell apart the traffic of its interfaces, or of its addresses, where it has more than one.
//
// For example "tcp" captures every TCP connection, "udp:53" the DNS queries to every server, "pass:udp:67,68" lets the DHCP traffic through, "pass->reserved,local" the traffic to the reserved addresses and to the machine itself, "tcp:443->192.0.2.0/24" captures the HTTPS connections to 192.0.2.0/24, "tcp->10.0.0.0/8#office" the connections to 10.0.0.0/8, which the handler tells by the name office, see RuleName, "tcp->office,10.0.0.0/8" those to the networks of the set office as well, "tcp<-192.168.1.0/24" the connections from the addresses of the machine in 192.168.1.0/24, and "pass:udp<-5000-5999" lets the datagrams sent from the ports 5000 to 5999 through.
// The text of a rule with destinations or sources has to be quoted in a shell, which reads ">" and "<" as redirections.
func ParseRule(s string) (Rule, error) {
	return rule.Parse(s)
}

// DefaultRules returns the rules of DefaultConfig, in the form ParseRule reads:
//
//	pass->reserved,local
//	pass:udp:67-68,137-138,1900,5353
//	tcp
//
// They let the traffic to the blocks of addresses reserved by the IANA and to the machine itself through, then the UDP traffic a machine needs to find its way around the local network, which has no business on the other side of a proxy: 67 and 68 of DHCP, 137 and 138 of NetBIOS, 1900 of SSDP and 5353 of mDNS; and capture every other TCP connection.
// The reserved blocks are such as 10.0.0.0/8, 127.0.0.0/8, 192.168.0.0/16, fc00::/7 and fe80::/10; the NAT64 prefix 64:ff9b::/96 is not among them: an IPv6-only network reaches the IPv4 Internet through it.
// Each call returns rules of its own.
func DefaultRules() []Rule {
	return rule.Defaults()
}

// RuleName returns the Name of the rule that captured the flow of ctx, the ctx Serve hands the handler the flow with; empty when the rule has none.
// A handler may serve the flows of its rules each in their own way: those of a rule named office through a proxy of the office, say.
func RuleName(ctx context.Context) string {
	return rule.NameOf(ctx)
}

// Decide returns what cfg does with t, by its rules and the sets they name: the Action of the first rule that matches it, ActionPass when none does. A set cfg has not matches nothing.
func (cfg Config) Decide(t Traffic) Action {
	return rule.Decide(cfg.Rules, cfg.Sets, t)
}
