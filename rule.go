package tproxy

import (
	"context"

	"github.com/wzshiming/netflow/rule"
)

// Network is the network of the traffic a Rule matches: TCP, UDP, or AnyNetwork for both.
type Network = rule.Network

// The networks.
const (
	AnyNetwork = rule.AnyNetwork
	TCP        = rule.TCP
	UDP        = rule.UDP
)

// Action is what a Rule does with the traffic it matches: ActionCapture, ActionPass or ActionReject.
type Action = rule.Action

// The actions.
const (
	// ActionCapture redirects the traffic to the Capture, which hands it to the handler. It is the zero Action.
	ActionCapture = rule.Capture
	// ActionPass lets the traffic reach its destination.
	ActionPass = rule.Pass
	// ActionReject refuses the traffic. A rule that tells the traffic by nothing the client sends, by no Protocol and no Domains, is left to the backend: the system refuses the TCP connections before they reach the proxy, at once, with an ICMP port unreachable message on Linux and a reset on macOS and Windows, and drops the UDP datagrams, as the Capture does. Any other rule has the traffic captured, and the Capture resets its TCP connections and drops its UDP datagrams once it tells the traffic matches, instead of handing them to the handler.
	ActionReject = rule.Reject
)

// Protocol is the protocol of the traffic a Rule matches, which the Capture tells by what the client sends first: one of the protocols, ProtocolUnknown for none of them, or AnyProtocol for every protocol.
type Protocol = rule.Protocol

// The protocols.
const (
	AnyProtocol = rule.AnyProtocol
	// ProtocolTLS is TLS over TCP, as HTTPS is.
	ProtocolTLS = rule.TLS
	// ProtocolHTTP is HTTP/1 over TCP.
	ProtocolHTTP = rule.HTTP
	// ProtocolHTTP2 is HTTP/2 over TCP without TLS.
	ProtocolHTTP2 = rule.HTTP2
	// ProtocolSSH is SSH over TCP.
	ProtocolSSH = rule.SSH
	// ProtocolSOCKS4 is SOCKS4 over TCP.
	ProtocolSOCKS4 = rule.SOCKS4
	// ProtocolSOCKS5 is SOCKS5 over TCP.
	ProtocolSOCKS5 = rule.SOCKS5
	// ProtocolQUIC is QUIC over UDP, as HTTP/3 is.
	ProtocolQUIC = rule.QUIC
	// ProtocolUnknown is the protocol of the traffic of TCP or of UDP the capture read and told none of the others by: a client that sends what none of them starts with, or nothing within the timeout. It matches no traffic the capture did not read.
	ProtocolUnknown = rule.Unknown
)

// PortRange is the range of ports from First to Last, both included, from 1 to 65535.
type PortRange = rule.PortRange

// Rule decides what becomes of the outgoing traffic it matches: the connections or the datagrams of Network, and of Protocol, to a destination port of Ports, sent to a destination of Destinations, to a domain of Domains or, with Local, to an address of the machine itself, from a source port of SourcePorts and from a source of Sources.
// Its Action captures that traffic, lets it through or rejects it. The rules of a Config are evaluated in order, see Config.Rules.
// ParseRule reads a Rule from its text, which String writes.
type Rule = rule.Rule

// Sets are named sets of networks, which a Rule matches the destinations of by their names among its Sets, as "tcp->@office" does the set office, and the sources of by their names among its SourceSets, as "tcp<-@office" does: the sets of Config.Sets.
// A name is made of lower-case letters, digits, "-" and "_", and starts with a letter, as the Name of a Rule; a rule names a set with "@" before its name, as "@office". A name is none of the words of the rules, pass, capture, reject, tcp, udp, a protocol, local or reserved. Reserved is a set every Sets has, which none can define again; "local" is the word of Rule.Local and no set either.
// A set names the networks once for every rule that needs them, and Capture.Update changes them in every one of those rules at once.
type Sets = rule.Sets

// Reserved is the name of the set of the blocks of addresses reserved by the IANA, such as 10.0.0.0/8, 127.0.0.0/8, 192.168.0.0/16, fc00::/7 and fe80::/10, which every Sets has.
// The NAT64 prefix 64:ff9b::/96 is not among them: an IPv6-only network reaches the IPv4 Internet through it.
const Reserved = rule.Reserved

// Traffic is the traffic a Rule is matched against, see Rule.Matches and Config.Decide.
type Traffic = rule.Traffic

// ParseRule reads a Rule from its text: the Name of a capture rule and "=", if it has one, then its head, followed by "->" and the destinations of the rule, if it has any, and by "<-" and its sources, if it has any.
//
// The head is made of words, each optional, joined by ":": "pass" for a rule that lets the traffic through, "reject" for one that refuses it, resetting a TCP connection and dropping the UDP datagrams, or "capture" for one that captures it, the default; then the network, "tcp" or "udp", both without it, or the protocol, which names its network as well: "tls", "http", "http2", "ssh", "socks4" and "socks5" of TCP, "quic" of UDP.
// The protocol "unknown" is that of the traffic none of the others tells, of both networks, after the network for one of them, as "tcp:unknown"; it matches the traffic the capture read and found none of the others in, never the traffic it did not read.
// The words are in lower case.
//
// The destinations are items separated by ",", which reads "or": networks, domains, ports, or networks and domains with their port.
// A network is written such as "10.0.0.0/8" or "2001:db8::/32", or as an address, such as "192.0.2.1" or "2001:db8::1", or names a set after "@", see Sets, "@reserved" among them for the blocks of addresses reserved by the IANA, or is "@local" for the addresses of the machine itself.
// A port is written such as "443", or as a range of ports such as "8000..8999". A network with its port is written with the port after ":", the network in brackets when it is of IPv6: "192.0.2.1:53", "10.0.0.0/8:8000..8999", "[2001:db8::1]:53", "[2001:db8::/32]:443", "@lan:443"; "2001:db8::1:53" is an address of IPv6 without a port.
// The rule matches the traffic to one of its networks, every destination without them, and to one of its ports, every port without them: every network with every port. Networks with their port are written for every one of their networks with every one of their ports, "10.0.0.0/8:80,10.0.0.0/8:443,@lan:80,@lan:443", and other pairs, such as "10.0.0.0/8:80,@lan:443", are written as two rules; networks and ports are not written alone among them.
// A domain is written in lower case without a trailing dot, such as "example.com", which matches that domain alone, or "localhost" and "nas", of one label, and "*" in it matches any characters, dots included: "*.example.com" matches every domain under example.com, which a rule matches with "example.com,*.example.com".
// A domain is written as a network is, with its port after ":", "example.com:443", and the rule matches the traffic to one of its networks or to one of its domains.
//
// The protocol and the domain of a flow are found in what its client sends first: the first bytes of a TCP connection tell its protocol, and the domain is the server name of the ClientHello of TLS or of QUIC, or the Host of an HTTP/1 request; nothing tells the domain of another protocol, which a rule of domains does not match by its domains, and a rule of another protocol has no domains.
// The backends match addresses and ports alone: they capture the traffic a rule of a protocol or of domains might match, every destination of its ports for a rule of domains, and the capture accepts it and reads what its client sends first, before it decides by the rules. What the rules let through is then relayed to its destination by the capture itself; what they reject is reset, or closed for UDP. A rule that lets the traffic of a protocol or of domains through captures nothing in its turn.
// A protocol whose server speaks first, such as SMTP, is told unknown once the time Options.SniffTimeout gives passes.
//
// An IPv6 address is written without brackets but before a port and without a zone, an IPv4 one as IPv4, never mapped into IPv6, and a network has no bits set past its length. A network or a set written twice is once, and the ports are kept in the simplest form, "80,81" as "80..81".
//
// The sources are written as the destinations are, of networks and of source ports, "@local" aside: the traffic of the machine comes from its own addresses, which the networks of the sources tell apart.
//
// The networks of a rule are of IPv4 or of IPv6, or both: "0.0.0.0/0" holds every IPv4 address and "::/0" every IPv6 one, which makes a rule of one family.
//
// For example "tcp" captures every TCP connection, "udp->53" the DNS queries to every server, "pass:udp->67,68" lets the DHCP traffic through, "pass->@reserved,@local" the traffic to the reserved addresses and to the machine itself, "tcp->192.0.2.0/24:443,[2001:db8::/32]:443" captures the HTTPS connections to 192.0.2.0/24 and to 2001:db8::/32, "tcp->10.0.0.0/8:8000..8999" the connections to the ports 8000 to 8999 of 10.0.0.0/8, "tcp->::/0" the IPv6 connections alone, "udp->[::1]:53,127.0.0.1:53" the DNS queries to the machine itself, "office=tcp->10.0.0.0/8" the connections to 10.0.0.0/8, which the handler tells by the name office, see RuleName, "tcp<-192.168.1.0/24" the connections from the addresses of the machine in 192.168.1.0/24, and "pass:udp<-5000..5999" lets the datagrams sent from the ports 5000 to 5999 through, "reject:udp->443" refuses QUIC, which leaves the browsers to HTTPS over TCP, as "reject:quic" does without the other datagrams of the port 443, "reject:tls->*.ads.example:443,ads.example:443" refuses the HTTPS connections to ads.example and to the domains under it, and "pass:ssh" lets SSH through, on every port, and "reject:tcp:unknown->443" refuses the connections to the port 443 that are neither TLS nor any other protocol told.
// The text of a rule with destinations or sources has to be quoted in a shell, which reads ">" and "<" as redirections.
func ParseRule(s string) (Rule, error) {
	return rule.Parse(s)
}

// DefaultRules returns the rules of DefaultConfig, in the form ParseRule reads:
//
//	pass->@reserved,@local
//	pass:udp->67..68,137..138,1900,5353
//	tcp
//
// They let the traffic to the blocks of addresses reserved by the IANA and to the machine itself through, then the UDP traffic a machine needs to find its way around the local network, which has no business on the other side of a proxy: 67 and 68 of DHCP, 137 and 138 of NetBIOS, 1900 of SSDP and 5353 of mDNS; and capture every other TCP connection.
// The reserved blocks are such as 10.0.0.0/8, 127.0.0.0/8, 192.168.0.0/16, fc00::/7 and fe80::/10; the NAT64 prefix 64:ff9b::/96 is not among them: an IPv6-only network reaches the IPv4 Internet through it.
// Each call returns rules of its own.
func DefaultRules() []Rule {
	rules := make([]Rule, len(defaultRules))
	for i, text := range defaultRules {
		r, err := rule.Parse(text)
		if err != nil {
			panic(err)
		}
		rules[i] = r
	}
	return rules
}

// defaultRules are the rules of DefaultRules, in the form ParseRule reads.
var defaultRules = []string{
	"pass->@reserved,@local",
	"pass:udp->67..68,137..138,1900,5353",
	"tcp",
}

// RuleName returns the Name of the rule that captured the flow of ctx, the ctx Serve hands the handler the flow with; empty when the rule has none.
// A handler may serve the flows of its rules each in their own way: those of a rule named office through a proxy of the office, say.
func RuleName(ctx context.Context) string {
	return rule.NameOf(ctx)
}

// Decide returns what cfg does with t, by its rules and the sets they name: the Action of the first rule that matches it, ActionPass when none does. A set cfg has not matches nothing. A rule of a Protocol or of Domains matches what t has of them, see Traffic: t without them matches none of its protocol or its domains.
func (cfg Config) Decide(t Traffic) Action {
	return rule.Decide(cfg.Rules, cfg.Sets, t)
}
