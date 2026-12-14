package rule

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/wzshiming/netflow/sniff/protocol"
)

// Protocol is the protocol of the traffic a Rule matches, which the capture tells by the first bytes or the first datagrams the client sends, see Traffic.Protocol: one of package sniff/protocol of netflow, as package sniff tells them.
type Protocol = protocol.Protocol

const (
	// AnyProtocol matches the traffic of every protocol, and the traffic whose protocol is not known.
	AnyProtocol Protocol = ""
	// Unknown is the protocol of the traffic the capture read and told none of the others by: a client that sends what none of them starts with, or nothing within the timeout, as that of a protocol whose server speaks first. It is of TCP and of UDP, and tells no domain.
	Unknown = protocol.Unknown
	// TLS is a TLS connection over TCP: its client sends a ClientHello first, as HTTPS does.
	TLS = protocol.TLS
	// HTTP is an HTTP/1 connection over TCP: its client sends a request first.
	HTTP = protocol.HTTP
	// HTTP2 is an HTTP/2 connection over TCP without TLS, its client sends the preface of HTTP/2 first.
	HTTP2 = protocol.HTTP2
	// SSH is an SSH connection over TCP: its client sends its version first.
	SSH = protocol.SSH
	// SOCKS4 is a SOCKS4 connection over TCP: its client sends a request first.
	SOCKS4 = protocol.SOCKS4
	// SOCKS5 is a SOCKS5 connection over TCP: its client sends a greeting first.
	SOCKS5 = protocol.SOCKS5
	// QUIC is a QUIC connection over UDP: its client sends an Initial packet with a ClientHello first, as HTTP/3 does.
	QUIC = protocol.QUIC
)

// protocols are the protocols a rule names, in the order the rules are written with: the network of their traffic, AnyNetwork for one of both, and whether the capture tells the domain of it.
var protocols = []protocolInfo{
	{TLS, TCP, true},
	{HTTP, TCP, true},
	{HTTP2, TCP, false},
	{SSH, TCP, false},
	{SOCKS4, TCP, false},
	{SOCKS5, TCP, false},
	{QUIC, UDP, true},
	{Unknown, AnyNetwork, false},
}

// protocolInfo is what protocols tell of a protocol.
type protocolInfo struct {
	protocol Protocol
	network  Network
	domain   bool
}

// infoOf returns what protocols tell of p, and whether p is one of them.
func infoOf(p Protocol) (protocolInfo, bool) {
	i := slices.IndexFunc(protocols, func(e protocolInfo) bool { return e.protocol == p })
	if i < 0 {
		return protocolInfo{}, false
	}
	return protocols[i], true
}

// networkOf returns the network of the traffic of p: UDP for QUIC, TCP for the other protocols of one network, AnyNetwork for Unknown, which is of both, AnyProtocol and a protocol that is not one.
func networkOf(p Protocol) Network {
	info, _ := infoOf(p)
	return info.network
}

// protocolMatches reports whether p, the Protocol of a rule, matches the traffic of protocol, see Traffic.Protocol.
func protocolMatches(p, protocol Protocol) bool {
	return p == AnyProtocol || p == protocol
}

// Sniffs reports whether r matches by what the capture finds in the first bytes or datagrams the client sends: a Protocol or Domains, which the backends cannot match, see Kernel.
func (r Rule) Sniffs() bool {
	return r.Protocol != AnyProtocol || len(r.Domains) != 0
}

// Kernel returns the rules the backends install for rules, which match by addresses and ports alone, for the capture to match the rules that sniff in its turn, see Rule.Sniffs: it captures all the traffic the rules capture or reject, and some they let through, which the capture lets through itself.
// A rule that sniffs and captures or rejects is installed without its Protocol, and without its destinations when it has Domains, which may be at every address; one that sniffs and lets the traffic through is left out, the traffic it matches is captured by the rules after it, if they do, and let through by the capture.
func Kernel(rules []Rule) []Rule {
	kept := make([]Rule, 0, len(rules))
	for _, r := range rules {
		if r.Sniffs() {
			if r.Action == Pass {
				continue
			}
			r.Protocol = AnyProtocol
			if len(r.Domains) != 0 {
				r.Destinations, r.Sets, r.Local, r.Domains = nil, nil, false, nil
			}
		}
		kept = append(kept, r)
	}
	return kept
}

// checkProtocol reports why the Protocol of r is not one, or not of its Network.
func (r Rule) checkProtocol() error {
	if r.Protocol == AnyProtocol {
		return nil
	}
	info, ok := infoOf(r.Protocol)
	if !ok {
		return fmt.Errorf("the protocol %q is none of %s", r.Protocol, protocolList(false))
	}
	if info.network != AnyNetwork && r.Network != info.network {
		return fmt.Errorf("the protocol %q is of the network %q, not %q", r.Protocol, info.network, r.Network)
	}
	return nil
}

// checkDomains reports why r matches no traffic by its Domains: the capture tells no domain of its Protocol.
func (r Rule) checkDomains() error {
	if len(r.Domains) == 0 || r.Protocol == AnyProtocol {
		return nil
	}
	if info, ok := infoOf(r.Protocol); !ok || info.domain {
		return nil
	}
	return fmt.Errorf("the protocol %q tells no domain, which a rule of it matches none of: the domain is found in %s alone", r.Protocol, protocolList(true))
}

// protocolList returns the names of protocols, of those whose domain the capture tells with domain, joined by ", ".
func protocolList(domain bool) string {
	var names []string
	for _, e := range protocols {
		if e.domain || !domain {
			names = append(names, string(e.protocol))
		}
	}
	return strings.Join(names, ", ")
}

// isProtocol reports whether s is the name of a protocol of protocols.
func isProtocol(s string) bool {
	_, ok := infoOf(Protocol(s))
	return ok
}

// looksLikeDomain reports whether item is written as a domain rather than as a network, an address or a set: it has none of ":/[]%@", which they have, and its last label is not a number, as that of an IPv4 address and a port are.
func looksLikeDomain(item string) bool {
	if item == "" || strings.ContainsAny(item, ":/[]%@") {
		return false
	}
	last := item[strings.LastIndexByte(item, '.')+1:]
	return !isDigits(last)
}

// CheckDomain reports why pattern is not a domain a rule matches: labels joined by ".", of lower-case letters, digits, "-", "_" and "*", which matches any characters, dots included, the last label not a number.
// "example.com" matches that domain alone, "*.example.com" every domain under it, and "*.example.com" with "example.com" both; "localhost" and "nas" are domains of one label, and "*" matches every domain.
func CheckDomain(pattern string) error {
	switch {
	case strings.HasSuffix(pattern, "."):
		return fmt.Errorf("%q ends with a dot, which a domain is written without: %q", pattern, strings.TrimRight(pattern, "."))
	case strings.HasPrefix(pattern, "."):
		return fmt.Errorf("%q starts with a dot: write %q for the domains under %s, and %q for itself", pattern, "*"+pattern, pattern[1:], pattern[1:])
	case len(pattern) > 253:
		return fmt.Errorf("%q is longer than 253 characters, which no domain is", pattern)
	}
	labels := strings.Split(pattern, ".")
	for _, label := range labels {
		switch {
		case label == "":
			return fmt.Errorf("%q has an empty label", pattern)
		case len(label) > 63:
			return fmt.Errorf("%q has a label longer than 63 characters, which no domain has", pattern)
		}
		if i := strings.IndexFunc(label, func(c rune) bool {
			return !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_' || c == '*')
		}); i >= 0 {
			hint := ""
			if lower := strings.ToLower(pattern); lower != pattern && CheckDomain(lower) == nil {
				hint = fmt.Sprintf(": a domain is matched in lower case, %q", lower)
			}
			return fmt.Errorf("%q has %q, a domain is made of lower-case letters, digits, \"-\", \"_\" and \"*\", which matches any characters%s", pattern, label[i:i+1], hint)
		}
	}
	if isDigits(labels[len(labels)-1]) {
		return fmt.Errorf("%q ends with a number, which no domain does", pattern)
	}
	return nil
}

// matchesDomain reports whether domain, in lower case without a trailing dot, is matched by pattern, whose "*" matches any characters, dots included: that of path.Match, as no domain has a "/", nor a pattern any other character path.Match reads, see CheckDomain.
func matchesDomain(pattern, domain string) bool {
	ok, _ := path.Match(pattern, domain)
	return ok
}

// matchesDomains reports whether domain is matched by one of patterns; no domain is matched by none.
func matchesDomains(patterns []string, domain string) bool {
	return domain != "" && slices.ContainsFunc(patterns, func(p string) bool { return matchesDomain(p, domain) })
}

// domainsCover reports whether patterns match every domain one of later matches. It only reports what it is sure of: a pattern of later covered by one of patterns that is the same, or that is "*" and a suffix later ends with past its own last "*".
func domainsCover(patterns, later []string) bool {
	return !slices.ContainsFunc(later, func(l string) bool {
		return !slices.ContainsFunc(patterns, func(p string) bool { return domainCovers(p, l) })
	})
}

// domainCovers reports whether pattern matches every domain later matches, see domainsCover.
func domainCovers(pattern, later string) bool {
	if pattern == later {
		return true
	}
	suffix, ok := strings.CutPrefix(pattern, "*")
	if !ok || strings.Contains(suffix, "*") {
		return false
	}
	return strings.HasSuffix(later[strings.LastIndexByte(later, '*')+1:], suffix)
}
