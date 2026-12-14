// Package rule is the model of the rules of a capture, which package tproxy exports: what a rule matches, what it does with the traffic, its text, and how a list of them decides.
package rule

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
	"github.com/wzshiming/tproxy/internal/reserved"
)

// Network is the network of the traffic a Rule matches.
type Network string

const (
	// AnyNetwork matches both TCP and UDP.
	AnyNetwork Network = ""
	TCP        Network = "tcp"
	UDP        Network = "udp"
)

// Networks returns the networks n matches, TCP and UDP for AnyNetwork.
func (n Network) Networks() []Network {
	if n == AnyNetwork {
		return []Network{TCP, UDP}
	}
	return []Network{n}
}

// Matches reports whether n matches the traffic of network, TCP or UDP.
func (n Network) Matches(network Network) bool {
	return n == AnyNetwork || n == network
}

// Action is what a Rule does with the traffic it matches.
type Action int

const (
	// Capture redirects the traffic to the capture, which hands it to the handler.
	Capture Action = iota
	// Pass lets the traffic reach its destination.
	Pass
	// Reject refuses the traffic: the backends capture it as they do with Capture, and the capture refuses its flows instead of handing them to the handler, a TCP connection is reset and the UDP datagrams are dropped.
	Reject
)

func (a Action) String() string {
	switch a {
	case Pass:
		return "pass"
	case Reject:
		return "reject"
	}
	return "capture"
}

// Captures reports whether the backends capture the traffic of a, that of Capture and Reject.
func (a Action) Captures() bool {
	return a == Capture || a == Reject
}

// PortRange is the range of ports from First to Last, both included, from 1 to 65535.
type PortRange = spec.PortRange

// Rule decides what becomes of the outgoing traffic it matches: the connections or the datagrams of Network to a destination port of Ports, sent to a destination of Destinations or of the Sets it names or, with Local, to an address of the machine itself, from a source port of SourcePorts and from a source of Sources or of the SourceSets it names.
// The rules of a list are evaluated in order, see Decide.
type Rule struct {
	// Action is what becomes of the traffic the rule matches.
	Action Action
	// Network is the network of the traffic the rule matches, that of its Protocol when it has one.
	Network Network
	// Protocol is the protocol of the traffic the rule matches, every protocol without it, see Traffic.Protocol.
	Protocol Protocol
	// Ports are the destination ports of the traffic the rule matches; empty matches every port.
	Ports []PortRange
	// Destinations are the networks of the destinations the rule matches, IPv4 and IPv6 alike; without them, without Sets, without Domains and without Local the rule matches every destination.
	Destinations []netip.Prefix
	// Domains are the domains of the destinations the rule matches as well, see CheckDomain and Traffic.Domain: "*" matches any characters, dots included.
	Domains []string
	// Sets name sets of networks the rule matches the destinations of as well: the sets of the Config, and Reserved. See Sets.
	Sets []string
	// Local matches the traffic to the addresses of the machine itself as well, whatever they are.
	Local bool
	// SourcePorts are the source ports of the traffic the rule matches; empty matches every port.
	SourcePorts []PortRange
	// Sources are the networks of the sources the rule matches, IPv4 and IPv6 alike; without them and without SourceSets the rule matches every source.
	// The traffic of the machine comes from an address of its own: Sources tell apart the traffic of its interfaces, or of its addresses, on a machine that has more than one.
	Sources []netip.Prefix
	// SourceSets name sets of networks the rule matches the sources of as well, as Sets does the destinations. See Sets.
	SourceSets []string
	// Name, of a capture rule, tells the handler which rule captured a flow, as NameOf returns it from the ctx of the flow; empty names none.
	// It is made of lower-case letters, digits, "-" and "_", starting with a letter, see CheckName, and written before the rule and "=", as "office=tcp->10.0.0.0/8".
	Name string
}

// Traffic is the traffic a Rule is matched against.
type Traffic struct {
	// Network is TCP or UDP.
	Network Network
	// Dst is the destination of the traffic.
	Dst netip.AddrPort
	// Src is the source of the traffic. A rule of Sources matches no traffic whose Src has no valid address, and a rule of SourcePorts none whose Src has port 0.
	Src netip.AddrPort
	// Local tells whether Dst is an address of the machine itself, which Rule.Local matches: the machine knows its addresses, a Rule does not.
	Local bool
	// Domain is the domain the client asked for, in lower case without a trailing dot, which Rule.Domains match: the server name of TLS or QUIC, or the Host of HTTP; empty when it is not known.
	Domain string
	// Protocol is the protocol of the traffic, which Rule.Protocol matches: Unknown when the capture read it and told none, AnyProtocol when it did not read it.
	Protocol Protocol
}

// Matches reports whether r matches t. The Sets of r other than Reserved are not known to it: they match nothing, see Resolve and Decide.
func (r Rule) Matches(t Traffic) bool {
	return r.matches(t, nil)
}

// matches is Matches with the sets of sets known: those it does not have match nothing. It merges nothing and allocates nothing, the prefixes are tried one by one: a list of rules matched many times is a Matcher.
func (r Rule) matches(t Traffic, sets Sets) bool {
	if !r.Network.Matches(t.Network) || !matchesPort(r.Ports, t.Dst.Port()) || !matchesPort(r.SourcePorts, t.Src.Port()) {
		return false
	}
	if !r.AnySource() && !inNetworks(r.Sources, r.SourceSets, sets, t.Src.Addr().Unmap()) {
		return false
	}
	if !r.Protocol.Matches(t.Protocol) {
		return false
	}
	if r.AnyDestination() || (r.Local && t.Local) || matchesDomains(r.Domains, t.Domain) {
		return true
	}
	return inNetworks(r.Destinations, r.Sets, sets, t.Dst.Addr().Unmap())
}

// inNetworks reports whether addr, which is unmapped, is in one of networks or of the sets named, those of sets and Reserved.
func inNetworks(networks []netip.Prefix, names []string, sets Sets, addr netip.Addr) bool {
	if containsAddr(networks, addr) {
		return true
	}
	for _, name := range names {
		set := sets[name]
		if name == Reserved {
			set = reservedPrefixes
		}
		if containsAddr(set, addr) {
			return true
		}
	}
	return false
}

// matchesPort reports whether port is one of ports, every port when there is none.
func matchesPort(ports []PortRange, port uint16) bool {
	return len(ports) == 0 || slices.ContainsFunc(ports, func(p PortRange) bool { return p.Contains(port) })
}

// containsAddr reports whether addr, which is unmapped, is in one of dsts, those of IPv4 mapped into IPv6 taken for IPv4, as destinationSet takes them: a prefix that set leaves out holds nothing.
func containsAddr(dsts []netip.Prefix, addr netip.Addr) bool {
	for _, p := range dsts {
		if p, ok := cidr.Unmap(p); ok && p.Contains(addr) {
			return true
		}
	}
	return false
}

// reservedPrefixes are the networks of Reserved, parsed once; they are only read.
var reservedPrefixes = reserved.Prefixes()

// destinationSet returns the set of the addresses of dsts, those of IPv4 mapped into IPv6 taken for IPv4, and whether it holds every prefix of dsts: a prefix of mapped addresses shorter than /96, which is not all IPv4, and an invalid one are left out of it.
func destinationSet(dsts []netip.Prefix) (netset.Prefixes, bool) {
	unmapped := make([]netip.Prefix, 0, len(dsts))
	whole := true
	for _, p := range dsts {
		if p, ok := cidr.Unmap(p); ok && p.IsValid() {
			unmapped = append(unmapped, p)
		} else {
			whole = false
		}
	}
	return netset.PrefixesOf(unmapped...), whole
}

// AnyDestination reports whether r matches the traffic to every destination: it has no Destinations, no Sets, no Domains and no Local.
func (r Rule) AnyDestination() bool {
	return len(r.Destinations) == 0 && len(r.Sets) == 0 && len(r.Domains) == 0 && !r.Local
}

// AnySource reports whether r matches the traffic from every source address: it has no Sources and no SourceSets.
func (r Rule) AnySource() bool {
	return len(r.Sources) == 0 && len(r.SourceSets) == 0
}

// Local is the name of the addresses of the machine itself among the destinations of a rule, "@local", which Rule.Local matches; no set is named so.
const Local = "local"

// Reserved is the set every Sets has: the blocks of addresses reserved by the IANA, such as 10.0.0.0/8, 127.0.0.0/8, 192.168.0.0/16, fc00::/7 and fe80::/10.
const Reserved = "reserved"

// Sets are named sets of networks, which the rules match the destinations of by their names, as "tcp->@lan" does the set lan, and the sources, as "tcp<-@lan" does.
//
// A name is a name of the rules, see CheckName: Reserved is a set of every Sets, which no Sets can name again, and "local" is the name of Rule.Local, "@local".
type Sets map[string][]netip.Prefix

// Check reports why s cannot be the sets of rules: a name that is not one, see CheckName, Reserved and "local" among them, a set without networks, which would make the rules that name it alone match every destination, or a network that is not one, such as one of IPv4-mapped addresses and more, which matches no traffic.
func (s Sets) Check() error {
	for _, name := range slices.Sorted(maps.Keys(s)) {
		if err := CheckName(name); err != nil {
			return fmt.Errorf("the set %q cannot be defined: %w", name, err)
		}
		if len(s[name]) == 0 {
			return fmt.Errorf("the set %q has no networks", name)
		}
		for _, p := range s[name] {
			if !p.IsValid() {
				return fmt.Errorf("the set %q has %s, which is no network", name, p)
			}
			if _, ok := cidr.Unmap(p); !ok {
				return fmt.Errorf("the set %q has %s, IPv4-mapped addresses and more, which is no network of a rule: an IPv4-mapped network is /96 or longer", name, p)
			}
		}
	}
	return nil
}

// Resolve returns the rules with the networks of the sets they name among their Destinations, and no Sets: the sets of sets, and Reserved. It fails on a set sets does not have.
func Resolve(rules []Rule, sets Sets) ([]Rule, error) {
	resolved := make([]Rule, len(rules))
	for i, r := range rules {
		var err error
		if resolved[i], err = resolve(r, sets); err != nil {
			return nil, fmt.Errorf("tproxy: rule %d %q: %w", i+1, r, err)
		}
	}
	return resolved, nil
}

// resolve is Resolve of one rule: the networks of its Sets go among its Destinations, and those of its SourceSets among its Sources. The networks of a set sets does not have are left out, and the error says so.
func resolve(r Rule, sets Sets) (Rule, error) {
	var missing []string
	r.Destinations, missing = resolveSets(r.Destinations, r.Sets, sets, missing)
	r.Sources, missing = resolveSets(r.Sources, r.SourceSets, sets, missing)
	r.Sets, r.SourceSets = nil, nil
	if len(missing) != 0 {
		return r, fmt.Errorf("no set is named %q", missing)
	}
	return r, nil
}

// resolveSets returns networks with those of the sets named, of sets and Reserved, after them, and missing with the names sets does not have after it.
func resolveSets(networks []netip.Prefix, names []string, sets Sets, missing []string) ([]netip.Prefix, []string) {
	if len(names) == 0 {
		return networks, missing
	}
	networks = slices.Clone(networks)
	for _, name := range names {
		if name == Reserved {
			networks = append(networks, reservedPrefixes...)
			continue
		}
		set, ok := sets[name]
		if !ok {
			missing = append(missing, name)
			continue
		}
		networks = append(networks, set...)
	}
	return networks, missing
}

// Single returns the port of a rule that matches one port and nothing else, 0 for any other rule, see spec.Rule.Single.
func (r Rule) Single() uint16 {
	return spec.Rule{Ports: r.Ports}.Single()
}

// First returns the first of the rules that matches t, and whether one does.
func First(rules []Rule, t Traffic) (Rule, bool) {
	for _, r := range rules {
		if r.Matches(t) {
			return r, true
		}
	}
	return Rule{}, false
}

// Decide returns what the rules do with t, the sets they name those of sets: the Action of the first rule that matches it, Pass when none does. A set sets does not have matches nothing.
func Decide(rules []Rule, sets Sets, t Traffic) Action {
	for _, r := range rules {
		if r.matches(t, sets) {
			return r.Action
		}
	}
	return Pass
}

type nameKey struct{}

// WithName returns ctx carrying the Name of the rule that captured its flow.
func WithName(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, nameKey{}, name)
}

// NameOf returns the Name of the rule that captured the flow of ctx, empty when it has none.
func NameOf(ctx context.Context) string {
	name, _ := ctx.Value(nameKey{}).(string)
	return name
}

// Captures reports whether the backends capture traffic of network, TCP or UDP, for a rule, see Action.Captures.
func Captures(rules []Rule, network Network) bool {
	return slices.ContainsFunc(rules, func(r Rule) bool { return r.Action.Captures() && r.Network.Matches(network) })
}

// Check reports why the rules cannot be installed with sets: sets that are invalid, a rule that is invalid or names a set sets does not have, one that is never reached because an earlier rule matches all of its traffic, such as tcp->443 after tcp, or rules that capture nothing.
func Check(rules []Rule, sets Sets) error {
	if err := sets.Check(); err != nil {
		return fmt.Errorf("tproxy: %w", err)
	}
	for i, r := range rules {
		if err := r.check(); err != nil {
			return fmt.Errorf("tproxy: rule %d: %w", i+1, err)
		}
	}
	resolved, err := Resolve(rules, sets)
	if err != nil {
		return err
	}
	for i, r := range resolved {
		for j, earlier := range resolved[:i] {
			if earlier.covers(r) {
				r, earlier = rules[i], rules[j]
				return fmt.Errorf("tproxy: rule %d %q is never reached, rule %d %q before it matches all of its traffic", i+1, r, j+1, earlier)
			}
		}
	}
	if !slices.ContainsFunc(rules, func(r Rule) bool { return r.Action.Captures() }) {
		return errors.New("tproxy: no rule captures or rejects any traffic")
	}
	return nil
}

// check reports why r is invalid.
func (r Rule) check() error {
	if r.Action != Capture && r.Action != Pass && r.Action != Reject {
		return fmt.Errorf("the action %d is none of capture, pass and reject", r.Action)
	}
	if r.Network != AnyNetwork && r.Network != TCP && r.Network != UDP {
		return fmt.Errorf("the network %q is neither %q nor %q", r.Network, TCP, UDP)
	}
	if err := r.checkProtocol(); err != nil {
		return err
	}
	if err := r.checkDomains(); err != nil {
		return err
	}
	for _, d := range r.Domains {
		if err := CheckDomain(d); err != nil {
			return fmt.Errorf("the domain %w", err)
		}
	}
	for _, p := range r.Ports {
		if p.First == 0 || !p.IsValid() {
			return fmt.Errorf("the ports %d-%d are no range of ports from 1 to 65535", p.First, p.Last)
		}
	}
	for _, p := range r.SourcePorts {
		if p.First == 0 || !p.IsValid() {
			return fmt.Errorf("the source ports %d-%d are no range of ports from 1 to 65535", p.First, p.Last)
		}
	}
	for _, p := range r.Destinations {
		if !p.IsValid() {
			return fmt.Errorf("the destination %s is no network", p)
		}
	}
	for _, p := range r.Sources {
		if !p.IsValid() {
			return fmt.Errorf("the source %s is no network", p)
		}
	}
	for _, name := range slices.Concat(r.Sets, r.SourceSets) {
		if err := CheckName(name); err != nil && name != Reserved {
			return fmt.Errorf("the set %q: %w", name, err)
		}
	}
	return r.checkName()
}

// checkName reports why the Name of r is not one.
func (r Rule) checkName() error {
	if r.Name == "" {
		return nil
	}
	if r.Action != Capture {
		return fmt.Errorf("the name %q is of a %s rule, which hands no flow over", r.Name, r.Action)
	}
	return CheckName(r.Name)
}

// CheckName reports why name is not the name of a rule or of a set: a name is made of lower-case letters, digits, "-" and "_", and starts with a letter, as the words of the rules are, and is none of those words, pass, capture, reject, tcp, udp, the protocols, local and reserved, which it would read as.
func CheckName(name string) error {
	if !isName(name) {
		return fmt.Errorf("the name %q is not made of lower-case letters, digits, \"-\" and \"_\", starting with a letter%s", name, lowerHint(name))
	}
	if isWord(name) {
		return fmt.Errorf("the name %q is a word of the rules", name)
	}
	return nil
}

// isName reports whether s is written as a name, see CheckName, or as a word of the rules.
func isName(s string) bool {
	return s != "" && 'a' <= s[0] && s[0] <= 'z' && !strings.ContainsFunc(s, func(c rune) bool {
		return !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_')
	})
}

// isWord reports whether s is a word of the rules.
func isWord(s string) bool {
	switch s {
	case Pass.String(), Capture.String(), Reject.String(), string(TCP), string(UDP), Local, Reserved:
		return true
	}
	return isProtocol(s)
}

// lowerHint is what an error about s adds when s, in lower case, is a word or a name of the rules: they are in lower case. Empty otherwise.
func lowerHint(s string) string {
	if lower := strings.ToLower(s); lower != s && isName(lower) {
		return fmt.Sprintf(": the words and the names of the rules are in lower case, %q", lower)
	}
	return ""
}

// covers reports whether r matches all the traffic that later matches, which is then never reached; both are resolved, see Resolve. It only reports what it is sure of: destinations of both families that cover all of them together are not taken for every destination.
func (r Rule) covers(later Rule) bool {
	if r.Network != AnyNetwork && r.Network != later.Network {
		return false
	}
	if !portsCover(r.Ports, later.Ports) || !portsCover(r.SourcePorts, later.SourcePorts) {
		return false
	}
	if len(r.Sources) != 0 && (len(later.Sources) == 0 || !networksCover(r.Sources, later.Sources)) {
		return false
	}
	if !r.Protocol.Matches(later.Protocol) {
		return false
	}
	if r.AnyDestination() {
		return true
	}
	if later.AnyDestination() || (later.Local && !r.Local) || !domainsCover(r.Domains, later.Domains) {
		return false
	}
	return networksCover(r.Destinations, later.Destinations)
}

// portsCover reports whether ports hold every port of later, empty ports holding every port.
func portsCover(ports, later []PortRange) bool {
	return len(ports) == 0 || len(later) != 0 && netset.PortsOf(later...).Difference(netset.PortsOf(ports...)).IsEmpty()
}

// networksCover reports whether networks hold every address of later.
func networksCover(networks, later []netip.Prefix) bool {
	set, _ := destinationSet(networks)
	laterSet, whole := destinationSet(later)
	return whole && laterSet.Difference(set).IsEmpty()
}

// Of returns the rules, which are resolved, see Resolve, for the traffic of family: the destinations and the sources of each rule are those of the family, in the simplest form of a netset.Prefixes, the IPv4 ones mapped into IPv6 taken for IPv4; a rule of destinations or of sources of the other family alone, which matches no traffic of family, is left out, and so are the rules after one that matches all of it, which none of its traffic reaches.
func Of(rules []Rule, family spec.Family) []Rule {
	all := netset.PrefixesOf(netip.MustParsePrefix("::/0"))
	if family == spec.IPv4 {
		all = netset.PrefixesOf(netip.MustParsePrefix("0.0.0.0/0"))
	}
	kept := make([]Rule, 0, len(rules))
	for _, r := range rules {
		set, _ := destinationSet(r.Destinations)
		dsts := set.Intersection(all).Prefixes()
		if len(r.Destinations) != 0 && len(dsts) == 0 && !r.Local && len(r.Domains) == 0 {
			continue
		}
		set, _ = destinationSet(r.Sources)
		srcs := set.Intersection(all).Prefixes()
		if len(r.Sources) != 0 && len(srcs) == 0 {
			continue
		}
		r.Destinations, r.Sources = dsts, srcs
		kept = append(kept, r)
		if r.Network == AnyNetwork && r.Protocol == AnyProtocol && len(r.Ports) == 0 && len(r.SourcePorts) == 0 && everyAddr(dsts) && (len(srcs) == 0 || everyAddr(srcs)) {
			break
		}
	}
	return kept
}

// everyAddr reports whether one of networks holds every address of its family.
func everyAddr(networks []netip.Prefix) bool {
	return slices.ContainsFunc(networks, func(p netip.Prefix) bool { return p.Bits() == 0 })
}

// defaults are the default rules in the form Parse reads: they let the traffic to the blocks of addresses reserved by the IANA and to the machine itself through, then the UDP traffic a machine needs to find its way around the local network: 67 and 68 of DHCP, 137 and 138 of NetBIOS, 1900 of SSDP and 5353 of mDNS, which has no business on the other side of a proxy; and capture every other TCP connection.
var defaults = []string{
	"pass->@reserved,@local",
	"pass:udp->67..68,137..138,1900,5353",
	"tcp",
}

// Defaults returns the default rules, see defaults. Each call returns rules of its own.
func Defaults() []Rule {
	rules := make([]Rule, len(defaults))
	for i, s := range defaults {
		r, err := Parse(s)
		if err != nil {
			panic(err)
		}
		rules[i] = r
	}
	return rules
}

// String returns r in the form Parse reads.
func (r Rule) String() string {
	parts := []string{}
	if r.Action != Capture {
		parts = append(parts, r.Action.String())
	}
	// A protocol names its network, but that of both, Unknown, follows one.
	if r.Network != r.Protocol.Network() {
		parts = append(parts, string(r.Network))
	}
	if r.Protocol != AnyProtocol {
		parts = append(parts, string(r.Protocol))
	}
	if len(parts) == 0 {
		parts = append(parts, Capture.String())
	}
	s := strings.Join(parts, ":")
	var dsts []string
	for _, p := range r.Destinations {
		dsts = append(dsts, networkString(p))
	}
	dsts = append(dsts, r.Domains...)
	for _, name := range r.Sets {
		dsts = append(dsts, "@"+name)
	}
	if r.Local {
		dsts = append(dsts, "@"+Local)
	}
	if e := endsString(dsts, r.Ports); e != "" {
		s += "->" + e
	}
	var srcs []string
	for _, p := range r.Sources {
		srcs = append(srcs, networkString(p))
	}
	for _, name := range r.SourceSets {
		srcs = append(srcs, "@"+name)
	}
	if e := endsString(srcs, r.SourcePorts); e != "" {
		s += "<-" + e
	}
	if r.Name != "" {
		s = r.Name + "=" + s
	}
	return s
}

// networkString returns p in the form Parse reads: an address alone without its length, and a network of IPv4 addresses mapped into IPv6 as the IPv4 one.
func networkString(p netip.Prefix) string {
	if v4, ok := cidr.Unmap(p); ok && p.IsValid() {
		p = v4
	}
	if p.IsValid() && p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// portString returns p in the form Parse reads: a port, or a range of ports joined by "..".
func portString(p PortRange) string {
	if p.First == p.Last {
		return strconv.Itoa(int(p.First))
	}
	return strconv.Itoa(int(p.First)) + ".." + strconv.Itoa(int(p.Last))
}

// endsString returns the destinations or the sources of a rule in the form Parse reads: the networks, the ports, or every network with every port.
func endsString(networks []string, ports []PortRange) string {
	texts := portStrings(ports)
	if len(networks) == 0 || len(texts) == 0 {
		return strings.Join(append(networks, texts...), ",")
	}
	return withPorts(networks, texts)
}

// portStrings returns ports in the form Parse reads, see portString.
func portStrings(ports []PortRange) []string {
	texts := make([]string, len(ports))
	for i, p := range ports {
		texts[i] = portString(p)
	}
	return texts
}

// withPorts returns every network with every port after ":", joined by ",": the network in brackets when it is of IPv6.
func withPorts(networks, ports []string) string {
	var items []string
	for _, n := range networks {
		for _, p := range ports {
			items = append(items, net.JoinHostPort(n, p))
		}
	}
	return strings.Join(items, ",")
}

// Parse reads a Rule from its text: the Name of a capture rule and "=", if it has one, then its head, followed by "->" and the destinations of the rule, if it has any, and by "<-" and its sources, if it has any.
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
// A protocol whose server speaks first, such as SMTP, is told unknown once the timeout of the capture passes.
//
// An IPv6 address is written without brackets but before a port and without a zone, an IPv4 one as IPv4, never mapped into IPv6, and a network has no bits set past its length. A network or a set written twice is once, and the ports are kept in the simplest form, "80,81" as "80..81".
//
// The sources are written as the destinations are, of networks and of source ports, "@local" aside: the traffic of the machine comes from its own addresses, which the networks of the sources tell apart.
//
// The networks of a rule are of IPv4 or of IPv6, or both: "0.0.0.0/0" holds every IPv4 address and "::/0" every IPv6 one, which makes a rule of one family.
//
// For example "tcp" captures every TCP connection, "udp->53" the DNS queries to every server, "pass:udp->67,68" lets the DHCP traffic through, "pass->@reserved,@local" the traffic to the reserved addresses and to the machine itself, "tcp->192.0.2.0/24:443,[2001:db8::/32]:443" captures the HTTPS connections to 192.0.2.0/24 and to 2001:db8::/32, "tcp->10.0.0.0/8:8000..8999" the connections to the ports 8000 to 8999 of 10.0.0.0/8, "tcp->::/0" the IPv6 connections alone, "udp->[::1]:53,127.0.0.1:53" the DNS queries to the machine itself, "office=tcp->10.0.0.0/8" the connections to 10.0.0.0/8, which the handler tells by the name office, "tcp<-192.168.1.0/24" the connections from the addresses of the machine in 192.168.1.0/24, and "pass:udp<-5000..5999" lets the datagrams sent from the ports 5000 to 5999 through, "reject:udp->443" refuses QUIC, which leaves the browsers to HTTPS over TCP, as "reject:quic" does without the other datagrams of the port 443, "reject:tls->*.ads.example:443,ads.example:443" refuses the HTTPS connections to ads.example and to the domains under it, and "pass:ssh" lets SSH through, on every port, and "reject:tcp:unknown->443" refuses the connections to the port 443 that are neither TLS nor any other protocol told.
func Parse(s string) (Rule, error) {
	var r Rule
	body := s
	if name, rest, ok := strings.Cut(s, "="); ok {
		if r.Name = strings.TrimSpace(name); r.Name == "" {
			return Rule{}, fmt.Errorf("rule %q: the name before \"=\" is empty, leave \"=\" out for a rule without one", s)
		}
		body = rest
	}
	if strings.TrimSpace(body) == "" {
		return Rule{}, fmt.Errorf("rule %q is empty: \"capture\" is the rule that captures all the traffic", s)
	}
	if err := r.parse(body); err != nil {
		return Rule{}, fmt.Errorf("rule %q: %w", s, err)
	}
	return r, nil
}

// parse reads the head, the destinations and the sources of r from body, the text of a rule after its name, see Parse.
func (r *Rule) parse(body string) error {
	text, srcs, hasSrcs := strings.Cut(body, "<-")
	if hasSrcs {
		if strings.Contains(srcs, "->") {
			return errors.New("the destinations after \"->\" come before the sources after \"<-\"")
		}
		if err := r.parseEnds(srcs, false); err != nil {
			return err
		}
	}
	text, dsts, hasDsts := strings.Cut(text, "->")
	if i := strings.IndexAny(text, "@<>"); i >= 0 {
		return fmt.Errorf("unexpected %q, the destinations follow \"->\" and the sources \"<-\"", text[i:i+1])
	}
	if err := r.parseHead(text); err != nil {
		return err
	}
	if hasDsts {
		if err := r.parseEnds(dsts, true); err != nil {
			return err
		}
		if err := r.checkDomains(); err != nil {
			return err
		}
	}
	return r.checkName()
}

// parseHead reads the action and the network of r, the head of a rule before its destinations, see Parse.
func (r *Rule) parseHead(head string) error {
	if head == "" {
		return nil
	}
	fields := strings.Split(head, ":")
	for i := range fields {
		fields[i] = strings.TrimSpace(fields[i])
	}
	if action, ok := parseAction(fields[0]); ok {
		r.Action, fields = action, fields[1:]
	}
	// A protocol of both networks, as Unknown, may follow one; another names its own.
	ofBoth := func(field string) bool { return isProtocol(field) && Protocol(field).Network() == AnyNetwork }
	if len(fields) != 0 && isNetwork(fields[0]) {
		r.Network, fields = Network(fields[0]), fields[1:]
		if len(fields) != 0 && ofBoth(fields[0]) {
			r.Protocol, fields = Protocol(fields[0]), fields[1:]
		}
	} else if len(fields) != 0 && isProtocol(fields[0]) {
		r.Protocol, fields = Protocol(fields[0]), fields[1:]
		r.Network = r.Protocol.Network()
	}
	if len(fields) == 0 {
		return nil
	}
	_, isAction := parseAction(fields[0])
	switch field := fields[0]; {
	case field == "":
		return errors.New("nothing follows \":\", which joins the action to the network or the protocol")
	case isAction:
		return fmt.Errorf("%q has to be the first word", field)
	case ofBoth(field) && Protocol(field) == r.Protocol:
		return fmt.Errorf("the protocol %q comes once", field)
	case ofBoth(field):
		return fmt.Errorf("the protocol %q comes after the network, not after the protocol %q", field, r.Protocol)
	case isProtocol(field):
		return fmt.Errorf("the protocol %q is of %s, which it names alone: %q", field, Protocol(field).Network(), field)
	case isNetwork(field) && r.Protocol != AnyProtocol && r.Protocol.Network() == AnyNetwork:
		return fmt.Errorf("the network %q comes before the protocol %q: %q", field, r.Protocol, field+":"+string(r.Protocol))
	case isNetwork(field):
		return fmt.Errorf("the network %q comes once, after the action", field)
	default:
		return fmt.Errorf("unknown %q, the head of a rule is the action, capture, pass or reject, then the network, tcp or udp, or the protocol, %s, each optional and in lower case%s", field, protocolList(false), lowerHint(field))
	}
}

// parseAction returns the action s names, and whether it names one.
func parseAction(s string) (Action, bool) {
	for _, a := range []Action{Capture, Pass, Reject} {
		if s == a.String() {
			return a, true
		}
	}
	return Capture, false
}

// isNetwork reports whether s names a network, tcp or udp.
func isNetwork(s string) bool {
	return Network(s) == TCP || Network(s) == UDP
}

// parseEnds reads the destinations of r, those after "->", or, with dst false, its sources, those after "<-", see Parse.
func (r *Rule) parseEnds(text string, dst bool) error {
	side, arrow, kind, networks, sets, ports, others := "source", "<-", "source ", &r.Sources, &r.SourceSets, &r.SourcePorts, "nor @reserved or a set"
	if dst {
		side, arrow, kind, networks, sets, ports, others = "destination", "->", "", &r.Destinations, &r.Sets, &r.Ports, "nor a domain, nor @local, @reserved or a set"
	}
	e, err := splitEnds(text, side, arrow)
	if err != nil {
		return err
	}
	for _, item := range e.networks {
		switch name, isSet := strings.CutPrefix(item, "@"); {
		case isSet && name == Local && dst:
			r.Local = true
		case isSet && name == Local:
			return errors.New("\"@local\" is no source, the traffic of the machine comes from its own addresses: name the networks of those it is from")
		case isSet:
			if err := checkSetName(name); err != nil {
				return fmt.Errorf("%s %q: %w", side, item, err)
			}
			*sets = appendNew(*sets, name)
		case looksLikeDomain(item) && dst:
			if err := checkDomainItem(item); err != nil {
				return fmt.Errorf("destination %w", err)
			}
			r.Domains = appendNew(r.Domains, item)
		case looksLikeDomain(item):
			return fmt.Errorf("source %q is a domain, which a rule matches among its destinations alone", item)
		default:
			p, err := ParseNetwork(item)
			if errors.Is(err, errNotNetwork) {
				return fmt.Errorf("%s %q is neither a network nor an address, %s, nor a port or a range of ports", side, item, others)
			} else if err != nil {
				return fmt.Errorf("%s %w", side, err)
			}
			*networks = appendNew(*networks, p)
		}
	}
	*ports, err = parsePorts(e.ports, kind)
	return err
}

// appendNew returns s with v appended, unless s has it already.
func appendNew[T comparable](s []T, v T) []T {
	if slices.Contains(s, v) {
		return s
	}
	return append(s, v)
}

// checkSetName reports why name, written after "@", names no set: Reserved, or a name of the rules, see CheckName.
func checkSetName(name string) error {
	if name == Reserved {
		return nil
	}
	if err := CheckName(name); err != nil {
		return fmt.Errorf("no set is named so: %w", err)
	}
	return nil
}

// checkDomainItem reports why item, among the destinations, is no domain: see CheckDomain; "local" and "reserved" are the sets @local and @reserved, which a domain is not taken for.
func checkDomainItem(item string) error {
	if lower := strings.ToLower(item); lower == Local || lower == Reserved {
		return fmt.Errorf("%q is no domain a rule matches: the set of %s is written %q", item, map[string]string{Local: "the addresses of the machine", Reserved: "the reserved blocks"}[lower], "@"+lower)
	}
	return CheckDomain(item)
}

// ends are the items of the destinations or of the sources of a rule: its networks and its ports, every one of them matched with every one of the others.
type ends struct{ networks, ports []string }

// splitEnds reads text, the destinations or the sources of a rule after arrow, see Parse: items joined by ",", which are networks, ports, or networks with their port after ":".
// The networks with their port are the networks and the ports of a rule when they are every network with every port, which a rule matches: "10.0.0.0/8:80,10.0.0.0/8:443" and not "10.0.0.0/8:80,192.0.2.1:443", which is two rules.
func splitEnds(text, side, arrow string) (ends, error) {
	var networks, ports, order []string
	withPort := map[string][]string{}
	for _, item := range strings.Split(text, ",") {
		item = strings.TrimSpace(item)
		network, port, hasPort, err := cutPort(item)
		switch {
		case err != nil:
			return ends{}, fmt.Errorf("%s %w", side, err)
		case item == "":
			return ends{}, fmt.Errorf("a %s after %q is empty, leave the %ss out for every %s", side, arrow, side, side)
		case isPorts(item):
			ports = append(ports, item)
		case hasPort:
			if p, err := ParseNetwork(network); err == nil {
				network = networkString(p)
			}
			if _, ok := withPort[network]; !ok {
				order = append(order, network)
			}
			withPort[network] = append(withPort[network], port)
		default:
			networks = append(networks, item)
		}
	}
	switch {
	case len(order) != 0 && len(networks) != 0:
		return ends{}, fmt.Errorf("the %ss %q are networks with a port and networks without one, which are matched on every port: write one rule for each", side, text)
	case len(order) != 0 && len(ports) != 0:
		return ends{}, fmt.Errorf("the %ss %q are networks with a port and ports alone, which reads two ways: write each port after its network and \":\", or one rule for each", side, text)
	case len(networks) != 0 && len(ports) != 0:
		return ends{}, fmt.Errorf("the %ss %q are networks and ports, which reads two ways: write each port after its network and \":\", such as %q", side, text, withPorts(networks, ports))
	case len(order) != 0:
		var first, want string
		for _, n := range order {
			ranges, err := parsePorts(withPort[n], "")
			if err != nil {
				return ends{}, fmt.Errorf("%s %q: %w", side, n, err)
			}
			texts := portStrings(ranges)
			switch got := strings.Join(texts, ","); {
			case first == "":
				first, want, ports = n, got, texts
			case got != want:
				return ends{}, fmt.Errorf("the %ss %q have %s with the ports %s and %s with the ports %s, which one rule cannot match: a rule matches every one of its networks with every one of its ports, write one rule for each", side, text, first, want, n, got)
			}
		}
		return ends{networks: order, ports: ports}, nil
	}
	return ends{networks: networks, ports: ports}, nil
}

// cutPort cuts item, a network with its port or range of ports after ":", into the network and the port, and reports whether it has one.
// A network of IPv6 with a port is in brackets, as "[2001:db8::1]:53" and "[2001:db8::/32]:443", and one of IPv4 is not, as "192.0.2.1:53" and "10.0.0.0/8:443"; a set, @local, a domain are written as IPv4 is, as "@lan:443" and "example.com:443".
// "2001:db8::1:53" is an address of IPv6 without a port, and no network with a port; an error tells what reads two ways.
func cutPort(item string) (network, port string, ok bool, err error) {
	if strings.HasPrefix(item, "[") {
		i := strings.IndexByte(item, ']')
		if i < 0 {
			return "", "", false, nil
		}
		rest := item[i+1:]
		if bits, p, cut := strings.Cut(rest, ":"); cut && strings.HasPrefix(bits, "/") && isPorts(p) {
			return "", "", false, fmt.Errorf("%q has the length of its network out of the brackets, which hold the whole network: %q", item, "["+item[1:i]+bits+"]:"+p)
		}
		p, cut := strings.CutPrefix(rest, ":")
		if !cut || !isPorts(p) {
			return "", "", false, nil
		}
		network = item[1:i]
		if !strings.Contains(network, ":") {
			return "", "", false, fmt.Errorf("%q is in brackets, which only a network of IPv6 with a port is: %q", item, network+":"+p)
		}
		return network, p, true, nil
	}
	i := strings.LastIndexByte(item, ':')
	if i < 0 || !isPorts(item[i+1:]) {
		return "", "", false, nil
	}
	network, port = item[:i], item[i+1:]
	if strings.Contains(network, ":") {
		if strings.Contains(network, "/") {
			return "", "", false, fmt.Errorf("%q is a network of IPv6 with a port, which is in brackets: %q", item, "["+network+"]:"+port)
		}
		return "", "", false, nil
	}
	return network, port, true, nil
}

// parsePorts reads the ports and ranges of ports of a list, those of the destinations or, with kind "source ", of the sources, in their simplest form; none are nil.
func parsePorts(ports []string, kind string) ([]PortRange, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	ranges, err := ParsePorts(strings.Join(ports, ","))
	if err != nil {
		return nil, fmt.Errorf("%s%w", kind, err)
	}
	return ranges, nil
}

// ParsePorts reads ports and ranges of ports separated by ",", a range written with ".." between its first and its last port, such as "80,443,8000..8999", in their simplest form: the ports from 1 to 65535, "80,81" as "80..81".
func ParsePorts(s string) ([]PortRange, error) {
	var ranges []PortRange
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		first, last, isRange := strings.Cut(item, "..")
		if !isRange {
			last = first
		}
		a, aerr := strconv.ParseUint(first, 10, 16)
		b, berr := strconv.ParseUint(last, 10, 16)
		switch {
		case aerr != nil || berr != nil:
			return nil, fmt.Errorf("port %q is no port or range of ports, such as 443 or 8000..8999, from 1 to 65535", item)
		case a == 0 || b == 0:
			return nil, fmt.Errorf("port 0 is no port of the traffic, the ports are from 1 to 65535: %q", item)
		case a > b:
			return nil, fmt.Errorf("the range of ports %q has its first port above its last", item)
		}
		ranges = append(ranges, PortRange{First: uint16(a), Last: uint16(b)})
	}
	return netset.PortsOf(ranges...).Ranges(), nil
}

// isPorts reports whether item is written as a port or a range of ports, digits with ".." between them, which no address or network is.
func isPorts(item string) bool {
	first, last, isRange := strings.Cut(item, "..")
	return isDigits(first) && (!isRange || isDigits(last))
}

// isDigits reports whether s is made of decimal digits, at least one.
func isDigits(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(c rune) bool { return c < '0' || c > '9' })
}

// errNotNetwork is the error of ParseNetwork for a text that is neither a network nor an address.
var errNotNetwork = errors.New("neither a network nor an address")

// ParseNetwork reads a network, such as "10.0.0.0/8" or "2001:db8::/32", or an address, such as "192.0.2.1" or "2001:db8::1", the network of that address alone, as the rules and the sets write them.
// It refuses what would read two ways: an address or a network with a port, an IPv6 address in brackets or with a zone, which no rule matches, a network with bits set past its length, which is the network or the address, and IPv4 addresses mapped into IPv6, which are matched as IPv4 and written as IPv4.
func ParseNetwork(s string) (netip.Prefix, error) {
	if _, err := netip.ParseAddrPort(s); err == nil {
		return netip.Prefix{}, fmt.Errorf("%q is an address with its port, where a network is written", s)
	}
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		if _, port, ok := strings.Cut(s[i+1:], ":"); ok && isPorts(port) {
			return netip.Prefix{}, fmt.Errorf("%q is a network with its port, where a network is written", s)
		}
	}
	if i := strings.IndexByte(s, '%'); i >= 0 {
		zone, bits, _ := strings.Cut(s[i+1:], "/")
		without := s[:i]
		if bits != "" {
			without += "/" + bits
		}
		return netip.Prefix{}, fmt.Errorf("%q has the zone %q, of an interface, which a rule does not match: write it without, %q, which is matched on every interface", s, zone, without)
	}
	if strings.HasPrefix(s, "[") {
		return netip.Prefix{}, fmt.Errorf("%q is in brackets, which an IPv6 address is written without: %q", s, strings.Replace(strings.Replace(s, "[", "", 1), "]", "", 1))
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		addr, aerr := netip.ParseAddr(s)
		if aerr != nil {
			return netip.Prefix{}, fmt.Errorf("%q is %w", s, errNotNetwork)
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	if p.Addr().Is4In6() {
		v4, _ := cidr.Unmap(p.Masked())
		switch {
		case p.Bits() < 96:
			return netip.Prefix{}, fmt.Errorf("%q holds IPv4 addresses mapped into IPv6 and more, which no traffic is sent to: an IPv4 network is written as IPv4, such as %q for every IPv4 address", s, "0.0.0.0/0")
		case p.Bits() == 128:
			return netip.Prefix{}, fmt.Errorf("%q is an IPv4 address mapped into IPv6, which is matched as IPv4 and written so: %q", s, v4.Addr().String())
		default:
			return netip.Prefix{}, fmt.Errorf("%q holds IPv4 addresses mapped into IPv6, which are matched as IPv4 and written so: %q", s, v4.String())
		}
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("%q has bits set past /%d: write the network, %q, or the address alone, %q", s, p.Bits(), p.Masked().String(), p.Addr().String())
	}
	return p, nil
}
