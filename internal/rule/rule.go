// Package rule is the model of the rules of a capture, which package tproxy exports: what a rule matches, what it does with the traffic, its text, and how a list of them decides.
package rule

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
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
)

func (a Action) String() string {
	if a == Pass {
		return "pass"
	}
	return "capture"
}

// PortRange is the range of ports from First to Last, both included, from 1 to 65535.
type PortRange = spec.PortRange

// Rule decides what becomes of the outgoing traffic it matches: the connections or the datagrams of Network to a destination port of Ports, sent to a destination of Destinations or of the Sets it names or, with Local, to an address of the machine itself, from a source port of SourcePorts and from a source of Sources or of the SourceSets it names.
// The rules of a list are evaluated in order, see Decide.
type Rule struct {
	// Action is what becomes of the traffic the rule matches.
	Action Action
	// Network is the network of the traffic the rule matches.
	Network Network
	// Ports are the destination ports of the traffic the rule matches; empty matches every port.
	Ports []PortRange
	// Destinations are the networks of the destinations the rule matches, IPv4 and IPv6 alike; without them, without Sets and without Local the rule matches every destination.
	Destinations []netip.Prefix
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
	// It is made of letters, digits, ".", "-" and "_".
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
	if r.AnyDestination() || (r.Local && t.Local) {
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

// AnyDestination reports whether r matches the traffic to every destination: it has no Destinations, no Sets and no Local.
func (r Rule) AnyDestination() bool {
	return len(r.Destinations) == 0 && len(r.Sets) == 0 && !r.Local
}

// AnySource reports whether r matches the traffic from every source address: it has no Sources and no SourceSets.
func (r Rule) AnySource() bool {
	return len(r.Sources) == 0 && len(r.SourceSets) == 0
}

// Reserved is the set every Sets has: the blocks of addresses reserved by the IANA, such as 10.0.0.0/8, 127.0.0.0/8, 192.168.0.0/16, fc00::/7 and fe80::/10.
const Reserved = "reserved"

// Sets are named sets of networks, which the rules match the destinations of by their names, as "tcp->lan" does the set lan, and the sources, as "tcp<-lan" does.
//
// A name is made of letters, digits, "-" and "_", and starts with a letter: a word with a dot is a domain. Reserved is a set of every Sets, which no Sets can name again, and "local" is the word of Rule.Local.
type Sets map[string][]netip.Prefix

// Check reports why s cannot be the sets of rules: a name that is not one, or that is Reserved or "local", a set without networks, which would make the rules that name it alone match every destination, or a network that is not one.
func (s Sets) Check() error {
	for _, name := range slices.Sorted(maps.Keys(s)) {
		if err := checkSetName(name); err != nil {
			return err
		}
		if name == Reserved || name == "local" {
			return fmt.Errorf("the set %q is a word of the rules, it cannot be defined", name)
		}
		if len(s[name]) == 0 {
			return fmt.Errorf("the set %q has no networks", name)
		}
		for _, p := range s[name] {
			if !p.IsValid() {
				return fmt.Errorf("the set %q has %s, which is no network", name, p)
			}
		}
	}
	return nil
}

// checkSetName reports why name is not the name of a set.
func checkSetName(name string) error {
	if name == "" || !('a' <= name[0] && name[0] <= 'z' || 'A' <= name[0] && name[0] <= 'Z') || strings.ContainsFunc(name, func(c rune) bool {
		return !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_')
	}) {
		return fmt.Errorf("the set name %q is not made of letters, digits, \"-\" and \"_\", starting with a letter", name)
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

// Named reports whether a rule has a Name.
func Named(rules []Rule) bool {
	return slices.ContainsFunc(rules, func(r Rule) bool { return r.Name != "" })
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

// Captures reports whether a rule captures traffic of network, TCP or UDP.
func Captures(rules []Rule, network Network) bool {
	return slices.ContainsFunc(rules, func(r Rule) bool { return r.Action == Capture && r.Network.Matches(network) })
}

// Check reports why the rules cannot be installed with sets: sets that are invalid, a rule that is invalid or names a set sets does not have, one that is never reached because an earlier rule matches all of its traffic, such as tcp:443 after tcp, or rules that capture nothing.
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
	if !slices.ContainsFunc(rules, func(r Rule) bool { return r.Action == Capture }) {
		return errors.New("tproxy: no rule captures any traffic")
	}
	return nil
}

// check reports why r is invalid.
func (r Rule) check() error {
	if r.Action != Capture && r.Action != Pass {
		return fmt.Errorf("the action %d is neither capture nor pass", r.Action)
	}
	if r.Network != AnyNetwork && r.Network != TCP && r.Network != UDP {
		return fmt.Errorf("the network %q is neither %q nor %q", r.Network, TCP, UDP)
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
		if err := checkSetName(name); err != nil {
			return err
		}
	}
	return r.checkName()
}

// checkName reports why the Name of r is not one.
func (r Rule) checkName() error {
	if r.Name == "" {
		return nil
	}
	if r.Action == Pass {
		return fmt.Errorf("the name %q is of a pass rule, which hands no flow over", r.Name)
	}
	return CheckName(r.Name)
}

// CheckName reports why name, which is not empty, is not the Name of a rule: a name is made of letters, digits, ".", "-" and "_".
func CheckName(name string) error {
	if name == "" || strings.ContainsFunc(name, func(c rune) bool {
		return !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '-' || c == '_')
	}) {
		return fmt.Errorf("the name %q is not made of letters, digits, \".\", \"-\" and \"_\"", name)
	}
	return nil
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
	if r.AnyDestination() {
		return true
	}
	if later.AnyDestination() || (later.Local && !r.Local) {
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
		if len(r.Destinations) != 0 && len(dsts) == 0 && !r.Local {
			continue
		}
		set, _ = destinationSet(r.Sources)
		srcs := set.Intersection(all).Prefixes()
		if len(r.Sources) != 0 && len(srcs) == 0 {
			continue
		}
		r.Destinations, r.Sources = dsts, srcs
		kept = append(kept, r)
		if r.Network == AnyNetwork && len(r.Ports) == 0 && len(r.SourcePorts) == 0 && everyAddr(dsts) && (len(srcs) == 0 || everyAddr(srcs)) {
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
	"pass->reserved,local",
	"pass:udp:67-68,137-138,1900,5353",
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
	if r.Action == Pass {
		parts = append(parts, Pass.String())
	}
	if r.Network != AnyNetwork {
		parts = append(parts, string(r.Network))
	}
	if len(r.Ports) != 0 {
		ports := make([]string, len(r.Ports))
		for i, p := range r.Ports {
			ports[i] = p.String()
		}
		parts = append(parts, strings.Join(ports, ","))
	}
	if len(parts) == 0 {
		parts = append(parts, Capture.String())
	}
	s := strings.Join(parts, ":")
	var dsts []string
	for _, p := range r.Destinations {
		dsts = append(dsts, p.String())
	}
	dsts = append(dsts, r.Sets...)
	if r.Local {
		dsts = append(dsts, "local")
	}
	if len(dsts) != 0 {
		s += "->" + strings.Join(dsts, ",")
	}
	var srcs []string
	for _, p := range r.Sources {
		srcs = append(srcs, p.String())
	}
	srcs = append(srcs, r.SourceSets...)
	for _, p := range r.SourcePorts {
		srcs = append(srcs, p.String())
	}
	if len(srcs) != 0 {
		s += "<-" + strings.Join(srcs, ",")
	}
	if r.Name != "" {
		s += "#" + r.Name
	}
	return s
}

// Parse reads a Rule from its text: the fields of the rule joined by ":", in this order, every one optional, followed by "->" and the destinations of the rule, if it has any, by "<-" and its sources, if it has any, and by "#" and the Name of a capture rule, if it has one.
//
//   - "pass" for a rule that lets the traffic through, or "capture" for one that captures it, the default;
//   - the network, "tcp" or "udp", both without it;
//   - the ports, separated by ",", each a port or a range of ports such as "8000-8999", every port without them; they are kept in the simplest form, "80,81" as "80-81".
//
// The words are in lower case.
//
// The destinations are separated by ",", each a network such as "10.0.0.0/8" or "fd00::/8", an address, the name of a set, see Sets, "reserved" among them for the blocks of addresses reserved by the IANA, or "local" for the addresses of the machine itself.
//
// The sources are separated by ",", each a network, an address or the name of a set, as a destination is, or a source port or range of source ports such as "5000-5999". The rule matches the traffic from one of its source networks, every source without them, and from one of its source ports, every port without them.
//
// For example "tcp" captures every TCP connection, "udp:53" the DNS queries to every server, "pass:udp:67,68" lets the DHCP traffic through, "pass->reserved,local" the traffic to the reserved addresses and to the machine itself, "tcp:443->192.0.2.0/24" captures the HTTPS connections to 192.0.2.0/24, "tcp->10.0.0.0/8#office" the connections to 10.0.0.0/8, which the handler tells by the name office, "tcp<-192.168.1.0/24" the connections from the addresses of the machine in 192.168.1.0/24, and "pass:udp<-5000-5999" lets the datagrams sent from the ports 5000 to 5999 through.
func Parse(s string) (Rule, error) {
	var r Rule
	text, name, hasName := strings.Cut(s, "#")
	if hasName && name == "" {
		return Rule{}, fmt.Errorf("rule %q: the name after \"#\" is empty", s)
	}
	r.Name = name
	text, srcs, hasSrcs := strings.Cut(text, "<-")
	if hasSrcs {
		if strings.Contains(srcs, "->") {
			return Rule{}, fmt.Errorf("rule %q: the destinations after \"->\" come before the sources after \"<-\"", s)
		}
		if err := r.parseSources(srcs); err != nil {
			return Rule{}, fmt.Errorf("rule %q: %w", s, err)
		}
	}
	text, dsts, hasDsts := strings.Cut(text, "->")
	if i := strings.IndexAny(text, "@<>"); i >= 0 {
		return Rule{}, fmt.Errorf("rule %q: unexpected %q, the destinations follow \"->\" and the sources \"<-\"", s, text[i:i+1])
	}
	var fields []string
	if text != "" {
		fields = strings.Split(text, ":")
	}
	if len(fields) != 0 {
		switch fields[0] {
		case Pass.String():
			r.Action = Pass
			fields = fields[1:]
		case Capture.String():
			fields = fields[1:]
		}
	}
	if len(fields) != 0 && (Network(fields[0]) == TCP || Network(fields[0]) == UDP) {
		r.Network, fields = Network(fields[0]), fields[1:]
	}
	if len(fields) != 0 {
		if err := checkPortsField(fields[0]); err != nil {
			return Rule{}, fmt.Errorf("rule %q: %w", s, err)
		}
		ports, err := netset.ParsePorts(fields[0])
		switch {
		case err != nil:
			return Rule{}, fmt.Errorf("rule %q: %w", s, err)
		case ports.IsEmpty():
			return Rule{}, fmt.Errorf("rule %q: the ports are empty, leave them out for every port", s)
		case ports.Contains(0):
			return Rule{}, fmt.Errorf("rule %q: port 0 is no port of the traffic, the ports are from 1 to 65535", s)
		}
		r.Ports = ports.Ranges()
		fields = fields[1:]
	}
	if len(fields) != 0 {
		return Rule{}, fmt.Errorf("rule %q: unexpected %q after the ports, the ports are the last field", s, strings.Join(fields, ":"))
	}
	if hasDsts {
		for _, item := range strings.Split(dsts, ",") {
			switch item = strings.TrimSpace(item); item {
			case "local":
				r.Local = true
			default:
				if checkSetName(item) == nil {
					r.Sets = append(r.Sets, item)
					continue
				}
				p, err := parseDestination(item)
				if err != nil {
					return Rule{}, fmt.Errorf("rule %q: %w", s, err)
				}
				r.Destinations = append(r.Destinations, p)
			}
		}
	}
	if err := r.checkName(); err != nil {
		return Rule{}, fmt.Errorf("rule %q: %w", s, err)
	}
	return r, nil
}

// parseSources reads the sources of r, those after "<-", see Parse.
func (r *Rule) parseSources(srcs string) error {
	var ports []string
	for _, item := range strings.Split(srcs, ",") {
		switch item = strings.TrimSpace(item); {
		case item == "":
			return errors.New("a source after \"<-\" is empty, leave the sources out for every source")
		case item == "local":
			return errors.New("\"local\" is no source, the traffic of the machine comes from its own addresses: name the networks of those it is from")
		case checkSetName(item) == nil:
			r.SourceSets = append(r.SourceSets, item)
		case isPorts(item):
			ports = append(ports, item)
		default:
			p, err := parseDestination(item)
			if err != nil {
				return fmt.Errorf("source %q is neither a network nor an address, nor the name of a set, nor a port or a range of ports", item)
			}
			r.Sources = append(r.Sources, p)
		}
	}
	if len(ports) != 0 {
		set, err := netset.ParsePorts(strings.Join(ports, ","))
		switch {
		case err != nil:
			return fmt.Errorf("source ports: %w", err)
		case set.Contains(0):
			return errors.New("source port 0 is no port of the traffic, the ports are from 1 to 65535")
		}
		r.SourcePorts = set.Ranges()
	}
	return nil
}

// isPorts reports whether item is written as a port or a range of ports, digits with a "-" between them, which no address or network is.
func isPorts(item string) bool {
	first, last, isRange := strings.Cut(item, "-")
	digits := func(s string) bool {
		return s != "" && !strings.ContainsFunc(s, func(c rune) bool { return c < '0' || c > '9' })
	}
	return digits(first) && (!isRange || digits(last))
}

// checkPortsField reports why the field where the ports are expected is no word of a rule out of place or unknown, so the error says so instead of taking it for a port.
func checkPortsField(field string) error {
	switch field {
	case Pass.String(), Capture.String():
		return fmt.Errorf("%q has to be the first field", field)
	case string(TCP), string(UDP):
		return fmt.Errorf("the network %q has to come before the ports, after pass or capture", field)
	}
	if strings.ContainsFunc(field, func(c rune) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }) {
		return fmt.Errorf("unknown %q, the fields are pass or capture, then tcp or udp, then the ports, each optional and in lower case", field)
	}
	return nil
}

// parseDestination reads a network, or an address, the network of that address alone.
func parseDestination(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("destination %q is neither a network nor an address, nor local or reserved", s)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
