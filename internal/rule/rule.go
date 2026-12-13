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

// Rule decides what becomes of the outgoing traffic it matches: the connections or the datagrams of Network to a destination port of Ports, sent to a destination of Destinations or of the Sets it names or, with Local, to an address of the machine itself.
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
	// Local tells whether Dst is an address of the machine itself, which Rule.Local matches: the machine knows its addresses, a Rule does not.
	Local bool
}

// Matches reports whether r matches t. The Sets of r other than Reserved are not known to it: they match nothing, see Resolve and Decide.
func (r Rule) Matches(t Traffic) bool {
	return r.matches(t, nil)
}

// matches is Matches with the sets of sets known: those it does not have match nothing. It merges nothing and allocates nothing, the prefixes are tried one by one: a list of rules matched many times is a Matcher.
func (r Rule) matches(t Traffic, sets Sets) bool {
	if !r.Network.Matches(t.Network) || !r.matchesPort(t.Dst.Port()) {
		return false
	}
	if r.AnyDestination() || (r.Local && t.Local) {
		return true
	}
	addr := t.Dst.Addr().Unmap()
	if containsAddr(r.Destinations, addr) {
		return true
	}
	for _, name := range r.Sets {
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

// matchesPort reports whether port is one of the Ports of r, every port when it has none.
func (r Rule) matchesPort(port uint16) bool {
	return len(r.Ports) == 0 || slices.ContainsFunc(r.Ports, func(p PortRange) bool { return p.Contains(port) })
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

// Reserved is the set every Sets has: the blocks of addresses reserved by the IANA, such as 10.0.0.0/8, 127.0.0.0/8, 192.168.0.0/16, fc00::/7 and fe80::/10.
const Reserved = "reserved"

// Sets are named sets of networks, which the rules match the destinations of by their names, as "tcp@lan" does the set lan.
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

// resolve is Resolve of one rule. The networks of a set sets does not have are left out, and the error says so.
func resolve(r Rule, sets Sets) (Rule, error) {
	if len(r.Sets) == 0 {
		return r, nil
	}
	var missing []string
	r.Destinations = slices.Clone(r.Destinations)
	for _, name := range r.Sets {
		if name == Reserved {
			r.Destinations = append(r.Destinations, reservedPrefixes...)
			continue
		}
		set, ok := sets[name]
		if !ok {
			missing = append(missing, name)
			continue
		}
		r.Destinations = append(r.Destinations, set...)
	}
	r.Sets = nil
	if len(missing) != 0 {
		return r, fmt.Errorf("no set is named %q", missing)
	}
	return r, nil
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
	for _, p := range r.Destinations {
		if !p.IsValid() {
			return fmt.Errorf("the destination %s is no network", p)
		}
	}
	for _, name := range r.Sets {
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
	if len(r.Ports) != 0 && (len(later.Ports) == 0 || !netset.PortsOf(later.Ports...).Difference(netset.PortsOf(r.Ports...)).IsEmpty()) {
		return false
	}
	if r.AnyDestination() {
		return true
	}
	if later.AnyDestination() || (later.Local && !r.Local) {
		return false
	}
	dsts, _ := destinationSet(r.Destinations)
	laterDsts, whole := destinationSet(later.Destinations)
	return whole && laterDsts.Difference(dsts).IsEmpty()
}

// Of returns the rules, which are resolved, see Resolve, for the traffic of family: the destinations of each rule are those of the family, in the simplest form of a netset.Prefixes, the IPv4 ones mapped into IPv6 taken for IPv4; a rule of destinations of the other family alone, which matches no traffic of family, is left out, and so are the rules after one that matches all of it, which none of its traffic reaches.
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
		r.Destinations = dsts
		kept = append(kept, r)
		if r.Network == AnyNetwork && len(r.Ports) == 0 && slices.ContainsFunc(dsts, func(p netip.Prefix) bool { return p.Bits() == 0 }) {
			break
		}
	}
	return kept
}

// defaults are the default rules in the form Parse reads: they let the traffic to the blocks of addresses reserved by the IANA and to the machine itself through, then the UDP traffic a machine needs to find its way around the local network: 67 and 68 of DHCP, 137 and 138 of NetBIOS, 1900 of SSDP and 5353 of mDNS, which has no business on the other side of a proxy; and capture every other TCP connection.
var defaults = []string{
	"pass@reserved,local",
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
		s += "@" + strings.Join(dsts, ",")
	}
	if r.Name != "" {
		s += "#" + r.Name
	}
	return s
}

// Parse reads a Rule from its text: the fields of the rule joined by ":", in this order, every one optional, followed by "@" and the destinations of the rule, if it has any, and by "#" and the Name of a capture rule, if it has one.
//
//   - "pass" for a rule that lets the traffic through, or "capture" for one that captures it, the default;
//   - the network, "tcp" or "udp", both without it;
//   - the ports, separated by ",", each a port or a range of ports such as "8000-8999", every port without them; they are kept in the simplest form, "80,81" as "80-81".
//
// The words are in lower case.
//
// The destinations are separated by ",", each a network such as "10.0.0.0/8" or "fd00::/8", an address, the name of a set, see Sets, "reserved" among them for the blocks of addresses reserved by the IANA, or "local" for the addresses of the machine itself.
//
// For example "tcp" captures every TCP connection, "udp:53" the DNS queries to every server, "pass:udp:67,68" lets the DHCP traffic through, "pass@reserved,local" the traffic to the reserved addresses and to the machine itself, "tcp:443@192.0.2.0/24" captures the HTTPS connections to 192.0.2.0/24, and "tcp@10.0.0.0/8#office" the connections to 10.0.0.0/8, which the handler tells by the name office.
func Parse(s string) (Rule, error) {
	var r Rule
	text, name, hasName := strings.Cut(s, "#")
	if hasName && name == "" {
		return Rule{}, fmt.Errorf("rule %q: the name after \"#\" is empty", s)
	}
	r.Name = name
	text, dsts, hasDsts := strings.Cut(text, "@")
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
