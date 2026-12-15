package tproxy

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy/internal/engine"
	"github.com/wzshiming/tproxy/internal/redirect"
)

// AllBackends returns the names of the redirect backends of every platform, which Explain explains: "iptables", "nftables", "pf" and "windivert".
func AllBackends() []string {
	return redirect.AllBackends()
}

// Explanation is how a Config splits its rules between the system and the process: what Open installs, and what Serve decides once the system captured the traffic. See Explain.
type Explanation struct {
	// Backend is the redirect backend that installs System.
	Backend string
	// Rules are the rules the backend installs, those of every family together, in order: the first that matches the traffic of its network decides, the traffic none matches reaches its destination. They come before the System of the families, which installs them, and tell what it does in the terms of Config.Rules.
	Rules []SystemRule
	// Families are the address families whose traffic a rule captures or rejects, IPv4 first.
	Families []FamilyExplanation
}

// FamilyExplanation is the part of an Explanation of the traffic of one address family.
type FamilyExplanation struct {
	// Family is "IPv4" or "IPv6".
	Family string
	// Sockets are the listener and the sockets Open opens, which System redirects the traffic to.
	Sockets []Socket
	// System is what the backend installs, in order: the matches of the addresses, the ports and the networks of the rules: a rule that sniffs is installed by them alone, the capture matches its protocol and its domain.
	System []Part
	// Process are the rules the capture still decides the flows by, in order: the rules of a protocol or of domains, the rules that name the flows they capture, and the rules they come before or after, but the rules that sniff nothing and let the traffic through or reject it before the first rule that sniffs, whose traffic the system decides alone. Nil when the system decides it all and every flow it captures is handed to the handler.
	Process []rule.Rule
}

// SystemRule is a rule the backend installs for the traffic of one network: that of the rule Rule of Config.Rules, of the families Families, which it redirects to the socket of To, lets through, or refuses with Reject.
// A rule of Config.Rules that sniffs, see rule.Rule.Sniffs, is installed by the addresses and the ports alone, without its domains, and the process decides its traffic in its turn, see FamilyExplanation.Process; one that sniffs and lets the traffic through is not installed. The backend also lets the traffic of the process itself through first, which no SystemRule tells.
type SystemRule struct {
	// Rule is the index in Config.Rules of the rule this one is installed for.
	Rule int
	// Families are the families the backend installs the rule for, "IPv4" or "IPv6", IPv4 first: a family whose addresses the rule has none of, or whose traffic an earlier rule decides all of, has none.
	Families []string
	// Network is "tcp" or "udp".
	Network string
	// Ports are the destination ports the rule matches; empty matches every port.
	Ports []rule.PortRange
	// Destinations are the destination networks the rule matches, those of every family of Families, with the addresses of the machine itself where Local is set; without either the rule matches every destination.
	Destinations []netip.Prefix
	// Local matches the addresses of the machine itself.
	Local bool
	// SourcePorts are the source ports the rule matches; empty matches every port.
	SourcePorts []rule.PortRange
	// Sources are the source networks the rule matches; empty matches every source.
	Sources []netip.Prefix
	// To is the port of the socket the rule redirects the traffic to, see Socket.Port; 0 lets it through, or refuses it with Reject.
	To int
	// Reject refuses the traffic.
	Reject bool
	// Narrow are the destinations of a rule that lets the traffic through too narrow for the backend, those of every family of Families: IPv4 prefixes longer than 16 bits and IPv6 ones longer than 48, a single address of no_proxy for one. The backend matches its wide Destinations alone, and the capture lets the traffic to these through itself, see FamilyExplanation.Process; a rule of narrow destinations alone is not installed.
	Narrow []netip.Prefix
}

func (r SystemRule) String() string {
	var b strings.Builder
	switch {
	case r.Reject:
		b.WriteString("reject ")
	case r.To == 0:
		b.WriteString("pass ")
	default:
		b.WriteString("redirect ")
	}
	b.WriteString(r.Network)
	var dsts []string
	for _, p := range r.Destinations {
		dsts = append(dsts, p.String())
	}
	if r.Local {
		dsts = append(dsts, "local")
	}
	if len(dsts) != 0 {
		b.WriteString(" to " + strings.Join(dsts, ","))
	}
	if len(r.Ports) != 0 {
		b.WriteString(" port " + portsString(r.Ports))
	}
	if len(r.Sources) != 0 {
		srcs := make([]string, len(r.Sources))
		for i, p := range r.Sources {
			srcs[i] = p.String()
		}
		b.WriteString(" from " + strings.Join(srcs, ","))
	}
	if len(r.SourcePorts) != 0 {
		b.WriteString(" sport " + portsString(r.SourcePorts))
	}
	if r.To != 0 {
		fmt.Fprintf(&b, " -> %d", r.To)
	}
	if len(r.Narrow) != 0 {
		fmt.Fprintf(&b, " (and %d narrower networks in the process)", len(r.Narrow))
	}
	return b.String()
}

func portsString(ranges []rule.PortRange) string {
	ports := make([]string, len(ranges))
	for i, p := range ranges {
		ports[i] = p.String()
	}
	return strings.Join(ports, ",")
}

// Socket is the listener, or a socket of the UDP traffic, that Open opens.
type Socket struct {
	// Network is "tcp" or "udp".
	Network string
	// Target is the destination port of every datagram the socket receives, for a socket of the datagrams to a single port; 0 for every port.
	Target uint16
	// Port is the port of the socket: that of Config.Listen when it names one, the system picks the others when Open opens them, which are shown as placeholders from 65001 on.
	Port int
}

// Part is one piece of what a backend installs: Text, which Command takes.
type Part struct {
	// Command is the command, or the call, that installs Text.
	Command string
	// Text is what Command installs: a script of the command, or the filter of WinDivert.
	Text string
}

// Explain returns how cfg splits its rules between the system and the process without opening or installing anything, and without administrator privileges: what Open installs with the backend of cfg, which may be any of AllBackends, that of another platform as well, and the rules Serve decides by in the process.
// The system is shown as the backend installs it on a machine that has all it needs: the iptables backend without ipset, which keeps the networks of a rule in a set of its own where installed, and with the match of the addresses of the machine; the pf backend with the hooks of its anchors added to no ruleset, where it adds them to /etc/pf.conf; and the WinDivert backend with the addresses in its filter. Explain refuses a Config Open would refuse.
func Explain(cfg Config) (Explanation, error) {
	e, err := engine.Explain(cfg.engine())
	if err != nil {
		return Explanation{}, err
	}
	out := Explanation{Backend: e.Backend}
	for _, r := range e.Rules {
		sr := SystemRule{Rule: r.Origin, Network: r.Rule.Network, Ports: r.Rule.Ports, Destinations: r.Rule.Destinations, Local: r.Rule.Local, SourcePorts: r.Rule.SourcePorts, Sources: r.Rule.Sources, To: r.Rule.To, Reject: r.Rule.Reject, Narrow: r.Narrow}
		for _, f := range r.Families {
			sr.Families = append(sr.Families, f.String())
		}
		out.Rules = append(out.Rules, sr)
	}
	for _, f := range e.Families {
		fe := FamilyExplanation{Family: f.Family.String(), Process: f.Process}
		for _, s := range f.Sockets {
			fe.Sockets = append(fe.Sockets, Socket(s))
		}
		for _, p := range f.System {
			fe.System = append(fe.System, Part(p))
		}
		out.Families = append(out.Families, fe)
	}
	return out, nil
}

// String returns e as text, family by family: the sockets, what the system installs and the rules the process decides by.
func (e Explanation) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "backend: %s\n", e.Backend)
	b.WriteString("\nrules:\n")
	for _, r := range e.Rules {
		fmt.Fprintf(&b, "  %s", r)
		if len(r.Families) == 1 {
			fmt.Fprintf(&b, " (%s only)", r.Families[0])
		}
		fmt.Fprintf(&b, "  # rule %d\n", r.Rule+1)
	}
	for _, f := range e.Families {
		fmt.Fprintf(&b, "\n== %s\n\nsockets:\n", f.Family)
		for _, s := range f.Sockets {
			switch {
			case s.Network == "tcp":
				fmt.Fprintf(&b, "  tcp listener on port %d\n", s.Port)
			case s.Target != 0:
				fmt.Fprintf(&b, "  udp socket of the datagrams to port %d on port %d\n", s.Target, s.Port)
			default:
				fmt.Fprintf(&b, "  udp socket on port %d\n", s.Port)
			}
		}
		b.WriteString("\nsystem:\n")
		for _, p := range f.System {
			fmt.Fprintf(&b, "  # %s\n", p.Command)
			for line := range strings.Lines(p.Text) {
				b.WriteString("  " + line)
			}
			if !strings.HasSuffix(p.Text, "\n") {
				b.WriteString("\n")
			}
		}
		b.WriteString("\nprocess:\n")
		if len(f.Process) == 0 {
			b.WriteString("  (none: every flow the system captures goes to the handler)\n")
		}
		for _, r := range f.Process {
			fmt.Fprintf(&b, "  %s\n", r)
		}
	}
	return b.String()
}
