package tproxy

import (
	"fmt"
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
