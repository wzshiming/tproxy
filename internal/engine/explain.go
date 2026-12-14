package engine

import (
	"fmt"
	"net"
	"strconv"

	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy/internal/redirect"
)

// Explanation is tproxy.Explanation, see there.
type Explanation struct {
	Backend  string
	Families []FamilyExplanation
}

// FamilyExplanation is tproxy.FamilyExplanation, see there.
type FamilyExplanation struct {
	Family  redirect.Family
	Sockets []Socket
	System  []redirect.Part
	Process []rule.Rule
}

// Socket is tproxy.Socket, see there.
type Socket struct {
	Network string
	Target  uint16
	Port    int
}

// placeholderPort is the first of the ports Explain gives the sockets whose port the system picks when Open opens them.
const placeholderPort = 65001

// Explain returns what Open installs for cfg with its backend, which need not be one of this platform, and what Serve decides in the process, without opening or installing anything. See tproxy.Explain.
func Explain(cfg Config) (Explanation, error) {
	cfg, err := cfg.resolved()
	if err != nil {
		return Explanation{}, err
	}
	e := Explanation{Backend: redirect.Name(cfg.Backend)}
	for _, family := range []redirect.Family{redirect.IPv4, redirect.IPv6} {
		fc := cfg.of(family)
		if !fc.captures(rule.TCP) && !fc.captures(rule.UDP) {
			continue
		}
		fe := FamilyExplanation{Family: family, Process: rule.Process(fc.Rules, true)}
		next := placeholderPort
		placeholder := func() int {
			next++
			return next - 1
		}
		listenPort := 0
		if _, port, err := net.SplitHostPort(fc.listenAddr()); err == nil {
			listenPort, _ = strconv.Atoi(port)
		}
		tcp := 0
		if fc.redirects(rule.TCP) {
			if tcp = listenPort; tcp == 0 {
				tcp = placeholder()
			}
			fe.Sockets = append(fe.Sockets, Socket{Network: string(rule.TCP), Port: tcp})
		}
		udp := map[uint16]int{}
		for _, target := range fc.packetTargets() {
			// The socket of the datagrams to any port is opened on the port of Listen, those of a single port on one the system picks, see openSockets.
			port := listenPort
			if target != 0 || port == 0 {
				port = placeholder()
			}
			udp[target] = port
			fe.Sockets = append(fe.Sockets, Socket{Network: string(rule.UDP), Target: target, Port: port})
		}
		fe.System, err = redirect.Render(cfg.Backend, family, cfg.Mark, kernelRules(fc, tcp, func(target uint16) int { return udp[target] }))
		if err != nil {
			return Explanation{}, fmt.Errorf("tproxy: %w", err)
		}
		e.Families = append(e.Families, fe)
	}
	if len(e.Families) == 0 {
		return Explanation{}, errNothingCaptured
	}
	return e, nil
}
