package nftables

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/netfilter"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// Redirector drives nft(8).
//
// All the work happens in a table of its own, tproxy_nat of the family, with a chain hooked into the nat output hook, and one hooked into the filter output hook that rejects what the rules reject when they reject anything. The table is replaced as a whole in one transaction of nft, the traffic of the machine never meets half of the rules or none, and is deleted as a whole: no rule of the system is ever touched.
//
// A gateway has a chain hooked into the nat prerouting hook as well, for the traffic the machine routes for other machines, see gatewayRules: the redirect statement sends it to an address of the interface it arrives on, which the listener and the sockets of the proxy have to be bound to every address to see. What the rules reject of it is refused by a chain hooked into the filter forward hook.
//
// The nat hook only sees the packet that opens a flow, the rest of the flow follows what the connection tracking of the kernel remembers of it, as with the iptables backend: what the machine answers to a flow another machine opened never reaches the rules, and neither does a connection that is older than them.
type Redirector struct {
	*netfilter.Backend
	// f is the family whose traffic is redirected.
	f *family
	// mark is the mark of the traffic of the proxy, which the rules let out.
	mark mark.Mark
	// gateway redirects the traffic the machine routes for other machines as well.
	gateway bool
}

// openKernel opens the connection tracking of the kernel, a test puts a kernel of its own behind it.
var openKernel = netfilter.OpenKernel

// New returns the redirector of the traffic of a family, of a gateway with gateway, it needs nft.
func New(family spec.Family, m mark.Mark, gateway bool) (*Redirector, error) {
	f := ipv4
	if family == spec.IPv6 {
		f = ipv6
	}
	if _, err := exec.LookPath(command); err != nil {
		return nil, fmt.Errorf("%s is required to redirect the %s traffic: %w", command, family, err)
	}
	r := newRedirector(f, m)
	r.gateway, r.Flows.Gateway = gateway, gateway
	return r, nil
}

// newRedirector returns the redirector of the traffic of the family f.
func newRedirector(f *family, m mark.Mark) *Redirector {
	return &Redirector{f: f, mark: m, Backend: netfilter.NewBackend(f.relayHost, func() (netfilter.Kernel, error) {
		return openKernel()
	})}
}

// Redirect installs the rules that send the traffic of the machine to the proxy, in place of those that are there.
func (r *Redirector) Redirect(rules spec.Rules) error {
	return r.Replace(rules, func() error {
		r.staleFlows()
		return r.install(rules)
	})
}

// install replaces the table of the family with one of the rules, in a single transaction. The match of the addresses of the machine needs the fib expression, which is not built into every kernel: the table goes in again without it when it is refused, but for the chain of a gateway, which cannot do without it.
func (r *Redirector) install(rules spec.Rules) error {
	var err error
	for _, local := range []bool{true, false} {
		if err = r.f.apply(replaceTable(r.f, r.mark, rules, local, r.gateway)); err == nil {
			return nil
		}
	}
	return err
}

// Close removes the rules, whatever is left over from an earlier run is removed as well.
func (r *Redirector) Close() error {
	return r.Remove(func() error {
		r.staleFlows()
		err := r.f.apply(deleteTable(r.f))
		// A table that is still listed keeps sending the traffic of the machine to a proxy that is gone, the caller has to know.
		if _, listErr := r.f.list(); err == nil && listErr == nil {
			err = fmt.Errorf("failed to remove the %s %s table of nft", r.f.name, tableName)
		}
		return err
	})
}

// staleFlows tells the flows the ports the rules that are installed now, by this run or an earlier one that did not shut down cleanly, send the datagrams of the machine to.
func (r *Redirector) staleFlows() {
	if listed, err := r.f.list(); err == nil {
		r.Flows.Stale(packetPorts(listed)...)
	}
}

// apply runs a script of nft, which changes the rules of all of its commands at once or of none.
func (f *family) apply(script string) error {
	cmd := exec.Command(command, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s -f -: %s: %w", command, bytes.TrimSpace(out), err)
	}
	return nil
}

// list returns what nft lists of the table of the family, it fails when there is none.
func (f *family) list() (string, error) {
	out, err := exec.Command(command, "list", "table", f.name, tableName).CombinedOutput()
	if err != nil {
		return "", errors.Join(fmt.Errorf("%s list table %s %s: %s", command, f.name, tableName, bytes.TrimSpace(out)), err)
	}
	return string(out), nil
}

// packetPorts returns the local ports the rules of a table redirect datagrams to, table is what nft lists of it.
func packetPorts(table string) []int {
	var ports []int
	for line := range strings.SplitSeq(table, "\n") {
		fields := strings.Fields(line)
		at := slices.Index(fields, "redirect")
		if at < 0 || at+2 >= len(fields) || fields[at+1] != "to" || !slices.Contains(fields[:at], "udp") {
			continue
		}
		port, err := strconv.Atoi(strings.TrimPrefix(fields[at+2], ":"))
		if err != nil || port <= 0 || port > 65535 {
			continue
		}
		ports = append(ports, port)
	}
	return ports
}
