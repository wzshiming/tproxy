package nftables

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"sync"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/netfilter"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// Redirector drives nft(8).
//
// All the work happens in a table of its own, tproxy_nat of the family, with a single chain hooked into the nat output hook. The table is replaced as a whole in one transaction of nft, the traffic of the machine never meets half of the rules or none, and is deleted as a whole: no rule of the system is ever touched.
//
// The nat hook only sees the packet that opens a flow, the rest of the flow follows what the connection tracking of the kernel remembers of it, as with the iptables backend: what the machine answers to a flow another machine opened never reaches the rules, and neither does a connection that is older than them.
type Redirector struct {
	mut sync.Mutex
	// f is the family whose traffic is redirected.
	f *family
	// mark is the mark of the traffic of the proxy, which the rules let out.
	mark mark.Mark
	// flows tells where the datagrams that were redirected to the UDP relay were meant to go.
	flows *netfilter.Flows
}

// openKernel opens the connection tracking of the kernel, a test puts a kernel of its own behind it.
var openKernel = netfilter.OpenKernel

// New returns the redirector of the traffic of a family, it needs nft.
func New(family spec.Family, m mark.Mark) (*Redirector, error) {
	f := ipv4
	if family == spec.IPv6 {
		f = ipv6
	}
	if _, err := exec.LookPath(command); err != nil {
		return nil, fmt.Errorf("%s is required to redirect the %s traffic: %w", command, family, err)
	}
	return newRedirector(f, m), nil
}

// newRedirector returns the redirector of the traffic of the family f.
func newRedirector(f *family, m mark.Mark) *Redirector {
	return &Redirector{f: f, mark: m, flows: netfilter.NewFlows(f.relayHost, func() (netfilter.Kernel, error) {
		return openKernel()
	})}
}

// Redirect installs the rules that send the traffic of the machine to the proxy, in place of those that are there.
func (r *Redirector) Redirect(rules spec.Rules) error {
	r.mut.Lock()
	defer r.mut.Unlock()

	if udp := rules.Ports(spec.UDP); len(udp) != 0 {
		// Nothing is changed when the datagrams could not be forwarded. A relay of the datagrams of a rule of a single port knows where they were sent but for the address: it reads the address from the connection tracking where it can, and answers on its own where it cannot.
		if err := r.flows.Track(udp[0]); err != nil && !singlePorts(rules.Of(spec.UDP)) {
			return err
		}
	}

	r.staleFlows()
	if err := r.install(rules); err != nil {
		return err
	}

	// A flow that was redirected to a relay that is gone goes by the new rules from its next datagram on, the flows of a relay that stays go on.
	r.flows.Forget(rules.Ports(spec.UDP)...)
	return nil
}

// singlePorts reports whether every rule of rules that redirects matches a single port, see spec.Rule.Single.
func singlePorts(rules spec.Rules) bool {
	for _, rule := range rules {
		if rule.To != 0 && rule.Single() == 0 {
			return false
		}
	}
	return true
}

// install replaces the table of the family with one of the rules, in a single transaction. The match of the addresses of the machine needs the fib expression, which is not built into every kernel: the table goes in again without it when it is refused.
func (r *Redirector) install(rules spec.Rules) error {
	var err error
	for _, local := range []bool{true, false} {
		if err = r.f.apply(replaceTable(r.f, r.mark, rules, local)); err == nil {
			return nil
		}
	}
	return err
}

// Close removes the rules, whatever is left over from an earlier run is removed as well.
func (r *Redirector) Close() error {
	r.mut.Lock()
	defer r.mut.Unlock()

	r.staleFlows()
	err := r.f.apply(deleteTable(r.f))
	// A table that is still listed keeps sending the traffic of the machine to a proxy that is gone, the caller has to know.
	if _, listErr := r.f.list(); err == nil && listErr == nil {
		err = fmt.Errorf("failed to remove the %s %s table of nft", r.f.name, tableName)
	}
	if err == nil {
		// Nothing listens where the kernel still sends the flows that were redirected, they leave directly from their next datagram on.
		r.flows.Forget()
	}
	r.flows.Close()
	return err
}

// staleFlows tells the flows the ports the rules that are installed now, by this run or an earlier one that did not shut down cleanly, send the datagrams of the machine to.
func (r *Redirector) staleFlows() {
	if listed, err := r.f.list(); err == nil {
		r.flows.Stale(packetPorts(listed)...)
	}
}

// OriginalDestination implements the backend interface of the redirect package.
func (r *Redirector) OriginalDestination(conn *net.TCPConn) (net.Addr, error) {
	return netfilter.OriginalDestination(conn)
}

// PacketFlow implements the backend interface of the redirect package, see netfilter.Flows.PacketFlow.
func (r *Redirector) PacketFlow(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
	return r.flows.PacketFlow(local, remote)
}

// command is the command that installs the rules.
const command = "nft"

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
