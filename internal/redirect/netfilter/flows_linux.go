package netfilter

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
)

// Flows tells a relay where the datagrams the rules of a family redirected to it were meant to go, and makes the kernel forget the flows it redirected to a relay that is gone. The kernel remembers the destination a NAT rule rewrote in its connection tracking, which is asked over netlink.
//
// PacketFlow may be called at any time, the other methods are called by one goroutine at a time, the one that changes the rules.
type Flows struct {
	// relayHost is where the rules send what the machine itself sends, the loopback address of the family.
	relayHost netip.Addr
	// open opens the connection tracking of the kernel.
	open func() (Kernel, error)
	// Gateway is set when the rules redirect the traffic the machine routes for other machines as well, to an address of the interface it arrives on: the flows of every address of the machine are those of the relays then, see Forget. It is set before the first rules are installed.
	Gateway bool
	// localAddrs returns the addresses of the machine, see Gateway, a test puts a fake in its place.
	localAddrs func() []netip.Addr

	mut sync.Mutex
	// kernel answers PacketFlow, it is opened with the first rules that redirect datagrams.
	kernel atomic.Pointer[kernelRef]
	// stale are the local ports the datagrams of the machine were redirected to by rules that are gone, the kernel may still send the flows that were opened then to them.
	stale map[int]struct{}
}

// OpenKernel opens the connection tracking of the kernel over netlink, in the network namespace of the caller.
func OpenKernel() (Kernel, error) {
	return openConntrack()
}

// kernelRef holds a Kernel for an atomic.Pointer.
type kernelRef struct {
	Kernel
}

// NewFlows returns the Flows of the datagrams the rules redirect to relayHost, the loopback address of their family. open opens the connection tracking of the kernel, nil opens it over netlink in the network namespace of the caller.
func NewFlows(relayHost netip.Addr, open func() (Kernel, error)) *Flows {
	if open == nil {
		open = OpenKernel
	}
	return &Flows{relayHost: relayHost, open: open}
}

// PacketFlow implements the backend interface of the redirect package. The kernel is asked for the flow whose answers go from the socket of the relay to the address the datagram was received from, and tells what that flow was before it was redirected: the socket of the client and the address it sent to.
func (f *Flows) PacketFlow(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
	ref := f.kernel.Load()
	if ref == nil {
		return client, dst, errors.New("the UDP traffic is not redirected")
	}
	relay, from := addrPort(local), addrPort(remote)
	if !relay.IsValid() || !from.IsValid() {
		return client, dst, fmt.Errorf("the datagram from %s to %s has no IP address and port", remote, local)
	}
	if relay.Addr().Is4() != f.relayHost.Is4() || from.Addr().Is4() != f.relayHost.Is4() {
		return client, dst, fmt.Errorf("the datagram from %s to %s is not of the family the rules redirect", remote, local)
	}

	orig, err := ref.Original(Tuple{Proto: syscall.IPPROTO_UDP, Src: relay, Dst: from})
	if errors.Is(err, syscall.ENOENT) {
		return client, dst, fmt.Errorf("the kernel does not know the flow of the datagram from %s", remote)
	}
	if err != nil {
		return client, dst, err
	}
	// The kernel tracks every flow, a datagram that was sent to the relay itself gets the address of the relay back. Forwarding it would send the relay its own datagrams, over and over.
	if orig.Dst == relay {
		return client, dst, fmt.Errorf("the datagram from %s was not redirected", remote)
	}
	return orig.Src, orig.Dst, nil
}

// Track opens the connection tracking of the kernel for the relay on port, before the rules redirect datagrams to it. The module that answers for it is not part of every kernel, and a datagram whose destination cannot be read back cannot be forwarded: the error wraps errors.ErrUnsupported then.
func (f *Flows) Track(port int) error {
	f.mut.Lock()
	defer f.mut.Unlock()

	ref := f.kernel.Load()
	opened := ref == nil
	if opened {
		kernel, err := f.open()
		if err != nil {
			return unsupported(err)
		}
		ref = &kernelRef{kernel}
	}

	// No flow is answered from a socket to itself, the kernel has to say so.
	relay := netip.AddrPortFrom(f.relayHost, uint16(port))
	_, err := ref.Original(Tuple{Proto: syscall.IPPROTO_UDP, Src: relay, Dst: relay})
	if err != nil && !errors.Is(err, syscall.ENOENT) {
		if opened {
			ref.Close()
		}
		return unsupported(err)
	}
	f.kernel.Store(ref)
	return nil
}

// Stale records the local ports rules that are about to be removed redirect datagrams to, see Forget.
func (f *Flows) Stale(ports ...int) {
	f.mut.Lock()
	defer f.mut.Unlock()

	for _, port := range ports {
		if f.stale == nil {
			f.stale = map[int]struct{}{}
		}
		f.stale[port] = struct{}{}
	}
}

// Forget makes the kernel forget the flows it still sends to the stale ports, except the ports of keep, their relays are running. A flow is redirected for as long as the kernel tracks it, whatever becomes of the rules, and a socket that keeps sending keeps its flow alive: a tunnel would send its datagrams to a relay that is gone until it falls silent.
//
// It is done on a best effort basis, a flow that is not forgotten ends by itself once it is idle.
func (f *Flows) Forget(keep ...int) {
	f.mut.Lock()
	defer f.mut.Unlock()

	var gone []uint16
	for port := range f.stale {
		if !slices.Contains(keep, port) {
			gone = append(gone, uint16(port))
			delete(f.stale, port)
		}
	}
	if len(gone) == 0 {
		return
	}

	// The relay keeps asking for its flows while the table is read.
	kernel, err := f.open()
	if err != nil {
		return
	}
	defer kernel.Close()

	af := uint8(syscall.AF_INET6)
	if f.relayHost.Is4() {
		af = syscall.AF_INET
	}
	relayHosts := []netip.Addr{f.relayHost}
	if f.Gateway {
		relayHosts = append(relayHosts, f.local()...)
	}
	var redirected []Tuple
	_ = kernel.Flows(af, func(orig, reply Tuple) {
		if reply.Proto != syscall.IPPROTO_UDP || !slices.Contains(relayHosts, reply.Src.Addr()) || !slices.Contains(gone, reply.Src.Port()) {
			return
		}
		// What was sent to the port itself was not redirected there.
		if orig.Dst == reply.Src {
			return
		}
		redirected = append(redirected, reply)
	})
	for _, reply := range redirected {
		_ = kernel.Forget(reply)
	}
}

// local returns the addresses of the machine, see localAddrs.
func (f *Flows) local() []netip.Addr {
	if f.localAddrs != nil {
		return f.localAddrs()
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var local []netip.Addr
	for _, addr := range addrs {
		if p, ok := addr.(*net.IPNet); ok {
			if a, ok := netip.AddrFromSlice(p.IP); ok {
				local = append(local, a.Unmap())
			}
		}
	}
	return local
}

// Close stops answering PacketFlow.
func (f *Flows) Close() {
	f.mut.Lock()
	defer f.mut.Unlock()

	if ref := f.kernel.Swap(nil); ref != nil {
		ref.Close()
	}
}

// unsupportedError is why the datagrams of the machine cannot be redirected, it is an errors.ErrUnsupported and the error of the kernel at once.
type unsupportedError struct {
	cause error
}

func unsupported(err error) error {
	return unsupportedError{cause: err}
}

func (e unsupportedError) Error() string {
	return "the UDP traffic cannot be redirected, the kernel does not tell where a redirected datagram was meant to go, it needs the connection tracking over netlink (the nf_conntrack_netlink module): " + e.cause.Error()
}

func (e unsupportedError) Unwrap() []error {
	return []error{errors.ErrUnsupported, e.cause}
}

// addrPort returns the IP address, an IPv4 address unmapped, and the port of a socket address, the result is not valid for anything else.
func addrPort(addr *net.UDPAddr) netip.AddrPort {
	if addr == nil {
		return netip.AddrPort{}
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok || addr.Port <= 0 || addr.Port > 65535 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(addr.Port))
}
