package iptables

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"
)

// relayHost is where a REDIRECT rule sends what the machine itself sends.
var relayHost = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// OriginalPacketDestination implements the backend interface of the redirect
// package. The kernel is asked for the flow whose answers go from the socket
// of the relay to the address the datagram was received from, and tells where
// that flow was going before it was redirected.
func (r *Redirector) OriginalPacketDestination(local, remote *net.UDPAddr) (*net.UDPAddr, error) {
	flows := r.flows.Load()
	if flows == nil {
		return nil, errors.New("the UDP traffic is not redirected")
	}
	relay, client := addrPort(local), addrPort(remote)
	if !relay.IsValid() || !client.IsValid() {
		return nil, fmt.Errorf("the datagram from %s to %s is not an IPv4 datagram", remote, local)
	}

	orig, err := flows.original(flowTuple{proto: syscall.IPPROTO_UDP, src: relay, dst: client})
	if errors.Is(err, syscall.ENOENT) {
		return nil, fmt.Errorf("the kernel does not know the flow of the datagram from %s", remote)
	}
	if err != nil {
		return nil, err
	}
	// The kernel tracks every flow, a datagram that was sent to the relay
	// itself gets the address of the relay back. Forwarding it would send the
	// relay its own datagrams, over and over.
	if orig.dst == relay {
		return nil, fmt.Errorf("the datagram from %s was not redirected", remote)
	}
	return net.UDPAddrFromAddrPort(orig.dst), nil
}

// trackFlows opens the connection tracking of the kernel for the relay on
// port. The module that answers for it is not part of every kernel, and a
// datagram whose destination cannot be read back cannot be forwarded: the
// error wraps errors.ErrUnsupported then. The caller holds the lock.
func (r *Redirector) trackFlows(port int) error {
	flows := r.flows.Load()
	opened := flows == nil
	if opened {
		var err error
		flows, err = openFlows()
		if err != nil {
			return unsupported(err)
		}
	}

	// No flow is answered from a socket to itself, the kernel has to say so.
	relay := netip.AddrPortFrom(relayHost, uint16(port))
	_, err := flows.original(flowTuple{proto: syscall.IPPROTO_UDP, src: relay, dst: relay})
	if err != nil && !errors.Is(err, syscall.ENOENT) {
		if opened {
			flows.Close()
		}
		return unsupported(err)
	}
	r.flows.Store(flows)
	return nil
}

// unsupportedError is why the datagrams of the machine cannot be redirected,
// it is an errors.ErrUnsupported and the error of the kernel at once.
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

// forgetFlows makes the kernel forget the flows it still sends to the stale
// ports, except the ports of keep, their relays are running. A flow is
// redirected for as long as the kernel tracks it, whatever becomes of the
// rules, and a socket that keeps sending keeps its flow alive: a tunnel would
// send its datagrams to a relay that is gone until it falls silent.
//
// It is done on a best effort basis, a flow that is not forgotten ends by
// itself once it is idle. The caller holds the lock.
func (r *Redirector) forgetFlows(keep ...int) {
	var gone []uint16
	for port := range r.stale {
		if !slices.Contains(keep, port) {
			gone = append(gone, uint16(port))
			delete(r.stale, port)
		}
	}
	if len(gone) == 0 {
		return
	}

	// The relay keeps asking for its flows while the table is read.
	flows, err := openFlows()
	if err != nil {
		return
	}
	defer flows.Close()

	var redirected []flowTuple
	_ = flows.flows(func(orig, reply flowTuple) {
		if reply.proto != syscall.IPPROTO_UDP || reply.src.Addr() != relayHost || !slices.Contains(gone, reply.src.Port()) {
			return
		}
		// What was sent to the port itself was not redirected there.
		if orig.dst == reply.src {
			return
		}
		redirected = append(redirected, reply)
	})
	for _, reply := range redirected {
		_ = flows.forget(reply)
	}
}

// addrPort returns the IPv4 address and the port of a socket address, the
// result is not valid for anything else.
func addrPort(addr *net.UDPAddr) netip.AddrPort {
	if addr == nil {
		return netip.AddrPort{}
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok || !ip.Unmap().Is4() || addr.Port <= 0 || addr.Port > 65535 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(addr.Port))
}
