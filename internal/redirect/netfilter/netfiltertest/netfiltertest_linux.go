// Package netfiltertest provides a connection tracking of the kernel for the tests of the backends built on package netfilter.
package netfiltertest

import (
	"net/netip"
	"slices"
	"sync"
	"syscall"

	"github.com/wzshiming/tproxy/internal/redirect/netfilter"
)

// Kernel is a connection tracking that knows the flows it is given, by the direction their destination answers them in, and nothing else. Err, when set, is what every question to it fails with.
type Kernel struct {
	mut       sync.Mutex
	known     map[netfilter.Tuple]netfilter.Tuple
	forgotten []netfilter.Tuple
	err       error
}

// New returns a Kernel that tracks the flows of known, the original direction of each by its reply direction.
func New(known map[netfilter.Tuple]netfilter.Tuple) *Kernel {
	k := &Kernel{known: map[netfilter.Tuple]netfilter.Tuple{}}
	for reply, orig := range known {
		k.known[reply] = orig
	}
	return k
}

// Broken returns a Kernel whose every answer is err, as one without the connection tracking over netlink.
func Broken(err error) *Kernel {
	return &Kernel{err: err}
}

// Open opens the Kernel, it is the open function of netfilter.NewFlows.
func (k *Kernel) Open() (netfilter.Kernel, error) {
	return conn{k}, nil
}

// Forgotten returns the flows the kernel was made to forget so far, in the order of the ports of their reply directions.
func (k *Kernel) Forgotten() []netfilter.Tuple {
	k.mut.Lock()
	defer k.mut.Unlock()
	sorted := slices.Clone(k.forgotten)
	slices.SortFunc(sorted, func(a, b netfilter.Tuple) int { return int(a.Src.Port()) - int(b.Src.Port()) })
	return sorted
}

// UDP returns the UDP direction of a flow from src to dst.
func UDP(src, dst string) netfilter.Tuple {
	return netfilter.Tuple{Proto: syscall.IPPROTO_UDP, Src: netip.MustParseAddrPort(src), Dst: netip.MustParseAddrPort(dst)}
}

// conn is an open Kernel.
type conn struct {
	k *Kernel
}

func (c conn) Original(reply netfilter.Tuple) (netfilter.Tuple, error) {
	c.k.mut.Lock()
	defer c.k.mut.Unlock()
	if c.k.err != nil {
		return netfilter.Tuple{}, c.k.err
	}
	orig, ok := c.k.known[reply]
	if !ok {
		return netfilter.Tuple{}, syscall.ENOENT
	}
	return orig, nil
}

func (c conn) Forget(reply netfilter.Tuple) error {
	c.k.mut.Lock()
	defer c.k.mut.Unlock()
	if c.k.err != nil {
		return c.k.err
	}
	if _, ok := c.k.known[reply]; !ok {
		return syscall.ENOENT
	}
	delete(c.k.known, reply)
	c.k.forgotten = append(c.k.forgotten, reply)
	return nil
}

func (c conn) Flows(af uint8, yield func(orig, reply netfilter.Tuple)) error {
	c.k.mut.Lock()
	var flows [][2]netfilter.Tuple
	for reply, orig := range c.k.known {
		// The kernel dumps the flows of the family it is asked for.
		if (reply.Src.Addr().Is4() && af == syscall.AF_INET) || (!reply.Src.Addr().Is4() && af == syscall.AF_INET6) {
			flows = append(flows, [2]netfilter.Tuple{orig, reply})
		}
	}
	err := c.k.err
	c.k.mut.Unlock()
	if err != nil {
		return err
	}
	for _, flow := range flows {
		yield(flow[0], flow[1])
	}
	return nil
}

func (c conn) Close() error {
	return nil
}
