package iptables

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"testing"
)

// kernelRequest is a message a conntrack sent to the kernel of a test.
type kernelRequest struct {
	message, flags uint16
	seq            uint32
	family         uint8
	attrs          map[uint16][]byte
}

// reply returns the flow the request carries, as its destination answers it.
func (r kernelRequest) reply(t *testing.T) flowTuple {
	t.Helper()
	tuple, ok := parseTuple(r.attrs[ctaTupleReply])
	if !ok {
		t.Errorf("the request carries no flow: %v", r.attrs)
	}
	return tuple
}

// fakeKernel plays the kernel on the other end of a conntrack. Every request is handed to answer, which returns the datagrams the kernel sends back, each of them made of messages.
func fakeKernel(t *testing.T, answer func(request kernelRequest) [][]byte) *conntrack {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair: %v", err)
	}
	timeout := syscall.Timeval{Sec: 5}
	if err := syscall.SetsockoptTimeval(fds[0], syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		t.Fatalf("SetsockoptTimeval: %v", err)
	}
	flows := &conntrack{fd: fds[0], buf: make([]byte, 64<<10)}

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64<<10)
		for {
			n, err := syscall.Read(fds[1], buf)
			if err == syscall.EINTR {
				continue
			}
			if err != nil || n < nlmsgHeaderLen+nfgenmsgLen {
				return
			}
			request := kernelRequest{
				message: host.Uint16(buf[4:6]),
				flags:   host.Uint16(buf[6:8]),
				seq:     host.Uint32(buf[8:12]),
				family:  buf[nlmsgHeaderLen],
				attrs:   parseAttrs(buf[nlmsgHeaderLen+nfgenmsgLen : n]),
			}
			if length := host.Uint32(buf[0:4]); int(length) != n {
				t.Errorf("the request says it has %d bytes, it has %d", length, n)
			}
			for _, datagram := range answer(request) {
				if _, err := syscall.Write(fds[1], datagram); err != nil {
					return
				}
			}
		}
	}()
	t.Cleanup(func() {
		flows.Close()
		// The kernel of the test stops reading once its end is shut down.
		syscall.Shutdown(fds[1], syscall.SHUT_RDWR)
		<-done
		syscall.Close(fds[1])
	})
	return flows
}

// kernelMessage is one netlink message of the kernel.
func kernelMessage(typ uint16, seq uint32, payload []byte) []byte {
	msg := make([]byte, nlmsgHeaderLen, nlmsgHeaderLen+len(payload))
	host.PutUint16(msg[4:6], typ)
	host.PutUint32(msg[8:12], seq)
	msg = append(msg, payload...)
	host.PutUint32(msg[0:4], uint32(len(msg)))
	for len(msg)%4 != 0 {
		msg = append(msg, 0)
	}
	return msg
}

// kernelFlow is the message the kernel describes a flow with.
func kernelFlow(seq uint32, orig, reply flowTuple) []byte {
	payload := []byte{addrFamily(orig), 0, 0, 0}
	payload = append(payload, tupleAttr(ctaTupleOrig, orig)...)
	payload = append(payload, tupleAttr(ctaTupleReply, reply)...)
	// The status of the flow, and whatever else the kernel adds.
	payload = append(payload, attr(3, []byte{0, 0, 0, 0x3e})...)
	return kernelMessage(nfnlSubsysConntrack<<8, seq, payload)
}

// kernelError is the message the kernel ends a request with, errno is zero when it only acknowledges the request.
func kernelError(seq uint32, errno syscall.Errno) []byte {
	payload := make([]byte, 4+nlmsgHeaderLen)
	host.PutUint32(payload[0:4], uint32(-int32(errno)))
	return kernelMessage(syscall.NLMSG_ERROR, seq, payload)
}

func udpTuple(src, dst string) flowTuple {
	return flowTuple{proto: syscall.IPPROTO_UDP, src: netip.MustParseAddrPort(src), dst: netip.MustParseAddrPort(dst)}
}

func TestConntrackOriginal(t *testing.T) {
	orig := udpTuple("192.168.1.5:40000", "8.8.8.8:443")
	reply := udpTuple("127.0.0.1:1081", "192.168.1.5:40000")

	flows := fakeKernel(t, func(request kernelRequest) [][]byte {
		if request.message != nfnlSubsysConntrack<<8|conntrackGet || request.flags != syscall.NLM_F_REQUEST {
			t.Errorf("the request is the message %#x with the flags %#x", request.message, request.flags)
		}
		if request.family != syscall.AF_INET {
			t.Errorf("the request is for the address family %d", request.family)
		}
		if got := request.reply(t); got != reply {
			if got.dst.Port() == 1 {
				return [][]byte{kernelError(request.seq, syscall.ENOENT)}
			}
			t.Errorf("the request is for the flow %v, want %v", got, reply)
		}
		// What is left of an earlier request comes first, in a datagram of its own and next to the answer.
		return [][]byte{
			kernelFlow(request.seq-1, reply, orig),
			slices.Concat(kernelFlow(request.seq+7, reply, orig), kernelFlow(request.seq, orig, reply)),
		}
	})

	got, err := flows.original(reply)
	if err != nil {
		t.Fatalf("original: %v", err)
	}
	if got != orig {
		t.Fatalf("original = %v, want %v", got, orig)
	}

	// A flow the kernel does not know.
	unknown := reply
	unknown.dst = netip.MustParseAddrPort("192.168.1.5:1")
	if _, err := flows.original(unknown); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("original of an unknown flow: %v, want ENOENT", err)
	}

	// The socket still works after an error.
	if got, err := flows.original(reply); err != nil || got != orig {
		t.Fatalf("original = %v, %v, want %v", got, err, orig)
	}

	if err := flows.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := flows.original(reply); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("original after Close: %v, want net.ErrClosed", err)
	}
	if err := flows.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

// TestConntrackBrokenAnswers checks the answers that tell nothing, the relay must not forward a datagram on the strength of them.
func TestConntrackBrokenAnswers(t *testing.T) {
	reply := udpTuple("127.0.0.1:1081", "192.168.1.5:40000")
	for name, answer := range map[string]func(seq uint32) []byte{
		"a flow without addresses": func(seq uint32) []byte {
			return kernelMessage(nfnlSubsysConntrack<<8, seq, []byte{syscall.AF_INET, 0, 0, 0})
		},
		"a flow without ports": func(seq uint32) []byte {
			payload := []byte{syscall.AF_INET, 0, 0, 0}
			payload = append(payload, nestedAttr(ctaTupleOrig,
				nestedAttr(ctaTupleIP, attr(ctaIPv4Src, []byte{1, 2, 3, 4}), attr(ctaIPv4Dst, []byte{5, 6, 7, 8})),
				nestedAttr(ctaTupleProto, attr(ctaProtoNum, []byte{syscall.IPPROTO_ICMP})),
			)...)
			return kernelMessage(nfnlSubsysConntrack<<8, seq, payload)
		},
		"a message that is cut short": func(seq uint32) []byte {
			msg := kernelFlow(seq, reply, reply)
			return msg[:len(msg)-8]
		},
		"an error that is cut short": func(seq uint32) []byte {
			return kernelMessage(syscall.NLMSG_ERROR, seq, []byte{0, 0})
		},
	} {
		t.Run(name, func(t *testing.T) {
			flows := fakeKernel(t, func(request kernelRequest) [][]byte {
				return [][]byte{answer(request.seq)}
			})
			if got, err := flows.original(reply); err == nil {
				t.Fatalf("original = %v, want an error", got)
			}
		})
	}
}

func TestConntrackFlows(t *testing.T) {
	first := [2]flowTuple{udpTuple("192.168.1.5:40000", "8.8.8.8:443"), udpTuple("127.0.0.1:1081", "192.168.1.5:40000")}
	second := [2]flowTuple{udpTuple("192.168.1.5:40001", "8.8.4.4:53"), udpTuple("127.0.0.1:1053", "192.168.1.5:40001")}
	third := [2]flowTuple{udpTuple("192.168.1.5:40002", "1.1.1.1:53"), udpTuple("1.1.1.1:53", "192.168.1.5:40002")}
	third[0].proto, third[1].proto = syscall.IPPROTO_TCP, syscall.IPPROTO_TCP

	flows := fakeKernel(t, func(request kernelRequest) [][]byte {
		if request.message != nfnlSubsysConntrack<<8|conntrackGet || request.flags != syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP {
			t.Errorf("the request is the message %#x with the flags %#x", request.message, request.flags)
		}
		if len(request.attrs) != 0 {
			t.Errorf("the request for every flow carries %v", request.attrs)
		}
		// A flow without ports, an ICMP flow, is none of the business of the caller.
		icmp := kernelMessage(nfnlSubsysConntrack<<8, request.seq, []byte{syscall.AF_INET, 0, 0, 0})
		return [][]byte{
			slices.Concat(kernelFlow(request.seq, first[0], first[1]), icmp, kernelFlow(request.seq, second[0], second[1])),
			kernelFlow(request.seq, third[0], third[1]),
			kernelMessage(syscall.NLMSG_DONE, request.seq, []byte{0, 0, 0, 0}),
		}
	})

	var got [][2]flowTuple
	err := flows.flows(syscall.AF_INET, func(orig, reply flowTuple) {
		got = append(got, [2]flowTuple{orig, reply})
	})
	if err != nil {
		t.Fatalf("flows: %v", err)
	}
	if want := [][2]flowTuple{first, second, third}; !slices.Equal(got, want) {
		t.Fatalf("flows = %v, want %v", got, want)
	}
}

func TestConntrackForget(t *testing.T) {
	reply := udpTuple("127.0.0.1:1081", "192.168.1.5:40000")

	var mut sync.Mutex
	var forgotten []flowTuple
	flows := fakeKernel(t, func(request kernelRequest) [][]byte {
		if request.message != nfnlSubsysConntrack<<8|conntrackDelete || request.flags != syscall.NLM_F_REQUEST|syscall.NLM_F_ACK {
			t.Errorf("the request is the message %#x with the flags %#x", request.message, request.flags)
		}
		// A request without a flow empties the table of the kernel.
		tuple := request.reply(t)
		mut.Lock()
		defer mut.Unlock()
		if slices.Contains(forgotten, tuple) {
			return [][]byte{kernelError(request.seq, syscall.ENOENT)}
		}
		forgotten = append(forgotten, tuple)
		return [][]byte{kernelError(request.seq, 0)}
	})

	if err := flows.forget(reply); err != nil {
		t.Fatalf("forget: %v", err)
	}
	if err := flows.forget(reply); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("forget of a flow that is gone: %v, want ENOENT", err)
	}
	mut.Lock()
	defer mut.Unlock()
	if !slices.Equal(forgotten, []flowTuple{reply}) {
		t.Fatalf("the kernel forgot %v, want %v", forgotten, reply)
	}
}

// TestConntrackIPv6 checks that an IPv6 flow is asked for in the IPv6 family and with IPv6 addresses, and read back.
func TestConntrackIPv6(t *testing.T) {
	orig := udpTuple("[2001:db8::5]:40000", "[2001:4860:4860::8888]:443")
	reply := udpTuple("[::1]:1081", "[2001:db8::5]:40000")
	flows := fakeKernel(t, func(request kernelRequest) [][]byte {
		if request.family != syscall.AF_INET6 {
			t.Errorf("the request is of the family %d, want %d", request.family, syscall.AF_INET6)
		}
		ip := parseAttrs(parseAttrs(request.attrs[ctaTupleReply])[ctaTupleIP])
		if len(ip[ctaIPv6Src]) != 16 || len(ip[ctaIPv6Dst]) != 16 || ip[ctaIPv4Src] != nil {
			t.Errorf("the request does not carry IPv6 addresses: %v", ip)
		}
		if got := request.reply(t); got != reply {
			t.Errorf("the request asks for %v, want %v", got, reply)
		}
		return [][]byte{kernelFlow(request.seq, orig, reply)}
	})
	got, err := flows.original(reply)
	if err != nil {
		t.Fatalf("original: %v", err)
	}
	if got != orig {
		t.Fatalf("original = %v, want %v", got, orig)
	}
}

func TestParseTupleRoundTrip(t *testing.T) {
	for _, tuple := range []flowTuple{
		udpTuple("192.168.1.5:40000", "8.8.8.8:443"),
		udpTuple("[2001:db8::5]:40000", "[2001:db8::1]:53"),
	} {
		got, ok := parseTuple(parseAttrs(tupleAttr(ctaTupleOrig, tuple))[ctaTupleOrig])
		if !ok || got != tuple {
			t.Errorf("parseTuple(tupleAttr(%v)) = %v, %v", tuple, got, ok)
		}
	}
}
