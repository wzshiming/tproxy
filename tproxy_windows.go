package tproxy

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"syscall"
)

const (
	// divertPriority is the priority of the WinDivert handle, the default is a
	// good middle ground.
	divertPriority = 0

	// maxPacketSize is large enough for any IPv4 packet.
	maxPacketSize = 0xFFFF

	dnsPortNumber = 53
)

// winDivert redirects the traffic with WinDivert.
//
// Windows has no packet filter that can translate addresses, so the packets
// are reflected instead: the source and the destination of an outgoing packet
// are swapped and the packet is injected back into the inbound path of the
// machine, where the proxy picks it up. The reflection keeps the address of
// the original destination as the source of the connection, only the port has
// to be looked up again, see originalDestination.
//
// Nothing is written to the configuration of the system, closing the handle
// puts the traffic back on its normal path.
type winDivert struct {
	mut         sync.Mutex
	bypassCidrs []string
	session     *divertSession
}

func newTProxy(byPassRoutes []string) (TProxy, error) {
	return &winDivert{bypassCidrs: byPassRoutes}, nil
}

func (w *winDivert) Redirect(snetPort int, dnsPort int, dnsHost string) error {
	if err := checkRedirect(snetPort, dnsPort, dnsHost); err != nil {
		return err
	}

	w.mut.Lock()
	defer w.mut.Unlock()

	w.stop()

	filter, err := w.filter(snetPort, dnsPort, dnsHost)
	if err != nil {
		return err
	}
	handle, err := divertOpen(filter, divertLayerNetwork, divertPriority, 0)
	if err != nil {
		return err
	}

	session := &divertSession{
		handle:   handle,
		snetPort: uint16(snetPort),
		dnsPort:  uint16(dnsPort),
	}
	session.wg.Add(1)
	go session.serve()
	w.session = session
	return nil
}

func (w *winDivert) Close() error {
	w.mut.Lock()
	defer w.mut.Unlock()

	w.stop()
	return nil
}

func (w *winDivert) stop() {
	if w.session == nil {
		return
	}
	w.session.close()
	w.session = nil
	redirected.reset()
}

// filter is the WinDivert filter of the packets that have to be reflected, the
// traffic that does not match it keeps flowing as usual.
func (w *winDivert) filter(snetPort int, dnsPort int, dnsHost string) (string, error) {
	bypass, err := bypassExpr(w.bypassCidrs)
	if err != nil {
		return "", err
	}

	terms := []string{
		// The answers of the proxy, they are reflected again so the client
		// sees them coming from the address it asked for.
		fmt.Sprintf("(tcp and tcp.SrcPort == %d)", snetPort),
		// The traffic of a client. The connections the proxy opens on behalf
		// of a client leave from a port of the reserved range, see Dialer,
		// they must never be redirected again, and neither is the traffic to
		// the upstream DNS server.
		fmt.Sprintf("(tcp and %s and %s and %s)", notReservedPort("tcp"), notAddr(dnsHost), bypass),
	}
	if dnsPort != 0 {
		terms = append(terms,
			fmt.Sprintf("(udp and udp.SrcPort == %d)", dnsPort),
			fmt.Sprintf("(udp and udp.DstPort == %d and %s and %s and %s)",
				dnsPortNumber, notReservedPort("udp"), notAddr(dnsHost), bypass),
		)
	}
	return "outbound and ip and !loopback and (" + strings.Join(terms, " or ") + ")", nil
}

// bypassExpr is the test that fails for the destinations that are never
// redirected. The filter language has no notion of a CIDR, and it can only
// negate a single test, so the networks are merged into as few ranges of
// addresses as possible and every range is turned into a pair of tests.
func bypassExpr(cidrs []string) (string, error) {
	ranges, err := mergeRanges(cidrs)
	if err != nil {
		return "", err
	}
	if len(ranges) == 0 {
		return "true", nil
	}

	tests := make([]string, 0, len(ranges))
	for _, r := range ranges {
		tests = append(tests, fmt.Sprintf("(ip.DstAddr < %s or ip.DstAddr > %s)", addrString(r.first), addrString(r.last)))
	}
	return strings.Join(tests, " and "), nil
}

// addrRange is a range of IPv4 addresses, both ends included.
type addrRange struct {
	first, last uint32
}

// mergeRanges turns the networks into the ranges of addresses they cover and
// joins the ones that overlap or follow each other.
func mergeRanges(cidrs []string) ([]addrRange, error) {
	ranges := make([]addrRange, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
		}
		first := ipNet.IP.To4()
		if first == nil {
			// Only IPv4 is redirected, so IPv6 needs no exception.
			continue
		}
		value := binary.BigEndian.Uint32(first)
		ranges = append(ranges, addrRange{first: value, last: value | ^binary.BigEndian.Uint32(ipNet.Mask)})
	}
	slices.SortFunc(ranges, func(a, b addrRange) int { return cmp.Compare(a.first, b.first) })

	merged := make([]addrRange, 0, len(ranges))
	for _, r := range ranges {
		last := len(merged) - 1
		if last >= 0 && (merged[last].last == math.MaxUint32 || r.first <= merged[last].last+1) {
			merged[last].last = max(merged[last].last, r.last)
			continue
		}
		merged = append(merged, r)
	}
	return merged, nil
}

func addrString(value uint32) string {
	ip := make(net.IP, net.IPv4len)
	binary.BigEndian.PutUint32(ip, value)
	return ip.String()
}

func notReservedPort(proto string) string {
	return fmt.Sprintf("(%s.SrcPort < %d or %s.SrcPort > %d)",
		proto, reservedPortLow, proto, reservedPortHigh)
}

func notAddr(host string) string {
	if ip := net.ParseIP(host); ip == nil || ip.To4() == nil {
		return "true"
	}
	return fmt.Sprintf("ip.DstAddr != %s", host)
}

// divertSession is a single run of the reflection loop, it owns the WinDivert
// handle that feeds it.
type divertSession struct {
	handle   syscall.Handle
	snetPort uint16
	dnsPort  uint16

	wg     sync.WaitGroup
	mut    sync.Mutex
	closed bool
}

func (s *divertSession) close() {
	s.mut.Lock()
	if !s.closed {
		_ = divertShutdown(s.handle)
	}
	s.mut.Unlock()

	s.wg.Wait()
	s.closeHandle()
}

func (s *divertSession) closeHandle() {
	s.mut.Lock()
	defer s.mut.Unlock()

	if s.closed {
		return
	}
	s.closed = true
	_ = divertClose(s.handle)
}

func (s *divertSession) serve() {
	defer s.wg.Done()

	packet := make([]byte, maxPacketSize)
	addr := new(divertAddress)
	for {
		n, err := divertRecv(s.handle, packet, addr)
		if err != nil {
			if errors.Is(err, errorInsufficientBuffer) {
				continue
			}
			// The handle was shut down, or it broke down, either way it has to
			// be closed so the traffic flows again.
			s.closeHandle()
			return
		}

		switch s.rewrite(packet[:n], addr) {
		case actionDrop:
			continue
		case actionReflect:
			if err := divertCalcChecksums(packet[:n], addr); err != nil {
				continue
			}
		}
		_ = divertSend(s.handle, packet[:n], addr)
	}
}

type action int

const (
	// actionPass re-injects the packet the way it was captured.
	actionPass action = iota
	// actionReflect injects the rewritten packet into the inbound path.
	actionReflect
	// actionDrop throws the packet away.
	actionDrop
)

// rewrite reflects a captured packet, the addresses are swapped and one of the
// ports is replaced, so the packet arrives at the proxy, or at the client,
// with the addresses both ends expect.
func (s *divertSession) rewrite(packet []byte, addr *divertAddress) action {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return actionPass
	}
	headerLen := int(packet[0]&0x0f) * 4
	if headerLen < 20 || len(packet) < headerLen+8 {
		return actionPass
	}

	proto := packet[9]
	src, dst := packet[12:16], packet[16:20]
	header := packet[headerLen:]
	srcPort := binary.BigEndian.Uint16(header[0:2])
	dstPort := binary.BigEndian.Uint16(header[2:4])

	var localPort uint16
	switch proto {
	case syscall.IPPROTO_TCP:
		localPort = s.snetPort
	case syscall.IPPROTO_UDP:
		localPort = s.dnsPort
	default:
		return actionPass
	}
	if localPort == 0 {
		return actionPass
	}

	if srcPort == localPort {
		// An answer of the proxy, the client is waiting for it on the address
		// it asked for in the first place.
		port, ok := redirected.lookup(proto, dst, dstPort)
		if !ok {
			// Nothing was redirected to this address, the connection was not
			// opened by a client of the proxy.
			return actionDrop
		}
		reflect(src, dst, addr)
		binary.BigEndian.PutUint16(header[0:2], port)
		return actionReflect
	}

	// A packet of a client, the destination it asked for is kept so the proxy
	// can read it back, only the port has to be remembered.
	redirected.add(proto, dst, srcPort, dstPort)
	reflect(src, dst, addr)
	binary.BigEndian.PutUint16(header[2:4], localPort)
	return actionReflect
}

// reflect swaps the addresses of a packet and turns it into an inbound one, so
// the machine receives what it was about to send.
func reflect(src, dst []byte, addr *divertAddress) {
	var tmp [net.IPv4len]byte
	copy(tmp[:], dst)
	copy(dst, src)
	copy(src, tmp[:])
	addr.setOutbound(false)
}
