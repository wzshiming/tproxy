package pf

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// The addresses of TestUDPFromUtunAddress6: the machine's address on a utun, and a destination the machine routes to it.
const (
	utunAddress6     = "fd00:7470:7279::1"
	utunDestination6 = "2001:db8:7470::53"
)

// TestUDPFromUtunAddress6 checks that a rule of sources that lets the UDP of an IPv6 address of a utun through, as the
// rules of a TUN or a VPN beside the redirection need, sends it on through the utun, and that the answer the utun gives
// reaches the client, while the DNS queries of every other source are redirected to the relay. macOS takes an IPv6
// packet for an address of a utun only from that interface: an answer of the relay, which comes through lo0, is dropped
// as for no address of the machine, so this UDP has to reach the utun rather than the relay.
func TestUDPFromUtunAddress6(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("skipping, changing the rules of pf needs root")
	}
	tun := openUtun(t)
	runCommand(t, "ifconfig", tun.name, "inet6", utunAddress6, "prefixlen", "64", "up")
	runCommand(t, "route", "-n", "add", "-inet6", "-host", utunDestination6, "-interface", tun.name)
	t.Cleanup(func() { exec.Command("route", "-n", "delete", "-inet6", "-host", utunDestination6).Run() })

	relay, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatalf("failed to open the relay: %v", err)
	}
	defer relay.Close()
	relayed := make(chan string, 16)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := relay.ReadFrom(buf)
			if err != nil {
				return
			}
			relayed <- string(buf[:n])
		}
	}()
	own := spec.Rule{Network: spec.UDP, Sources: []netip.Prefix{netip.MustParsePrefix(utunAddress6 + "/128")}}
	rules := slices.Concat(spec.Rules{own}, bypassed(ipv6Family, testRules(0, 0, relay.LocalAddr().(*net.UDPAddr).Port)))

	pf := &Redirector{f: ipv6Family}
	if err := pf.Redirect(rules); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	t.Cleanup(func() {
		if err := pf.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	t.Logf("the rules are loaded:\n%s", anchorRuleset(pf.f, pf.mark, rules))
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, args := range [][]string{
			{"pfctl", "-a", anchorName6, "-v", "-s", "rules"},
			{"pfctl", "-a", anchorName6, "-v", "-s", "nat"},
			{"pfctl", "-s", "states"},
			{"netstat", "-s", "-f", "inet6", "-p", "ip6"},
		} {
			out, _ := exec.Command(args[0], args[1:]...).CombinedOutput()
			t.Logf("%s:\n%s", strings.Join(args, " "), out)
		}
	})

	// The address is used once duplicate address detection is done with it.
	var client net.PacketConn
	for deadline := time.Now().Add(10 * time.Second); ; {
		client, err = net.ListenPacket("udp6", "["+utunAddress6+"]:0")
		if err == nil || !errors.Is(err, syscall.EADDRNOTAVAIL) || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("failed to open the client on %s: %v", utunAddress6, err)
	}
	defer client.Close()

	clientAddr := netip.MustParseAddrPort(client.LocalAddr().String())
	destination := netip.AddrPortFrom(netip.MustParseAddr(utunDestination6), 53)
	buf := make([]byte, 2048)
	for _, payload := range []string{"query", "again"} {
		if _, err := client.WriteTo([]byte(payload), net.UDPAddrFromAddrPort(destination)); err != nil {
			t.Fatalf("failed to send to %s: %v", destination, err)
		}
		tun.expect6(t, clientAddr, destination, payload)
		tun.send6(t, destination, clientAddr, []byte("answer:"+payload))
		client.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, from, err := client.ReadFrom(buf)
		if err != nil {
			t.Fatalf("the client on %s got no answer to %q from the utun: %v", utunAddress6, payload, err)
		}
		if string(buf[:n]) != "answer:"+payload || from.String() != destination.String() {
			t.Fatalf("the client got %q from %s, want %q from %s", buf[:n], from, "answer:"+payload, destination)
		}
	}
	select {
	case got := <-relayed:
		t.Fatalf("the relay got %q from the address of the utun", got)
	default:
	}
}

// send6 writes a UDP datagram from src to dst into the utun, as the TUN that answers it does.
func (u *utun) send6(t *testing.T, src, dst netip.AddrPort, payload []byte) {
	t.Helper()
	const headers = 40 + 8
	packet := make([]byte, 4+headers+len(payload))
	binary.BigEndian.PutUint32(packet, syscall.AF_INET6)
	ip := packet[4:]
	ip[0] = 6 << 4
	binary.BigEndian.PutUint16(ip[4:], uint16(8+len(payload)))
	ip[6] = syscall.IPPROTO_UDP
	ip[7] = 64
	s, d := src.Addr().As16(), dst.Addr().As16()
	copy(ip[8:], s[:])
	copy(ip[24:], d[:])
	udp := ip[40:]
	binary.BigEndian.PutUint16(udp[0:], src.Port())
	binary.BigEndian.PutUint16(udp[2:], dst.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(payload)))
	copy(udp[8:], payload)
	// The checksum covers the pseudo header of IPv6 and the datagram, IPv6 requires it.
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(ip[8:40])
	sum += uint32(len(udp)) + syscall.IPPROTO_UDP
	add(udp)
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	checksum := ^uint16(sum)
	if checksum == 0 {
		checksum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], checksum)
	if _, err := u.file.Write(packet); err != nil {
		t.Fatalf("failed to write to %s: %v", u.name, err)
	}
}

// expect6 waits for the UDP datagram from src to dst with the payload want to leave through the utun.
func (u *utun) expect6(t *testing.T, src, dst netip.AddrPort, want string) {
	t.Helper()
	buf := make([]byte, 65535)
	u.file.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		n, err := u.file.Read(buf)
		if err != nil {
			t.Fatalf("%q from %s to %s never left through %s: %v", want, src, dst, u.name, err)
		}
		packet := buf[:n]
		if len(packet) < 4+40+8 || binary.BigEndian.Uint32(packet) != syscall.AF_INET6 {
			continue
		}
		ip := packet[4:]
		if ip[6] != syscall.IPPROTO_UDP {
			continue
		}
		s, _ := netip.AddrFromSlice(ip[8:24])
		d, _ := netip.AddrFromSlice(ip[24:40])
		udp := ip[40:]
		if netip.AddrPortFrom(s, binary.BigEndian.Uint16(udp[0:])) == src && netip.AddrPortFrom(d, binary.BigEndian.Uint16(udp[2:])) == dst && string(udp[8:]) == want {
			return
		}
	}
}
