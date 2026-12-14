package pf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// The test of this file needs a network that another machine sends from, a utun interface is one: what the machine routes to it is read from the socket the interface was opened with, and what is written to that socket comes in on the interface, as if a machine behind it had sent it. The rules are loaded for this interface instead of the one of the default route, the traffic of the machine is left alone.
const (
	// tunAddress is the address of the machine on the interface, and tunPeer the other end of it.
	tunAddress = "198.51.100.2"
	tunPeer    = "198.51.100.1"
	// tunClient is a client on the network behind the interface, an address that is redirected.
	tunClient = "1.2.3.6"
	// tunServer is where a UDP server of the machine listens.
	tunServer = tunAddress + ":7003"
)

// TestInboundAnswer checks what a UDP server of the machine answers to a client on the network: it leaves the machine the way the server sent it, while what a program of the machine sends to the same client is redirected. The test first takes the rule that makes the difference away and sees the answer captured, it would not notice anything otherwise.
func TestInboundAnswer(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("skipping, changing the rules of pf needs root")
	}
	tun := openUtun(t)
	runCommand(t, "ifconfig", tun.name, "inet", tunAddress, tunPeer, "up")
	runCommand(t, "route", "-n", "add", "-host", tunClient, "-interface", tun.name)
	t.Cleanup(func() { exec.Command("route", "-n", "delete", "-host", tunClient).Run() })

	relay, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to open the relay: %v", err)
	}
	defer relay.Close()
	rules := bypassed(ipv4, testRules(0, relay.LocalAddr().(*net.UDPAddr).Port, 0))

	server, err := net.ListenPacket("udp4", tunServer)
	if err != nil {
		t.Fatalf("failed to open the server on %s: %v", tunServer, err)
	}
	defer server.Close()
	heard := make(chan string, 16)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			heard <- from.String() + " " + string(buf[:n])
			server.WriteTo(append([]byte("answer:"), buf[:n]...), from)
		}
	}()

	pf := &Redirector{f: ipv4}
	if err := pf.Redirect(rules); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	t.Cleanup(func() {
		if err := pf.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	t.Logf("the rules are loaded for %s:\n%s%s", tun.name, inboundRuleset(pf.f, rules), anchorRuleset(pf.f, pf.mark, rules))
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		// What pf made of the rules and the flows.
		for _, args := range [][]string{
			{"-a", inboundAnchorName, "-v", "-s", "rules"},
			{"-a", anchorName, "-v", "-s", "rules"},
			{"-v", "-s", "rules"},
			{"-s", "states"},
		} {
			out, _ := exec.Command("pfctl", args...).CombinedOutput()
			t.Logf("pfctl %s:\n%s", strings.Join(args, " "), out)
		}
	})

	// What a program of the machine sends to the client is redirected, the rules work on this interface.
	local, err := net.Dial("udp4", tunClient+":9054")
	if err != nil {
		t.Fatalf("failed to dial %s: %v", tunClient, err)
	}
	defer local.Close()
	if _, err := local.Write([]byte("outgoing")); err != nil {
		t.Fatalf("failed to send: %v", err)
	}
	expectAtRelay(t, relay, "outgoing")

	// Without the rule, the answer of the server is redirected like that.
	runCommand(t, "pfctl", "-a", inboundAnchorName, "-F", "rules")
	control := netip.MustParseAddrPort(tunClient + ":9055")
	tun.send(t, control, netip.MustParseAddrPort(tunServer), []byte("control"))
	expectHeard(t, heard, control.String()+" control")
	expectAtRelay(t, relay, "answer:control")

	// With it, the answer leaves through the interface.
	if err := pf.Redirect(rules); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	client := netip.MustParseAddrPort(tunClient + ":9053")
	for _, payload := range []string{"hello", "again"} {
		tun.send(t, client, netip.MustParseAddrPort(tunServer), []byte(payload))
		expectHeard(t, heard, client.String()+" "+payload)
		tun.expect(t, netip.MustParseAddrPort(tunServer), client, "answer:"+payload)
	}
	expectNothingAtRelay(t, relay, "answer:")

	// And what the program sends is still redirected.
	if _, err := local.Write([]byte("outgoing again")); err != nil {
		t.Fatalf("failed to send: %v", err)
	}
	expectAtRelay(t, relay, "outgoing again")
}

func runCommand(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %s: %s: %v", name, strings.Join(args, " "), bytes.TrimSpace(out), err)
	}
}

func expectHeard(t *testing.T, heard <-chan string, want string) {
	t.Helper()
	select {
	case got := <-heard:
		if got != want {
			t.Fatalf("the server heard %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the server did not hear %q", want)
	}
}

// expectAtRelay waits for a datagram with the payload at the relay.
func expectAtRelay(t *testing.T, relay net.PacketConn, want string) {
	t.Helper()
	buf := make([]byte, 2048)
	relay.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		n, from, err := relay.ReadFrom(buf)
		if err != nil {
			t.Fatalf("the relay did not receive %q: %v", want, err)
		}
		if string(buf[:n]) == want {
			return
		}
		t.Logf("the relay received %q from %s", buf[:n], from)
	}
}

// expectNothingAtRelay checks that the relay receives no datagram of the test, one whose payload starts with prefix, for a while.
// The rules redirect every UDP datagram of the machine, so what its other programs send, such as the QUIC of its services, may reach the relay as well: it is logged and left alone.
func expectNothingAtRelay(t *testing.T, relay net.PacketConn, prefix string) {
	t.Helper()
	buf := make([]byte, 2048)
	relay.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	for {
		n, from, err := relay.ReadFrom(buf)
		if err != nil {
			return
		}
		if strings.HasPrefix(string(buf[:n]), prefix) {
			t.Fatalf("the relay received %q from %s", buf[:n], from)
		}
		t.Logf("the relay received %q from %s, which is not of the test", buf[:n], from)
	}
}

// utun is a tunnel interface of the test.
type utun struct {
	name string
	file *os.File
}

const (
	afSystem        = 32
	afSysControl    = 2
	sysprotoControl = 2
	// _IOWR('N', 3, struct ctl_info)
	ctlIOCGInfo   = 0xc0644e03
	utunOptIfname = 2
	utunControl   = "com.apple.net.utun_control"
)

// openUtun opens a new utun interface, it goes away when the test is done.
func openUtun(t *testing.T) *utun {
	t.Helper()
	fd, err := syscall.Socket(afSystem, syscall.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		t.Fatalf("failed to open a control socket: %v", err)
	}
	ok := false
	defer func() {
		if !ok {
			syscall.Close(fd)
		}
	}()

	var info struct {
		id   uint32
		name [96]byte
	}
	copy(info.name[:], utunControl)
	if err := ioctl(uintptr(fd), ctlIOCGInfo, unsafe.Pointer(&info)); err != nil {
		t.Fatalf("failed to look %s up: %v", utunControl, err)
	}
	// Unit 0 asks for the next free interface.
	addr := struct {
		len     uint8
		family  uint8
		sysaddr uint16
		id      uint32
		unit    uint32
		_       [5]uint32
	}{len: 32, family: afSystem, sysaddr: afSysControl, id: info.id}
	if _, _, errno := syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&addr)), unsafe.Sizeof(addr)); errno != 0 {
		t.Fatalf("failed to open a utun interface: %v", errno)
	}
	var name [16]byte
	size := uint32(len(name))
	if _, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), sysprotoControl, utunOptIfname, uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&size)), 0); errno != 0 {
		t.Fatalf("failed to get the name of the utun interface: %v", errno)
	}
	// A file of a socket that does not block can wait with a deadline.
	if err := syscall.SetNonblock(fd, true); err != nil {
		t.Fatalf("SetNonblock: %v", err)
	}
	file := os.NewFile(uintptr(fd), "utun")
	ok = true
	t.Cleanup(func() { file.Close() })

	tun := &utun{name: string(bytes.TrimRight(name[:size], "\x00")), file: file}
	t.Logf("the network of the test is behind %s", tun.name)
	return tun
}

// send makes a UDP datagram come in on the interface.
func (u *utun) send(t *testing.T, src, dst netip.AddrPort, payload []byte) {
	t.Helper()
	const headers = 20 + 8
	packet := make([]byte, 4+headers+len(payload))
	// The family of the packet comes first.
	binary.BigEndian.PutUint32(packet, syscall.AF_INET)
	ip := packet[4:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(headers+len(payload)))
	ip[8] = 64
	ip[9] = syscall.IPPROTO_UDP
	srcIP, dstIP := src.Addr().As4(), dst.Addr().As4()
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])
	binary.BigEndian.PutUint16(ip[10:], ipChecksum(ip[:20]))
	udp := ip[20:]
	binary.BigEndian.PutUint16(udp[0:], src.Port())
	binary.BigEndian.PutUint16(udp[2:], dst.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(payload)))
	// A checksum of zero means none.
	copy(udp[8:], payload)
	if _, err := u.file.Write(packet); err != nil {
		t.Fatalf("failed to send the datagram from %s on %s: %v", src, u.name, err)
	}
}

// expect waits for a UDP datagram that leaves through the interface.
func (u *utun) expect(t *testing.T, src, dst netip.AddrPort, want string) {
	t.Helper()
	buf := make([]byte, 65535)
	u.file.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		n, err := u.file.Read(buf)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%q from %s to %s did not leave through %s", want, src, dst, u.name)
		}
		if err != nil {
			t.Fatalf("failed to read from %s: %v", u.name, err)
		}
		from, to, payload, ok := parseUDP(buf[:n])
		if !ok {
			t.Logf("%s: a packet that is no IPv4 UDP datagram left, % x", u.name, buf[:min(n, 32)])
			continue
		}
		if from == src && to == dst && string(payload) == want {
			return
		}
		t.Logf("%s: %q left from %s to %s", u.name, payload, from, to)
	}
}

func parseUDP(packet []byte) (src, dst netip.AddrPort, payload []byte, ok bool) {
	if len(packet) < 4 || binary.BigEndian.Uint32(packet) != syscall.AF_INET {
		return src, dst, nil, false
	}
	ip := packet[4:]
	if len(ip) < 20 || ip[0]>>4 != 4 || ip[9] != syscall.IPPROTO_UDP {
		return src, dst, nil, false
	}
	headerLen := int(ip[0]&0x0f) * 4
	if len(ip) < headerLen+8 {
		return src, dst, nil, false
	}
	udp := ip[headerLen:]
	src = netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip[12:16])), binary.BigEndian.Uint16(udp[0:]))
	dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip[16:20])), binary.BigEndian.Uint16(udp[2:]))
	length := int(binary.BigEndian.Uint16(udp[4:]))
	if length < 8 || length > len(udp) {
		return src, dst, nil, false
	}
	return src, dst, udp[8:length], true
}

func ipChecksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}
