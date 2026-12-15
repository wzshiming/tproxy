package flowrelay

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
)

func TestReadHeaderRefusesAnotherSecret(t *testing.T) {
	secret := newSecret()
	var buf bytes.Buffer
	if err := writeHeader(&buf, secret, opDial, "tcp", "192.0.2.1:443"); err != nil {
		t.Fatal(err)
	}
	header := buf.Bytes()
	op, fields, err := readHeader(bytes.NewReader(header), secret, 2)
	if err != nil || op != opDial || len(fields) != 2 || fields[0] != "tcp" || fields[1] != "192.0.2.1:443" {
		t.Fatalf("readHeader = %q, %q, %v; want the op and fields written", op, fields, err)
	}
	if _, _, err := readHeader(bytes.NewReader(header), newSecret(), 2); err == nil {
		t.Fatal("readHeader accepted a header of another secret")
	}
	if _, _, err := readHeader(bytes.NewReader(header[:secretLen-1]), secret, 2); err == nil {
		t.Fatal("readHeader accepted a header cut short")
	}
}

func TestWriteHeaderRefusesAFieldTooLongToRelay(t *testing.T) {
	if err := writeHeader(&bytes.Buffer{}, newSecret(), opDial, "tcp", strings.Repeat("a", 256)); err == nil {
		t.Fatal("writeHeader wrote a field of 256 bytes, want an error")
	}
}

func TestParseSecretRefusesAMalformedSecret(t *testing.T) {
	for _, s := range []string{"", "zz", strings.Repeat("ab", secretLen-1), strings.Repeat("ab", secretLen+1)} {
		if _, err := parseSecret(s); err == nil {
			t.Errorf("parseSecret(%q) succeeded, want an error", s)
		}
	}
	if _, err := parseSecret(strings.Repeat("ab", secretLen)); err != nil {
		t.Errorf("parseSecret of %d bytes in hex = %v, want nil", secretLen, err)
	}
}

func TestAnswerCarriesTheAddressesOrTheError(t *testing.T) {
	var buf bytes.Buffer
	writeAnswer(&buf, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, nil, nil)
	if local, remote, err := readAnswer(&buf); err != nil || local != "127.0.0.1:1" || remote != "" {
		t.Fatalf("readAnswer = %q, %q, %v; want 127.0.0.1:1 and no remote", local, remote, err)
	}
	buf.Reset()
	writeAnswer(&buf, nil, nil, net.UnknownNetworkError(strings.Repeat("x", 300)))
	if _, _, err := readAnswer(&buf); err == nil || len(err.Error()) != 255 {
		t.Fatalf("readAnswer = %v, want the error cut to 255 bytes", err)
	}
}

func TestICMPRefusalCarriesTheErrorOfTheFamilyOfTheClient(t *testing.T) {
	for _, client := range []string{"192.0.2.1:1", "[::ffff:192.0.2.1]:1", "[2001:db8::1]:1"} {
		for _, e := range []netflow.ICMPError{netflow.Unreachable(netflow.PortUnreachable), netflow.Unreachable(netflow.HostUnreachable), netflow.PacketTooBig(1280), netflow.TimeExceeded()} {
			addr := netip.MustParseAddrPort(client)
			var buf bytes.Buffer
			writeICMP(&buf, addr, e)
			status, _ := buf.ReadByte()
			if status != statusICMP {
				t.Errorf("the refusal of %s with %v has status %d, want statusICMP", client, e, status)
				continue
			}
			if got, ok := readICMP(&buf, addr); !ok || got != e {
				t.Errorf("readICMP for %s = %v, %v; want %v", client, got, ok, e)
			}
		}
	}
}

func TestFrameConnCarriesDatagramsWithTheirAddresses(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	remote := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	sender, receiver := newFrameConn(a, nil, remote), newFrameConn(b, nil, remote)
	receiver.SetDeadline(time.Now().Add(testWait))
	for _, d := range []struct {
		to   net.Addr
		want string
	}{
		{&net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 3478}, "198.51.100.1:3478"},
		{relayAddr{"udp", "example.com:53"}, "example.com:53"},
		{nil, remote.String()},
	} {
		go sender.WriteTo([]byte("datagram"), d.to)
		buf := make([]byte, 4)
		n, from, err := receiver.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "data" || from.String() != d.want {
			t.Fatalf("ReadFrom = %q from %v, %v; want the datagram truncated to data from %s", buf[:n], from, err, d.want)
		}
	}
	if _, err := sender.WriteTo(make([]byte, maxFrame), remote); err == nil {
		t.Fatal("WriteTo sent a datagram too long for a frame")
	}
}
