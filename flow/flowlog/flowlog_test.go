package flowlog

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/wzshiming/tproxy/flow"
	"github.com/wzshiming/tproxy/internal/flowtest"
)

// lines is a Logger that keeps what it logs.
type lines struct {
	mu   sync.Mutex
	logs []string
}

func (l *lines) Printf(format string, v ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.logs = append(l.logs, fmt.Sprintf(format, v...))
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.logs, "\n")
}

// TestHandler checks that a flow is logged as it starts and as it is rejected, with its client and target, by the Logger given.
func TestHandler(t *testing.T) {
	var logged lines
	_, server := net.Pipe()
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("10.0.0.2:40000"), netip.MustParseAddrPort("192.0.2.1:443"), server)
	Handler(flow.RejectHandler(), &logged).ServeFlow(context.Background(), f)
	if !f.Rejected() {
		t.Fatal("the flow was not served by the handler wrapped")
	}
	if got := logged.String(); !strings.Contains(got, "10.0.0.2:40000 -> tcp 192.0.2.1:443") || !strings.Contains(got, "rejected") {
		t.Fatalf("the log is\n%s\nwant the flow and its rejection", got)
	}
}

// failing is a Dialer and ListenConfig that fails.
type failing struct{}

var errFailed = errors.New("unreachable")

func (failing) DialContext(context.Context, string, string) (net.Conn, error) { return nil, errFailed }
func (failing) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return nil, errFailed
}

// TestDialer checks that a dial and a listen that fail are logged with the client they were for, and that their error is returned as it is.
func TestDialer(t *testing.T) {
	var logged lines
	d := &Dialer{Dialer: failing{}, ListenConfig: failing{}, Logger: &logged}
	ctx := flow.WithClientAddr(context.Background(), &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 40000})
	if _, err := d.DialContext(ctx, "tcp", "192.0.2.1:443"); !errors.Is(err, errFailed) {
		t.Fatalf("DialContext = %v, want %v", err, errFailed)
	}
	if _, err := d.ListenPacket(ctx, "udp", ":0"); !errors.Is(err, errFailed) {
		t.Fatalf("ListenPacket = %v, want %v", err, errFailed)
	}
	got := logged.String()
	for _, want := range []string{"10.0.0.2:40000 -> tcp 192.0.2.1:443: unreachable", "10.0.0.2:40000"} {
		if !strings.Contains(got, want) {
			t.Errorf("the log is\n%s\nwant %q", got, want)
		}
	}
	if n := strings.Count(got, "unreachable"); n != 2 {
		t.Errorf("the log has %d failures, want the dial and the listen:\n%s", n, got)
	}
}
