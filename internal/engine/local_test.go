package engine

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestLocalAddrs checks that the addresses of the machine are listed once for every flow that comes within localAddrsTTL, and again after it.
func TestLocalAddrs(t *testing.T) {
	var lists atomic.Int32
	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("192.168.1.5"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("2001:db8::5"), Mask: net.CIDRMask(64, 128)},
	}
	var fail atomic.Bool
	now := time.Unix(1000, 0)
	var clock sync.Mutex
	l := &localAddrs{
		list: func() ([]net.Addr, error) {
			lists.Add(1)
			if fail.Load() {
				return nil, errors.New("no interfaces")
			}
			return addrs, nil
		},
		now: func() time.Time {
			clock.Lock()
			defer clock.Unlock()
			return now
		},
	}
	advance := func(d time.Duration) {
		clock.Lock()
		defer clock.Unlock()
		now = now.Add(d)
	}

	for _, test := range []struct {
		addr string
		want bool
	}{
		{"192.168.1.5", true},
		{"::ffff:192.168.1.5", true},
		{"2001:db8::5", true},
		{"192.168.1.6", false},
		{"1.2.3.4", false},
	} {
		if got := l.contains(netip.MustParseAddr(test.addr)); got != test.want {
			t.Errorf("contains(%s) = %v, want %v", test.addr, got, test.want)
		}
	}
	if n := lists.Load(); n != 1 {
		t.Fatalf("the addresses were listed %d times within their TTL, want once", n)
	}

	var g sync.WaitGroup
	for range 16 {
		g.Go(func() { l.contains(netip.MustParseAddr("1.2.3.4")) })
	}
	g.Wait()
	if n := lists.Load(); n != 1 {
		t.Fatalf("the addresses were listed %d times within their TTL, want once", n)
	}

	advance(localAddrsTTL)
	addrs = addrs[1:]
	if l.contains(netip.MustParseAddr("192.168.1.5")) {
		t.Error("an address that is gone is still taken for one of the machine once its TTL is over")
	}
	if n := lists.Load(); n != 2 {
		t.Fatalf("the addresses were listed %d times, want twice once their TTL is over", n)
	}

	advance(localAddrsTTL)
	fail.Store(true)
	if l.contains(netip.MustParseAddr("2001:db8::5")) {
		t.Error("an address is taken for one of the machine when they cannot be listed")
	}
}

func BenchmarkIsLocal(b *testing.B) {
	addr := netip.MustParseAddr("93.184.216.34")
	b.ReportAllocs()
	for b.Loop() {
		isLocal(addr)
	}
}
