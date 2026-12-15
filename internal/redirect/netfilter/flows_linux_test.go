package netfilter_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/wzshiming/tproxy/internal/redirect/netfilter"
	"github.com/wzshiming/tproxy/internal/redirect/netfilter/netfiltertest"
)

// TestFlowsForgetGateway checks that a gateway forgets the flows a relay that is gone was answering at any address of the machine, those the rules redirected to an address of the interface the traffic arrived on, and that a machine that is no gateway forgets those it answered at the loopback address alone.
func TestFlowsForgetGateway(t *testing.T) {
	atLoopback := netfiltertest.UDP("127.0.0.1:1053", "127.0.0.1:40000")
	atInterface := netfiltertest.UDP("192.168.1.1:1053", "192.168.1.5:40001")
	known := map[netfilter.Tuple]netfilter.Tuple{
		atLoopback:  netfiltertest.UDP("127.0.0.1:40000", "8.8.8.8:53"),
		atInterface: netfiltertest.UDP("192.168.1.5:40001", "8.8.8.8:53"),
		// A client of the network sent it to the port itself, it was not redirected.
		netfiltertest.UDP("192.168.1.1:1053", "192.168.1.5:40002"): netfiltertest.UDP("192.168.1.5:40002", "192.168.1.1:1053"),
		// The flow of a server of another machine, whose port happens to be that of the relay.
		netfiltertest.UDP("10.0.0.9:1053", "192.168.1.5:40003"): netfiltertest.UDP("192.168.1.5:40003", "198.51.100.7:1053"),
	}
	local := func() []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.168.1.1")}
	}

	for _, test := range []struct {
		gateway bool
		want    []netfilter.Tuple
	}{
		{gateway: false, want: []netfilter.Tuple{atLoopback}},
		{gateway: true, want: []netfilter.Tuple{atLoopback, atInterface}},
	} {
		kernel := netfiltertest.New(known)
		flows := netfilter.NewFlows(netip.MustParseAddr("127.0.0.1"), kernel.Open)
		flows.Gateway = test.gateway
		netfilter.SetLocalAddrs(flows, local)
		if err := flows.Track(1053); err != nil {
			t.Fatalf("Track: %v", err)
		}
		flows.Stale(1053)
		flows.Forget()
		got := kernel.Forgotten()
		slices.SortFunc(got, func(a, b netfilter.Tuple) int { return a.Src.Compare(b.Src) })
		if !slices.Equal(got, test.want) {
			t.Errorf("a machine whose Gateway is %v forgot %v, want %v", test.gateway, got, test.want)
		}
		flows.Close()
	}
}
