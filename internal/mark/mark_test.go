package mark

import (
	"net"
	"runtime"
	"testing"

	"github.com/wzshiming/netflow/netset"
)

func TestOrDefault(t *testing.T) {
	if got := (Mark{}).OrDefault(); got != Default {
		t.Fatalf("the zero Mark is %+v, want %+v", got, Default)
	}
	m := Mark{Value: 7}
	if got := m.OrDefault(); got.Value != 7 || got.Ports != Default.Ports {
		t.Fatalf("Mark{Value: 7} is %+v, want the value 7 with the default ports", got)
	}
}

func TestCheck(t *testing.T) {
	for _, m := range []Mark{{}, {Value: 0x10}, {Ports: netset.PortRange{First: 30000, Last: 30099}}, {Ports: netset.PortRange{First: 1, Last: 49151}}} {
		if err := m.Check(); err != nil {
			t.Errorf("%+v: %v", m, err)
		}
	}
	for _, m := range []Mark{
		{Ports: netset.PortRange{First: 0, Last: 100}},
		{Ports: netset.PortRange{First: 200, Last: 100}},
		{Ports: netset.PortRange{First: 40000, Last: 49152}},
	} {
		if err := m.Check(); err == nil {
			t.Errorf("%+v was accepted", m)
		}
	}
	err := Mark{Value: 0x100}.Check()
	if (runtime.GOOS == "darwin") != (err != nil) {
		t.Errorf("a value above 0xff on %s: %v", runtime.GOOS, err)
	}
}

func TestLocalAddr(t *testing.T) {
	m := Mark{Ports: netset.PortRange{First: 30000, Last: 30002}}
	seen := map[int]bool{}
	for range 6 {
		addr, ok := m.LocalAddr("tcp").(*net.TCPAddr)
		if !ok || !m.Ports.Contains(uint16(addr.Port)) {
			t.Fatalf("LocalAddr(tcp) = %v, want a port of %v", addr, m.Ports)
		}
		seen[addr.Port] = true
	}
	if len(seen) != 3 {
		t.Fatalf("LocalAddr gave the ports %v, want every port of %v", seen, m.Ports)
	}
	if addr, ok := m.LocalAddr("udp6").(*net.UDPAddr); !ok || !m.Ports.Contains(uint16(addr.Port)) {
		t.Fatalf("LocalAddr(udp6) = %v, want a port of %v", addr, m.Ports)
	}
	if addr := m.LocalAddr("unix"); addr != nil {
		t.Fatalf("LocalAddr(unix) = %v, want none", addr)
	}
}
