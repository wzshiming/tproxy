//go:build !windows

package redirect

import (
	"net"
	"testing"
)

func TestCheckListenAddr(t *testing.T) {
	for _, test := range []struct {
		addr    net.Addr
		wantErr bool
	}{
		{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080}},
		{addr: &net.TCPAddr{IP: net.IPv4zero, Port: 1080}},
		{addr: &net.TCPAddr{IP: net.IPv6unspecified, Port: 1080}},
		{addr: &net.TCPAddr{Port: 1080}},
		{addr: &net.TCPAddr{IP: net.IPv4(192, 168, 1, 5), Port: 1080}, wantErr: true},
		{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 1080}, wantErr: true},
		{addr: &net.TCPAddr{IP: net.IPv6loopback, Port: 1080}, wantErr: true},
		{addr: &net.UnixAddr{Name: "/tmp/proxy.sock", Net: "unix"}, wantErr: true},
	} {
		if err := CheckListenAddr(test.addr); (err != nil) != test.wantErr {
			t.Errorf("CheckListenAddr(%s) = %v", test.addr, err)
		}
	}
}
