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
		if err := CheckListenAddr(IPv4, test.addr); (err != nil) != test.wantErr {
			t.Errorf("CheckListenAddr(%s) = %v", test.addr, err)
		}
	}
}

func TestCheckPacketAddr(t *testing.T) {
	for _, test := range []struct {
		addr    net.Addr
		wantErr bool
	}{
		{addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1081}},
		{addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 1081}},
		// What a socket on every address sends does not leave from 127.0.0.1.
		{addr: &net.UDPAddr{IP: net.IPv4zero, Port: 1081}, wantErr: true},
		{addr: &net.UDPAddr{IP: net.IPv6unspecified, Port: 1081}, wantErr: true},
		{addr: &net.UDPAddr{Port: 1081}, wantErr: true},
		{addr: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 5), Port: 1081}, wantErr: true},
		{addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 1081}, wantErr: true},
		{addr: &net.UDPAddr{IP: net.IPv6loopback, Port: 1081}, wantErr: true},
		{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1081}, wantErr: true},
		{addr: &net.UnixAddr{Name: "/tmp/relay.sock", Net: "unixgram"}, wantErr: true},
	} {
		if err := CheckPacketAddr(IPv4, test.addr); (err != nil) != test.wantErr {
			t.Errorf("CheckPacketAddr(%s) = %v", test.addr, err)
		}
	}
}

func TestCheckAddr6(t *testing.T) {
	for _, test := range []struct {
		addr    net.Addr
		wantErr bool
	}{
		{addr: &net.TCPAddr{IP: net.IPv6loopback, Port: 1080}},
		{addr: &net.TCPAddr{IP: net.IPv6unspecified, Port: 1080}},
		{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080}, wantErr: true},
		{addr: &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1080}, wantErr: true},
		{addr: &net.UDPAddr{IP: net.IPv6loopback, Port: 1081}, wantErr: true},
	} {
		if err := CheckListenAddr(IPv6, test.addr); (err != nil) != test.wantErr {
			t.Errorf("CheckListenAddr(IPv6, %s) = %v", test.addr, err)
		}
	}
	for _, test := range []struct {
		addr    net.Addr
		wantErr bool
	}{
		{addr: &net.UDPAddr{IP: net.IPv6loopback, Port: 1081}},
		{addr: &net.UDPAddr{IP: net.IPv6unspecified, Port: 1081}, wantErr: true},
		{addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1081}, wantErr: true},
		{addr: &net.TCPAddr{IP: net.IPv6loopback, Port: 1081}, wantErr: true},
	} {
		if err := CheckPacketAddr(IPv6, test.addr); (err != nil) != test.wantErr {
			t.Errorf("CheckPacketAddr(IPv6, %s) = %v", test.addr, err)
		}
	}
}
