package sockets

import (
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/wzshiming/tproxy/internal/mark"
)

// requireMark skips a test that cannot mark a socket: SO_MARK takes CAP_NET_ADMIN.
func requireMark(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("marking a socket takes root")
	}
}

// left checks that the socket of conn carries the mark the rules let out.
func left(t *testing.T, conn any) {
	t.Helper()
	raw, err := conn.(syscall.Conn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got int
	var getErr error
	raw.Control(func(fd uintptr) { got, getErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK) })
	if getErr != nil || got != int(mark.Default.Value) {
		t.Fatalf("the socket of %v has the mark %#x, %v, want %#x", conn.(interface{ LocalAddr() net.Addr }).LocalAddr(), got, getErr, mark.Default.Value)
	}
}
