//go:build linux || darwin

package flowrelay

import (
	"fmt"
	"net"
	"os"
	"syscall"
)

// canPassSockets reports whether a socket passes from one process to another over a Unix socket here, with SCM_RIGHTS.
const canPassSockets = true

// sendSocket sends the socket of conn over uc, with kind as the byte it comes with.
func sendSocket(uc *net.UnixConn, kind byte, conn syscall.Conn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var werr error
	if err := raw.Control(func(fd uintptr) {
		_, _, werr = uc.WriteMsgUnix([]byte{kind}, syscall.UnixRights(int(fd)), nil)
	}); err != nil {
		return err
	}
	return werr
}

// receiveSocket receives what sendSocket sent: the byte it came with, and the conn of the socket, which is this process's from then on.
func receiveSocket(uc *net.UnixConn) (byte, net.Conn, error) {
	var kind [1]byte
	oob := make([]byte, syscall.CmsgSpace(4))
	n, oobn, flags, _, err := uc.ReadMsgUnix(kind[:], oob)
	if err != nil {
		return 0, nil, err
	}
	var fds []int
	if msgs, err := syscall.ParseSocketControlMessage(oob[:oobn]); err == nil {
		for _, m := range msgs {
			if rights, err := syscall.ParseUnixRights(&m); err == nil {
				fds = append(fds, rights...)
			}
		}
	}
	if n != 1 || flags&syscall.MSG_CTRUNC != 0 || len(fds) != 1 {
		for _, fd := range fds {
			syscall.Close(fd)
		}
		return 0, nil, fmt.Errorf("tproxy: the relay passed %d bytes and %d sockets, want 1 and 1", n, len(fds))
	}
	f := os.NewFile(uintptr(fds[0]), "relayed socket")
	conn, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return 0, nil, err
	}
	return kind[0], conn, nil
}

// socketPair returns both ends of a fresh pair of connected Unix stream sockets: the end of this process as a conn, and the other as a file to pass.
func socketPair() (*net.UnixConn, *os.File, error) {
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, os.NewSyscallError("socketpair", err)
	}
	near := os.NewFile(uintptr(fds[0]), "relay socket pair")
	conn, err := net.FileConn(near)
	near.Close()
	if err != nil {
		syscall.Close(fds[1])
		return nil, nil, err
	}
	return conn.(*net.UnixConn), os.NewFile(uintptr(fds[1]), "relay socket pair"), nil
}
