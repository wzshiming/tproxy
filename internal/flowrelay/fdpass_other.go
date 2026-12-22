//go:build !(linux || darwin)

package flowrelay

import (
	"errors"
	"net"
	"os"
	"syscall"
)

// canPassSockets reports whether a socket passes from one process to another over a Unix socket here: Windows has no SCM_RIGHTS, its flows are relayed over loopback, and the process opens the sockets of Escape itself, see opensSockets.
const canPassSockets = false

func sendSocket(*net.UnixConn, byte, syscall.Conn) error { return errors.ErrUnsupported }

func receiveSocket(*net.UnixConn) (byte, net.Conn, error) { return 0, nil, errors.ErrUnsupported }

func socketPair() (*net.UnixConn, *os.File, error) { return nil, nil, errors.ErrUnsupported }
