package tproxy_test

import (
	"errors"

	"golang.org/x/sys/windows"
)

// isReset reports whether err says the peer reset the connection, Winsock
// reports it with an error of its own.
func isReset(err error) bool {
	return errors.Is(err, windows.WSAECONNRESET)
}
