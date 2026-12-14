//go:build !windows

package e2e

import (
	"errors"
	"syscall"
)

// isReset reports whether err says the peer reset the connection.
func isReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET)
}

// isRefused reports whether err says the connection was refused.
func isRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}
