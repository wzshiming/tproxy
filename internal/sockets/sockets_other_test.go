//go:build !linux && !windows && !darwin

package sockets

import "testing"

func requireMark(t *testing.T) { t.Skip("the platform tells no socket apart") }

func left(*testing.T, any) {}
