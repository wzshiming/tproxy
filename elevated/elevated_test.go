package elevated

import (
	"testing"

	"github.com/wzshiming/elevate"
)

func TestCommandIsTproxyElevated(t *testing.T) {
	if Command != "tproxy-elevated" {
		t.Errorf("Command = %q, want tproxy-elevated", Command)
	}
}

func TestErrDeniedIsElevateErrDenied(t *testing.T) {
	if ErrDenied != elevate.ErrDenied {
		t.Errorf("ErrDenied = %v, want elevate.ErrDenied", ErrDenied)
	}
}

func TestHelperRefusesArgumentsThatAreNotWhereToConnect(t *testing.T) {
	for _, args := range [][]string{nil, {"rel"}, {"-clean"}} {
		if got := Helper(t.Context(), args, nil); got != 2 {
			t.Errorf("Helper(%q) = %d, want 2", args, got)
		}
	}
}
