package main

import (
	"testing"

	"github.com/wzshiming/tproxy/bypass"
	"github.com/wzshiming/tproxy/flow"
	"github.com/wzshiming/tproxy/flow/flowlog"
)

// TestNewHandlerQuiet checks that -quiet leaves the flows unlogged, and that they are logged without it.
func TestNewHandlerQuiet(t *testing.T) {
	dialer := &flowlog.Dialer{Dialer: bypass.NewDialer(), ListenConfig: bypass.NewListenConfig()}
	if _, ok := newHandler(dialer, settings{quiet: true}).(*flow.Mux); !ok {
		t.Error("the handler of -quiet logs the flows")
	}
	if _, ok := newHandler(dialer, settings{}).(*flow.Mux); ok {
		t.Error("the handler does not log the flows")
	}
}

// TestVersion checks that the version names the command and the version of Go.
func TestVersion(t *testing.T) {
	if v := version(); len(v) < len("tproxy go") || v[:7] != "tproxy " {
		t.Fatalf("version() = %q", v)
	}
}
